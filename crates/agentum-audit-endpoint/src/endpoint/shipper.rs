//! Segment shipper: zstd-compresses finalized segments and POSTs them to
//! central, with exponential backoff, circuit-breaker, disk-cap enforcement,
//! and per-segment acknowledgement (delete on 2xx).
//!
//! Wire format (body of the POST): binary framing
//!
//! ```text
//! u32 BE seg_len | <.seg bytes>
//! u32 BE idx_len | <.idx bytes>
//! u32 BE sig_len | <.sig bytes>
//! ```
//!
//! Body is zstd-compressed at level 3. Content-Type: `application/vnd.agentum.audit.segment.v1`.
//!
//! Verification runs on the central side. The shipper itself only
//! preserves integrity of the bytes — tamper-evidence is carried by the
//! signed manifest inside.

use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use flume::{Receiver, Sender};
use thiserror::Error;

use super::log;
use super::segment::SegmentManifest;

#[derive(Debug, Error)]
pub enum ShipError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("transport: {0}")]
    Transport(String),
    #[error("rejected by central (status {0})")]
    Rejected(u16),
}

/// Outcome of a single shipment attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShipOutcome {
    /// Central accepted; segment can be deleted.
    Accepted,
    /// Transient error (5xx, connection failure). Retry.
    Transient,
    /// Permanent rejection of THIS segment (signature / merkle / framing / pubkey
    /// mismatch). The segment is broken on its own; quarantine and move on.
    Permanent,
    /// Chain divergence: 422 with a `prev_root` / `chain:` body. The segment
    /// itself is intact, but central's pinned root differs from the segment's
    /// `prev_root`, so the chain cannot advance. Quarantining would only delete
    /// data and the next segment's `prev_root` would still mismatch (cascade).
    /// Pause the queue at the head and wait for an operator to reset
    /// central's chain state.
    ChainBroken,
}

pub trait Transport: Send + Sync {
    fn post(&self, url: &str, body: &[u8], content_type: &str) -> ShipOutcome;
}

/// Production reqwest-based transport. Uses the blocking client so it can run
/// on the dedicated shipper thread without a tokio runtime.
pub struct ReqwestTransport {
    client: reqwest::blocking::Client,
    /// Service-principal HMAC secret + tenant. When both are present the
    /// transport stamps an `X-Agentum-Operator` service credential on every
    /// POST — the `/api/v1/logs` ingest route is gated by
    /// `service_auth_middleware` (the ed25519 segment signature alone is not an
    /// authentication boundary, since it trusts an attacker-supplied pubkey).
    /// Mirrors `agentum-shield::policy_puller`'s service-credential signing.
    service_secret: Option<Vec<u8>>,
    service_tenant: Option<String>,
    /// R06 (issue #5 WS1) — the endpoint's per-device credential file
    /// (`agentum_core::device_credential`). When it yields a live key, every
    /// POST carries `X-API-Key: <device key>` and the shared service secret
    /// is NOT sent. Re-read per POST so a rotated key is picked up live.
    device_key_file: Option<PathBuf>,
}

/// R06 — which credential a POST to central carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PostCredential {
    /// `X-API-Key: <device key>` (preferred).
    DeviceKey(String),
    /// `X-Agentum-Operator` service HMAC (legacy shared secret).
    Service,
    /// No credential (file-drop / tests).
    None,
}

/// R06 — pure credential choice: a live device key wins over the shared
/// service secret, which wins over nothing.
pub(crate) fn choose_post_credential(
    device_key: Option<String>,
    has_service_creds: bool,
) -> PostCredential {
    match device_key {
        Some(k) => PostCredential::DeviceKey(k),
        None if has_service_creds => PostCredential::Service,
        None => PostCredential::None,
    }
}

impl ReqwestTransport {
    pub fn new(timeout: Duration) -> Result<Self, reqwest::Error> {
        Self::with_service_creds(timeout, None, None)
    }

    /// R06 — construct with the device-key file and the (fallback) service
    /// credential. The device key, when live, is always preferred.
    pub fn with_credentials(
        timeout: Duration,
        device_key_file: Option<PathBuf>,
        service_secret: Option<Vec<u8>>,
        service_tenant: Option<String>,
    ) -> Result<Self, reqwest::Error> {
        let mut t = Self::with_service_creds(timeout, service_secret, service_tenant)?;
        t.device_key_file = device_key_file;
        Ok(t)
    }

    /// Construct with an optional service credential. When `service_secret` and
    /// `service_tenant` are both `Some`, every POST carries the
    /// `X-Agentum-Operator` header central requires on the endpoint-log ingest
    /// route.
    pub fn with_service_creds(
        timeout: Duration,
        service_secret: Option<Vec<u8>>,
        service_tenant: Option<String>,
    ) -> Result<Self, reqwest::Error> {
        let client = reqwest::blocking::Client::builder()
            .user_agent("agentum-audit-shipper/0.1")
            .timeout(timeout)
            .build()?;
        Ok(Self {
            client,
            service_secret,
            service_tenant,
            device_key_file: None,
        })
    }
}

impl Transport for ReqwestTransport {
    fn post(&self, url: &str, body: &[u8], content_type: &str) -> ShipOutcome {
        let mut req = self
            .client
            .post(url)
            .header("Content-Type", content_type)
            .header("Content-Encoding", "zstd");
        let device_key = self
            .device_key_file
            .as_deref()
            .and_then(agentum_core::device_credential::read_device_api_key);
        let service = match (&self.service_secret, &self.service_tenant) {
            (Some(secret), Some(tenant)) if !tenant.is_empty() => Some((secret, tenant)),
            _ => None,
        };
        match (
            choose_post_credential(device_key, service.is_some()),
            service,
        ) {
            (PostCredential::DeviceKey(k), _) => req = req.header("X-API-Key", k),
            (PostCredential::Service, Some((secret, tenant))) => {
                let header = agentum_core::operator_hmac::build_service_header(secret, tenant);
                req = req.header("X-Agentum-Operator", header);
            }
            _ => {}
        }
        match req.body(body.to_vec()).send() {
            Ok(resp) => {
                let status = resp.status().as_u16();
                if (200..300).contains(&status) {
                    ShipOutcome::Accepted
                } else if (400..500).contains(&status) && status != 408 && status != 429 {
                    // Distinguish chain-divergence 422 from segment-local
                    // permanent rejections (signature, merkle, framing). Only
                    // central's `IngestError::PrevRoot` produces a body
                    // containing "prev_root" — see
                    // crates/agentum-api/src/routes/endpoint_logs.rs IngestError.
                    if status == 422 {
                        let body_text = resp.text().unwrap_or_default();
                        if body_text.contains("prev_root") {
                            return ShipOutcome::ChainBroken;
                        }
                    }
                    ShipOutcome::Permanent
                } else {
                    ShipOutcome::Transient
                }
            }
            Err(_) => ShipOutcome::Transient,
        }
    }
}

#[derive(Clone)]
pub struct ShipperConfig {
    pub central_url: String,
    /// Upper bound on disk bytes across unacked segments. Oldest evicted when exceeded.
    pub disk_cap_bytes: u64,
    /// Consecutive transient failures that trip the circuit breaker.
    pub failure_threshold: u32,
    /// How long to stay "open" before trying again.
    pub breaker_cooldown: Duration,
    /// Base delay for exponential backoff.
    pub backoff_base: Duration,
    /// Cap on a single backoff interval.
    pub backoff_max: Duration,
    /// Cap on the chain-paused backoff interval. Distinct from `backoff_max`
    /// because chain divergence is operator-recoverable on a seconds timescale,
    /// not a remote-outage timescale.
    pub chain_pause_max: Duration,
    /// Threshold of consecutive `ChainBroken` outcomes on the same head
    /// segment before the shipper auto-quarantines it and advances the queue.
    /// `None` disables auto-heal entirely (retry forever).
    /// `Some(0)` is treated as `Some(1)` at runtime so a misconfigured value
    /// does not panic in production.
    pub chain_self_heal_after: Option<u32>,
    /// Directory that receives `.seg` + `.idx` + `.sig` for permanently rejected segments.
    pub quarantine_dir: PathBuf,
    /// Service-principal HMAC secret (`AGENTUM_SERVICE_SECRET_HEX`) + tenant.
    /// When both are set the default transport stamps the `X-Agentum-Operator`
    /// service credential central's `/api/v1/logs` ingest route requires. `None`
    /// preserves the legacy no-credential behaviour (e.g. file-drop transports).
    pub service_secret: Option<Vec<u8>>,
    pub service_tenant: Option<String>,
    /// R06 (issue #5 WS1) — the per-device credential file. When it yields a
    /// live key the transport authenticates with it (`X-API-Key`) instead of
    /// the shared `service_secret`, which then stays only as a fallback for a
    /// pre-R06 central / a device that has not enrolled yet.
    pub device_key_file: Option<PathBuf>,
    /// R07A at-rest cipher (the same one the `SegmentWriter` encrypts with).
    /// Required to ship `AGSEG\x02` segments: the shipper decrypts before
    /// framing so central can recompute the plaintext merkle leaves. `None`
    /// is fine for plaintext (v1) segments; an encrypted segment met with
    /// `None` is quarantined rather than posted as ciphertext.
    pub cipher: Option<Arc<dyn super::cipher::SegmentCipher>>,
}

impl std::fmt::Debug for ShipperConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShipperConfig")
            .field("central_url", &self.central_url)
            .field("disk_cap_bytes", &self.disk_cap_bytes)
            .field("failure_threshold", &self.failure_threshold)
            .field("breaker_cooldown", &self.breaker_cooldown)
            .field("backoff_base", &self.backoff_base)
            .field("backoff_max", &self.backoff_max)
            .field("chain_pause_max", &self.chain_pause_max)
            .field("chain_self_heal_after", &self.chain_self_heal_after)
            .field("quarantine_dir", &self.quarantine_dir)
            .field(
                "service_secret",
                &self.service_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("service_tenant", &self.service_tenant)
            .field("device_key_file", &self.device_key_file)
            .field("cipher", &self.cipher.is_some())
            .finish()
    }
}

impl Default for ShipperConfig {
    fn default() -> Self {
        Self {
            central_url: "https://central.invalid/v1/logs".to_string(),
            disk_cap_bytes: 256 * 1024 * 1024,
            failure_threshold: 5,
            breaker_cooldown: Duration::from_secs(30),
            backoff_base: Duration::from_secs(1),
            backoff_max: Duration::from_secs(60),
            chain_pause_max: Duration::from_secs(5),
            chain_self_heal_after: Some(20),
            quarantine_dir: PathBuf::from("/var/lib/agentum/audit/quarantine"),
            service_secret: None,
            service_tenant: None,
            device_key_file: None,
            cipher: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerState {
    Closed,
    Open,
    HalfOpen,
}

pub struct ShipperHandle {
    pub tx: Sender<(SegmentManifest, PathBuf)>,
    kick_tx: Sender<()>,
    join: Option<JoinHandle<()>>,
}

impl ShipperHandle {
    /// Returns false if the shipper's intake queue is full or disconnected.
    /// Callers should treat false as "try again later" (flusher holds the
    /// segment in the pending queue and will re-enqueue on next finalize).
    pub fn enqueue(&self, m: SegmentManifest, path: PathBuf) -> bool {
        self.tx.try_send((m, path)).is_ok()
    }

    /// Wake the shipper from a chain-paused sleep and reset the
    /// chain-paused attempt counter. Safe to call when the shipper isn't
    /// paused — the kick is observed at the next sleep boundary and resets
    /// state regardless. The channel is bounded(1); multiple kicks during one
    /// paused sleep collapse to a single wake (intended).
    pub fn kick(&self) {
        let _ = self.kick_tx.try_send(());
    }

    pub fn join(mut self) {
        drop(self.tx.clone()); // no-op, preserves API
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

/// Spawn the shipper thread. Exits when `rx` is disconnected AND queue drains.
pub fn spawn(transport: Arc<dyn Transport>, cfg: ShipperConfig) -> std::io::Result<ShipperHandle> {
    let (tx, rx) = flume::bounded::<(SegmentManifest, PathBuf)>(1024);
    let (kick_tx, kick_rx) = flume::bounded::<()>(1);
    let join = thread::Builder::new()
        .name("agentum-audit-ship".to_string())
        .spawn(move || run(rx, kick_rx, transport, cfg))?;
    Ok(ShipperHandle {
        tx,
        kick_tx,
        join: Some(join),
    })
}

fn run(
    rx: Receiver<(SegmentManifest, PathBuf)>,
    kick_rx: Receiver<()>,
    transport: Arc<dyn Transport>,
    cfg: ShipperConfig,
) {
    let mut pending: VecDeque<(SegmentManifest, PathBuf)> = VecDeque::new();
    let mut consecutive_failures: u32 = 0;
    let mut breaker = BreakerState::Closed;
    let mut open_since: Option<Instant> = None;
    let mut chain_paused = false;
    let mut chain_pause_attempts: u32 = 0;
    // Track which head segment we have been failing on. Resets to None
    // whenever the head advances (Accepted, auto-quarantine, or kick). Used to
    // ensure `chain_self_heal_after` is per-head, not cumulative across the
    // whole queue.
    let mut paused_head: Option<(u64, String)> = None;

    loop {
        // Intake: drain channel (non-blocking first, then block briefly if nothing queued).
        if pending.is_empty() {
            match rx.recv_timeout(Duration::from_millis(500)) {
                Ok(item) => pending.push_back(item),
                Err(flume::RecvTimeoutError::Timeout) => continue,
                Err(flume::RecvTimeoutError::Disconnected) => return,
            }
        }
        while let Ok(item) = rx.try_recv() {
            pending.push_back(item);
        }

        // Drain any kick that arrived while we were doing other work.
        // Done *after* the initial recv_timeout so we don't busy-loop on an
        // empty queue while still resetting the chain-paused counter on kick.
        // The kick also clears the paused-head tracker so the next attempt
        // starts a fresh per-head counter (the operator may have reset
        // central's chain state out from under us).
        while kick_rx.try_recv().is_ok() {
            chain_pause_attempts = 0;
            paused_head = None;
        }

        enforce_disk_cap(&mut pending, cfg.disk_cap_bytes);

        // Circuit-breaker cooldown.
        if breaker == BreakerState::Open {
            let cooled = open_since
                .map(|t| t.elapsed() >= cfg.breaker_cooldown)
                .unwrap_or(true);
            if !cooled {
                thread::sleep(Duration::from_millis(250));
                continue;
            }
            breaker = BreakerState::HalfOpen;
        }

        let Some((manifest, path)) = pending.front().cloned() else {
            continue;
        };

        let body = match build_body(&path, cfg.cipher.as_deref()) {
            Ok(b) => b,
            Err(e) => {
                log::log_unexpected("shipper_build_body", &e);
                // Corrupt / missing segment — quarantine to avoid a tight loop.
                pending.pop_front();
                let _ = quarantine(&path, &cfg.quarantine_dir);
                continue;
            }
        };

        let outcome = transport.post(
            &cfg.central_url,
            &body,
            "application/vnd.agentum.audit.segment.v1",
        );

        match outcome {
            ShipOutcome::Accepted => {
                let _ = delete_segment(&path);
                pending.pop_front();
                if consecutive_failures > 0 {
                    log::log_shipper_recovered(pending.len());
                }
                if chain_paused {
                    log::log_chain_resumed(pending.len());
                    chain_paused = false;
                    chain_pause_attempts = 0;
                }
                // Head advanced via 2xx — reset per-head tracker.
                paused_head = None;
                consecutive_failures = 0;
                breaker = BreakerState::Closed;
                open_since = None;
                let _ = manifest; // placeholder: caller may want metrics from this
            }
            ShipOutcome::Transient => {
                consecutive_failures += 1;
                let delay = backoff(cfg.backoff_base, cfg.backoff_max, consecutive_failures);
                log::log_shipper_degraded(consecutive_failures, "transient");
                if consecutive_failures >= cfg.failure_threshold && breaker != BreakerState::Open {
                    breaker = BreakerState::Open;
                    open_since = Some(Instant::now());
                    log::log_offline(total_bytes(&pending));
                }
                thread::sleep(delay);
            }
            ShipOutcome::Permanent => {
                pending.pop_front();
                let _ = quarantine(&path, &cfg.quarantine_dir);
                log::log_shipper_degraded(0, "permanent_rejection");
            }
            ShipOutcome::ChainBroken => {
                // Chain divergence on central. Quarantining would only
                // delete data and the next segment would still mismatch
                // (cascade). Hold the segment at the head of the queue and
                // sleep with backoff. The chain stays parked until an operator
                // resets central's chain state for this (device_id, pubkey),
                // or auto-heal fires after `chain_self_heal_after`
                // attempts on the SAME head segment.
                let head_id = (manifest.seq, manifest.merkle_root_hex.clone());
                if paused_head.as_ref() != Some(&head_id) {
                    // New head — start a fresh per-head counter.
                    chain_pause_attempts = 0;
                    paused_head = Some(head_id);
                }
                chain_pause_attempts = chain_pause_attempts.saturating_add(1);
                if !chain_paused {
                    log::log_chain_paused(&path, total_bytes(&pending));
                    chain_paused = true;
                }

                // Auto-heal after N consecutive attempts on the same
                // head. Quarantine (directory move, NOT delete) preserves the
                // data for offline reconciliation, and we advance the queue
                // without sleeping so the next segment gets a turn. Do NOT
                // clear `chain_paused` — `log_chain_paused` already fired and
                // we want the next ChainBroken (if any) to suppress the
                // duplicate log. The next `Accepted` will clear it.
                if let Some(threshold) = cfg.chain_self_heal_after {
                    // `Some(0)` is treated as `Some(1)` so a misconfigured
                    // threshold doesn't panic. `debug_assert` surfaces the
                    // misconfiguration in dev/test.
                    debug_assert!(threshold >= 1, "chain_self_heal_after must be >= 1");
                    let effective = threshold.max(1);
                    if chain_pause_attempts >= effective {
                        log::log_chain_auto_healed(
                            manifest.seq,
                            chain_pause_attempts,
                            pending.len(),
                        );
                        let _ = quarantine(&path, &cfg.quarantine_dir);
                        pending.pop_front();
                        chain_pause_attempts = 0;
                        paused_head = None;
                        continue;
                    }
                }

                // Use chain_pause_max (default 5s) instead of the generic
                // backoff_max (60s). Chain pause is an operator-recoverable
                // failure mode, not a remote-outage failure mode.
                let delay = backoff(cfg.backoff_base, cfg.chain_pause_max, chain_pause_attempts);
                // Sleep on the kick channel so an operator-initiated
                // reset (or self-heal) can wake us. Drain any extra kicks
                // queued up and reset the attempt counter on kick so the next
                // retry is immediate.
                if let Ok(()) = kick_rx.recv_timeout(delay) {
                    log::log_chain_kick(pending.len());
                    chain_pause_attempts = 0;
                    paused_head = None;
                    while kick_rx.try_recv().is_ok() {}
                }
            }
        }
    }
}

fn backoff(base: Duration, max: Duration, n: u32) -> Duration {
    // 2^(n-1) * base, clamped.
    let shift = n.saturating_sub(1).min(10);
    let mul = 1u64 << shift;
    let d = base.saturating_mul(mul as u32);
    d.min(max)
}

fn build_body(
    sig_path: &Path,
    cipher: Option<&dyn super::cipher::SegmentCipher>,
) -> std::io::Result<Vec<u8>> {
    let seg_path = sig_path.with_extension("seg");
    let idx_path = sig_path.with_extension("idx");
    let mut seg = fs::read(&seg_path)?;
    // R07A: the manifest's merkle root / .idx leaves are computed over the
    // PLAINTEXT records before the segment is wrapped at rest, and central
    // recomputes them from newline-delimited plaintext. Encryption is
    // at-rest only — unwrap before framing the wire body.
    if super::cipher::is_v2_segment(&seg) {
        let Some(c) = cipher else {
            return Err(std::io::Error::other(
                "segment is encrypted at rest (AGSEG\\x02) but the shipper has no cipher; \
                 set AGENTUM_KEK_PASSPHRASE consistently for the writer and the shipper",
            ));
        };
        seg = c.decrypt(&seg).map_err(std::io::Error::other)?;
    }
    let idx = fs::read(&idx_path)?;
    let sig = fs::read(sig_path)?;

    let mut raw = Vec::with_capacity(12 + seg.len() + idx.len() + sig.len());
    raw.extend_from_slice(&(seg.len() as u32).to_be_bytes());
    raw.extend_from_slice(&seg);
    raw.extend_from_slice(&(idx.len() as u32).to_be_bytes());
    raw.extend_from_slice(&idx);
    raw.extend_from_slice(&(sig.len() as u32).to_be_bytes());
    raw.extend_from_slice(&sig);

    let compressed = zstd::encode_all(&raw[..], 3)?;
    Ok(compressed)
}

fn delete_segment(sig_path: &Path) -> std::io::Result<()> {
    let _ = fs::remove_file(sig_path.with_extension("seg"));
    let _ = fs::remove_file(sig_path.with_extension("idx"));
    let _ = fs::remove_file(sig_path);
    Ok(())
}

fn quarantine(sig_path: &Path, dest: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dest)?;
    for ext in ["seg", "idx", "sig"] {
        let src = sig_path.with_extension(ext);
        if let Some(name) = src.file_name() {
            let dst = dest.join(name);
            if src.exists() {
                let _ = fs::rename(&src, &dst);
            }
        }
    }
    Ok(())
}

fn segment_size(sig_path: &Path) -> u64 {
    let mut total = 0;
    for ext in ["seg", "idx", "sig"] {
        if let Ok(m) = fs::metadata(sig_path.with_extension(ext)) {
            total += m.len();
        }
    }
    total
}

fn total_bytes(pending: &VecDeque<(SegmentManifest, PathBuf)>) -> u64 {
    pending.iter().map(|(_, p)| segment_size(p)).sum()
}

fn enforce_disk_cap(pending: &mut VecDeque<(SegmentManifest, PathBuf)>, cap: u64) {
    let mut total = total_bytes(pending);
    while total > cap {
        if let Some((_, path)) = pending.pop_front() {
            total = total.saturating_sub(segment_size(&path));
            let _ = delete_segment(&path);
            log::log_emit_dropped("disk_cap_exceeded", 0);
        } else {
            break;
        }
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn r06_device_key_preferred_over_service_secret() {
        assert_eq!(
            choose_post_credential(Some("agk".into()), true),
            PostCredential::DeviceKey("agk".into())
        );
        assert_eq!(
            choose_post_credential(Some("agk".into()), false),
            PostCredential::DeviceKey("agk".into())
        );
        assert_eq!(choose_post_credential(None, true), PostCredential::Service);
        assert_eq!(choose_post_credential(None, false), PostCredential::None);
    }

    use super::super::event::{AuditEvent, Decision, EventKind};
    use super::super::key::SigningKey;
    use super::super::segment::SegmentWriter;
    use super::*;
    use parking_lot::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::TempDir;

    #[derive(Default)]
    struct MockTransport {
        calls: AtomicUsize,
        outcomes: Mutex<VecDeque<ShipOutcome>>,
    }

    impl MockTransport {
        fn with(outcomes: Vec<ShipOutcome>) -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
                outcomes: Mutex::new(outcomes.into()),
            })
        }
    }

    impl Transport for MockTransport {
        fn post(&self, _url: &str, _body: &[u8], _ct: &str) -> ShipOutcome {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.outcomes
                .lock()
                .pop_front()
                .unwrap_or(ShipOutcome::Transient)
        }
    }

    fn make_segment(seg_dir: &Path) -> (SegmentManifest, PathBuf) {
        let key = SigningKey::load_or_generate(&seg_dir.parent().unwrap().join("k")).unwrap();
        let mut w = SegmentWriter::open(seg_dir).unwrap();
        let e = AuditEvent::new(
            "t",
            "d",
            EventKind::DecisionEmitted {
                decision: Decision::Allow,
                matched_policy_ids: vec![],
                gate1_ok: true,
                gate2_ok: true,
                gate3_ok: true,
                eval_duration_ns: 0,
                detail: None,
            },
        );
        w.append(&e).unwrap();
        w.finalize(&key).unwrap().unwrap()
    }

    /// Transport that records every posted body (R07A-ship regression).
    #[derive(Default)]
    struct CapturingTransport {
        bodies: Mutex<Vec<Vec<u8>>>,
    }
    impl Transport for CapturingTransport {
        fn post(&self, _url: &str, body: &[u8], _ct: &str) -> ShipOutcome {
            self.bodies.lock().push(body.to_vec());
            ShipOutcome::Accepted
        }
    }

    fn unframe_seg(body: &[u8]) -> Vec<u8> {
        let raw = zstd::decode_all(body).unwrap();
        let len = u32::from_be_bytes(raw[..4].try_into().unwrap()) as usize;
        raw[4..4 + len].to_vec()
    }

    /// R07A at-rest encryption must stay at rest: central recomputes the
    /// merkle leaves from newline-delimited PLAINTEXT, so an `AGSEG\x02`
    /// segment shipped as-is is rejected 422 (merkle) and quarantined —
    /// observed live: every segment from a KEK-provisioned endpoint lost.
    #[test]
    fn encrypted_segment_is_shipped_as_plaintext() {
        use super::super::cipher::{is_v2_segment, AesGcmCipher, SegmentCipher};
        let td = TempDir::new().unwrap();
        let seg_dir = td.path().join("seg");
        std::fs::create_dir_all(&seg_dir).unwrap();
        let cipher: Arc<dyn SegmentCipher> = Arc::new(AesGcmCipher::new([7u8; 32]));
        let key = SigningKey::load_or_generate(&td.path().join("k")).unwrap();
        let mut w = SegmentWriter::open_with_cipher(&seg_dir, Some(cipher.clone())).unwrap();
        w.append(&AuditEvent::new(
            "t",
            "d",
            EventKind::ShieldState {
                tier: "2".into(),
                attached: true,
                detail: None,
            },
        ))
        .unwrap();
        let (m, p) = w.finalize(&key).unwrap().unwrap();
        let on_disk = std::fs::read(p.with_extension("seg")).unwrap();
        assert!(
            is_v2_segment(&on_disk),
            "precondition: segment encrypted at rest"
        );

        let t = Arc::new(CapturingTransport::default());
        let cfg = ShipperConfig {
            central_url: "http://mock".into(),
            quarantine_dir: td.path().join("quar"),
            cipher: Some(cipher),
            ..Default::default()
        };
        let h = spawn(t.clone(), cfg).unwrap();
        assert!(h.enqueue(m, p.clone()));
        for _ in 0..40 {
            if !t.bodies.lock().is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        drop(h.tx);
        let bodies = t.bodies.lock();
        assert_eq!(bodies.len(), 1, "segment must be shipped");
        let seg = unframe_seg(&bodies[0]);
        assert!(
            !is_v2_segment(&seg),
            "wire body must not carry the at-rest wrapper"
        );
        assert!(seg.starts_with(b"{"), "wire body must be plaintext NDJSON");
        assert_eq!(seg.iter().filter(|&&b| b == b'\n').count(), 1, "one record");
    }

    /// Without a cipher an encrypted segment cannot be shipped — it must be
    /// quarantined (not looped on, not silently posted as ciphertext).
    #[test]
    fn encrypted_segment_without_cipher_is_quarantined() {
        use super::super::cipher::{AesGcmCipher, SegmentCipher};
        let td = TempDir::new().unwrap();
        let seg_dir = td.path().join("seg");
        std::fs::create_dir_all(&seg_dir).unwrap();
        let cipher: Arc<dyn SegmentCipher> = Arc::new(AesGcmCipher::new([9u8; 32]));
        let key = SigningKey::load_or_generate(&td.path().join("k")).unwrap();
        let mut w = SegmentWriter::open_with_cipher(&seg_dir, Some(cipher)).unwrap();
        w.append(&AuditEvent::new(
            "t",
            "d",
            EventKind::ShieldState {
                tier: "2".into(),
                attached: true,
                detail: None,
            },
        ))
        .unwrap();
        let (m, p) = w.finalize(&key).unwrap().unwrap();
        let t = Arc::new(CapturingTransport::default());
        let quar = td.path().join("quar");
        let cfg = ShipperConfig {
            central_url: "http://mock".into(),
            quarantine_dir: quar.clone(),
            cipher: None,
            ..Default::default()
        };
        let h = spawn(t.clone(), cfg).unwrap();
        assert!(h.enqueue(m, p.clone()));
        for _ in 0..40 {
            if !p.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        drop(h.tx);
        assert!(
            t.bodies.lock().is_empty(),
            "ciphertext must never be posted"
        );
        assert!(
            quar.join(p.file_name().unwrap()).exists(),
            "segment quarantined"
        );
    }

    #[test]
    fn ship_accepted_deletes_segment() {
        let td = TempDir::new().unwrap();
        let seg_dir = td.path().join("seg");
        std::fs::create_dir_all(&seg_dir).unwrap();
        let (m, p) = make_segment(&seg_dir);
        assert!(p.exists());
        let t = MockTransport::with(vec![ShipOutcome::Accepted]);
        let cfg = ShipperConfig {
            central_url: "http://mock".into(),
            quarantine_dir: td.path().join("quar"),
            ..Default::default()
        };
        let h = spawn(t.clone(), cfg).unwrap();
        assert!(h.enqueue(m, p.clone()));
        drop(h.tx.clone());
        // Give the shipper time to process then disconnect.
        thread::sleep(Duration::from_millis(300));
        drop(h.tx);
        // Wait for deletion.
        for _ in 0..20 {
            if !p.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert!(!p.exists(), "sig file should be deleted after 2xx ack");
    }

    #[test]
    fn ship_chain_broken_pauses_no_quarantine() {
        // A 422 prev_root response must NOT pop the segment, must NOT
        // quarantine it, must keep it at the head of the pending queue so
        // operator-driven recovery can drain it once central is reset.
        let td = TempDir::new().unwrap();
        let seg_dir = td.path().join("seg");
        std::fs::create_dir_all(&seg_dir).unwrap();
        let (m, p) = make_segment(&seg_dir);
        // Three ChainBroken outcomes in a row, then Accepted to verify the
        // segment is still there to be shipped after operator intervention.
        let t = MockTransport::with(vec![
            ShipOutcome::ChainBroken,
            ShipOutcome::ChainBroken,
            ShipOutcome::ChainBroken,
            ShipOutcome::Accepted,
        ]);
        let quar = td.path().join("quar");
        let cfg = ShipperConfig {
            central_url: "http://mock".into(),
            quarantine_dir: quar.clone(),
            // Tighten backoff so the test wall-clock stays reasonable.
            backoff_base: Duration::from_millis(10),
            backoff_max: Duration::from_millis(50),
            // Chain-paused sleep has its own cap; pin it small here too
            // so the wall-clock stays reasonable for this test.
            chain_pause_max: Duration::from_millis(50),
            ..Default::default()
        };
        let h = spawn(t.clone(), cfg).unwrap();
        assert!(h.enqueue(m, p.clone()));

        // Wait until either the segment is deleted (Accepted ran) OR we run
        // out of patience.
        for _ in 0..40 {
            if !p.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        drop(h.tx);

        // Quarantine dir must be empty: ChainBroken does NOT quarantine.
        if quar.exists() {
            let count = std::fs::read_dir(&quar).map(|d| d.count()).unwrap_or(0);
            assert_eq!(count, 0, "ChainBroken must not quarantine");
        }
        // Final Accepted should have deleted the segment.
        assert!(
            !p.exists(),
            "segment should have been delivered after central recovered"
        );
        // Transport was called at least 4 times (3 ChainBroken + 1 Accepted).
        assert!(
            t.calls.load(Ordering::SeqCst) >= 4,
            "shipper should have retried through the pause"
        );
    }

    #[test]
    fn ship_permanent_quarantines() {
        let td = TempDir::new().unwrap();
        let seg_dir = td.path().join("seg");
        std::fs::create_dir_all(&seg_dir).unwrap();
        let (m, p) = make_segment(&seg_dir);
        let t = MockTransport::with(vec![ShipOutcome::Permanent]);
        let quar = td.path().join("quar");
        let cfg = ShipperConfig {
            central_url: "http://mock".into(),
            quarantine_dir: quar.clone(),
            ..Default::default()
        };
        let h = spawn(t, cfg).unwrap();
        assert!(h.enqueue(m, p.clone()));
        thread::sleep(Duration::from_millis(300));
        drop(h.tx);
        for _ in 0..20 {
            if !p.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert!(!p.exists(), "segment moved out of seg dir");
        let quar_sig = quar.join(p.file_name().unwrap());
        assert!(quar_sig.exists(), "segment landed in quarantine");
    }

    #[test]
    fn kick_wakes_chain_paused_shipper_within_500ms() {
        // A kick during a chain-paused sleep must wake the shipper well
        // before the natural chain-paused delay would elapse. The shipper
        // would otherwise sleep up to `chain_pause_max` on each pause attempt.
        let td = TempDir::new().unwrap();
        let seg_dir = td.path().join("seg");
        std::fs::create_dir_all(&seg_dir).unwrap();
        let (m, p) = make_segment(&seg_dir);
        let t = MockTransport::with(vec![ShipOutcome::ChainBroken, ShipOutcome::Accepted]);
        let cfg = ShipperConfig {
            central_url: "http://mock".into(),
            quarantine_dir: td.path().join("quar"),
            // Intentionally large: without the kick, the second ship attempt
            // would not fire for 30 seconds.
            chain_pause_max: Duration::from_secs(30),
            backoff_base: Duration::from_secs(10),
            ..Default::default()
        };
        let h = spawn(t.clone(), cfg).unwrap();
        assert!(h.enqueue(m, p.clone()));

        // Wait for the first attempt (which will return ChainBroken and put
        // the shipper into a chain-paused sleep).
        let mut waited = Duration::ZERO;
        let step = Duration::from_millis(10);
        while t.calls.load(Ordering::SeqCst) < 1 && waited < Duration::from_secs(2) {
            thread::sleep(step);
            waited += step;
        }
        assert!(
            t.calls.load(Ordering::SeqCst) >= 1,
            "first attempt should have run"
        );

        // Kick; second attempt should follow promptly.
        let start = Instant::now();
        h.kick();
        let mut waited = Duration::ZERO;
        while t.calls.load(Ordering::SeqCst) < 2 && waited < Duration::from_millis(1500) {
            thread::sleep(step);
            waited += step;
        }
        let elapsed = start.elapsed();
        drop(h.tx);

        assert!(
            t.calls.load(Ordering::SeqCst) >= 2,
            "kick should have triggered a second ship attempt"
        );
        assert!(
            elapsed < Duration::from_millis(500),
            "kick did not wake shipper within 500ms (took {:?})",
            elapsed
        );
    }

    #[test]
    fn chain_pause_uses_chain_pause_max_not_backoff_max() {
        // ChainBroken backoff must be capped by `chain_pause_max`, NOT
        // `backoff_max`. Set backoff_max = 60s (the historical value) and
        // chain_pause_max = 50ms; verify a second attempt fires within a
        // bound that is impossible if backoff_max were the cap.
        let td = TempDir::new().unwrap();
        let seg_dir = td.path().join("seg");
        std::fs::create_dir_all(&seg_dir).unwrap();
        let (m, p) = make_segment(&seg_dir);
        let t = MockTransport::with(vec![ShipOutcome::ChainBroken, ShipOutcome::ChainBroken]);
        let cfg = ShipperConfig {
            central_url: "http://mock".into(),
            quarantine_dir: td.path().join("quar"),
            // Large base; if the cap were backoff_max we'd sleep 500ms on
            // attempt #1. With chain_pause_max = 50ms the cap pins it.
            backoff_base: Duration::from_millis(500),
            backoff_max: Duration::from_secs(60),
            chain_pause_max: Duration::from_millis(50),
            ..Default::default()
        };
        let h = spawn(t.clone(), cfg).unwrap();
        assert!(h.enqueue(m, p.clone()));

        // Both attempts should land within ~300ms wall-clock. An
        // implementation capped by backoff_max would take >=500ms between
        // the two attempts.
        let start = Instant::now();
        let mut waited = Duration::ZERO;
        let step = Duration::from_millis(10);
        while t.calls.load(Ordering::SeqCst) < 2 && waited < Duration::from_millis(400) {
            thread::sleep(step);
            waited += step;
        }
        let elapsed = start.elapsed();
        drop(h.tx);

        assert!(
            t.calls.load(Ordering::SeqCst) >= 2,
            "two ChainBroken attempts should have fired (calls={})",
            t.calls.load(Ordering::SeqCst)
        );
        assert!(
            elapsed < Duration::from_millis(400),
            "chain-paused backoff must be capped by chain_pause_max=50ms, \
             not backoff_max=60s (elapsed={:?})",
            elapsed
        );
    }

    #[test]
    fn backoff_growth() {
        let b = Duration::from_secs(1);
        assert_eq!(
            backoff(b, Duration::from_secs(60), 1),
            Duration::from_secs(1)
        );
        assert_eq!(
            backoff(b, Duration::from_secs(60), 2),
            Duration::from_secs(2)
        );
        assert_eq!(
            backoff(b, Duration::from_secs(60), 3),
            Duration::from_secs(4)
        );
        assert_eq!(
            backoff(b, Duration::from_secs(60), 10),
            Duration::from_secs(60)
        );
    }

    #[test]
    fn disk_cap_evicts_oldest() {
        let td = TempDir::new().unwrap();
        let seg_dir = td.path().join("seg");
        std::fs::create_dir_all(&seg_dir).unwrap();
        let (m1, p1) = make_segment(&seg_dir);
        let (m2, p2) = make_segment(&seg_dir);
        let mut q: VecDeque<_> = VecDeque::from(vec![(m1, p1.clone()), (m2, p2.clone())]);
        let sz = segment_size(&p1) + segment_size(&p2);
        // cap to just under both sizes combined so the oldest gets evicted.
        enforce_disk_cap(&mut q, sz - 1);
        assert_eq!(q.len(), 1);
        assert!(!p1.exists());
        assert!(p2.exists());
    }

    #[test]
    fn auto_quarantines_after_threshold_attempts_on_same_head() {
        // After `chain_self_heal_after` consecutive ChainBroken outcomes
        // on the same head segment, the shipper quarantines it (directory
        // move, not delete) and advances the queue.
        let td = TempDir::new().unwrap();
        let seg_dir = td.path().join("seg");
        std::fs::create_dir_all(&seg_dir).unwrap();
        let (m, p) = make_segment(&seg_dir);
        let quar = td.path().join("quar");
        // Plenty of ChainBroken outcomes — the test only needs the first
        // `threshold` to fire; the rest exhaust into Transient defaults but
        // do not affect the assertion (there's no head left to fail on).
        let t = MockTransport::with(vec![ShipOutcome::ChainBroken; 30]);
        let cfg = ShipperConfig {
            central_url: "http://mock".into(),
            quarantine_dir: quar.clone(),
            backoff_base: Duration::from_millis(1),
            chain_pause_max: Duration::from_millis(10),
            chain_self_heal_after: Some(5),
            ..Default::default()
        };
        let h = spawn(t.clone(), cfg).unwrap();
        assert!(h.enqueue(m, p.clone()));

        // Wait until quarantine file appears.
        let sig_name = p.file_name().unwrap().to_owned();
        let quar_sig = quar.join(&sig_name);
        let mut waited = Duration::ZERO;
        let step = Duration::from_millis(20);
        while !quar_sig.exists() && waited < Duration::from_secs(3) {
            thread::sleep(step);
            waited += step;
        }
        drop(h.tx);

        assert!(
            quar_sig.exists(),
            "head segment should have been quarantined after threshold ChainBroken attempts"
        );
        assert!(
            !p.exists(),
            "original .sig should have been moved out of seg dir"
        );
        // Threshold is 5, so transport.calls must be at least 5 by the time
        // quarantine fires.
        assert!(
            t.calls.load(Ordering::SeqCst) >= 5,
            "shipper should have made at least 5 attempts before auto-heal (got {})",
            t.calls.load(Ordering::SeqCst)
        );
    }

    #[test]
    fn counter_resets_when_head_advances() {
        // The per-head counter must reset when the head changes via
        // auto-quarantine. With threshold=3 and 6 ChainBroken outcomes
        // queued, BOTH segments should land in quarantine — the second one
        // would not if the counter were cumulative across heads.
        let td = TempDir::new().unwrap();
        let seg_dir = td.path().join("seg");
        std::fs::create_dir_all(&seg_dir).unwrap();
        let (m1, p1) = make_segment(&seg_dir);
        let (m2, p2) = make_segment(&seg_dir);
        assert_ne!(m1.seq, m2.seq, "segments must have distinct seq numbers");
        let quar = td.path().join("quar");
        // 6 ChainBroken — 3 for each segment.
        let t = MockTransport::with(vec![ShipOutcome::ChainBroken; 6]);
        let cfg = ShipperConfig {
            central_url: "http://mock".into(),
            quarantine_dir: quar.clone(),
            backoff_base: Duration::from_millis(1),
            chain_pause_max: Duration::from_millis(10),
            chain_self_heal_after: Some(3),
            ..Default::default()
        };
        let h = spawn(t.clone(), cfg).unwrap();
        assert!(h.enqueue(m1, p1.clone()));
        assert!(h.enqueue(m2, p2.clone()));

        let sig1 = quar.join(p1.file_name().unwrap());
        let sig2 = quar.join(p2.file_name().unwrap());
        let mut waited = Duration::ZERO;
        let step = Duration::from_millis(20);
        while !(sig1.exists() && sig2.exists()) && waited < Duration::from_secs(3) {
            thread::sleep(step);
            waited += step;
        }
        drop(h.tx);

        assert!(
            sig1.exists(),
            "first segment should have been quarantined (per-head counter)"
        );
        assert!(
            sig2.exists(),
            "second segment should also have been quarantined — counter must \
             reset when head advances, otherwise threshold=3 would have already \
             tripped by the time seg2 is the head"
        );
        // 3 attempts per head = 6 total.
        assert!(
            t.calls.load(Ordering::SeqCst) >= 6,
            "expected at least 6 attempts (3 per head), got {}",
            t.calls.load(Ordering::SeqCst)
        );
    }

    #[test]
    fn auto_heal_disabled_when_none() {
        // `chain_self_heal_after = None` restores the retry-forever behavior:
        // ChainBroken retries forever, head is never quarantined.
        let td = TempDir::new().unwrap();
        let seg_dir = td.path().join("seg");
        std::fs::create_dir_all(&seg_dir).unwrap();
        let (m, p) = make_segment(&seg_dir);
        let quar = td.path().join("quar");
        // Many ChainBroken outcomes — far more than the default threshold of
        // 20. With `chain_self_heal_after = None` the shipper must NOT
        // quarantine.
        let t = MockTransport::with(vec![ShipOutcome::ChainBroken; 50]);
        let cfg = ShipperConfig {
            central_url: "http://mock".into(),
            quarantine_dir: quar.clone(),
            backoff_base: Duration::from_millis(1),
            chain_pause_max: Duration::from_millis(5),
            chain_self_heal_after: None,
            ..Default::default()
        };
        let h = spawn(t.clone(), cfg).unwrap();
        assert!(h.enqueue(m, p.clone()));

        // Wait until the shipper has made many attempts.
        let mut waited = Duration::ZERO;
        let step = Duration::from_millis(20);
        while t.calls.load(Ordering::SeqCst) < 30 && waited < Duration::from_secs(3) {
            thread::sleep(step);
            waited += step;
        }
        drop(h.tx);

        assert!(
            t.calls.load(Ordering::SeqCst) >= 30,
            "shipper should have retried many times (got {})",
            t.calls.load(Ordering::SeqCst)
        );
        // Quarantine must NOT exist (or, if it does, must not contain our seg).
        let quar_sig = quar.join(p.file_name().unwrap());
        assert!(
            !quar_sig.exists(),
            "auto-heal=None must NOT quarantine the head segment"
        );
        assert!(
            p.exists(),
            "head segment must remain on disk when auto-heal is disabled"
        );
    }
}
