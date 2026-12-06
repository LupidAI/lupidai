//! R22 — buffered audit shipper for the LLM reverse-proxy plane.
//!
//! The proxy plane ([`crate::proxy`]) emits audit events (tool-call
//! observed / decision / arg-redaction, plus explicit `llm_call` / `llm_end`)
//! while filtering proxied LLM responses. Those events are shipped to the
//! central API's `POST /api/v1/audit/ingest/batch` endpoint on the SDK-plane
//! `X-API-Key` auth path (the PDP's HMAC operator credential is rejected at
//! ingest — see `crates/agentum-api/src/routes/audit_ingest.rs` auth fork).
//!
//! ## Shape
//!
//! A single background task owns the HTTP client and drains an `mpsc`
//! channel, batching events on a short interval (or a max-batch trigger)
//! and POSTing them. The channel is **bounded** and **drop-oldest on
//! overflow**: an LLM-heavy agent must never block the proxy hot path on a
//! slow/unreachable central.
//!
//! ## eP2a — durable disk-spill + DLQ (survive a central outage)
//!
//! Ship outcomes are classified ([`ShipOutcome`]): a 2xx is `Shipped`, a
//! network error / 5xx / 429 is `Retryable` (central transiently down), and a
//! 4xx is `Terminal` (auth/validation reject — retrying won't help). On a
//! `Retryable` batch the drain task **spills** the events to a durable
//! on-disk directory (atomic `*.tmp` → time-sortable `rename`) instead of
//! dropping them, so masked prompts/responses/decisions survive a central
//! outage. Each tick — and once on startup — the task drains the spill dir
//! OLDEST-FIRST back to central; on success it deletes the file. The spill is
//! **bounded** (`PDP_AUDIT_SPILL_MAX_BYTES` / `PDP_AUDIT_SPILL_MAX_FILES`,
//! drop-oldest when exceeded) so it can never fill the host disk. All spill
//! I/O stays in the drain task off the hot path; if the spill dir can't be
//! created the shipper falls back to the legacy drop-on-failure behaviour.
//!
//! When `AGENTUM_AUDIT_API_KEY` is unset the shipper is disabled: callers
//! still build events but [`AuditShipper::send`] is a no-op and a one-time
//! warning is logged at construction.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

/// Maximum number of buffered events before the channel drops the oldest.
const CHANNEL_CAPACITY: usize = 1024;

/// Flush when this many events have accumulated, even before the timer fires.
const MAX_BATCH: usize = 64;

/// Flush cadence — the longest an event waits before being shipped.
const FLUSH_INTERVAL: Duration = Duration::from_millis(500);

/// Default total byte cap for the spill directory (64 MiB). Override via
/// `PDP_AUDIT_SPILL_MAX_BYTES`. The cap is enforced drop-oldest before each
/// spill write so the spill can never fill the host disk.
const DEFAULT_SPILL_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Default cap on the number of spill files. Override via
/// `PDP_AUDIT_SPILL_MAX_FILES`. Enforced drop-oldest alongside the byte cap.
const DEFAULT_SPILL_MAX_FILES: usize = 1000;

/// Suffix for committed spill files (time-sortable name keeps oldest-first
/// lexicographic ordering).
const SPILL_EXT: &str = "json";

/// Shared, hot-swappable audit `X-API-Key`. `ArcSwapOption` so the drain task
/// reads an owned `Option<Arc<String>>` snapshot (`load_full()`) — never a guard
/// held across `.await` — and `swap_key` is the single lock-free mutation point.
/// `None` = disabled (no key configured yet); a snapshot-read `None` makes `ship`
/// treat the batch as `AuthRetryable` (spill, don't drop) so events survive until
/// a refresh installs a key.
type SharedAuditKey = std::sync::Arc<arc_swap::ArcSwapOption<String>>;

/// How a single ship attempt resolved — drives spill vs drop in `drain_loop`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShipOutcome {
    /// 2xx — central accepted the batch.
    Shipped,
    /// Network error / timeout, HTTP 5xx, or 429 — central is transiently
    /// unreachable; the batch should be spilled and retried later.
    Retryable,
    /// Auth failure (401/403) OR no key currently installed — the in-hand audit
    /// key was revoked-and-superseded (central re-mints on any re-enroll/refresh)
    /// or is not yet present. The batch SPILLS like `Retryable` (never dropped)
    /// AND signals the drain loop to attempt a credential refresh so the swapped
    /// key clears the 401. (P1b — audit-plane credential self-heal.)
    AuthRetryable,
    /// HTTP 4xx other than 401/403 (e.g. 400/404/413/422 — genuine client /
    /// validation reject) — retrying will not help; drop + warn.
    Terminal,
}

/// Resolved spill configuration threaded into the drain task. `dir` is created
/// (`create_dir_all`) before construction; if creation fails the whole config
/// is `None` and the drain task falls back to drop-on-failure.
#[derive(Debug, Clone)]
struct SpillConfig {
    dir: PathBuf,
    max_bytes: u64,
    max_files: usize,
}

/// One audit event destined for central's batch-ingest endpoint.
///
/// Field set mirrors the subset of
/// `crates/agentum-api/src/routes/audit_ingest.rs::AuditIngestRequest` that
/// the proxy plane populates. `#[serde(skip_serializing_if = "Option::is_none")]`
/// keeps absent fields off the wire so older central versions deserialise
/// cleanly. `dimensions` depends on R23 — included now, harmless until
/// central accepts it (the field is ignored by `#[serde(default)]`-shaped
/// deserialisers that don't know it).
///
/// `Deserialize` is derived for eP2a: the durable disk-spill round-trips a
/// `Vec<AuditEventPayload>` through JSON on disk, so every `skip_serializing_if`
/// `Option` field also carries `#[serde(default)]` to deserialise cleanly when
/// it was skipped on the wire.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEventPayload {
    pub session_id: String,
    pub event_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<serde_json::Value>,
    /// RFC3339 timestamp stamped at event creation (not flush time) so
    /// per-event ordering survives the buffered shipper.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ts: Option<String>,
    /// Required on the `X-API-Key` ingest path.
    pub agent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_hash: Option<String>,
    /// PE-6: hex `content_hash()` of the loaded `EnforcementBundle` that
    /// governed this decision. Unlike the Cedar-text-only `policy_hash`, this
    /// moves on every non-Cedar push (grant / capability / posture), so an
    /// audit row records which FULL-bundle generation was in force — not just
    /// the Cedar text. `None` on emitters that don't have the loaded bundle in
    /// scope (MITM sub-events, spawned-task rows). Skipped on the wire when
    /// absent so older central versions deserialise cleanly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_hash: Option<String>,
    /// `"inproc"` — ADR-0014 canonical plane id (`DECISION_SOURCE_PDP`).
    pub decision_source: String,
    /// R23 forward-compat: per-request identity dimensions. Harmless on
    /// central versions that don't yet read it.
    ///
    /// SCHEMA-DIM-PII-R22: on the R22 plane these are the Stage-A-MASKED
    /// dimension values (`identity.masked_dimensions`) — declared
    /// `pii: hash`/`tokenize` dims carry `h:`/`t:` tokens and `drop` dims are
    /// omitted — so raw PII dimensions are never stored on the zero-code plane.
    /// Central ingest does NOT re-mask (`audit_ingest.rs` contract); R22 is the
    /// agent-side masking boundary.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty", default)]
    pub dimensions: std::collections::BTreeMap<String, String>,
    /// SCHEMA-DIM-PII-R22: fingerprint (`SHA-256(secret)[:16]` hex) of the PII
    /// secret active when R22 masked this event's dimensions, stamped only when
    /// at least one dimension was masked. Maps to the central ingest top-level
    /// `pii_key_id` wire field (`audit_ingest.rs`), the same one the SDK sends.
    /// Skipped when absent so older central versions deserialise cleanly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pii_key_id: Option<String>,
    /// End-user identifier. Populated from `X-Agentum-User-Id` header (first
    /// priority) or the request body's top-level `user` field (TB2 fallback).
    /// Skipped when absent — wire-safe with older central versions that don't
    /// yet have the `agent_user_id`/`user_id` column.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    /// US-3b (R1b) — the RAW (unmasked) value of the schema-declared `display`
    /// dimension (the bundle's `display_dimension`), lifted BEFORE
    /// `apply_dimension_masking` runs, so a human-readable name survives the
    /// per-tenant PII pipeline that hashes/drops it. In-flight to central ONLY:
    /// R22 never logs or persists it plaintext engine-side. Central encrypts it
    /// under its own reversible cipher and fills `agent_users.encrypted_display_name`
    /// fill-once. `None` when no `display_dimension` is declared (backward-compat).
    /// Skipped on the wire when absent so older central versions deserialise
    /// cleanly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name_plain: Option<String>,
    /// eP0b — the PII-masked REQUEST prompt messages captured by R22 on the
    /// already-buffered request body (via
    /// `agentum_mitm_core::body_filter::redact_request_messages`). Present
    /// only on the `llm_call` event and only when capture is enabled; central
    /// ingest persists these as a dedicated `llm_prompt_observed` audit row
    /// (R22 prompt parity with the SDK `/sdk/observe-prompt` path). Content is
    /// already redacted + 8 KB-capped — central does NOT re-mask. Skipped when
    /// absent so older central versions deserialise cleanly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub messages: Option<Vec<ShippedRedactedMessage>>,
    /// eP0b — correlation id for the masked prompt, when R22 can supply one
    /// (mirrors the SDK `request_id` on `/sdk/observe-prompt`). Lets the
    /// `llm_prompt_observed` row join back to the `llm_call` / `llm_end`
    /// events for the same request. Skipped when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_request_id: Option<String>,
    /// eP1a — per-request governed-turn correlation id (UUID v4) minted once at
    /// the top of the R22 proxy handler. Shipped on both `llm_end` emits so the
    /// turn's audit rows (`llm_call` / `llm_prompt_observed` / `llm_end`) join
    /// by a single id. Pure correlation — no PII, no behavior gating. Skipped
    /// when absent so older central versions deserialise cleanly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<String>,
    /// eP1b — wall-clock latency of the governed turn in milliseconds, measured
    /// from the top of the R22 proxy handler to the `llm_end` emit. Present only
    /// on the two `llm_end` events (the non-streaming and the streaming path);
    /// `None` on every other event. Ungated, no PII — a pure timing primitive.
    /// Skipped when absent so older central versions deserialise cleanly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    /// eP1f — prompt (input) token count for the governed turn, parsed from the
    /// upstream non-streaming `usage` block by the R22 proxy. Rides the gated
    /// `llm_turn_observed` carrier only; `None` on every other event. Skipped
    /// when absent so older central versions deserialise cleanly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_tokens: Option<u64>,
    /// eP1f — completion (output) token count for the governed turn, parsed from
    /// the upstream non-streaming `usage` block by the R22 proxy. Same carrier +
    /// absence rules as `prompt_tokens`. Skipped when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completion_tokens: Option<u64>,
    /// eP1f — best-effort estimated USD cost of the governed turn (OQ-4, NOT
    /// billing-grade), computed by the R22 proxy from token counts against the
    /// `agentum_llm_filter::pricing` table. `f64` — Float32 would round money.
    /// `None` when token counts or the `(provider, model)` price are unavailable
    /// or streaming (OQ-3 deferred). Skipped when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_usd: Option<f64>,
}

/// eP0b — wire shape for one PII-masked request-prompt message shipped by
/// R22. Mirrors `agentum_mitm_core::audit_endpoint::RedactedMessage` (the
/// shape `body_filter::redact_request_messages` returns) but is declared
/// here so the audit-shipper wire contract is self-contained and so the
/// proxy never has to take a direct `agentum-audit` dependency (the
/// endpoint audit crate stays out of the lean PDP dep graph; the
/// `RedactedMessage` type is reachable only via the `agentum-mitm-core`
/// re-export). Content is already redacted + capped by the producer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShippedRedactedMessage {
    pub role: String,
    pub message_index: u32,
    /// Already DLP-redacted + 8 KB-capped at the producer.
    pub content: String,
    pub original_size_bytes: u32,
    pub truncated: bool,
    pub pii_kinds: Vec<String>,
}

impl From<agentum_mitm_core::audit_endpoint::RedactedMessage> for ShippedRedactedMessage {
    fn from(m: agentum_mitm_core::audit_endpoint::RedactedMessage) -> Self {
        Self {
            role: m.role,
            message_index: m.message_index,
            content: m.content,
            original_size_bytes: m.original_size_bytes,
            truncated: m.truncated,
            pii_kinds: m.pii_kinds,
        }
    }
}

/// Wire shape for `POST /api/v1/audit/ingest/batch`
/// (`crates/agentum-api/src/routes/audit_ingest.rs::BatchIngestPayload`).
#[derive(Debug, Serialize)]
struct BatchBody<'a> {
    events: &'a [AuditEventPayload],
}

/// Handle the proxy holds to enqueue audit events. Cloning is cheap
/// (`mpsc::Sender` + `Arc`). A disabled shipper carries `tx = None`.
#[derive(Clone)]
pub struct AuditShipper {
    tx: Option<mpsc::Sender<AuditEventPayload>>,
    /// One-time "buffer full" warning de-dup so a sustained overflow doesn't
    /// flood the log.
    warned_full: Arc<AtomicBool>,
    /// P1b — the hot-swappable `X-API-Key` shared with the drain task. Both
    /// planes (AppState + ProxyState) hold clones of this one shipper, so a
    /// single [`AuditShipper::swap_key`] is visible everywhere. `None` on a
    /// disabled shipper.
    key: Option<SharedAuditKey>,
}

/// P1b — everything the drain loop needs to self-heal the audit credential on a
/// persistent 401/403: the refresh client, central URL, and the ONE shared
/// [`SharedEngineCreds`](crate::engine_creds::SharedEngineCreds) store (P1c)
/// that owns the persist target and is shared with the SSE subscriber.
/// Rotations go through `creds.apply_rotation(...)`, which persists the rotated
/// `refresh_token`/`audit_api_key` under the store lock while PRESERVING the
/// SSE-written `last_event_id` (no lost update). Inert when the store carries
/// no `refresh_token` — `refresh()` returns `NoRefreshToken` pre-network — so
/// env-only deployments behave exactly as today.
pub struct EngineRefreshCtx {
    pub client: reqwest::Client,
    pub gateway_url: String,
    pub creds: crate::engine_creds::SharedEngineCreds,
}

impl AuditShipper {
    /// Build a shipper. When `api_key` is `None`/empty the shipper is
    /// disabled (`send` is a no-op) and a one-time warning is logged.
    ///
    /// On enable, spawns the background drain task and returns the handle.
    /// `ingest_url` is the fully-qualified batch endpoint
    /// (`{gateway_url}/api/v1/audit/ingest/batch`).
    ///
    /// `data_dir` is an optional hint (the PDP `policy_cache_dir`) used when
    /// resolving the durable spill directory; see [`resolve_spill_config`].
    pub fn new(ingest_url: String, api_key: Option<String>, data_dir: Option<&str>) -> Self {
        Self::build(ingest_url, api_key, data_dir, None)
    }

    /// P1b — build a shipper whose drain loop can self-heal the audit credential
    /// on a persistent 401/403 by calling `refresh()` and hot-swapping the key.
    /// Identical to [`AuditShipper::new`] except it threads an
    /// [`EngineRefreshCtx`] into the drain task. Inert (behaves like `new`) when
    /// the ctx carries no `refresh_token`.
    pub fn with_refresh(
        ingest_url: String,
        api_key: Option<String>,
        data_dir: Option<&str>,
        refresh_ctx: EngineRefreshCtx,
    ) -> Self {
        Self::build(ingest_url, api_key, data_dir, Some(refresh_ctx))
    }

    fn build(
        ingest_url: String,
        api_key: Option<String>,
        data_dir: Option<&str>,
        refresh_ctx: Option<EngineRefreshCtx>,
    ) -> Self {
        let api_key = api_key.filter(|k| !k.is_empty());
        let Some(api_key) = api_key else {
            tracing::warn!(
                "R22 proxy plane: AGENTUM_AUDIT_API_KEY unset — audit shipper disabled; \
                 proxied LLM decisions will NOT be shipped to central"
            );
            return Self {
                tx: None,
                warned_full: Arc::new(AtomicBool::new(false)),
                key: None,
            };
        };

        // P1b — the shared, hot-swappable key. Seed it from the resolved
        // startup key; the drain loop mutates it via `swap_key` after a refresh.
        let key: SharedAuditKey = Arc::new(arc_swap::ArcSwapOption::from(Some(Arc::new(api_key))));

        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        // eP2a — resolve the durable spill dir once at construction. A
        // creation failure disables spill (logged once) and the drain task
        // falls back to drop-on-failure — never blocks, never panics.
        let spill = resolve_spill_config(data_dir);
        // The HTTP client is built once and owned by the drain task. A
        // build failure (TLS init, etc.) disables shipping rather than
        // crashing the PDP.
        match reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
        {
            Ok(client) => {
                tokio::spawn(drain_loop(
                    rx,
                    client,
                    ingest_url,
                    Arc::clone(&key),
                    spill,
                    refresh_ctx,
                ));
                Self {
                    tx: Some(tx),
                    warned_full: Arc::new(AtomicBool::new(false)),
                    key: Some(key),
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "R22 proxy plane: audit HTTP client build failed — shipper disabled");
                Self {
                    tx: None,
                    warned_full: Arc::new(AtomicBool::new(false)),
                    key: None,
                }
            }
        }
    }

    /// P1b — the SINGLE audit-key mutation point. Installs `new_key` lock-free;
    /// every clone of this shipper (both planes) presents it on the next ship.
    /// A no-op on a disabled shipper.
    pub fn swap_key(&self, new_key: String) {
        if let Some(key) = &self.key {
            key.store(Some(Arc::new(new_key)));
        }
    }

    /// Test-only constructor that wires the shipper to an in-process channel
    /// instead of spawning the HTTP drain task. Callers inspect the returned
    /// receiver to assert on the exact `AuditEventPayload` the `emit_*` hooks
    /// enqueue (R29).
    #[cfg(test)]
    pub(crate) fn with_capture() -> (Self, mpsc::Receiver<AuditEventPayload>) {
        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        (
            Self {
                tx: Some(tx),
                warned_full: Arc::new(AtomicBool::new(false)),
                key: None,
            },
            rx,
        )
    }

    /// Enqueue an event. Non-blocking. On a full channel the event being
    /// enqueued is dropped (best-effort audit; the proxy hot path must never
    /// stall).
    ///
    /// NOTE (G7): this is drop-NEWEST, not drop-oldest. tokio `mpsc` has no
    /// sender-side peek-and-evict, so the producer cannot cheaply drop the
    /// oldest queued event. True drop-oldest requires replacing the channel
    /// with a ring-buffer queue (`Arc<Mutex<VecDeque>>` + `Notify`) — that is
    /// the shipper rework (P1), not a hot-path quick win. The docstring
    /// previously claimed drop-oldest; corrected here to match reality.
    pub fn send(&self, event: AuditEventPayload) {
        let Some(tx) = &self.tx else {
            return;
        };
        match tx.try_send(event) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(ev)) => {
                // Channel full: `mpsc` has no sender-side peek-and-evict and a
                // blocking send would stall the proxy hot path, so we drop the
                // event being enqueued (drop-NEWEST, best-effort). A true
                // drop-oldest ring buffer is deferred to the shipper rework.
                if !self.warned_full.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        event_type = %ev.event_type,
                        "R22 proxy plane: audit buffer full — dropping events (logged once)"
                    );
                }
                metrics::counter!("agentum_pdp_proxy_audit_dropped_total").increment(1);
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                tracing::debug!("R22 proxy plane: audit shipper channel closed — drain task gone");
            }
        }
    }
}

/// P1b — how long to wait after a refresh attempt before trying another, so a
/// persistently-failing refresh can't spin. The cooldown gates all refresh
/// calls (success or error).
const REFRESH_COOLDOWN: Duration = Duration::from_secs(30);

/// P1b — number of consecutive `AuthRetryable` outcomes before the drain loop
/// attempts a credential refresh. ≥2 avoids reacting to a single transient
/// 401 racing a concurrent central rotation.
const AUTH_FAILURES_BEFORE_REFRESH: u32 = 2;

/// Background task: batch events off the channel and POST them.
async fn drain_loop(
    mut rx: mpsc::Receiver<AuditEventPayload>,
    client: reqwest::Client,
    ingest_url: String,
    key: SharedAuditKey,
    spill: Option<SpillConfig>,
    refresh_ctx: Option<EngineRefreshCtx>,
) {
    let mut buf: Vec<AuditEventPayload> = Vec::with_capacity(MAX_BATCH);
    let mut ticker = tokio::time::interval(FLUSH_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    // P1b — self-heal bookkeeping. Count consecutive auth failures; only
    // refresh at the threshold and only once per cooldown window.
    let mut consecutive_auth_failures: u32 = 0;
    let mut last_refresh: Option<std::time::Instant> = None;

    // eP2a — startup recovery: drain whatever the previous PDP process spilled
    // before serving live traffic, so spilled telemetry survives a restart.
    if let Some(cfg) = spill.as_ref() {
        let outcome = recover_spill(&client, &ingest_url, &key, cfg).await;
        handle_auth_signal(
            outcome,
            &key,
            &refresh_ctx,
            &mut consecutive_auth_failures,
            &mut last_refresh,
        )
        .await;
    }

    loop {
        tokio::select! {
            maybe_ev = rx.recv() => {
                match maybe_ev {
                    Some(ev) => {
                        buf.push(ev);
                        if buf.len() >= MAX_BATCH {
                            let outcome = ship_or_spill(&client, &ingest_url, &key, &buf, spill.as_ref()).await;
                            buf.clear();
                            handle_auth_signal(outcome, &key, &refresh_ctx, &mut consecutive_auth_failures, &mut last_refresh).await;
                        }
                    }
                    None => {
                        // Senders dropped — flush remaining and exit.
                        if !buf.is_empty() {
                            let _ = ship_or_spill(&client, &ingest_url, &key, &buf, spill.as_ref()).await;
                        }
                        break;
                    }
                }
            }
            _ = ticker.tick() => {
                if !buf.is_empty() {
                    let outcome = ship_or_spill(&client, &ingest_url, &key, &buf, spill.as_ref()).await;
                    buf.clear();
                    handle_auth_signal(outcome, &key, &refresh_ctx, &mut consecutive_auth_failures, &mut last_refresh).await;
                }
                // eP2a — after the in-memory buffer, try to drain the spill
                // dir back to central (oldest-first). Stops early if central
                // is still down so we don't hammer it.
                if let Some(cfg) = spill.as_ref() {
                    let outcome = recover_spill(&client, &ingest_url, &key, cfg).await;
                    handle_auth_signal(outcome, &key, &refresh_ctx, &mut consecutive_auth_failures, &mut last_refresh).await;
                }
            }
        }
    }
}

/// P1b — react to an `AuthRetryable` signal from the most recent ship/recover.
/// On `true` (an auth failure occurred): bump the consecutive counter and, at
/// the threshold + past the cooldown, attempt a credential refresh. On `false`
/// (no auth failure this round): reset the counter — a single recovery clears
/// the streak. No-op when there is no refresh ctx (env-only / no refresh_token).
async fn handle_auth_signal(
    auth_failed: bool,
    key: &SharedAuditKey,
    refresh_ctx: &Option<EngineRefreshCtx>,
    consecutive_auth_failures: &mut u32,
    last_refresh: &mut Option<std::time::Instant>,
) {
    if !auth_failed {
        *consecutive_auth_failures = 0;
        return;
    }
    *consecutive_auth_failures = consecutive_auth_failures.saturating_add(1);

    if *consecutive_auth_failures < AUTH_FAILURES_BEFORE_REFRESH {
        return;
    }
    let cooldown_ok = last_refresh
        .map(|t| t.elapsed() >= REFRESH_COOLDOWN)
        .unwrap_or(true);
    if !cooldown_ok {
        return;
    }
    let Some(ctx) = refresh_ctx.as_ref() else {
        // No refresh capability (env-only) — nothing to heal; the cooldown
        // gate above still throttles repeated no-op passes indirectly via the
        // unchanged counter. Reset last_refresh so we don't recompute forever.
        return;
    };

    *last_refresh = Some(std::time::Instant::now());
    try_refresh_and_swap(ctx, key, consecutive_auth_failures).await;
}

/// P1b — call `refresh()` and, on success, PERSIST the rotated credentials to
/// disk FIRST (refresh revokes the presented token before minting the new one —
/// a crash after the network call must not lose the new token) THEN hot-swap the
/// new audit key. On any error (incl. `NoRefreshToken`) log + return; the
/// cooldown gates the next attempt so this never spins.
async fn try_refresh_and_swap(
    ctx: &EngineRefreshCtx,
    key: &SharedAuditKey,
    consecutive_auth_failures: &mut u32,
) {
    // Snapshot the shared store to read the refresh_token to present. The
    // guard is released before the `.await` (snapshot returns an owned clone).
    let refresh_token = match ctx.creds.snapshot().refresh_token {
        Some(t) if !t.is_empty() => t,
        _ => {
            tracing::debug!(
                "R22 proxy plane: audit 401 but no refresh_token in store — cannot self-heal (env-only); will keep spilling"
            );
            return;
        }
    };

    match crate::engine_creds::refresh(&ctx.client, &ctx.gateway_url, &refresh_token).await {
        Ok(resp) => {
            // PERSIST FIRST — the old refresh_token is already revoked central-
            // side; a crash before persist would strand us with a dead token.
            // `apply_rotation` mutates + persists under the store lock while
            // PRESERVING the SSE-written `last_event_id` (no lost update), and
            // completes BEFORE `swap_key` below (persist-before-swap ordering).
            let new_audit_key = resp.audit_api_key.clone();
            if let Err(e) = ctx
                .creds
                .apply_rotation(resp.refresh_token.clone(), resp.audit_api_key.clone())
            {
                tracing::warn!(
                    error = %e,
                    "R22 proxy plane: refreshed audit credentials but failed to persist config.enc — new token held in memory only"
                );
            }
            match new_audit_key {
                Some(new_audit_key) if !new_audit_key.is_empty() => {
                    key.store(Some(Arc::new(new_audit_key)));
                    *consecutive_auth_failures = 0;
                    tracing::info!(
                        "R22 proxy plane: audit credential self-healed via refresh — new key hot-swapped"
                    );
                }
                _ => {
                    // Refresh succeeded but carried no audit key — nothing to
                    // swap. Reset the counter anyway so we honor the cooldown
                    // before the next attempt rather than immediately retrying.
                    *consecutive_auth_failures = 0;
                    tracing::warn!(
                        "R22 proxy plane: audit refresh returned no audit_api_key — keeping current key, will keep spilling"
                    );
                }
            }
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                "R22 proxy plane: audit credential refresh failed — will keep spilling (cooldown-gated retry)"
            );
        }
    }
}

/// Ship a batch; spill it to disk on any retryable outcome (transient OR auth)
/// when spill is enabled, otherwise fall back to the legacy drop-on-failure
/// behaviour. Returns `true` when the outcome was an AUTH failure (so the drain
/// loop can drive self-heal); `false` otherwise.
async fn ship_or_spill(
    client: &reqwest::Client,
    url: &str,
    key: &SharedAuditKey,
    events: &[AuditEventPayload],
    spill: Option<&SpillConfig>,
) -> bool {
    match ship(client, url, key, events).await {
        ShipOutcome::Shipped => false,
        ShipOutcome::Terminal => {
            // 4xx — already warned in `ship`. Drop (retry won't help).
            false
        }
        ShipOutcome::Retryable => {
            spill_or_drop(events, spill).await;
            false
        }
        ShipOutcome::AuthRetryable => {
            // Spill exactly like Retryable (no audit loss) AND signal the auth
            // failure so the drain loop can refresh the credential.
            spill_or_drop(events, spill).await;
            true
        }
    }
}

/// Spill a batch when spill is enabled, else best-effort drop (the cause was
/// already warn-logged in `ship`).
async fn spill_or_drop(events: &[AuditEventPayload], spill: Option<&SpillConfig>) {
    match spill {
        Some(cfg) => spill_batch(cfg, events).await,
        None => {
            // Spill disabled (dir creation failed / no data dir) — legacy
            // best-effort drop. `ship` already warn-logged the cause.
        }
    }
}

/// eP2b — gzip-compress a serialized batch body for the audit up-channel.
///
/// Returns `Some(compressed)` on success and `None` on any compression error,
/// in which case the caller ships the uncompressed bytes (never drops the
/// batch). Synchronous compression is acceptable: the JSON is small (≤
/// [`MAX_BATCH`] events), already fully buffered in memory, and this runs in
/// the off-hot-path drain task.
fn gzip_body(raw: &[u8]) -> Option<Vec<u8>> {
    use std::io::Write;
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    if let Err(e) = enc.write_all(raw) {
        tracing::debug!(error = %e, "R22 proxy plane: gzip write failed — sending uncompressed");
        return None;
    }
    match enc.finish() {
        Ok(compressed) => Some(compressed),
        Err(e) => {
            tracing::debug!(error = %e, "R22 proxy plane: gzip finish failed — sending uncompressed");
            None
        }
    }
}

/// POST one batch and classify the outcome. Does NOT mutate the spill — the
/// caller decides what to do with a [`ShipOutcome`].
async fn ship(
    client: &reqwest::Client,
    url: &str,
    key: &SharedAuditKey,
    events: &[AuditEventPayload],
) -> ShipOutcome {
    // P1b — take an OWNED snapshot of the current key (NOT a guard). `load_full`
    // returns `Option<Arc<String>>` that we hold across the `.await` freely —
    // the arc-swap rule (no guard across await) is satisfied because this is a
    // cloned `Arc`, not a `Guard`.
    let key = key.load_full();
    let Some(key) = key else {
        // No key installed yet — treat like an auth failure so the batch spills
        // (never dropped) and the drain loop attempts a refresh to install one.
        tracing::warn!(
            count = events.len(),
            "R22 proxy plane: audit ingest has no API key yet — batch will be spilled pending credential refresh"
        );
        return ShipOutcome::AuthRetryable;
    };
    let api_key = key.as_str();
    // Freshness headers mirror the SDK (`sdk/typescript/src/audit/freshness.ts`):
    // a fresh UUIDv4 nonce + a unix-seconds timestamp per batch. The central
    // freshness gate parses `x-agentum-timestamp` as UNIX SECONDS
    // (`audit_ingest.rs::check_freshness_headers`), so we emit seconds even
    // though the SDK historically sent `Date.now()` millis — code is the
    // contract and central rejects out-of-window seconds.
    let nonce = uuid::Uuid::new_v4().to_string();
    let ts = chrono::Utc::now().timestamp().to_string();

    // Serialize to bytes first so we can (try to) gzip the request body.
    // reqwest's `gzip` feature only decompresses RESPONSES — outbound request
    // compression must be done manually (eP2b).
    let raw = match serde_json::to_vec(&BatchBody { events }) {
        Ok(bytes) => bytes,
        Err(e) => {
            // Unrecoverable: a serialization failure won't fix itself on retry
            // and the events can't be spilled with the pre-serialize data.
            // Treat as Terminal (matches the 4xx-drop semantics).
            tracing::warn!(
                error = %e,
                count = events.len(),
                "R22 proxy plane: audit batch serialization failed — batch dropped"
            );
            return ShipOutcome::Terminal;
        }
    };

    // eP2b — try to gzip the body. On ANY compression error fall back to the
    // uncompressed bytes (no Content-Encoding header) so the batch is never
    // dropped just because compression failed.
    let (body, content_encoding) = match gzip_body(&raw) {
        Some(gz) => (gz, Some("gzip")),
        None => {
            metrics::counter!("agentum_pdp_proxy_audit_gzip_fallback_total").increment(1);
            (raw, None)
        }
    };

    let mut req = client
        .post(url)
        .header("x-api-key", api_key)
        .header("x-agentum-nonce", nonce)
        .header("x-agentum-timestamp", ts)
        .header("content-type", "application/json")
        .body(body);
    if let Some(enc) = content_encoding {
        req = req.header("content-encoding", enc);
    }
    let resp = req.send().await;

    match resp {
        Ok(r) if r.status().is_success() => {
            metrics::counter!("agentum_pdp_proxy_audit_shipped_total")
                .increment(events.len() as u64);
            ShipOutcome::Shipped
        }
        Ok(r) => {
            let status = r.status();
            // Classify the failure (G2 + P1b self-heal):
            //   5xx / 429            → transient load/outage → Retryable.
            //   401 / 403            → auth failure: the in-hand audit key was
            //                          revoked-and-superseded (central re-mints
            //                          on any re-enroll/refresh) or a rotated
            //                          central drifted the credential window.
            //                          AuthRetryable — the batch SPILLS (never
            //                          dropped) AND signals the drain loop to
            //                          refresh() + hot-swap the key, which
            //                          clears the 401. Treating auth failures as
            //                          terminal was the #1 audit-loss fault (a
            //                          central recreate silently deleted ALL R22
            //                          audit).
            //   other 4xx (400/404/  → genuine client errors; retrying just
            //   413/422/…)             spills forever, so they stay Terminal.
            let auth_failure = status == reqwest::StatusCode::UNAUTHORIZED
                || status == reqwest::StatusCode::FORBIDDEN;
            let retryable =
                status.is_server_error() || status == reqwest::StatusCode::TOO_MANY_REQUESTS;
            let detail = r.text().await.unwrap_or_default();
            if auth_failure {
                tracing::warn!(
                    %status,
                    detail = %detail,
                    count = events.len(),
                    "R22 proxy plane: audit ingest auth failure — batch will be spilled + credential refresh attempted"
                );
                ShipOutcome::AuthRetryable
            } else if retryable {
                tracing::warn!(
                    %status,
                    detail = %detail,
                    count = events.len(),
                    "R22 proxy plane: audit ingest transient failure — batch will be spilled"
                );
                ShipOutcome::Retryable
            } else {
                tracing::warn!(
                    %status,
                    detail = %detail,
                    count = events.len(),
                    "R22 proxy plane: audit ingest rejected (4xx) — batch dropped"
                );
                ShipOutcome::Terminal
            }
        }
        Err(e) => {
            // Network error / timeout — central unreachable, retry later.
            tracing::warn!(
                error = %e,
                count = events.len(),
                "R22 proxy plane: audit ingest POST failed — batch will be spilled"
            );
            ShipOutcome::Retryable
        }
    }
}

/// Resolve the durable spill configuration, creating the directory.
///
/// Dir precedence: `PDP_AUDIT_SPILL_DIR` env → `<data_dir>/audit-spill` (when
/// `data_dir` is a non-empty, already-writable directory) → a per-user temp
/// dir (`std::env::temp_dir()/agentum-pdp-audit-spill`). `/var/lib/agentum/...`
/// is NOT hardcoded — it is not writable on macOS/dev.
///
/// Returns `None` (spill disabled) when the resolved dir can't be created.
/// Caps come from `PDP_AUDIT_SPILL_MAX_BYTES` / `PDP_AUDIT_SPILL_MAX_FILES`
/// (defaults [`DEFAULT_SPILL_MAX_BYTES`] / [`DEFAULT_SPILL_MAX_FILES`]).
fn resolve_spill_config(data_dir: Option<&str>) -> Option<SpillConfig> {
    let dir = match std::env::var("PDP_AUDIT_SPILL_DIR") {
        Ok(d) if !d.trim().is_empty() => PathBuf::from(d.trim()),
        _ => match data_dir.map(str::trim).filter(|d| !d.is_empty()) {
            // Only derive from the data dir when it already exists and is a
            // directory — mirrors the bundle-cache write, which fails on
            // unwritable defaults like /var/lib/agentum on macOS.
            Some(d) if Path::new(d).is_dir() => Path::new(d).join("audit-spill"),
            _ => std::env::temp_dir().join("agentum-pdp-audit-spill"),
        },
    };

    if let Err(e) = std::fs::create_dir_all(&dir) {
        tracing::warn!(
            error = %e,
            path = %dir.display(),
            "R22 proxy plane: audit spill dir unavailable — durable spill DISABLED (falling back to drop-on-failure)"
        );
        return None;
    }

    let max_bytes = std::env::var("PDP_AUDIT_SPILL_MAX_BYTES")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(DEFAULT_SPILL_MAX_BYTES);
    let max_files = std::env::var("PDP_AUDIT_SPILL_MAX_FILES")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(DEFAULT_SPILL_MAX_FILES);

    tracing::info!(
        path = %dir.display(),
        max_bytes,
        max_files,
        "R22 proxy plane: durable audit spill enabled"
    );
    Some(SpillConfig {
        dir,
        max_bytes,
        max_files,
    })
}

/// List committed spill files (oldest-first by the time-sortable filename).
/// `*.tmp` files (in-flight writes) are skipped. Errors are logged + treated
/// as an empty dir.
async fn list_spill_files(cfg: &SpillConfig) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = Vec::new();
    let mut rd = match tokio::fs::read_dir(&cfg.dir).await {
        Ok(rd) => rd,
        Err(e) => {
            tracing::warn!(error = %e, path = %cfg.dir.display(), "R22 proxy plane: cannot read audit spill dir");
            return files;
        }
    };
    loop {
        match rd.next_entry().await {
            Ok(Some(entry)) => {
                let p = entry.path();
                if p.extension().and_then(|e| e.to_str()) == Some(SPILL_EXT) {
                    files.push(p);
                }
            }
            Ok(None) => break,
            Err(e) => {
                tracing::warn!(error = %e, "R22 proxy plane: error iterating audit spill dir");
                break;
            }
        }
    }
    // Time-sortable filenames → lexicographic sort yields oldest-first.
    files.sort();
    files
}

/// Atomically persist a `Retryable` batch to the spill dir, enforcing the
/// byte/file cap (drop-oldest) first. A single batch larger than the byte cap
/// is dropped (warned), never spilled.
async fn spill_batch(cfg: &SpillConfig, events: &[AuditEventPayload]) {
    let json = match serde_json::to_vec(events) {
        Ok(j) => j,
        Err(e) => {
            tracing::warn!(error = %e, "R22 proxy plane: failed to serialise audit batch for spill — dropped");
            return;
        }
    };

    // A single batch larger than the whole cap can never fit — drop it.
    if json.len() as u64 > cfg.max_bytes {
        tracing::warn!(
            batch_bytes = json.len(),
            cap_bytes = cfg.max_bytes,
            count = events.len(),
            "R22 proxy plane: audit batch exceeds spill cap — dropped (not spilled)"
        );
        metrics::counter!("agentum_pdp_proxy_audit_spill_dropped_total")
            .increment(events.len() as u64);
        return;
    }

    enforce_spill_cap(cfg, json.len() as u64).await;

    // Atomic write: <unix_millis>-<nonce8>.json via a .tmp + rename so a
    // committed file is always a complete batch and names sort oldest-first.
    let now_millis = chrono::Utc::now().timestamp_millis();
    let nonce: u32 = rand::random();
    let stem = format!("{:013}-{:08x}", now_millis.max(0), nonce);
    let final_path = cfg.dir.join(format!("{stem}.{SPILL_EXT}"));
    let tmp_path = cfg.dir.join(format!("{stem}.tmp"));

    if let Err(e) = tokio::fs::write(&tmp_path, &json).await {
        tracing::warn!(error = %e, path = %tmp_path.display(), "R22 proxy plane: audit spill write failed — batch dropped");
        return;
    }
    if let Err(e) = tokio::fs::rename(&tmp_path, &final_path).await {
        tracing::warn!(error = %e, path = %final_path.display(), "R22 proxy plane: audit spill rename failed — batch dropped");
        // Best-effort cleanup of the orphaned tmp.
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return;
    }
    metrics::counter!("agentum_pdp_proxy_audit_spilled_total").increment(events.len() as u64);
    tracing::debug!(path = %final_path.display(), count = events.len(), "R22 proxy plane: audit batch spilled to disk");
}

/// Delete the oldest spill files until adding `incoming_bytes` would fit under
/// both the byte and file caps. Increments the dropped metric per evicted file.
async fn enforce_spill_cap(cfg: &SpillConfig, incoming_bytes: u64) {
    let mut files = list_spill_files(cfg).await;

    // Current total bytes.
    let mut total: u64 = 0;
    for f in &files {
        if let Ok(meta) = tokio::fs::metadata(f).await {
            total = total.saturating_add(meta.len());
        }
    }

    let mut warned = false;
    // Drop oldest while the incoming write would breach either cap. The new
    // file will add one to the count, so the file cap leaves room for it.
    while (!files.is_empty())
        && (total.saturating_add(incoming_bytes) > cfg.max_bytes || files.len() + 1 > cfg.max_files)
    {
        let oldest = files.remove(0);
        let sz = tokio::fs::metadata(&oldest)
            .await
            .map(|m| m.len())
            .unwrap_or(0);
        match tokio::fs::remove_file(&oldest).await {
            Ok(()) => {
                total = total.saturating_sub(sz);
                metrics::counter!("agentum_pdp_proxy_audit_spill_dropped_total").increment(1);
                if !warned {
                    warned = true;
                    tracing::warn!(
                        path = %oldest.display(),
                        cap_bytes = cfg.max_bytes,
                        cap_files = cfg.max_files,
                        "R22 proxy plane: audit spill cap exceeded — dropping oldest spill file(s) (logged once)"
                    );
                }
            }
            Err(e) => {
                // Couldn't remove (race / perms) — stop to avoid a busy loop.
                tracing::warn!(error = %e, path = %oldest.display(), "R22 proxy plane: failed to evict oldest spill file");
                break;
            }
        }
    }
}

/// Drain the spill dir back to central, OLDEST-FIRST. On `Shipped` the file is
/// deleted; on `Retryable`/`AuthRetryable` we STOP this round (central still
/// down / creds stale, preserving oldest-first ordering); on `Terminal` the file
/// is deleted (warned — it will never succeed).
///
/// Returns `true` when the stopping outcome was an AUTH failure, so the drain
/// loop can drive credential self-heal before the next drain attempt.
async fn recover_spill(
    client: &reqwest::Client,
    url: &str,
    key: &SharedAuditKey,
    cfg: &SpillConfig,
) -> bool {
    let files = list_spill_files(cfg).await;
    for path in files {
        let bytes = match tokio::fs::read(&path).await {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(error = %e, path = %path.display(), "R22 proxy plane: cannot read spill file — skipping");
                continue;
            }
        };
        let events: Vec<AuditEventPayload> = match serde_json::from_slice(&bytes) {
            Ok(ev) => ev,
            Err(e) => {
                // Corrupt / unparseable → it will never ship; delete + warn.
                tracing::warn!(error = %e, path = %path.display(), "R22 proxy plane: corrupt spill file — deleting");
                let _ = tokio::fs::remove_file(&path).await;
                continue;
            }
        };

        match ship(client, url, key, &events).await {
            ShipOutcome::Shipped => {
                if let Err(e) = tokio::fs::remove_file(&path).await {
                    tracing::warn!(error = %e, path = %path.display(), "R22 proxy plane: shipped spill batch but failed to delete file");
                } else {
                    metrics::counter!("agentum_pdp_proxy_audit_spill_recovered_total")
                        .increment(events.len() as u64);
                }
            }
            ShipOutcome::Retryable => {
                // Central still down — leave this + remaining files for the
                // next tick (preserves oldest-first ordering).
                return false;
            }
            ShipOutcome::AuthRetryable => {
                // Creds stale — leave files for the next tick and signal the
                // drain loop to refresh the credential before retrying.
                return true;
            }
            ShipOutcome::Terminal => {
                tracing::warn!(path = %path.display(), count = events.len(), "R22 proxy plane: spilled batch rejected (4xx) — deleting (unrecoverable)");
                let _ = tokio::fs::remove_file(&path).await;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_shipper_send_is_noop() {
        let shipper = AuditShipper::new(
            "http://localhost/api/v1/audit/ingest/batch".into(),
            None,
            None,
        );
        // No panic, no task — just a silent drop.
        shipper.send(AuditEventPayload {
            session_id: "s".into(),
            event_type: "llm_call".into(),
            outcome: None,
            tool: None,
            resource: None,
            detail: None,
            ts: None,
            agent_id: "a".into(),
            policy_hash: None,
            bundle_hash: None,
            decision_source: "inproc".into(),
            dimensions: Default::default(),
            pii_key_id: None,
            user_id: None,
            display_name_plain: None,
            messages: None,
            prompt_request_id: None,
            turn_id: None,
            latency_ms: None,
            prompt_tokens: None,
            completion_tokens: None,
            cost_usd: None,
        });
    }

    #[test]
    fn empty_api_key_disables_shipper() {
        let shipper = AuditShipper::new(
            "http://localhost/api/v1/audit/ingest/batch".into(),
            Some(String::new()),
            None,
        );
        assert!(shipper.tx.is_none());
    }

    #[test]
    fn batch_body_serializes_events_key() {
        let events = vec![AuditEventPayload {
            session_id: "sess".into(),
            event_type: "llm_tool_call_blocked".into(),
            outcome: Some("blocked".into()),
            tool: Some("bash".into()),
            resource: None,
            detail: Some(serde_json::json!({"gate": "cedar"})),
            ts: Some("2026-06-10T00:00:00Z".into()),
            agent_id: "agent-1".into(),
            policy_hash: Some("abc".into()),
            bundle_hash: None,
            decision_source: "inproc".into(),
            dimensions: Default::default(),
            pii_key_id: None,
            user_id: None,
            display_name_plain: None,
            messages: None,
            prompt_request_id: None,
            turn_id: None,
            latency_ms: None,
            prompt_tokens: None,
            completion_tokens: None,
            cost_usd: None,
        }];
        let body = BatchBody { events: &events };
        let json = serde_json::to_value(&body).unwrap();
        assert!(json.get("events").and_then(|e| e.as_array()).is_some());
        let ev = &json["events"][0];
        assert_eq!(ev["decision_source"], "inproc");
        assert_eq!(ev["agent_id"], "agent-1");
        // None fields skipped:
        assert!(ev.get("resource").is_none());
        // empty dimensions skipped:
        assert!(ev.get("dimensions").is_none());
        // user_id: None → absent from wire (skip_serializing_if):
        assert!(ev.get("user_id").is_none());
        // eP0b — masked messages absent when None:
        assert!(ev.get("messages").is_none());
        assert!(ev.get("prompt_request_id").is_none());
        // PE-6 — bundle_hash: None → absent from wire (skip_serializing_if):
        assert!(ev.get("bundle_hash").is_none());
    }

    /// PE-6 — a populated `bundle_hash` rides the wire (and round-trips through
    /// the durable-spill `Deserialize`).
    #[test]
    fn bundle_hash_serializes_when_present_and_round_trips() {
        let event = AuditEventPayload {
            session_id: "sess".into(),
            event_type: "llm_tool_call_blocked".into(),
            outcome: Some("blocked".into()),
            tool: Some("bash".into()),
            resource: None,
            detail: None,
            ts: None,
            agent_id: "agent-1".into(),
            policy_hash: Some("cedartext".into()),
            bundle_hash: Some("deadbeef".into()),
            decision_source: "proxy".into(),
            dimensions: Default::default(),
            pii_key_id: None,
            user_id: None,
            display_name_plain: None,
            messages: None,
            prompt_request_id: None,
            turn_id: None,
            latency_ms: None,
            prompt_tokens: None,
            completion_tokens: None,
            cost_usd: None,
        };
        let json = serde_json::to_value(&event).unwrap();
        assert_eq!(json["bundle_hash"], "deadbeef");
        // Cedar-text hash stays independent of the full-bundle hash.
        assert_eq!(json["policy_hash"], "cedartext");
        // Durable-spill round-trip (JSON on disk) preserves it.
        let round: AuditEventPayload = serde_json::from_value(json).unwrap();
        assert_eq!(round.bundle_hash.as_deref(), Some("deadbeef"));
    }

    #[test]
    fn masked_messages_serialize_when_present() {
        let events = vec![AuditEventPayload {
            session_id: "sess".into(),
            event_type: "llm_call".into(),
            outcome: Some("ok".into()),
            tool: Some("chat.completion".into()),
            resource: Some("gpt-4".into()),
            detail: None,
            ts: None,
            agent_id: "agent-1".into(),
            policy_hash: None,
            bundle_hash: None,
            decision_source: "inproc".into(),
            dimensions: Default::default(),
            pii_key_id: None,
            user_id: None,
            display_name_plain: None,
            messages: Some(vec![ShippedRedactedMessage {
                role: "user".into(),
                message_index: 0,
                content: "email [REDACTED:email]".into(),
                original_size_bytes: 22,
                truncated: false,
                pii_kinds: vec!["email".into()],
            }]),
            prompt_request_id: Some("req-1".into()),
            turn_id: None,
            latency_ms: None,
            prompt_tokens: None,
            completion_tokens: None,
            cost_usd: None,
        }];
        let json = serde_json::to_value(BatchBody { events: &events }).unwrap();
        let ev = &json["events"][0];
        assert_eq!(ev["messages"][0]["role"], "user");
        assert_eq!(ev["messages"][0]["content"], "email [REDACTED:email]");
        assert_eq!(ev["messages"][0]["pii_kinds"][0], "email");
        assert_eq!(ev["prompt_request_id"], "req-1");
    }

    // ── eP2b — gzip the audit up-channel ─────────────────────────────────

    #[test]
    fn gzip_body_round_trips_to_original_json() {
        use std::io::Read;
        let events = vec![AuditEventPayload {
            session_id: "sess".into(),
            event_type: "llm_call".into(),
            outcome: Some("ok".into()),
            tool: None,
            resource: None,
            detail: Some(serde_json::json!({"k": "v"})),
            ts: None,
            agent_id: "agent-1".into(),
            policy_hash: None,
            bundle_hash: None,
            decision_source: "proxy".into(),
            dimensions: Default::default(),
            pii_key_id: None,
            user_id: None,
            display_name_plain: None,
            messages: None,
            prompt_request_id: None,
            turn_id: None,
            latency_ms: None,
            prompt_tokens: None,
            completion_tokens: None,
            cost_usd: None,
        }];
        let raw = serde_json::to_vec(&BatchBody { events: &events }).unwrap();
        let gz = gzip_body(&raw).expect("compression should succeed");
        // Gzip magic header (0x1f 0x8b) — proves it is a real gzip stream.
        assert_eq!(&gz[0..2], &[0x1f, 0x8b]);

        // Decode and confirm byte-for-byte equality with the original JSON.
        let mut dec = flate2::read::GzDecoder::new(&gz[..]);
        let mut out = Vec::new();
        dec.read_to_end(&mut out).unwrap();
        assert_eq!(out, raw);

        // And the decoded JSON still carries the wire shape.
        let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(json["events"][0]["decision_source"], "proxy");
    }

    // ── eP2a — durable disk-spill + DLQ ──────────────────────────────────

    /// Minimal valid event for spill round-trip / recovery tests.
    fn sample_event(session: &str) -> AuditEventPayload {
        AuditEventPayload {
            session_id: session.into(),
            event_type: "llm_call".into(),
            outcome: None,
            tool: None,
            resource: None,
            detail: None,
            ts: None,
            agent_id: "agent-1".into(),
            policy_hash: None,
            bundle_hash: None,
            decision_source: "proxy".into(),
            dimensions: Default::default(),
            pii_key_id: None,
            user_id: None,
            display_name_plain: None,
            messages: None,
            prompt_request_id: None,
            turn_id: None,
            latency_ms: None,
            prompt_tokens: None,
            completion_tokens: None,
            cost_usd: None,
        }
    }

    fn test_cfg(dir: PathBuf, max_bytes: u64, max_files: usize) -> SpillConfig {
        SpillConfig {
            dir,
            max_bytes,
            max_files,
        }
    }

    /// A `SharedAuditKey` holding a fixed key — for the `ship`/`recover_spill`
    /// tests that assert wire behaviour with a static credential.
    fn test_key(k: &str) -> SharedAuditKey {
        Arc::new(arc_swap::ArcSwapOption::from(Some(Arc::new(k.to_string()))))
    }

    #[test]
    fn classify_outcomes_map_status_correctly() {
        // Status predicates `ship` uses (the full `ship` classification —
        // including the P1b 401/403 → AuthRetryable split — is exercised end to
        // end by `auth_failures_are_retryable_not_terminal`). 5xx / 429 →
        // Retryable; other 4xx → Terminal.
        let s4 = reqwest::StatusCode::BAD_REQUEST;
        assert!(!s4.is_server_error());
        assert_ne!(s4, reqwest::StatusCode::TOO_MANY_REQUESTS);

        // 401/403 are 4xx (not server errors) yet `ship` now treats them as
        // AuthRetryable — the dedicated predicates it splits out for P1b.
        let s401 = reqwest::StatusCode::UNAUTHORIZED;
        assert!(!s401.is_server_error());
        assert_eq!(s401, reqwest::StatusCode::UNAUTHORIZED);
        let s403 = reqwest::StatusCode::FORBIDDEN;
        assert_eq!(s403, reqwest::StatusCode::FORBIDDEN);

        let s500 = reqwest::StatusCode::INTERNAL_SERVER_ERROR;
        assert!(s500.is_server_error());

        let s503 = reqwest::StatusCode::SERVICE_UNAVAILABLE;
        assert!(s503.is_server_error());

        let s429 = reqwest::StatusCode::TOO_MANY_REQUESTS;
        assert!(!s429.is_server_error());
        assert_eq!(s429, reqwest::StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn retryable_spill_writes_a_file_with_the_batch() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = test_cfg(tmp.path().to_path_buf(), DEFAULT_SPILL_MAX_BYTES, 100);
        let batch = vec![sample_event("s1"), sample_event("s2")];

        spill_batch(&cfg, &batch).await;

        let files = list_spill_files(&cfg).await;
        assert_eq!(files.len(), 1, "exactly one spill file written");
        assert_eq!(
            files[0].extension().and_then(|e| e.to_str()),
            Some(SPILL_EXT)
        );
        // No .tmp left behind.
        let bytes = tokio::fs::read(&files[0]).await.unwrap();
        let round: Vec<AuditEventPayload> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(round.len(), 2);
        assert_eq!(round[0].session_id, "s1");
        assert_eq!(round[1].session_id, "s2");
    }

    #[tokio::test]
    async fn recovery_ships_and_deletes_oldest_first() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        // Pre-seed two spill files (oldest-first) directly.
        let tmp = tempfile::tempdir().unwrap();
        let cfg = test_cfg(tmp.path().to_path_buf(), DEFAULT_SPILL_MAX_BYTES, 100);
        spill_batch(&cfg, &[sample_event("old")]).await;
        // Ensure a distinct, later millis-prefix for the second file.
        tokio::time::sleep(Duration::from_millis(3)).await;
        spill_batch(&cfg, &[sample_event("new")]).await;
        assert_eq!(list_spill_files(&cfg).await.len(), 2);

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/audit/ingest/batch"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        let url = format!("{}/api/v1/audit/ingest/batch", server.uri());
        let client = reqwest::Client::new();

        recover_spill(&client, &url, &test_key("k"), &cfg).await;

        // Both shipped (200) → both deleted.
        assert!(
            list_spill_files(&cfg).await.is_empty(),
            "all spill files recovered + deleted"
        );
    }

    #[tokio::test]
    async fn recovery_stops_on_retryable_and_keeps_files() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let tmp = tempfile::tempdir().unwrap();
        let cfg = test_cfg(tmp.path().to_path_buf(), DEFAULT_SPILL_MAX_BYTES, 100);
        spill_batch(&cfg, &[sample_event("a")]).await;
        spill_batch(&cfg, &[sample_event("b")]).await;

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/audit/ingest/batch"))
            .respond_with(ResponseTemplate::new(503)) // central down
            .mount(&server)
            .await;
        let url = format!("{}/api/v1/audit/ingest/batch", server.uri());
        let client = reqwest::Client::new();

        recover_spill(&client, &url, &test_key("k"), &cfg).await;

        // 503 → Retryable → stop immediately, leave BOTH files for next tick.
        assert_eq!(list_spill_files(&cfg).await.len(), 2);
    }

    #[tokio::test]
    async fn cap_drops_oldest_when_file_count_exceeded() {
        let tmp = tempfile::tempdir().unwrap();
        // max_files = 2 → spilling a 3rd batch must evict the oldest first.
        let cfg = test_cfg(tmp.path().to_path_buf(), DEFAULT_SPILL_MAX_BYTES, 2);

        spill_batch(&cfg, &[sample_event("first")]).await;
        tokio::time::sleep(Duration::from_millis(2)).await;
        spill_batch(&cfg, &[sample_event("second")]).await;
        assert_eq!(list_spill_files(&cfg).await.len(), 2);

        tokio::time::sleep(Duration::from_millis(2)).await;
        spill_batch(&cfg, &[sample_event("third")]).await;

        let files = list_spill_files(&cfg).await;
        assert_eq!(files.len(), 2, "file cap held — oldest evicted");
        // The surviving files are the two newest: "second" and "third".
        let last = tokio::fs::read(files.last().unwrap()).await.unwrap();
        let round: Vec<AuditEventPayload> = serde_json::from_slice(&last).unwrap();
        assert_eq!(round[0].session_id, "third");
    }

    #[tokio::test]
    async fn cap_drops_oldest_when_byte_cap_exceeded() {
        let tmp = tempfile::tempdir().unwrap();
        // Tiny byte cap: one small batch fits, a second forces eviction of
        // the first (but each single batch is < cap, so it still spills).
        let one = serde_json::to_vec(&[sample_event("x")]).unwrap();
        let cap = (one.len() as u64) + 10; // room for ~1 file only
        let cfg = test_cfg(tmp.path().to_path_buf(), cap, 1000);

        spill_batch(&cfg, &[sample_event("x")]).await;
        tokio::time::sleep(Duration::from_millis(2)).await;
        spill_batch(&cfg, &[sample_event("y")]).await;

        let files = list_spill_files(&cfg).await;
        assert_eq!(files.len(), 1, "byte cap held — oldest evicted");
        let bytes = tokio::fs::read(&files[0]).await.unwrap();
        let round: Vec<AuditEventPayload> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(round[0].session_id, "y");
    }

    #[tokio::test]
    async fn oversized_single_batch_is_dropped_not_spilled() {
        let tmp = tempfile::tempdir().unwrap();
        // Cap smaller than even one serialised batch → drop, never spill.
        let cfg = test_cfg(tmp.path().to_path_buf(), 4, 1000);

        spill_batch(&cfg, &[sample_event("too-big")]).await;

        assert!(
            list_spill_files(&cfg).await.is_empty(),
            "oversized batch dropped, no spill file"
        );
    }

    #[tokio::test]
    async fn auth_failures_are_retryable_not_terminal() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        async fn outcome_for(status: u16) -> ShipOutcome {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/api/v1/audit/ingest/batch"))
                .respond_with(ResponseTemplate::new(status))
                .mount(&server)
                .await;
            let url = format!("{}/api/v1/audit/ingest/batch", server.uri());
            let client = reqwest::Client::new();
            ship(&client, &url, &test_key("k"), &[sample_event("g2")]).await
        }

        // G2 + P1b: a stale/rotated audit credential after a central recreate
        // returns 401/403 — the batch MUST NOT be dropped. It is now
        // `AuthRetryable`: spilled AND signalling the drain loop to refresh the
        // credential. This was the #1 live-rig audit-loss fault. Genuine client
        // errors (400) stay Terminal; 5xx stays Retryable as before.
        assert_eq!(outcome_for(401).await, ShipOutcome::AuthRetryable);
        assert_eq!(outcome_for(403).await, ShipOutcome::AuthRetryable);
        assert_eq!(outcome_for(400).await, ShipOutcome::Terminal);
        assert_eq!(outcome_for(503).await, ShipOutcome::Retryable);
    }

    /// P1b — `swap_key` changes the `x-api-key` header presented by the shared
    /// key on the NEXT ship, without rebuilding the shipper.
    #[tokio::test]
    async fn swap_key_changes_presented_x_api_key() {
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        // First request must carry the OLD key.
        Mock::given(method("POST"))
            .and(path("/api/v1/audit/ingest/batch"))
            .and(header("x-api-key", "old"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        // Second request must carry the NEW key.
        Mock::given(method("POST"))
            .and(path("/api/v1/audit/ingest/batch"))
            .and(header("x-api-key", "new"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        let url = format!("{}/api/v1/audit/ingest/batch", server.uri());
        let client = reqwest::Client::new();

        let key = test_key("old");
        assert_eq!(
            ship(&client, &url, &key, &[sample_event("a")]).await,
            ShipOutcome::Shipped
        );
        // Single mutation point.
        key.store(Some(Arc::new("new".to_string())));
        assert_eq!(
            ship(&client, &url, &key, &[sample_event("b")]).await,
            ShipOutcome::Shipped
        );
        // Both mocks' `.expect(1)` verify on drop.
    }

    /// P1b — a 401 must SPILL the batch (not drop it) and `ship_or_spill` must
    /// report an auth failure so the drain loop can self-heal.
    #[tokio::test]
    async fn auth_retryable_spills_not_drops() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let tmp = tempfile::tempdir().unwrap();
        let cfg = test_cfg(tmp.path().to_path_buf(), DEFAULT_SPILL_MAX_BYTES, 100);

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/audit/ingest/batch"))
            .respond_with(ResponseTemplate::new(401)) // revoked/superseded key
            .mount(&server)
            .await;
        let url = format!("{}/api/v1/audit/ingest/batch", server.uri());
        let client = reqwest::Client::new();

        let auth_failed = ship_or_spill(
            &client,
            &url,
            &test_key("stale"),
            &[sample_event("keep-me")],
            Some(&cfg),
        )
        .await;

        // Auth failure signalled AND the batch survived on disk (not dropped).
        assert!(
            auth_failed,
            "401 must signal an auth failure to the drain loop"
        );
        let files = list_spill_files(&cfg).await;
        assert_eq!(files.len(), 1, "the 401 batch was spilled, not dropped");
        let bytes = tokio::fs::read(&files[0]).await.unwrap();
        let round: Vec<AuditEventPayload> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(round[0].session_id, "keep-me");
    }

    /// P1b — with no key installed, `ship` returns `AuthRetryable` (spill +
    /// signal) rather than attempting a keyless POST.
    #[tokio::test]
    async fn missing_key_is_auth_retryable() {
        let client = reqwest::Client::new();
        let empty: SharedAuditKey = Arc::new(arc_swap::ArcSwapOption::from(None));
        let outcome = ship(
            &client,
            "http://127.0.0.1:1/api/v1/audit/ingest/batch",
            &empty,
            &[sample_event("no-key")],
        )
        .await;
        assert_eq!(outcome, ShipOutcome::AuthRetryable);
    }

    #[test]
    fn resolve_spill_config_uses_env_dir_and_caps() {
        // Note: env-var tests can race other tests touching the same vars;
        // these vars are unique to this fn so the risk is minimal.
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("explicit-spill");
        std::env::set_var("PDP_AUDIT_SPILL_DIR", &dir);
        std::env::set_var("PDP_AUDIT_SPILL_MAX_BYTES", "12345");
        std::env::set_var("PDP_AUDIT_SPILL_MAX_FILES", "7");

        let cfg = resolve_spill_config(None).expect("spill enabled");
        assert_eq!(cfg.dir, dir);
        assert_eq!(cfg.max_bytes, 12345);
        assert_eq!(cfg.max_files, 7);
        assert!(dir.is_dir(), "dir created");

        std::env::remove_var("PDP_AUDIT_SPILL_DIR");
        std::env::remove_var("PDP_AUDIT_SPILL_MAX_BYTES");
        std::env::remove_var("PDP_AUDIT_SPILL_MAX_FILES");
    }
}
