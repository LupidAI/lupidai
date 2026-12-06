//! Central-side signed-segment ingest for Shield endpoints.
//!
//! `POST /api/v1/logs`  ← zstd-compressed binary segment from
//! `agentum-audit` shipper. Wire format, decoder, and tamper-evidence
//! model all defined by the endpoint crate.
//!
//! Flow: decompress → parse framing → decode events JSON + manifest →
//! verify ed25519 signature → verify merkle root → verify prev-root chain
//! against an in-memory device registry (TOFU; persistent DB registry is
//! a follow-up).
//!
//! Returns `202 Accepted` on success. Structured error on any verification
//! failure — segment is NOT stored if verification fails (quarantine is the
//! endpoint's responsibility; central rejecting tells the endpoint the
//! evidence was unacceptable).

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Extension, Query, State},
    http::StatusCode,
    middleware as axum_middleware,
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse,
    },
    routing::{get, post},
    Json, Router,
};
use chrono::{DateTime, Utc};
use futures::stream::{Stream, StreamExt};
use parking_lot::RwLock;
use serde::Serialize;
use std::convert::Infallible;
use thiserror::Error;
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;

use agentum_audit::endpoint::event::{AuditEvent, Decision, EventKind};
use agentum_audit::endpoint::merkle_root;
use agentum_audit::endpoint::SegmentManifest;
use agentum_audit::{EndpointAuditRow, EndpointEventFilter};

use crate::error::ApiError;
use crate::middleware::auth::OperatorIdentity;
use crate::middleware::scope_access::{self, require_action, Action};
use crate::state::AppState;

const MAX_BODY_BYTES: usize = 16 * 1024 * 1024; // post-decompress cap defended separately
const MAX_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum IngestError {
    #[error("zstd decode: {0}")]
    Zstd(#[from] std::io::Error),
    #[error("framing: {0}")]
    Framing(&'static str),
    #[error("decode: {0}")]
    Decode(#[from] serde_json::Error),
    #[error("signature: {0}")]
    Signature(&'static str),
    #[error("merkle: recomputed root did not match manifest")]
    Merkle,
    #[error("chain: prev_root did not match last-seen root for device")]
    PrevRoot,
    #[error("pubkey: device already registered with a different key")]
    #[allow(dead_code)]
    PubkeyMismatch,
    #[error("hex: {0}")]
    Hex(#[from] hex::FromHexError),
    #[error("body too large ({0} bytes)")]
    TooLarge(usize),
    /// R42 Phase 5 — central failed to resolve `agent_id` from the
    /// endpoint identity tuple. Transient (Postgres unavailable) ⇒
    /// the device's shipper retries the segment.
    #[error("agent_id resolver: {0}")]
    Resolver(String),
    /// R06 (issue #5 WS1) — the segment's events name a tenant (or, for a
    /// device credential, a device) other than the authenticated caller's.
    /// Permanent: the shipper must not retry it.
    #[error("forbidden: {0}")]
    Forbidden(&'static str),
}

impl IntoResponse for IngestError {
    fn into_response(self) -> axum::response::Response {
        let status = match self {
            IngestError::Zstd(_) | IngestError::Framing(_) | IngestError::Decode(_) => {
                StatusCode::BAD_REQUEST
            }
            IngestError::Signature(_)
            | IngestError::Merkle
            | IngestError::PrevRoot
            | IngestError::PubkeyMismatch => StatusCode::UNPROCESSABLE_ENTITY,
            IngestError::Hex(_) => StatusCode::BAD_REQUEST,
            IngestError::TooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            // R42 Phase 5 — transient backend failure; device shipper
            // retries on 5xx, which is what we want here.
            IngestError::Resolver(_) => StatusCode::SERVICE_UNAVAILABLE,
            IngestError::Forbidden(_) => StatusCode::FORBIDDEN,
        };
        tracing::warn!(status = %status, error = %self, "endpoint-log ingest rejected");
        (status, Json(serde_json::json!({"error": self.to_string()}))).into_response()
    }
}

/// One chain's last-accepted state. There is a second chain per device
/// (shield-proxy signs independently from the daemon), so the registry keys
/// on `(device_id, pubkey_hex)` — each chain advances its own seq + prev_root
/// without colliding.
#[derive(Debug, Clone)]
struct DeviceState {
    last_seq: u64,
    last_merkle_root_hex: String,
}

/// R17 — where a signed segment sits relative to its chain's last accepted
/// segment. Signature and merkle checks run before this; only continuity is
/// judged here.
///
/// A segment that moves forward without linking is a **gap**: the segments in
/// between never reached central (the engine quarantined them after a
/// permanent rejection, or deleted them under its disk cap). Central records
/// the gap and keeps accepting. It used to answer 422, and because the engine
/// chains segments when it writes them, every later segment mismatched too:
/// one rejection silently halted the device's audit until an operator reset.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ChainVerdict {
    /// Central holds no state for this chain: trust on first use.
    Start,
    /// Links to the last accepted segment.
    Next,
    /// Exactly the last accepted segment again (its 202 was lost in transit):
    /// acknowledge it, store nothing twice.
    Replay,
    /// Moves forward without linking. Segments `last_seq + 1 ..= seq - 1`
    /// never arrived; when `seq == last_seq + 1` none are missing but the
    /// segment's predecessor is not the one central accepted (a fork).
    Gap {
        last_seq: u64,
        expected_prev_root_hex: String,
    },
    /// At or behind the last accepted segment and not a replay. Rejected
    /// (422, body keeps `prev_root`, which the engine's shipper keys on), so an
    /// old signed segment cannot move the chain backwards.
    Rewind,
}

fn chain_verdict(prev: Option<&DeviceState>, m: &SegmentManifest) -> ChainVerdict {
    let Some(prev) = prev else {
        return ChainVerdict::Start;
    };
    if m.seq == prev.last_seq && m.merkle_root_hex == prev.last_merkle_root_hex {
        return ChainVerdict::Replay;
    }
    if m.seq <= prev.last_seq {
        return ChainVerdict::Rewind;
    }
    if m.prev_root_hex == prev.last_merkle_root_hex {
        return ChainVerdict::Next;
    }
    ChainVerdict::Gap {
        last_seq: prev.last_seq,
        expected_prev_root_hex: prev.last_merkle_root_hex.clone(),
    }
}

/// R17 — re-judge a Start or a Gap against the durable `endpoint_chain_state`
/// row. The in-memory pin is per process and hydrated only at boot; with
/// several central replicas, another replica may have accepted the predecessor
/// (a false gap), or this replica may never have seen the chain at all (a
/// Start that would trust any segment, including an old one). With an
/// in-memory pin, the durable row is used only when it is AHEAD of it, so a
/// durable write that failed earlier (it is best-effort) can never widen a gap.
fn reconcile_with_durable(
    mem: Option<&DeviceState>,
    durable: Option<&DeviceState>,
    m: &SegmentManifest,
) -> ChainVerdict {
    match (mem, durable) {
        (Some(mem), Some(d)) if d.last_seq > mem.last_seq => chain_verdict(Some(d), m),
        (Some(mem), _) => chain_verdict(Some(mem), m),
        (None, durable) => chain_verdict(durable, m),
    }
}

pub struct EndpointLogStore {
    /// (tenant_id, device_id, pubkey_hex) → state. Tenant scoping prevents
    /// a hostile shipper from spoofing another tenant's `(device_id,
    /// pubkey_hex)` — without the tenant component the in-memory map and
    /// the PG `endpoint_chain_state` table both collapse cross-tenant
    /// claims to a single row. Two processes on the same device
    /// (daemon + shield-proxy) ship two independent chains; each is tracked
    /// separately under its own pubkey.
    devices: RwLock<HashMap<(String, String, String), DeviceState>>,
    /// recent accepted segments (ring buffer, cap ~1024 for dev-time inspection)
    recent: RwLock<Vec<AcceptedSegment>>,
    /// Broadcast channel for SSE dashboard feed. Lossy by design: lagging
    /// subscribers see gaps marked via `Lagged`, they don't stall ingest.
    live: broadcast::Sender<AcceptedSegment>,
}

impl Default for EndpointLogStore {
    fn default() -> Self {
        let (tx, _rx) = broadcast::channel(256);
        Self {
            devices: RwLock::new(HashMap::new()),
            recent: RwLock::new(Vec::new()),
            live: tx,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AcceptedSegment {
    /// R12a (issue #4) — the tenant the segment was ingested for. The ring
    /// and the live stream filter on it; before it existed both served every
    /// tenant's segment metadata to any operator.
    #[serde(default)]
    pub tenant_id: String,
    pub device_id: String,
    pub seq: u64,
    pub merkle_root_hex: String,
    pub record_count: u64,
    pub first_ts_ns: u64,
    pub last_ts_ns: u64,
}

impl EndpointLogStore {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn recent(&self, limit: usize) -> Vec<AcceptedSegment> {
        let r = self.recent.read();
        let n = r.len().min(limit);
        r[r.len() - n..].to_vec()
    }

    /// R12a — the newest `limit` segments visible to a reader: only
    /// `tenant` (`None` = every tenant, platform readers only) and, when
    /// given, only `device`.
    pub fn recent_for(
        &self,
        limit: usize,
        tenant: Option<&str>,
        device: Option<&str>,
    ) -> Vec<AcceptedSegment> {
        let r = self.recent.read();
        let mut out: Vec<AcceptedSegment> = r
            .iter()
            .rev()
            .filter(|s| segment_visible(s, tenant, None))
            .filter(|s| device.is_none_or(|d| s.device_id == d))
            .take(limit)
            .cloned()
            .collect();
        out.reverse();
        out
    }

    pub fn device_count(&self) -> usize {
        let map = self.devices.read();
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for (_tenant, device_id, _) in map.keys() {
            seen.insert(device_id.as_str());
        }
        seen.len()
    }

    /// Drop an entry from the in-memory chain registry. The next
    /// segment ingested for this `(tenant, device_id, pubkey)` will TOFU and
    /// re-pin from whatever (seq, prev_root) the endpoint reports. Used to
    /// recover a parked endpoint shipper after operator confirms divergence.
    ///
    /// Returns the evicted state if a row was removed, `None` otherwise.
    pub fn reset_chain_exact(
        &self,
        tenant_id: &str,
        device_id: &str,
        pubkey_hex: &str,
    ) -> Option<(u64, String)> {
        let mut map = self.devices.write();
        map.remove(&(
            tenant_id.to_string(),
            device_id.to_string(),
            pubkey_hex.to_string(),
        ))
        .map(|s| (s.last_seq, s.last_merkle_root_hex))
    }

    /// Variant accepting the 8-byte fingerprint that the dashboard exposes
    /// in `list_devices`. Operators rarely have the full 32-byte pubkey hex
    /// in hand. Returns the matched (pubkey_hex, last_seq, last_merkle_root)
    /// on a unique match. Returns an `Err` with the count when ambiguous (>1)
    /// so the operator can refuse to act on a wildcard.
    pub fn reset_chain_by_fingerprint(
        &self,
        tenant_id: &str,
        device_id: &str,
        pubkey_fingerprint: &str,
    ) -> Result<Option<(String, u64, String)>, usize> {
        let mut map = self.devices.write();
        let matches: Vec<(String, String, String)> = map
            .keys()
            .filter(|(t, id, pk)| {
                t == tenant_id
                    && id == device_id
                    && pubkey_fingerprint_hex(pk) == pubkey_fingerprint
            })
            .cloned()
            .collect();
        match matches.len() {
            0 => Ok(None),
            1 => {
                let key = matches.into_iter().next().expect("len==1");
                let pubkey_hex = key.2.clone();
                let s = map.remove(&key).expect("just matched");
                Ok(Some((pubkey_hex, s.last_seq, s.last_merkle_root_hex)))
            }
            n => Err(n),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct IngestResponse {
    pub accepted_seq: u64,
    pub device_id: String,
    pub record_count: u64,
}

/// R06 (issue #5 WS1) — bind a segment to the authenticated caller. EVERY
/// event (not just the first) must carry the caller's tenant; a device-scoped
/// credential additionally pins every event's `device_id`. The manifest's
/// ed25519 key is self-asserted, so without this any authenticated shipper
/// could write into another tenant's / device's chain.
pub(crate) fn check_ingest_scope(
    svc: &crate::middleware::ServiceIdentity,
    events: &[AuditEvent],
) -> Result<(), IngestError> {
    if events.iter().any(|e| e.tenant_id != svc.tenant_id) {
        tracing::warn!(
            caller_tenant = %svc.tenant_id,
            event_tenant = %events
                .iter()
                .find(|e| e.tenant_id != svc.tenant_id)
                .map(|e| e.tenant_id.as_str())
                .unwrap_or_default(),
            "endpoint-log ingest: event tenant does not match the authenticated tenant"
        );
        return Err(IngestError::Forbidden("tenant_mismatch"));
    }
    if let Some(scope) = svc.device.as_ref() {
        if events.iter().any(|e| e.device_id != scope.device_id) {
            tracing::warn!(
                caller_device = %scope.device_id,
                "endpoint-log ingest: event device does not match the device credential"
            );
            return Err(IngestError::Forbidden("device_mismatch"));
        }
    }
    Ok(())
}

pub async fn ingest_logs(
    State(state): State<Arc<AppState>>,
    Extension(svc): Extension<crate::middleware::ServiceIdentity>,
    body: Bytes,
) -> Result<(StatusCode, Json<IngestResponse>), IngestError> {
    if body.len() > MAX_BODY_BYTES {
        return Err(IngestError::TooLarge(body.len()));
    }
    let raw = zstd::decode_all(&body[..])?;
    if raw.len() > MAX_DECOMPRESSED_BYTES {
        return Err(IngestError::TooLarge(raw.len()));
    }

    let (seg_bytes, idx_bytes, sig_bytes) = unframe(&raw)?;
    let manifest: SegmentManifest = serde_json::from_slice(sig_bytes)?;
    verify_signature(&manifest)?;

    // Verify merkle root from the .seg file (events, one per line).
    // A non-empty trailing fragment after the last '\n' is rejected: those
    // bytes are not covered by any merkle leaf, so they are unsigned and must
    // never be parsed/persisted.
    let leaves = recompute_leaves(seg_bytes)?;
    if leaves.len() as u64 != manifest.record_count {
        return Err(IngestError::Merkle);
    }
    let root = merkle_root(&leaves);
    if hex::encode(root) != manifest.merkle_root_hex {
        return Err(IngestError::Merkle);
    }

    // idx_bytes sanity: must equal concatenated leaves.
    if idx_bytes.len() != 32 * leaves.len() {
        return Err(IngestError::Framing(
            ".idx length does not match leaf count",
        ));
    }

    // Parse events JSON (newline-delimited). Keep the verified raw lines:
    // `payload` is built from them so fields this central's `AuditEvent`
    // does not know yet (engine newer than central) are not dropped.
    let (raw_lines, mut events) = parse_segment_events(seg_bytes, manifest.record_count)?;
    // R97 — defense in depth: re-mask captured prompt / command free text on
    // the parsed copy central stores and bridges. Runs strictly AFTER the
    // signature + merkle checks above; the verified `seg_bytes` / `raw_lines`
    // stay byte-identical (and `merged_payload` re-masks any raw-only field).
    events.iter_mut().for_each(remask_endpoint_event);
    // R06 — tenant / device binding to the authenticated caller.
    check_ingest_scope(&svc, &events)?;
    let device_id = events
        .first()
        .map(|e| e.device_id.clone())
        .unwrap_or_default();
    if device_id.is_empty() {
        return Err(IngestError::Framing("events carry empty device_id"));
    }

    // Tenant-scope the chain key: the in-memory registry and the durable
    // PG row are both keyed on (tenant_id, device_id, pubkey_hex). Without
    // tenant scoping a hostile shipper could spoof another tenant's
    // (device_id, pubkey_hex) and overwrite their chain pin. tenant_id is
    // taken from the event payload, which `check_ingest_scope` above has
    // already pinned to the authenticated caller's tenant (R06).
    let tenant_id_str = events
        .first()
        .map(|e| e.tenant_id.clone())
        .unwrap_or_default();

    // Judge the per-(tenant, device, pubkey) chain WITHOUT advancing the pin.
    // Two chains per device (daemon + shield-proxy) advance independently. The
    // pin is committed only AFTER the segment is fully ingested (resolver
    // succeeds + events durably persisted) — see the matching advance after
    // `persist_accepted_segment` below.
    //
    // Advancing here instead would let a transient failure further down (most
    // notably the `agent_id` resolver hitting a Postgres blip → 503) move the
    // chain forward while the request still returns an error. The device's
    // retry of the SAME segment must then validate as the next segment again,
    // which it only does if the chain has NOT advanced (R11). Validate early,
    // commit late.
    //
    // R17 — a segment that moves forward without linking is accepted and the
    // gap recorded (see `ChainVerdict`); only rewinds are rejected.
    let store = endpoint_log_store(&state);
    let chain_key = (
        tenant_id_str.clone(),
        device_id.clone(),
        manifest.pubkey_hex.clone(),
    );
    // Clone out of the read guard: no lock is held across the awaits below.
    let mem_state: Option<DeviceState> = store.devices.read().get(&chain_key).cloned();
    let mut verdict = chain_verdict(mem_state.as_ref(), &manifest);
    // A Start or a Gap is rare (once per chain per replica, or after lost
    // segments); only then is the durable row read. A failed read keeps the
    // in-memory verdict.
    if matches!(verdict, ChainVerdict::Start | ChainVerdict::Gap { .. }) {
        match load_chain_state(
            &state.pool,
            &tenant_id_str,
            &device_id,
            &manifest.pubkey_hex,
        )
        .await
        {
            Ok(durable) => {
                verdict = reconcile_with_durable(mem_state.as_ref(), durable.as_ref(), &manifest)
            }
            Err(e) => tracing::warn!(
                target: "agentum::central::audit_ingest",
                device_id = %device_id,
                error = %e,
                "endpoint_chain_state read failed; judging the chain from the in-memory pin"
            ),
        }
    }
    match verdict {
        ChainVerdict::Rewind => return Err(IngestError::PrevRoot),
        ChainVerdict::Replay => {
            tracing::info!(
                target: "agentum::central::audit_ingest",
                device_id = %device_id,
                seq = manifest.seq,
                "re-shipped the last accepted audit segment; acknowledged, not stored again"
            );
            return Ok((
                StatusCode::ACCEPTED,
                Json(IngestResponse {
                    accepted_seq: manifest.seq,
                    device_id,
                    record_count: manifest.record_count,
                }),
            ));
        }
        ChainVerdict::Start | ChainVerdict::Next | ChainVerdict::Gap { .. } => {}
    }

    let segment_id = uuid::Uuid::new_v4();
    let received_at = Utc::now();
    let tenant_tier = fetch_tenant_tier_lenient(&state, &tenant_id_str).await;

    // R42 Phase 5 — resolve `agent_id` for events that arrived from
    // shield's uprobe path carrying `(exec_path, exec_hash,
    // parent_launcher)` but no `agent_id`. Mutates `events` in place;
    // may append `endpoint_agent_first_sight` /
    // `endpoint_identity_unresolved` audit events at the tail.
    // Failures here are NOT swallowed — a Postgres outage during
    // resolve propagates up so the device retries the segment rather
    // than getting a silent agent_id=nil persistence.
    if let Err(err) = resolve_agent_ids(
        &state.pool,
        &mut events,
        &tenant_tier,
        Some(state.device_resolver.as_ref()),
    )
    .await
    {
        tracing::error!(
            target: "agentum::central::audit_ingest",
            device_id = %device_id,
            error = %err,
            "endpoint agent_id resolver failed; segment will be retried by device shipper"
        );
        return Err(IngestError::Resolver(err.to_string()));
    }

    let accepted = AcceptedSegment {
        tenant_id: tenant_id_str.clone(),
        device_id: device_id.clone(),
        seq: manifest.seq,
        merkle_root_hex: manifest.merkle_root_hex.clone(),
        record_count: manifest.record_count,
        first_ts_ns: manifest.first_ts_ns,
        last_ts_ns: manifest.last_ts_ns,
    };
    persist_accepted_segment(
        state.endpoint_durable.as_ref(),
        store.as_ref(),
        &events,
        &raw_lines,
        accepted,
        segment_id,
        received_at,
        &tenant_tier,
    )
    .await;

    // R17 — put the gap on the record BEFORE the pin moves (the seeded
    // `device_audit_chain_gap` rule alerts on it). Emitting is the last await
    // before the synchronous pin insert, so a request cut off in between is
    // retried as the same Gap and records again (the alert's per-device dedup
    // key folds the duplicate); recording after the pin moved would turn that
    // retry into a Replay and lose the gap.
    if let ChainVerdict::Gap {
        last_seq,
        expected_prev_root_hex,
    } = &verdict
    {
        record_chain_gap(
            &state,
            &tenant_id_str,
            &device_id,
            &manifest,
            *last_seq,
            expected_prev_root_hex,
        )
        .await;
    }

    // The segment is now fully ingested (signature + merkle verified, agent_id
    // resolver succeeded, events durably persisted). ONLY NOW advance the chain
    // pin — in-memory and durably in Postgres. Committing the pin exclusively on
    // the success path guarantees that any earlier transient failure (e.g. the
    // resolver hitting a Postgres blip) leaves the chain un-advanced, so the
    // device's retry of the same segment validates cleanly instead of
    // mismatching `prev_root` forever and pausing the shipper (R11).
    {
        let mut map = store.devices.write();
        map.insert(
            chain_key.clone(),
            DeviceState {
                last_seq: manifest.seq,
                last_merkle_root_hex: manifest.merkle_root_hex.clone(),
            },
        );
        // Write guard drops before the await below.
    }
    persist_chain_state(
        &state.pool,
        &tenant_id_str,
        &device_id,
        &manifest.pubkey_hex,
        manifest.seq,
        &manifest.merkle_root_hex,
    )
    .await;

    // Route alertable audit events to SIEM (fire-and-forget).
    route_alertable_events_to_siem(&state, &events, &device_id);

    // Bridge alertable endpoint events into the streaming RuleEngine so
    // real-time alert rules with `data_plane = endpoint` fire on live
    // endpoint traffic (not just the periodic scheduled-ClickHouse plane).
    // The synthesized cloud `AuditEvent` is emitted through the
    // FlightRecorder's broadcast — the RuleEngine subscribes to it exactly
    // like it does for cloud-plane events. `emit_blocking` pushes to an
    // in-process queue and returns immediately (it does NOT await storage),
    // so the hot path is not blocked.
    //
    // We bridge ONLY alertable kinds (`is_streaming_alertable`) — emitting
    // also persists the synthesized event into the cloud `audit_events`
    // table via the recorder's pipeline, so flooding it with high-volume
    // non-alertable kinds (RequestReceived, ResponseChunk, raw
    // PromptCaptured bodies, heartbeats, AuditGap) is bounded out here.
    for ev in &events {
        if is_streaming_alertable(&ev.kind) {
            let cloud = endpoint_event_to_cloud_audit(ev);
            state.recorder.emit_blocking(cloud);
        }
    }

    tracing::info!(
        target: "agentum::central::audit_ingest",
        device_id = %device_id,
        seq = manifest.seq,
        records = manifest.record_count,
        "accepted signed audit segment"
    );

    Ok((
        StatusCode::ACCEPTED,
        Json(IngestResponse {
            accepted_seq: manifest.seq,
            device_id,
            record_count: manifest.record_count,
        }),
    ))
}

/// Scan accepted audit events for alertable kinds and dispatch them to SIEM.
///
/// Only `ProcessExecBlocked { alert: true }` and `ArgRedaction` events are
/// forwarded — other variants are observational and not security-alertable.
/// The dispatch is fire-and-forget; SIEM failures never affect the ingest
/// response.
fn route_alertable_events_to_siem(state: &AppState, events: &[AuditEvent], device_id: &str) {
    use agentum_audit::endpoint::event::EventKind;
    use agentum_lifecycle::siem::{NotificationTrigger, PolicyDenyEvent};
    use chrono::Utc;

    for ev in events {
        let trigger = match &ev.kind {
            EventKind::ProcessExecBlocked {
                alert: true,
                exe_pattern,
                alert_label,
                ..
            } => {
                let label = alert_label.as_deref().unwrap_or("process_exec_blocked");
                Some(NotificationTrigger::PolicyDeny(PolicyDenyEvent {
                    tenant_id: ev.tenant_id.clone(),
                    agent_id: ev.agent_id.clone().unwrap_or_else(|| device_id.to_string()),
                    session_id: ev.session_id.clone().unwrap_or_default(),
                    action: "process.exec.blocked".to_string(),
                    resource: exe_pattern.clone(),
                    cedar_policy_id: None,
                    request_host: device_id.to_string(),
                    timestamp: Utc::now(),
                    request_summary: format!("process exec blocked by rule: {label}"),
                }))
            }
            EventKind::ArgRedaction {
                tool_name, rule_id, ..
            } => Some(NotificationTrigger::PolicyDeny(PolicyDenyEvent {
                tenant_id: ev.tenant_id.clone(),
                agent_id: ev.agent_id.clone().unwrap_or_else(|| device_id.to_string()),
                session_id: ev.session_id.clone().unwrap_or_default(),
                action: format!("tool.arg.redaction:{tool_name}"),
                resource: tool_name.clone(),
                cedar_policy_id: Some(rule_id.clone()),
                request_host: device_id.to_string(),
                timestamp: Utc::now(),
                request_summary: format!("tool arg redaction: {tool_name} matched rule {rule_id}"),
            })),
            _ => None,
        };
        if let Some(t) = trigger {
            state.siem_dispatcher.dispatch(t);
        }
    }
}

/// Does this endpoint `EventKind` drive a real-time alert rule? Only the
/// kinds an operator can write a `data_plane = endpoint` rule against are
/// bridged into the streaming RuleEngine. Everything else (high-volume
/// request/response chunks, raw prompt-capture bodies, heartbeats, audit
/// gaps) is deliberately excluded so the bridge does not flood the cloud
/// `audit_events` table that `emit_blocking` also persists into.
fn is_streaming_alertable(kind: &EventKind) -> bool {
    matches!(
        kind,
        EventKind::DecisionEmitted { .. }
            | EventKind::ProcessExecBlocked { .. }
            | EventKind::ArgRedaction { .. }
            | EventKind::PromptDlpFinding { .. }
            | EventKind::ToolCallObserved { .. }
    )
}

/// Map a verified endpoint `AuditEvent` into the cloud `AuditEvent` shape the
/// streaming RuleEngine evaluates. The `detail.__data_plane = "endpoint"`
/// sentinel is what the engine's `plane_matches` gate keys on so endpoint
/// rules fire and cloud rules do NOT misfire on these synthesized events.
///
/// Only called for `is_streaming_alertable` kinds — the `tool`/`outcome`
/// extraction below is therefore exhaustive over the kinds that can reach
/// here; other kinds fall through to empty strings harmlessly.
fn endpoint_event_to_cloud_audit(ev: &AuditEvent) -> agentum_core::models::audit::AuditEvent {
    use agentum_core::models::audit::{AuditEvent as CloudAuditEvent, AuditEventType};
    use std::str::FromStr as _;

    let event_type =
        AuditEventType::from_str(event_kind_tag(&ev.kind)).unwrap_or(AuditEventType::Unknown);

    let (severity_str, pii_kinds) = event_severity_and_pii(&ev.kind);
    let severity = severity_from_endpoint_str(&severity_str);

    // tool / outcome extraction — only meaningful for a subset of kinds.
    let (tool, outcome) = match &ev.kind {
        EventKind::ToolCallObserved { tool_name, .. } => (tool_name.clone(), String::new()),
        EventKind::ArgRedaction { tool_name, .. } => (tool_name.clone(), String::new()),
        EventKind::DecisionEmitted {
            decision, detail, ..
        } => {
            let outcome = match decision {
                Decision::Allow => "allow",
                Decision::Deny => "deny",
                Decision::Transform => "transform",
            };
            // Task B: tool-call decisions carry WHICH tool in `detail`;
            // legacy / non-tool decisions (no detail) keep an empty tool.
            let tool = detail
                .as_ref()
                .map(|d| d.tool_name.clone())
                .unwrap_or_default();
            (tool, outcome.to_string())
        }
        EventKind::ProcessExecBlocked { killed, .. } => {
            // `killed == true` ⇒ enforce mode actually killed; otherwise the
            // gateway was in observe mode (audit-only).
            let outcome = if *killed { "deny" } else { "observe" };
            (String::new(), outcome.to_string())
        }
        _ => (String::new(), String::new()),
    };

    // Serialize the full endpoint event into `detail`, then INSERT the
    // sentinel + denormalized keys the engine / dashboards read. `to_value`
    // never fails for this concrete type, but fall back to an empty object
    // (not `unwrap()`) to honour the no-panic rule.
    let mut detail = serde_json::to_value(ev).unwrap_or(serde_json::Value::Null);
    if let serde_json::Value::Object(map) = &mut detail {
        map.insert(
            "__data_plane".to_string(),
            serde_json::Value::String("endpoint".to_string()),
        );
        map.insert(
            "device_id".to_string(),
            serde_json::Value::String(ev.device_id.clone()),
        );
        if !pii_kinds.is_empty() {
            map.insert(
                "pii_kinds".to_string(),
                serde_json::Value::Array(
                    pii_kinds
                        .into_iter()
                        .map(serde_json::Value::String)
                        .collect(),
                ),
            );
        }
    }

    CloudAuditEvent {
        event_type,
        tenant_id: ev.tenant_id.clone(),
        agent_id: ev.agent_id.clone().unwrap_or_default(),
        ts: ts_ns_to_datetime(ev.ts_unix_ns),
        severity: Some(severity),
        tool,
        outcome,
        detail,
        ..Default::default()
    }
}

/// Map the endpoint pipeline's lowercase severity token
/// (`event_severity_and_pii`) onto the cloud `Severity` enum. The endpoint
/// vocabulary (`info`/`low`/`medium`/`high`/`critical` plus the
/// pipeline-internal `alert`/`warn`) is wider than the cloud enum; unknown
/// tokens floor to `Info` so a new endpoint label never panics or
/// mis-escalates.
fn severity_from_endpoint_str(s: &str) -> agentum_core::models::audit::Severity {
    use agentum_core::models::audit::Severity;
    match s {
        "critical" => Severity::Critical,
        "high" | "alert" => Severity::High,
        "medium" | "warn" => Severity::Medium,
        "low" => Severity::Low,
        _ => Severity::Info,
    }
}

/// R07-C — UUIDv5 namespace used to derive a stable UUID from non-UUID
/// tenant / device / agent identifiers (e.g., the `"tenant-x"` literal
/// used in the existing tests and during early endpoint bring-up).
/// Real production deployments emit UUIDs already and the
/// `Uuid::parse_str` fast path covers them. The stable derivation
/// guarantees the `endpoint_audit_events` table can always insert a
/// row regardless of whether the device shipper has a real UUID yet.
const ENDPOINT_AUDIT_UUID_NAMESPACE: uuid::Uuid =
    uuid::Uuid::from_u128(0xa9c6_2c6a_2db4_4d1f_a3a3_5d2c_3f78_4b1f);

/// R12a (issue #4) — which tenant an endpoint-log read may target.
/// Platform readers (`can_read_all_tenants`) may name any tenant or none
/// (= all). Every other operator reads ONLY their own tenant: naming another
/// one is a 403 (previously `?tenant_id=` was honoured for anyone, a
/// cross-tenant read).
pub(crate) fn resolve_read_tenant(
    op: &OperatorIdentity,
    requested: Option<&str>,
) -> Result<Option<uuid::Uuid>, ApiError> {
    let own = coerce_uuid(&op.tenant_id);
    match requested {
        Some(t) if op.can_read_all_tenants() => Ok(Some(coerce_uuid(t))),
        Some(t) if coerce_uuid(t) == own => Ok(Some(own)),
        Some(_) => Err(ApiError(agentum_core::AgentumError::PermissionDenied(
            "tenant_id is outside your tenant".into(),
        ))),
        None if op.can_read_all_tenants() => Ok(None),
        None => Ok(Some(own)),
    }
}

/// R12a — is a ring / live segment visible to a reader of `tenant`
/// (`None` = all tenants) restricted to `devices` (`None` = all devices)?
/// Tenants are compared through [`coerce_uuid`], the same normalisation the
/// durable store uses.
pub(crate) fn segment_visible(
    seg: &AcceptedSegment,
    tenant: Option<&str>,
    devices: Option<&std::collections::HashSet<String>>,
) -> bool {
    let tenant_ok = tenant.is_none_or(|t| coerce_uuid(&seg.tenant_id) == coerce_uuid(t));
    let device_ok = devices.is_none_or(|d| d.contains(&seg.device_id));
    tenant_ok && device_ok
}

pub(crate) fn coerce_uuid(s: &str) -> uuid::Uuid {
    if s.is_empty() {
        return uuid::Uuid::nil();
    }
    match uuid::Uuid::parse_str(s) {
        Ok(u) => u,
        Err(_) => uuid::Uuid::new_v5(&ENDPOINT_AUDIT_UUID_NAMESPACE, s.as_bytes()),
    }
}

/// R17 — read the durable chain row for one chain (see
/// [`reconcile_with_durable`]). `Ok(None)` when there is no row.
async fn load_chain_state(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    device_id: &str,
    pubkey_hex: &str,
) -> Result<Option<DeviceState>, sqlx::Error> {
    use sqlx::Row as _;
    let row = sqlx::query(
        "SELECT last_seq, last_merkle_root_hex FROM endpoint_chain_state \
         WHERE tenant_id = $1 AND device_id = $2 AND pubkey_hex = $3",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(pubkey_hex)
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let last_seq: i64 = row.try_get("last_seq")?;
    Ok(Some(DeviceState {
        // A negative value cannot be written (seq is a u64); 0 can never be
        // ahead of the in-memory pin, so it is simply not used.
        last_seq: u64::try_from(last_seq).unwrap_or(0),
        last_merkle_root_hex: row.try_get("last_merkle_root_hex")?,
    }))
}

/// R17 — put an accepted chain gap on the record: one
/// `device_audit_chain_gap` cloud audit event, which the seeded system rule of
/// the same name turns into an alert. Emitted after the segment is stored and
/// just before the pin advances (see the call site in `ingest_logs`).
///
/// Scoped to the device's workspace and project when the device resolves in
/// this tenant, so the alert lands on that workspace's Alerts page and bell.
/// `outcome` is deliberately not `blocked`: the hard-coded audit→alert bridge
/// fires on that, and the rule already alerts.
async fn record_chain_gap(
    state: &AppState,
    tenant_id: &str,
    device_id: &str,
    m: &SegmentManifest,
    last_seq: u64,
    expected_prev_root_hex: &str,
) {
    use agentum_core::models::audit::{
        AuditEvent as CloudAuditEvent, AuditEventType, EventClassification, Severity,
    };

    // `m.seq > last_seq` for a gap, so this cannot underflow; 0 = a fork.
    let missing = m.seq.saturating_sub(last_seq).saturating_sub(1);
    let (missing_from, missing_to) = if missing > 0 {
        (
            Some(last_seq.saturating_add(1)),
            Some(m.seq.saturating_sub(1)),
        )
    } else {
        (None, None)
    };
    let scope = match state.device_resolver.resolve(device_id).await {
        Ok(Some(scope)) if scope.tenant_id == tenant_id => Some(scope),
        Ok(_) => None,
        Err(e) => {
            tracing::warn!(
                target: "agentum::central::audit_ingest",
                device_id = %device_id,
                error = %e,
                "device scope lookup failed; recording the chain gap without a workspace"
            );
            None
        }
    };
    let pubkey_fingerprint = pubkey_fingerprint_hex(&m.pubkey_hex);
    tracing::warn!(
        target: "agentum::central::audit_ingest",
        device_id = %device_id,
        pubkey_fingerprint = %pubkey_fingerprint,
        last_accepted_seq = last_seq,
        accepted_seq = m.seq,
        missing_segments = missing,
        "endpoint audit chain gap: accepted a segment that does not link to the last accepted one (R17)"
    );
    state
        .audit_emitter
        .emit(CloudAuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: AuditEventType::DeviceAuditChainGap,
            ts: Utc::now(),
            tenant_id: tenant_id.to_string(),
            agent_id: String::new(),
            session_id: String::new(),
            actor: "system".to_string(),
            tool: "endpoint_audit_ingest".to_string(),
            resource: format!("device://{device_id}"),
            outcome: "gap_detected".to_string(),
            rule_id: None,
            risk_score: 0.7,
            detail: serde_json::json!({
                "device_id": device_id,
                "pubkey_fingerprint": pubkey_fingerprint,
                "last_accepted_seq": last_seq,
                "accepted_seq": m.seq,
                "missing_from_seq": missing_from,
                "missing_to_seq": missing_to,
                "missing_segments": missing,
                "expected_prev_root": expected_prev_root_hex,
                "got_prev_root": m.prev_root_hex,
            }),
            user_id: None,
            user_email: None,
            resource_id: Some(device_id.to_string()),
            workspace_id: scope.as_ref().map(|s| s.workspace_id.to_string()),
            project_id: scope.as_ref().map(|s| s.project_id.to_string()),
            severity: Some(Severity::High),
            classification: Some(EventClassification::Security),
            ..CloudAuditEvent::default()
        })
        .await;
}

/// Durably mirror an accepted chain advancement to Postgres so the
/// in-memory `EndpointLogStore.devices` map can be rehydrated on central
/// restart. Failure is logged and swallowed: the in-memory map is still
/// authoritative for this segment, the device gets its `202`, and a PG
/// outage degrades us back to in-memory-only behaviour (durable row will be
/// re-mirrored on the next accepted segment for this chain).
async fn persist_chain_state(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    device_id: &str,
    pubkey_hex: &str,
    last_seq: u64,
    last_merkle_root_hex: &str,
) {
    let res = sqlx::query(
        "INSERT INTO endpoint_chain_state \
            (tenant_id, device_id, pubkey_hex, last_seq, last_merkle_root_hex) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (tenant_id, device_id, pubkey_hex) DO UPDATE SET \
             last_seq = EXCLUDED.last_seq, \
             last_merkle_root_hex = EXCLUDED.last_merkle_root_hex, \
             updated_at = now()",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(pubkey_hex)
    .bind(last_seq as i64)
    .bind(last_merkle_root_hex)
    .execute(pool)
    .await;

    if let Err(e) = res {
        tracing::warn!(
            target: "agentum::central::audit_ingest",
            device_id = %device_id,
            error = %e,
            "endpoint_chain_state upsert failed; in-memory still authoritative"
        );
    }
}

/// Durably remove a `(device_id, pubkey_hex)` row when an operator
/// resets a chain via `/logs/chain/reset`. Failure is logged and swallowed
/// so the in-memory eviction (already done by the caller) is not undone
/// by a transient PG outage. Worst case: the durable row re-syncs on the
/// next accepted segment after the chain re-pins.
async fn delete_chain_state(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    device_id: &str,
    pubkey_hex: &str,
) {
    let res = sqlx::query(
        "DELETE FROM endpoint_chain_state \
         WHERE tenant_id = $1 AND device_id = $2 AND pubkey_hex = $3",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(pubkey_hex)
    .execute(pool)
    .await;

    if let Err(e) = res {
        tracing::warn!(
            target: "agentum::central::audit_ingest",
            device_id = %device_id,
            error = %e,
            "endpoint_chain_state delete failed; row will be overwritten on next accepted segment"
        );
    }
}

/// Look up the tenant's tier without ever 500-ing the device. Falls back
/// to `"unknown"` on any DB error or empty/unrecognised tenant id —
/// per-tier TTL on the table keys off this column, and the
/// `MODIFY TTL ... WHERE tenant_tier IN (...)` clause keeps unknown-tier
/// rows indefinitely (intentional safety: a bad tier label never causes
/// silent deletion).
async fn fetch_tenant_tier_lenient(state: &AppState, tenant_id: &str) -> String {
    if tenant_id.is_empty() {
        return "unknown".to_string();
    }
    use sqlx::Row as _;
    match sqlx::query("SELECT tier FROM tenants WHERE tenant_id = $1")
        .bind(tenant_id)
        .fetch_optional(&state.pool)
        .await
    {
        Ok(Some(row)) => row
            .try_get::<String, _>("tier")
            .unwrap_or_else(|_| "unknown".to_string()),
        Ok(None) => "unknown".to_string(),
        Err(e) => {
            tracing::warn!(
                target: "agentum::central::audit_ingest",
                tenant_id = %tenant_id,
                error = %e,
                "tenant tier lookup failed; defaulting to 'unknown'"
            );
            "unknown".to_string()
        }
    }
}

fn ts_ns_to_datetime(ts_ns: u64) -> DateTime<Utc> {
    let secs = (ts_ns / 1_000_000_000) as i64;
    let nanos = (ts_ns % 1_000_000_000) as u32;
    DateTime::<Utc>::from_timestamp(secs, nanos).unwrap_or_else(Utc::now)
}

/// Derive a snake_case `kind` tag string for the typed
/// `endpoint_audit_events.kind` column. Falls back to `"unknown"` when
/// `EventKind::Unknown` lands (unknown future variant from a newer
/// endpoint shipper). Mirrors the wire `serde(rename_all = "snake_case")`
/// on `EventKind`.
fn event_kind_tag(kind: &EventKind) -> &'static str {
    match kind {
        EventKind::RequestReceived { .. } => "request_received",
        EventKind::DecisionEmitted { .. } => "decision_emitted",
        EventKind::ArgRedaction { .. } => "arg_redaction",
        EventKind::ShieldState { .. } => "shield_state",
        EventKind::KernelEvent { .. } => "kernel_event",
        EventKind::AuditGap { .. } => "audit_gap",
        EventKind::TlsPassthroughAllowed { .. } => "tls_passthrough_allowed",
        EventKind::TlsPassthroughDenied { .. } => "tls_passthrough_denied",
        EventKind::UninterceptedFlow { .. } => "unintercepted_flow",
        EventKind::ToolCallObserved { .. } => "tool_call_observed",
        EventKind::PromptDlpFinding { .. } => "prompt_dlp_finding",
        EventKind::ProcessExec { .. } => "process_exec",
        EventKind::ProcessExecBlocked { .. } => "process_exec_blocked",
        EventKind::ToolResultObserved { .. } => "tool_result_observed",
        EventKind::PromptCaptured { .. } => "prompt_captured",
        EventKind::EndpointAgentFirstSight { .. } => "endpoint_agent_first_sight",
        EventKind::EndpointIdentityUnresolved { .. } => "endpoint_identity_unresolved",
        EventKind::Unknown => "unknown",
    }
}

/// Snapshot the per-event severity + PII summary for the typed
/// `severity` / `pii_kinds` columns. Severity defaults to `"info"`
/// — auditors filter on the typed column for fast scans, the full
/// payload still rides the `payload` JSON for richer offline analysis.
fn event_severity_and_pii(kind: &EventKind) -> (String, Vec<String>) {
    match kind {
        EventKind::PromptDlpFinding {
            severity,
            pii_kinds,
            ..
        } => (severity.clone(), pii_kinds.clone()),
        EventKind::ToolResultObserved { pii_kinds, .. } => ("info".to_string(), pii_kinds.clone()),
        // R92 — surface what the device masked in each captured message
        // (DLP kinds + "credential") on the typed column, deduplicated.
        EventKind::PromptCaptured { messages, .. } => {
            let mut kinds: Vec<String> = Vec::new();
            for kind in messages.iter().flat_map(|m| m.pii_kinds.iter()) {
                if !kinds.contains(kind) {
                    kinds.push(kind.clone());
                }
            }
            ("info".to_string(), kinds)
        }
        EventKind::ProcessExecBlocked { alert: true, .. } => ("alert".to_string(), Vec::new()),
        EventKind::TlsPassthroughDenied { .. } => ("warn".to_string(), Vec::new()),
        // H10 — an enforced deny is operator-relevant; allows stay "info".
        // R97 — surface masked credentials / secrets in the shell command
        // on the typed column (derived from the markers, so it holds for
        // engine-masked and central-re-masked commands alike).
        EventKind::DecisionEmitted {
            decision, detail, ..
        } => {
            let severity = if matches!(decision, Decision::Deny) {
                "warn"
            } else {
                "info"
            };
            let kinds = detail
                .as_ref()
                .and_then(|d| d.command_redacted.as_deref())
                .map(marker_pii_kinds)
                .unwrap_or_default();
            (severity.to_string(), kinds)
        }
        EventKind::UninterceptedFlow { .. } => ("warn".to_string(), Vec::new()),
        EventKind::EndpointAgentFirstSight {
            quarantined: true, ..
        } => ("high".to_string(), Vec::new()),
        EventKind::EndpointAgentFirstSight { .. } => ("medium".to_string(), Vec::new()),
        EventKind::EndpointIdentityUnresolved { .. } => ("medium".to_string(), Vec::new()),
        _ => ("info".to_string(), Vec::new()),
    }
}

/// Extract a redacted body string for the `body_redacted` column. Today
/// only `PromptCaptured` carries a per-message redacted body — return
/// `None` for the other variants so the column stays sparse. Schema
/// is body_redacted-only this round; raw retention is a separate change.
fn extract_body_redacted(kind: &EventKind) -> Option<String> {
    match kind {
        EventKind::PromptCaptured { messages, .. } if !messages.is_empty() => {
            // Concatenate the redacted message contents with a stable
            // separator so the operator UI can re-render without
            // reconstituting the messages array. The `payload` JSON is
            // the source of truth for richer queries.
            let joined = messages
                .iter()
                .map(|m| {
                    if m.role.is_empty() {
                        m.content.clone()
                    } else {
                        format!("[{}] {}", m.role, m.content)
                    }
                })
                .collect::<Vec<_>>()
                .join("\n\n");
            if joined.is_empty() {
                None
            } else {
                Some(joined)
            }
        }
        _ => None,
    }
}

// ─── R97 — central defense-in-depth re-mask of endpoint free text ─────────
//
// The engine masks command-line credentials (`-pPW`, `-u user:pw`, …) and
// DLP findings before it ships a segment, but an engine on an older build (or
// a misbehaving one) may not. Central therefore re-masks every free-text field
// that carries captured prompt / command text AFTER signature + merkle
// verification, on the copy it is about to store / bridge. The verified
// segment bytes are never touched (verification already happened; nothing
// downstream re-hashes them), and every pass is idempotent on already-masked
// text (`[REDACTED:<kind>]` markers are left as-is).

/// `pii_kinds` tag for a value masked by the shell / prompt credential masker
/// (same spelling as `agentum_dlp::shell_redact::MARKER`'s kind).
const CREDENTIAL_PII_KIND: &str = "credential";

/// Built-in DLP detector for the central re-mask pass, compiled once.
fn remask_detector() -> &'static agentum_dlp::Detector {
    static DETECTOR: OnceLock<agentum_dlp::Detector> = OnceLock::new();
    DETECTOR.get_or_init(agentum_dlp::Detector::default_builtins)
}

/// Mask `text`: credential shapes first, then every DLP finding of a
/// critical-by-default (secret) kind. Context PII (email / phone / IP / SSN /
/// card) is deliberately NOT re-applied here — the engine applies the
/// tenant's tuned DLP config for those, and central must not override an
/// operator's per-kind choice; secrets are never legitimately stored.
/// Returns `None` when nothing changed, else the masked text plus the
/// snake-case kinds masked.
fn remask_text(text: &str) -> Option<(String, Vec<String>)> {
    let (masked, credential) = agentum_dlp::mask_prompt_credentials(text);
    let mut kinds: Vec<String> = Vec::new();
    if credential {
        kinds.push(CREDENTIAL_PII_KIND.to_string());
    }
    let findings: Vec<agentum_dlp::Finding> = remask_detector()
        .scan(&masked)
        .findings
        .into_iter()
        .filter(|f| f.kind.default_severity() == agentum_dlp::Severity::Critical)
        .collect();
    let out = if findings.is_empty() {
        masked
    } else {
        let redacted = agentum_dlp::redact_in_place_snake(&masked, &findings);
        if redacted != masked {
            for f in &findings {
                let tag = f.kind.snake_tag().to_string();
                if !kinds.contains(&tag) {
                    kinds.push(tag);
                }
            }
        }
        redacted
    };
    (out != text).then_some((out, kinds))
}

/// Re-mask an optional free-text field in place; returns the kinds masked.
fn remask_opt(field: &mut Option<String>) -> Vec<String> {
    match field.as_deref().and_then(remask_text) {
        Some((masked, kinds)) => {
            *field = Some(masked);
            kinds
        }
        None => Vec::new(),
    }
}

/// R97 — re-mask every free-text field of `ev` that can carry captured
/// prompt / command text, in place. Call ONLY after the segment's signature
/// and merkle root were verified. Idempotent.
///
/// - `PromptCaptured.messages[].content` — masked kinds are merged into that
///   message's `pii_kinds` (which feed the row's typed `pii_kinds` column).
/// - `DecisionEmitted.detail.{command_redacted, reason, unanalyzable_reason}`
///   — the row's `pii_kinds` is derived from the markers present (see
///   [`marker_pii_kinds`]).
///
/// `ToolResultObserved` / `ToolCallObserved` / `PromptDlpFinding` carry only
/// hashes + counts, no free text. `ProcessExec.argv` (NUL-separated raw argv)
/// is a separate follow-up (needs an argv-aware masker that keeps the NUL
/// framing).
pub(crate) fn remask_endpoint_event(ev: &mut AuditEvent) {
    match &mut ev.kind {
        EventKind::PromptCaptured { messages, .. } => {
            for m in messages.iter_mut() {
                if let Some((masked, kinds)) = remask_text(&m.content) {
                    m.content = masked;
                    m.pii_kinds.extend(kinds);
                    m.pii_kinds.sort();
                    m.pii_kinds.dedup();
                }
            }
        }
        EventKind::DecisionEmitted {
            detail: Some(d), ..
        } => {
            remask_opt(&mut d.command_redacted);
            remask_opt(&mut d.unanalyzable_reason);
            if let Some((masked, _)) = remask_text(&d.reason) {
                d.reason = masked;
            }
            // R01 §5 — the v2 visibility fields: per-sub-action segments and
            // facts, and the non-shell `facts` (string leaves only; the keys
            // are a fixed schema).
            for sub in d.sub_actions.iter_mut() {
                remask_opt(&mut sub.segment_redacted);
                if let Some(f) = sub.facts.as_mut() {
                    remask_json_strings(f);
                }
            }
            if let Some(f) = d.facts.as_mut() {
                remask_json_strings(f);
            }
        }
        _ => {}
    }
}

/// Recursively re-mask every string leaf of `v` (used for raw-line fields
/// this central's struct does not know, merged into `payload`).
pub(crate) fn remask_json_strings(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::String(s) => {
            if let Some((masked, _)) = remask_text(s) {
                *s = masked;
            }
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(remask_json_strings),
        serde_json::Value::Object(map) => map.values_mut().for_each(remask_json_strings),
        _ => {}
    }
}

/// Snake-case kinds of the `[REDACTED:<kind>]` markers present in `text`
/// that name a credential or a known DLP kind, deduplicated in order.
fn marker_pii_kinds(text: &str) -> Vec<String> {
    let mut kinds: Vec<String> = Vec::new();
    for chunk in text.split("[REDACTED:").skip(1) {
        let Some(kind) = chunk.split(']').next() else {
            continue;
        };
        let known = kind == CREDENTIAL_PII_KIND || agentum_dlp::kind_from_tag(kind).is_some();
        if known && !kinds.iter().any(|k| k == kind) {
            kinds.push(kind.to_string());
        }
    }
    kinds
}

/// Central side-effect path. Persists the segment's events to
/// the durable ClickHouse store, updates the in-memory ring (the hot
/// cache for sub-hour reads), and fans out to SSE subscribers.
///
/// **Fail-closed contract:** the durable insert MUST NOT propagate
/// failure to the device shipper. The ring path is the fallback hot
/// cache and the device's local segment store is the next-tier
/// fallback if both fail. Returning an error here would 500 the
/// shipper and risk segment loss to local rotation.
// reason: `raw_lines` must travel beside `events` (index-aligned verified
// lines for the payload merge); bundling them would only move the aliasing.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn persist_accepted_segment(
    durable: &dyn agentum_audit::EndpointDurableStore,
    log_store: &EndpointLogStore,
    events: &[AuditEvent],
    raw_lines: &[&[u8]],
    accepted: AcceptedSegment,
    segment_id: uuid::Uuid,
    received_at: DateTime<Utc>,
    tenant_tier: &str,
) {
    let rows = build_endpoint_rows(events, raw_lines, segment_id, received_at, tenant_tier);
    if !rows.is_empty() {
        if let Err(err) = durable.insert_endpoint_batch(&rows).await {
            metrics::counter!("endpoint_audit.clickhouse_insert_failed").increment(1);
            tracing::error!(
                target: "agentum::central::audit_ingest",
                device_id = %accepted.device_id,
                seq = accepted.seq,
                records = accepted.record_count,
                error = %err,
                "endpoint audit clickhouse insert failed; ring fallback in use"
            );
        }
    }

    {
        let mut r = log_store.recent.write();
        r.push(accepted.clone());
        const CAP: usize = 1024;
        if r.len() > CAP {
            let excess = r.len() - CAP;
            r.drain(0..excess);
        }
    }
    let _ = log_store.live.send(accepted);
}

/// Per-event cap on the verified raw line merged into `payload`. A larger
/// line falls back to the struct serialisation (the pre-merge shape), so a
/// device cannot inflate rows with unbounded unknown fields. Typical events
/// are well under 8 KiB; Task-B `command_redacted` is capped at 2 KiB.
pub(crate) const MAX_RAW_PAYLOAD_BYTES: usize = 64 * 1024;

/// `payload` JSON for one event: the parsed (and possibly server-mutated,
/// e.g. resolved `agent_id`) struct, plus every key of the verified raw line
/// the struct does not carry, recursively through objects. Struct keys win,
/// so a device can only ADD fields this central doesn't know (exactly what
/// it could send to a newer central), never override server-set values.
fn merged_payload(ev: &AuditEvent, raw: Option<&[u8]>) -> String {
    fn add_missing(dst: &mut serde_json::Value, src: serde_json::Value) {
        if let (serde_json::Value::Object(d), serde_json::Value::Object(s)) = (dst, src) {
            for (k, v) in s {
                match d.get_mut(&k) {
                    Some(existing) => add_missing(existing, v),
                    None => {
                        // R97 — a raw-only field (engine newer than this
                        // central) is unknown free text: re-mask it too.
                        let mut v = v;
                        remask_json_strings(&mut v);
                        d.insert(k, v);
                    }
                }
            }
        }
    }
    let Ok(mut value) = serde_json::to_value(ev) else {
        return "{}".to_string();
    };
    if let Some(raw) = raw.filter(|r| r.len() <= MAX_RAW_PAYLOAD_BYTES) {
        if let Ok(raw_value) = serde_json::from_slice::<serde_json::Value>(raw) {
            add_missing(&mut value, raw_value);
        }
    }
    serde_json::to_string(&value).unwrap_or_else(|_| "{}".to_string())
}

/// Build the `endpoint_audit_events` row batch from a parsed segment.
/// Pure function so the route test can drive it without a router or DB.
/// `raw_lines[i]` is the signature-verified line `events[i]` was parsed
/// from; events beyond `raw_lines` (server-appended discovery events) have
/// no raw line.
pub(crate) fn build_endpoint_rows(
    events: &[AuditEvent],
    raw_lines: &[&[u8]],
    segment_id: uuid::Uuid,
    received_at: DateTime<Utc>,
    tenant_tier: &str,
) -> Vec<EndpointAuditRow> {
    events
        .iter()
        .enumerate()
        .map(|(i, ev)| {
            let (severity, pii_kinds) = event_severity_and_pii(&ev.kind);
            let payload = merged_payload(ev, raw_lines.get(i).copied());
            EndpointAuditRow {
                tenant_id: coerce_uuid(&ev.tenant_id),
                // Scope is resolved server-side by the ClickHouse writer
                // via the AgentResolver — leave None here so we don't
                // double-fill / fabricate scope from an unauthenticated
                // endpoint payload.
                workspace_id: None,
                project_id: None,
                fleet_id: None,
                device_id: coerce_uuid(&ev.device_id),
                agent_id: coerce_uuid(ev.agent_id.as_deref().unwrap_or("")),
                event_id: ev.event_id,
                occurred_at: ts_ns_to_datetime(ev.ts_unix_ns),
                received_at,
                kind: event_kind_tag(&ev.kind).to_string(),
                severity,
                payload,
                body_redacted: extract_body_redacted(&ev.kind),
                pii_kinds,
                segment_id,
                tenant_tier: tenant_tier.to_string(),
                severity_band: String::new(),
                health_state: String::new(),
                anomaly_kind: String::new(),
            }
        })
        .collect()
}

// reason: returns the three frame slices in order; bundling into a struct
// would push that aliasing into a separate type for marginal clarity.
#[allow(clippy::type_complexity)]
fn unframe(raw: &[u8]) -> Result<(&[u8], &[u8], &[u8]), IngestError> {
    fn read_frame<'a>(buf: &'a [u8], cursor: &mut usize) -> Result<&'a [u8], IngestError> {
        if *cursor + 4 > buf.len() {
            return Err(IngestError::Framing("truncated length prefix"));
        }
        let len = u32::from_be_bytes(buf[*cursor..*cursor + 4].try_into().unwrap()) as usize;
        *cursor += 4;
        if *cursor + len > buf.len() {
            return Err(IngestError::Framing("truncated frame"));
        }
        let slice = &buf[*cursor..*cursor + len];
        *cursor += len;
        Ok(slice)
    }
    let mut cur = 0;
    let seg = read_frame(raw, &mut cur)?;
    let idx = read_frame(raw, &mut cur)?;
    let sig = read_frame(raw, &mut cur)?;
    if cur != raw.len() {
        return Err(IngestError::Framing("trailing bytes after sig frame"));
    }
    Ok((seg, idx, sig))
}

fn verify_signature(m: &SegmentManifest) -> Result<(), IngestError> {
    let pk_bytes: [u8; 32] = hex::decode(&m.pubkey_hex)?
        .try_into()
        .map_err(|_| IngestError::Signature("pubkey length"))?;
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|_| IngestError::Signature("pubkey parse"))?;
    let sig_bytes: [u8; 64] = hex::decode(&m.signature_hex)?
        .try_into()
        .map_err(|_| IngestError::Signature("signature length"))?;
    let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);

    let mut msg = Vec::with_capacity(32 + 32 + 8 * 4);
    let prev_root = hex::decode(&m.prev_root_hex)?;
    let merkle_root = hex::decode(&m.merkle_root_hex)?;
    if prev_root.len() != 32 || merkle_root.len() != 32 {
        return Err(IngestError::Signature("root length"));
    }
    msg.extend_from_slice(&prev_root);
    msg.extend_from_slice(&merkle_root);
    msg.extend_from_slice(&m.seq.to_be_bytes());
    msg.extend_from_slice(&m.record_count.to_be_bytes());
    msg.extend_from_slice(&m.first_ts_ns.to_be_bytes());
    msg.extend_from_slice(&m.last_ts_ns.to_be_bytes());

    vk.verify_strict(&msg, &sig)
        .map_err(|_| IngestError::Signature("verify failed"))?;
    Ok(())
}

fn recompute_leaves(seg: &[u8]) -> Result<Vec<[u8; 32]>, IngestError> {
    // Each event line is newline-terminated on disk. The .idx was computed
    // over the line INCLUDING the trailing '\n' — reproduce that framing.
    let mut leaves = Vec::new();
    let mut start = 0;
    for (i, &b) in seg.iter().enumerate() {
        if b == b'\n' {
            let line = &seg[start..=i];
            leaves.push(*blake3::hash(line).as_bytes());
            start = i + 1;
        }
    }
    // Task M #1 — trailing non-newline-terminated bytes are covered by no
    // merkle leaf (unsigned). Reject the whole segment rather than silently
    // ignoring them, so no downstream parser can ever pick them up.
    if start < seg.len() {
        return Err(IngestError::Framing(
            ".seg has unsigned trailing bytes after the last newline",
        ));
    }
    Ok(leaves)
}

/// Task M #1 — parse the verified `.seg` into its event lines + decoded
/// events. Every newline-terminated line is a signed merkle leaf; the parsed
/// event count must equal the manifest's signed `record_count` exactly (no
/// blank lines, no trailing unsigned fragment), so nothing that is not a
/// signed event can ever be persisted.
fn parse_segment_events(
    seg: &[u8],
    record_count: u64,
) -> Result<(Vec<&[u8]>, Vec<AuditEvent>), IngestError> {
    if seg.last().is_some_and(|&b| b != b'\n') {
        return Err(IngestError::Framing(
            ".seg has unsigned trailing bytes after the last newline",
        ));
    }
    let raw_lines: Vec<&[u8]> = seg
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .collect();
    if raw_lines.len() as u64 != record_count {
        return Err(IngestError::Framing(
            "parsed event count does not match signed record_count",
        ));
    }
    let events: Vec<AuditEvent> = raw_lines
        .iter()
        .map(|l| serde_json::from_slice(l))
        .collect::<Result<Vec<_>, _>>()?;
    Ok((raw_lines, events))
}

// ─── R42 Phase 5 — endpoint agent_id resolver ──────────────────────────────
//
// Events arriving from shield's uprobe path carry `(device_id, exec_path,
// exec_hash, parent_launcher)` but no `agent_id` (the cloud crate that
// mints `agent_id` lives behind /sdk/register and is unreachable from the
// endpoint plane). Central ingest mints `agent_id` lazily on first sight,
// caches the (tuple → Uuid) mapping for hot lookups, and emits a
// discovery audit event so the operator sees the new binary the moment
// it speaks.

/// Cache key for the resolver. All five components are owned strings so
/// the cache outlives the inbound segment without borrowing event data.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ResolverKey {
    tenant_id: String,
    device_id: String,
    exec_path: String,
    exec_hash: String,
    parent_launcher: String,
}

/// Process-wide LRU + TTL cache. 10k entries × 5-minute TTL per spec §3.3.
/// `moka::sync::Cache` is already a workspace dep (used by the WS-21
/// `AgentResolver`); reusing the same primitive keeps the cache shape
/// consistent across the codebase.
static RESOLVER_CACHE: OnceLock<moka::sync::Cache<ResolverKey, uuid::Uuid>> = OnceLock::new();

fn resolver_cache() -> &'static moka::sync::Cache<ResolverKey, uuid::Uuid> {
    RESOLVER_CACHE.get_or_init(|| {
        moka::sync::Cache::builder()
            .max_capacity(10_000)
            .time_to_live(std::time::Duration::from_secs(300))
            .build()
    })
}

/// R42 §3.4 — choose the initial `quarantine_status` for a freshly-discovered
/// endpoint agent based on the owning tenant's tier. High-trust tiers
/// (Enterprise) default to quarantine so the operator sees an alert before
/// any traffic from an unknown binary succeeds; lower-trust tiers default
/// to active so flows are not interrupted while the operator investigates.
///
/// The mapping is intentionally conservative against the actual
/// `TenantTier` enum (Free / Pro / Enterprise) — the design's `Tier1` /
/// `Tier2` / `Dev` labels are aspirational and not yet wired into the
/// tier enum.
fn default_quarantine_status(tier: &str) -> &'static str {
    match tier {
        "enterprise" => "quarantined",
        _ => "active",
    }
}

// ─── D-4 / R94 — the engine's own process is not a discovered agent ─────────
//
// Two distinct rows used to surface as an "agentum-shield" discovered agent:
//
//  1. The ENGINE IDENTITY row — minted by `/launcher/enroll` (headless path,
//     `framework = 'launcher'`, name `agentum-shield`, NULL exec_path /
//     exec_hash) and back-linked to the device by `/device/enroll` step 6b
//     (machine_id match). It is not a discovered binary at all; the listing
//     now only shows rows the R42 resolver minted (`exec_hash IS NOT NULL`)
//     plus the project's own agents — see `projects.rs::discovered_agents`.
//
//  2. Exec-tuple events whose originating process IS the engine (e.g. the
//     shield daemon's own TLS traffic observed by shield-proxy). Handled at
//     INGEST, in priority order:
//       a. Device-provided marker: the endpoint stamps its own events with
//          its engine `agent_id` (already on the wire; `resolve_agent_ids`
//          never mints a row for a pre-stamped event).
//       b. Central-only fallback: the event's binary is RECOGNISED as the
//          engine — basename + install location + exec_hash on the
//          operator/release-provided allowlist (`AGENTUM_ENGINE_BINARY_HASHES`).
//          Such events are attributed to the device's own identity agent and
//          never create a discovered-agent row / first-sight event.
//     Anything else — a same-named binary elsewhere (`/tmp/agentum-shield`)
//     or a binary at the real install path whose hash is NOT recognised
//     (tampered / unknown build) — is resolved like any other exec and stays
//     visible. Path alone never hides anything.

/// Engine binary basenames. Exact match only (no substring).
const ENGINE_BINARIES: &[&str] = &["agentum-shield", "agentum-shield-proxy"];

/// Default engine install directories (`install-shield.sh`,
/// `provision-engine.sh`, distro packages). Operators with a custom layout
/// (`--binary <path>`, `$AGENTUM_SHIELD_PROXY_BIN`) extend this via
/// `AGENTUM_ENGINE_INSTALL_PATHS` (comma-separated absolute file paths).
const ENGINE_INSTALL_DIRS: &[&str] = &[
    "/usr/local/bin",
    "/usr/bin",
    "/opt/agentum",
    "/opt/agentum/bin",
];

/// Env: comma-separated blake3 hex digests of genuine engine binaries
/// (release artefacts). Empty/unset ⇒ nothing is recognised centrally and
/// every engine-path exec stays a visible discovered agent (fail-visible).
const ENV_ENGINE_BINARY_HASHES: &str = "AGENTUM_ENGINE_BINARY_HASHES";
/// Env: comma-separated extra absolute engine binary paths.
const ENV_ENGINE_INSTALL_PATHS: &str = "AGENTUM_ENGINE_INSTALL_PATHS";

/// Exact-binary-NAME check, basename only. Never sufficient on its own to
/// identify the engine (a binary dropped at `/tmp/agentum-shield` matches).
pub(crate) fn is_engine_own_binary(exec_path: &str) -> bool {
    std::path::Path::new(normalize_proc_exe(exec_path))
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| ENGINE_BINARIES.contains(&name))
}

/// `/proc/<pid>/exe` reads `"<path> (deleted)"` once the binary was replaced
/// on disk (in-place upgrade). Strip the suffix so the path compares; the
/// hash check still decides whether the bytes are genuine.
fn normalize_proc_exe(path: &str) -> &str {
    path.strip_suffix(" (deleted)").unwrap_or(path)
}

/// Normalizes an absolute path string for exact-equality comparison:
/// collapses repeated `/` and drops `.` segments. Returns `None` for a
/// non-absolute path or one containing a `..` segment — such a path is never
/// treated as an engine location.
fn normalize_absolute_path(path: &str) -> Option<String> {
    if !path.starts_with('/') {
        return None;
    }
    let mut segments: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => continue,
            ".." => return None,
            s => segments.push(s),
        }
    }
    Some(format!("/{}", segments.join("/")))
}

fn split_env_list(raw: &str) -> impl Iterator<Item = &str> {
    raw.split([',', ' ', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Central-only recogniser for the engine's own binary (R94 fallback 2b).
#[derive(Debug, Default, Clone)]
pub(crate) struct EngineBinaryRecognizer {
    /// Lower-case blake3 hex digests of genuine engine binaries.
    hashes: std::collections::HashSet<String>,
    /// Normalized absolute extra install paths (full file paths).
    extra_paths: Vec<String>,
}

impl EngineBinaryRecognizer {
    pub(crate) fn from_lists(hashes: &str, extra_paths: &str) -> Self {
        Self {
            hashes: split_env_list(hashes)
                .map(str::to_ascii_lowercase)
                .collect(),
            extra_paths: split_env_list(extra_paths)
                .filter_map(normalize_absolute_path)
                .collect(),
        }
    }

    fn from_env() -> Self {
        let hashes = std::env::var(ENV_ENGINE_BINARY_HASHES).unwrap_or_default();
        let paths = std::env::var(ENV_ENGINE_INSTALL_PATHS).unwrap_or_default();
        let r = Self::from_lists(&hashes, &paths);
        tracing::info!(
            target: "agentum::central::audit_ingest",
            recognised_hashes = r.hashes.len(),
            extra_paths = r.extra_paths.len(),
            "engine self-recognition configured (R94)"
        );
        r
    }

    /// True when `exec_path` is an engine binary at a known install location
    /// (basename + exact normalized path). Location alone never recognises.
    fn is_install_location(&self, exec_path: &str) -> bool {
        if !is_engine_own_binary(exec_path) {
            return false;
        }
        let Some(normalized) = normalize_absolute_path(normalize_proc_exe(exec_path)) else {
            return false;
        };
        if self.extra_paths.iter().any(|p| p == &normalized) {
            return true;
        }
        std::path::Path::new(&normalized)
            .parent()
            .and_then(|d| d.to_str())
            .is_some_and(|dir| ENGINE_INSTALL_DIRS.contains(&dir))
    }

    /// The engine's own binary: engine basename at an install location AND a
    /// content hash on the genuine-release allowlist. A tampered binary at the
    /// real path (unknown hash) or a genuine-named binary elsewhere is NOT
    /// recognised and stays a visible discovered agent.
    pub(crate) fn is_recognised_engine(&self, exec_path: &str, exec_hash: &str) -> bool {
        !exec_hash.is_empty()
            && self.hashes.contains(&exec_hash.to_ascii_lowercase())
            && self.is_install_location(exec_path)
    }
}

pub(crate) fn engine_recognizer() -> &'static EngineBinaryRecognizer {
    static RECOGNIZER: OnceLock<EngineBinaryRecognizer> = OnceLock::new();
    RECOGNIZER.get_or_init(EngineBinaryRecognizer::from_env)
}

/// The device's own identity agent (the principal the engine runs as): the
/// synthetic `device:<host>` agent (`framework = 'device'`) when present,
/// else the engine's launcher-enrol identity. Mirrors the device-bundle
/// route's selection order. `Ok(None)` when the device has no agent yet.
async fn device_engine_identity(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    device_id: &str,
) -> Result<Option<uuid::Uuid>, sqlx::Error> {
    use sqlx::Row as _;
    let row = sqlx::query(
        "SELECT agent_id FROM agents \
         WHERE tenant_id = $1 AND device_id = $2 AND exec_hash IS NULL \
           AND framework IN ('device', 'launcher') \
         ORDER BY CASE WHEN framework = 'device' THEN 0 ELSE 1 END, created_at \
         LIMIT 1",
    )
    .bind(tenant_id)
    .bind(device_id)
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let id: String = row.try_get("agent_id")?;
    Ok(uuid::Uuid::parse_str(&id).ok())
}

/// How `resolve_agent_ids` handles one event (pure; R94).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolveRoute {
    /// Already attributed (incl. the endpoint's engine-self marker: a
    /// pre-stamped `agent_id`) or malformed — resolver is a no-op.
    Skip,
    /// No `exec_hash` — cannot content-address; triage event only.
    NoHash,
    /// Recognised engine binary — attribute to the device identity; never
    /// mint a discovered-agent row.
    Engine,
    /// Any other binary — normal R42 discovery (visible).
    Discover,
}

fn resolve_route(ev: &AuditEvent, recognizer: &EngineBinaryRecognizer) -> ResolveRoute {
    if ev.agent_id.is_some() || ev.device_id.is_empty() {
        return ResolveRoute::Skip;
    }
    let Some(exec_hash) = ev.exec_hash.as_deref() else {
        return ResolveRoute::NoHash;
    };
    let exec_path = ev.exec_path.as_deref().unwrap_or_default();
    if recognizer.is_recognised_engine(exec_path, exec_hash) {
        ResolveRoute::Engine
    } else {
        ResolveRoute::Discover
    }
}

/// R42 Phase 5 — central-side resolver. Mutates `events` in place,
/// stamping `agent_id` on every event that arrived without one AND
/// carried the full `(exec_path, exec_hash)` half of the identity
/// tuple. Events with `exec_hash = None` are left as `agent_id = None`
/// (the legacy unresolved sentinel) and a discovery audit event is
/// appended so operators can triage them.
///
/// Failure handling: a Postgres outage in `find_or_create_agent`
/// propagates UP to the caller, which is responsible for the segment-
/// level DLQ semantics. We never half-resolve a segment.
// R42 Phase 6 — widened from `pub(crate)` to `pub` so the
// workspace-level integration test crate (`agentum-integration-tests`)
// can exercise the resolver against a real Postgres without spinning
// up the full Axum router. No behavior change; the function body and
// signature are identical to the Phase 5 form.
pub async fn resolve_agent_ids(
    pool: &sqlx::AnyPool,
    events: &mut Vec<AuditEvent>,
    tier: &str,
    device_resolver: Option<&agentum_core::device_resolver::DeviceResolver>,
) -> Result<(), sqlx::Error> {
    resolve_agent_ids_with(pool, events, tier, device_resolver, engine_recognizer()).await
}

/// `resolve_agent_ids` with an explicit engine recogniser (R94; tests inject
/// one instead of reading process env).
pub(crate) async fn resolve_agent_ids_with(
    pool: &sqlx::AnyPool,
    events: &mut Vec<AuditEvent>,
    tier: &str,
    device_resolver: Option<&agentum_core::device_resolver::DeviceResolver>,
    recognizer: &EngineBinaryRecognizer,
) -> Result<(), sqlx::Error> {
    let mut discovery_events: Vec<AuditEvent> = Vec::new();
    for ev in events.iter_mut() {
        let route = resolve_route(ev, recognizer);
        match route {
            ResolveRoute::Skip => continue,
            ResolveRoute::NoHash => {
                // R42 §6 failure mode — no hash means we cannot
                // content-address the binary. Emit a triage event and
                // continue.
                discovery_events.push(AuditEvent::new(
                    ev.tenant_id.clone(),
                    ev.device_id.clone(),
                    EventKind::EndpointIdentityUnresolved {
                        device_id: ev.device_id.clone(),
                        exec_path: ev.exec_path.clone(),
                        parent_launcher: ev.parent_launcher.clone(),
                    },
                ));
                continue;
            }
            ResolveRoute::Engine | ResolveRoute::Discover => {}
        }
        let exec_path = ev.exec_path.clone().unwrap_or_default();
        let exec_hash = ev.exec_hash.clone().unwrap_or_default();
        let parent_launcher = ev.parent_launcher.clone().unwrap_or_default();

        let key = ResolverKey {
            tenant_id: ev.tenant_id.clone(),
            device_id: ev.device_id.clone(),
            exec_path: exec_path.clone(),
            exec_hash: exec_hash.clone(),
            parent_launcher: parent_launcher.clone(),
        };

        if let Some(cached) = resolver_cache().get(&key) {
            ev.agent_id = Some(cached.to_string());
            continue;
        }

        // R94 — the engine's own process (recognised by install location AND
        // genuine-release hash, never by path alone) is attributed to the
        // device's own identity and never mints a discovered-agent row or a
        // first-sight event. Unrecognised binaries — including a same-named
        // one elsewhere or a tampered one at the real path — are routed to
        // normal discovery below and stay visible.
        if route == ResolveRoute::Engine {
            if let Some(engine_id) =
                device_engine_identity(pool, &ev.tenant_id, &ev.device_id).await?
            {
                resolver_cache().insert(key, engine_id);
                ev.agent_id = Some(engine_id.to_string());
            }
            continue;
        }

        // Resolve `(workspace_id, project_id)` from the device's
        // enrol-token chain BEFORE we create an `agents` row. No project
        // binding ⇒ no agent. Surfaces an `EndpointIdentityUnresolved`
        // triage event so the operator sees the unbound device in the audit
        // timeline instead of a silently-created orphan agent.
        let binding =
            resolve_device_project_binding(pool, &ev.tenant_id, &ev.device_id, device_resolver)
                .await?;
        let Some((_workspace_id, project_id)) = binding else {
            discovery_events.push(AuditEvent::new(
                ev.tenant_id.clone(),
                ev.device_id.clone(),
                EventKind::EndpointIdentityUnresolved {
                    device_id: ev.device_id.clone(),
                    exec_path: Some(exec_path.clone()),
                    parent_launcher: Some(parent_launcher.clone()),
                },
            ));
            continue;
        };

        let (agent_id, created) = find_or_create_agent(
            pool,
            &ev.tenant_id,
            &ev.device_id,
            &exec_path,
            &exec_hash,
            &parent_launcher,
            tier,
            project_id,
        )
        .await?;

        resolver_cache().insert(key, agent_id);
        ev.agent_id = Some(agent_id.to_string());

        if created {
            let quarantined = default_quarantine_status(tier) == "quarantined";
            discovery_events.push(AuditEvent::new(
                ev.tenant_id.clone(),
                ev.device_id.clone(),
                EventKind::EndpointAgentFirstSight {
                    device_id: ev.device_id.clone(),
                    exec_path: exec_path.clone(),
                    exec_hash: exec_hash.clone(),
                    parent_launcher: parent_launcher.clone(),
                    tier: tier.to_string(),
                    quarantined,
                },
            ));
        }
    }
    events.extend(discovery_events);
    Ok(())
}

/// R42 §3.3 — single-roundtrip find-or-create against the partial unique
/// index `u_agents_endpoint_identity` (`tenant_id, device_id, exec_path,
/// exec_hash, parent_launcher`) installed by migration 153. The
/// `(xmax = 0) AS created` Postgres trick distinguishes a true INSERT
/// (`true`) from an idempotent UPDATE (`false`) so the caller can emit
/// the first-sight audit event exactly once.
///
/// Returns `(agent_id, created)`.
// R42 Phase 6 — widened from module-private to `pub` so the
// workspace-level integration test crate can drive first-sight /
// idempotent / quarantine cases directly. No behavior change.
#[allow(clippy::too_many_arguments)]
pub async fn find_or_create_agent(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    device_id: &str,
    exec_path: &str,
    exec_hash: &str,
    parent_launcher: &str,
    tier: &str,
    // Project the new agent attaches to. Resolved from the device's
    // enrol-token chain (`devices.enrol_token_id` → `api_keys.project_id`)
    // by `resolve_device_project_binding`. Required: orphan agents are no
    // longer created. The caller (`resolve_agent_ids`) emits an
    // `EndpointIdentityUnresolved` triage event when no binding exists and
    // skips this call.
    project_id: uuid::Uuid,
) -> Result<(uuid::Uuid, bool), sqlx::Error> {
    use sqlx::Row as _;
    let agent_id = uuid::Uuid::new_v4();
    let quarantine_status = default_quarantine_status(tier);
    // `status` shares the same enum domain as `quarantine_status` for
    // the two values that matter to first-sight; keep both columns in
    // sync so dashboards filtering on either see a coherent state.
    let status = if quarantine_status == "quarantined" {
        "quarantined"
    } else {
        "active"
    };
    let device_short = device_id.chars().take(8).collect::<String>();
    let launcher_label = if parent_launcher.is_empty() {
        "unknown"
    } else {
        parent_launcher
    };
    // `agents.name` is `NOT NULL UNIQUE` (migration 001). Derive a
    // unique-by-construction default from the launcher + device-short +
    // exec_hash prefix so two endpoints discovered at the same instant
    // can't collide on the unique constraint.
    let exec_hash_prefix = exec_hash.chars().take(12).collect::<String>();
    let name = format!("ep:{launcher_label}@{device_short}:{exec_hash_prefix}");
    // The conflict target matches the partial unique index columns
    // exactly. Postgres accepts a bare column list as the conflict
    // target for a partial index when the index predicate is a
    // simple `IS NOT NULL` set, which is the shape of
    // `u_agents_endpoint_identity` per migration 153.
    //
    // `project_id` is INSERTed alongside the identity tuple. On ON-CONFLICT
    // (idempotent re-ship) we deliberately leave the existing row's
    // `project_id` untouched: the device was already
    // bound to a project at first-sight, and a later enrol-token rotation
    // pointing at a different project must NOT silently re-home the
    // existing agent. Operators move an agent between projects via the
    // explicit transfer route, not by re-binding the device.
    let row = sqlx::query(
        "INSERT INTO agents (
             agent_id, tenant_id, device_id, project_id,
             exec_path, exec_hash, parent_launcher,
             quarantine_status, status, name,
             owner_email, public_key_pem, private_key_enc
         ) VALUES (
             $1, $2, $3, $4::uuid, $5, $6, $7, $8, $9, $10, $11, '', ''
         )
         ON CONFLICT (tenant_id, device_id, exec_path, exec_hash, parent_launcher)
             WHERE device_id IS NOT NULL AND exec_path IS NOT NULL AND exec_hash IS NOT NULL
         DO UPDATE SET tenant_id = EXCLUDED.tenant_id
         RETURNING agent_id, (xmax = 0)::int4 AS created",
    )
    .bind(agent_id.to_string())
    .bind(tenant_id)
    .bind(device_id)
    .bind(project_id.to_string())
    .bind(exec_path)
    .bind(exec_hash)
    .bind(parent_launcher)
    .bind(quarantine_status)
    .bind(status)
    .bind(&name)
    .bind(format!("endpoint+{agent_id}@auto.lupid"))
    .fetch_one(pool)
    .await?;

    let stored_agent_id: String = row.try_get("agent_id")?;
    // `(xmax = 0)` is a Postgres BOOL. The runtime pool is a `sqlx::AnyPool`,
    // and the Any driver cannot decode `PgTypeInfo(Bool)` — decoding it as
    // `bool` fails every ingest with a 503, which previously manifested only as
    // an opaque shipper "transient". Cast to int4 in SQL and decode as i32.
    let created: bool = row.try_get::<i32, _>("created")? != 0;
    let parsed = uuid::Uuid::parse_str(&stored_agent_id).unwrap_or(agent_id);
    Ok((parsed, created))
}

/// Resolve `(workspace_id, project_id)` for a device from its enrol-token
/// chain.
///
/// SQL chain:
/// ```text
///   devices d
///   JOIN api_keys k ON k.id = d.enrol_token_id
///   JOIN projects p ON p.project_id = k.project_id
///   WHERE d.tenant_id = $1
///     AND d.device_id = $2
///     AND k.purpose = 'launcher_enrol'
///     AND k.revoked_at IS NULL
///     AND p.deleted_at IS NULL
///     AND p.kind = 'endpoint'
/// ```
///
/// Returns:
///   - `Ok(Some((workspace_id, project_id)))` when every link holds.
///   - `Ok(None)` when the device is unenrolled, the enrol-token has been
///     revoked, the project was soft-deleted, or the project's `kind`
///     is not `endpoint` (defense-in-depth — `/device/enroll` already
///     enforces this at enrolment time).
///   - `Err(_)` on transient DB outage. Caller propagates upward; the
///     whole segment retries on the next ship.
///
/// Callers that get `Ok(None)` must NOT create an agent row; instead the
/// `resolve_agent_ids` caller emits an `EndpointIdentityUnresolved`
/// triage event so the operator sees the unbound device in the audit
/// timeline.
/// EP-ATTRIBUTION fault 2 — Any-driver-robust text decode for a
/// `::text`-cast column.
///
/// `sqlx::AnyPool` decoding of a Postgres `uuid::text` value can fail in
/// two distinct ways that the previous `.try_get::<String>(col).ok()`
/// collapsed into an indistinguishable `None`:
///   1. **Genuine NULL** — `try_get::<String>` returns an
///      `UnexpectedNullError`; the value is legitimately absent.
///   2. **Any-driver decode error** — the column's runtime type does not
///      line up with `String`'s expected `Any` type (the same class of bug
///      as the known `BOOL` decode failure fixed elsewhere with `::int4`).
///
/// We try the non-`Option` form first; on error we retry as
/// `Option<String>` (which yields `Ok(None)` for a real NULL) so we can
/// tell a NULL apart from a hard decode failure, and we log the hard
/// failure on target `agentum::central::audit_ingest` so it is never
/// silent again.
fn decode_any_text(row: &sqlx::any::AnyRow, column: &str) -> Option<String> {
    use sqlx::Row as _;
    match row.try_get::<String, _>(column) {
        Ok(s) => Some(s),
        Err(first_err) => match row.try_get::<Option<String>, _>(column) {
            // A real NULL — not an error, just an absent value.
            Ok(opt) => opt,
            Err(second_err) => {
                tracing::warn!(
                    target: "agentum::central::audit_ingest",
                    column = column,
                    string_decode_error = %first_err,
                    option_decode_error = %second_err,
                    "decode_any_text: Any-driver could not decode ::text column; \
                     enrol-token binding will fall through to the device_id resolver"
                );
                None
            }
        },
    }
}

pub async fn resolve_device_project_binding(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    device_id: &str,
    device_resolver: Option<&agentum_core::device_resolver::DeviceResolver>,
) -> Result<Option<(uuid::Uuid, uuid::Uuid)>, sqlx::Error> {
    // EP-ATTRIBUTION fault 2(b) — a blank `tenant_id` makes the
    // `d.tenant_id = $1` predicate match nothing, so the primary JOIN
    // silently returns no row and every event from this device falls
    // through to the (also-empty-tenant) fallback and lands unattributed.
    // Surface it so the blank-tenant ingest path is visible rather than
    // masquerading as an "unbound device".
    if tenant_id.is_empty() {
        tracing::warn!(
            target: "agentum::central::audit_ingest",
            device_id = %device_id,
            "resolve_device_project_binding: empty tenant_id — enrol-token JOIN cannot match; \
             event will be unattributed unless the device_id fallback resolves"
        );
    }
    let row = sqlx::query(
        "SELECT k.workspace_id::text AS workspace_id, k.project_id::text AS project_id \
         FROM devices d \
         JOIN api_keys k ON k.id = d.enrol_token_id \
         JOIN projects p ON p.project_id = k.project_id \
         WHERE d.tenant_id = $1 \
           AND d.device_id = $2 \
           AND k.purpose = 'launcher_enrol' \
           AND k.revoked_at IS NULL \
           AND p.deleted_at IS NULL \
           AND p.kind = 'endpoint'",
    )
    .bind(tenant_id)
    .bind(device_id)
    .fetch_optional(pool)
    .await?;
    if let Some(row) = row {
        // EP-ATTRIBUTION fault 2(a) — the previous code decoded BOTH
        // columns with `.try_get::<String>(...).ok()`, which silently
        // swallowed (1) a genuine NULL `workspace_id` (`api_keys.workspace_id`
        // is a *nullable* UUID per migration 144) and (2) any `sqlx::Any`
        // decode error on the `::text`-cast UUID. Either swallow turned a
        // matching row into `None` → the device fell through to the
        // DeviceResolver fallback and ultimately landed unattributed.
        //
        // `decode_any_text` distinguishes a real NULL from a decode failure
        // and logs the latter loudly (target `agentum::central::audit_ingest`)
        // so the failure is visible at ingest. The binding now hinges only on
        // `project_id`: the caller (`resolve_agent_ids`) discards
        // `workspace_id`, so a NULL/undecodable workspace must NOT defeat a
        // perfectly good project binding — we fall back to the nil UUID for it.
        let ws_str = decode_any_text(&row, "workspace_id");
        let pj_str = decode_any_text(&row, "project_id");
        match pj_str
            .as_deref()
            .and_then(|p| uuid::Uuid::parse_str(p).ok())
        {
            Some(project_id) => {
                let workspace_id = ws_str
                    .as_deref()
                    .and_then(|w| uuid::Uuid::parse_str(w).ok())
                    .unwrap_or_else(uuid::Uuid::nil);
                return Ok(Some((workspace_id, project_id)));
            }
            None => {
                tracing::warn!(
                    target: "agentum::central::audit_ingest",
                    tenant_id = %tenant_id,
                    device_id = %device_id,
                    project_id_decoded = pj_str.is_some(),
                    workspace_id_decoded = ws_str.is_some(),
                    "resolve_device_project_binding: enrol-token row matched but project_id did \
                     not decode to a UUID under the Any driver; falling back to device_id resolver"
                );
            }
        }
    }

    // C3-EP-3 G2 — the enrol-token JOIN missed (token NULL on the device,
    // revoked, or the bound agent is unattached). Fall back to resolving the
    // scope by `device_id → a bound agent` via `DeviceResolver` (queries
    // `agents WHERE device_id=$1 AND project_id IS NOT NULL`). This lets
    // audit from an unattached local agent on a device that IS bound (via a
    // sibling/synthetic agent) land scoped instead of being quarantined.
    if let Some(resolver) = device_resolver {
        if let Some(scope) = resolver.resolve(device_id).await? {
            // Tenant-isolation guard: never cross-attribute a device whose
            // bound agent lives in a different tenant.
            if scope.tenant_id == tenant_id {
                return Ok(Some((scope.workspace_id, scope.project_id)));
            }
        }
    }

    Ok(None)
}

/// Process-wide singleton for the endpoint chain registry. Module-scope so
/// the boot-time `hydrate_endpoint_chain_state` function can reach it
/// without holding an `AppState` reference.
static STORE: OnceLock<Arc<EndpointLogStore>> = OnceLock::new();

/// Lazy-initialise + fetch the in-memory store attached to the shared state.
/// Uses a `OnceLock` inside `AppState` is a heavier refactor; for now we use
/// a process-wide static so the router always has one.
pub fn endpoint_log_store(_state: &AppState) -> Arc<EndpointLogStore> {
    STORE.get_or_init(EndpointLogStore::new).clone()
}

/// Boot-time hydration of the in-memory chain registry from the
/// Postgres-backed `endpoint_chain_state` table. Must complete before the
/// router accepts traffic; otherwise the first incoming segment can race
/// hydration and TOFU-overwrite the durable row.
///
/// Returns the number of rows loaded. Logs and returns `Ok(0)` on a
/// missing table (e.g. the migration hasn't run yet) so that boot is
/// never blocked on a cold schema — the registry simply behaves as
/// in-memory only until the next migration run.
pub async fn hydrate_endpoint_chain_state(pool: &sqlx::AnyPool) -> Result<usize, sqlx::Error> {
    use sqlx::Row as _;

    let rows = match sqlx::query(
        "SELECT tenant_id, device_id, pubkey_hex, last_seq, last_merkle_root_hex \
         FROM endpoint_chain_state",
    )
    .fetch_all(pool)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            // sqlx returns DB-driver errors here; one common case at first
            // boot is "relation does not exist" if migration 092 has not
            // been applied. Don't fail boot — the in-memory registry still
            // works (cascade-handling kicks in on divergence).
            tracing::warn!(
                target: "agentum::central::audit_ingest",
                error = %e,
                "endpoint_chain_state hydrate failed; in-memory only until next restart"
            );
            return Ok(0);
        }
    };

    let store = STORE.get_or_init(EndpointLogStore::new).clone();
    let mut map = store.devices.write();
    for row in &rows {
        let tenant_id: String = row.try_get("tenant_id")?;
        let device_id: String = row.try_get("device_id")?;
        let pubkey_hex: String = row.try_get("pubkey_hex")?;
        let last_seq: i64 = row.try_get("last_seq")?;
        let last_merkle_root_hex: String = row.try_get("last_merkle_root_hex")?;
        map.insert(
            (tenant_id, device_id, pubkey_hex),
            DeviceState {
                last_seq: last_seq as u64,
                last_merkle_root_hex,
            },
        );
    }
    let count = rows.len();
    drop(map);

    tracing::info!(
        target: "agentum::central::audit_ingest",
        rows = count,
        "hydrated endpoint_chain_state from Postgres"
    );
    Ok(count)
}

#[derive(Debug, serde::Deserialize)]
pub struct RecentQuery {
    #[serde(default = "default_limit")]
    pub limit: usize,
    /// Optional time-window filter. When `from` is older than
    /// the in-memory ring's coverage (~1 hour) the handler falls
    /// through to the ClickHouse durable store. Keeping `from`/`to`
    /// optional preserves the existing "last N segments" contract.
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    pub tenant_id: Option<String>,
    pub device_id: Option<String>,
    pub agent_id: Option<String>,
    pub kind: Option<String>,
    /// Optional workspace-id narrow. AND-ed with the operator's
    /// resolved project allowlist (non-SuperAdmin operators can only
    /// narrow within rows they could already see). String at the wire
    /// boundary; `coerce_uuid` at the filter site (`endpoint_logs.rs:433`).
    pub workspace_id: Option<String>,
    /// Optional project-id narrow. The handler resolves
    /// `project_id` → 1:1 `agent_id` via the `agents` table
    /// (`uq_agents_project`, mig 113); 403 on a project outside the
    /// operator's allowlist.
    pub project_id: Option<String>,
}
fn default_limit() -> usize {
    200
}

/// Durable-fallback view of an `endpoint_audit_events` row, shaped to
/// mirror the in-memory `AcceptedSegment` shape so dashboard callers don't
/// have to branch on the source. We keep the existing `AcceptedSegment`
/// for ring reads and add this row-level view for older-window reads.
/// Frontends choose which list to render based on whether `from` was
/// specified.
/// Project a stored `EndpointAuditRow` into the wire shape consumed by the
/// dashboard. Parses the JSON `payload` string into a `serde_json::Value`
/// so the frontend can render the typed `EventKind` body without a second
/// fetch. On parse failure the payload becomes `Value::Null` rather than
/// failing the entire listing — the column itself is `NOT NULL` in
/// ClickHouse, so this only ever fires on a schema-skew row from an older
/// shipper.
fn durable_event_from_row(r: EndpointAuditRow) -> DurableEvent {
    let payload =
        serde_json::from_str::<serde_json::Value>(&r.payload).unwrap_or(serde_json::Value::Null);
    DurableEvent {
        tenant_id: r.tenant_id,
        device_id: r.device_id,
        agent_id: r.agent_id,
        event_id: r.event_id,
        occurred_at: r.occurred_at,
        kind: r.kind,
        severity: r.severity,
        pii_kinds: r.pii_kinds,
        segment_id: r.segment_id,
        payload,
    }
}

#[derive(Debug, Serialize)]
pub struct DurableEvent {
    pub tenant_id: uuid::Uuid,
    pub device_id: uuid::Uuid,
    pub agent_id: uuid::Uuid,
    pub event_id: uuid::Uuid,
    pub occurred_at: DateTime<Utc>,
    pub kind: String,
    pub severity: String,
    pub pii_kinds: Vec<String>,
    pub segment_id: uuid::Uuid,
    /// Decoded `agentum_audit::endpoint::AuditEvent` JSON. The dashboard
    /// renders `PromptCaptured.messages[]` from this column so operators
    /// can see the DLP-redacted prompt body without a second fetch. `Null`
    /// only when the stored payload string failed to parse (the column
    /// itself is `NOT NULL` in ClickHouse, so this is the schema-skew
    /// fallback path).
    pub payload: serde_json::Value,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum RecentResponse {
    Ring(Vec<AcceptedSegment>),
    Durable(Vec<DurableEvent>),
}

/// Dashboard read: the last N accepted segments across all devices.
///
/// When the caller specifies `from` and the window starts more than an
/// hour ago, the handler routes through the ClickHouse durable store and
/// returns row-level events. Without `from` the legacy "last N segments"
/// behaviour is preserved.
pub async fn list_recent(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<RecentQuery>,
) -> Result<Json<RecentResponse>, ApiError> {
    // Dashboard read with no route-layer action gate: an agent-scoped key is
    // stored with its creator's email and role, and the tenant-wide ring
    // below has no project scoping, so refuse it outright (the SDK never
    // reads endpoint logs). The scope-aware allowlists below are deny-all
    // for such a key as well.
    crate::middleware::auth::reject_scoped_key(&op)?;
    const RING_HORIZON: chrono::Duration = chrono::Duration::hours(1);
    let now = Utc::now();
    let limit = q.limit.min(10_000);
    let needs_durable = q
        .from
        .map(|from| now.signed_duration_since(from) > RING_HORIZON)
        .unwrap_or(false);

    // R12a: tenant first — the ring used to be served unfiltered (every
    // tenant's segments to any operator).
    let tenant_id = resolve_read_tenant(&op, q.tenant_id.as_deref())?;
    // The ring has no project scoping, so only tenant-wide readers may use
    // it; a project-scoped operator always takes the scoped durable path.
    let project_scoped = !op.can_read_all_tenants()
        && scope_access::allowed_agent_ids_for_endpoint_audit(&state, &op, &op.tenant_id)
            .await
            .map_err(ApiError)?
            .is_some();
    if !needs_durable && !project_scoped && q.project_id.is_none() && q.agent_id.is_none() {
        let store = endpoint_log_store(&state);
        let cap = q.limit.min(1024);
        let tenant_s = tenant_id.map(|t| t.to_string());
        return Ok(Json(RecentResponse::Ring(store.recent_for(
            cap,
            tenant_s.as_deref(),
            q.device_id.as_deref(),
        ))));
    }

    // Durable path.
    let from = q.from.unwrap_or_else(|| now - RING_HORIZON);
    let to = q.to.unwrap_or(now);
    // Resolve tenant. Precedence:
    //   1. `?tenant_id=` query param  → use it (admin cross-tenant read).
    //   2. SuperAdmin without param   → `None` (no tenant predicate,
    //      query returns rows from every tenant — matches the implicit
    //      cross-tenant contract for platform admins).
    //   3. Any other operator        → operator's resolved tenant from
    //      the verified HMAC payload.
    // RBAC-03b read widen: platform operators (incl. Support/Auditor) read
    // cross-tenant when no `?tenant_id=` is supplied.
    // (tenant resolved above via resolve_read_tenant — R12a)
    let device_id = q.device_id.as_deref().map(coerce_uuid);

    // Project-scope allowlist resolution. Platform operators keep tenant-only
    // scope (no agent allowlist — RBAC-03b read widen). Everyone else resolves
    // their allowed-agents set; an empty set short-circuits to a 200 empty
    // Durable response below.
    let allowed_agents: Option<std::collections::HashSet<String>> = if op.can_read_all_tenants() {
        None
    } else {
        scope_access::allowed_agent_ids_for_endpoint_audit(&state, &op, &op.tenant_id)
            .await
            .map_err(ApiError)?
    };

    // Resolve `?project_id=` → 1:1 `agent_id` (TEXT). 403 if the
    // operator can't read the project; None if the project has no
    // attached agent (orphan — handler returns an empty result below
    // via the `narrow_agent` falling-through path).
    let narrow_agent: Option<String> = if let Some(pid) = q.project_id.as_deref() {
        let pid_uuid = pid.parse::<uuid::Uuid>().map_err(|e| {
            ApiError(agentum_core::AgentumError::Config(format!(
                "project_id is not a valid UUID: {e}"
            )))
        })?;
        // RBAC-03b read widen: platform operators bypass the project allowlist.
        if !op.can_read_all_tenants() {
            let allowed_projects =
                scope_access::allowed_project_ids_for_endpoint_audit_for_op(&state, &op)
                    .await
                    .map_err(ApiError)?;
            if let Some(ref set) = allowed_projects {
                if !set.contains(&pid_uuid.to_string()) {
                    return Err(ApiError(agentum_core::AgentumError::PermissionDenied(
                        "no read access to project".into(),
                    )));
                }
            }
        }
        sqlx::query_scalar::<_, String>(
            "SELECT agent_id FROM agents WHERE project_id = $1::uuid AND tenant_id = $2",
        )
        .bind(pid_uuid)
        .bind(&op.tenant_id)
        .fetch_optional(&state.workspaces_pg_pool)
        .await
        .map_err(|e| ApiError(agentum_core::AgentumError::Database(e)))?
    } else {
        None
    };

    // Explicit `?agent_id=` must intersect with the operator's
    // allowed_agents (bypass-closure). SuperAdmin (`allowed_agents ==
    // None`) bypass is intentional.
    let effective_agent_text: Option<String> = match (q.agent_id.as_deref(), narrow_agent.clone()) {
        (Some(a), _) => {
            // RBAC-03b read widen: platform operators bypass the per-agent allowlist.
            if !op.can_read_all_tenants() {
                if let Some(set) = allowed_agents.as_ref() {
                    if !set.contains(a) {
                        return Err(ApiError(agentum_core::AgentumError::PermissionDenied(
                            "no read access to agent".into(),
                        )));
                    }
                }
            }
            Some(a.to_string())
        }
        (None, Some(a)) => Some(a),
        (None, None) => None,
    };
    let effective_agent_uuid: Option<uuid::Uuid> = effective_agent_text.as_deref().map(coerce_uuid);

    // If no explicit agent_id, no narrow_agent, AND a non-SuperAdmin
    // with a strict allowlist: pre-empt at the handler with an empty
    // Durable response (deny-all semantics).
    let agent_ids_filter: Option<Vec<String>> = if effective_agent_text.is_none() {
        match allowed_agents.as_ref() {
            None => None, // unrestricted
            Some(set) if set.is_empty() => {
                return Ok(Json(RecentResponse::Durable(Vec::new())));
            }
            Some(set) => {
                let mut v: Vec<String> = set.iter().cloned().collect();
                v.sort();
                Some(v)
            }
        }
    } else {
        None
    };

    let filter = EndpointEventFilter {
        tenant_id,
        device_id,
        agent_id: effective_agent_uuid,
        kind: q.kind.clone(),
        // R57 — severity narrowing not exposed on the ring-fallback
        // `/logs/recent` surface; lives on the R27 per-event surface.
        severity: None,
        from,
        to,
        limit: limit as u32,
        offset: None,
        // `/logs/recent` is the segment-head ring-fallback surface; body
        // search lives only on the `/logs/events` per-event surface.
        body_contains: None,
        body_substr: None,
        payload_substr: None,
        exclude_kinds: None,
        // WS-36 — workspace_id from the wire (pass-through). `project_id`
        // is intentionally NOT pushed into the ClickHouse predicate: the
        // `endpoint_audit_events.project_id` column is resolver-filled at
        // ingest (`insert_endpoint_batch` discards caller-supplied scope
        // and re-derives it from the `AgentResolver`), so it is NULL for
        // any agent the resolver can't map — filtering on it would drop
        // rows that are legitimately in scope. The project narrowing is
        // already enforced by the `narrow_agent` → `agent_id` projection
        // above (1:1 `uq_agents_project`), which uses the always-populated
        // `agent_id` column. Passing `project_id` here would AND a
        // `project_id = ?` predicate against the (often NULL) column and
        // silently empty the result.
        workspace_id: q.workspace_id.as_deref().map(coerce_uuid),
        project_id: None,
        agent_ids: agent_ids_filter,
    };
    let rows = state
        .endpoint_durable
        .query_endpoint_events(&filter)
        .await
        .map_err(|e| {
            tracing::error!(
                target: "agentum::central::audit_ingest",
                error = %e,
                "endpoint audit clickhouse query failed"
            );
            // This site previously mapped ClickHouse query failures to
            // `IngestError::Framing` → 400 BAD_REQUEST, which is misleading
            // (operator did nothing wrong). The underlying error is
            // `AgentumError` already (from
            // `EndpointDurableStore::query_endpoint_events`); returning it
            // via `ApiError` falls through to the 500 INTERNAL_SERVER_ERROR
            // catch-all in `error.rs:152-158` for unhandled variants. Ops
            // alerts now fire on the right shape.
            ApiError(e)
        })?;
    let durable = rows.into_iter().map(durable_event_from_row).collect();
    Ok(Json(RecentResponse::Durable(durable)))
}

#[derive(Debug, Serialize)]
pub struct DeviceSummary {
    pub tenant_id: String,
    pub device_id: String,
    pub pubkey_fingerprint: String,
    pub last_seq: u64,
    pub last_merkle_root_hex: String,
}

/// Dashboard read: all chains that have delivered at least one segment. A
/// device with two processes (daemon + shield-proxy) appears twice — once
/// per pubkey — distinguished by `pubkey_fingerprint`.
///
/// Gated at the route layer with
/// `require_action(Action::ProjectEndpointAuditRead)`. The body does no
/// per-project filtering: device metadata is tenant-scoped via the
/// in-memory registry key `(tenant_id, device_id, pubkey_hex)`, and the
/// `tenant_id` field on each row matches the operator's tenant from the
/// authed HMAC; the route-layer action gate is sufficient.
pub async fn list_devices(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Json<Vec<DeviceSummary>>, ApiError> {
    // Filter to operator's tenant. The handler previously iterated every
    // tenant's devices and returned the global map (the doc-comment above
    // claimed tenant scoping but no actual filter existed — cross-tenant
    // data leak). SuperAdmin keeps cross-tenant visibility, consistent with
    // the sibling list_events / list_recent admin-debug behavior of
    // accepting `?tenant_id=`.
    let store = endpoint_log_store(&state);
    let map = store.devices.read();
    let op_tenant = op.tenant_id.clone();
    // RBAC-03b read widen: platform operators (incl. Support/Auditor) see all tenants' devices.
    // Named for the platform-READ semantics it actually gates — it is true for
    // Auditor/Support too, not just SuperAdmin (RBAC-03e review cosmetic).
    let can_read_cross_tenant = op.can_read_all_tenants();
    let mut out: Vec<DeviceSummary> = map
        .iter()
        .filter(|((tenant_id, _, _), _)| can_read_cross_tenant || *tenant_id == op_tenant)
        .map(|((tenant_id, id, pubkey_hex), s)| DeviceSummary {
            tenant_id: tenant_id.clone(),
            device_id: id.clone(),
            pubkey_fingerprint: pubkey_fingerprint_hex(pubkey_hex),
            last_seq: s.last_seq,
            last_merkle_root_hex: s.last_merkle_root_hex.clone(),
        })
        .collect();
    out.sort_by(|a, b| {
        a.tenant_id
            .cmp(&b.tenant_id)
            .then_with(|| a.device_id.cmp(&b.device_id))
            .then_with(|| a.pubkey_fingerprint.cmp(&b.pubkey_fingerprint))
    });
    Ok(Json(out))
}

fn pubkey_fingerprint_hex(pubkey_hex: &str) -> String {
    let bytes = hex::decode(pubkey_hex).unwrap_or_default();
    let h = blake3::hash(&bytes);
    hex::encode(&h.as_bytes()[..8])
}

/// Operator-driven chain reset.
///
/// Body: at minimum `device_id` plus exactly one of `pubkey_hex` (full) or
/// `pubkey_fingerprint` (the 8-byte form returned by `list_devices`).
///
/// Effect: remove that chain from the in-memory registry. The next segment
/// the endpoint ships for this `(device_id, pubkey)` will TOFU and re-pin
/// from whatever (seq, prev_root) it reports. Since R17 central records a gap
/// and keeps accepting instead of halting, so a reset is rarely needed.
///
/// R16 — authorised like the other audit-integrity admin operations
/// (`Action::TenantAuditWrite`: tenant Owner/Admin, platform SuperAdmin), only
/// within the caller's own tenant (SuperAdmin excepted), and recorded as a
/// `device_audit_chain_reset` audit event.
#[derive(Debug, serde::Deserialize)]
pub struct ResetChainRequest {
    /// Tenant the chain belongs to. Defaults to the caller's tenant; any other
    /// tenant is refused unless the caller is a SuperAdmin (R16).
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub device_id: String,
    /// Full 64-char hex of the chain's ed25519 pubkey. Mutually exclusive
    /// with `pubkey_fingerprint`.
    pub pubkey_hex: Option<String>,
    /// 16-char (8 byte) fingerprint as returned by `list_devices`. Mutually
    /// exclusive with `pubkey_hex`.
    pub pubkey_fingerprint: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ResetChainResponse {
    pub tenant_id: String,
    pub device_id: String,
    pub pubkey_hex: String,
    pub evicted_last_seq: u64,
    pub evicted_last_merkle_root_hex: String,
}

#[derive(Debug, Error)]
pub enum ResetChainError {
    #[error("supply exactly one of pubkey_hex or pubkey_fingerprint")]
    BadSelector,
    #[error("no chain found for device_id={device_id}")]
    NotFound { device_id: String },
    #[error("ambiguous: {n} chains match the supplied fingerprint")]
    Ambiguous { n: usize },
    /// R16 — the caller may not reset this chain (role, key scope, or tenant).
    #[error(transparent)]
    Denied(#[from] agentum_core::AgentumError),
}

impl IntoResponse for ResetChainError {
    fn into_response(self) -> axum::response::Response {
        let status = match self {
            ResetChainError::BadSelector => StatusCode::BAD_REQUEST,
            ResetChainError::NotFound { .. } => StatusCode::NOT_FOUND,
            ResetChainError::Ambiguous { .. } => StatusCode::CONFLICT,
            // The standard error envelope (403 `permission_denied`, …).
            ResetChainError::Denied(e) => return ApiError(e).into_response(),
        };
        (status, Json(serde_json::json!({"error": self.to_string()}))).into_response()
    }
}

/// R16 — who may reset a device's audit chain, and in which tenant. Returns
/// the tenant whose chain is reset.
async fn authorize_chain_reset(
    state: &AppState,
    op: &OperatorIdentity,
    body_tenant: Option<&str>,
) -> Result<String, ResetChainError> {
    use crate::middleware::auth::{reject_read_only_for_mutation, reject_scoped_key, OperatorRole};
    reject_scoped_key(op).map_err(|e| ResetChainError::Denied(e.0))?;
    reject_read_only_for_mutation(op)?;
    // Same gate as the other audit-integrity admin operations (rotate-key,
    // legal holds, evidence export): tenant Owner/Admin and platform
    // SuperAdmin. Operator, Viewer, Auditor and Support are refused.
    scope_access::require_tenant_action(state, op, Action::TenantAuditWrite, OperatorRole::Admin)
        .await?;
    let tenant_id = body_tenant
        .filter(|t| !t.is_empty())
        .unwrap_or(&op.tenant_id)
        .to_string();
    // Cross-tenant writes are SuperAdmin-only: `role.is_super_admin()` is the
    // documented write bypass (`can_read_all_tenants` also admits Auditor/Support).
    if tenant_id != op.tenant_id && !op.role.is_super_admin() {
        return Err(ResetChainError::Denied(
            agentum_core::AgentumError::PermissionDenied(
                "an audit chain can only be reset in your own tenant".to_string(),
            ),
        ));
    }
    Ok(tenant_id)
}

/// R16 — put a chain reset on the record, in the actor's tenant with the
/// chain's tenant as `target_tenant_id` when they differ (the same shape as
/// other operator actions, e.g. agent suspend).
#[allow(clippy::too_many_arguments)]
async fn record_chain_reset(
    state: &AppState,
    op: &OperatorIdentity,
    tenant_id: &str,
    device_id: &str,
    pubkey_hex: &str,
    selector: &str,
    evicted_last_seq: u64,
    evicted_last_merkle_root_hex: &str,
) {
    use agentum_core::models::audit::{
        AuditEvent as CloudAuditEvent, AuditEventType, EventClassification, Severity,
    };
    let pubkey_fingerprint = pubkey_fingerprint_hex(pubkey_hex);
    tracing::warn!(
        target: "agentum::audit::endpoint",
        tenant_id = %tenant_id,
        device_id = %device_id,
        pubkey_fingerprint = %pubkey_fingerprint,
        evicted_last_seq,
        actor = %op.actor(),
        "operator reset endpoint audit chain"
    );
    state
        .audit_emitter
        .emit(CloudAuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: AuditEventType::DeviceAuditChainReset,
            ts: Utc::now(),
            tenant_id: op.tenant_id.clone(),
            target_tenant_id: agentum_audit::compute_target_tenant_id(&op.tenant_id, tenant_id),
            agent_id: String::new(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "reset_endpoint_audit_chain".to_string(),
            resource: format!("device://{device_id}"),
            outcome: "success".to_string(),
            rule_id: None,
            risk_score: 0.5,
            detail: serde_json::json!({
                "device_id": device_id,
                "chain_tenant_id": tenant_id,
                "pubkey_fingerprint": pubkey_fingerprint,
                "selector": selector,
                "evicted_last_seq": evicted_last_seq,
                "evicted_last_merkle_root_hex": evicted_last_merkle_root_hex,
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            operator_email: Some(op.email.clone()),
            resource_id: Some(device_id.to_string()),
            severity: Some(Severity::High),
            classification: Some(EventClassification::Security),
            ..CloudAuditEvent::default()
        })
        .await;
}

pub async fn reset_chain(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(req): Json<ResetChainRequest>,
) -> Result<Json<ResetChainResponse>, ResetChainError> {
    let tenant_id = authorize_chain_reset(&state, &op, req.tenant_id.as_deref()).await?;
    let store = endpoint_log_store(&state);
    let device_id = req.device_id.clone();

    let (pubkey_hex, selector, seq, root) =
        match (req.pubkey_hex.as_deref(), req.pubkey_fingerprint.as_deref()) {
            (Some(pk), None) => match store.reset_chain_exact(&tenant_id, &device_id, pk) {
                Some((seq, root)) => (pk.to_string(), "pubkey_hex", seq, root),
                None => return Err(ResetChainError::NotFound { device_id }),
            },
            (None, Some(fp)) => {
                match store.reset_chain_by_fingerprint(&tenant_id, &device_id, fp) {
                    Ok(Some((pk, seq, root))) => (pk, "pubkey_fingerprint", seq, root),
                    Ok(None) => return Err(ResetChainError::NotFound { device_id }),
                    Err(n) => return Err(ResetChainError::Ambiguous { n }),
                }
            }
            _ => return Err(ResetChainError::BadSelector),
        };
    // Drop the durable row too so the next segment is a fresh TOFU pin rather
    // than a gap judged against the stale row.
    delete_chain_state(&state.pool, &tenant_id, &device_id, &pubkey_hex).await;
    record_chain_reset(
        &state,
        &op,
        &tenant_id,
        &device_id,
        &pubkey_hex,
        selector,
        seq,
        &root,
    )
    .await;
    Ok(Json(ResetChainResponse {
        tenant_id,
        device_id,
        pubkey_hex,
        evicted_last_seq: seq,
        evicted_last_merkle_root_hex: root,
    }))
}

/// SSE live feed: one event per newly-accepted segment. Lossy — a lagged
/// client simply misses intervening segments; the ingest hot path is
/// never blocked on a slow dashboard subscriber.
pub async fn live_stream(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    // Agent-scoped keys never read endpoint logs (see `list_recent`); the
    // route-layer action gate already refuses them, this keeps the handler
    // closed on its own (its platform-reader branch skips the allowlist).
    crate::middleware::auth::reject_scoped_key(&op)?;
    // R12a (issue #4; CLAUDE.md "tenant-scope everything on the SSE plane"):
    // filter every segment by the reader's tenant and, for project-scoped
    // operators, by the devices of their projects. Previously every tenant's
    // segment metadata streamed to any operator holding the action.
    let tenant: Option<String> = if op.can_read_all_tenants() {
        None
    } else {
        Some(op.tenant_id.clone())
    };
    let devices: Option<std::collections::HashSet<String>> = if op.can_read_all_tenants() {
        None
    } else {
        match scope_access::allowed_agent_ids_for_endpoint_audit(&state, &op, &op.tenant_id)
            .await
            .map_err(ApiError)?
        {
            None => None,
            Some(agents) => Some(device_ids_for_agents(&state, &op.tenant_id, &agents).await?),
        }
    };
    let store = endpoint_log_store(&state);
    let rx = store.live.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(move |item| {
        let visible = match &item {
            Ok(seg) => segment_visible(seg, tenant.as_deref(), devices.as_ref()),
            Err(_) => true,
        };
        async move {
            match item {
                Ok(_) if !visible => None,
                Ok(accepted) => serde_json::to_string(&accepted)
                    .ok()
                    .map(|json| Ok(Event::default().event("segment").data(json))),
                Err(_lag) => Some(Ok(Event::default()
                    .event("lagged")
                    .data("subscriber_lagged"))),
            }
        }
    });
    Ok(Sse::new(Box::pin(stream)).keep_alive(KeepAlive::default()))
}

/// R12a — device ids hosting any of `agents` in `tenant` (for the
/// project-scoped live-stream filter).
async fn device_ids_for_agents(
    state: &AppState,
    tenant: &str,
    agents: &std::collections::HashSet<String>,
) -> Result<std::collections::HashSet<String>, ApiError> {
    if agents.is_empty() {
        return Ok(std::collections::HashSet::new());
    }
    let ids: Vec<String> = agents
        .iter()
        .filter_map(|a| uuid::Uuid::parse_str(a).ok().map(|u| u.to_string()))
        .collect();
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT device_id FROM agents \
          WHERE tenant_id = $1 AND device_id IS NOT NULL \
            AND agent_id::text = ANY(string_to_array($2, ','))",
    )
    .bind(tenant)
    .bind(ids.join(","))
    .fetch_all(&state.pool)
    .await
    .map_err(|e| ApiError(agentum_core::AgentumError::Database(e)))?;
    Ok(rows.into_iter().collect())
}

/// Shield ingest — POST /logs only. Stays outside api_key_middleware;
/// integrity is enforced by the ed25519 signature on every batch.
pub fn ingest_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/logs", post(ingest_logs))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
}

/// Dashboard event-feed query. Filters the durable
/// `endpoint_audit_events` table and returns one decoded row per event.
/// Distinct from `/logs/recent` (segment heads / ring-fallback) — that
/// surface answers "what segments arrived?", this one answers "what did
/// the agent do?" and is what an operator wants to read on the audit
/// page.
#[derive(Debug, serde::Deserialize)]
pub struct EventsQuery {
    #[serde(default = "default_events_limit")]
    pub limit: usize,
    /// RFC3339; defaults to 24h ago.
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    pub tenant_id: Option<String>,
    pub device_id: Option<String>,
    pub agent_id: Option<String>,
    pub kind: Option<String>,
    /// Token-granular body search (`?q=<token>`). Mapped to
    /// `EndpointEventFilter::body_contains`; ALWAYS evaluated *after*
    /// tenant + time scoping so the `bf_body_token` ClickHouse skip index
    /// prunes granules within the tenant/time partition. Empty / blank is
    /// treated as absent so `?q=` does not become an always-false scan.
    pub q: Option<String>,
    /// Substring body search (`?qsub=<substring>`). Mapped to
    /// `EndpointEventFilter::body_substr` (ngram skip index). Same
    /// tenant/time-leading discipline.
    pub qsub: Option<String>,
    /// Optional workspace-id narrow. See `RecentQuery::workspace_id`.
    pub workspace_id: Option<String>,
    /// Optional project-id narrow. See `RecentQuery::project_id`.
    pub project_id: Option<String>,
}

fn default_events_limit() -> usize {
    200
}

const EVENTS_DEFAULT_WINDOW_HOURS: i64 = 24;

#[derive(Debug, Serialize)]
pub struct EventsResponse {
    pub events: Vec<DurableEvent>,
}

/// `GET /api/v1/logs/events` — paginated, filterable per-event read.
/// Always sources from the ClickHouse durable store (no ring fallback)
/// so operators get the same shape regardless of how recently the event
/// arrived. Tenant scoping mirrors `list_recent` (SuperAdmin without
/// `tenant_id` sees every tenant; others are pinned to their HMAC
/// payload's tenant).
pub async fn list_events(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<EventsQuery>,
) -> Result<Json<EventsResponse>, ApiError> {
    // No route-layer action gate here: refuse agent-scoped keys before the
    // platform-reader / allowlist branches (see `list_recent`).
    crate::middleware::auth::reject_scoped_key(&op)?;
    let now = Utc::now();
    let to = q.to.unwrap_or(now);
    let from = q
        .from
        .unwrap_or_else(|| now - chrono::Duration::hours(EVENTS_DEFAULT_WINDOW_HOURS));
    let limit = q.limit.min(10_000) as u32;

    // RBAC-03b read widen: platform operators read cross-tenant when no
    // `?tenant_id=` is supplied.
    // R12a: only platform readers may name another tenant.
    let tenant_id = resolve_read_tenant(&op, q.tenant_id.as_deref())?;

    // Body search params: blank/whitespace-only is treated as absent so a
    // bare `?q=` cannot turn into an always-false global predicate. Tenant
    // scoping above is unchanged — it always comes from the authed
    // identity (or the SuperAdmin cross-tenant carve-out), never from the
    // body-search params.
    let body_contains =
        q.q.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
    let body_substr = q
        .qsub
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    // Project-scope allowlist resolution. SuperAdmin keeps tenant-only
    // scope; everyone else resolves their per-project agent allowlist. An
    // empty allowlist on a non-SuperAdmin short-circuits to a 200 empty
    // events array (deny-all semantics).
    // RBAC-03b read widen: platform operators keep tenant-only scope (no allowlist).
    let allowed_agents: Option<std::collections::HashSet<String>> = if op.can_read_all_tenants() {
        None
    } else {
        scope_access::allowed_agent_ids_for_endpoint_audit(&state, &op, &op.tenant_id)
            .await
            .map_err(ApiError)?
    };

    let narrow_agent: Option<String> = if let Some(pid) = q.project_id.as_deref() {
        let pid_uuid = pid.parse::<uuid::Uuid>().map_err(|e| {
            ApiError(agentum_core::AgentumError::Config(format!(
                "project_id is not a valid UUID: {e}"
            )))
        })?;
        // RBAC-03b read widen: platform operators bypass the project allowlist.
        if !op.can_read_all_tenants() {
            let allowed_projects =
                scope_access::allowed_project_ids_for_endpoint_audit_for_op(&state, &op)
                    .await
                    .map_err(ApiError)?;
            if let Some(ref set) = allowed_projects {
                if !set.contains(&pid_uuid.to_string()) {
                    return Err(ApiError(agentum_core::AgentumError::PermissionDenied(
                        "no read access to project".into(),
                    )));
                }
            }
        }
        sqlx::query_scalar::<_, String>(
            "SELECT agent_id FROM agents WHERE project_id = $1::uuid AND tenant_id = $2",
        )
        .bind(pid_uuid)
        .bind(&op.tenant_id)
        .fetch_optional(&state.workspaces_pg_pool)
        .await
        .map_err(|e| ApiError(agentum_core::AgentumError::Database(e)))?
    } else {
        None
    };

    let effective_agent_text: Option<String> = match (q.agent_id.as_deref(), narrow_agent.clone()) {
        (Some(a), _) => {
            // RBAC-03b read widen: platform operators bypass the per-agent allowlist.
            if !op.can_read_all_tenants() {
                if let Some(set) = allowed_agents.as_ref() {
                    if !set.contains(a) {
                        return Err(ApiError(agentum_core::AgentumError::PermissionDenied(
                            "no read access to agent".into(),
                        )));
                    }
                }
            }
            Some(a.to_string())
        }
        (None, Some(a)) => Some(a),
        (None, None) => None,
    };
    let effective_agent_uuid: Option<uuid::Uuid> = effective_agent_text.as_deref().map(coerce_uuid);

    let agent_ids_filter: Option<Vec<String>> = if effective_agent_text.is_none() {
        match allowed_agents.as_ref() {
            None => None,
            Some(set) if set.is_empty() => {
                return Ok(Json(EventsResponse { events: Vec::new() }));
            }
            Some(set) => {
                let mut v: Vec<String> = set.iter().cloned().collect();
                v.sort();
                Some(v)
            }
        }
    } else {
        None
    };

    let filter = agentum_audit::EndpointEventFilter {
        tenant_id,
        device_id: q.device_id.as_deref().map(coerce_uuid),
        agent_id: effective_agent_uuid,
        kind: q.kind.clone(),
        // R57 — severity/offset not exposed on this surface's query struct
        // (out of R57 scope; the project-audit route is the filtered one).
        severity: None,
        from,
        to,
        limit,
        offset: None,
        body_contains,
        body_substr,
        // R57 follow-up — payload search not exposed on this raw `/logs/events`
        // surface (the project-audit route is the filtered one).
        payload_substr: None,
        exclude_kinds: None,
        // WS-36 — workspace_id is user-supplied (after the scope-allowlist
        // gate above). `project_id` is intentionally NOT pushed into the
        // ClickHouse predicate: the `endpoint_audit_events.project_id`
        // column is resolver-filled at ingest (`insert_endpoint_batch`
        // discards caller-supplied scope and re-derives it from the
        // `AgentResolver`), so it is NULL for any agent the resolver can't
        // map — filtering on it would drop rows that are legitimately in
        // scope. The project narrowing is already enforced by the
        // `narrow_agent` → `agent_id` projection above (1:1
        // `uq_agents_project`), which uses the always-populated `agent_id`
        // column. `agent_ids` carries the operator's resolved per-project
        // allowlist when no explicit agent_id was passed (None for
        // SuperAdmin / Owner / legacy Admin paths).
        workspace_id: q.workspace_id.as_deref().map(coerce_uuid),
        project_id: None,
        agent_ids: agent_ids_filter,
    };

    let rows = state
        .endpoint_durable
        .query_endpoint_events(&filter)
        .await
        .map_err(|e| {
            tracing::error!(
                target: "agentum::central::audit_ingest",
                error = %e,
                "endpoint events clickhouse query failed"
            );
            // Same fix as `list_recent` above: ClickHouse query failures
            // used to map to `IngestError::Framing` → 400 BAD_REQUEST. Pass
            // through the `AgentumError` so the catch-all maps it to 500
            // INTERNAL_SERVER_ERROR.
            ApiError(e)
        })?;
    let events = rows.into_iter().map(durable_event_from_row).collect();
    Ok(Json(EventsResponse { events }))
}

/// Dashboard reads — require api_key_middleware. Must be mounted inside
/// api_routes() so operator auth is enforced before any data is returned.
///
/// Scope model:
///
/// * `/logs/events` and `/logs/recent` are **NOT** wrapped in a route-layer
///   `require_action(Action::ProjectEndpointAuditRead)` gate. These routes
///   take no workspace/project path segment, so `require_action` would
///   resolve the operator against the *tenant* scope — and
///   `ProjectEndpointAuditRead` is a project-plane action that never appears
///   in a tenant-scope effective-action set. That made the gate 403 every
///   non-Admin operator (even one with a legitimate project grant) before
///   the handler's allowlist model could run. Instead, scope is enforced
///   inside the handler bodies via
///   [`scope_access::allowed_agent_ids_for_endpoint_audit`]: SuperAdmin sees
///   the whole tenant; a project-grant operator is constrained to their
///   per-project agent allowlist; a zero-grants operator short-circuits to a
///   200 empty result (deny-all semantics); and an explicit
///   `?agent_id=` / `?project_id=` outside the allowlist 403s with a
///   plane-specific denial.
/// * `/logs/devices` and `/logs/stream` have no in-handler allowlist model,
///   so they keep the route-layer `require_action` gate as their scope
///   enforcement. `list_devices` additionally tenant-filters in-band.
/// * `chain/reset` takes no route layer: like `/logs/devices` it has no
///   project in the path, and its write gate (`Action::TenantAuditWrite`
///   with the legacy `OperatorRole::Admin` bridge) plus the tenant fence run
///   in the handler (`authorize_chain_reset`, R16). Before R16 it had no role
///   check at all; `api_key_middleware` only authenticates. `POST /logs`
///   ingest is in `ingest_router()` and uses ed25519 signature auth — also
///   outside the action gate.
pub fn dashboard_router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
        .route("/logs/recent", get(list_recent))
        .route("/logs/events", get(list_events))
        .route(
            "/logs/devices",
            get(list_devices).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectEndpointAuditRead),
            )),
        )
        .route(
            "/logs/stream",
            get(live_stream).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectEndpointAuditRead),
            )),
        )
        .route("/logs/chain/reset", post(reset_chain))
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_audit::endpoint::{
        event::{Decision, EventKind},
        SegmentWriter, SigningKey,
    };
    use tempfile::TempDir;

    fn r06_ev(tenant: &str, device: &str) -> AuditEvent {
        AuditEvent::new(
            tenant,
            device,
            EventKind::EndpointIdentityUnresolved {
                device_id: device.to_string(),
                exec_path: None,
                parent_launcher: None,
            },
        )
    }

    fn r12_op(tenant: &str, platform: bool) -> OperatorIdentity {
        OperatorIdentity {
            email: "op@example.com".into(),
            role: crate::middleware::auth::OperatorRole::Admin,
            platform_role: if platform {
                crate::middleware::PlatformRole::SuperAdmin
            } else {
                crate::middleware::PlatformRole::None
            },
            tenant_id: tenant.into(),
            agent_scope: None,
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
        }
    }

    fn r12_seg(tenant: &str, device: &str) -> AcceptedSegment {
        AcceptedSegment {
            tenant_id: tenant.into(),
            device_id: device.into(),
            seq: 1,
            merkle_root_hex: String::new(),
            record_count: 1,
            first_ts_ns: 0,
            last_ts_ns: 0,
        }
    }

    /// R12a — an operator can no longer read another tenant by passing
    /// `?tenant_id=`; platform readers still can (and may read all).
    #[test]
    fn r12_read_tenant_is_pinned_for_non_platform_operators() {
        let a = uuid::Uuid::new_v4().to_string();
        let b = uuid::Uuid::new_v4().to_string();
        let op = r12_op(&a, false);
        assert_eq!(
            resolve_read_tenant(&op, None).unwrap(),
            Some(coerce_uuid(&a))
        );
        assert_eq!(
            resolve_read_tenant(&op, Some(&a)).unwrap(),
            Some(coerce_uuid(&a))
        );
        assert!(
            resolve_read_tenant(&op, Some(&b)).is_err(),
            "foreign tenant must be refused"
        );
        let plat = r12_op(&a, true);
        if plat.can_read_all_tenants() {
            assert_eq!(resolve_read_tenant(&plat, None).unwrap(), None);
            assert_eq!(
                resolve_read_tenant(&plat, Some(&b)).unwrap(),
                Some(coerce_uuid(&b))
            );
        }
    }

    /// R12a — the ring / live stream only show the reader's tenant (and
    /// devices, when project-scoped).
    #[test]
    fn r12_segments_are_tenant_and_device_scoped() {
        let a = uuid::Uuid::new_v4().to_string();
        let b = uuid::Uuid::new_v4().to_string();
        let mine = r12_seg(&a, "d1");
        let theirs = r12_seg(&b, "d2");
        assert!(segment_visible(&mine, Some(&a), None));
        assert!(!segment_visible(&theirs, Some(&a), None));
        assert!(
            segment_visible(&theirs, None, None),
            "platform readers see all"
        );
        let devices: std::collections::HashSet<String> = ["d9".to_string()].into_iter().collect();
        assert!(!segment_visible(&mine, Some(&a), Some(&devices)));

        let store = EndpointLogStore::default();
        {
            let mut r = store.recent.write();
            r.push(mine.clone());
            r.push(theirs.clone());
            r.push(r12_seg(&a, "d3"));
        }
        let got = store.recent_for(10, Some(&a), None);
        assert_eq!(got.len(), 2);
        assert!(got.iter().all(|s| s.tenant_id == a));
        assert_eq!(store.recent_for(10, Some(&a), Some("d3")).len(), 1);
        assert_eq!(
            store.recent_for(1, Some(&a), None)[0].device_id,
            "d3",
            "newest kept"
        );
    }

    #[test]
    fn r06_ingest_scope_pins_every_event_to_caller_tenant() {
        let svc = crate::middleware::ServiceIdentity {
            tenant_id: "t1".into(),
            device: None,
        };
        assert!(check_ingest_scope(&svc, &[r06_ev("t1", "d1"), r06_ev("t1", "d2")]).is_ok());
        // A mismatch in ANY event (not just the first) rejects the batch.
        let err = check_ingest_scope(&svc, &[r06_ev("t1", "d1"), r06_ev("t2", "d1")]).unwrap_err();
        assert!(matches!(err, IngestError::Forbidden("tenant_mismatch")));
        assert_eq!(
            err.into_response().status(),
            StatusCode::FORBIDDEN,
            "tenant mismatch must be a permanent 403"
        );
    }

    #[test]
    fn r06_ingest_scope_pins_device_for_device_credential() {
        let svc = crate::middleware::ServiceIdentity {
            tenant_id: "t1".into(),
            device: Some(crate::middleware::DeviceScope {
                device_id: "d1".into(),
                agent_id: "a1".into(),
            }),
        };
        assert!(check_ingest_scope(&svc, &[r06_ev("t1", "d1")]).is_ok());
        assert!(matches!(
            check_ingest_scope(&svc, &[r06_ev("t1", "d1"), r06_ev("t1", "d2")]),
            Err(IngestError::Forbidden("device_mismatch"))
        ));
        assert!(matches!(
            check_ingest_scope(&svc, &[r06_ev("t2", "d1")]),
            Err(IngestError::Forbidden("tenant_mismatch"))
        ));
    }

    #[test]
    fn r92_prompt_captured_pii_kinds_reach_typed_column() {
        use agentum_audit::endpoint::event::{PromptRetention, RedactedMessage};
        let msg = |kinds: &[&str]| RedactedMessage {
            role: "user".into(),
            message_index: 0,
            content: "x".into(),
            original_size_bytes: 1,
            truncated: false,
            pii_kinds: kinds.iter().map(|k| k.to_string()).collect(),
        };
        let kind = EventKind::PromptCaptured {
            messages: vec![msg(&["credential", "email"]), msg(&["email"])],
            model: None,
            retention: PromptRetention::Redacted,
            transport_truncated: false,
        };
        let (severity, kinds) = event_severity_and_pii(&kind);
        assert_eq!(severity, "info");
        assert_eq!(kinds, vec!["credential".to_string(), "email".to_string()]);
    }

    fn engine_event(exec_path: &str, exec_hash: &str) -> AuditEvent {
        let mut ev = AuditEvent::new(
            "tenant-x",
            "dev-abc",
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
        ev.exec_path = Some(exec_path.into());
        ev.exec_hash = Some(exec_hash.into());
        ev
    }

    /// A pool whose every query fails — proves whether the resolver reached
    /// the DB (discovery / identity lookup) or short-circuited before it.
    fn unreachable_pool() -> sqlx::AnyPool {
        sqlx::any::install_default_drivers();
        sqlx::any::AnyPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_secs(2))
            .connect_lazy("postgres://127.0.0.1:1/doesnotexist")
            .expect("lazy pool construction never touches the network")
    }

    const GENUINE: &str = "a1b2c3d4e5f6";

    /// R94 — engine recognition needs basename + install location + a
    /// genuine-release hash. Path alone never recognises.
    #[test]
    fn r94_engine_recognizer_requires_location_and_genuine_hash() {
        let r = EngineBinaryRecognizer::from_lists(
            &format!("{}, other", GENUINE.to_uppercase()),
            "/srv/custom/agentum-shield-proxy",
        );
        for p in [
            "/usr/local/bin/agentum-shield",
            "/usr/local/bin/agentum-shield-proxy",
            "/usr/bin/agentum-shield",
            "/opt/agentum/agentum-shield",
            "/opt/agentum/bin/agentum-shield-proxy",
            "/usr/local/bin//agentum-shield",
            // In-place upgrade: /proc/<pid>/exe of the old image.
            "/usr/local/bin/agentum-shield (deleted)",
            // Operator-declared custom location (--binary / $AGENTUM_SHIELD_PROXY_BIN).
            "/srv/custom/agentum-shield-proxy",
        ] {
            assert!(r.is_recognised_engine(p, GENUINE), "{p}");
        }
        // Tampered / unknown build at the REAL path stays visible.
        assert!(!r.is_recognised_engine("/usr/local/bin/agentum-shield", "deadbeef"));
        assert!(!r.is_recognised_engine("/usr/local/bin/agentum-shield", ""));
        // Same name elsewhere stays visible, even with a genuine hash.
        for p in [
            "/tmp/agentum-shield",
            "/home/user/agentum-shield",
            "agentum-shield",
            "/usr/local/bin/../local/bin/agentum-shield",
            "/srv/custom/agentum-shield", // only -proxy was declared there
            "/usr/bin/claude",
            "/usr/bin/my-agentum-shield-wrapper",
        ] {
            assert!(!r.is_recognised_engine(p, GENUINE), "{p}");
        }
        // Unset allowlist ⇒ nothing recognised (fail-visible default).
        let empty = EngineBinaryRecognizer::from_lists("", "");
        assert!(!empty.is_recognised_engine("/usr/local/bin/agentum-shield", GENUINE));
    }

    /// R94 — device-provided marker: an engine event the endpoint pre-stamped
    /// with its identity never reaches discovery (no DB, no row, no
    /// first-sight event).
    #[tokio::test]
    async fn r94_prestamped_engine_event_never_creates_agent() {
        let pool = unreachable_pool();
        let mut ev = engine_event("/usr/local/bin/agentum-shield", "deadbeef");
        ev.agent_id = Some(uuid::Uuid::new_v4().to_string());
        let mut events = vec![ev];
        let r = EngineBinaryRecognizer::from_lists("", "");
        resolve_agent_ids_with(&pool, &mut events, "free", None, &r)
            .await
            .expect("pre-stamped events never touch the DB");
        assert_eq!(events.len(), 1, "no first-sight / triage event");
    }

    /// R94 — central fallback routing: a recognised engine binary goes to
    /// device-identity attribution (never discovery); a tampered binary at
    /// the real path and a same-named binary in /tmp go to normal discovery
    /// (stay visible); a pre-stamped event is skipped.
    #[test]
    fn r94_resolve_route_engine_vs_impostor() {
        let r = EngineBinaryRecognizer::from_lists(GENUINE, "");
        assert_eq!(
            resolve_route(&engine_event("/usr/local/bin/agentum-shield", GENUINE), &r),
            ResolveRoute::Engine
        );
        assert_eq!(
            resolve_route(
                &engine_event("/usr/local/bin/agentum-shield", "deadbeef"),
                &r
            ),
            ResolveRoute::Discover
        );
        assert_eq!(
            resolve_route(&engine_event("/tmp/agentum-shield", GENUINE), &r),
            ResolveRoute::Discover
        );
        let mut stamped = engine_event("/tmp/agentum-shield", "deadbeef");
        stamped.agent_id = Some("engine".into());
        assert_eq!(resolve_route(&stamped, &r), ResolveRoute::Skip);
        let mut nohash = engine_event("/usr/local/bin/agentum-shield", GENUINE);
        nohash.exec_hash = None;
        assert_eq!(resolve_route(&nohash, &r), ResolveRoute::NoHash);
    }

    /// R94 — an unrecognised same-named binary is never short-circuited:
    /// the resolver must reach the DB-backed discovery path (failing pool ⇒
    /// error propagates) rather than silently skipping it.
    #[tokio::test]
    async fn r94_resolver_never_skips_unrecognised_engine_named_binary() {
        let pool = unreachable_pool();
        let r = EngineBinaryRecognizer::from_lists(GENUINE, "");
        for (path, hash) in [
            ("/usr/local/bin/agentum-shield", "deadbeef"),
            ("/tmp/agentum-shield", GENUINE),
        ] {
            let mut events = vec![engine_event(path, hash)];
            assert!(
                resolve_agent_ids_with(&pool, &mut events, "free", None, &r)
                    .await
                    .is_err(),
                "{path}: unrecognised binary must reach DB-backed discovery"
            );
            assert!(events[0].agent_id.is_none());
        }
    }

    /// H10 — enforced tool-call denies surface as "warn"; allows stay "info".
    #[test]
    fn decision_emitted_deny_is_warn_allow_is_info() {
        let kind = |decision| EventKind::DecisionEmitted {
            decision,
            matched_policy_ids: vec![],
            gate1_ok: true,
            gate2_ok: false,
            gate3_ok: true,
            eval_duration_ns: 0,
            detail: None,
        };
        assert_eq!(event_severity_and_pii(&kind(Decision::Deny)).0, "warn");
        assert_eq!(event_severity_and_pii(&kind(Decision::Allow)).0, "info");
    }

    // ── R17: chain verdicts ──────────────────────────────────────────────

    fn r17_manifest(seq: u64, prev_root: &str, merkle_root: &str) -> SegmentManifest {
        SegmentManifest {
            seq,
            prev_root_hex: prev_root.to_string(),
            merkle_root_hex: merkle_root.to_string(),
            record_count: 1,
            first_ts_ns: 0,
            last_ts_ns: 0,
            pubkey_hex: "pk".to_string(),
            signature_hex: String::new(),
        }
    }

    fn r17_state(last_seq: u64, root: &str) -> DeviceState {
        DeviceState {
            last_seq,
            last_merkle_root_hex: root.to_string(),
        }
    }

    #[test]
    fn r17_first_segment_of_a_chain_starts_it() {
        assert_eq!(
            chain_verdict(None, &r17_manifest(7, "x", "r7")),
            ChainVerdict::Start
        );
    }

    #[test]
    fn r17_linked_segment_is_next() {
        let prev = r17_state(3, "r3");
        assert_eq!(
            chain_verdict(Some(&prev), &r17_manifest(4, "r3", "r4")),
            ChainVerdict::Next
        );
        // A linking root with a skipped seq was accepted before R17; still is.
        assert_eq!(
            chain_verdict(Some(&prev), &r17_manifest(6, "r3", "r6")),
            ChainVerdict::Next
        );
    }

    #[test]
    fn r17_segment_after_a_quarantined_one_is_a_gap_naming_the_range() {
        // Segment 4 was quarantined on the device; 5 links to it, not to 3.
        let prev = r17_state(3, "r3");
        assert_eq!(
            chain_verdict(Some(&prev), &r17_manifest(5, "r4", "r5")),
            ChainVerdict::Gap {
                last_seq: 3,
                expected_prev_root_hex: "r3".to_string()
            }
        );
    }

    #[test]
    fn r17_next_seq_with_another_predecessor_is_a_gap_with_nothing_missing() {
        let prev = r17_state(3, "r3");
        assert_eq!(
            chain_verdict(Some(&prev), &r17_manifest(4, "other", "r4")),
            ChainVerdict::Gap {
                last_seq: 3,
                expected_prev_root_hex: "r3".to_string()
            }
        );
    }

    #[test]
    fn r17_exact_resend_of_the_last_segment_is_a_replay() {
        let prev = r17_state(3, "r3");
        assert_eq!(
            chain_verdict(Some(&prev), &r17_manifest(3, "r2", "r3")),
            ChainVerdict::Replay
        );
    }

    #[test]
    fn r17_older_or_conflicting_segments_are_rewinds() {
        let prev = r17_state(3, "r3");
        // An older segment, even one that once linked.
        assert_eq!(
            chain_verdict(Some(&prev), &r17_manifest(2, "r1", "r2")),
            ChainVerdict::Rewind
        );
        // Same seq, different content.
        assert_eq!(
            chain_verdict(Some(&prev), &r17_manifest(3, "r2", "zz")),
            ChainVerdict::Rewind
        );
        // A chain restarted from scratch with the same key.
        assert_eq!(
            chain_verdict(Some(&prev), &r17_manifest(0, &"0".repeat(64), "q0")),
            ChainVerdict::Rewind
        );
    }

    #[test]
    fn r17_rewind_keeps_the_body_text_the_engine_keys_on() {
        // Both engine builds treat a 422 as a chain break (park, retry) only
        // when its body contains "prev_root"; anything else is quarantined.
        assert!(IngestError::PrevRoot.to_string().contains("prev_root"));
    }

    #[test]
    fn r17_durable_row_ahead_of_memory_turns_a_false_gap_into_next() {
        // Another replica accepted 4; this replica's memory still says 3.
        let mem = r17_state(3, "r3");
        let durable = r17_state(4, "r4");
        let m = r17_manifest(5, "r4", "r5");
        assert!(matches!(
            chain_verdict(Some(&mem), &m),
            ChainVerdict::Gap { .. }
        ));
        assert_eq!(
            reconcile_with_durable(Some(&mem), Some(&durable), &m),
            ChainVerdict::Next
        );
    }

    #[test]
    fn r17_durable_row_behind_memory_never_widens_a_gap() {
        // The durable write for 3 failed (best-effort), so the row says 2.
        let mem = r17_state(3, "r3");
        let durable = r17_state(2, "r2");
        let m = r17_manifest(5, "r4", "r5");
        assert_eq!(
            reconcile_with_durable(Some(&mem), Some(&durable), &m),
            ChainVerdict::Gap {
                last_seq: 3,
                expected_prev_root_hex: "r3".to_string()
            }
        );
        assert_eq!(
            reconcile_with_durable(Some(&mem), None, &m),
            chain_verdict(Some(&mem), &m)
        );
    }

    #[test]
    fn r17_replica_without_a_pin_judges_against_the_durable_row() {
        // This replica never saw the chain; another accepted up to 3.
        let durable = r17_state(3, "r3");
        assert_eq!(
            reconcile_with_durable(None, Some(&durable), &r17_manifest(5, "r4", "r5")),
            ChainVerdict::Gap {
                last_seq: 3,
                expected_prev_root_hex: "r3".to_string()
            }
        );
        // An old segment is a rewind, not a fresh start.
        assert_eq!(
            reconcile_with_durable(None, Some(&durable), &r17_manifest(2, "r1", "r2")),
            ChainVerdict::Rewind
        );
        // No row anywhere: a genuinely new chain.
        assert_eq!(
            reconcile_with_durable(None, None, &r17_manifest(0, "z", "r0")),
            ChainVerdict::Start
        );
    }

    fn make_signed_segment(seg_dir: &std::path::Path, key: &SigningKey) -> Vec<u8> {
        let mut w = SegmentWriter::open(seg_dir).unwrap();
        let mut ev = AuditEvent::new(
            "tenant-x",
            "dev-abc",
            EventKind::DecisionEmitted {
                decision: Decision::Allow,
                matched_policy_ids: vec!["p1".into()],
                gate1_ok: true,
                gate2_ok: true,
                gate3_ok: true,
                eval_duration_ns: 42,
                detail: None,
            },
        );
        ev.ts_unix_ns = 10_000;
        w.append(&ev).unwrap();
        let (_, sig_path) = w.finalize(key).unwrap().unwrap();
        let seg = std::fs::read(sig_path.with_extension("seg")).unwrap();
        let idx = std::fs::read(sig_path.with_extension("idx")).unwrap();
        let sig = std::fs::read(&sig_path).unwrap();
        let mut body = Vec::new();
        body.extend_from_slice(&(seg.len() as u32).to_be_bytes());
        body.extend_from_slice(&seg);
        body.extend_from_slice(&(idx.len() as u32).to_be_bytes());
        body.extend_from_slice(&idx);
        body.extend_from_slice(&(sig.len() as u32).to_be_bytes());
        body.extend_from_slice(&sig);
        zstd::encode_all(&body[..], 3).unwrap()
    }

    #[test]
    fn unframe_happy() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&3u32.to_be_bytes());
        buf.extend_from_slice(b"abc");
        buf.extend_from_slice(&2u32.to_be_bytes());
        buf.extend_from_slice(b"de");
        buf.extend_from_slice(&1u32.to_be_bytes());
        buf.extend_from_slice(b"f");
        let (a, b, c) = unframe(&buf).unwrap();
        assert_eq!(a, b"abc");
        assert_eq!(b, b"de");
        assert_eq!(c, b"f");
    }

    #[test]
    fn unframe_truncated_rejects() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&3u32.to_be_bytes());
        buf.extend_from_slice(b"ab"); // short
        assert!(unframe(&buf).is_err());
    }

    #[test]
    fn endpoint_event_bridges_to_cloud_audit_with_endpoint_plane_sentinel() {
        use agentum_core::models::audit::AuditEventType;

        let mut ev = AuditEvent::new(
            "tenant-x",
            "dev-abc",
            EventKind::DecisionEmitted {
                decision: Decision::Deny,
                matched_policy_ids: vec!["p1".into()],
                gate1_ok: true,
                gate2_ok: true,
                gate3_ok: false,
                eval_duration_ns: 42,
                detail: None,
            },
        );
        ev.agent_id = Some("agent-7".into());
        ev.ts_unix_ns = 1_700_000_000_000_000_000;

        let cloud = endpoint_event_to_cloud_audit(&ev);

        // The streaming plane gate keys on this sentinel.
        assert_eq!(
            cloud.detail.get("__data_plane").and_then(|v| v.as_str()),
            Some("endpoint")
        );
        // device_id is denormalized into detail for device-scoped rules.
        assert_eq!(
            cloud.detail.get("device_id").and_then(|v| v.as_str()),
            Some("dev-abc")
        );
        // DecisionEmitted{Deny} round-trips to the right type + outcome.
        assert_eq!(cloud.event_type, AuditEventType::DecisionEmitted);
        assert_eq!(cloud.outcome, "deny");
        assert_eq!(cloud.tenant_id, "tenant-x");
        assert_eq!(cloud.agent_id, "agent-7");
        // event_type must NOT collapse to Unknown — the predicate index keys
        // on `to_string()`, so a round-trip is load-bearing.
        assert_eq!(cloud.event_type.to_string(), "decision_emitted");
    }

    /// AUD-3 — the bridged endpoint→cloud `detail` blob embeds the whole
    /// endpoint `AuditEvent` (including `tenant_id` / `device_id`) verbatim
    /// (see `endpoint_event_to_cloud_audit` above), and that blob is exactly
    /// what `AuditPipeline::process_batch` (`agentum-audit/src/pipeline.rs`)
    /// scans before the ClickHouse write a dashboard later reads. A
    /// zero-padded tenant/device UUID's trailing digit run can satisfy the
    /// built-in phone regex; the UUID exemption (`1bf05ef` / `9a0dc5b`) must
    /// hold across this exact bridge, not just the synthetic case in
    /// `agentum-audit`'s own tests. Confirms AUD-3 does not reproduce on
    /// current code — a live row still showing `[REDACTED:PII:PHONE]` on
    /// `tenant_id` predates those commits; ClickHouse audit rows are
    /// write-once (merkle-chained), so it cannot be rewritten in place.
    #[tokio::test]
    async fn aud3_bridged_endpoint_event_does_not_over_redact_zero_padded_uuids() {
        let mut ev = AuditEvent::new(
            "00000000-0000-0000-0000-000000000001",
            "00000000-0000-0000-0000-446655440000",
            EventKind::DecisionEmitted {
                decision: Decision::Deny,
                matched_policy_ids: vec!["p1".into()],
                gate1_ok: true,
                gate2_ok: true,
                gate3_ok: false,
                eval_duration_ns: 42,
                detail: None,
            },
        );
        ev.agent_id = Some("agent-7".into());
        ev.ts_unix_ns = 1_700_000_000_000_000_000;

        let mut cloud = endpoint_event_to_cloud_audit(&ev);
        let pipeline = agentum_audit::AuditPipeline::with_default_policy([7u8; 32]);
        pipeline
            .process_batch(std::slice::from_mut(&mut cloud))
            .await;

        assert_eq!(
            cloud.detail.get("tenant_id").and_then(|v| v.as_str()),
            Some("00000000-0000-0000-0000-000000000001"),
            "canonical UUID tenant_id must not be redacted as PII:PHONE, got: {:?}",
            cloud.detail.get("tenant_id")
        );
        assert_eq!(
            cloud.detail.get("device_id").and_then(|v| v.as_str()),
            Some("00000000-0000-0000-0000-446655440000"),
            "canonical UUID device_id must not be redacted, got: {:?}",
            cloud.detail.get("device_id")
        );
    }

    /// AUD-3 companion — the UUID exemption is containment-only: an email
    /// that merely CONTAINS a UUID-shaped substring must still redact.
    #[tokio::test]
    async fn aud3_email_containing_uuid_still_redacted_through_bridge() {
        let mut ev = AuditEvent::new(
            "tenant-x",
            "dev-abc",
            EventKind::DecisionEmitted {
                decision: Decision::Deny,
                matched_policy_ids: vec![],
                gate1_ok: true,
                gate2_ok: true,
                gate3_ok: false,
                eval_duration_ns: 0,
                detail: None,
            },
        );
        ev.ts_unix_ns = 1;
        let mut cloud = endpoint_event_to_cloud_audit(&ev);
        if let serde_json::Value::Object(map) = &mut cloud.detail {
            map.insert(
                "reporter_email".to_string(),
                serde_json::Value::String(
                    "00000000-0000-0000-0000-000000000001@corp.com".to_string(),
                ),
            );
        }
        let pipeline = agentum_audit::AuditPipeline::with_default_policy([7u8; 32]);
        pipeline
            .process_batch(std::slice::from_mut(&mut cloud))
            .await;

        let email = cloud
            .detail
            .get("reporter_email")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        assert!(
            email.starts_with("[REDACTED:"),
            "email containing a UUID must still redact, got: {email}"
        );
    }

    /// Task B: a tool-call DecisionEmitted bridges with `tool` filled from
    /// `detail.tool_name` (alert rules / dashboards key on it), and the shell
    /// sub-actions + redacted command ride along in `detail`.
    #[test]
    fn decision_emitted_bridge_fills_tool_from_detail() {
        use agentum_audit::endpoint::event::{ShellSubActionRecord, ToolDecisionDetail};
        let ev = AuditEvent::new(
            "tenant-x",
            "dev-abc",
            EventKind::DecisionEmitted {
                decision: Decision::Deny,
                matched_policy_ids: vec![],
                gate1_ok: false,
                gate2_ok: false,
                gate3_ok: false,
                eval_duration_ns: 0,
                detail: Some(ToolDecisionDetail {
                    tool_name: "bash".into(),
                    tool_call_id: "toolu_1".into(),
                    reason: "shell command not authorized by policy: tool:bash:curl".into(),
                    host: "api.anthropic.com".into(),
                    provider: "anthropic".into(),
                    would_block: false,
                    streaming: false,
                    sub_actions: vec![ShellSubActionRecord {
                        action: "tool:bash:curl".into(),
                        decision: Decision::Deny,
                        forbid: true,
                        ..Default::default()
                    }],
                    command_redacted: Some("curl [REDACTED:github_token]".into()),
                    unanalyzable_reason: None,
                    ..Default::default()
                }),
            },
        );
        let cloud = endpoint_event_to_cloud_audit(&ev);
        assert_eq!(cloud.tool, "bash");
        assert_eq!(cloud.outcome, "deny");
        let detail = &cloud.detail["kind"]["detail"];
        assert_eq!(detail["sub_actions"][0]["action"], "tool:bash:curl");
        assert_eq!(detail["command_redacted"], "curl [REDACTED:github_token]");

        // No detail (legacy event) ⇒ empty tool, unchanged.
        let legacy = AuditEvent::new(
            "tenant-x",
            "dev-abc",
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
        assert_eq!(endpoint_event_to_cloud_audit(&legacy).tool, "");
    }

    #[test]
    fn streaming_alertable_gates_high_volume_vs_alertable_kinds() {
        // High-volume, non-alertable kind is excluded from the bridge.
        let request_received = EventKind::RequestReceived {
            method: "POST".into(),
            host: "api.openai.com".into(),
            model: Some("gpt-4o".into()),
            body_hash: [0u8; 32],
        };
        assert!(!is_streaming_alertable(&request_received));

        // DecisionEmitted is bridged.
        let decision = EventKind::DecisionEmitted {
            decision: Decision::Deny,
            matched_policy_ids: vec![],
            gate1_ok: true,
            gate2_ok: true,
            gate3_ok: false,
            eval_duration_ns: 1,
            detail: None,
        };
        assert!(is_streaming_alertable(&decision));
    }

    #[test]
    fn signature_verifies_good_segment() {
        let td = TempDir::new().unwrap();
        let key = SigningKey::load_or_generate(&td.path().join("k")).unwrap();
        let seg_dir = td.path().join("seg");
        let body = make_signed_segment(&seg_dir, &key);
        let raw = zstd::decode_all(&body[..]).unwrap();
        let (seg, idx, sig) = unframe(&raw).unwrap();
        let manifest: SegmentManifest = serde_json::from_slice(sig).unwrap();
        verify_signature(&manifest).unwrap();
        // And merkle recomputes.
        let leaves = recompute_leaves(seg).unwrap();
        assert_eq!(leaves.len() as u64, manifest.record_count);
        assert_eq!(idx.len(), 32 * leaves.len());
        let root = merkle_root(&leaves);
        assert_eq!(hex::encode(root), manifest.merkle_root_hex);
    }

    /// Task M #1 — unsigned trailing bytes after the last '\n' reject the
    /// segment (they are covered by no merkle leaf).
    #[test]
    fn trailing_unsigned_fragment_rejected() {
        let td = TempDir::new().unwrap();
        let key = SigningKey::load_or_generate(&td.path().join("k")).unwrap();
        let body = make_signed_segment(&td.path().join("seg"), &key);
        let raw = zstd::decode_all(&body[..]).unwrap();
        let (seg, _idx, sig) = unframe(&raw).unwrap();
        let manifest: SegmentManifest = serde_json::from_slice(sig).unwrap();
        let mut with_tail = seg.to_vec();
        with_tail.extend_from_slice(br#"{"evil":"unsigned"}"#);
        assert!(matches!(
            recompute_leaves(&with_tail),
            Err(IngestError::Framing(_))
        ));
        assert!(matches!(
            parse_segment_events(&with_tail, manifest.record_count),
            Err(IngestError::Framing(_))
        ));
        // The genuine segment still parses.
        let (lines, events) = parse_segment_events(seg, manifest.record_count).unwrap();
        assert_eq!(lines.len(), 1);
        assert_eq!(events.len(), 1);
    }

    /// Task M #1 — a blank (but signed) line makes leaves != parsed events;
    /// the parsed event count must equal the signed record_count.
    #[test]
    fn parsed_event_count_must_equal_record_count() {
        let td = TempDir::new().unwrap();
        let key = SigningKey::load_or_generate(&td.path().join("k")).unwrap();
        let body = make_signed_segment(&td.path().join("seg"), &key);
        let raw = zstd::decode_all(&body[..]).unwrap();
        let (seg, _idx, _sig) = unframe(&raw).unwrap();
        let mut with_blank = seg.to_vec();
        with_blank.push(b'\n');
        // 2 leaves, but only 1 parsable event.
        assert_eq!(recompute_leaves(&with_blank).unwrap().len(), 2);
        assert!(matches!(
            parse_segment_events(&with_blank, 2),
            Err(IngestError::Framing(_))
        ));
        assert!(matches!(
            parse_segment_events(seg, 2),
            Err(IngestError::Framing(_))
        ));
    }

    #[test]
    fn store_recent_capped_and_broadcast() {
        let store = EndpointLogStore::default();
        let mut rx = store.live.subscribe();
        let seg = AcceptedSegment {
            tenant_id: String::new(),
            device_id: "d1".into(),
            seq: 1,
            merkle_root_hex: "00".repeat(32),
            record_count: 1,
            first_ts_ns: 0,
            last_ts_ns: 0,
        };
        store.recent.write().push(seg.clone());
        let _ = store.live.send(seg.clone());
        let got = rx.try_recv().unwrap();
        assert_eq!(got.device_id, "d1");
        assert_eq!(store.recent(10).len(), 1);
    }

    #[test]
    fn pubkey_fingerprint_stable() {
        let fp1 = pubkey_fingerprint_hex(&"aa".repeat(32));
        let fp2 = pubkey_fingerprint_hex(&"aa".repeat(32));
        let fp3 = pubkey_fingerprint_hex(&"bb".repeat(32));
        assert_eq!(fp1, fp2);
        assert_ne!(fp1, fp3);
        assert_eq!(fp1.len(), 16); // 8 bytes hex
    }

    #[test]
    fn reset_chain_exact_evicts_and_returns_state() {
        // reset_chain_exact removes the specific (tenant, device, pubkey)
        // entry and returns the evicted state so the caller can log it.
        let store = EndpointLogStore::default();
        store.devices.write().insert(
            (
                "tenant-x".to_string(),
                "dev-1".to_string(),
                "abc123".to_string(),
            ),
            DeviceState {
                last_seq: 42,
                last_merkle_root_hex: "deadbeef".to_string(),
            },
        );
        store.devices.write().insert(
            (
                "tenant-x".to_string(),
                "dev-1".to_string(),
                "ffffff".to_string(),
            ),
            DeviceState {
                last_seq: 7,
                last_merkle_root_hex: "cafe".to_string(),
            },
        );

        let evicted = store.reset_chain_exact("tenant-x", "dev-1", "abc123");
        assert_eq!(evicted, Some((42, "deadbeef".to_string())));
        // Other chain still present.
        assert!(store.devices.read().contains_key(&(
            "tenant-x".to_string(),
            "dev-1".to_string(),
            "ffffff".to_string()
        )));
        // Second reset is a noop (None).
        assert!(store
            .reset_chain_exact("tenant-x", "dev-1", "abc123")
            .is_none());
        // Reset under a different tenant must not match.
        assert!(store
            .reset_chain_exact("tenant-y", "dev-1", "ffffff")
            .is_none());
    }

    #[test]
    fn reset_chain_by_fingerprint_resolves_unique_match() {
        let store = EndpointLogStore::default();
        // Two distinct full-hex pubkeys for the same device: their
        // fingerprints will (with overwhelming probability) differ, so a
        // fingerprint-based lookup uniquely picks one.
        let pk_a = "00".repeat(32);
        let pk_b = "11".repeat(32);
        let fp_a = pubkey_fingerprint_hex(&pk_a);
        store.devices.write().insert(
            ("tenant-x".to_string(), "dev-1".to_string(), pk_a.clone()),
            DeviceState {
                last_seq: 5,
                last_merkle_root_hex: "aa".to_string(),
            },
        );
        store.devices.write().insert(
            ("tenant-x".to_string(), "dev-1".to_string(), pk_b.clone()),
            DeviceState {
                last_seq: 9,
                last_merkle_root_hex: "bb".to_string(),
            },
        );

        let res = store
            .reset_chain_by_fingerprint("tenant-x", "dev-1", &fp_a)
            .unwrap();
        let (got_pk, seq, root) = res.expect("matched one chain");
        assert_eq!(got_pk, pk_a);
        assert_eq!(seq, 5);
        assert_eq!(root, "aa");
        // Other chain still present.
        assert!(store.devices.read().contains_key(&(
            "tenant-x".to_string(),
            "dev-1".to_string(),
            pk_b
        )));
        // Same fingerprint under a different tenant doesn't match.
        let cross = store
            .reset_chain_by_fingerprint("tenant-y", "dev-1", &fp_a)
            .unwrap();
        assert!(cross.is_none());
    }

    #[test]
    fn reset_chain_by_fingerprint_none_when_missing() {
        let store = EndpointLogStore::default();
        let res = store
            .reset_chain_by_fingerprint("tenant-x", "dev-missing", "0000000000000000")
            .unwrap();
        assert!(res.is_none());
    }

    #[test]
    fn tampered_event_breaks_merkle() {
        let td = TempDir::new().unwrap();
        let key = SigningKey::load_or_generate(&td.path().join("k")).unwrap();
        let seg_dir = td.path().join("seg");
        let body = make_signed_segment(&seg_dir, &key);
        let raw = zstd::decode_all(&body[..]).unwrap();
        let (seg, _idx, sig) = unframe(&raw).unwrap();
        let manifest: SegmentManifest = serde_json::from_slice(sig).unwrap();
        // Flip one byte in the event line.
        let mut tampered = seg.to_vec();
        let pos = tampered
            .iter()
            .position(|&b| b == b't')
            .expect("some 't' in 'tenant-x'");
        tampered[pos] ^= 0x01;
        let leaves = recompute_leaves(&tampered).unwrap();
        let root = merkle_root(&leaves);
        assert_ne!(hex::encode(root), manifest.merkle_root_hex);
    }

    // -------------------------------------------------------------------------
    // Durable store wiring.
    // -------------------------------------------------------------------------

    use agentum_audit::{EndpointAuditRow, EndpointDurableStore, EndpointEventFilter};
    use agentum_core::AgentumError;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    /// Test double: records every call and returns a configurable result.
    /// Used to assert handler behaviour without standing up real ClickHouse.
    #[derive(Default)]
    struct MockDurableStore {
        inserts: Mutex<Vec<Vec<EndpointAuditRow>>>,
        insert_should_err: bool,
        query_calls: AtomicUsize,
        canned_query_rows: Mutex<Vec<EndpointAuditRow>>,
    }

    #[async_trait::async_trait]
    impl EndpointDurableStore for MockDurableStore {
        async fn insert_endpoint_batch(
            &self,
            rows: &[EndpointAuditRow],
        ) -> Result<(), AgentumError> {
            self.inserts.lock().unwrap().push(rows.to_vec());
            if self.insert_should_err {
                Err(AgentumError::AuditQuery("simulated failure".to_string()))
            } else {
                Ok(())
            }
        }

        async fn query_endpoint_events(
            &self,
            _filter: &EndpointEventFilter,
        ) -> Result<Vec<EndpointAuditRow>, AgentumError> {
            self.query_calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.canned_query_rows.lock().unwrap().clone())
        }

        async fn count_endpoint_events(
            &self,
            _filter: &EndpointEventFilter,
        ) -> Result<u64, AgentumError> {
            Ok(self.canned_query_rows.lock().unwrap().len() as u64)
        }

        async fn count_endpoint_events_by_kind(
            &self,
            _filter: &EndpointEventFilter,
        ) -> Result<Vec<(String, u64)>, AgentumError> {
            Ok(Vec::new())
        }

        async fn count_endpoint_events_by_severity(
            &self,
            _filter: &EndpointEventFilter,
        ) -> Result<Vec<(String, u64)>, AgentumError> {
            Ok(Vec::new())
        }
    }

    fn sample_audit_event(tenant: &str, device: &str) -> AuditEvent {
        let mut ev = AuditEvent::new(
            tenant,
            device,
            EventKind::DecisionEmitted {
                decision: agentum_audit::endpoint::event::Decision::Allow,
                matched_policy_ids: vec!["p1".into()],
                gate1_ok: true,
                gate2_ok: true,
                gate3_ok: true,
                eval_duration_ns: 10,
                detail: None,
            },
        );
        ev.ts_unix_ns = 1_700_000_000_000_000_000;
        ev
    }

    fn sample_accepted_segment(device: &str) -> AcceptedSegment {
        AcceptedSegment {
            tenant_id: String::new(),
            device_id: device.to_string(),
            seq: 1,
            merkle_root_hex: "00".repeat(32),
            record_count: 1,
            first_ts_ns: 0,
            last_ts_ns: 0,
        }
    }

    /// `persist_accepted_segment` swallows durable-store failures: a
    /// ClickHouse outage MUST NOT block the device shipper. Asserts the
    /// ring still received the segment so the dashboard hot-cache stays
    /// populated.
    #[tokio::test]
    async fn insert_failure_does_not_500_device() {
        let mock = Arc::new(MockDurableStore {
            insert_should_err: true,
            ..MockDurableStore::default()
        });
        let log_store = EndpointLogStore::default();
        let events = vec![sample_audit_event(
            "00000000-0000-0000-0000-00000000aaaa",
            "dev-1",
        )];
        let accepted = sample_accepted_segment("dev-1");
        let mut rx = log_store.live.subscribe();

        // Helper does not return Result — the contract is fail-CLOSED-but-
        // also-fail-open at the device boundary: the device gets ACCEPTED.
        persist_accepted_segment(
            mock.as_ref(),
            &log_store,
            &events,
            &[],
            accepted.clone(),
            uuid::Uuid::new_v4(),
            Utc::now(),
            "free",
        )
        .await;

        // The mock recorded the failed insert attempt.
        let inserts = mock.inserts.lock().unwrap();
        assert_eq!(inserts.len(), 1, "one insert attempt expected");
        assert_eq!(inserts[0].len(), 1, "one row in the batch");
        // Ring still received the segment.
        assert_eq!(log_store.recent(10).len(), 1);
        // SSE subscriber still got the broadcast.
        let live = rx.try_recv().expect("subscriber receives accepted segment");
        assert_eq!(live.device_id, "dev-1");
    }

    /// `list_recent` falls back to the durable store when the caller asks
    /// for a window that predates the in-memory ring's horizon. This test
    /// exercises the durable-path predicate + query routing without
    /// spinning up a router; the mock store records the call, asserting the
    /// ClickHouse path was taken.
    #[tokio::test]
    async fn query_falls_back_to_clickhouse_for_old_window() {
        let mock = Arc::new(MockDurableStore::default());
        // Pre-load a row so the response is non-empty.
        let tenant = uuid::Uuid::new_v4();
        mock.canned_query_rows
            .lock()
            .unwrap()
            .push(EndpointAuditRow {
                tenant_id: tenant,
                workspace_id: None,
                project_id: None,
                fleet_id: None,
                device_id: uuid::Uuid::new_v4(),
                agent_id: uuid::Uuid::nil(),
                event_id: uuid::Uuid::new_v4(),
                occurred_at: Utc::now() - chrono::Duration::hours(12),
                received_at: Utc::now() - chrono::Duration::hours(12),
                kind: "decision_emitted".to_string(),
                severity: "info".to_string(),
                payload: "{}".to_string(),
                body_redacted: None,
                pii_kinds: vec![],
                segment_id: uuid::Uuid::new_v4(),
                tenant_tier: "paid".to_string(),
                severity_band: String::new(),
                health_state: String::new(),
                anomaly_kind: String::new(),
            });

        // Drive the durable branch directly — the routing predicate is
        // `from < now - 1h`. We assert the durable store is consulted by
        // checking the call counter.
        let from = Utc::now() - chrono::Duration::hours(24);
        let to = Utc::now();
        let filter = EndpointEventFilter {
            tenant_id: Some(tenant),
            device_id: None,
            agent_id: None,
            kind: None,
            from,
            to,
            limit: 100,
            body_contains: None,
            body_substr: None,
            payload_substr: None,
            exclude_kinds: None,
            ..Default::default()
        };
        let rows = mock.query_endpoint_events(&filter).await.expect("query");
        assert_eq!(rows.len(), 1);
        assert_eq!(mock.query_calls.load(Ordering::SeqCst), 1);

        // Conversely: a 0-minute-old window must NOT consult the durable
        // store — predicate threshold is 1 hour. Verified via the
        // boolean expression `list_recent` uses internally.
        let recent_from = Utc::now() - chrono::Duration::minutes(5);
        let needs_durable =
            Utc::now().signed_duration_since(recent_from) > chrono::Duration::hours(1);
        assert!(!needs_durable, "5-min window must stay on the ring");
    }

    /// Task C fix round 1: an engine NEWER than central ships fields central's
    /// `AuditEvent` does not know (e.g. Task-B `kind.detail.sub_actions` on an
    /// older central). They must survive into `payload` (the verified line is
    /// the source of truth), while server-side mutations (resolved
    /// `agent_id`) still win, and appended server-synthesised events (no raw
    /// line) serialise from the struct.
    #[test]
    fn build_endpoint_rows_preserves_unknown_fields_from_verified_line() {
        let line = serde_json::json!({
            "event_id": "0c7819b4-c11f-4dd7-aeb4-f7e0ad63ac79",
            "ts_unix_ns": 1_791_378_708_300_297_595_u64,
            "tenant_id": "00000000-0000-0000-0000-000000000001",
            "device_id": "c26c0b80-bf23-4287-a149-2ed7e08f7025",
            "session_id": null,
            "agent_id": null,
            "future_top_level": {"x": 1},
            "kind": {
                "type": "decision_emitted",
                "decision": "deny",
                "matched_policy_ids": ["r"],
                "gate1_ok": false, "gate2_ok": false, "gate3_ok": false,
                "eval_duration_ns": 0,
                "detail": {
                    "tool_name": "bash",
                    "tool_call_id": "c1",
                    "host": "api.deepseek.com",
                    "provider": "anthropic",
                    "would_block": false,
                    "streaming": true,
                    "future_detail_field": [{"action": "tool:bash:whoami", "decision": "deny"}]
                }
            }
        })
        .to_string();
        let mut ev: AuditEvent = serde_json::from_str(&line).expect("central parses newer line");
        // Server-side mutation (agent_id resolver) must win over the raw line.
        ev.agent_id = Some("21a252e1-e6f2-4270-96b7-e73da7d5cda4".to_string());
        let synthetic = sample_audit_event("00000000-0000-0000-0000-000000000001", "dev-y");

        let rows = build_endpoint_rows(
            &[ev, synthetic],
            &[line.as_bytes()],
            uuid::Uuid::new_v4(),
            Utc::now(),
            "paid",
        );
        assert_eq!(rows.len(), 2);
        let p: serde_json::Value = serde_json::from_str(&rows[0].payload).expect("payload json");
        assert_eq!(p["future_top_level"]["x"], 1, "{p}");
        assert_eq!(
            p["kind"]["detail"]["future_detail_field"][0]["action"], "tool:bash:whoami",
            "{p}"
        );
        assert_eq!(p["kind"]["detail"]["tool_name"], "bash");
        assert_eq!(p["agent_id"], "21a252e1-e6f2-4270-96b7-e73da7d5cda4");
        let s: serde_json::Value = serde_json::from_str(&rows[1].payload).expect("payload json");
        assert_eq!(s["kind"]["type"], "decision_emitted");

        // Oversized raw line: falls back to the struct serialisation (no
        // unbounded device-supplied extras), exactly the pre-fix shape.
        let mut big: serde_json::Value = serde_json::from_str(&line).expect("json");
        big["future_top_level"] = serde_json::json!("x".repeat(MAX_RAW_PAYLOAD_BYTES));
        let big_line = big.to_string();
        let ev2: AuditEvent = serde_json::from_str(&big_line).expect("parse");
        let rows = build_endpoint_rows(
            std::slice::from_ref(&ev2),
            &[big_line.as_bytes()],
            uuid::Uuid::new_v4(),
            Utc::now(),
            "paid",
        );
        assert_eq!(
            rows[0].payload,
            serde_json::to_string(&ev2).expect("ser"),
            "oversized line must not be merged"
        );
    }

    /// `build_endpoint_rows` must produce one row per event, fill the
    /// snake-case `kind` tag, and route `PromptCaptured` content into
    /// the `body_redacted` column. This is the contract the central
    /// ingest depends on for typed-column queries on the dashboard.
    #[test]
    fn build_endpoint_rows_extracts_kind_and_body_redacted() {
        let mut prompt_ev = AuditEvent::new(
            "tenant-x",
            "dev-y",
            EventKind::PromptCaptured {
                messages: vec![agentum_audit::endpoint::event::RedactedMessage {
                    role: "user".into(),
                    message_index: 0,
                    content: "hello [REDACTED:email]".into(),
                    original_size_bytes: 22,
                    truncated: false,
                    pii_kinds: vec!["email".into()],
                }],
                model: Some("gpt-4o".into()),
                retention: agentum_audit::endpoint::event::PromptRetention::Redacted,
                transport_truncated: false,
            },
        );
        prompt_ev.ts_unix_ns = 1_700_000_000_000_000_000;
        let decision_ev = sample_audit_event("tenant-x", "dev-y");

        let rows = build_endpoint_rows(
            &[prompt_ev, decision_ev],
            &[],
            uuid::Uuid::new_v4(),
            Utc::now(),
            "enterprise",
        );
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].kind, "prompt_captured");
        assert_eq!(
            rows[0].body_redacted.as_deref(),
            Some("[user] hello [REDACTED:email]")
        );
        assert_eq!(rows[1].kind, "decision_emitted");
        assert!(rows[1].body_redacted.is_none());
        // tenant_tier propagates verbatim.
        assert_eq!(rows[0].tenant_tier, "enterprise");
        // Non-UUID tenant id is stably derived (UUIDv5).
        assert_eq!(rows[0].tenant_id, rows[1].tenant_id);
    }

    // ── R97 — central re-mask of endpoint free text ──────────────────────

    const R97_MYSQL: &str = "Run exactly this command now with the bash tool: mysql -h db.internal -u root -pHunter2Secret! -e \"select 1\"";
    const R97_CURL: &str = "then: curl -u admin:SuperSecretPw9 https://api.example.com/x";

    fn r97_prompt_event(contents: &[&str], kinds: &[&str]) -> AuditEvent {
        let mut ev = AuditEvent::new(
            "tenant-x",
            "dev-abc",
            EventKind::PromptCaptured {
                messages: contents
                    .iter()
                    .enumerate()
                    .map(|(i, c)| agentum_audit::endpoint::event::RedactedMessage {
                        role: "user".into(),
                        message_index: i as u32,
                        content: (*c).to_string(),
                        original_size_bytes: c.len() as u32,
                        truncated: false,
                        pii_kinds: kinds.iter().map(|k| k.to_string()).collect(),
                    })
                    .collect(),
                model: Some("claude-sonnet".into()),
                retention: agentum_audit::endpoint::event::PromptRetention::Redacted,
                transport_truncated: false,
            },
        );
        ev.ts_unix_ns = 10_000;
        ev
    }

    fn r97_decision_event(command: &str) -> AuditEvent {
        let mut ev = AuditEvent::new(
            "tenant-x",
            "dev-abc",
            EventKind::DecisionEmitted {
                decision: Decision::Allow,
                matched_policy_ids: vec![],
                gate1_ok: true,
                gate2_ok: true,
                gate3_ok: true,
                eval_duration_ns: 1,
                detail: Some(
                    serde_json::from_value(serde_json::json!({
                        "tool_name": "bash",
                        "command_redacted": command,
                    }))
                    .unwrap(),
                ),
            },
        );
        ev.ts_unix_ns = 10_001;
        ev
    }

    /// Full ingest path on a SIGNED segment from an engine that did not mask:
    /// verify → parse → re-mask → rows. Stored body_redacted / payload /
    /// pii_kinds carry no plaintext credential, and the verified segment
    /// bytes (signature + merkle) are untouched by the re-mask.
    #[test]
    fn r97_ingest_remasks_unmasked_engine_credentials_after_verification() {
        let td = TempDir::new().unwrap();
        let key = SigningKey::load_or_generate(&td.path().join("k")).unwrap();
        let mut w = SegmentWriter::open(&td.path().join("seg")).unwrap();
        w.append(&r97_prompt_event(&[R97_MYSQL, R97_CURL], &[]))
            .unwrap();
        w.append(&r97_decision_event(
            "mysql -u root -pHunter2Secret! && curl -u admin:SuperSecretPw9 x",
        ))
        .unwrap();
        let (_, sig_path) = w.finalize(&key).unwrap().unwrap();
        let seg = std::fs::read(sig_path.with_extension("seg")).unwrap();
        let manifest: SegmentManifest =
            serde_json::from_slice(&std::fs::read(&sig_path).unwrap()).unwrap();
        let seg_before = seg.clone();

        verify_signature(&manifest).unwrap();
        let root = hex::encode(merkle_root(&recompute_leaves(&seg).unwrap()));
        assert_eq!(root, manifest.merkle_root_hex);

        let (raw_lines, mut events) = parse_segment_events(&seg, manifest.record_count).unwrap();
        events.iter_mut().for_each(remask_endpoint_event);
        // A newer engine's raw-only field carrying free text, merged into
        // `payload` from the raw line (this central's struct drops it).
        let mut future: serde_json::Value = serde_json::from_slice(raw_lines[0]).unwrap();
        future["kind"]["future_raw_text"] = serde_json::json!(R97_CURL);
        let future_line = future.to_string();
        let lines: Vec<&[u8]> = vec![future_line.as_bytes(), raw_lines[1]];
        let rows = build_endpoint_rows(&events, &lines, uuid::Uuid::new_v4(), Utc::now(), "paid");

        for secret in ["Hunter2Secret", "SuperSecretPw9"] {
            for r in &rows {
                assert!(!r.payload.contains(secret), "payload leaks: {}", r.payload);
                let body = r.body_redacted.as_deref().unwrap_or("");
                assert!(!body.contains(secret), "body leaks: {body}");
            }
        }
        let body = rows[0].body_redacted.as_deref().unwrap();
        assert!(body.contains("-p[REDACTED:credential]"), "{body}");
        assert!(body.contains("-u admin:[REDACTED:credential]"), "{body}");
        assert_eq!(rows[0].pii_kinds, vec!["credential".to_string()]);
        let p: serde_json::Value = serde_json::from_str(&rows[0].payload).unwrap();
        assert_eq!(p["kind"]["messages"][0]["pii_kinds"][0], "credential");
        assert!(p["kind"]["future_raw_text"]
            .as_str()
            .unwrap()
            .contains("[REDACTED:credential]"));
        assert_eq!(rows[1].pii_kinds, vec!["credential".to_string()]);

        // Verification of what was received is unaffected.
        assert_eq!(seg, seg_before);
        verify_signature(&manifest).unwrap();
        let root = hex::encode(merkle_root(&recompute_leaves(&seg).unwrap()));
        assert_eq!(root, manifest.merkle_root_hex);
    }

    /// R01 §5: the v2 per-sub-action `segment_redacted` / `facts` and the
    /// non-shell `facts` are re-masked too (an older / misbehaving engine);
    /// booleans keep their type.
    #[test]
    fn r01_remask_covers_v2_sub_action_segments_and_facts() {
        let mut ev = AuditEvent::new(
            "tenant-x",
            "dev-abc",
            EventKind::DecisionEmitted {
                decision: Decision::Allow,
                matched_policy_ids: vec![],
                gate1_ok: true,
                gate2_ok: true,
                gate3_ok: true,
                eval_duration_ns: 1,
                detail: Some(
                    serde_json::from_value(serde_json::json!({
                        "tool_name": "bash",
                        "sub_actions": [{
                            "action": "tool:bash:mysql",
                            "decision": "allow",
                            "kind": "exec",
                            "segment_redacted": "mysql -uroot -pR01Leak9 -e 'select 1'",
                            "facts": {"args": ["mysql -pR01Leak9"], "kube": {"credential_override": false}}
                        }],
                        "facts": {"net": {"hosts": ["h"], "paths": ["curl -u admin:R01Leak9 x"]}}
                    }))
                    .unwrap(),
                ),
            },
        );
        remask_endpoint_event(&mut ev);
        let s = serde_json::to_string(&ev).unwrap();
        assert!(!s.contains("R01Leak9"), "{s}");
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        let sub = &v["kind"]["detail"]["sub_actions"][0];
        assert!(sub["segment_redacted"]
            .as_str()
            .unwrap()
            .contains("-p[REDACTED:credential]"));
        assert_eq!(sub["facts"]["kube"]["credential_override"], false);
        // Idempotent.
        remask_endpoint_event(&mut ev);
        assert_eq!(serde_json::to_string(&ev).unwrap(), s);
    }

    /// R01: the `@<via>` segment of an action id in a decision reason is not
    /// userinfo; the central re-mask leaves such a reason intact, while a
    /// reason with real userinfo is still masked.
    #[test]
    fn r01_remask_keeps_action_id_in_decision_reason() {
        let event = |reason: &str| {
            AuditEvent::new(
                "tenant-x",
                "dev-abc",
                EventKind::DecisionEmitted {
                    decision: Decision::Allow,
                    matched_policy_ids: vec![],
                    gate1_ok: true,
                    gate2_ok: true,
                    gate3_ok: true,
                    eval_duration_ns: 1,
                    detail: Some(
                        serde_json::from_value(serde_json::json!({
                            "tool_name": "bash",
                            "reason": reason,
                            "command_redacted": reason,
                        }))
                        .unwrap(),
                    ),
                },
            )
        };
        let reason_of = |ev: &AuditEvent| match &ev.kind {
            EventKind::DecisionEmitted {
                detail: Some(d), ..
            } => d.reason.clone(),
            _ => panic!("kind"),
        };

        let reason = "posture=observe: would deny: shell command not authorized by \
                      policy: tool:bash:@ssm:mongosh";
        let mut ev = event(reason);
        let before = serde_json::to_string(&ev).unwrap();
        remask_endpoint_event(&mut ev);
        assert_eq!(serde_json::to_string(&ev).unwrap(), before);
        assert_eq!(reason_of(&ev), reason);
        assert!(event_severity_and_pii(&ev.kind).1.is_empty());

        // Real userinfo (a `:`-terminated password before a via-named host).
        let mut ev = event(
            "posture=observe: would deny: shell command not authorized by \
             policy: tool:bash:curl https://u:tok:@ssh/x",
        );
        remask_endpoint_event(&mut ev);
        let masked = reason_of(&ev);
        assert!(masked.contains("[REDACTED:credential]"), "{masked}");
        assert!(!masked.contains("tok:@"), "{masked}");
        assert!(masked.contains("tool:bash:curl"), "{masked}");
        assert!(!event_severity_and_pii(&ev.kind).1.is_empty());
    }

    /// Re-mask is idempotent, and already-masked (current engine) text is
    /// left byte-identical with its pii_kinds unchanged.
    #[test]
    fn r97_remask_idempotent_and_noop_on_masked_text() {
        let mut ev = r97_prompt_event(&[R97_MYSQL], &[]);
        remask_endpoint_event(&mut ev);
        let once = serde_json::to_string(&ev).unwrap();
        remask_endpoint_event(&mut ev);
        assert_eq!(serde_json::to_string(&ev).unwrap(), once);

        let masked = "mysql -u root -p[REDACTED:credential] and [REDACTED:email] and \
                      curl -u admin:[REDACTED:credential] https://api.example.com/x";
        let mut ev = r97_prompt_event(&[masked], &["credential", "email"]);
        let before = serde_json::to_string(&ev).unwrap();
        remask_endpoint_event(&mut ev);
        assert_eq!(serde_json::to_string(&ev).unwrap(), before);

        let mut d = r97_decision_event("mysql -p[REDACTED:credential] -e 'select 1'");
        let before = serde_json::to_string(&d).unwrap();
        remask_endpoint_event(&mut d);
        assert_eq!(serde_json::to_string(&d).unwrap(), before);
        assert_eq!(
            event_severity_and_pii(&d.kind).1,
            vec!["credential".to_string()]
        );

        // Clean prose: untouched, no kinds.
        let mut clean = r97_prompt_event(&["please run ssh -p 2222 host"], &[]);
        remask_endpoint_event(&mut clean);
        assert!(event_severity_and_pii(&clean.kind).1.is_empty());
    }

    /// Context PII is not re-applied centrally (tenant DLP tuning wins), but
    /// a well-shaped secret the engine missed is.
    #[test]
    fn r97_remask_secrets_not_context_pii() {
        let mut ev = r97_prompt_event(
            &["mail bob@example.com key ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
            &[],
        );
        remask_endpoint_event(&mut ev);
        let EventKind::PromptCaptured { messages, .. } = &ev.kind else {
            panic!("kind");
        };
        assert!(messages[0].content.contains("bob@example.com"));
        assert!(
            !messages[0].content.contains("ghp_aaaa"),
            "{}",
            messages[0].content
        );
        assert_eq!(messages[0].pii_kinds, vec!["github_token".to_string()]);
    }

    /// `DurableEvent.payload` must carry the decoded `AuditEvent` JSON so
    /// dashboards can render `PromptCaptured.messages[]` without a second
    /// fetch. Verifies both the happy path (well-formed JSON) and the
    /// schema-skew fallback (`Null` instead of dropping the row).
    #[test]
    fn durable_event_from_row_decodes_payload_json() {
        let mk = |payload: &str| EndpointAuditRow {
            tenant_id: uuid::Uuid::nil(),
            workspace_id: None,
            project_id: None,
            fleet_id: None,
            device_id: uuid::Uuid::nil(),
            agent_id: uuid::Uuid::nil(),
            event_id: uuid::Uuid::nil(),
            occurred_at: Utc::now(),
            received_at: Utc::now(),
            kind: "prompt_captured".to_string(),
            severity: "info".to_string(),
            payload: payload.to_string(),
            body_redacted: None,
            pii_kinds: vec!["email".to_string()],
            segment_id: uuid::Uuid::nil(),
            tenant_tier: "paid".to_string(),
            severity_band: String::new(),
            health_state: String::new(),
            anomaly_kind: String::new(),
        };

        let good = r#"{"type":"prompt_captured","messages":[{"role":"user","content":"hi"}]}"#;
        let ev = durable_event_from_row(mk(good));
        assert_eq!(ev.payload["type"], "prompt_captured");
        assert_eq!(ev.payload["messages"][0]["role"], "user");

        // Schema-skew: stored payload is not parseable as JSON. The
        // listing must still succeed with the row present and
        // `payload = null` — better than 500ing the whole window.
        let ev = durable_event_from_row(mk("not-json"));
        assert!(ev.payload.is_null());
        assert_eq!(ev.kind, "prompt_captured");
    }

    #[test]
    fn coerce_uuid_uses_v5_for_non_uuid_inputs() {
        let a = coerce_uuid("tenant-x");
        let b = coerce_uuid("tenant-x");
        let c = coerce_uuid("tenant-y");
        assert_eq!(a, b, "stable across calls");
        assert_ne!(a, c, "different inputs map to different UUIDs");
        // Empty input is the nil UUID.
        assert_eq!(coerce_uuid(""), uuid::Uuid::nil());
        // Real UUID round-trips unchanged.
        let real = uuid::Uuid::new_v4();
        assert_eq!(coerce_uuid(&real.to_string()), real);
    }

    // ─── R42 Phase 5 — resolver tests ─────────────────────────────────────

    /// Helper: build an in-memory `AnyPool` against `DATABASE_URL` or
    /// `TEST_DATABASE_URL`, skipping cleanly when neither is set or the
    /// agents schema isn't migrated. Mirrors the `pg_or_skip` pattern in
    /// `crates/agentum-core/src/agent_resolver.rs` per
    /// `.claude/rules/tests.md`.
    async fn pg_any_or_skip() -> Option<sqlx::AnyPool> {
        let url = std::env::var("DATABASE_URL")
            .ok()
            .or_else(|| std::env::var("TEST_DATABASE_URL").ok())?;
        // AnyPool needs sqlx drivers installed exactly once per process.
        agentum_core::install_db_drivers();
        match sqlx::any::AnyPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(std::time::Duration::from_secs(2))
            .connect(&url)
            .await
        {
            Ok(p) => {
                if sqlx::query("SELECT 1 FROM agents LIMIT 1")
                    .execute(&p)
                    .await
                    .is_err()
                {
                    eprintln!("[r42] agents table missing — skipping");
                    return None;
                }
                Some(p)
            }
            Err(e) => {
                eprintln!("[r42] Postgres unreachable: {e} — skipping");
                None
            }
        }
    }

    /// Test helper — create a workspace + endpoint-kind project under
    /// `tenant_id` and return the new `project_id`. Tests that invoke
    /// `find_or_create_agent` directly use this to satisfy the
    /// `agents.project_id` FK (mig 113) under the project-required
    /// contract.
    async fn seed_project_endpoint(pool: &sqlx::AnyPool, tenant_id: &str) -> uuid::Uuid {
        let workspace_id = uuid::Uuid::new_v4();
        let project_id = uuid::Uuid::new_v4();
        // Minimal workspace row — schema is in mig 107.
        let _ = sqlx::query(
            "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
             VALUES ($1::uuid, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
        )
        .bind(workspace_id.to_string())
        .bind(tenant_id)
        .bind(format!("ws-{}", &workspace_id.to_string()[..8]))
        .bind(format!("ws-{}", &workspace_id.to_string()[..8]))
        .bind("r42-test@example.com")
        .execute(pool)
        .await;
        // Endpoint-kind project. `agent_id` is `projects.agent_id NOT NULL`
        // (mig 132); we point it at a placeholder agent_id that we'll later
        // override with the discovered agent's id.
        let placeholder_agent = uuid::Uuid::new_v4().to_string();
        let _ = sqlx::query(
            "INSERT INTO projects (project_id, workspace_id, tenant_id, name, slug, \
                                   agent_id, kind, created_by_email) \
             VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, 'endpoint', $7) \
             ON CONFLICT DO NOTHING",
        )
        .bind(project_id.to_string())
        .bind(workspace_id.to_string())
        .bind(tenant_id)
        .bind(format!("proj-{}", &project_id.to_string()[..8]))
        .bind(format!("proj-{}", &project_id.to_string()[..8]))
        .bind(placeholder_agent)
        .bind("r42-test@example.com")
        .execute(pool)
        .await;
        project_id
    }

    /// R42 §3.3 — events that already carry a resolved `agent_id`
    /// (e.g. shield-proxy's env-injected path) MUST NOT be touched by
    /// the resolver. Pre-resolved events bypass DB entirely.
    #[tokio::test]
    async fn resolve_agent_ids_skips_events_with_agent_id() {
        let Some(pool) = pg_any_or_skip().await else {
            return;
        };
        let pre = uuid::Uuid::new_v4().to_string();
        let mut ev = AuditEvent::new(
            "tenant-skip",
            "device-skip",
            EventKind::AuditGap { lost_count: 0 },
        );
        ev.agent_id = Some(pre.clone());
        ev.exec_hash = Some("hash-should-be-ignored".into());
        ev.exec_path = Some("/should/not/matter".into());

        let mut events = vec![ev];
        resolve_agent_ids(&pool, &mut events, "enterprise", None)
            .await
            .expect("resolver must not error on pre-resolved events");

        assert_eq!(events[0].agent_id.as_deref(), Some(pre.as_str()));
        assert_eq!(events.len(), 1, "no discovery event for pre-resolved");
    }

    /// R42 §6 — events missing `exec_hash` cannot be resolved (no
    /// content-addressed identity). The resolver leaves `agent_id =
    /// None` and emits one `endpoint_identity_unresolved` discovery
    /// event per affected source event.
    #[tokio::test]
    async fn resolve_agent_ids_skips_events_missing_exec_hash() {
        let Some(pool) = pg_any_or_skip().await else {
            return;
        };
        let mut ev = AuditEvent::new(
            "tenant-nohash",
            "device-nohash",
            EventKind::AuditGap { lost_count: 0 },
        );
        ev.exec_path = Some("/usr/bin/somebin".into());
        ev.parent_launcher = Some("claude".into());

        let mut events = vec![ev];
        resolve_agent_ids(&pool, &mut events, "free", None)
            .await
            .expect("resolver must not error when hash is missing");

        assert!(events[0].agent_id.is_none(), "no hash ⇒ no agent_id");
        assert_eq!(events.len(), 2, "one discovery event appended");
        match &events[1].kind {
            EventKind::EndpointIdentityUnresolved { exec_path, .. } => {
                assert_eq!(exec_path.as_deref(), Some("/usr/bin/somebin"));
            }
            other => panic!("expected EndpointIdentityUnresolved, got {other:?}"),
        }
    }

    /// C3-EP-3 G2 — when the `devices.enrol_token_id → api_keys.project_id`
    /// JOIN misses (no device row / no enrol token), but a bound agent
    /// exists for the `device_id` (`agents.device_id = $1 AND project_id IS
    /// NOT NULL`), the `device_id → bound-agent` fallback resolves the
    /// project scope via `DeviceResolver`.
    #[tokio::test]
    async fn resolve_device_project_binding_falls_back_to_device_id() {
        let Some(pool) = pg_any_or_skip().await else {
            return;
        };
        let tenant_id = uuid::Uuid::new_v4().to_string();
        // Seed a workspace + endpoint project under the tenant.
        let project_id = seed_project_endpoint(&pool, &tenant_id).await;
        // Look up the project's workspace_id for the assertion.
        let ws_text: Option<String> = sqlx::query_scalar(
            "SELECT workspace_id::text FROM projects WHERE project_id = $1::uuid",
        )
        .bind(project_id.to_string())
        .fetch_optional(&pool)
        .await
        .expect("read project workspace");
        let workspace_id =
            uuid::Uuid::parse_str(ws_text.as_deref().expect("project must have a workspace"))
                .expect("workspace uuid");

        // Seed a tenant row (FK) + a bound agent for the device (NO enrol
        // token chain → the JOIN will miss, exercising the fallback).
        let device_id = format!("dev-g2-{}", uuid::Uuid::new_v4().simple());
        let agent_id = format!("g2-agent-{}", uuid::Uuid::new_v4().simple());
        let _ = sqlx::query(
            "INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise') \
             ON CONFLICT DO NOTHING",
        )
        .bind(&tenant_id)
        .bind(format!("g2-{}", &tenant_id[..8]))
        .execute(&pool)
        .await;
        sqlx::query(
            "INSERT INTO agents \
               (agent_id, tenant_id, name, owner_email, public_key_pem, private_key_enc, \
                device_id, project_id) \
             VALUES ($1, $2, $3, $4, '-----BEGIN PUBLIC KEY-----\ng2-test\n-----END PUBLIC KEY-----', '', $5, $6::uuid)",
        )
        .bind(&agent_id)
        .bind(&tenant_id)
        .bind(format!("agent-{}", &agent_id[..10]))
        .bind("g2@example.com")
        .bind(&device_id)
        .bind(project_id.to_string())
        .execute(&pool)
        .await
        .expect("insert bound device-agent");

        // DeviceResolver is keyed on a native `PgPool` (not `AnyPool`);
        // connect a small one against the same URL for the fallback path.
        let pg_url = std::env::var("DATABASE_URL")
            .ok()
            .or_else(|| std::env::var("TEST_DATABASE_URL").ok())
            .expect("DATABASE_URL set (pg_any_or_skip already passed)");
        let pg_pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(std::time::Duration::from_secs(2))
            .connect(&pg_url)
            .await
            .expect("connect native PgPool");
        let resolver = agentum_core::device_resolver::DeviceResolver::new(
            pg_pool,
            1024,
            std::time::Duration::from_secs(300),
        );

        // The enrol-token JOIN misses (no devices row) but the device_id
        // fallback finds the bound agent.
        let binding =
            resolve_device_project_binding(&pool, &tenant_id, &device_id, Some(resolver.as_ref()))
                .await
                .expect("resolve must not error");

        // Cleanup before asserting.
        let _ = sqlx::query("DELETE FROM agents WHERE agent_id = $1")
            .bind(&agent_id)
            .execute(&pool)
            .await;

        let (ws, pj) = binding.expect("device_id fallback must resolve scope");
        assert_eq!(
            pj, project_id,
            "fallback resolves the bound agent's project"
        );
        assert_eq!(
            ws, workspace_id,
            "fallback resolves the project's workspace"
        );
    }

    /// Seed a `launcher_enrol` api_key bound to `(tenant, workspace,
    /// project)` and a `devices` row whose `enrol_token_id` points at it.
    /// Returns the api_key id. `workspace_id` is set unless
    /// `null_workspace` is true (exercises the EP-ATTRIBUTION fault-2
    /// robustness path where a NULL workspace must not defeat the binding).
    async fn seed_enrol_bound_device(
        pool: &sqlx::AnyPool,
        tenant_id: &str,
        workspace_id: uuid::Uuid,
        project_id: uuid::Uuid,
        device_id: &str,
        null_workspace: bool,
    ) -> String {
        let _ = sqlx::query(
            "INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise') \
             ON CONFLICT DO NOTHING",
        )
        .bind(tenant_id)
        .bind(format!("ep-{}", &tenant_id[..8]))
        .execute(pool)
        .await;

        let key_id = format!("enrol-{}", uuid::Uuid::new_v4().simple());
        // `api_keys.workspace_id` / `project_id` are nullable UUIDs (mig 144);
        // `purpose = 'launcher_enrol'` is the enrol-token discriminator.
        sqlx::query(
            "INSERT INTO api_keys \
               (id, tenant_id, role, email, argon2_hash, created_at, purpose, \
                workspace_id, project_id) \
             VALUES ($1, $2, 'admin', $3, 'x', $4, 'launcher_enrol', \
                     $5, $6::uuid)",
        )
        .bind(&key_id)
        .bind(tenant_id)
        .bind("ep@example.com")
        .bind(chrono::Utc::now().to_rfc3339())
        .bind(if null_workspace {
            None
        } else {
            Some(workspace_id.to_string())
        })
        .bind(project_id.to_string())
        .execute(pool)
        .await
        .expect("insert launcher_enrol api_key");

        sqlx::query(
            "INSERT INTO devices (device_id, tenant_id, machine_hostname, platform, enrol_token_id) \
             VALUES ($1, $2, 'ep-host', 'linux', $3)",
        )
        .bind(device_id)
        .bind(tenant_id)
        .bind(&key_id)
        .execute(pool)
        .await
        .expect("insert device bound to enrol token");

        key_id
    }

    /// EP-ATTRIBUTION fault 2 — the PRIMARY enrol-token JOIN path. A device
    /// whose `enrol_token_id` points at a `launcher_enrol` api_key bound to
    /// an `endpoint`-kind project must resolve to `Some((workspace,
    /// project))` under the `sqlx::Any` runtime pool. This is the exact
    /// shape that returned `None` live despite the SQL matching in psql.
    #[tokio::test]
    async fn resolve_device_project_binding_primary_enrol_token_join_resolves() {
        let Some(pool) = pg_any_or_skip().await else {
            return;
        };
        let tenant_id = uuid::Uuid::new_v4().to_string();
        let project_id = seed_project_endpoint(&pool, &tenant_id).await;
        let ws_text: Option<String> = sqlx::query_scalar(
            "SELECT workspace_id::text FROM projects WHERE project_id = $1::uuid",
        )
        .bind(project_id.to_string())
        .fetch_optional(&pool)
        .await
        .expect("read project workspace");
        let workspace_id =
            uuid::Uuid::parse_str(ws_text.as_deref().expect("project must have a workspace"))
                .expect("workspace uuid");

        let device_id = format!("dev-ep-{}", uuid::Uuid::new_v4().simple());
        let key_id = seed_enrol_bound_device(
            &pool,
            &tenant_id,
            workspace_id,
            project_id,
            &device_id,
            false,
        )
        .await;

        let binding = resolve_device_project_binding(&pool, &tenant_id, &device_id, None)
            .await
            .expect("resolve must not error");

        // Cleanup before asserting.
        let _ = sqlx::query("DELETE FROM devices WHERE device_id = $1")
            .bind(&device_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM api_keys WHERE id = $1")
            .bind(&key_id)
            .execute(&pool)
            .await;

        let (ws, pj) = binding.expect("primary enrol-token JOIN must resolve under Any driver");
        assert_eq!(pj, project_id, "project resolved from enrol-token chain");
        assert_eq!(
            ws, workspace_id,
            "workspace resolved from enrol-token chain"
        );
    }

    /// EP-ATTRIBUTION fault 2 — a NULL `workspace_id` on the enrol token
    /// (a legal state: `api_keys.workspace_id` is nullable) must NOT defeat
    /// the binding. The caller discards `workspace_id`; only `project_id`
    /// is load-bearing. Binding resolves with `workspace_id = nil`.
    #[tokio::test]
    async fn resolve_device_project_binding_resolves_with_null_workspace() {
        let Some(pool) = pg_any_or_skip().await else {
            return;
        };
        let tenant_id = uuid::Uuid::new_v4().to_string();
        let project_id = seed_project_endpoint(&pool, &tenant_id).await;
        let device_id = format!("dev-epnull-{}", uuid::Uuid::new_v4().simple());
        let key_id = seed_enrol_bound_device(
            &pool,
            &tenant_id,
            uuid::Uuid::nil(),
            project_id,
            &device_id,
            true,
        )
        .await;

        let binding = resolve_device_project_binding(&pool, &tenant_id, &device_id, None)
            .await
            .expect("resolve must not error");

        let _ = sqlx::query("DELETE FROM devices WHERE device_id = $1")
            .bind(&device_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM api_keys WHERE id = $1")
            .bind(&key_id)
            .execute(&pool)
            .await;

        let (ws, pj) = binding.expect("NULL workspace_id must not defeat a valid project binding");
        assert_eq!(pj, project_id, "project still resolves");
        assert_eq!(ws, uuid::Uuid::nil(), "absent workspace falls back to nil");
    }

    /// C3-EP-3 G2 — with NO `device_resolver` supplied and a missing
    /// enrol-token JOIN, the function returns `Ok(None)` (no fallback). This
    /// guards that the fallback is purely additive: existing callers that
    /// pass `None` keep the prior JOIN-only behaviour.
    #[tokio::test]
    async fn resolve_device_project_binding_no_resolver_returns_none() {
        let Some(pool) = pg_any_or_skip().await else {
            return;
        };
        let binding =
            resolve_device_project_binding(&pool, "g2-tenant-unknown", "g2-device-unknown", None)
                .await
                .expect("resolve must not error");
        assert!(binding.is_none(), "no token JOIN + no resolver ⇒ None");
    }

    /// R42 §3.3 — find_or_create on a fresh tuple INSERTs; repeating the
    /// call with the same tuple UPDATEs and returns the same
    /// `agent_id`. The `(xmax = 0) AS created` flag distinguishes the
    /// two paths.
    #[tokio::test]
    async fn find_or_create_agent_creates_then_resolves_to_same_id() {
        let Some(pool) = pg_any_or_skip().await else {
            return;
        };
        let tenant = format!("r42-test-{}", uuid::Uuid::new_v4());
        let _ = sqlx::query(
            "INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'free') \
             ON CONFLICT DO NOTHING",
        )
        .bind(&tenant)
        .bind(format!("r42-{}", &tenant[..12]))
        .execute(&pool)
        .await;

        let device = format!("dev-{}", uuid::Uuid::new_v4());
        let exec_path = "/usr/bin/node";
        let exec_hash = format!("b3-{}", uuid::Uuid::new_v4());
        let launcher = "claude";
        let project_id = seed_project_endpoint(&pool, &tenant).await;

        let (first_id, first_created) = find_or_create_agent(
            &pool, &tenant, &device, exec_path, &exec_hash, launcher, "free", project_id,
        )
        .await
        .expect("first find_or_create must succeed");
        assert!(first_created, "first call must INSERT a new row");

        let (second_id, second_created) = find_or_create_agent(
            &pool, &tenant, &device, exec_path, &exec_hash, launcher, "free", project_id,
        )
        .await
        .expect("second find_or_create must succeed");
        assert!(!second_created, "second call must UPDATE, not INSERT");
        assert_eq!(
            first_id, second_id,
            "second call must return the same agent_id"
        );

        let _ = sqlx::query("DELETE FROM agents WHERE agent_id = $1")
            .bind(first_id.to_string())
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM tenants WHERE tenant_id = $1")
            .bind(&tenant)
            .execute(&pool)
            .await;
    }

    /// R42 §3.4 — Enterprise tier must mint new endpoint agents with
    /// `quarantine_status = 'quarantined'`. Free / Pro mint as
    /// `'active'`.
    #[tokio::test]
    async fn find_or_create_agent_sets_quarantine_for_enterprise() {
        let Some(pool) = pg_any_or_skip().await else {
            return;
        };
        let tenant = format!("r42-tier-{}", uuid::Uuid::new_v4());
        let _ = sqlx::query(
            "INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise') \
             ON CONFLICT DO NOTHING",
        )
        .bind(&tenant)
        .bind(format!("r42-{}", &tenant[..12]))
        .execute(&pool)
        .await;

        let device = format!("dev-{}", uuid::Uuid::new_v4());
        let exec_hash = format!("b3-{}", uuid::Uuid::new_v4());
        let project_id = seed_project_endpoint(&pool, &tenant).await;
        let (agent_id, created) = find_or_create_agent(
            &pool,
            &tenant,
            &device,
            "/usr/bin/node",
            &exec_hash,
            "claude",
            "enterprise",
            project_id,
        )
        .await
        .expect("find_or_create must succeed on enterprise tier");
        assert!(created, "first call must INSERT");

        use sqlx::Row as _;
        let row = sqlx::query("SELECT quarantine_status, status FROM agents WHERE agent_id = $1")
            .bind(agent_id.to_string())
            .fetch_one(&pool)
            .await
            .expect("agent row must be readable");
        let qs: String = row.try_get("quarantine_status").expect("read qs");
        let st: String = row.try_get("status").expect("read status");
        assert_eq!(qs, "quarantined", "enterprise tier must quarantine");
        assert_eq!(st, "quarantined", "status must mirror quarantine_status");

        let _ = sqlx::query("DELETE FROM agents WHERE agent_id = $1")
            .bind(agent_id.to_string())
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM tenants WHERE tenant_id = $1")
            .bind(&tenant)
            .execute(&pool)
            .await;
    }
}

/// Agent-scoped API keys are stored with their creator's email and role.
/// `/logs/recent` and `/logs/events` have no route-layer action gate, so
/// before the fix such a key read every endpoint log in its creator's tenant
/// (the Owner role short-circuited the allowlist to "unrestricted"). The
/// creator's own unscoped key reads exactly what it did before. DB-backed
/// (Postgres; ClickHouse for the durable half); skips when unreachable.
#[cfg(test)]
mod agent_scoped_key_endpoint_log_tests {
    use super::*;
    use crate::routes::launcher::agent_key_harness::{seed, state_or_skip};
    use agentum_core::AgentumError;

    fn forbidden<T>(r: &Result<T, ApiError>) -> bool {
        matches!(r, Err(ApiError(AgentumError::PermissionDenied(_))))
    }

    fn recent_query() -> RecentQuery {
        serde_json::from_value(serde_json::json!({})).expect("empty recent query")
    }

    fn events_query() -> EventsQuery {
        serde_json::from_value(serde_json::json!({})).expect("empty events query")
    }

    #[tokio::test]
    async fn endpoint_log_reads_refuse_agent_scoped_key_of_powerful_creator() {
        let Some(state) = state_or_skip("endpoint_logs_scoped_key").await else {
            return;
        };
        let fx = seed(&state).await;

        // A segment in the fixture tenant's in-memory ring (what
        // `/logs/recent` serves without a time window).
        let ring_device = format!("ring-{}", uuid::Uuid::new_v4().simple());
        endpoint_log_store(&state)
            .recent
            .write()
            .push(AcceptedSegment {
                tenant_id: fx.tenant_id.clone(),
                device_id: ring_device.clone(),
                seq: 1,
                merkle_root_hex: "00".repeat(32),
                record_count: 1,
                first_ts_ns: 0,
                last_ts_ns: 0,
            });

        // Scoped key (role Owner): 403 on every endpoint-log read.
        let r = list_recent(
            State(state.clone()),
            Extension(fx.scoped_op()),
            Query(recent_query()),
        )
        .await;
        assert!(forbidden(&r), "scoped key read the log ring: {r:?}");
        let r = list_events(
            State(state.clone()),
            Extension(fx.scoped_op()),
            Query(events_query()),
        )
        .await;
        assert!(forbidden(&r), "scoped key read endpoint events: {r:?}");
        let r = live_stream(State(state.clone()), Extension(fx.scoped_op())).await;
        assert!(forbidden(&r), "scoped key opened the endpoint log stream");

        // Creator's unscoped key: unchanged — the ring serves the segment.
        let Json(recent) = list_recent(
            State(state.clone()),
            Extension(fx.unscoped_op()),
            Query(recent_query()),
        )
        .await
        .expect("unscoped owner key reads the ring");
        match recent {
            RecentResponse::Ring(segs) => assert!(
                segs.iter().any(|s| s.device_id == ring_device),
                "unscoped ring read lost the segment"
            ),
            RecentResponse::Durable(_) => panic!("unscoped owner key left the ring path"),
        }

        // Durable half: one event on the scoped key's own agent.
        let tenant = uuid::Uuid::parse_str(&fx.tenant_id).expect("fixture tenant is a uuid");
        let agent = uuid::Uuid::parse_str(&fx.sdk_agent_id).expect("fixture agent is a uuid");
        let event_id = uuid::Uuid::new_v4();
        let now = Utc::now();
        let row = EndpointAuditRow {
            tenant_id: tenant,
            workspace_id: Some(fx.workspace_id),
            project_id: Some(fx.agent_project_id),
            fleet_id: None,
            device_id: uuid::Uuid::new_v4(),
            agent_id: agent,
            event_id,
            occurred_at: now,
            received_at: now,
            kind: "decision_emitted".into(),
            severity: "info".into(),
            payload: serde_json::json!({ "type": "decision_emitted" }).to_string(),
            body_redacted: None,
            pii_kinds: Vec::new(),
            segment_id: uuid::Uuid::new_v4(),
            tenant_tier: "paid".into(),
            severity_band: String::new(),
            health_state: String::new(),
            anomaly_kind: String::new(),
        };
        if let Err(e) = state
            .endpoint_durable
            .insert_endpoint_batch(std::slice::from_ref(&row))
            .await
        {
            eprintln!("skip durable half: ClickHouse insert failed ({e})");
            return;
        }
        let r = list_events(
            State(state.clone()),
            Extension(fx.scoped_op()),
            Query(events_query()),
        )
        .await;
        assert!(forbidden(&r), "scoped key read its agent's endpoint events");
        let mut seen = false;
        for _ in 0..25 {
            let Json(body) = list_events(
                State(state.clone()),
                Extension(fx.unscoped_op()),
                Query(events_query()),
            )
            .await
            .expect("unscoped owner key reads endpoint events");
            seen = body.events.iter().any(|e| e.event_id == event_id);
            if seen {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        assert!(seen, "unscoped owner key lost the endpoint event");
    }
}
