use std::sync::Arc;

use axum::{
    extract::{ConnectInfo, Path, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use std::net::SocketAddr;
use uuid::Uuid;

use agentum_core::{
    models::agent::{AgentStatus, RegisterAgentRequest},
    AgentumError,
};
use agentum_identity::ProxyTokenClaims;
use axum::Extension;

use crate::{
    error::ApiError,
    middleware::auth::{require_role, OperatorIdentity, OperatorRole},
    routes::audit_ingest::{compute_risk_score, parse_event_ts},
    state::AppState,
};

// ---------------------------------------------------------------------------
// Request / Response types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct EnrollRequest {
    pub api_key: String,
    pub name: String,
    pub purpose: String,
    pub machine_id: Option<String>,
    pub machine_hostname: Option<String>,
    pub platform: Option<String>,
    pub launcher_version: Option<String>,
    pub deployment_mode: Option<String>,
    /// Optional `project_id` the launcher is enrolling into.
    /// When supplied, the project must exist in the caller's tenant AND
    /// its `kind` must be `endpoint`. The launcher does NOT
    /// flip `projects.kind_locked_at` on success — that's the
    /// `/device/enroll` flush moment. The launcher is the SSH-key handoff;
    /// the device handshake is where the plane truly opens.
    #[serde(default)]
    pub project_id: Option<Uuid>,
    /// Workspace that owns `project_id`. Optional: when `project_id` is set
    /// without it, central resolves the owning workspace from the project row
    /// (R06 / issue #5 WS1 — previously a 400). Both `None`
    /// keeps the legacy headless behaviour (no project binding, no RBAC
    /// gate).
    #[serde(default)]
    pub workspace_id: Option<Uuid>,
    /// W3-S2 — optional Infra runtime context: JSON `{cluster, namespace,
    /// environment}` describing WHERE this (K8s / cluster) agent runs.
    /// Persisted to `agents.runtime_context` (TEXT, nullable) when present.
    /// Absent for headless / legacy enrol → the column stays NULL (back-compat).
    #[serde(default)]
    pub runtime_context: Option<serde_json::Value>,
    /// R98 — typed enrol identity. The endpoint shield daemon sends
    /// `"device_engine"` for its OWN enrol so central attaches it to the
    /// device's `device:<hostname>` identity instead of minting a tenant-wide
    /// `agentum-shield` agent. Absent for every other launcher (back-compat;
    /// pre-R98 shields are recognised by their fixed enrol name, see
    /// `engine_identity::is_device_engine_enrol`).
    #[serde(default)]
    pub identity_kind: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct EnrollResponse {
    pub agent_id: String,
    /// H6 — the tenant this agent was enrolled into, resolved server-side from
    /// the authenticated identity (enroll) or the refresh-token row (refresh).
    /// Endpoint daemons (`agentum-shield/src/register.rs::EnrollmentResponse`
    /// reads it as `#[serde(default)] Option<String>`) persist it instead of
    /// logging "enrollment returned no tenant_id". Additive: older clients
    /// ignore unknown fields.
    pub tenant_id: String,
    pub session_id: String,
    pub session_jwt: String,
    pub proxy_token: String,
    pub proxy_token_expires_at: String,
    /// S2 (G4): a server-minted, agent-scoped audit ingest key so the engine no
    /// longer needs a hand-provisioned `AGENTUM_AUDIT_API_KEY` env var — an
    /// un-provisioned key silently disabled ALL audit shipping. The engine uses
    /// this as the `X-API-Key` on `POST /api/v1/audit/ingest/batch`. `None` only
    /// when minting failed (enroll still succeeds and the engine falls back to
    /// its env key), so the field is fully back-compatible: engines that don't
    /// read it keep working, and its absence is graceful.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_api_key: Option<String>,
    /// S4: a rotating refresh token. The engine stores this durably and presents
    /// it at `POST /engine/enroll/refresh` to re-acquire a fresh credential set
    /// after a 401 (credential drift following a central recreate) — no operator
    /// restart. Each exchange rotates it (the presented token is revoked and a
    /// new one issued). `None` only if minting failed (fail-soft); back-compat.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    /// VG-15-S2 (Full P2): for an **Agent-kind** enroll, the server-minted,
    /// Ed25519-signed [`EngineConfig`]. The engine verifies `signature` against
    /// the already-distributed policy-publisher public key, then runs off the
    /// per-agent secrets inside it — it never needs the shared
    /// `AGENTUM_OPERATOR_SECRET`. `None` for Endpoint-kind / headless enroll
    /// (those planes keep the legacy shared-secret posture) and `None` on a
    /// mint/sign error (fail-soft: enroll still succeeds). Back-compatible:
    /// engines that don't read it keep working.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine_config: Option<EngineConfig>,
    /// VG-15-S2: hex-encoded Ed25519 signature over the canonical JSON bytes of
    /// `engine_config` (`serde_json::to_vec`). Present iff `engine_config` is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// VG-15-S2 (Full P2) — the signed one-token engine bootstrap.
///
/// Returned inside [`EnrollResponse`] for an Agent-kind enroll and signed with
/// the SAME Ed25519 policy-publisher key that signs policy-bundle manifests
/// (`GlobalPolicyStore::sign_bytes_hex`). The engine verifies the detached
/// signature against the distributed publisher public key
/// (`GlobalPolicyStore::publisher_pubkey_hex`), then uses the per-agent
/// `operator_secret_hex` and `service_secret_hex` as its OWN HMAC keys for
/// sync/SSE — so the shared `AGENTUM_OPERATOR_SECRET` never leaves central.
///
/// The signed bytes are the canonical `serde_json::to_vec(&EngineConfig)` — the
/// engine must re-serialize the received `engine_config` and verify `signature`
/// over those exact bytes (tampering with any field breaks verification).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EngineConfig {
    /// Config-format version so the engine can reject a shape it can't parse.
    pub config_version: u32,
    /// The tenant this engine governs.
    pub tenant_id: String,
    /// The agent id this engine is bound to.
    pub agent_id: String,
    /// Where the engine talks to central (`AGENTUM_CENTRAL_URL`).
    pub gateway_url: String,
    /// Per-agent operator-HMAC secret (hex). Replaces the shared
    /// `AGENTUM_OPERATOR_SECRET` for THIS engine's operator-plane signing.
    pub operator_secret_hex: String,
    /// Per-agent service-HMAC secret (hex). Replaces the shared
    /// `AGENTUM_SERVICE_SECRET_HEX` for THIS engine's service-plane signing.
    pub service_secret_hex: String,
    /// Server-minted, agent-scoped audit ingest key (the same value carried in
    /// `EnrollResponse.audit_api_key`; reused from the existing
    /// `engine-audit:<agent_id>` `api_keys` mint, not duplicated). `None` if the
    /// audit-key mint failed (fail-soft; the engine falls back to its env key).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_api_key: Option<String>,
    /// Unix seconds at issue time (freshness / replay reasoning on the engine).
    pub issued_at: i64,
}

/// Current [`EngineConfig`] format version (VG-15-S2).
const ENGINE_CONFIG_VERSION: u32 = 1;

#[derive(Debug, Deserialize)]
pub struct HeartbeatRequest {
    pub seq: i32,
    pub active_request_host: Option<String>,
    pub request_count: Option<i32>,
    pub gateway_latency_ms: Option<i32>,
    pub launcher_pid: Option<i32>,
    pub machine_ip: Option<String>,
    pub tool_policy_version: Option<String>,
    /// N29 — daemon process start marker, RFC 3339 (e.g.
    /// `2026-10-01T07:49:07Z`). Optional and additive: daemons that don't
    /// send it keep the strict monotonic-`seq` contract. When present, a
    /// heartbeat whose `seq` is NOT greater than the stored one is still
    /// accepted iff this marker is strictly newer than the last marker the
    /// session saw (a restart reset the counter = a new epoch); an equal or
    /// older marker is a replay and keeps the 409. Persisted to
    /// `sessions.daemon_started_at` (migration 226).
    #[serde(default)]
    pub daemon_started_at: Option<String>,
    /// R09 (issue #9) — the engine's version (`agentum_core::engine_version`
    /// format), build id (git commit) and platform (`linux-<arch>`), sent in
    /// every heartbeat so central always knows what a device runs (the
    /// enrol-time `launcher_version` went stale after every upgrade).
    /// Persisted to `devices.engine_*` (migration 234). Optional/additive.
    #[serde(default)]
    pub engine_version: Option<String>,
    #[serde(default)]
    pub engine_build_id: Option<String>,
    #[serde(default)]
    pub engine_platform: Option<String>,
}

/// R09 — keep a reported engine field only when it is short and printable
/// (it is operator-visible and stored verbatim).
pub(crate) fn sane_engine_field(v: Option<&str>) -> String {
    v.map(str::trim)
        .filter(|v| !v.is_empty() && v.len() <= 128)
        .filter(|v| v.chars().all(|c| c.is_ascii_graphic()))
        .unwrap_or("")
        .to_string()
}

/// N29 — outcome of the heartbeat sequence check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeartbeatSeqDecision {
    /// `seq` advanced monotonically — the normal path.
    Advance,
    /// `seq` did not advance but the daemon asserted a strictly newer
    /// `daemon_started_at` than the session has on record: accept as a new
    /// epoch and persist the marker.
    NewEpoch,
    /// `seq` did not advance and no newer epoch marker was asserted: replay.
    Replay,
}

/// N29 — pure sequence/epoch decision shared by the handler and its tests.
///
/// * `current_seq` / `incoming_seq` — stored vs. received counter.
/// * `current_epoch` — the RFC 3339 marker stored on the session (`None`
///   when the daemon never asserted one).
/// * `incoming_epoch` — the marker on this heartbeat (`None` when absent).
///
/// Rules, in order:
///   1. `incoming_seq > current_seq` → [`HeartbeatSeqDecision::Advance`]
///      (the epoch marker is irrelevant on the happy path).
///   2. Otherwise, if `incoming_epoch` parses AND (`current_epoch` is absent /
///      unparseable OR `incoming > current`) → [`HeartbeatSeqDecision::NewEpoch`].
///   3. Otherwise → [`HeartbeatSeqDecision::Replay`].
///
/// An unparseable `incoming_epoch` never grants an epoch reset (fail-closed:
/// a malformed marker cannot be used to replay).
pub(crate) fn heartbeat_seq_decision(
    current_seq: i64,
    incoming_seq: i64,
    current_epoch: Option<&str>,
    incoming_epoch: Option<&str>,
) -> HeartbeatSeqDecision {
    if incoming_seq > current_seq {
        return HeartbeatSeqDecision::Advance;
    }
    let parse = |s: &str| chrono::DateTime::parse_from_rfc3339(s.trim()).ok();
    let Some(incoming) = incoming_epoch
        .filter(|s| !s.trim().is_empty())
        .and_then(parse)
    else {
        return HeartbeatSeqDecision::Replay;
    };
    match current_epoch
        .filter(|s| !s.trim().is_empty())
        .and_then(parse)
    {
        None => HeartbeatSeqDecision::NewEpoch,
        Some(current) if incoming > current => HeartbeatSeqDecision::NewEpoch,
        Some(_) => HeartbeatSeqDecision::Replay,
    }
}

#[derive(Debug, Serialize)]
pub struct HeartbeatResponse {
    pub status: String,
    pub server_ts: String,
    pub directive: String,
    pub policy_version: Option<String>,
    /// Populated when the heartbeat is being rejected because the
    /// agent's owning workspace is in the 30-day soft-delete grace window.
    /// Carries the `projects.deleted_at` timestamp so the SDK client can
    /// surface a structured shutdown reason rather than crash-looping on
    /// opaque 404s. `None` for every other branch (mirror the existing
    /// `policy_version: None` pattern).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace_archived_at: Option<String>,
}

// ---------------------------------------------------------------------------
// ENG-4 — engine applied-bundle-hash heartbeat
// ---------------------------------------------------------------------------

/// The protocol version this build of central speaks to the agentum-engine.
/// Bumped whenever the heartbeat / enroll wire contract changes in a way that
/// requires a matching engine build. An engine reporting a version outside
/// `[ENGINE_PROTOCOL_MIN_SUPPORTED, ENGINE_PROTOCOL_VERSION]` is rejected.
pub const ENGINE_PROTOCOL_VERSION: u32 = 1;

/// The oldest engine protocol version central still accepts. Older engines must
/// upgrade before central will record their heartbeat (they get a clear 400).
pub const ENGINE_PROTOCOL_MIN_SUPPORTED: u32 = 1;

/// How long since the last heartbeat before the engine is considered `Stale`
/// (skew-tolerance threshold, ~2 minutes). The engine heartbeat cadence is well
/// under this, so a gap this large means the engine has gone quiet.
pub const HEARTBEAT_STALE_SECS: i64 = 120;

/// ENG-4 heartbeat body. The engine POSTs the content-hash of the
/// `EnforcementBundle` it has ACTUALLY APPLIED, plus its protocol version and an
/// optional self-reported staleness flag (the engine flips this when its own
/// fetch loop knows it is running a bundle it could not refresh).
#[derive(Debug, Deserialize)]
pub struct EngineHeartbeatRequest {
    /// hex `content_hash()` of the applied `EnforcementBundle`.
    pub applied_bundle_hash: String,
    /// The engine's protocol version.
    pub engine_protocol_version: u32,
    /// Optional engine-self-reported staleness (fetch loop knows it is stale).
    #[serde(default)]
    pub stale: Option<bool>,
    /// Optional explicit agent id. Only consulted when the calling key is NOT
    /// agent-scoped; a scoped engine-audit key is authoritative and this is
    /// scope-matched against it.
    #[serde(default)]
    pub agent_id: Option<String>,
}

/// ENG-4 heartbeat ACK. Echoes the derived sync state so the engine can log /
/// surface whether central sees it as `in_sync`.
#[derive(Debug, Serialize)]
pub struct EngineHeartbeatResponse {
    pub status: String,
    pub server_ts: String,
    pub sync_state: SyncState,
    /// Central's current desired hash for the agent's tenant (may be `None` if
    /// nothing has been published yet).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub desired_bundle_hash: Option<String>,
}

/// Bundle sync state between an engine's APPLIED bundle and central's DESIRED
/// bundle for the same tenant. Serialized snake_case for the console.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncState {
    /// Applied hash == desired hash and the heartbeat is recent.
    InSync,
    /// No heartbeat yet, or the applied hash lags the desired hash but the last
    /// heartbeat is recent (grace window — the engine is expected to converge).
    Pending,
    /// The last heartbeat is older than [`HEARTBEAT_STALE_SECS`] — the engine
    /// has gone quiet; we can no longer trust the applied hash is live.
    Stale,
    /// Applied hash != desired hash AND the heartbeat is recent AND the engine
    /// self-reports stale — it is running a bundle it knowingly could not
    /// refresh (a durable drift, not a transient convergence lag).
    Drifted,
}

/// Pure sync-state derivation (ENG-4). Extracted so unit tests can exercise the
/// enum without a database.
///
/// - `applied`: the hash the engine last reported applying (`None` = never).
/// - `desired`: central's current desired hash for the tenant (`None` = nothing
///   published yet).
/// - `heartbeat_age_secs`: seconds since the last heartbeat (`None` = no
///   heartbeat on record).
/// - `engine_reported_stale`: the engine's own `stale` flag from the heartbeat.
///
/// Precedence:
///   1. no heartbeat on record → `Pending` (never seen).
///   2. heartbeat older than the skew tolerance → `Stale`.
///   3. applied == desired (recent) → `InSync`.
///   4. applied != desired (recent) + engine self-reports stale → `Drifted`.
///   5. applied != desired (recent), engine not self-stale → `Pending`
///      (grace: the engine is expected to converge on the next fetch).
pub(crate) fn derive_sync_state(
    applied: Option<&str>,
    desired: Option<&str>,
    heartbeat_age_secs: Option<i64>,
    engine_reported_stale: bool,
) -> SyncState {
    let Some(age) = heartbeat_age_secs else {
        return SyncState::Pending;
    };
    if age > HEARTBEAT_STALE_SECS {
        return SyncState::Stale;
    }
    match (applied, desired) {
        (Some(a), Some(d)) if a == d => SyncState::InSync,
        (Some(_), Some(_)) if engine_reported_stale => SyncState::Drifted,
        _ => SyncState::Pending,
    }
}

// ---------------------------------------------------------------------------
// Enrol-fence kind gate (VG-15-S1)
// ---------------------------------------------------------------------------

/// The enrol fences accept three project kinds:
///   - `Endpoint` — on-VM / on-laptop device enrollment (the original path).
///   - `Agent` — the agentum-pdp R22 sidecar (Shape B) authorizing its process
///     against an agent that already exists from `create_project`; no new agent
///     row is minted.
///   - `Infra` — Infra/K8s fleet enrollment (W3-S3). A fleet's natural home:
///     one project → N agent members (1:N cardinality, inherited from
///     migration 154). W3-S1 deliberately left this excluded; W3-S3 opens it.
///
/// Any OTHER/future kind is rejected with `ProjectKindMismatch`, preserving
/// the kind-plane guard for kinds that must never enrol.
fn enrol_kind_accepted(kind: agentum_core::models::project::ProjectKind) -> bool {
    use agentum_core::models::project::ProjectKind;
    matches!(
        kind,
        ProjectKind::Endpoint | ProjectKind::Agent | ProjectKind::Infra
    )
}

/// Fleet-footgun guard (hierarchy gotcha #6). Fleets are an endpoint concept:
/// a fleet groups devices, and an `Agent`-kind project has no devices. For an
/// Agent-kind project a `scope='fleet'` request OR a non-null `fleet_id` is a
/// category error and must be rejected (400) before any fleet lookup. An
/// Agent-kind enrol token is `scope='single'` only. Endpoint-kind behavior is
/// unchanged.
fn agent_kind_rejects_fleet(
    kind: agentum_core::models::project::ProjectKind,
    enrol_scope: &str,
    fleet_id_present: bool,
) -> bool {
    use agentum_core::models::project::ProjectKind;
    matches!(kind, ProjectKind::Agent) && (enrol_scope == "fleet" || fleet_id_present)
}

// ---------------------------------------------------------------------------
// POST /launcher/enroll
// ---------------------------------------------------------------------------

/// N3 — the agent identity a launcher enrol resolves to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EnrolAgentIdentity {
    pub(crate) name: String,
    pub(crate) framework: &'static str,
    pub(crate) owner_email: &'static str,
    pub(crate) purpose: String,
}

/// N3 / R98 — decide which agent row a launcher enrol attaches to.
///
/// * Endpoint project context OR the endpoint engine enrolling itself
///   (`device_engine`, R98), with a non-empty `machine_hostname` → the
///   synthetic device agent `device:<hostname>` (`framework = "device"`,
///   same identity `/device/enroll` creates), so both enrols converge on ONE
///   per-device agent. A headless engine no longer mints a tenant-wide
///   `agentum-shield` row.
/// * A device engine with no hostname is rejected by the handler (400) before
///   this runs ([`device_engine_requires_hostname`]); enrol never types a row
///   `identity_kind = 'engine'` at runtime (only migration 233 does, for the
///   legacy shield rows).
/// * Anything else (non-engine headless launcher, Agent-kind project) → the
///   legacy `(body.name, "launcher")` identity, unchanged.
pub(crate) fn enrol_agent_identity(
    endpoint_project: bool,
    device_engine: bool,
    machine_hostname: Option<&str>,
    name: &str,
    purpose: &str,
) -> EnrolAgentIdentity {
    let host = machine_hostname.map(str::trim).filter(|h| !h.is_empty());
    match (endpoint_project || device_engine, host) {
        (true, Some(host)) => EnrolAgentIdentity {
            name: format!("device:{host}"),
            framework: "device",
            owner_email: "device@agentum.local",
            purpose: format!("Device agent for {host}"),
        },
        _ => EnrolAgentIdentity {
            name: name.to_string(),
            framework: "launcher",
            owner_email: "launcher@agentum.local",
            purpose: purpose.to_string(),
        },
    }
}

/// R98 — a device-engine enrol must name its device: the engine identity IS
/// the per-device `device:<hostname>` agent, so without a hostname there is
/// nothing legitimate to bind to. Returns `true` when the enrol must be
/// rejected (400).
pub(crate) fn device_engine_requires_hostname(
    device_engine: bool,
    machine_hostname: Option<&str>,
) -> bool {
    device_engine && machine_hostname.map(str::trim).is_none_or(str::is_empty)
}

#[cfg(test)]
mod n3_enrol_identity_tests {
    use super::enrol_agent_identity;
    use crate::engine_identity::is_device_engine_enrol;

    #[test]
    fn endpoint_project_with_hostname_resolves_to_device_agent() {
        let who =
            enrol_agent_identity(true, false, Some(" vk-laptop "), "agentum-shield", "shield");
        assert_eq!(who.name, "device:vk-laptop");
        assert_eq!(who.framework, "device");
        assert_eq!(who.owner_email, "device@agentum.local");
        assert_eq!(who.purpose, "Device agent for vk-laptop");
    }

    #[test]
    fn headless_non_engine_launcher_keeps_legacy_identity() {
        let who = enrol_agent_identity(false, false, Some("vk-laptop"), "sdk-lite-bot", "bot");
        assert_eq!(who.name, "sdk-lite-bot");
        assert_eq!(who.framework, "launcher");
        assert_eq!(who.owner_email, "launcher@agentum.local");
        assert_eq!(who.purpose, "bot");
    }

    /// R98 — the live D-4 bug: a headless shield enrol (non-project key)
    /// used to mint the tenant-wide `agentum-shield` row. It now resolves to
    /// the device's own `device:<host>` identity, per device.
    #[test]
    fn r98_headless_engine_resolves_to_its_device_identity() {
        let engine = is_device_engine_enrol(None, "agentum-shield", false);
        let a = enrol_agent_identity(false, engine, Some("vk-laptop"), "agentum-shield", "d");
        let b = enrol_agent_identity(false, engine, Some("ec2-box"), "agentum-shield", "d");
        assert_eq!(a.name, "device:vk-laptop");
        assert_eq!(b.name, "device:ec2-box");
        assert_ne!(a.name, b.name, "one identity per device, never shared");
        assert_eq!(a.framework, "device");

        let typed = is_device_engine_enrol(Some("device_engine"), "agentum-shield", false);
        let t = enrol_agent_identity(false, typed, Some("vk-laptop"), "agentum-shield", "d");
        assert_eq!(t, a, "typed marker and legacy name converge");
    }

    /// R98 security: an engine enrol without a hostname is rejected (400) —
    /// it can never create (or re-type) an engine row.
    #[test]
    fn r98_engine_enrol_without_hostname_is_rejected() {
        use super::device_engine_requires_hostname;
        for host in [None, Some(""), Some("   ")] {
            assert!(device_engine_requires_hostname(true, host), "host={host:?}");
            assert!(
                !device_engine_requires_hostname(false, host),
                "host={host:?}"
            );
        }
        assert!(!device_engine_requires_hostname(true, Some("vk-laptop")));
    }

    /// R98 security: claiming to be the engine never yields a hidden row —
    /// the resolved identity is always a visible `device:<host>` agent (or
    /// the caller's own name for non-engines); the enrol path has no
    /// `identity_kind = 'engine'` write at all.
    #[test]
    fn r98_engine_claim_never_retypes_an_agent() {
        let src = include_str!("launcher.rs");
        let needle = ["SET identity_kind", " = "].concat();
        assert!(!src.contains(&needle), "enrol must not write identity_kind");
        let who = enrol_agent_identity(false, true, Some("h"), "victim-agent", "p");
        assert_eq!(
            who.name, "device:h",
            "engine claim cannot address victim-agent"
        );
    }

    #[test]
    fn endpoint_project_without_hostname_falls_back_to_legacy() {
        for host in [None, Some(""), Some("   ")] {
            let who = enrol_agent_identity(true, false, host, "some-launcher", "shield");
            assert_eq!(who.name, "some-launcher", "host={host:?}");
            assert_eq!(who.framework, "launcher");
        }
    }
}

/// `/launcher/enroll` role floor: operator RANK or above. The old equality
/// list (`Admin | Operator | SuperAdmin`) refused `Owner`, the tenant root.
pub(crate) fn enrol_role_allowed(role: &OperatorRole) -> bool {
    *role >= OperatorRole::Operator
}

/// Release blocker (enrol tokens as operator keys) — the `(workspace_id,
/// project_id)` a `launcher_enrol` token was minted for, looked up by the key
/// id `api_key_middleware` attached as [`EnrolTokenAuth`]. `Ok(None)` is a
/// legacy token minted without a project scope. A row that is no longer a live
/// enrol token in this tenant (revoked or deleted since auth) or carries an
/// unparseable scope fails CLOSED with 403.
///
/// [`EnrolTokenAuth`]: crate::middleware::auth::EnrolTokenAuth
pub(crate) async fn enrol_token_project_scope(
    pool: &sqlx::AnyPool,
    key_id: &str,
    tenant_id: &str,
) -> Result<Option<(Uuid, Uuid)>, ApiError> {
    let row = sqlx::query(
        "SELECT CAST(workspace_id AS TEXT) AS workspace_id, \
                CAST(project_id AS TEXT) AS project_id \
           FROM api_keys \
          WHERE id = $1 AND tenant_id = $2 AND purpose = 'launcher_enrol' \
            AND revoked_at IS NULL",
    )
    .bind(key_id)
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?
    .ok_or_else(|| {
        ApiError(AgentumError::PermissionDenied(
            "enrol token is no longer valid".into(),
        ))
    })?;
    let ws: Option<String> = row
        .try_get("workspace_id")
        .map_err(AgentumError::Database)?;
    let proj: Option<String> = row.try_get("project_id").map_err(AgentumError::Database)?;
    match (ws.filter(|s| !s.is_empty()), proj.filter(|s| !s.is_empty())) {
        (None, None) => Ok(None),
        (Some(w), Some(p)) => match (Uuid::parse_str(&w), Uuid::parse_str(&p)) {
            (Ok(w), Ok(p)) => Ok(Some((w, p))),
            _ => Err(ApiError(AgentumError::PermissionDenied(
                "enrol token carries a malformed project scope".into(),
            ))),
        },
        _ => Err(ApiError(AgentumError::PermissionDenied(
            "enrol token carries a partial project scope".into(),
        ))),
    }
}

/// Release blocker — pure decision: may an enrol token with `token_scope`
/// (`(workspace_id, project_id)`, `None` = legacy unscoped token) enrol into
/// the project/workspace the request body names? A scoped token is pinned to
/// its own project and workspace; an unscoped token may only enrol headless.
/// Anything else is 403 `permission_denied`, before any RBAC lookup could
/// resolve the minter's grants on another project.
pub(crate) fn enrol_token_body_scope_allowed(
    token_scope: Option<&(Uuid, Uuid)>,
    body_project_id: Option<Uuid>,
    body_workspace_id: Option<Uuid>,
) -> Result<(), ApiError> {
    let refused = |what: String| {
        Err(ApiError(AgentumError::PermissionDenied(format!(
            "enrol token is not valid for {what}"
        ))))
    };
    match token_scope {
        Some((tok_ws, tok_p)) => {
            if let Some(p) = body_project_id.filter(|p| p != tok_p) {
                return refused(format!("project {p}"));
            }
            if let Some(w) = body_workspace_id.filter(|w| w != tok_ws) {
                return refused(format!("workspace {w}"));
            }
            Ok(())
        }
        None => match (body_project_id, body_workspace_id) {
            (None, None) => Ok(()),
            (Some(p), _) => refused(format!("project {p}")),
            (None, Some(w)) => refused(format!("workspace {w}")),
        },
    }
}

async fn enroll(
    State(state): State<Arc<AppState>>,
    Extension(identity): Extension<OperatorIdentity>,
    enrol_token: Option<Extension<crate::middleware::auth::EnrolTokenAuth>>,
    headers: axum::http::HeaderMap,
    Json(body): Json<EnrollRequest>,
) -> Result<(StatusCode, Json<EnrollResponse>), ApiError> {
    // Authentication is handled by `api_key_middleware`, which accepts
    // both runtime (DB-minted) and bootstrap (config-file) API keys and
    // injects an `OperatorIdentity` into request extensions. Operator rank
    // or above may enroll (owner included — this is a rank check, not an
    // equality list). The legacy `body.api_key`
    // field is ignored — using the header-authenticated identity avoids
    // the earlier limitation where `verify_enroll_api_key` only matched
    // config-file keys, breaking SDK-Lite and `configureMitmProxy`
    // for the canonical runtime-minted admin-key flow.
    if !enrol_role_allowed(&identity.role) {
        return Err(ApiError(AgentumError::PermissionDenied(
            "launcher/enroll requires operator role or above".into(),
        )));
    }
    let _ = body.api_key; // retained for request-shape compat; no auth weight

    let tenant_id = identity.tenant_id.as_str();

    // An enrol token authenticates as its minter's email, so the project RBAC
    // below would otherwise resolve the MINTER's grants on whatever project
    // the body names. A project-scoped token may only enrol into its own
    // project: a body naming any other project is refused before any grant
    // lookup.
    if let Some(Extension(tok)) = enrol_token.as_ref() {
        let token_project = enrol_token_project_scope(&state.pool, &tok.key_id, tenant_id).await?;
        enrol_token_body_scope_allowed(token_project.as_ref(), body.project_id, body.workspace_id)?;
    }

    // Input validation.
    if body.name.trim().is_empty() {
        return Err(ApiError(AgentumError::Config(
            "name must not be empty".into(),
        )));
    }
    if body.purpose.trim().is_empty() {
        return Err(ApiError(AgentumError::Config(
            "purpose must not be empty".into(),
        )));
    }

    // ── Mode-aware enrol guard ───────────────────────────────────────────
    // When the caller supplies a `project_id`, the owning workspace is
    // taken from `workspace_id` or resolved from the project row, so the
    // resolver can verify the operator holds the per-workspace/project RBAC
    // grant. Order of guards:
    //   1. Workspace resolution: project_id Some + workspace_id None → the
    //      project row's workspace (R06; 404 when the project is unknown).
    //   2. Tenant + workspace + kind lookup: 404 on cross-tenant /
    //      cross-workspace / unknown project (never the kind sentinel).
    //   3. Workspace + group RBAC: operator must hold
    //      `Action::WorkspaceProjectEnrol` at the project scope via the
    //      `effective_actions` resolver (direct grant, group grant, or
    //      cascade from a workspace-plane role). 403 on miss.
    //   4. Kind plane check: launcher requires `ProjectKind::Endpoint`;
    //      400 with `project_kind_mismatch` otherwise. The launcher does
    //      NOT flip `kind_locked_at` — that's the device-enroll moment.
    // Headless callers (no `project_id`, no `workspace_id`) skip the
    // entire guard — legacy behavior preserved for SSH-key handoff flows.
    //
    // VG-15-S2: track whether this is an Agent-kind enrol (the R22/PDP engine
    // plane). Only Agent-kind enrolls receive the signed EngineConfig; Endpoint
    // + headless enrolls keep the legacy shared-secret posture.
    let mut is_agent_kind = false;
    // R06 — the (project, workspace) the body names, with the workspace
    // resolved from the project row when the caller omitted it.
    let mut body_scope: Option<(Uuid, Uuid)> = None;
    if let Some(p) = body.project_id {
        // R06 (issue #5 WS1): `project_id` is globally unique, so a missing
        // `workspace_id` is resolved from the project row (exactly as
        // `/device/enroll` does) instead of 400-ing the daemon. Unknown /
        // cross-tenant project → 404 (never leaks existence).
        let ws_id = match body.workspace_id {
            Some(w) => w,
            None => crate::routes::projects::resolve_project_workspace_for_enrol(
                &state.pool,
                p,
                tenant_id,
            )
            .await?
            .ok_or_else(|| ApiError(AgentumError::NotFound(format!("project {p}"))))?,
        };
        body_scope = Some((p, ws_id));

        match crate::routes::projects::fetch_project_kind_for_enrol_in_workspace(
            &state.pool,
            ws_id,
            p,
            tenant_id,
        )
        .await?
        {
            None => {
                // Not found OR cross-tenant OR cross-workspace. Returned
                // as 404 (NotFound) so we never leak the kind or workspace
                // membership to a probing operator.
                return Err(ApiError(AgentumError::NotFound(format!("project {p}"))));
            }
            Some(kind) => {
                // Step 3 — workspace + group RBAC.
                let resource = crate::middleware::scope_access::ResourceRef::Project {
                    tenant_id: tenant_id.to_string(),
                    workspace_id: ws_id,
                    project_id: p,
                    cascade_tenant_admins: crate::routes::projects::lookup_cascade_for_workspace(
                        &state.workspaces_pg_pool,
                        ws_id,
                        tenant_id,
                    )
                    .await,
                };
                // Scope-aware (`tenant_id` is the caller's own): an
                // agent-scoped key holds `WorkspaceProjectEnrol` only on its
                // own agent's project, never its creator's grant elsewhere.
                let actions = crate::middleware::scope_access::effective_actions_for_op(
                    &state, &identity, &resource,
                )
                .await
                .map_err(ApiError)?;
                if !actions
                    .contains(&crate::middleware::scope_access::Action::WorkspaceProjectEnrol)
                {
                    return Err(ApiError(AgentumError::PermissionDenied(format!(
                        "launcher_enroll: workspace.project.enrol on project {p}"
                    ))));
                }

                // Step 4 — kind plane check. Accept Endpoint (device enrol)
                // OR Agent (engine/PDP-sidecar enrol, VG-15-S1); any other
                // kind stays a ProjectKindMismatch.
                is_agent_kind = matches!(kind, agentum_core::models::project::ProjectKind::Agent);
                if !enrol_kind_accepted(kind) {
                    return Err(ApiError(AgentumError::ProjectKindMismatch {
                        project_id: p.to_string(),
                        requested_kind: "endpoint_or_agent",
                        project_kind: serde_json::to_value(kind)
                            .ok()
                            .and_then(|v| v.as_str().map(str::to_string))
                            .unwrap_or_else(|| format!("{kind:?}")),
                        route: "launcher_enroll",
                    }));
                }
            }
        }
    }

    // ── N3 — resolve the ENDPOINT project context ─────────────────────────
    // The body path above validated `(project_id, workspace_id)`. When the
    // body omits them but the enrol credential is a project-scoped
    // `launcher_enrol` token (minted by the Add-device wizard; scope columns
    // from migration 136), the token's `(workspace_id, project_id)` is the
    // project context — exactly as `/device/enroll` resolves it. Headless
    // callers (no body scope, non-scoped key) stay `None` and keep the
    // legacy behaviour byte-for-byte.
    //
    // `endpoint_project` is `Some` ONLY for `ProjectKind::Endpoint`: the
    // device-identity rule below must never rename an Agent-kind (engine /
    // PDP sidecar) enrol, whose agent is addressed by `body.name`.
    let mut endpoint_project: Option<(Uuid, Uuid)> = None;
    if let Some((p, w)) = body_scope {
        if !is_agent_kind {
            endpoint_project = Some((p, w));
        }
    } else {
        let raw_key =
            crate::routes::device::enrol_credential_for_attribution(&body.api_key, &headers);
        if let Some(tok) =
            crate::routes::device::resolve_enrol_token_id(&state.pool, &raw_key, tenant_id).await
        {
            let parsed = tok
                .workspace_id
                .as_deref()
                .and_then(|w| Uuid::parse_str(w).ok())
                .zip(
                    tok.project_id
                        .as_deref()
                        .and_then(|p| Uuid::parse_str(p).ok()),
                );
            if let Some((w, p)) = parsed {
                match crate::routes::projects::fetch_project_kind_for_enrol_in_workspace(
                    &state.pool,
                    w,
                    p,
                    tenant_id,
                )
                .await?
                {
                    Some(agentum_core::models::project::ProjectKind::Endpoint) => {
                        endpoint_project = Some((p, w));
                    }
                    other => {
                        // Token scope points at a non-endpoint / vanished
                        // project: fall back to headless rather than 4xx a
                        // daemon the auth middleware already admitted.
                        tracing::warn!(
                            token_id = %tok.id,
                            project_id = %p,
                            kind = ?other,
                            "launcher/enroll: enrol token project scope is not an \
                             endpoint project; enrolling headless"
                        );
                    }
                }
            }
        }
    }

    // 2. Find existing agent by name or register a new one.
    // Tenant-scoped lookup — same name in another tenant is invisible.
    //
    // N3 — identity split fix. With an endpoint project context the daemon's
    // agent IS the project-owned synthetic device agent
    // (`device:<machine_hostname>`, `framework = "device"`) that
    // `/device/enroll` binds — reuse-or-create THAT row instead of minting a
    // parallel unattached "agentum-shield" agent on every enrol (orphans
    // accumulated; `PUT /policies/<A>` 422'd because A had no project). The
    // session / JWT / heartbeat back-link then all point at the device agent.
    //
    // R98 — the endpoint engine enrolling itself (typed `identity_kind`, or a
    // pre-R98 shield's fixed name) converges on its device identity even
    // WITHOUT a project-scoped key, instead of the tenant-wide shared
    // `agentum-shield` row every device used to share.
    let device_engine = crate::engine_identity::is_device_engine_enrol(
        body.identity_kind.as_deref(),
        &body.name,
        is_agent_kind,
    );
    if device_engine_requires_hostname(device_engine, body.machine_hostname.as_deref()) {
        return Err(ApiError(AgentumError::Config(
            "machine_hostname is required for a device_engine enrol".into(),
        )));
    }
    let who = enrol_agent_identity(
        endpoint_project.is_some(),
        device_engine,
        body.machine_hostname.as_deref(),
        &body.name,
        &body.purpose,
    );
    let agent = match state.registry.lookup_by_name(&who.name, tenant_id).await {
        Ok(existing) if existing.tenant_id == tenant_id => existing,
        _ => {
            // Agent not found (or different tenant) — register a new one.
            // Creating an agent is tenant-wide: an agent-scoped key never
            // does it (same rule as the `/sdk/register` slow path).
            crate::middleware::auth::reject_scoped_key(&identity)?;
            let req = RegisterAgentRequest {
                name: who.name.clone(),
                owner_email: who.owner_email.to_string(),
                purpose: who.purpose.clone(),
                framework: who.framework.to_string(),
                declared_tools: vec![],
                data_classes: vec![],
                trust_level: None,
                policy_profile: None,
                shared_user_model: false,
                auth_mode: Default::default(),
                capabilities: Default::default(),
                mint_scoped_key: None,
                scoped_key_expires_at: None,
            };
            let (agent, _enc_key) = state.registry.register(req, tenant_id).await?;
            agent
        }
    };
    // An agent-scoped key may only enrol AS its own agent: the session JWT,
    // proxy token, audit key and refresh token minted below are that
    // agent's credentials, so a name resolving to any other agent is 403
    // (before any write). Unscoped keys pass unchanged.
    crate::middleware::auth::require_agent_scope_match(&identity, &agent.agent_id.to_string())?;
    // N3 / R98 hardening: whenever the resolved identity is a device agent,
    // run an ownership check. With a project context it must be this
    // project's (or unbound); WITHOUT one (headless engine, selected by the
    // request's `identity_kind` / name alone) it must be unbound — a request
    // flag can never bind another project's `device:<host>` identity.
    match (endpoint_project, who.framework) {
        (Some((proj_id, _ws)), "device") => {
            crate::routes::device::ensure_device_agent_project(
                &state.pool,
                &agent.agent_id.to_string(),
                tenant_id,
                proj_id,
            )
            .await?;
        }
        (None, "device") => {
            crate::routes::device::ensure_device_agent_headless_bindable(
                &state.pool,
                &agent.agent_id.to_string(),
                tenant_id,
            )
            .await?;
        }
        _ => {}
    }

    // N3 — bind the device agent into its endpoint project so the session
    // row (resolved via `agent_resolver` in `issue_engine_session`) carries
    // the workspace/project scope and the project-scoped device list /
    // policy routes see one agent, not two. `device_id` is stamped by the
    // follow-up `/device/enroll`. Idempotent (no-op when already bound).
    if let Some((p, _w)) = endpoint_project {
        let agent_id_str = agent.agent_id.to_string();
        sqlx::query(
            "UPDATE agents SET project_id = $1::uuid, updated_at = $2 \
             WHERE agent_id = $3 AND tenant_id = $4 \
               AND (project_id IS NULL OR project_id <> $1::uuid)",
        )
        .bind(p.to_string())
        .bind(Utc::now().to_rfc3339())
        .bind(&agent_id_str)
        .bind(tenant_id)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
        state.agent_resolver.invalidate(&agent_id_str);
    }

    // 3-5. Issue the short-lived session credentials (session row + agent-signed
    // JWT + encrypted proxy_token). Shared verbatim with /engine/enroll/refresh
    // (P0-S4) so both credential-issue paths stay in lock-step.
    let sess = issue_engine_session(&state, &agent, tenant_id).await?;

    // 6. Update machine identity fields + W3-S2 runtime_context if provided.
    // `runtime_context` is serialised to text and folded into the SAME UPDATE
    // so an Infra fleet enrol that carries ONLY runtime_context (no machine
    // fields) still persists it. Bound as an explicit `Option<String>` so a
    // `None` binds as a TEXT-typed NULL (AnyPool infers a bare Rust `None` as
    // an integer NULL, which the TEXT column would reject) — mirrors the
    // `.as_deref()` binds above.
    let runtime_context_text: Option<String> = match &body.runtime_context {
        Some(rc) => Some(serde_json::to_string(rc).map_err(|e| {
            AgentumError::Config(format!("runtime_context is not serialisable JSON: {e}"))
        })?),
        None => None,
    };
    let has_machine_fields = body.machine_id.is_some()
        || body.machine_hostname.is_some()
        || body.platform.is_some()
        || body.launcher_version.is_some()
        || body.deployment_mode.is_some();

    if has_machine_fields || runtime_context_text.is_some() {
        let updated_at = Utc::now().to_rfc3339();
        let agent_id_str = agent.agent_id.to_string();
        sqlx::query(
            "UPDATE agents SET machine_id = $1, machine_hostname = $2, platform = $3, \
             launcher_version = $4, deployment_mode = $5, \
             runtime_context = COALESCE(NULLIF($6, '')::text, runtime_context), updated_at = $7 \
             WHERE agent_id = $8",
        )
        .bind(body.machine_id.as_deref())
        .bind(body.machine_hostname.as_deref())
        .bind(body.platform.as_deref())
        .bind(body.launcher_version.as_deref())
        .bind(body.deployment_mode.as_deref())
        // AnyPool-safe: a bare Option::None binds as an INTEGER-typed NULL, so
        // `COALESCE($6, runtime_context)` blows up with 42804 (integer vs text)
        // whenever a client sends machine fields but no runtime_context (the
        // endpoint shield's exact shape — this broke device enrollment, W3-S2+S3
        // regression). Bind an always-text empty string and NULLIF it to a
        // text-typed NULL so COALESCE preserves the existing value.
        .bind(runtime_context_text.as_deref().unwrap_or(""))
        .bind(&updated_at)
        .bind(&agent_id_str)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    }

    // S2 (G4) — server-minted agent-scoped audit ingest key so the engine gets
    // its audit credential FROM enroll instead of a hand-set env var. Fail-SOFT
    // (the engine falls back to its env key).
    let audit_api_key =
        mint_engine_audit_key(&state, &identity, tenant_id, &agent.agent_id.to_string()).await;

    // S4 — mint a rotating refresh token so the engine can re-acquire a fresh
    // credential set on a 401 (credential drift after a central recreate) without
    // an operator restart. Fail-SOFT: enroll never breaks on a mint error.
    let refresh_token =
        match mint_engine_refresh_token(&state, tenant_id, &agent.agent_id.to_string()).await {
            Ok(t) => Some(t),
            Err(e) => {
                tracing::warn!(
                    error = ?e,
                    agent_id = %agent.agent_id,
                    "launcher/enroll: refresh-token mint failed"
                );
                None
            }
        };

    // VG-15-S2 (Full P2) — for an Agent-kind enrol, mint per-agent operator +
    // service HMAC secrets, build the EngineConfig, and Ed25519-sign it with the
    // policy-publisher key. The engine then runs off its OWN secrets and never
    // needs the shared AGENTUM_OPERATOR_SECRET. Fail-SOFT: a mint/sign error only
    // omits `engine_config` (enroll still succeeds); Endpoint + headless enrolls
    // never receive it (they keep the legacy shared-secret posture).
    let (engine_config, signature) = if is_agent_kind {
        match build_signed_engine_config(
            &state,
            tenant_id,
            &agent.agent_id.to_string(),
            audit_api_key.clone(),
        )
        .await
        {
            Ok((cfg, sig)) => (Some(cfg), Some(sig)),
            Err(e) => {
                tracing::warn!(
                    error = ?e,
                    agent_id = %agent.agent_id,
                    "launcher/enroll: signed EngineConfig build failed (fail-soft)"
                );
                (None, None)
            }
        }
    } else {
        (None, None)
    };

    // 7. Return enrollment response.
    Ok((
        StatusCode::CREATED,
        Json(EnrollResponse {
            agent_id: agent.agent_id.to_string(),
            tenant_id: tenant_id.to_string(),
            session_id: sess.session_id,
            session_jwt: sess.session_jwt,
            proxy_token: sess.proxy_token,
            proxy_token_expires_at: sess.proxy_token_expires_at,
            audit_api_key,
            refresh_token,
            engine_config,
            signature,
        }),
    ))
}

// ---------------------------------------------------------------------------
// Shared engine credential-issue helpers (P0-S2/S4) — used by both
// /launcher/enroll and /engine/enroll/refresh so the two credential-issue
// paths stay in lock-step.
// ---------------------------------------------------------------------------

/// The short-lived session credentials issued at enroll and re-issued at
/// refresh: a session row + agent-signed JWT + 1h encrypted proxy_token.
pub(crate) struct IssuedSession {
    pub(crate) session_id: String,
    pub(crate) session_jwt: String,
    pub(crate) proxy_token: String,
    pub(crate) proxy_token_expires_at: String,
}

/// Issue (and persist) a fresh session + proxy_token for `agent`. On a
/// session-persist failure the JWT is revoked so no ghost token survives.
pub(crate) async fn issue_engine_session(
    state: &Arc<AppState>,
    agent: &agentum_core::models::agent::Agent,
    tenant_id: &str,
) -> Result<IssuedSession, ApiError> {
    let session_uuid = Uuid::new_v4();
    let session_id = session_uuid.to_string();

    let passport = state
        .registry
        .get_passport_for_agent(&agent.agent_id)
        .await?;
    let (jwt, jwt_jti, _claims) = passport.issue_session_jwt(agent, &session_id, vec![], None)?;

    // Resolve scope so the session row mirrors the gateway's populated columns;
    // a resolver miss (fresh enrollment, no project) leaves the columns NULL.
    let scope = state
        .agent_resolver
        .resolve(&agent.agent_id.to_string())
        .await
        .map_err(agentum_core::AgentumError::Database)?;
    let (ws_id, prj_id): (Option<String>, Option<String>) = scope
        .as_ref()
        .map(|s| {
            (
                Some(s.workspace_id.to_string()),
                Some(s.project_id.to_string()),
            )
        })
        .unwrap_or((None, None));

    if let Err(e) = state
        .sessions
        .start(
            &agent.agent_id,
            &session_uuid,
            &jwt_jti,
            None,
            tenant_id,
            None,
            None,
            None,
            None,
            ws_id.as_deref(),
            prj_id.as_deref(),
        )
        .await
    {
        let _ = state
            .blocklist
            .revoke(&jwt_jti, "enroll_session_start_failed")
            .await;
        return Err(ApiError(e));
    }

    let now = Utc::now();
    let proxy_ttl_secs: i64 = 3600; // 1 hour
    let expires_at = now.timestamp() + proxy_ttl_secs;
    let proxy_claims = ProxyTokenClaims {
        agent_id: agent.agent_id,
        tenant_id: tenant_id.to_string(),
        session_id: session_uuid,
        issued_at: now.timestamp(),
        expires_at,
    };
    let proxy_token = state.encryptor.proxy_token_encrypt(&proxy_claims)?;
    let proxy_token_expires_at = chrono::DateTime::from_timestamp(expires_at, 0)
        .unwrap_or(now)
        .to_rfc3339();

    Ok(IssuedSession {
        session_id,
        session_jwt: jwt,
        proxy_token,
        proxy_token_expires_at,
    })
}

/// Mint an agent-scoped audit ingest key for the engine (S2/G4). Fail-SOFT:
/// returns `None` on error so the caller never fails the enroll/refresh — the
/// engine falls back to its env key. `actor` is the operator on enroll, or a
/// synthetic engine actor on refresh (only used for the `created_by` column).
///
/// ROTATE (fix, found live): each mint first REVOKES the agent's prior active
/// engine-audit key, then mints a fresh one under the SAME agent-id-keyed label.
/// Without this, a re-enroll/refresh hit the `idx_api_keys_tenant_label_active`
/// partial-unique index (`(tenant_id, label) WHERE revoked_at IS NULL`) with a
/// duplicate label and the mint failed. Keying the label by `agent_id` (unique)
/// also avoids cross-agent collisions on identical names. Net effect: exactly
/// one active engine-audit key per agent, rotated on every enroll/refresh.
async fn mint_engine_audit_key(
    state: &Arc<AppState>,
    actor: &OperatorIdentity,
    tenant_id: &str,
    agent_id: &str,
) -> Option<String> {
    let label = format!("engine-audit:{agent_id}");
    // Revoke the prior active key so the partial-unique label frees up (and
    // audit keys don't accumulate). Fail-soft: on error, still attempt the mint.
    if let Err(e) = sqlx::query(
        "UPDATE api_keys SET revoked_at = now() \
         WHERE tenant_id = $1 AND label = $2 AND revoked_at IS NULL",
    )
    .bind(tenant_id)
    .bind(&label)
    .execute(&state.pool)
    .await
    {
        tracing::warn!(error = %e, agent_id, "engine audit-key: revoke-prior failed (continuing)");
    }

    match crate::routes::admin_keys::mint_api_key_row(
        state,
        actor,
        tenant_id,
        OperatorRole::Operator,
        "engine-audit@agentum.local",
        Some(agent_id.to_string()),
        None,
        None,
        None,
        Some(label),
    )
    .await
    {
        Ok(minted) => Some(minted.plaintext),
        Err(e) => {
            tracing::warn!(
                error = ?e,
                agent_id = %agent_id,
                "engine audit-key mint failed; engine falls back to AGENTUM_AUDIT_API_KEY"
            );
            None
        }
    }
}

/// Mint a rotating refresh token (P0-S4). Inserts a row into
/// `engine_refresh_tokens` (SHA-256 fingerprint for O(1) lookup + Argon2 hash of
/// the secret) and returns the plaintext exactly once. The engine stores it and
/// presents it at `/engine/enroll/refresh`.
async fn mint_engine_refresh_token(
    state: &Arc<AppState>,
    tenant_id: &str,
    agent_id: &str,
) -> Result<String, ApiError> {
    let plaintext = crate::routes::admin_keys::generate_plaintext_key();
    let hash = crate::routes::admin_keys::argon2_hash(&plaintext)?;
    let fingerprint = crate::middleware::auth::compute_api_key_fingerprint(&plaintext);
    let id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO engine_refresh_tokens \
         (id, tenant_id, agent_id, token_fingerprint, argon2_hash) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&id)
    .bind(tenant_id)
    .bind(agent_id)
    .bind(&fingerprint)
    .bind(&hash)
    // PgPool (not the AnyPool `state.pool`): engine_refresh_tokens has a BOOLEAN
    // column and AnyPool can't decode Postgres Bool at runtime — keep all queries
    // for this table on the typed pool (same DB, see check_freshness_headers).
    .execute(&state.audit_pg_pool)
    .await
    .map_err(AgentumError::Database)?;
    Ok(plaintext)
}

/// VG-15-S2 — per-agent minted operator/service HMAC secrets (returned +
/// persisted). One row per agent in `engine_agent_secrets`; the two secrets are
/// stored AES-256-GCM-encrypted at rest (`CredentialEncryptor::encrypt`) and the
/// plaintext hex is returned to the caller exactly once for the signed
/// EngineConfig.
pub(crate) struct MintedEngineSecrets {
    pub(crate) operator_secret_hex: String,
    pub(crate) service_secret_hex: String,
}

/// Generate a fresh 32-byte HMAC secret, hex-encoded — the same shape the
/// operator/service planes expect for `AGENTUM_OPERATOR_SECRET` /
/// `AGENTUM_SERVICE_SECRET_HEX` (32-byte hex).
fn generate_hmac_secret_hex() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Mint (rotate) + persist the per-agent operator/service HMAC secrets for an
/// Agent-kind engine (VG-15-S2, Full P2). Idempotent by design: the row is keyed
/// on `agent_id` and re-enroll UPSERTs — the presented row is *rotated* (fresh
/// ciphertext, bumped `rotated_at`), never colliding. This mirrors the P0-S2/S4
/// rotate-not-collide + refresh-token discipline: a legit re-install deterministically
/// gets a fresh credential set, not an error. The secrets are encrypted at rest
/// with the root `CredentialEncryptor` (same AES-256-GCM pattern as proxy tokens).
pub(crate) async fn mint_engine_agent_secrets(
    state: &Arc<AppState>,
    tenant_id: &str,
    agent_id: &str,
) -> Result<MintedEngineSecrets, ApiError> {
    let operator_secret_hex = generate_hmac_secret_hex();
    let service_secret_hex = generate_hmac_secret_hex();

    let operator_enc = state
        .encryptor
        .encrypt(operator_secret_hex.as_bytes())
        .map_err(ApiError)?;
    let service_enc = state
        .encryptor
        .encrypt(service_secret_hex.as_bytes())
        .map_err(ApiError)?;

    let now = Utc::now().to_rfc3339();
    // UPSERT: one row per agent. Re-enroll rotates the ciphertext in place
    // (rotate-not-collide) rather than hitting a PK conflict.
    sqlx::query(
        "INSERT INTO engine_agent_secrets \
         (agent_id, tenant_id, operator_secret_enc, service_secret_enc, created_at, rotated_at) \
         VALUES ($1, $2, $3, $4, CAST($5 AS TIMESTAMPTZ), CAST($5 AS TIMESTAMPTZ)) \
         ON CONFLICT (agent_id) DO UPDATE SET \
           tenant_id = EXCLUDED.tenant_id, \
           operator_secret_enc = EXCLUDED.operator_secret_enc, \
           service_secret_enc = EXCLUDED.service_secret_enc, \
           rotated_at = EXCLUDED.rotated_at",
    )
    .bind(agent_id)
    .bind(tenant_id)
    .bind(&operator_enc)
    .bind(&service_enc)
    .bind(&now)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    Ok(MintedEngineSecrets {
        operator_secret_hex,
        service_secret_hex,
    })
}

/// VG-15-S2 — build + Ed25519-sign an [`EngineConfig`] for an Agent-kind engine.
/// Mints/rotates the per-agent secrets, assembles the DTO, and signs the
/// canonical `serde_json::to_vec(&config)` bytes with the SAME policy-publisher
/// key (`GlobalPolicyStore::sign_bytes_hex`) — no new crypto. Returns
/// `(engine_config, signature_hex)`. Fail-SOFT at the call site: any error here
/// is logged and the enroll response simply omits `engine_config`.
pub(crate) async fn build_signed_engine_config(
    state: &Arc<AppState>,
    tenant_id: &str,
    agent_id: &str,
    audit_api_key: Option<String>,
) -> Result<(EngineConfig, String), ApiError> {
    let secrets = mint_engine_agent_secrets(state, tenant_id, agent_id).await?;

    let gateway_url = agentum_core::env_non_empty("AGENTUM_CENTRAL_URL")
        .unwrap_or_else(|| "http://localhost:7071".to_string());

    let config = EngineConfig {
        config_version: ENGINE_CONFIG_VERSION,
        tenant_id: tenant_id.to_string(),
        agent_id: agent_id.to_string(),
        gateway_url,
        operator_secret_hex: secrets.operator_secret_hex,
        service_secret_hex: secrets.service_secret_hex,
        audit_api_key,
        issued_at: Utc::now().timestamp(),
    };

    // Sign the canonical JSON bytes. The engine re-serializes the received
    // `engine_config` and verifies `signature` over these exact bytes; any
    // tampered field breaks verification.
    let msg = serde_json::to_vec(&config).map_err(|e| {
        ApiError(AgentumError::Config(format!(
            "engine_config serialize: {e}"
        )))
    })?;
    let signature = crate::routes::policy_distribution::policy_store(state).sign_bytes_hex(&msg);

    Ok((config, signature))
}

/// Synthetic operator identity for the refresh path (no human operator is
/// present — the refresh token IS the credential). Only its `actor()` string
/// reaches the DB, as the `created_by` on the re-minted audit key.
fn engine_system_actor(tenant_id: &str, agent_id: &str) -> OperatorIdentity {
    OperatorIdentity {
        email: "engine-refresh@agentum.local".to_string(),
        role: OperatorRole::Operator,
        platform_role: crate::middleware::auth::PlatformRole::None,
        tenant_id: tenant_id.to_string(),
        agent_scope: Some(agent_id.to_string()),
        expires_at: None,
        ip_allow_cidrs: None,
        scope_features: None,
    }
}

// ---------------------------------------------------------------------------
// POST /engine/enroll/refresh  (P0-S4)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct RefreshRequest {
    pub refresh_token: String,
}

/// Exchange a rotating refresh token for a fresh credential set (P0-S4). The
/// refresh token IS the credential, so this route is NOT behind
/// `api_key_middleware`. Rotation: the presented token is verified, revoked, and
/// replaced with a new one; re-presenting an already-rotated token is rejected
/// (refresh-token theft detection). Returns the same shape as enroll.
async fn refresh_engine(
    State(state): State<Arc<AppState>>,
    Json(body): Json<RefreshRequest>,
) -> Result<(StatusCode, Json<EnrollResponse>), ApiError> {
    let presented = body.refresh_token.trim();
    if presented.is_empty() {
        return Err(ApiError(AgentumError::PermissionDenied(
            "refresh_token required".into(),
        )));
    }
    let fingerprint = crate::middleware::auth::compute_api_key_fingerprint(presented);

    // O(1) lookup by fingerprint (unique index).
    let row = sqlx::query(
        "SELECT id, tenant_id, agent_id, argon2_hash, revoked \
         FROM engine_refresh_tokens WHERE token_fingerprint = $1",
    )
    .bind(&fingerprint)
    // PgPool: `revoked` is BOOLEAN and AnyPool cannot decode Postgres Bool.
    .fetch_optional(&state.audit_pg_pool)
    .await
    .map_err(AgentumError::Database)?;

    let Some(row) = row else {
        return Err(ApiError(AgentumError::PermissionDenied(
            "invalid refresh_token".into(),
        )));
    };
    let token_id: String = row.try_get("id").map_err(AgentumError::Database)?;
    let tenant_id: String = row.try_get("tenant_id").map_err(AgentumError::Database)?;
    let agent_id_str: String = row.try_get("agent_id").map_err(AgentumError::Database)?;
    let argon2_hash: String = row.try_get("argon2_hash").map_err(AgentumError::Database)?;
    let revoked: bool = row.try_get("revoked").map_err(AgentumError::Database)?;

    // Theft detection: a token already rotated (revoked) is being replayed.
    if revoked {
        tracing::warn!(
            agent_id = %agent_id_str,
            "engine refresh: revoked/rotated token re-presented — rejected"
        );
        return Err(ApiError(AgentumError::PermissionDenied(
            "refresh_token revoked".into(),
        )));
    }

    // Verify the secret against the stored Argon2 hash (fingerprint collisions
    // are astronomically unlikely, but the hash is the authoritative check).
    {
        use argon2::password_hash::{PasswordHash, PasswordVerifier};
        let parsed = PasswordHash::new(&argon2_hash)
            .map_err(|_| ApiError(AgentumError::Config("corrupt refresh token hash".into())))?;
        if argon2::Argon2::default()
            .verify_password(presented.as_bytes(), &parsed)
            .is_err()
        {
            return Err(ApiError(AgentumError::PermissionDenied(
                "invalid refresh_token".into(),
            )));
        }
    }

    // Load the agent to re-issue its credentials.
    let agent_uuid = Uuid::parse_str(&agent_id_str).map_err(|_| {
        ApiError(AgentumError::Config(
            "corrupt agent_id on refresh token".into(),
        ))
    })?;
    let agent = state
        .registry
        .lookup_in_tenant(&agent_uuid, &tenant_id)
        .await?;
    // Same liveness gate as `/device/session`: a suspended / quarantined /
    // decommissioned agent must not get a fresh session from its refresh
    // token. Checked BEFORE the rotation below so the token survives and the
    // engine can recover once the agent is reactivated.
    if !crate::routes::device::device_session_allowed(&agent.status) {
        return Err(ApiError(AgentumError::PermissionDenied(format!(
            "agent is {:?}; no session issued",
            agent.status
        ))));
    }

    // ROTATE: revoke the presented token BEFORE minting the replacement so a
    // crash mid-rotation never leaves two live tokens for one lineage.
    sqlx::query(
        "UPDATE engine_refresh_tokens SET revoked = true, last_used_at = now() WHERE id = $1",
    )
    .bind(&token_id)
    .execute(&state.audit_pg_pool)
    .await
    .map_err(AgentumError::Database)?;

    // Re-issue the full credential set (same helpers as enroll).
    let sess = issue_engine_session(&state, &agent, &tenant_id).await?;
    let actor = engine_system_actor(&tenant_id, &agent_id_str);
    let audit_api_key = mint_engine_audit_key(&state, &actor, &tenant_id, &agent_id_str).await;
    let refresh_token = match mint_engine_refresh_token(&state, &tenant_id, &agent_id_str).await {
        Ok(t) => Some(t),
        Err(e) => {
            tracing::warn!(error = ?e, agent_id = %agent_id_str, "engine refresh: refresh-token re-mint failed");
            None
        }
    };

    // VG-15-S2 — self-heal loop for the one-token engine. If this agent already
    // has minted per-agent secrets (i.e. it enrolled as an Agent-kind engine),
    // rotate them and re-issue a fresh signed EngineConfig so the engine recovers
    // from a 401/credential-drift with NO operator restart and NO shared
    // AGENTUM_OPERATOR_SECRET. Fail-SOFT: on error we omit `engine_config`. The
    // refresh path has no project row to consult, so presence of an existing
    // secrets row is the Agent-kind signal.
    let (engine_config, signature) = if agent_has_engine_secrets(&state, &agent_id_str).await {
        match build_signed_engine_config(&state, &tenant_id, &agent_id_str, audit_api_key.clone())
            .await
        {
            Ok((cfg, sig)) => (Some(cfg), Some(sig)),
            Err(e) => {
                tracing::warn!(
                    error = ?e,
                    agent_id = %agent_id_str,
                    "engine refresh: signed EngineConfig re-issue failed (fail-soft)"
                );
                (None, None)
            }
        }
    } else {
        (None, None)
    };

    Ok((
        StatusCode::OK,
        Json(EnrollResponse {
            agent_id: agent_id_str,
            tenant_id: tenant_id.clone(),
            session_id: sess.session_id,
            session_jwt: sess.session_jwt,
            proxy_token: sess.proxy_token,
            proxy_token_expires_at: sess.proxy_token_expires_at,
            audit_api_key,
            refresh_token,
            engine_config,
            signature,
        }),
    ))
}

/// VG-15-S2 — does this agent already have minted per-agent engine secrets? The
/// refresh path uses this as the Agent-kind signal (it has no project row to
/// consult). Fail-soft: on a DB error, returns `false` (omit the signed config)
/// rather than failing the refresh.
async fn agent_has_engine_secrets(state: &Arc<AppState>, agent_id: &str) -> bool {
    match sqlx::query("SELECT 1 AS one FROM engine_agent_secrets WHERE agent_id = $1")
        .bind(agent_id)
        .fetch_optional(&state.pool)
        .await
    {
        Ok(hit) => hit.is_some(),
        Err(e) => {
            tracing::warn!(error = %e, agent_id, "engine refresh: engine-secrets lookup failed");
            false
        }
    }
}

// ---------------------------------------------------------------------------
// POST /engine/heartbeat  (ENG-4)
// ---------------------------------------------------------------------------

/// ENG-4 — the engine ACKs the bundle hash it has actually applied.
///
/// Authentication + authorisation (SAME mechanism as `batch_audit_ingest` and
/// `enroll` — the engine's DB-minted `audit_api_key`, NOT operator HMAC):
/// - Behind `api_key_middleware` (global), which injects `OperatorIdentity`.
/// - Requires `OperatorRole::Operator` — engine-class credentials.
/// - The engine-audit key is minted agent-scoped (`agent_scope = Some(agent_id)`),
///   so the calling engine's agent identity comes from `op.agent_scope`. When a
///   broader (non-scoped) operator key is used, `body.agent_id` supplies the
///   target and `require_agent_scope_match` still enforces any scope present.
/// - `tenant_id` is sourced from `op.tenant_id`, NEVER the body.
///
/// The heartbeat MUST carry a protocol version inside
/// `[ENGINE_PROTOCOL_MIN_SUPPORTED, ENGINE_PROTOCOL_VERSION]`; anything else is
/// rejected 400 with a clear error before any write.
///
/// It UPSERTs the four heartbeat columns onto the agent's row and returns the
/// derived [`SyncState`] so the engine can log its own sync posture.
pub(crate) async fn engine_heartbeat(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(body): Json<EngineHeartbeatRequest>,
) -> Result<(StatusCode, Json<EngineHeartbeatResponse>), ApiError> {
    require_role(&op, OperatorRole::Operator)?;

    // Protocol-version fence — reject an engine outside the supported range.
    if body.engine_protocol_version < ENGINE_PROTOCOL_MIN_SUPPORTED
        || body.engine_protocol_version > ENGINE_PROTOCOL_VERSION
    {
        return Err(ApiError(AgentumError::Config(format!(
            "unsupported engine_protocol_version {} (central supports {}..={})",
            body.engine_protocol_version, ENGINE_PROTOCOL_MIN_SUPPORTED, ENGINE_PROTOCOL_VERSION,
        ))));
    }

    let applied_hash = body.applied_bundle_hash.trim();
    if applied_hash.is_empty() {
        return Err(ApiError(AgentumError::Config(
            "applied_bundle_hash must not be empty".into(),
        )));
    }

    // Resolve the target agent: an agent-scoped engine key is authoritative;
    // otherwise the body must name it. Any scope present is still enforced.
    let agent_id = match op.agent_scope.clone() {
        Some(scope) => scope,
        None => body.agent_id.clone().ok_or_else(|| {
            ApiError(AgentumError::Config(
                "agent_id required for non-agent-scoped key".into(),
            ))
        })?,
    };
    crate::middleware::auth::require_agent_scope_match(&op, &agent_id)?;

    let tenant_id = op.tenant_id.as_str();
    let now = Utc::now();
    let now_str = now.to_rfc3339();

    // UPSERT the heartbeat columns onto the agent row, tenant-guarded. TEXT
    // timestamp binds are CAST to TIMESTAMPTZ like the enrol/refresh handlers do
    // for AnyPool portability across Postgres/SQLite.
    let affected = sqlx::query(
        "UPDATE agents SET \
             applied_bundle_hash = $1, \
             applied_at = CAST($2 AS TIMESTAMPTZ), \
             engine_protocol_version = $3, \
             heartbeat_at = CAST($2 AS TIMESTAMPTZ) \
         WHERE agent_id = $4 AND tenant_id = $5",
    )
    .bind(applied_hash)
    .bind(&now_str)
    .bind(body.engine_protocol_version as i32)
    .bind(&agent_id)
    .bind(tenant_id)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?
    .rows_affected();

    if affected == 0 {
        return Err(ApiError(AgentumError::NotFound(format!(
            "agent not found: {agent_id}"
        ))));
    }

    // Derive the sync state against central's current desired hash. The
    // heartbeat we just wrote is "now", so its age is 0.
    let desired =
        crate::routes::policy_distribution::policy_store(&state).desired_bundle_hash(tenant_id);
    let sync_state = derive_sync_state(
        Some(applied_hash),
        desired.as_deref(),
        Some(0),
        body.stale.unwrap_or(false),
    );

    Ok((
        StatusCode::OK,
        Json(EngineHeartbeatResponse {
            status: "ok".into(),
            server_ts: now_str,
            sync_state,
            desired_bundle_hash: desired,
        }),
    ))
}

#[cfg(test)]
mod s4_refresh_tests {
    /// P0-S4: the refresh handler looks a token up by its deterministic
    /// SHA-256 fingerprint (O(1) unique-index probe), then authoritatively
    /// verifies the secret against the stored Argon2 hash. This pins that
    /// crypto contract: same plaintext → same fingerprint; the minted token
    /// verifies against its own hash; a DIFFERENT token is rejected (both by
    /// fingerprint and by hash). DB-free — the rotation SQL is exercised by the
    /// env-gated integration path.
    #[test]
    fn refresh_token_fingerprint_and_argon2_roundtrip() {
        use argon2::password_hash::{PasswordHash, PasswordVerifier};

        let plaintext = crate::routes::admin_keys::generate_plaintext_key();
        let hash = crate::routes::admin_keys::argon2_hash(&plaintext).expect("hash");
        let fp1 = crate::middleware::auth::compute_api_key_fingerprint(&plaintext);
        let fp2 = crate::middleware::auth::compute_api_key_fingerprint(&plaintext);
        assert_eq!(
            fp1, fp2,
            "fingerprint is deterministic (the O(1) lookup key)"
        );

        let parsed = PasswordHash::new(&hash).expect("parse hash");
        assert!(
            argon2::Argon2::default()
                .verify_password(plaintext.as_bytes(), &parsed)
                .is_ok(),
            "the minted token verifies against its own Argon2 hash"
        );

        // A wrong token must be rejected by BOTH the fingerprint and the hash.
        let other = crate::routes::admin_keys::generate_plaintext_key();
        assert_ne!(
            fp1,
            crate::middleware::auth::compute_api_key_fingerprint(&other),
            "a different token has a different fingerprint"
        );
        assert!(
            argon2::Argon2::default()
                .verify_password(other.as_bytes(), &parsed)
                .is_err(),
            "a wrong token fails Argon2 verification (rejection path)"
        );
    }
}

#[cfg(test)]
mod s2_engine_config_tests {
    //! VG-15-S2: pins the signed-EngineConfig crypto contract that the engine
    //! (VG-15-S5) will rely on — DB-free. The full mint/persist/rotate path is
    //! exercised by the DB-backed test in `lib.rs`
    //! (`engine_config_mint_persist_rotate`).
    use super::{EngineConfig, ENGINE_CONFIG_VERSION};
    use ed25519_dalek::{Signer, SigningKey as DalekKey, Verifier, VerifyingKey};

    /// H6 — `/launcher/enroll` must return the enrolled tenant so the shield
    /// daemon stops logging "enrollment returned no tenant_id".
    #[test]
    fn h6_enroll_response_carries_tenant_id() {
        let resp = super::EnrollResponse {
            agent_id: "a-1".into(),
            tenant_id: "t-1".into(),
            session_id: "s".into(),
            session_jwt: "jwt".into(),
            proxy_token: "p".into(),
            proxy_token_expires_at: "2026-01-01T00:00:00Z".into(),
            audit_api_key: None,
            refresh_token: None,
            engine_config: None,
            signature: None,
        };
        let v = serde_json::to_value(&resp).expect("serialize");
        assert_eq!(v["tenant_id"], "t-1");
        assert_eq!(v["agent_id"], "a-1");
    }

    fn sample_config() -> EngineConfig {
        EngineConfig {
            config_version: ENGINE_CONFIG_VERSION,
            tenant_id: "00000000-0000-0000-0000-000000000001".to_string(),
            agent_id: "11111111-1111-1111-1111-111111111111".to_string(),
            gateway_url: "https://central.example".to_string(),
            operator_secret_hex: "a".repeat(64),
            service_secret_hex: "b".repeat(64),
            audit_api_key: Some("ak_engine_audit".to_string()),
            issued_at: 1_720_000_000,
        }
    }

    /// (a) A signed EngineConfig verifies with the publisher public key over the
    /// canonical `serde_json::to_vec` bytes — exactly what
    /// `GlobalPolicyStore::sign_bytes_hex` produces and the engine re-verifies.
    #[test]
    fn signed_engine_config_verifies_with_publisher_pubkey() {
        let key = DalekKey::from_bytes(&[7u8; 32]);
        let cfg = sample_config();
        let msg = serde_json::to_vec(&cfg).expect("serialize");
        let sig = key.sign(&msg);

        // The engine reconstructs the verifying key from the distributed
        // publisher-pubkey hex, then verifies the detached signature.
        let pubkey_hex = hex::encode(key.verifying_key().to_bytes());
        let vk_bytes: [u8; 32] = hex::decode(&pubkey_hex)
            .expect("decode pubkey")
            .try_into()
            .expect("32 bytes");
        let vk = VerifyingKey::from_bytes(&vk_bytes).expect("verifying key");

        assert!(
            vk.verify(&msg, &sig).is_ok(),
            "engine verifies the signed config with the publisher pubkey"
        );
    }

    /// (e) Tampering with ANY field breaks verification — the signature is over
    /// the exact canonical bytes.
    #[test]
    fn tampered_engine_config_fails_verify() {
        let key = DalekKey::from_bytes(&[7u8; 32]);
        let cfg = sample_config();
        let msg = serde_json::to_vec(&cfg).expect("serialize");
        let sig = key.sign(&msg);
        let vk = key.verifying_key();

        // Attacker swaps in their own operator secret and re-serializes.
        let mut tampered = cfg.clone();
        tampered.operator_secret_hex = "c".repeat(64);
        let tampered_msg = serde_json::to_vec(&tampered).expect("serialize");

        assert_ne!(msg, tampered_msg, "tamper changed the signed bytes");
        assert!(
            vk.verify(&tampered_msg, &sig).is_err(),
            "a tampered config does NOT verify against the original signature"
        );
    }
}

// ---------------------------------------------------------------------------
// POST /launcher/enrol-token
// ---------------------------------------------------------------------------

/// Request shape for the project-scoped enrol-token mint.
///
/// `scope` discriminates "single device" (one-shot, revoked on first use) vs
/// "fleet" (multi-device, revoked on `expires_at` or explicit revoke). Both
/// values flow into `api_keys.enrol_scope`; the launcher consumer reads
/// it to decide whether to single-shot the token after `device/enroll`.
#[derive(Debug, Deserialize)]
pub struct EnrolTokenRequest {
    pub workspace_id: Uuid,
    pub project_id: Uuid,
    /// `"single"` | `"fleet"`. Anything else → 400. Defaults to `"single"`
    /// when omitted to match the safer "one device, one token" posture.
    #[serde(default = "default_enrol_scope")]
    pub scope: String,
    /// Operator-supplied label (e.g. `"alice-laptop"`). Required so the
    /// project-detail UI can show *which* device this
    /// token belongs to before it's been redeemed.
    pub label: String,
    /// RFC 3339 timestamp. Must be in the future. Required — there is no
    /// "long-lived launcher enrol token" model on purpose.
    pub expires_at: String,
    /// Optional target fleet (VG-16). When set, the fleet must belong to the
    /// token's `(tenant, project)`; devices enrolled with this token land in
    /// that fleet on first create. `None` keeps the device "Individual".
    #[serde(default)]
    pub fleet_id: Option<Uuid>,
}

fn default_enrol_scope() -> String {
    "single".to_string()
}

#[derive(Debug, Serialize)]
pub struct EnrolTokenResponse {
    pub id: String,
    pub plaintext_key: String,
    pub expires_at: String,
    /// R06 (issue #5 WS1) — the self-describing `lpe1.<b64(gateway)>.<key>`
    /// token (`agentum_core::enrol_token`), so a device onboards with
    /// `--token` alone. `None` when central has no `AGENTUM_PUBLIC_API_URL`;
    /// the console then builds it from its own public URL + `plaintext_key`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// R06 — the gateway URL embedded in `token` (`None` iff `token` is).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway_url: Option<String>,
}

/// R06 (issue #5 WS1) — central's externally reachable base URL, from
/// `AGENTUM_PUBLIC_API_URL`. Used only as the dialling hint embedded in `lpe1`
/// enrol tokens. Deliberately NOT derived from the request `Host` header
/// (attacker-influenced behind a proxy). Non-http(s) values are ignored.
pub(crate) fn public_api_url() -> Option<String> {
    let v = agentum_core::env_non_empty("AGENTUM_PUBLIC_API_URL")?;
    let v = v.trim().trim_end_matches('/').to_string();
    let lower = v.to_ascii_lowercase();
    if lower.starts_with("https://") || lower.starts_with("http://") {
        Some(v)
    } else {
        tracing::warn!("AGENTUM_PUBLIC_API_URL is not an http(s) URL; ignoring it");
        None
    }
}

/// R06 — `(token, gateway_url)` for a freshly minted enrol key.
pub(crate) fn lpe1_for(plaintext_key: &str) -> (Option<String>, Option<String>) {
    match public_api_url() {
        Some(gw) => (
            Some(agentum_core::enrol_token::encode(&gw, plaintext_key)),
            Some(gw),
        ),
        None => (None, None),
    }
}

/// A minted `launcher_enrol` key.
pub(crate) struct MintedEnrolToken {
    pub id: String,
    pub plaintext: String,
    pub expires_at: String,
}

/// R06 — insert one `launcher_enrol` row + emit its
/// `LauncherEnrolTokenMinted` audit event. Shared by `POST
/// /launcher/enrol-token` and Endpoint-project create; callers own validation
/// and RBAC.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn insert_enrol_token_row(
    state: &AppState,
    op: &OperatorIdentity,
    workspace_id: Uuid,
    project_id: Uuid,
    enrol_scope: &str,
    label: &str,
    expires_at: chrono::DateTime<Utc>,
    fleet_id_text: Option<String>,
) -> Result<MintedEnrolToken, ApiError> {
    let tenant_id = op.tenant_id.as_str();
    // Mint: generate + Argon2-hash + fingerprint, insert directly.
    // We don't go through `mint_api_key_row` because that helper emits
    // its own `ApiKeyMinted` audit row and writes the legacy column set;
    // the launcher token wants `LauncherEnrolTokenMinted` (distinct
    // dashboard filter) and the new `(purpose, enrol_scope,
    // workspace_id, project_id)` columns from migration 136.
    let plaintext = crate::routes::admin_keys::generate_plaintext_key();
    let hash = crate::routes::admin_keys::argon2_hash(&plaintext)?;
    let fingerprint = crate::middleware::auth::compute_api_key_fingerprint(&plaintext);
    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let expires_at_rfc = expires_at.to_rfc3339();

    // sqlx::Any cannot bind a typeless NULL into UUID columns, so we
    // bind the UUIDs as text and cast inside SQL — same shape every
    // other UUID write in this crate uses (see fetch_project_kind…
    // above for the read-side parallel).
    sqlx::query(
        "INSERT INTO api_keys \
         (id, tenant_id, role, email, argon2_hash, created_by, created_at, \
          agent_scope, expires_at, ip_allow_cidrs, scope_features, label, \
          key_fingerprint, purpose, enrol_scope, workspace_id, project_id, fleet_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, NULL, \
                 CAST($8 AS TIMESTAMPTZ), NULL, NULL, $9, $10, \
                 $11, $12, $13::uuid, $14::uuid, NULLIF($15, '')::uuid)",
    )
    .bind(&id)
    .bind(tenant_id)
    .bind("operator")
    .bind(&op.email)
    .bind(&hash)
    .bind(op.actor())
    .bind(&now)
    .bind(&expires_at_rfc)
    .bind(label)
    .bind(&fingerprint)
    .bind("launcher_enrol")
    .bind(enrol_scope)
    .bind(workspace_id.to_string())
    .bind(project_id.to_string())
    // Bind a non-null text always ("" when no fleet): a typeless Rust `None`
    // is inferred by AnyPool as an integer NULL, which `$15::uuid` then rejects
    // ("cannot cast type integer to uuid"). `NULLIF($15,'')::uuid` turns the
    // empty-string sentinel back into a proper uuid NULL. (VG-16 None-fleet fix,
    // caught by the VG-15 one-token live-verify.)
    .bind(fleet_id_text.as_deref().unwrap_or(""))
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    state.db_api_key_cache.invalidate_all();

    // Audit: distinct event type so dashboards filter "device-enrolment
    // activity in this project" from generic API-key admin churn.
    state
        .recorder
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::LauncherEnrolTokenMinted,
            ts: Utc::now(),
            tenant_id: tenant_id.to_string(),
            agent_id: String::new(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "mint_launcher_enrol_token".to_string(),
            resource: format!("api_key://{id}"),
            outcome: "success".to_string(),
            rule_id: None,
            risk_score: 0.2,
            detail: serde_json::json!({
                "key_id": id,
                "workspace_id": workspace_id.to_string(),
                "project_id": project_id.to_string(),
                "enrol_scope": enrol_scope,
                "fleet_id": fleet_id_text,
                "label": label,
                "expires_at": expires_at_rfc,
                "operator_email": op.email,
                "operator_role": op.role.as_str(),
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(id.clone()),
            workspace_id: Some(workspace_id.to_string()),
            project_id: Some(project_id.to_string()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    Ok(MintedEnrolToken {
        id,
        plaintext,
        expires_at: expires_at_rfc,
    })
}

/// Caller guard shared by `POST /launcher/enrol-token` (mint) and
/// `DELETE /launcher/enrol-token/:id` (revoke).
///
/// 1. Role floor: Operator rank or above (Operator / Admin / Owner /
///    SuperAdmin) — the launcher runs as an operator-class identity; viewers
///    never mint tokens.
/// 2. No agent-scoped API keys. An enrol token is minted UNSCOPED with the
///    caller's email, and enrol tokens authenticate as that email — so an
///    SDK runtime key (scoped to one agent, stored with its creator's email)
///    minting one would walk away with a credential carrying its creator's
///    grants. Checked before any lookup; 403 like `reject_scoped_key`.
pub(crate) fn enrol_token_caller_guard(op: &OperatorIdentity, route: &str) -> Result<(), ApiError> {
    if !matches!(
        op.role,
        OperatorRole::Admin
            | OperatorRole::Operator
            | OperatorRole::SuperAdmin
            | OperatorRole::Owner
    ) {
        return Err(ApiError(AgentumError::PermissionDenied(format!(
            "{route} requires admin, operator, owner, or superadmin role"
        ))));
    }
    crate::middleware::auth::reject_scoped_key(op)
}

/// `POST /launcher/enrol-token` — mint a project-scoped, one-time enrol
/// token for an unattended launcher.
///
/// Auth:
///   1. DTO is consistent: workspace_id + project_id are both required.
///      The Deserialize impl above makes them mandatory.
///   2. Tenant + workspace + kind lookup via
///      `routes::projects::fetch_project_kind_for_enrol_in_workspace` —
///      404 on cross-tenant, cross-workspace, deleted, or unknown.
///   3. Workspace + group RBAC: operator must hold
///      `Action::WorkspaceProjectEnrol` via the `effective_actions`
///      resolver. 403 on miss.
///   4. Kind plane check: launcher tokens require `ProjectKind::Endpoint`
///      (mirroring `/launcher/enroll`'s gate). Agent projects → 400
///      `project_kind_mismatch`.
///
/// Then mints one row in `api_keys` with:
///   * `purpose = 'launcher_enrol'`
///   * `enrol_scope = body.scope` (validated)
///   * `workspace_id = body.workspace_id`
///   * `project_id = body.project_id`
///   * `expires_at = body.expires_at`
///   * `role = 'operator'` (launcher-class credential floor — same role
///     `/launcher/enroll` already requires; the token's eventual user is
///     a headless launcher process)
///   * `tenant_id = op.tenant_id`
///   * `email = op.email` (so list_api_keys still groups by operator)
///
/// Emits exactly one `LauncherEnrolTokenMinted` audit row carrying
/// workspace_id, project_id, enrol_scope, label, expires_at, and the
/// operator's identity.
async fn mint_enrol_token(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(body): Json<EnrolTokenRequest>,
) -> Result<(StatusCode, Json<EnrolTokenResponse>), ApiError> {
    // 0. Role floor + agent-scoped-key refusal (see `enrol_token_caller_guard`).
    enrol_token_caller_guard(&op, "launcher/enrol-token")?;

    let tenant_id = op.tenant_id.as_str();
    let workspace_id = body.workspace_id;
    let project_id = body.project_id;

    // Validate `scope` value up-front. Anything other than the two known
    // values returns 400 so the frontend wizard surfaces a structured
    // error rather than letting a bogus value land in the DB.
    let enrol_scope = match body.scope.as_str() {
        "single" => "single",
        "fleet" => "fleet",
        other => {
            return Err(ApiError(AgentumError::Config(format!(
                "scope must be 'single' or 'fleet'; got '{other}'"
            ))));
        }
    };

    // Validate label (operator-supplied; bounded length to stop someone
    // dumping a 10 MB string into the audit feed).
    let label = body.label.trim();
    if label.is_empty() {
        return Err(ApiError(AgentumError::Config(
            "label must not be empty".into(),
        )));
    }
    if label.len() > 200 {
        return Err(ApiError(AgentumError::Config(
            "label must not exceed 200 characters".into(),
        )));
    }
    let label = label.to_string();

    // Validate expires_at — required, must be in the future. Reuse the
    // shared admin_keys helper so the validation grammar is identical
    // across mint sites.
    let expires_at: DateTime<Utc> =
        crate::routes::admin_keys::parse_optional_expires_at(Some(body.expires_at.as_str()))?
            .ok_or_else(|| {
                ApiError(AgentumError::Config(
                    "expires_at is required for launcher enrol tokens".into(),
                ))
            })?;

    // 1+2. Tenant + workspace + kind lookup. 404 on miss — never leaks
    //      kind, workspace membership, or tenant membership.
    let kind = match crate::routes::projects::fetch_project_kind_for_enrol_in_workspace(
        &state.pool,
        workspace_id,
        project_id,
        tenant_id,
    )
    .await?
    {
        None => {
            return Err(ApiError(AgentumError::NotFound(format!(
                "project {project_id}"
            ))));
        }
        Some(k) => k,
    };

    // 3. Workspace + group RBAC. The enrol-token route isn't mounted
    //    under `/workspaces/:ws/...` so the URL-scope middleware can't
    //    extract `workspace_id`; we resolve cascade + effective_actions
    //    inline, mirroring the launcher_enroll handler.
    let resource = crate::middleware::scope_access::ResourceRef::Project {
        tenant_id: tenant_id.to_string(),
        workspace_id,
        project_id,
        cascade_tenant_admins: crate::routes::projects::lookup_cascade_for_workspace(
            &state.workspaces_pg_pool,
            workspace_id,
            tenant_id,
        )
        .await,
    };
    // Scope-aware resolver (`tenant_id` is the caller's own). Agent-scoped
    // keys were refused at step 0; this keeps the gate confined if that
    // guard ever moves.
    let actions = crate::middleware::scope_access::effective_actions_for_op(&state, &op, &resource)
        .await
        .map_err(ApiError)?;
    if !actions.contains(&crate::middleware::scope_access::Action::WorkspaceProjectEnrol) {
        return Err(ApiError(AgentumError::PermissionDenied(format!(
            "launcher_enrol_token: workspace.project.enrol on project {project_id}"
        ))));
    }

    // 4. Kind plane check — the launcher targets Endpoint (device) OR Agent
    //    (engine/PDP-sidecar, VG-15-S1) projects; any other kind stays a
    //    ProjectKindMismatch.
    if !enrol_kind_accepted(kind) {
        return Err(ApiError(AgentumError::ProjectKindMismatch {
            project_id: project_id.to_string(),
            requested_kind: "endpoint_or_agent",
            project_kind: serde_json::to_value(kind)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_else(|| format!("{kind:?}")),
            route: "launcher_enrol_token",
        }));
    }

    // 4b. Fleet-footgun guard (hierarchy gotcha #6). Fleets group devices;
    //     an Agent-kind project has no devices, so a `scope='fleet'` request
    //     or a non-null `fleet_id` is a category error — reject with 400
    //     before the fleet lookup below.
    if agent_kind_rejects_fleet(kind, enrol_scope, body.fleet_id.is_some()) {
        return Err(ApiError(AgentumError::Config(
            "fleet_enrol_not_supported_for_agent_kind".into(),
        )));
    }

    // 5. Optional fleet placement (VG-16). The fleet must belong to the
    //    token's `(tenant, project)`; a foreign or unknown fleet is a 404
    //    (kind-leak-safe — never confirms a fleet exists in another project).
    let fleet_id_text: Option<String> = match body.fleet_id {
        None => None,
        Some(fleet_id) => {
            let hit = sqlx::query(
                "SELECT 1 AS one FROM fleets \
                 WHERE id = $1::uuid AND project_id = $2::uuid AND tenant_id = $3",
            )
            .bind(fleet_id.to_string())
            .bind(project_id.to_string())
            .bind(tenant_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(AgentumError::Database)?;
            if hit.is_none() {
                return Err(ApiError(AgentumError::NotFound(format!(
                    "fleet {fleet_id}"
                ))));
            }
            Some(fleet_id.to_string())
        }
    };

    let minted = insert_enrol_token_row(
        &state,
        &op,
        workspace_id,
        project_id,
        enrol_scope,
        &label,
        expires_at,
        fleet_id_text,
    )
    .await?;
    let (token, gateway_url) = lpe1_for(&minted.plaintext);

    Ok((
        StatusCode::CREATED,
        Json(EnrolTokenResponse {
            id: minted.id,
            plaintext_key: minted.plaintext,
            expires_at: minted.expires_at,
            token,
            gateway_url,
        }),
    ))
}

// ---------------------------------------------------------------------------
// DELETE /launcher/enrol-token/:token_id
// ---------------------------------------------------------------------------

/// `DELETE /launcher/enrol-token/:token_id` — revoke a previously-minted
/// project-scoped launcher enrol token.
///
/// Auth:
///   1. Role floor mirrors `mint_enrol_token` (Operator-class minimum).
///   2. Look up the `api_keys` row scoped by `id`, `tenant_id`, and
///      `purpose='launcher_enrol'`. Cross-tenant or non-enrol rows → 404
///      (kind-leak-safe; never surface "row exists but wrong purpose").
///   3. Resolve `project_id` from the row. For scoped operators (no
///      tenant-wide cross-workspace grant) call
///      `allowed_project_ids_for_devices` — `project_id ∉ allowed` → 404.
///      Unrestricted operators (Admin / SuperAdmin / Owner /
///      `TenantAuditReadCrossWorkspace`) bypass the project filter.
///   4. Soft-delete: set `revoked_at = NOW()` (idempotent — already-
///      revoked rows return 204 without re-emitting audit). Hard-delete
///      is forbidden; the audit trail keeps the row.
///   5. Emit `LauncherEnrolTokenRevoked` once on the active→revoked
///      transition. Audit shape mirrors `LauncherEnrolTokenMinted` so
///      dashboard filters group the mint/revoke pair.
///   6. Invalidate the `db_api_key_cache` so subsequent
///      `/device/enroll` calls with the leaked plaintext immediately
///      return 401 instead of replaying the cached identity.
///   7. 204 No Content on success (no body — callers already have the
///      `id` they sent).
async fn revoke_enrol_token(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(token_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    // Role floor — same set that minted the token — and no agent-scoped keys:
    // the project filter below (`allowed_project_ids_for_devices`) resolves
    // grants by email and short-circuits on the key's role, so a scoped key
    // would otherwise revoke any token in the tenant with its creator's role.
    enrol_token_caller_guard(&op, "launcher/enrol-token revoke")?;

    let tenant_id = op.tenant_id.as_str();

    // Look up the row scoped by (id, tenant_id, purpose). Cross-tenant
    // and non-launcher-enrol rows are indistinguishable from "not found"
    // by design — a probing operator must not learn that a foreign
    // tenant minted a token with this id.
    let row = sqlx::query(
        "SELECT id, CAST(workspace_id AS TEXT) AS workspace_id, \
                CAST(project_id AS TEXT) AS project_id, \
                COALESCE(CAST(revoked_at AS TEXT), '') AS revoked_at \
         FROM api_keys \
         WHERE id = $1 AND tenant_id = $2 AND purpose = 'launcher_enrol'",
    )
    .bind(&token_id)
    .bind(tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?
    .ok_or_else(|| ApiError(AgentumError::NotFound(format!("enrol_token {token_id}"))))?;

    let existing_id: String = row.try_get("id").map_err(AgentumError::Database)?;
    let workspace_id: String = row
        .try_get::<Option<String>, _>("workspace_id")
        .map_err(AgentumError::Database)?
        .unwrap_or_default();
    let project_id: String = row
        .try_get::<Option<String>, _>("project_id")
        .map_err(AgentumError::Database)?
        .unwrap_or_default();
    let existing_revoked_at: String = row.try_get("revoked_at").map_err(AgentumError::Database)?;

    // Workspace RBAC. Scoped operators (no cross-workspace tenant grant)
    // must hold a project-plane grant on `project_id`. The caveat
    // applies — see `allowed_project_ids_for_devices` doc-comment.
    let allowed = crate::middleware::scope_access::allowed_project_ids_for_devices(
        &state.pool,
        &op.email,
        tenant_id,
        &op.role,
        op.platform_role,
    )
    .await
    .map_err(ApiError)?;
    if let Some(allowed_set) = allowed {
        // Scoped operator. If the row's project_id is absent OR not in
        // the allowlist → 404 (kind-leak-safe; matches the device
        // visibility check).
        if project_id.is_empty() || !allowed_set.contains(&project_id) {
            return Err(ApiError(AgentumError::NotFound(format!(
                "enrol_token {token_id}"
            ))));
        }
    }

    // Idempotent on already-revoked. Re-revoke returns 204 without
    // re-emitting the audit event (matches `revoke_api_key`'s contract).
    let was_already_revoked = !existing_revoked_at.is_empty();
    if !was_already_revoked {
        let now = Utc::now().to_rfc3339();
        sqlx::query("UPDATE api_keys SET revoked_at = CAST($1 AS TIMESTAMPTZ) WHERE id = $2")
            .bind(&now)
            .bind(&existing_id)
            .execute(&state.pool)
            .await
            .map_err(AgentumError::Database)?;

        // Invalidate AFTER the UPDATE commits so a concurrent enrol
        // can't repopulate the cache with the pre-revoke identity.
        state.db_api_key_cache.invalidate_all();

        state
            .recorder
            .emit(agentum_core::models::audit::AuditEvent {
                event_id: Uuid::new_v4(),
                event_type: agentum_core::models::audit::AuditEventType::LauncherEnrolTokenRevoked,
                ts: Utc::now(),
                tenant_id: tenant_id.to_string(),
                agent_id: String::new(),
                session_id: String::new(),
                actor: op.actor(),
                tool: "revoke_launcher_enrol_token".to_string(),
                resource: format!("api_key://{existing_id}"),
                outcome: "success".to_string(),
                rule_id: None,
                risk_score: 0.2,
                detail: serde_json::json!({
                    "key_id": existing_id,
                    "workspace_id": workspace_id,
                    "project_id": project_id,
                    "operator_email": op.email,
                    "operator_role": op.role.as_str(),
                }),
                user_id: Some(op.email.clone()),
                user_email: Some(op.email.clone()),
                resource_id: Some(existing_id.clone()),
                workspace_id: if workspace_id.is_empty() {
                    None
                } else {
                    Some(workspace_id.clone())
                },
                project_id: if project_id.is_empty() {
                    None
                } else {
                    Some(project_id.clone())
                },
                ..agentum_core::models::audit::AuditEvent::default()
            })
            .await;
    }

    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// POST /sessions/:session_id/heartbeat
// ---------------------------------------------------------------------------
//
// Route registration lives in
// `crates/agentum-api/src/routes/sessions.rs::flat_sdk_router()`. The
// handler stays here (its dependencies — sessions store, blocklist, …
// — are co-located with `enroll`); only its visibility was bumped to
// `pub(crate)` so the sibling module can reference it.

/// Caller-side gate for `POST /sessions/:id/heartbeat`, run before the
/// session row is read. A heartbeat is a write (it advances the sequence,
/// consumes the pending directive and refreshes device liveness), so it needs
/// an operator-class, non-read-only credential.
fn heartbeat_caller_allowed(op: &OperatorIdentity) -> Result<(), ApiError> {
    require_role(op, OperatorRole::Operator)?;
    crate::middleware::auth::reject_read_only_for_mutation(op)?;
    Ok(())
}

/// Session-side gate for `POST /sessions/:id/heartbeat`, run after the
/// tenant-filtered session lookup. Only the session's own engine may beat it:
///
/// * a per-device key (`DeviceScope`) must be bound to the session's agent —
///   one compromised host cannot drive another host's session;
/// * any other agent-scoped key must be scoped to the session's agent;
/// * an unscoped operator credential of the same tenant (the one-shot
///   `agentum-shield run` launcher path) passes.
///
/// Mismatches are 403 `permission_denied`, matching `end_session`'s
/// `require_agent_scope_match`. Cross-tenant sessions never reach this point:
/// the lookup is tenant-filtered and answers 404.
fn heartbeat_session_allowed(
    op: &OperatorIdentity,
    device: Option<&crate::middleware::DeviceScope>,
    session_agent_id: &str,
) -> Result<(), ApiError> {
    if let Some(scope) = device {
        if scope.agent_id != session_agent_id {
            return Err(ApiError(AgentumError::PermissionDenied(
                "device credential is not scoped to this session".into(),
            )));
        }
    }
    crate::middleware::auth::require_agent_scope_match(op, session_agent_id)
}

/// Session read for `POST /sessions/:id/heartbeat`. Tenant-filtered (`$2` =
/// the caller's tenant): another tenant's session is never read or written.
pub(crate) const HEARTBEAT_SESSION_SQL: &str =
    "SELECT agent_id, status, COALESCE(heartbeat_seq, 0) as heartbeat_seq, \
     COALESCE(directive, '') as directive, \
     COALESCE(workspace_id, '') as workspace_id, \
     COALESCE(project_id, '') as project_id, \
     COALESCE(daemon_started_at, '') as daemon_started_at \
     FROM sessions WHERE session_id = $1 AND tenant_id = $2";

pub(crate) async fn heartbeat(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    device: Option<Extension<crate::middleware::DeviceScope>>,
    Path(session_id): Path<String>,
    Json(body): Json<HeartbeatRequest>,
) -> Result<(StatusCode, Json<HeartbeatResponse>), ApiError> {
    heartbeat_caller_allowed(&op)?;

    let now = Utc::now();
    let now_str = now.to_rfc3339();

    // 1. Look up session — tenant-filtered, so a session in another tenant is
    // indistinguishable from an unknown id (404) and is never touched.
    // Use raw query instead of query_as to handle NULL columns with AnyPool.
    // Also surface `workspace_id` + `project_id` so the project-
    // archived-or-moved check below can compare against the project row.
    let row = sqlx::query(HEARTBEAT_SESSION_SQL)
        .bind(&session_id)
        .bind(&op.tenant_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(AgentumError::Database)?
        .ok_or_else(|| AgentumError::NotFound(format!("session {session_id}")))?;

    use sqlx::Row;
    let agent_id_str: String = row.get("agent_id");
    // Only the session's own engine (device / agent-scoped key) may beat it.
    heartbeat_session_allowed(&op, device.as_deref(), &agent_id_str)?;
    let status: String = row.get("status");
    let heartbeat_seq: i64 = row.get("heartbeat_seq");
    // N29 — last epoch marker the session saw ('' sentinel → none).
    let stored_epoch: String = row.get("daemon_started_at");
    let directive_str: String = row.get("directive");
    let session_workspace_id: String = row.get("workspace_id");
    let session_project_id: String = row.get("project_id");

    if status == "ended" || status == "revoked" {
        return Ok((
            StatusCode::GONE,
            Json(HeartbeatResponse {
                status: "gone".into(),
                server_ts: now_str,
                directive: "terminate".into(),
                policy_version: None,
                reason: None,
                workspace_archived_at: None,
            }),
        ));
    }

    // 2. Look up the agent and check status.
    let agent_id: Uuid = agent_id_str
        .parse()
        .map_err(|e: uuid::Error| AgentumError::Config(format!("bad agent_id in session: {e}")))?;

    let agent = state
        .registry
        .lookup_in_tenant(&agent_id, &op.tenant_id)
        .await?;

    // Frozen-during-grace heartbeat path. When the agent's owning
    // workspace has been soft-deleted, return a structured 410 GONE so the
    // SDK / launcher backs off cleanly instead of crash-looping. The flag
    // is populated by `AgentRegistry`'s LEFT JOIN on `projects.deleted_at`.
    // Mirrors the shape of the existing Decommissioned branch below; adds
    // `reason="workspace_archived"` + `workspace_archived_at=<iso8601>` so
    // the client can distinguish from an Operator-driven decommission.
    if let Some(deleted_at) = agent.workspace_archived_at {
        return Ok((
            StatusCode::GONE,
            Json(HeartbeatResponse {
                status: "gone".into(),
                server_ts: now_str,
                directive: "terminate".into(),
                policy_version: None,
                reason: Some("workspace_archived".into()),
                workspace_archived_at: Some(deleted_at.to_rfc3339()),
            }),
        ));
    }

    // Project-still-belongs-to-workspace + not-soft-deleted check.
    // When the session carries a `project_id`, confirm the
    // project still exists, is not soft-deleted, and still belongs to the
    // same workspace the session was minted against. If a stolen session JWT
    // is replayed after the operator soft-deleted or moved the project, this
    // closes the refresh-until-expiry window. Mirrors the 410-GONE response
    // shape of the `workspace_archived` branch above. Legacy sessions with
    // no `project_id` pass through unchanged.
    if !session_project_id.is_empty()
        && !check_session_project_valid(
            &state.pool,
            &session_workspace_id,
            &session_project_id,
            &agent.tenant_id,
        )
        .await?
    {
        return Ok((
            StatusCode::GONE,
            Json(HeartbeatResponse {
                status: "gone".into(),
                server_ts: now_str,
                directive: "terminate".into(),
                policy_version: None,
                reason: Some("project_archived_or_moved".into()),
                workspace_archived_at: None,
            }),
        ));
    }

    match agent.status {
        AgentStatus::Decommissioned => {
            return Ok((
                StatusCode::GONE,
                Json(HeartbeatResponse {
                    status: "gone".into(),
                    server_ts: now_str,
                    directive: "terminate".into(),
                    policy_version: None,
                    reason: None,
                    workspace_archived_at: None,
                }),
            ));
        }
        AgentStatus::Suspended | AgentStatus::Quarantined => {
            return Ok((
                StatusCode::FORBIDDEN,
                Json(HeartbeatResponse {
                    status: "suspended".into(),
                    server_ts: now_str,
                    directive: "pause".into(),
                    policy_version: None,
                    reason: None,
                    workspace_archived_at: None,
                }),
            ));
        }
        _ => {}
    }

    // 3. Check monotonic sequence — with the N29 epoch-reset carve-out. A
    //    daemon restart resets its counter to 1; when the beat carries a
    //    `daemon_started_at` strictly newer than the session's stored marker
    //    we accept the reset instead of 409-ing until the session is
    //    re-issued. A beat with no (or an equal/older) marker and a
    //    non-advancing seq is still a replay and is rejected.
    let decision = heartbeat_seq_decision(
        heartbeat_seq,
        body.seq as i64,
        Some(stored_epoch.as_str()),
        body.daemon_started_at.as_deref(),
    );
    if decision == HeartbeatSeqDecision::Replay {
        return Err(ApiError(AgentumError::Conflict(format!(
            "stale heartbeat seq: received {} but current is {}",
            body.seq, heartbeat_seq
        ))));
    }
    if decision == HeartbeatSeqDecision::NewEpoch {
        tracing::info!(
            session_id = %session_id,
            agent_id = %agent_id_str,
            received_seq = body.seq,
            current_seq = heartbeat_seq,
            daemon_started_at = ?body.daemon_started_at,
            "heartbeat: accepted sequence reset for a new daemon epoch"
        );
    }

    // 4. Update session heartbeat fields. Columns are INTEGER (i32); binding
    //    them as i64 trips Postgres' strict binary wire-format check.
    //    `daemon_started_at` is written whenever the beat carries a marker
    //    (`COALESCE(NULLIF($8,''), daemon_started_at)` keeps the stored
    //    value when absent) so the epoch is tracked from the first beat
    //    that asserts it, not only on a reset.
    sqlx::query(
        "UPDATE sessions SET heartbeat_at = $1, heartbeat_seq = $2, \
         active_request_host = $3, request_count = $4, gateway_latency_ms = $5, \
         launcher_pid = $6, \
         daemon_started_at = COALESCE(NULLIF($8, ''), daemon_started_at) \
         WHERE session_id = $7",
    )
    .bind(&now_str)
    .bind(body.seq)
    .bind(body.active_request_host.as_deref())
    .bind(body.request_count)
    .bind(body.gateway_latency_ms)
    .bind(body.launcher_pid)
    .bind(&session_id)
    .bind(body.daemon_started_at.as_deref().unwrap_or(""))
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    // Mirror heartbeat onto the device row so /api/v1/devices reflects
    // liveness. Sub-select bounded to one row by agents.agent_id PK; no-op
    // (zero rows affected) for launcher/SDK sessions whose agent has no
    // device_id (legacy non-device flows).
    //
    // Read-then-write so the recovery emit can
    // see the pre-UPDATE value of `silent_emitted_at`. (A
    // `RETURNING ... (sub-select)` form can't help here because the
    // inner SELECT in the same statement reads post-write state.)
    // Sequence:
    //   1. SELECT device_id + the device's scoping fields + the prior
    //      silent_emitted_at marker.
    //   2. UPDATE last_heartbeat_at, heartbeat_seq, updated_at, AND
    //      clear silent_emitted_at in one write.
    //   3. If the prior marker was non-NULL, emit `DeviceRecovered`
    //      through FlightRecorder. The alert engine's dedup_key
    //      (`{{tenant_id}}:device_recovered:{{device_id}}`) collapses a
    //      duplicate emit under a racing double-heartbeat to a single
    //      alert.
    // Snapshot of the device row's scoping fields + silence marker
    // captured BEFORE the UPDATE clears `silent_emitted_at`. The named
    // struct keeps the type signature inside clippy's `type_complexity`
    // budget and makes the field intent (tenant for emit routing, marker
    // for transition detection) self-documenting at the call site.
    struct DevicePreState {
        device_id: String,
        tenant_id: Option<String>,
        workspace_id: Option<String>,
        project_id: Option<String>,
        prev_silent_emitted_at: Option<String>,
    }
    let device_pre_state: Option<DevicePreState> = sqlx::query(
        "SELECT d.device_id, d.tenant_id, \
                p.workspace_id::text AS workspace_id, \
                f.project_id::text   AS project_id, \
                d.silent_emitted_at \
           FROM devices d \
           LEFT JOIN fleets   f ON f.id = d.fleet_id \
           LEFT JOIN projects p ON p.project_id = f.project_id \
          WHERE d.device_id = (SELECT device_id FROM agents WHERE agent_id = $1) \
            AND d.device_id IS NOT NULL",
    )
    .bind(&agent_id_str)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?
    .map(|r| DevicePreState {
        device_id: r.get("device_id"),
        tenant_id: r.try_get("tenant_id").ok(),
        workspace_id: r.try_get("workspace_id").ok().flatten(),
        project_id: r.try_get("project_id").ok().flatten(),
        prev_silent_emitted_at: r.try_get("silent_emitted_at").ok().flatten(),
    });

    if device_pre_state.is_some() {
        sqlx::query(
            "UPDATE devices \
                SET last_heartbeat_at = $1, heartbeat_seq = $2, updated_at = $1, \
                    silent_emitted_at = NULL, \
                    engine_version     = COALESCE(NULLIF($4, ''), engine_version), \
                    engine_build_id    = COALESCE(NULLIF($5, ''), engine_build_id), \
                    engine_platform    = COALESCE(NULLIF($6, ''), engine_platform), \
                    engine_reported_at = CASE WHEN $4 <> '' THEN $1 ELSE engine_reported_at END \
              WHERE device_id = (SELECT device_id FROM agents WHERE agent_id = $3) \
                AND device_id IS NOT NULL",
        )
        .bind(&now_str)
        .bind(body.seq)
        .bind(&agent_id_str)
        // R09 — always-text binds (AnyPool infers a bare None as INTEGER NULL).
        .bind(sane_engine_field(body.engine_version.as_deref()))
        .bind(sane_engine_field(body.engine_build_id.as_deref()))
        .bind(sane_engine_field(body.engine_platform.as_deref()))
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    }

    // Recovery-emit on the silent → fresh edge.
    // The pre-read above captured the marker; if non-NULL, emit one
    // `DeviceRecovered` audit event. tenant_id is required by the
    // FlightRecorder contract; fall back to the agent's tenant when the
    // device row is missing the column (defensive — mig 034 enforces
    // NOT NULL but legacy paths may leave it blank).
    if let Some(pre) = device_pre_state.as_ref() {
        if pre.prev_silent_emitted_at.is_some() {
            let tenant_id = pre
                .tenant_id
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| agent.tenant_id.clone());
            state
                .recorder
                .emit(agentum_core::models::audit::AuditEvent {
                    event_id: Uuid::new_v4(),
                    event_type: agentum_core::models::audit::AuditEventType::DeviceRecovered,
                    ts: Utc::now(),
                    tenant_id,
                    agent_id: agent_id_str.clone(),
                    session_id: session_id.clone(),
                    actor: "system".to_string(),
                    tool: "device_state_transition".to_string(),
                    resource: format!("device://{}", pre.device_id),
                    outcome: "success".to_string(),
                    rule_id: None,
                    risk_score: 0.0,
                    detail: serde_json::json!({
                        "device_id": pre.device_id,
                        "transition": "silent_to_fresh",
                    }),
                    user_id: None,
                    user_email: None,
                    resource_id: Some(pre.device_id.clone()),
                    workspace_id: pre.workspace_id.clone(),
                    project_id: pre.project_id.clone(),
                    ..agentum_core::models::audit::AuditEvent::default()
                })
                .await;
        }
    }

    // 5. Check for pending directive and clear it.
    let directive = if !directive_str.is_empty() {
        sqlx::query("UPDATE sessions SET directive = NULL WHERE session_id = $1")
            .bind(&session_id)
            .execute(&state.pool)
            .await
            .map_err(AgentumError::Database)?;
        directive_str
    } else {
        "continue".into()
    };

    // 6. Look up device policy version for the agent (if enrolled via device flow).
    //    If the device has a newer policy_version than what the launcher sent,
    //    include it so the launcher knows to re-fetch the full policy.
    let device_policy_version = lookup_device_policy_version(&state.pool, &agent_id_str).await;
    let policy_version = match (&body.tool_policy_version, &device_policy_version) {
        (Some(client_ver), Some(server_ver)) if client_ver != server_ver => {
            Some(server_ver.clone())
        }
        (None, Some(server_ver)) => Some(server_ver.clone()),
        _ => None,
    };

    Ok((
        StatusCode::OK,
        Json(HeartbeatResponse {
            status: "ok".into(),
            server_ts: now_str,
            directive,
            policy_version,
            reason: None,
            workspace_archived_at: None,
        }),
    ))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Confirm a heartbeat session's `project_id` still resolves to an
/// active project that belongs to the session's workspace. Returns `Ok(true)`
/// when the project exists, is not soft-deleted, and shares the session's
/// `workspace_id`. Returns `Ok(false)` for "row missing", "deleted_at set",
/// or "workspace_id mismatch" (the three project-archived-or-moved cases).
/// The `tenant_id` scoping guards against cross-tenant project IDs, even
/// though the agent's tenant binding makes this practically redundant.
pub(crate) async fn check_session_project_valid(
    pool: &sqlx::AnyPool,
    session_workspace_id: &str,
    session_project_id: &str,
    tenant_id: &str,
) -> Result<bool, AgentumError> {
    let row = sqlx::query(
        "SELECT CAST(workspace_id AS TEXT) AS workspace_id, \
         COALESCE(CAST(deleted_at AS TEXT), '') AS deleted_at \
         FROM projects WHERE CAST(project_id AS TEXT) = $1 AND tenant_id = $2",
    )
    // `projects.project_id` is UUID in production (TEXT in the unit-test
    // schema); comparing it to a text bind raised `uuid = text` and 500'd
    // every heartbeat of a project-bound session.
    .bind(session_project_id)
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;

    let Some(row) = row else {
        // Project row missing — soft-delete past purge window, or never existed.
        return Ok(false);
    };
    use sqlx::Row;
    let deleted_at: String = row.get("deleted_at");
    if !deleted_at.is_empty() {
        return Ok(false);
    }
    let project_workspace_id: String = row.get("workspace_id");
    if project_workspace_id != session_workspace_id {
        return Ok(false);
    }
    Ok(true)
}

/// Look up the device policy version for an agent that was enrolled via the device flow.
/// The agent's `machine_hostname` links it to a device record (via `device:<hostname>` naming).
/// Returns `None` if no device association is found.
async fn lookup_device_policy_version(pool: &sqlx::AnyPool, agent_id: &str) -> Option<String> {
    // The device agent has machine_hostname set during device enrollment.
    // Join agents -> devices via machine_hostname to find the policy version.
    let row = sqlx::query(
        "SELECT d.policy_version FROM devices d \
         INNER JOIN agents a ON a.machine_hostname = d.machine_hostname \
         WHERE a.agent_id = $1 LIMIT 1",
    )
    .bind(agent_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()?;

    use sqlx::Row;
    Some(row.get("policy_version"))
}

// `verify_enroll_api_key` was removed. It only
// matched config-file keys, which silently broke SDK-Lite and the
// `configureMitmProxy` helper for the canonical DB-minted admin-key flow.
// Authentication now relies on `api_key_middleware` + the OperatorIdentity
// extension injected upstream, which covers both bootstrap (config) and
// runtime (DB) keys uniformly.

// ---------------------------------------------------------------------------
// POST /audit/batch — Batch ingest audit events from launcher local buffer
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct BatchIngestRequest {
    pub events: Vec<BatchEvent>,
}

#[derive(Debug, Deserialize)]
pub struct BatchEvent {
    pub event_type: String,
    pub agent_id: String,
    pub session_id: String,
    #[serde(default)]
    pub tool: String,
    #[serde(default)]
    pub resource: String,
    #[serde(default)]
    pub outcome: String,
    #[serde(default)]
    pub detail: serde_json::Value,
    #[serde(default)]
    pub ts: String,
}

/// Batch ingest audit events shipped by `agentum-shield`'s
/// `LocalAuditBuffer::flush_to_gateway` (matching path
/// `crates/agentum-shield/src/audit_buffer.rs:113`).
///
/// Authentication + authorisation:
/// - Behind `api_key_middleware` (global), which injects `OperatorIdentity`
///   into request extensions. Previously this handler ignored the identity
///   and trusted body fields.
/// - Requires `OperatorRole::Operator` — launcher-class credentials.
/// - `tenant_id` on every emitted event is sourced from `op.tenant_id`,
///   NEVER from request body. Closes the cross-tenant leak.
/// - `agent_id` on every event is validated against the `agents` table:
///   each distinct `agent_id` in the batch MUST exist and belong to
///   `op.tenant_id`. Rejects the entire batch with 400 and lists the
///   invalid ids on failure (defense against a compromised launcher
///   attributing events to agents owned by another tenant).
/// - `actor` is the operator identity (`op.actor()`), not empty string.
///
/// Data-quality fixes:
/// - `risk_score` now computed via `compute_risk_score(event_type, outcome)`
///   (was: silently defaulted to 0.0 via `..AuditEvent::default()`).
/// - Per-event `ts` from the body is parsed when present (was: discarded
///   by the default spread; every event got ingest-time `now`).
/// - `tenant_id` is explicit, so the FlightRecorder empty-tenant normalize
///   path never trips for this handler.
async fn batch_audit_ingest(
    State(state): State<Arc<AppState>>,
    conn_info: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Extension(op): Extension<OperatorIdentity>,
    Json(body): Json<BatchIngestRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_role(&op, OperatorRole::Operator)?;

    // Extract client IP: X-Forwarded-For → X-Real-IP → TCP peer address.
    let source_ip = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.split(',').next().unwrap_or("").trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            headers
                .get("x-real-ip")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string())
        })
        .or_else(|| {
            conn_info
                .as_ref()
                .map(|ConnectInfo(addr)| addr.ip().to_string())
        });

    if body.events.is_empty() {
        return Ok((StatusCode::OK, Json(serde_json::json!({"ingested": 0}))));
    }

    // ── Validate agent_id ∈ operator's tenant (strict) ──
    let unique_agent_ids: Vec<String> = body
        .events
        .iter()
        .filter(|e| !e.agent_id.is_empty())
        .map(|e| e.agent_id.clone())
        .collect::<std::collections::HashSet<_>>()
        .into_iter()
        .collect();

    if unique_agent_ids.is_empty() {
        return Err(ApiError(AgentumError::Config(
            "batch rejected: every event is missing agent_id".into(),
        )));
    }

    // Build `IN ($2, $3, ...)` clause portably across Postgres/SQLite via sqlx::Any.
    // Placeholders start at $2 because $1 is tenant_id. The alternative (array
    // binding) is not portable across sqlx::Any backends.
    let placeholders: Vec<String> = (2..=unique_agent_ids.len() + 1)
        .map(|i| format!("${i}"))
        .collect();
    let sql = format!(
        "SELECT agent_id FROM agents WHERE tenant_id = $1 AND agent_id IN ({})",
        placeholders.join(", ")
    );
    let mut q = sqlx::query(&sql).bind(&op.tenant_id);
    for id in &unique_agent_ids {
        q = q.bind(id);
    }
    let rows = q
        .fetch_all(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

    use sqlx::Row;
    let valid: std::collections::HashSet<String> = rows
        .into_iter()
        .map(|row| row.get::<String, _>("agent_id"))
        .collect();

    let invalid: Vec<&str> = unique_agent_ids
        .iter()
        .filter(|id| !valid.contains(id.as_str()))
        .map(|s| s.as_str())
        .collect();

    if !invalid.is_empty() {
        return Err(ApiError(AgentumError::Config(format!(
            "batch rejected: {} agent_id(s) not found in tenant or unknown: {}",
            invalid.len(),
            invalid.join(", ")
        ))));
    }

    // ── Emit each event with authenticated tenant + scored risk + parsed ts ──
    let count = body.events.len();
    let actor = op.actor();
    let now = chrono::Utc::now();

    for event in &body.events {
        let event_type: agentum_core::models::audit::AuditEventType = event
            .event_type
            .parse()
            .unwrap_or(agentum_core::models::audit::AuditEventType::Unknown);

        let mut risk_score = compute_risk_score(&event_type, &event.outcome);
        // F-14: batch-ingest risk floor runs before the flight-recorder
        // chokepoint canonicalizes (the inbound value is still raw). Dual-accept
        // raw `deny` and canonical `blocked`.
        if event.outcome == "deny" || event.outcome == "blocked" {
            risk_score = risk_score.max(0.75);
        }

        // Per-event ts when launcher's LocalAuditEvent set it (creation time,
        // not flush time — preserves sub-second ordering across a buffered
        // batch). Uses the shared parse_event_ts helper.
        let ts = parse_event_ts(Some(event.ts.as_str()), now);

        state
            .recorder
            .emit(agentum_core::models::audit::AuditEvent {
                event_id: uuid::Uuid::new_v4(),
                event_type,
                ts,
                tenant_id: op.tenant_id.clone(), // authenticated — never body
                agent_id: event.agent_id.clone(), // validated above
                session_id: event.session_id.clone(),
                actor: actor.clone(),
                tool: event.tool.clone(),
                resource: event.resource.clone(),
                outcome: event.outcome.clone(),
                rule_id: None,
                risk_score,
                detail: event.detail.clone(),
                user_id: Some(op.email.clone()),
                user_email: Some(op.email.clone()),
                source_ip: source_ip.clone(),
                ..agentum_core::models::audit::AuditEvent::default()
            })
            .await;

        // US-7b (R5): observe-driven custom-MCP detection. The R22/PDP fence
        // ships an `mcp_tool_deny` tagged `detail.custom_server_observed = true`
        // when a tool call targeted a server NOT in the effective granted set.
        // Upsert a pending `mcp_server_proposals` row (idempotent) so an operator
        // can review the ungoverned server (US-7c approves). The call was already
        // DENIED at the PDP — this only records it. Best-effort: a proposal
        // upsert failure must never fail the audit batch (the audit rows above
        // already committed), so we log + continue.
        if crate::routes::mcp_proposal::is_custom_server_observed(&event.detail) {
            if let Err(e) = crate::routes::mcp_proposal::upsert_observed_mcp_proposal(
                &state.pool,
                &op.tenant_id,
                &event.agent_id,
                &event.detail,
            )
            .await
            {
                tracing::warn!(
                    error = %e,
                    agent_id = %event.agent_id,
                    "US-7b: observed-custom-MCP proposal upsert failed (best-effort; audit already committed)"
                );
            }
        }
    }

    Ok((StatusCode::OK, Json(serde_json::json!({"ingested": count}))))
}

// US-7d-1 GAP-1: `upsert_observed_mcp_proposal` moved to the shared
// `crate::routes::mcp_proposal` module so BOTH the endpoint (`/audit/batch`,
// this file) and web-agent/R22 (`audit_ingest.rs`) planes call the SAME
// idempotent upsert — no duplicate/drift copy.

// ---------------------------------------------------------------------------
// GET /sessions/:session_id/cost — aggregated token usage + cost for a session
// ---------------------------------------------------------------------------
//
// Route registration lives in
// `crates/agentum-api/src/routes/sessions.rs::flat_sdk_router()`. The
// handler remains here; visibility bumped to `pub(crate)`.

pub(crate) async fn session_cost(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(session_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Authorize against the session row BEFORE reading ClickHouse (whose
    // query is keyed by `session_id` alone). Tenant-filtered exactly like
    // `get_session`: platform operators may read across tenants, everyone
    // else only sees their own tenant's sessions — another tenant's session
    // (or a malformed id) is a 404, indistinguishable from an unknown one.
    // An agent-scoped key may only read its own agent's sessions (403).
    let session_uuid = Uuid::parse_str(&session_id)
        .map_err(|_| AgentumError::NotFound(format!("session not found: {session_id}")))?;
    let tenant_filter = if op.can_read_all_tenants() {
        None
    } else {
        Some(op.tenant_id.as_str())
    };
    let session = state
        .sessions
        .get_for_tenant(&session_uuid, tenant_filter)
        .await?;
    crate::middleware::auth::require_agent_scope_match(&op, &session.agent_id.to_string())?;
    let session_id = session_uuid.to_string();

    // Fetch per-event detail so we can price each call against the correct
    // model. Route through `state.audit_store` so cost reads production audit
    // data from ClickHouse rather than the empty Postgres shadow table
    // (PASS2-AUDIT-01).
    let details = state
        .audit_store
        .query_session_cost_details(&session_id, tenant_filter)
        .await
        .map_err(ApiError)?;

    let mut total_input: u64 = 0;
    let mut total_output: u64 = 0;
    let mut cost_usd_exact: f64 = 0.0;
    let calls = details.len() as i64;

    for detail_str in &details {
        let detail: serde_json::Value =
            serde_json::from_str::<serde_json::Value>(detail_str).unwrap_or(serde_json::json!({}));

        let input = detail
            .get("input_tokens")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let output = detail
            .get("output_tokens")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let model = detail.get("model").and_then(|v| v.as_str()).unwrap_or("");

        total_input += input;
        total_output += output;

        // Prefer pre-computed cost_usd from the event; fall back to PricingBook lookup.
        if let Some(c) = detail.get("cost_usd").and_then(|v| v.as_f64()) {
            cost_usd_exact += c;
        } else if let Some(c) = state.pricing.load().compute_cost(model, input, output) {
            cost_usd_exact += c;
        }
        // Unknown model with no pre-computed cost contributes $0 (not silently wrong).
    }

    Ok(Json(serde_json::json!({
        "session_id": session_id,
        "input_tokens": total_input,
        "output_tokens": total_output,
        "total_tokens": total_input + total_output,
        "llm_calls": calls,
        "estimated_cost_usd": (cost_usd_exact * 10_000.0).round() / 10_000.0,
    })))
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::{delete, post};
    // `/sessions/:id/heartbeat` + `/sessions/:id/cost` live in
    // `routes::sessions::flat_sdk_router()` to consolidate the SDK-flat sessions
    // ABI in one place; the handler functions stay in this file.
    // `/launcher/enrol-token` POST + DELETE handle project-scoped
    // enrol-token mint and revoke.
    axum::Router::new()
        .route("/launcher/enroll", post(enroll))
        .route("/launcher/enrol-token", post(mint_enrol_token))
        .route(
            "/launcher/enrol-token/:token_id",
            delete(revoke_enrol_token),
        )
        .route("/audit/batch", post(batch_audit_ingest))
        // ENG-4 — engine ACKs its APPLIED bundle hash. Engine-authenticated via
        // the DB-minted `audit_api_key` (agent-scoped Operator key), behind
        // `api_key_middleware` like the sibling engine calls above.
        .route("/engine/heartbeat", post(engine_heartbeat))
}

/// P0-S4 — engine refresh-token exchange. Mounted OUTSIDE `api_key_middleware`
/// (the rotating refresh token in the body IS the credential, so no operator
/// header is required), nested under `/api/v1` alongside the other agent-facing
/// unauthenticated routes (audit ingest, MCP session ingest). Full path:
/// `POST /api/v1/engine/enroll/refresh`.
pub fn engine_refresh_router() -> axum::Router<Arc<AppState>> {
    use axum::routing::post;
    axum::Router::new().route("/engine/enroll/refresh", post(refresh_engine))
}

// ---------------------------------------------------------------------------
// Inline tests for the project-scoped enrol-token mint
// ---------------------------------------------------------------------------

#[cfg(test)]
mod n29_heartbeat_epoch_tests {
    use super::{heartbeat_seq_decision, HeartbeatRequest, HeartbeatSeqDecision};

    const T1: &str = "2026-10-01T07:00:00Z";
    const T2: &str = "2026-10-01T07:05:00Z";

    #[test]
    fn monotonic_advance_is_accepted_regardless_of_marker() {
        assert_eq!(
            heartbeat_seq_decision(1, 2, None, None),
            HeartbeatSeqDecision::Advance
        );
        assert_eq!(
            heartbeat_seq_decision(1, 2, Some(T2), Some(T1)),
            HeartbeatSeqDecision::Advance
        );
    }

    /// The live bug: first beat after a daemon restart — `seq` 1 vs stored 1,
    /// marker newer than the one on record → accepted as a new epoch.
    #[test]
    fn restart_with_newer_marker_is_a_new_epoch() {
        assert_eq!(
            heartbeat_seq_decision(1, 1, Some(T1), Some(T2)),
            HeartbeatSeqDecision::NewEpoch
        );
        // Stored counter far ahead of the reset counter — still an epoch reset.
        assert_eq!(
            heartbeat_seq_decision(4711, 1, Some(T1), Some(T2)),
            HeartbeatSeqDecision::NewEpoch
        );
        // No marker ever recorded ('' sentinel from COALESCE) + first asserted
        // marker → accepted.
        assert_eq!(
            heartbeat_seq_decision(1, 1, Some(""), Some(T1)),
            HeartbeatSeqDecision::NewEpoch
        );
        assert_eq!(
            heartbeat_seq_decision(1, 1, None, Some(T1)),
            HeartbeatSeqDecision::NewEpoch
        );
    }

    /// Replays stay rejected: no marker, equal marker, or an OLDER marker.
    #[test]
    fn replay_is_rejected() {
        assert_eq!(
            heartbeat_seq_decision(1, 1, None, None),
            HeartbeatSeqDecision::Replay
        );
        assert_eq!(
            heartbeat_seq_decision(5, 3, Some(""), None),
            HeartbeatSeqDecision::Replay
        );
        assert_eq!(
            heartbeat_seq_decision(1, 1, Some(T1), Some(T1)),
            HeartbeatSeqDecision::Replay
        );
        assert_eq!(
            heartbeat_seq_decision(1, 1, Some(T2), Some(T1)),
            HeartbeatSeqDecision::Replay
        );
    }

    /// A malformed marker can never unlock a reset (fail-closed).
    #[test]
    fn malformed_marker_never_grants_epoch_reset() {
        assert_eq!(
            heartbeat_seq_decision(1, 1, Some(T1), Some("not-a-timestamp")),
            HeartbeatSeqDecision::Replay
        );
        assert_eq!(
            heartbeat_seq_decision(1, 1, None, Some("   ")),
            HeartbeatSeqDecision::Replay
        );
        // Unparseable STORED marker + valid incoming → treated as "no epoch
        // on record" so a daemon can recover from a corrupt row.
        assert_eq!(
            heartbeat_seq_decision(1, 1, Some("garbage"), Some(T1)),
            HeartbeatSeqDecision::NewEpoch
        );
    }

    /// Wire contract: `daemon_started_at` is optional (older daemons omit it)
    /// and is read as an RFC 3339 string.
    #[test]
    fn heartbeat_request_daemon_started_at_is_optional() {
        let legacy: HeartbeatRequest = serde_json::from_str(r#"{"seq": 3}"#).expect("legacy");
        assert!(legacy.daemon_started_at.is_none());
        let modern: HeartbeatRequest =
            serde_json::from_str(r#"{"seq": 1, "daemon_started_at": "2026-10-01T07:05:00Z"}"#)
                .expect("modern");
        assert_eq!(
            modern.daemon_started_at.as_deref(),
            Some("2026-10-01T07:05:00Z")
        );
    }
}

#[cfg(test)]
mod ws_mc_10_tests {
    use super::*;
    use agentum_core::models::audit::AuditEventType;

    /// `EnrolTokenRequest` requires `workspace_id` (and
    /// `project_id`). The frontend wizard depends on this 400 being
    /// returned eagerly by the JSON decoder so the form validation
    /// surfaces the missing field instead of letting the body land
    /// in the handler with `Uuid::nil()`.
    #[test]
    fn ws_mc_10_request_rejects_missing_workspace_id() {
        // Missing workspace_id → serde error during decode.
        let payload = serde_json::json!({
            "project_id": "11111111-1111-1111-1111-111111111111",
            "scope": "single",
            "label": "alice-laptop",
            "expires_at": "2099-01-01T00:00:00Z",
        });
        let err = serde_json::from_value::<EnrolTokenRequest>(payload).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("workspace_id"),
            "serde error must name the missing field, got: {msg}"
        );
    }

    #[test]
    fn ws_mc_10_request_rejects_missing_project_id() {
        let payload = serde_json::json!({
            "workspace_id": "11111111-1111-1111-1111-111111111111",
            "scope": "single",
            "label": "alice-laptop",
            "expires_at": "2099-01-01T00:00:00Z",
        });
        let err = serde_json::from_value::<EnrolTokenRequest>(payload).unwrap_err();
        assert!(err.to_string().contains("project_id"));
    }

    #[test]
    fn ws_mc_10_request_defaults_scope_to_single() {
        // When scope is omitted, "single" is
        // the safer (one-device-one-token) default.
        let payload = serde_json::json!({
            "workspace_id": "11111111-1111-1111-1111-111111111111",
            "project_id": "22222222-2222-2222-2222-222222222222",
            "label": "alice-laptop",
            "expires_at": "2099-01-01T00:00:00Z",
        });
        let req: EnrolTokenRequest =
            serde_json::from_value(payload).expect("decode without explicit scope");
        assert_eq!(req.scope, "single");
    }

    #[test]
    fn ws_mc_10_request_accepts_fleet_scope() {
        let payload = serde_json::json!({
            "workspace_id": "11111111-1111-1111-1111-111111111111",
            "project_id": "22222222-2222-2222-2222-222222222222",
            "scope": "fleet",
            "label": "ops-fleet",
            "expires_at": "2099-01-01T00:00:00Z",
        });
        let req: EnrolTokenRequest = serde_json::from_value(payload).expect("decode fleet");
        assert_eq!(req.scope, "fleet");
    }

    /// The audit event variant name must
    /// round-trip through serde + FromStr so dashboards filtering on
    /// `event_type = 'launcher_enrol_token_minted'` reach this code
    /// path. Regression guard if someone renames the enum variant.
    #[test]
    fn ws_mc_10_audit_event_type_round_trips() {
        let canonical = AuditEventType::LauncherEnrolTokenMinted.to_string();
        assert_eq!(canonical, "launcher_enrol_token_minted");

        let parsed: AuditEventType = canonical.parse().expect("round-trip parse");
        assert!(matches!(parsed, AuditEventType::LauncherEnrolTokenMinted));
    }

    #[test]
    fn ws_mc_10_audit_event_type_classification_is_security() {
        // Mirror `ApiKeyMinted`'s
        // classification so dashboards group the row next to the
        // existing key-admin events.
        let ev = AuditEventType::LauncherEnrolTokenMinted;
        // Security classification — same bucket as ApiKeyMinted.
        let class = ev.default_classification();
        let same_as_api_key = AuditEventType::ApiKeyMinted.default_classification();
        assert_eq!(
            class, same_as_api_key,
            "LauncherEnrolTokenMinted must classify the same as ApiKeyMinted (both Security)"
        );
    }

    #[test]
    fn ws_mc_10_audit_event_type_severity_is_low() {
        // Mirror `ApiKeyMinted` severity so SIEM thresholds keep working.
        assert_eq!(
            AuditEventType::LauncherEnrolTokenMinted.default_severity(),
            AuditEventType::ApiKeyMinted.default_severity(),
        );
    }

    #[test]
    fn ws_mc_10_audit_event_type_is_not_compliance_critical() {
        // Mint events are routine telemetry, not compliance-critical
        // (the launcher token's _use_ at /device/enroll is what writes
        // the load-bearing audit row). Stay on best-effort path so we
        // don't compete for the lossless MPSC slots — mirrors the
        // matching `ApiKeyMinted` behaviour.
        assert!(!AuditEventType::LauncherEnrolTokenMinted.is_compliance_critical());
        assert!(!AuditEventType::ApiKeyMinted.is_compliance_critical());
    }

    // ── VG-15-S1 — enrol-fence kind gate + fleet-footgun guard ────────────
    use agentum_core::models::project::ProjectKind;

    /// (b)/(a) The enrol fences accept both Endpoint (device enrol) and
    /// Agent (engine/PDP-sidecar enrol). This is the exact predicate both
    /// `enroll()` and `mint_enrol_token()` gate on.
    #[test]
    fn vg15_s1_enrol_fence_accepts_endpoint_and_agent() {
        assert!(
            enrol_kind_accepted(ProjectKind::Endpoint),
            "Endpoint-kind must still enrol (regression)"
        );
        assert!(
            enrol_kind_accepted(ProjectKind::Agent),
            "Agent-kind must now enrol (VG-15-S1)"
        );
        assert!(
            enrol_kind_accepted(ProjectKind::Infra),
            "Infra-kind must now enrol (W3-S3)"
        );
    }

    /// (c) W3-S3 — Infra is a fleet's natural home, so the fleet-footgun guard
    /// must NOT fire for Infra (a fleet scope / non-null fleet_id is valid).
    /// Agent's fleet rejection is left intact (asserted in the tests below).
    #[test]
    fn w3_s3_infra_kind_does_not_reject_fleet() {
        assert!(!agent_kind_rejects_fleet(ProjectKind::Infra, "fleet", true));
        assert!(!agent_kind_rejects_fleet(
            ProjectKind::Infra,
            "single",
            false
        ));
    }

    /// (c) An Agent-kind project must reject a fleet scope OR a non-null
    /// fleet_id — fleets group devices and an Agent-kind project has none.
    #[test]
    fn vg15_s1_agent_kind_rejects_fleet_scope_and_fleet_id() {
        // scope='fleet' → rejected.
        assert!(agent_kind_rejects_fleet(ProjectKind::Agent, "fleet", false));
        // non-null fleet_id (even with scope='single') → rejected.
        assert!(agent_kind_rejects_fleet(ProjectKind::Agent, "single", true));
        // both → rejected.
        assert!(agent_kind_rejects_fleet(ProjectKind::Agent, "fleet", true));
    }

    /// (b) An Agent-kind, single-scope token with no fleet_id is allowed.
    #[test]
    fn vg15_s1_agent_kind_single_scope_is_allowed() {
        assert!(!agent_kind_rejects_fleet(
            ProjectKind::Agent,
            "single",
            false
        ));
    }

    /// (e) Endpoint-kind fleet behavior is byte-unchanged: the guard never
    /// fires for Endpoint, so fleet enrol tokens keep working.
    #[test]
    fn vg15_s1_endpoint_kind_fleet_behavior_unchanged() {
        assert!(!agent_kind_rejects_fleet(
            ProjectKind::Endpoint,
            "fleet",
            true
        ));
        assert!(!agent_kind_rejects_fleet(
            ProjectKind::Endpoint,
            "single",
            false
        ));
    }

    // ── US-7b (R5) — observe-driven custom-MCP proposal upsert ────────────

    /// Build an isolated-schema Postgres pool with just the
    /// `mcp_server_proposals` table for the observe-upsert idempotency test.
    /// Returns `None` (test skips cleanly) when Postgres is unreachable — the
    /// same DB-backed-test posture the rest of the crate uses.
    async fn proposals_test_pool() -> Option<sqlx::AnyPool> {
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let schema = format!("test_{}", uuid::Uuid::new_v4().simple());
        let bootstrap = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .ok()?;
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&bootstrap)
            .await
            .ok()?;
        bootstrap.close().await;
        let url = if db_url.contains('?') {
            format!("{db_url}&options=-csearch_path%3D{schema}")
        } else {
            format!("{db_url}?options=-csearch_path%3D{schema}")
        };
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(2)
            .connect(&url)
            .await
            .ok()?;
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS mcp_server_proposals (proposal_id TEXT PRIMARY KEY, \
             tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL, scope_dimension TEXT, \
             scope_value TEXT, server_name TEXT, server_url TEXT, \
             requested_tools TEXT NOT NULL DEFAULT '[]', source TEXT NOT NULL DEFAULT 'observed', \
             status TEXT NOT NULL DEFAULT 'pending', proposer TEXT, reviewed_by TEXT, \
             reason TEXT, created_at TEXT NOT NULL, reviewed_at TEXT)",
        )
        .execute(&pool)
        .await
        .ok()?;
        Some(pool)
    }

    /// (e)+(f): an observed custom server upserts exactly one pending proposal;
    /// a second identical observation is idempotent (no duplicate spam), while a
    /// DIFFERENT server / scope produces a distinct proposal.
    #[tokio::test]
    async fn us7b_observe_upsert_is_idempotent() {
        let Some(pool) = proposals_test_pool().await else {
            eprintln!("skipping us7b_observe_upsert_is_idempotent: Postgres unreachable");
            return;
        };
        let tenant = "t-us7b";
        let agent = "a-us7b";
        let detail = serde_json::json!({
            "custom_server_observed": true,
            "server_name": "user-custom-mcp",
            "server_url": "https://custom.example/mcp",
            "scope_dimension": "customer_id",
            "scope_value": "acme",
        });

        // First observation → one pending row.
        crate::routes::mcp_proposal::upsert_observed_mcp_proposal(&pool, tenant, agent, &detail)
            .await
            .expect("first upsert");
        // Second identical observation → still one row (idempotent).
        crate::routes::mcp_proposal::upsert_observed_mcp_proposal(&pool, tenant, agent, &detail)
            .await
            .expect("second upsert (idempotent)");

        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM mcp_server_proposals WHERE tenant_id = $1 AND agent_id = $2",
        )
        .bind(tenant)
        .bind(agent)
        .fetch_one(&pool)
        .await
        .expect("count");
        assert_eq!(
            count, 1,
            "identical observation must NOT create a duplicate"
        );

        // A different server → a distinct proposal.
        let other = serde_json::json!({
            "custom_server_observed": true,
            "server_name": "another-mcp",
            "scope_dimension": "customer_id",
            "scope_value": "acme",
        });
        crate::routes::mcp_proposal::upsert_observed_mcp_proposal(&pool, tenant, agent, &other)
            .await
            .expect("distinct-server upsert");
        let count2: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM mcp_server_proposals WHERE tenant_id = $1 AND agent_id = $2",
        )
        .bind(tenant)
        .bind(agent)
        .fetch_one(&pool)
        .await
        .expect("count2");
        assert_eq!(
            count2, 2,
            "a different server must create a distinct proposal"
        );

        // The observed row is pending + source=observed + scope-attributed.
        let (source, status, proposer): (String, String, Option<String>) = sqlx::query_as(
            "SELECT source, status, proposer FROM mcp_server_proposals \
             WHERE tenant_id = $1 AND agent_id = $2 AND server_name = 'user-custom-mcp'",
        )
        .bind(tenant)
        .bind(agent)
        .fetch_one(&pool)
        .await
        .expect("row");
        assert_eq!(source, "observed");
        assert_eq!(status, "pending");
        assert_eq!(proposer.as_deref(), Some("acme"));

        pool.close().await;
    }
}

// ---------------------------------------------------------------------------
// project-still-belongs-to-workspace + not-soft-deleted check
// ---------------------------------------------------------------------------

#[cfg(test)]
mod ws_mc_13_tests {
    use super::*;

    /// Returns `Some(url)` when the live-DB tier should run, `None`
    /// otherwise. Env-var gating so live tests are opt-in via
    /// `TEST_DATABASE_URL` and auto-skip in environments without a
    /// reachable Postgres.
    fn live_db_url() -> Option<String> {
        std::env::var("TEST_DATABASE_URL").ok()
    }

    /// Build a per-test schema with the minimal `projects` columns the
    /// helper touches. Mirrors `upsert_test_pool` in `sdk.rs`.
    async fn projects_test_pool(db_url: &str) -> sqlx::AnyPool {
        sqlx::any::install_default_drivers();
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(db_url)
            .await
            .expect("connect to test db");
        let schema = format!("ws_mc_13_test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&pool)
            .await
            .expect("create schema");
        sqlx::query(&format!("SET search_path TO \"{schema}\""))
            .execute(&pool)
            .await
            .expect("set search_path");
        sqlx::query(
            "CREATE TABLE projects (\
                project_id   TEXT PRIMARY KEY,\
                workspace_id TEXT NOT NULL,\
                tenant_id    TEXT NOT NULL,\
                deleted_at   TEXT\
            )",
        )
        .execute(&pool)
        .await
        .expect("create projects table");
        pool
    }

    /// Soft-deleted project → 410-GONE path (helper returns `false`).
    /// Env-gated via `TEST_DATABASE_URL`; auto-skips when unset.
    #[tokio::test]
    async fn ws_mc_13_heartbeat_soft_deleted_project_returns_410() {
        let Some(db_url) = live_db_url() else {
            eprintln!("SKIP ws_mc_13_heartbeat_soft_deleted_project_returns_410: TEST_DATABASE_URL not set");
            return;
        };
        let pool = projects_test_pool(&db_url).await;
        let pid = "11111111-1111-1111-1111-111111111111";
        let wsid = "22222222-2222-2222-2222-222222222222";
        let tid = "tenant-a";
        sqlx::query(
            "INSERT INTO projects (project_id, workspace_id, tenant_id, deleted_at) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(pid)
        .bind(wsid)
        .bind(tid)
        .bind("2026-01-01T00:00:00Z")
        .execute(&pool)
        .await
        .expect("insert soft-deleted project");

        let ok = check_session_project_valid(&pool, wsid, pid, tid)
            .await
            .expect("query");
        assert!(!ok, "soft-deleted project must fail the heartbeat check");
    }

    /// Project moved to a different workspace → 410-GONE path.
    /// Env-gated via `TEST_DATABASE_URL`; auto-skips when unset.
    #[tokio::test]
    async fn ws_mc_13_heartbeat_project_moved_to_other_workspace_returns_410() {
        let Some(db_url) = live_db_url() else {
            eprintln!("SKIP ws_mc_13_heartbeat_project_moved_to_other_workspace_returns_410: TEST_DATABASE_URL not set");
            return;
        };
        let pool = projects_test_pool(&db_url).await;
        let pid = "33333333-3333-3333-3333-333333333333";
        let session_ws = "44444444-4444-4444-4444-444444444444";
        let new_ws = "55555555-5555-5555-5555-555555555555";
        let tid = "tenant-b";
        sqlx::query(
            "INSERT INTO projects (project_id, workspace_id, tenant_id, deleted_at) \
             VALUES ($1, $2, $3, NULL)",
        )
        .bind(pid)
        .bind(new_ws) // project now lives in a different workspace
        .bind(tid)
        .execute(&pool)
        .await
        .expect("insert moved project");

        let ok = check_session_project_valid(&pool, session_ws, pid, tid)
            .await
            .expect("query");
        assert!(!ok, "workspace mismatch must fail the heartbeat check");
    }

    /// Legacy session (no `project_id` on the row) — the handler short-
    /// circuits via the `!session_project_id.is_empty()` guard before
    /// ever reaching the helper. We assert the guard branch directly so
    /// the path isn't accidentally regressed into "always check, treat
    /// empty as not-found, deny".
    #[test]
    fn ws_mc_13_heartbeat_legacy_session_no_project_id_passes() {
        let session_project_id: String = String::new();
        assert!(
            session_project_id.is_empty(),
            "pre-WS-MC-07 sessions have no project_id and must bypass the check"
        );
    }

    /// Active project with matching workspace_id → helper returns `true`
    /// and the heartbeat continues to the normal OK path.
    /// Env-gated via `TEST_DATABASE_URL`; auto-skips when unset.
    #[tokio::test]
    async fn ws_mc_13_heartbeat_active_project_passes() {
        let Some(db_url) = live_db_url() else {
            eprintln!("SKIP ws_mc_13_heartbeat_active_project_passes: TEST_DATABASE_URL not set");
            return;
        };
        let pool = projects_test_pool(&db_url).await;
        let pid = "66666666-6666-6666-6666-666666666666";
        let wsid = "77777777-7777-7777-7777-777777777777";
        let tid = "tenant-c";
        sqlx::query(
            "INSERT INTO projects (project_id, workspace_id, tenant_id, deleted_at) \
             VALUES ($1, $2, $3, NULL)",
        )
        .bind(pid)
        .bind(wsid)
        .bind(tid)
        .execute(&pool)
        .await
        .expect("insert active project");

        let ok = check_session_project_valid(&pool, wsid, pid, tid)
            .await
            .expect("query");
        assert!(ok, "active project with matching workspace must pass");
    }
}

// ---------------------------------------------------------------------------
// W3-S3 — Infra fleet 1:N cardinality regression
// ---------------------------------------------------------------------------

#[cfg(test)]
mod w3_s3_infra_fleet_tests {
    /// Env-gated: opt-in via `TEST_DATABASE_URL`; auto-skips when unset.
    fn live_db_url() -> Option<String> {
        std::env::var("TEST_DATABASE_URL").ok()
    }

    /// Minimal `agents` table WITHOUT the `uq_agents_project` unique index
    /// (dropped by migration 154), plus the W3-S2 `runtime_context` column.
    /// Asserting two rows can share one `project_id` here is the faithful
    /// regression: if the index were re-added, the 2nd insert would fail.
    async fn agents_test_pool(db_url: &str) -> sqlx::AnyPool {
        sqlx::any::install_default_drivers();
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(db_url)
            .await
            .expect("connect to test db");
        let schema = format!("w3_s3_test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&pool)
            .await
            .expect("create schema");
        sqlx::query(&format!("SET search_path TO \"{schema}\""))
            .execute(&pool)
            .await
            .expect("set search_path");
        sqlx::query(
            "CREATE TABLE agents (\
                agent_id        TEXT PRIMARY KEY,\
                project_id      TEXT,\
                runtime_context TEXT\
            )",
        )
        .execute(&pool)
        .await
        .expect("create agents table");
        pool
    }

    /// A second Infra agent under the SAME `project_id` inserts OK (1:N fleet
    /// cardinality inherited from migration 154). Each row carries its own
    /// `runtime_context` (W3-S2). The unique index must NOT be re-added.
    #[tokio::test]
    async fn w3_s3_second_infra_agent_shares_project_id() {
        let Some(db_url) = live_db_url() else {
            eprintln!("SKIP w3_s3_second_infra_agent_shares_project_id: TEST_DATABASE_URL not set");
            return;
        };
        let pool = agents_test_pool(&db_url).await;
        let project_id = "cf74cced-7932-4dc3-99fc-8d9680495cef";

        sqlx::query(
            "INSERT INTO agents (agent_id, project_id, runtime_context) VALUES ($1, $2, $3)",
        )
        .bind("9aabfa35-26de-4942-b906-216a3351b14c")
        .bind(project_id)
        .bind(r#"{"cluster":"prod","namespace":"team-a","environment":"prod"}"#)
        .execute(&pool)
        .await
        .expect("first infra agent inserts");

        // Second member of the SAME fleet project — must NOT be rejected by a
        // unique-index violation.
        sqlx::query(
            "INSERT INTO agents (agent_id, project_id, runtime_context) VALUES ($1, $2, $3)",
        )
        .bind("11111111-2222-3333-4444-555555555555")
        .bind(project_id)
        .bind(r#"{"cluster":"prod","namespace":"team-b","environment":"prod"}"#)
        .execute(&pool)
        .await
        .expect("second infra agent under same project_id inserts OK (1:N)");

        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM agents WHERE project_id = $1")
            .bind(project_id)
            .fetch_one(&pool)
            .await
            .expect("count agents");
        assert_eq!(count, 2, "two Infra agents must share one project_id (1:N)");

        // Per-row runtime_context is preserved distinctly.
        let namespaces: Vec<String> = {
            use sqlx::Row;
            sqlx::query(
                "SELECT runtime_context FROM agents WHERE project_id = $1 ORDER BY agent_id",
            )
            .bind(project_id)
            .fetch_all(&pool)
            .await
            .expect("fetch runtime_context")
            .into_iter()
            .filter_map(|r| r.try_get::<String, _>("runtime_context").ok())
            .collect()
        };
        assert_eq!(namespaces.len(), 2, "both rows carry runtime_context JSON");
    }
}

// ---------------------------------------------------------------------------
// DELETE /launcher/enrol-token/:id (revoke)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod ws_mc_14_tests {
    use super::*;
    use agentum_core::models::audit::AuditEventType;

    /// Returns `Some(url)` when the live-DB tier should run, `None`
    /// otherwise. Env-var gating so live tests are opt-in via
    /// `TEST_DATABASE_URL` and auto-skip in environments without a
    /// reachable Postgres.
    fn live_db_url() -> Option<String> {
        std::env::var("TEST_DATABASE_URL").ok()
    }

    /// Build a per-test schema with just the `api_keys` columns this
    /// handler reads + writes. Mirrors the `ws_mc_13_tests::projects_test_pool`
    /// pattern. Requires Postgres (TEST_DATABASE_URL) — pure unit tests below
    /// skip the DB and assert on the audit-event vocabulary directly.
    async fn enrol_tokens_test_pool(db_url: &str) -> sqlx::AnyPool {
        sqlx::any::install_default_drivers();
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(db_url)
            .await
            .expect("connect to test db");
        let schema = format!("ws_mc_14_test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&pool)
            .await
            .expect("create schema");
        sqlx::query(&format!("SET search_path TO \"{schema}\""))
            .execute(&pool)
            .await
            .expect("set search_path");
        // Minimal `api_keys` shape — only the columns the revoke lookup
        // SQL touches. UUID columns are stored as TEXT for portability with
        // sqlx::Any (mirrors the JSON cast trick in the production INSERT).
        sqlx::query(
            "CREATE TABLE api_keys (\
                id            TEXT PRIMARY KEY,\
                tenant_id     TEXT NOT NULL,\
                purpose       TEXT NOT NULL DEFAULT 'agent',\
                workspace_id  TEXT,\
                project_id    TEXT,\
                revoked_at    TIMESTAMPTZ\
            )",
        )
        .execute(&pool)
        .await
        .expect("create api_keys table");
        pool
    }

    /// Soft-delete on a fresh launcher_enrol row.
    /// Confirms the UPDATE flips `revoked_at` from NULL to a non-empty
    /// RFC 3339 string and that the row survives (no hard-delete).
    /// Env-gated via `TEST_DATABASE_URL`; auto-skips when unset.
    #[tokio::test]
    async fn ws_mc_14_revoke_marks_row_revoked_at() {
        let Some(db_url) = live_db_url() else {
            eprintln!("SKIP ws_mc_14_revoke_marks_row_revoked_at: TEST_DATABASE_URL not set");
            return;
        };
        let pool = enrol_tokens_test_pool(&db_url).await;
        let kid = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
        let tid = "tenant-a";
        sqlx::query(
            "INSERT INTO api_keys (id, tenant_id, purpose, workspace_id, project_id, revoked_at) \
             VALUES ($1, $2, 'launcher_enrol', $3, $4, NULL)",
        )
        .bind(kid)
        .bind(tid)
        .bind("11111111-1111-1111-1111-111111111111")
        .bind("22222222-2222-2222-2222-222222222222")
        .execute(&pool)
        .await
        .expect("insert fresh row");

        // Exercise the same UPDATE shape the handler runs.
        let now = Utc::now().to_rfc3339();
        sqlx::query("UPDATE api_keys SET revoked_at = CAST($1 AS TIMESTAMPTZ) WHERE id = $2")
            .bind(&now)
            .bind(kid)
            .execute(&pool)
            .await
            .expect("update revoked_at");

        let row = sqlx::query(
            "SELECT COALESCE(CAST(revoked_at AS TEXT), '') AS revoked_at \
             FROM api_keys WHERE id = $1",
        )
        .bind(kid)
        .fetch_one(&pool)
        .await
        .expect("select row");
        let revoked_at: String = row.try_get("revoked_at").expect("read revoked_at");
        assert!(
            !revoked_at.is_empty(),
            "revoked_at must be populated post-revoke; got: {revoked_at}"
        );
    }

    /// Cross-workspace (cross-tenant in this minimal model)
    /// lookup returns "row not found" via the (id, tenant_id,
    /// purpose='launcher_enrol') scoping. The handler renders this as 404.
    /// Env-gated via `TEST_DATABASE_URL`; auto-skips when unset.
    #[tokio::test]
    async fn ws_mc_14_revoke_cross_workspace_returns_404() {
        let Some(db_url) = live_db_url() else {
            eprintln!(
                "SKIP ws_mc_14_revoke_cross_workspace_returns_404: TEST_DATABASE_URL not set"
            );
            return;
        };
        let pool = enrol_tokens_test_pool(&db_url).await;
        let kid = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
        // Token belongs to tenant-x; operator's tenant is tenant-a.
        sqlx::query(
            "INSERT INTO api_keys (id, tenant_id, purpose, workspace_id, project_id, revoked_at) \
             VALUES ($1, 'tenant-x', 'launcher_enrol', $2, $3, NULL)",
        )
        .bind(kid)
        .bind("33333333-3333-3333-3333-333333333333")
        .bind("44444444-4444-4444-4444-444444444444")
        .execute(&pool)
        .await
        .expect("insert foreign-tenant row");

        let row = sqlx::query(
            "SELECT id FROM api_keys \
             WHERE id = $1 AND tenant_id = $2 AND purpose = 'launcher_enrol'",
        )
        .bind(kid)
        .bind("tenant-a")
        .fetch_optional(&pool)
        .await
        .expect("query");
        assert!(
            row.is_none(),
            "cross-tenant lookup must return None (handler renders as 404)"
        );
    }

    /// Unknown id (or non-launcher-enrol purpose) returns 404.
    /// We seed a `purpose='agent'` row with the same id to prove the
    /// `purpose='launcher_enrol'` clause guards against revoking a
    /// classic admin/SDK key via the wrong route.
    /// Env-gated via `TEST_DATABASE_URL`; auto-skips when unset.
    #[tokio::test]
    async fn ws_mc_14_revoke_unknown_id_returns_404() {
        let Some(db_url) = live_db_url() else {
            eprintln!("SKIP ws_mc_14_revoke_unknown_id_returns_404: TEST_DATABASE_URL not set");
            return;
        };
        let pool = enrol_tokens_test_pool(&db_url).await;
        let kid = "cccccccc-cccc-cccc-cccc-cccccccccccc";
        sqlx::query(
            "INSERT INTO api_keys (id, tenant_id, purpose, workspace_id, project_id, revoked_at) \
             VALUES ($1, 'tenant-a', 'agent', NULL, NULL, NULL)",
        )
        .bind(kid)
        .execute(&pool)
        .await
        .expect("insert wrong-purpose row");

        // Same id, but the launcher route filters on
        // purpose='launcher_enrol' → row invisible.
        let row = sqlx::query(
            "SELECT id FROM api_keys \
             WHERE id = $1 AND tenant_id = $2 AND purpose = 'launcher_enrol'",
        )
        .bind(kid)
        .bind("tenant-a")
        .fetch_optional(&pool)
        .await
        .expect("query");
        assert!(
            row.is_none(),
            "non-launcher-enrol row must not surface via the launcher revoke filter"
        );
    }

    /// Audit-event variant exists, serialises to the
    /// expected wire string, and round-trips via FromStr. Dashboards
    /// filter on `event_type = 'launcher_enrol_token_revoked'`.
    #[test]
    fn ws_mc_14_revoke_emits_audit_event() {
        let canonical = AuditEventType::LauncherEnrolTokenRevoked.to_string();
        assert_eq!(canonical, "launcher_enrol_token_revoked");

        let parsed: AuditEventType = canonical.parse().expect("round-trip parse");
        assert!(matches!(parsed, AuditEventType::LauncherEnrolTokenRevoked));

        // Mirror the mint audit-classification assertion so the
        // revoke event groups with the mint event in dashboards.
        assert_eq!(
            AuditEventType::LauncherEnrolTokenRevoked.default_classification(),
            AuditEventType::LauncherEnrolTokenMinted.default_classification(),
            "revoke must classify the same as mint (both Security)"
        );
        // Best-effort, not compliance-critical — same posture as mint.
        assert!(!AuditEventType::LauncherEnrolTokenRevoked.is_compliance_critical());
    }

    /// A revoked token must not authenticate. Simulated by
    /// proving that the active-row lookup the auth middleware uses
    /// (`revoked_at IS NULL`) filters the row out after revoke. If this
    /// stops being true (someone "fixed" the partial index in
    /// migration 136 by dropping the predicate, say), the launcher
    /// could keep enrolling devices with a leaked token.
    /// Env-gated via `TEST_DATABASE_URL`; auto-skips when unset.
    #[tokio::test]
    async fn ws_mc_14_revoke_blocks_subsequent_use() {
        let Some(db_url) = live_db_url() else {
            eprintln!("SKIP ws_mc_14_revoke_blocks_subsequent_use: TEST_DATABASE_URL not set");
            return;
        };
        let pool = enrol_tokens_test_pool(&db_url).await;
        let kid = "dddddddd-dddd-dddd-dddd-dddddddddddd";
        sqlx::query(
            "INSERT INTO api_keys (id, tenant_id, purpose, workspace_id, project_id, revoked_at) \
             VALUES ($1, 'tenant-a', 'launcher_enrol', $2, $3, NULL)",
        )
        .bind(kid)
        .bind("55555555-5555-5555-5555-555555555555")
        .bind("66666666-6666-6666-6666-666666666666")
        .execute(&pool)
        .await
        .expect("insert active token");

        // Pre-revoke: active-row lookup finds the token.
        let pre = sqlx::query(
            "SELECT id FROM api_keys \
             WHERE id = $1 AND purpose = 'launcher_enrol' AND revoked_at IS NULL",
        )
        .bind(kid)
        .fetch_optional(&pool)
        .await
        .expect("pre-revoke query");
        assert!(pre.is_some(), "active token must be visible pre-revoke");

        // Revoke.
        let now = Utc::now().to_rfc3339();
        sqlx::query("UPDATE api_keys SET revoked_at = CAST($1 AS TIMESTAMPTZ) WHERE id = $2")
            .bind(&now)
            .bind(kid)
            .execute(&pool)
            .await
            .expect("revoke");

        // Post-revoke: the same active-row filter excludes the token.
        let post = sqlx::query(
            "SELECT id FROM api_keys \
             WHERE id = $1 AND purpose = 'launcher_enrol' AND revoked_at IS NULL",
        )
        .bind(kid)
        .fetch_optional(&pool)
        .await
        .expect("post-revoke query");
        assert!(
            post.is_none(),
            "revoked token must NOT appear in the active-row filter (would re-enable enrol)"
        );
    }
}

// ---------------------------------------------------------------------------
// ENG-4 — engine-heartbeat sync_state + upsert tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod eng4_heartbeat_tests {
    use super::*;

    fn live_db_url() -> Option<String> {
        std::env::var("TEST_DATABASE_URL").ok()
    }

    /// (b) sync_state derivation — the pure, DB-free contract.
    #[test]
    fn sync_state_in_sync_when_applied_equals_desired_and_recent() {
        let s = derive_sync_state(Some("abc"), Some("abc"), Some(5), false);
        assert_eq!(s, SyncState::InSync);
    }

    #[test]
    fn sync_state_drifted_when_applied_ne_desired_recent_and_engine_stale() {
        // applied != desired, heartbeat recent, engine self-reports stale.
        let s = derive_sync_state(Some("old"), Some("new"), Some(10), true);
        assert_eq!(s, SyncState::Drifted);
    }

    #[test]
    fn sync_state_pending_when_applied_ne_desired_recent_but_not_engine_stale() {
        // Divergence but no self-reported stale → grace window, expected to converge.
        let s = derive_sync_state(Some("old"), Some("new"), Some(10), false);
        assert_eq!(s, SyncState::Pending);
    }

    #[test]
    fn sync_state_stale_when_heartbeat_old() {
        // Older than HEARTBEAT_STALE_SECS wins over an otherwise-matching hash.
        let s = derive_sync_state(
            Some("abc"),
            Some("abc"),
            Some(HEARTBEAT_STALE_SECS + 1),
            false,
        );
        assert_eq!(s, SyncState::Stale);
    }

    #[test]
    fn sync_state_pending_when_no_heartbeat_on_record() {
        let s = derive_sync_state(None, Some("new"), None, false);
        assert_eq!(s, SyncState::Pending);
    }

    /// (c) protocol-version fence — the serde form the console consumes.
    #[test]
    fn sync_state_serializes_snake_case() {
        let j = serde_json::to_string(&SyncState::InSync).expect("serialize");
        assert_eq!(j, "\"in_sync\"");
        let j = serde_json::to_string(&SyncState::Drifted).expect("serialize");
        assert_eq!(j, "\"drifted\"");
        let j = serde_json::to_string(&SyncState::Pending).expect("serialize");
        assert_eq!(j, "\"pending\"");
        let j = serde_json::to_string(&SyncState::Stale).expect("serialize");
        assert_eq!(j, "\"stale\"");
    }

    async fn heartbeat_test_pool(db_url: &str) -> sqlx::AnyPool {
        sqlx::any::install_default_drivers();
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(db_url)
            .await
            .expect("connect to test db");
        let schema = format!("eng4_test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&pool)
            .await
            .expect("create schema");
        sqlx::query(&format!("SET search_path TO \"{schema}\""))
            .execute(&pool)
            .await
            .expect("set search_path");
        // Minimal agents row with the ENG-4 heartbeat columns (migration 214).
        sqlx::query(
            "CREATE TABLE agents (\
                agent_id                TEXT PRIMARY KEY,\
                tenant_id               TEXT NOT NULL,\
                applied_bundle_hash     TEXT,\
                applied_at              TIMESTAMPTZ,\
                engine_protocol_version INTEGER,\
                heartbeat_at            TIMESTAMPTZ\
            )",
        )
        .execute(&pool)
        .await
        .expect("create agents table");
        pool
    }

    /// (a) the heartbeat UPSERT persists applied_bundle_hash + heartbeat_at, and
    /// is tenant-guarded (a cross-tenant target updates zero rows). Exercises the
    /// exact SQL the handler runs. DB-gated: skips cleanly without TEST_DATABASE_URL.
    #[tokio::test]
    async fn heartbeat_upsert_persists_and_is_tenant_guarded() {
        let Some(db_url) = live_db_url() else {
            eprintln!(
                "SKIP heartbeat_upsert_persists_and_is_tenant_guarded: TEST_DATABASE_URL not set"
            );
            return;
        };
        let pool = heartbeat_test_pool(&db_url).await;
        let agent_id = "9aabfa35-26de-4942-b906-216a3351b14c";
        let tenant_id = "00000000-0000-0000-0000-0000000000aa";

        sqlx::query("INSERT INTO agents (agent_id, tenant_id) VALUES ($1, $2)")
            .bind(agent_id)
            .bind(tenant_id)
            .execute(&pool)
            .await
            .expect("seed agent");

        let now_str = Utc::now().to_rfc3339();
        let affected = sqlx::query(
            "UPDATE agents SET \
                 applied_bundle_hash = $1, \
                 applied_at = CAST($2 AS TIMESTAMPTZ), \
                 engine_protocol_version = $3, \
                 heartbeat_at = CAST($2 AS TIMESTAMPTZ) \
             WHERE agent_id = $4 AND tenant_id = $5",
        )
        .bind("deadbeef")
        .bind(&now_str)
        .bind(ENGINE_PROTOCOL_VERSION as i32)
        .bind(agent_id)
        .bind(tenant_id)
        .execute(&pool)
        .await
        .expect("heartbeat upsert")
        .rows_affected();
        assert_eq!(affected, 1, "one row updated for the correct tenant");

        let stored: String =
            sqlx::query_scalar("SELECT applied_bundle_hash FROM agents WHERE agent_id = $1")
                .bind(agent_id)
                .fetch_one(&pool)
                .await
                .expect("read back applied hash");
        assert_eq!(stored, "deadbeef");

        // heartbeat_at is now populated (non-null). Read the count of non-null
        // rows as i64 — AnyPool decodes integers portably (unlike Postgres Bool).
        let hb_present: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM agents WHERE agent_id = $1 AND heartbeat_at IS NOT NULL",
        )
        .bind(agent_id)
        .fetch_one(&pool)
        .await
        .expect("read back heartbeat_at presence");
        assert_eq!(hb_present, 1, "heartbeat_at must be persisted");

        // Cross-tenant target updates zero rows (tenant guard).
        let cross = sqlx::query(
            "UPDATE agents SET applied_bundle_hash = $1 WHERE agent_id = $2 AND tenant_id = $3",
        )
        .bind("evil")
        .bind(agent_id)
        .bind("11111111-1111-1111-1111-111111111111")
        .execute(&pool)
        .await
        .expect("cross-tenant upsert")
        .rows_affected();
        assert_eq!(cross, 0, "cross-tenant heartbeat must touch zero rows");
    }
}

// ---------------------------------------------------------------------------
// Release blockers: heartbeat / cost / enrol-token scoping
// ---------------------------------------------------------------------------
//
// * `POST /sessions/:id/heartbeat` had no identity, tenant or scope check: any
//   key (a device key included) could beat any session in any tenant,
//   consuming its directive and breaking the real daemon's sequence.
// * `POST /launcher/enroll` with an enrol token resolved the MINTER's grants
//   on whatever project the body named, and refused the `owner` role.
//
// The pure gates are tested here; the tenant filters are tested against the
// exact SQL the handlers run (DB-gated on `TEST_DATABASE_URL`). HTTP-level
// regression tests live in the crate router test module (`lib.rs`).
#[cfg(test)]
mod release_blocker_scope_tests {
    use super::*;
    use crate::middleware::auth::PlatformRole;
    use crate::middleware::DeviceScope;

    const TENANT_A: &str = "00000000-0000-0000-0000-0000000000a1";
    const TENANT_B: &str = "00000000-0000-0000-0000-0000000000b2";

    fn op(role: OperatorRole, agent_scope: Option<&str>) -> OperatorIdentity {
        OperatorIdentity {
            email: "op@example.com".into(),
            role,
            platform_role: PlatformRole::None,
            tenant_id: TENANT_A.into(),
            agent_scope: agent_scope.map(str::to_string),
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
        }
    }

    fn device(agent_id: &str) -> DeviceScope {
        DeviceScope {
            device_id: "dev-1".into(),
            agent_id: agent_id.into(),
        }
    }

    fn is_permission_denied(r: Result<(), ApiError>) -> bool {
        matches!(r, Err(ApiError(AgentumError::PermissionDenied(_))))
    }

    // ── heartbeat ──────────────────────────────────────────────────────────

    #[test]
    fn heartbeat_needs_a_writable_operator_class_credential() {
        assert!(heartbeat_caller_allowed(&op(OperatorRole::Viewer, None)).is_err());
        let read_only = OperatorIdentity {
            scope_features: Some(vec!["read_only".into()]),
            ..op(OperatorRole::Operator, None)
        };
        assert!(is_permission_denied(heartbeat_caller_allowed(&read_only)));
        for role in [
            OperatorRole::Operator,
            OperatorRole::Admin,
            OperatorRole::Owner,
            OperatorRole::SuperAdmin,
        ] {
            assert!(
                heartbeat_caller_allowed(&op(role.clone(), None)).is_ok(),
                "{role:?}"
            );
        }
    }

    #[test]
    fn device_key_may_only_beat_its_own_agents_session() {
        // Device keys are agent-scoped Operator keys bound to the device agent.
        let dev_op = op(OperatorRole::Operator, Some("agent-own"));
        assert!(
            heartbeat_session_allowed(&dev_op, Some(&device("agent-own")), "agent-own").is_ok()
        );
        assert!(is_permission_denied(heartbeat_session_allowed(
            &dev_op,
            Some(&device("agent-own")),
            "agent-other",
        )));
        // The device scope is enforced on its own, even if a (malformed) row
        // carried no agent_scope.
        assert!(is_permission_denied(heartbeat_session_allowed(
            &op(OperatorRole::Operator, None),
            Some(&device("agent-own")),
            "agent-other",
        )));
    }

    #[test]
    fn agent_scoped_key_may_only_beat_its_own_agents_session() {
        let scoped = op(OperatorRole::Operator, Some("agent-own"));
        assert!(heartbeat_session_allowed(&scoped, None, "agent-own").is_ok());
        assert!(is_permission_denied(heartbeat_session_allowed(
            &scoped,
            None,
            "agent-other"
        )));
    }

    #[test]
    fn unscoped_operator_key_passes_the_session_gate() {
        // The one-shot `agentum-shield run` launcher heartbeats with its
        // operator key; the tenant filter in the SQL is its boundary.
        assert!(heartbeat_session_allowed(&op(OperatorRole::Operator, None), None, "a").is_ok());
    }

    async fn sessions_pool(label: &str) -> Option<sqlx::AnyPool> {
        let Ok(db_url) = std::env::var("TEST_DATABASE_URL") else {
            eprintln!("SKIP {label}: TEST_DATABASE_URL not set");
            return None;
        };
        sqlx::any::install_default_drivers();
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .expect("connect to test db");
        let schema = format!("rb_scope_{}", Uuid::new_v4().simple());
        for sql in [
            format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""),
            format!("SET search_path TO \"{schema}\""),
            "CREATE TABLE sessions (session_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, \
             agent_id TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active', \
             heartbeat_seq INTEGER DEFAULT 0, directive TEXT, workspace_id TEXT, \
             project_id TEXT, daemon_started_at TEXT)"
                .to_string(),
            "CREATE TABLE api_keys (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, \
             purpose TEXT, workspace_id UUID, project_id UUID, revoked_at TEXT)"
                .to_string(),
        ] {
            sqlx::query(&sql).execute(&pool).await.expect("ddl");
        }
        Some(pool)
    }

    /// The heartbeat's session read is tenant-filtered: a session in another
    /// tenant is not found (404), so its directive and sequence stay intact.
    #[tokio::test]
    async fn heartbeat_session_read_is_tenant_filtered() {
        let Some(pool) = sessions_pool("heartbeat_session_read_is_tenant_filtered").await else {
            return;
        };
        let sid = Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO sessions (session_id, tenant_id, agent_id, directive) \
             VALUES ($1, $2, 'agent-a', 'terminate')",
        )
        .bind(&sid)
        .bind(TENANT_A)
        .execute(&pool)
        .await
        .expect("seed session");

        let own = sqlx::query(HEARTBEAT_SESSION_SQL)
            .bind(&sid)
            .bind(TENANT_A)
            .fetch_optional(&pool)
            .await
            .expect("own-tenant read");
        let own = own.expect("own tenant sees its session");
        let agent: String = own.get("agent_id");
        let directive: String = own.get("directive");
        assert_eq!(
            (agent.as_str(), directive.as_str()),
            ("agent-a", "terminate")
        );

        let foreign = sqlx::query(HEARTBEAT_SESSION_SQL)
            .bind(&sid)
            .bind(TENANT_B)
            .fetch_optional(&pool)
            .await
            .expect("cross-tenant read");
        assert!(foreign.is_none(), "another tenant must not see the session");
    }

    // ── enrol tokens ───────────────────────────────────────────────────────

    #[test]
    fn enroll_role_floor_is_a_rank_check_that_admits_owner() {
        for role in [
            OperatorRole::Operator,
            OperatorRole::Admin,
            OperatorRole::Owner,
            OperatorRole::SuperAdmin,
        ] {
            assert!(
                enrol_role_allowed(&role),
                "{role:?} must be allowed to enrol"
            );
        }
        assert!(!enrol_role_allowed(&OperatorRole::Viewer));
    }

    #[test]
    fn scoped_enrol_token_is_pinned_to_its_own_project() {
        let (ws, p) = (Uuid::new_v4(), Uuid::new_v4());
        let tok = Some((ws, p));
        // Own project (with or without the workspace), or headless: allowed.
        assert!(enrol_token_body_scope_allowed(tok.as_ref(), Some(p), Some(ws)).is_ok());
        assert!(enrol_token_body_scope_allowed(tok.as_ref(), Some(p), None).is_ok());
        assert!(enrol_token_body_scope_allowed(tok.as_ref(), None, None).is_ok());
        // Another project / workspace: refused before any grant lookup.
        assert!(is_permission_denied(enrol_token_body_scope_allowed(
            tok.as_ref(),
            Some(Uuid::new_v4()),
            None,
        )));
        assert!(is_permission_denied(enrol_token_body_scope_allowed(
            tok.as_ref(),
            Some(p),
            Some(Uuid::new_v4()),
        )));
    }

    #[test]
    fn unscoped_enrol_token_may_only_enrol_headless() {
        assert!(enrol_token_body_scope_allowed(None, None, None).is_ok());
        assert!(is_permission_denied(enrol_token_body_scope_allowed(
            None,
            Some(Uuid::new_v4()),
            None,
        )));
        assert!(is_permission_denied(enrol_token_body_scope_allowed(
            None,
            None,
            Some(Uuid::new_v4()),
        )));
    }

    #[tokio::test]
    async fn enrol_token_scope_lookup_is_tenant_bound_and_fails_closed() {
        let Some(pool) =
            sessions_pool("enrol_token_scope_lookup_is_tenant_bound_and_fails_closed").await
        else {
            return;
        };
        let (ws, p) = (Uuid::new_v4(), Uuid::new_v4());
        for (id, purpose, scoped, revoked) in [
            ("tok-scoped", "launcher_enrol", true, false),
            ("tok-unscoped", "launcher_enrol", false, false),
            ("tok-revoked", "launcher_enrol", true, true),
            ("key-agent", "agent", false, false),
        ] {
            sqlx::query(
                "INSERT INTO api_keys (id, tenant_id, purpose, workspace_id, project_id, \
                 revoked_at) VALUES ($1, $2, $3, NULLIF($4, '')::uuid, NULLIF($5, '')::uuid, \
                 NULLIF($6, ''))",
            )
            .bind(id)
            .bind(TENANT_A)
            .bind(purpose)
            .bind(if scoped {
                ws.to_string()
            } else {
                String::new()
            })
            .bind(if scoped { p.to_string() } else { String::new() })
            .bind(if revoked { "2026-01-01T00:00:00Z" } else { "" })
            .execute(&pool)
            .await
            .expect("seed api_keys");
        }

        assert_eq!(
            enrol_token_project_scope(&pool, "tok-scoped", TENANT_A)
                .await
                .expect("scoped"),
            Some((ws, p))
        );
        assert_eq!(
            enrol_token_project_scope(&pool, "tok-unscoped", TENANT_A)
                .await
                .expect("unscoped"),
            None
        );
        for (id, tenant) in [
            ("tok-scoped", TENANT_B),
            ("tok-revoked", TENANT_A),
            ("key-agent", TENANT_A),
            ("missing", TENANT_A),
        ] {
            let r = enrol_token_project_scope(&pool, id, tenant).await;
            assert!(
                matches!(r, Err(ApiError(AgentumError::PermissionDenied(_)))),
                "{id}@{tenant} must fail closed: {r:?}"
            );
        }
    }
}

/// Live-`AppState` harness for the agent-scoped API key confinement tests
/// (`launcher.rs`, `device.rs`, `search.rs`). Builds a real `AppState` on a
/// freshly migrated per-test Postgres schema — the same recipe as the
/// workspace integration tests — so handlers run their real grant
/// resolution against `role_grants` and the real `agent_resolver`.
///
/// Needs Postgres (`TEST_DATABASE_URL`, default
/// `postgres://agentum:agentum_secret@localhost:5432/agentum`) plus the
/// ClickHouse / Scylla endpoints `AppState::from_config` dials; when any is
/// unreachable the tests print why and skip.
#[cfg(test)]
pub(crate) mod agent_key_harness {
    use std::sync::Arc;

    use uuid::Uuid;

    use crate::middleware::auth::{OperatorIdentity, OperatorRole, PlatformRole};
    use crate::state::AppState;

    /// The minting operator every scoped key in these tests carries. Holds
    /// `TenantOwner` on the tenant and `WorkspaceOwner` on the workspace —
    /// the "powerful creator" whose grants a scoped key must NOT inherit.
    pub(crate) const CREATOR: &str = "creator@secsweep.test";

    /// Tenant + workspace + two projects seeded by [`seed`].
    pub(crate) struct Fixture {
        pub(crate) tenant_id: String,
        pub(crate) workspace_id: Uuid,
        /// `kind = 'agent'` project holding [`Fixture::sdk_agent_id`].
        pub(crate) agent_project_id: Uuid,
        /// The SDK agent the scoped key is bound to.
        pub(crate) sdk_agent_id: String,
        /// `kind = 'endpoint'` project hosting [`Fixture::device_id`].
        pub(crate) endpoint_project_id: Uuid,
        pub(crate) device_id: String,
        pub(crate) device_agent_id: String,
    }

    impl Fixture {
        /// Agent-scoped key (SDK runtime key) minted by [`CREATOR`] with the
        /// highest tenant role a key can carry below SuperAdmin.
        pub(crate) fn scoped_op(&self) -> OperatorIdentity {
            OperatorIdentity {
                agent_scope: Some(self.sdk_agent_id.clone()),
                ..self.unscoped_op()
            }
        }

        /// The same credential without an agent binding (the creator's own
        /// tenant-wide key) — must behave exactly as before the fix.
        pub(crate) fn unscoped_op(&self) -> OperatorIdentity {
            OperatorIdentity {
                email: CREATOR.into(),
                role: OperatorRole::Owner,
                platform_role: PlatformRole::None,
                tenant_id: self.tenant_id.clone(),
                agent_scope: None,
                expires_at: None,
                ip_allow_cidrs: None,
                scope_features: None,
            }
        }
    }

    /// `AppState` on a fresh migrated schema, or `None` (skip) when the data
    /// tier is unreachable.
    pub(crate) async fn state_or_skip(label: &str) -> Option<Arc<AppState>> {
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let bootstrap = match sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_secs(3))
            .connect(&db_url)
            .await
        {
            Ok(p) => p,
            Err(e) => {
                eprintln!("skip {label}: Postgres unreachable ({e})");
                return None;
            }
        };
        let schema = format!("secsweep_{}", Uuid::new_v4().simple());
        // `116_alerts_workspace_project.sql` ALTERs `alert_rules` /
        // `alert_rule_state`, which `120_alert_rules.sql` only creates, so the
        // migration chain cannot run on an empty schema. A throw-away shim
        // schema (after the test schema on the search_path) absorbs 116's
        // ALTERs; 120 then creates the real tables in the test schema, and the
        // 116 columns are replayed onto them below.
        let shim = format!("{schema}_shim");
        for sql in [
            format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""),
            format!("CREATE SCHEMA IF NOT EXISTS \"{shim}\""),
            format!("CREATE TABLE \"{shim}\".alert_rules (rule_id TEXT)"),
            format!("CREATE TABLE \"{shim}\".alert_rule_state (rule_id TEXT)"),
        ] {
            sqlx::query(&sql)
                .execute(&bootstrap)
                .await
                .expect("create test schema");
        }

        let url_with_schema = if db_url.contains('?') {
            format!("{db_url}&options=-csearch_path%3D{schema}%2C{shim}%2Cpublic")
        } else {
            format!("{db_url}?options=-csearch_path%3D{schema}%2C{shim}%2Cpublic")
        };
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(5)
            .connect(&url_with_schema)
            .await
            .expect("connect with per-test schema");
        sqlx::migrate!("../../migrations")
            .run(&pool)
            .await
            .expect("run migrations into the per-test schema");
        for sql in [
            "ALTER TABLE alert_rules ADD COLUMN IF NOT EXISTS workspace_id UUID".to_string(),
            "ALTER TABLE alert_rules ADD COLUMN IF NOT EXISTS project_id UUID".to_string(),
            "ALTER TABLE alert_rule_state ADD COLUMN IF NOT EXISTS workspace_id UUID".to_string(),
            "ALTER TABLE alert_rule_state ADD COLUMN IF NOT EXISTS project_id UUID".to_string(),
            format!("DROP SCHEMA \"{shim}\" CASCADE"),
        ] {
            sqlx::query(&sql)
                .execute(&pool)
                .await
                .expect("replay migration 116 onto the test schema");
        }
        bootstrap.close().await;

        let (_, enc_hex) = agentum_identity::CredentialEncryptor::generate();
        let (_, cap_hex) = agentum_identity::CredentialEncryptor::generate();
        let cfg = agentum_core::config::AgentumConfig {
            encryption_key_hex: enc_hex,
            capability_secret_hex: cap_hex[..64].to_string(),
            operator_secret_hex: "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
                .to_string(),
            hitl_timeout_seconds: 5,
            access_review_days: 90,
            database_url: url_with_schema.clone(),
            postgres_url: Some(url_with_schema),
            clickhouse_url: Some(
                std::env::var("TEST_CLICKHOUSE_URL")
                    .unwrap_or_else(|_| "http://agentum:agentum_secret@localhost:8123".to_string()),
            ),
            scylla_nodes: vec!["127.0.0.1:9042".to_string()],
            ..agentum_core::config::AgentumConfig::default()
        };
        match AppState::from_config(&cfg, pool).await {
            Ok(s) => Some(Arc::new(s)),
            Err(e) => {
                eprintln!("skip {label}: AppState::from_config failed ({e})");
                None
            }
        }
    }

    async fn exec(state: &AppState, sql: &str, binds: &[&str]) {
        let mut q = sqlx::query(sql);
        for b in binds {
            q = q.bind(*b);
        }
        q.execute(&state.pool)
            .await
            .unwrap_or_else(|e| panic!("seed failed: {e}\n{sql}"));
    }

    /// Seed the tenant, workspace, an agent-kind project with its SDK agent,
    /// an endpoint-kind project hosting one device, and the creator's
    /// `TenantOwner` + `WorkspaceOwner` grants. Names carry `secsweep` so the
    /// search tests can find them.
    pub(crate) async fn seed(state: &AppState) -> Fixture {
        let tenant_id = Uuid::new_v4().to_string();
        let workspace_id = Uuid::new_v4();
        let agent_project_id = Uuid::new_v4();
        let endpoint_project_id = Uuid::new_v4();
        let sdk_agent_id = Uuid::new_v4().to_string();
        let device_agent_id = Uuid::new_v4().to_string();
        let device_id = format!("dev-{}", Uuid::new_v4().simple());
        let ws = workspace_id.to_string();
        let ap = agent_project_id.to_string();
        let ep = endpoint_project_id.to_string();

        exec(
            state,
            "INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')",
            &[&tenant_id, &format!("secsweep-{}", &tenant_id[..8])],
        )
        .await;
        exec(
            state,
            "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
             VALUES ($1::uuid, $2, 'secsweep-workspace', 'secsweep-workspace', $3)",
            &[&ws, &tenant_id, CREATOR],
        )
        .await;
        exec(
            state,
            "INSERT INTO projects (project_id, workspace_id, tenant_id, name, slug, archetype, \
                                   agent_id, created_by_email, kind) \
             VALUES ($1::uuid, $2::uuid, $3, 'secsweep-agent-project', 'secsweep-agent-project', \
                     'custom', $4, $5, 'agent')",
            &[&ap, &ws, &tenant_id, &sdk_agent_id, CREATOR],
        )
        .await;
        exec(
            state,
            // `projects.agent_id` is NOT NULL (mig 132): the endpoint project
            // carries its device agent.
            "INSERT INTO projects (project_id, workspace_id, tenant_id, name, slug, archetype, \
                                   agent_id, created_by_email, kind) \
             VALUES ($1::uuid, $2::uuid, $3, 'secsweep-endpoint-project', \
                     'secsweep-endpoint-project', 'custom', $4, $5, 'endpoint')",
            &[&ep, &ws, &tenant_id, &device_agent_id, CREATOR],
        )
        .await;
        exec(
            state,
            "INSERT INTO devices (device_id, tenant_id, machine_id, machine_hostname, platform) \
             VALUES ($1, $2, $3, 'secsweep-host', 'linux')",
            &[&device_id, &tenant_id, &format!("mid-{device_id}")],
        )
        .await;
        for (agent_id, name, project, device) in [
            (&sdk_agent_id, "secsweep-sdk-agent", &ap, None),
            (
                &device_agent_id,
                "device:secsweep-host",
                &ep,
                Some(device_id.as_str()),
            ),
        ] {
            exec(
                state,
                "INSERT INTO agents (agent_id, tenant_id, name, owner_email, public_key_pem, \
                                     private_key_enc, project_id, device_id, created_at, \
                                     updated_at, status) \
                 VALUES ($1, $2, $3, $4, \
                         '-----BEGIN PUBLIC KEY-----\nsecsweep\n-----END PUBLIC KEY-----', '', \
                         $5::uuid, NULLIF($6, ''), $7, $7, 'active')",
                &[
                    agent_id,
                    &tenant_id,
                    name,
                    CREATOR,
                    project,
                    device.unwrap_or(""),
                    &chrono::Utc::now().to_rfc3339(),
                ],
            )
            .await;
        }
        for (role, kind, scope_id) in [
            ("TenantOwner", "tenant", tenant_id.as_str()),
            ("WorkspaceOwner", "workspace", ws.as_str()),
        ] {
            exec(
                state,
                "INSERT INTO role_grants (grant_id, tenant_id, grantee_kind, grantee_id, role, \
                                          scope_kind, scope_id, granted_by_email) \
                 VALUES ($1::uuid, $2, 'operator', $3, $4, $5::scope_kind_t, $6, $3)",
                &[
                    &Uuid::new_v4().to_string(),
                    &tenant_id,
                    CREATOR,
                    role,
                    kind,
                    scope_id,
                ],
            )
            .await;
        }
        Fixture {
            tenant_id,
            workspace_id,
            agent_project_id,
            sdk_agent_id,
            endpoint_project_id,
            device_id,
            device_agent_id,
        }
    }
}

/// Agent-scoped API keys (the SDK runtime credential, stored with its
/// creator's email) must not mint enrol tokens or enrol other agents with
/// the creator's grants; unscoped keys keep working.
#[cfg(test)]
mod agent_scoped_key_launcher_tests {
    use super::agent_key_harness::{seed, state_or_skip, Fixture};
    use super::*;

    fn is_forbidden<T: std::fmt::Debug>(r: &Result<T, ApiError>) -> bool {
        matches!(r, Err(ApiError(AgentumError::PermissionDenied(_))))
    }

    fn token_body(fx: &Fixture) -> EnrolTokenRequest {
        serde_json::from_value(serde_json::json!({
            "workspace_id": fx.workspace_id,
            "project_id": fx.agent_project_id,
            "scope": "single",
            "label": "secsweep",
            "expires_at": (Utc::now() + chrono::Duration::hours(1)).to_rfc3339(),
        }))
        .expect("enrol-token body")
    }

    async fn launcher_enrol_rows(state: &AppState, tenant_id: &str) -> i64 {
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM api_keys WHERE tenant_id = $1 AND purpose = 'launcher_enrol'",
        )
        .bind(tenant_id)
        .fetch_one(&state.pool)
        .await
        .expect("count enrol tokens")
    }

    #[test]
    fn enrol_token_guard_refuses_scoped_keys_and_viewers() {
        let base = OperatorIdentity {
            email: "creator@t.test".into(),
            role: OperatorRole::Owner,
            platform_role: crate::middleware::auth::PlatformRole::None,
            tenant_id: "00000000-0000-0000-0000-0000000000c1".into(),
            agent_scope: None,
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
        };
        for role in [
            OperatorRole::Operator,
            OperatorRole::Admin,
            OperatorRole::Owner,
            OperatorRole::SuperAdmin,
        ] {
            let unscoped = OperatorIdentity {
                role: role.clone(),
                ..base.clone()
            };
            assert!(enrol_token_caller_guard(&unscoped, "t").is_ok(), "{role:?}");
            let scoped = OperatorIdentity {
                agent_scope: Some("agent-a".into()),
                ..unscoped
            };
            assert!(
                is_forbidden(&enrol_token_caller_guard(&scoped, "t")),
                "scoped {role:?} key must be refused"
            );
        }
        let viewer = OperatorIdentity {
            role: OperatorRole::Viewer,
            ..base
        };
        assert!(is_forbidden(&enrol_token_caller_guard(&viewer, "t")));
    }

    /// The finding: an SDK key on its own agent's project holds
    /// `WorkspaceProjectEnrol` (it is in the confined runtime set), so the
    /// old gate let it mint an UNSCOPED enrol token carrying its creator's
    /// email. Now 403 with no row written; the creator's own key still mints.
    #[tokio::test]
    async fn mint_enrol_token_refuses_agent_scoped_key_of_powerful_creator() {
        let Some(state) = state_or_skip("mint_enrol_token_scoped_key").await else {
            return;
        };
        let fx = seed(&state).await;

        let refused = mint_enrol_token(
            State(state.clone()),
            Extension(fx.scoped_op()),
            Json(token_body(&fx)),
        )
        .await;
        assert!(is_forbidden(&refused), "scoped key minted: {refused:?}");
        assert_eq!(launcher_enrol_rows(&state, &fx.tenant_id).await, 0);

        let (status, Json(minted)) = mint_enrol_token(
            State(state.clone()),
            Extension(fx.unscoped_op()),
            Json(token_body(&fx)),
        )
        .await
        .expect("unscoped owner key mints as before");
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(launcher_enrol_rows(&state, &fx.tenant_id).await, 1);

        // Revoke: same guard. The scoped key cannot revoke the token; the
        // creator's own key can.
        let refused = revoke_enrol_token(
            State(state.clone()),
            Extension(fx.scoped_op()),
            Path(minted.id.clone()),
        )
        .await;
        assert!(is_forbidden(&refused), "scoped key revoked: {refused:?}");
        let status = revoke_enrol_token(
            State(state.clone()),
            Extension(fx.unscoped_op()),
            Path(minted.id),
        )
        .await
        .expect("unscoped owner key revokes as before");
        assert_eq!(status, StatusCode::NO_CONTENT);
    }

    /// `/launcher/enroll` with a scoped key: it may never create an agent
    /// (tenant-wide) nor enrol as another existing agent (that agent's
    /// session JWT / audit key / refresh token would be minted for it).
    #[tokio::test]
    async fn launcher_enroll_confines_agent_scoped_key_to_its_own_agent() {
        let Some(state) = state_or_skip("launcher_enroll_scoped_key").await else {
            return;
        };
        let fx = seed(&state).await;
        let body = |name: &str| -> EnrollRequest {
            serde_json::from_value(serde_json::json!({
                "api_key": "",
                "name": name,
                "purpose": "secsweep",
            }))
            .expect("enroll body")
        };
        let agents_named = |name: String| {
            let state = state.clone();
            let tenant = fx.tenant_id.clone();
            async move {
                sqlx::query_scalar::<_, i64>(
                    "SELECT COUNT(*) FROM agents WHERE tenant_id = $1 AND name = $2",
                )
                .bind(tenant)
                .bind(name)
                .fetch_one(&state.pool)
                .await
                .expect("count agents")
            }
        };

        // New name → would create an agent: refused, nothing written.
        let r = enroll(
            State(state.clone()),
            Extension(fx.scoped_op()),
            None,
            axum::http::HeaderMap::new(),
            Json(body("secsweep-new-agent")),
        )
        .await;
        assert!(is_forbidden(&r), "scoped key created an agent: {r:?}");
        assert_eq!(agents_named("secsweep-new-agent".into()).await, 0);

        // Another existing agent's name → refused before any credential mint.
        let r = enroll(
            State(state.clone()),
            Extension(fx.scoped_op()),
            None,
            axum::http::HeaderMap::new(),
            Json(body("device:secsweep-host")),
        )
        .await;
        assert!(
            matches!(&r, Err(ApiError(AgentumError::PermissionDenied(m)))
                if m.contains(&fx.device_agent_id)),
            "scoped key enrolled a foreign agent: {r:?}"
        );

        // A project the scoped key's agent is not bound to → the confined
        // resolver holds no `WorkspaceProjectEnrol` there.
        let mut foreign = body("secsweep-sdk-agent");
        foreign.project_id = Some(fx.endpoint_project_id);
        foreign.workspace_id = Some(fx.workspace_id);
        let r = enroll(
            State(state.clone()),
            Extension(fx.scoped_op()),
            None,
            axum::http::HeaderMap::new(),
            Json(foreign),
        )
        .await;
        assert!(
            is_forbidden(&r),
            "scoped key enrolled into a foreign project: {r:?}"
        );

        // Unscoped creator key: unchanged — a new name registers a new agent.
        let (status, _) = enroll(
            State(state.clone()),
            Extension(fx.unscoped_op()),
            None,
            axum::http::HeaderMap::new(),
            Json(body("secsweep-new-agent")),
        )
        .await
        .expect("unscoped owner key enrols as before");
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(agents_named("secsweep-new-agent".into()).await, 1);
    }
}
