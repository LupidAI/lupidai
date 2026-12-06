use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::{
    extract::{ConnectInfo, State},
    http::HeaderMap,
    Json,
};
use serde::Deserialize;
use std::net::SocketAddr;

use crate::middleware::auth::{
    check_key_expiration, require_agent_scope_match, resolve_operator_identity, verify_db_api_key,
    verify_operator_header, OperatorIdentity, OperatorRole, PlatformRole,
};
use crate::middleware::traceparent;
use crate::routes::sdk::verify_agent_in_tenant;
use crate::{error::ApiError, extractors::ValidJson, state::AppState};
use agentum_core::{
    models::audit::{
        AuditEvent, AuditEventType, DimensionValue, HttpContext, RiskComponent, RiskDecomposition,
        RiskSource,
    },
    AgentumError,
};

/// US-3b (R1b) — encrypt the RAW display value under the CENTRAL-reversible
/// cipher (`AppState::revisions_cipher`, the same AES-256-GCM key that protects
/// `actor_pseudonyms`) — NOT the per-tenant agent masking key. The result is
/// filled once into `agent_users.encrypted_display_name`; operator reveal is
/// RBAC-gated in `users.rs`. Returns `None` when there is no display value to
/// store, or (fail-safe) if encryption errors — a failed encrypt must never
/// fail the enclosing audit ingest, and storing plaintext is never acceptable,
/// so the name is simply not captured for this event (fill-once means a later
/// event can still capture it).
pub(crate) fn encrypt_display_name(
    state: &AppState,
    display_name_plain: Option<&str>,
) -> Option<Vec<u8>> {
    let plain = display_name_plain
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    match agentum_revisions::encryption::encrypt_pii(&state.revisions_cipher, plain) {
        Ok(bytes) => Some(bytes),
        Err(e) => {
            tracing::warn!(error = %e, "US-3b: display-name encrypt failed; name not captured");
            None
        }
    }
}

/// BUG-A — batch-loop accumulator for session-bound users:
/// `(agent_id, session_id, user_id)` → `(tier, tier_source)`. Aliased to keep
/// the materialise loop under `clippy::type_complexity`.
// B2: the value tuple is `(tier, tier_source, customer_id)` — the customer id
// is resolved per-event from `dimensions[<identity_model.primary_key>]` and
// threaded to `agent_users.customer_id` (fill-once) alongside the tier.
// US-3b: the 4th element is the display name ALREADY encrypted under the central
// cipher (`Option<Vec<u8>>`), threaded to `agent_users.encrypted_display_name`
// (fill-once) alongside the customer id.
type SessionUserPairs = BTreeMap<
    (String, String, String),
    (
        Option<String>,
        Option<String>,
        Option<String>,
        Option<Vec<u8>>,
    ),
>;
// B2: `(agent_id, user_id)` → `(tier, tier_source, customer_id)` for the
// session-less end-users materialised after the batch persists.
// US-3b: 4th element = encrypted display name (see `SessionUserPairs`).
type UserMaterializeMap = BTreeMap<
    (String, String),
    (
        Option<String>,
        Option<String>,
        Option<String>,
        Option<Vec<u8>>,
    ),
>;

// ─── Request body ─────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct AuditIngestRequest {
    pub session_id: String,
    pub event_type: String,
    pub outcome: Option<String>,
    pub tool: Option<String>,
    pub resource: Option<String>,
    /// Developer-supplied resource identifier (e.g. `patient_id`, `order_id`).
    /// Surfaces as a top-level indexed column on `audit_events`, enabling
    /// HIPAA/SOC2 queries like "all actions on patient P-12345" without
    /// JSON parsing. Tamper-resistance: `user_*` fields
    /// come from the verified JWT, not the body, but `resource_id` is
    /// caller-declared — auditors who need provenance should correlate
    /// with the gateway-enforced rows (which set `resource_id` from the
    /// authoritative enforcement context).
    #[serde(default)]
    pub resource_id: Option<String>,
    pub detail: Option<serde_json::Value>,
    /// RFC3339 timestamp of when the SDK observed the event. Optional —
    /// if absent we stamp at ingest time. SDK clients should populate this
    /// at event-creation, not flush time, so per-event ordering survives a
    /// buffered shipper that accumulates events over multiple seconds.
    #[serde(default)]
    pub ts: Option<String>,
    /// Optional W3C trace id (32 lowercase hex chars). Populated
    /// by SDKs that observe an active OpenTelemetry span at emit time. When
    /// absent, the ingest handler falls back to the `traceparent` header.
    /// Invalid values are silently dropped so a misbehaving SDK can never
    /// fail an audit ingest.
    #[serde(default)]
    pub trace_id: Option<String>,
    /// Caller-declared agent id. Required when authenticating with an
    /// `X-API-Key` header (the SDK plane); ignored on the JWT path because
    /// the JWT's `agent_id` claim wins (anti-spoof — see `claims.agent_id`
    /// override at the emit site below). For tenant-wide API keys we
    /// additionally `verify_agent_in_tenant` so a leaked key in tenant A
    /// cannot stamp audit rows on agents in tenant B.
    #[serde(default)]
    pub agent_id: Option<String>,
    /// sha256 hex of the policy bundle the SDK used to make the
    /// decision recorded by this event. Caller-declared; no claim-bound
    /// override (the PDP is a customer-side process — central has no
    /// authoritative copy to substitute). Empty string is treated as
    /// "legacy / central" by dashboards (see migration 090).
    #[serde(default)]
    pub policy_hash: Option<String>,
    /// Provenance of the decision this event records. Two
    /// vocabularies accepted on the wire (short and long form) — column
    /// is `String`, readers normalise. Caller-declared, same reasoning
    /// as `policy_hash`.
    #[serde(default)]
    pub decision_source: Option<String>,
    /// W3C span id (16 lowercase hex chars) within the trace
    /// referenced by `trace_id`. Caller-declared; mirrors the TS shape
    /// at `sdk/typescript/src/types.ts:263`. Silently dropped today.
    #[serde(default)]
    pub span_id: Option<String>,
    /// Parent W3C span id, when the SDK observed a non-root span.
    #[serde(default)]
    pub parent_span_id: Option<String>,
    /// UUID of the HITL approval grant whose in-process short-circuit
    /// produced this audit row. Caller-declared by the SDK
    /// (`sdk/typescript/src/evaluation/cedar-client.ts` — emitted on the
    /// `ApprovalGrantCache` hit path); legacy callers and non-approval
    /// events leave it absent. Persisted to `audit_events.hitl_grant_id`
    /// (`Nullable(UUID)`) so dashboards can join the cached allow back to
    /// its originating approval request.
    #[serde(default)]
    pub hitl_grant_id: Option<uuid::Uuid>,
    /// `true` when the SDK served this decision from cache (in-process
    /// `DecisionCache` or the approval-grant cache) rather than evaluating
    /// against the live policy bundle. Persisted to `audit_events.cache_hit`
    /// (`Bool DEFAULT false`); pulled out of `decision_source` so the cache
    /// semantic stops smearing into the plane-id vocabulary.
    #[serde(default)]
    pub cache_hit: bool,
    /// Identity-schema dimension values resolved agent-side (SDK plane) or
    /// PDP-proxy-side (R22). Keys are dimension names; values are identity
    /// references (customer/user/etc. IDs). Threaded into
    /// `AuditEvent.dimensions` so they reach the `dim_overflow` map and the
    /// materialized `dim_<name>` columns in ClickHouse. Mirrors the TS shape
    /// at `sdk/typescript/src/types.ts` (`dimensions?: Record<string, string | null>`):
    /// JSON `null` values are dropped (not stored as the literal "null"). No
    /// tenant-schema awareness here — unknown keys land in `dim_overflow`,
    /// same behavior as central-internal emitters.
    ///
    /// PII: dimension values are identity references (IDs), not free text, so
    /// they bypass `sanitize_detail_json` by design (same as central-internal
    /// dim emission). They must never be routed through the PII redactor.
    #[serde(default)]
    pub dimensions: Option<std::collections::BTreeMap<String, serde_json::Value>>,
    /// Y06 — fingerprint (`SHA-256(secret)[:16]`) of the PII hash/tokenize
    /// secret active when the SDK masked this event. Top-level wire field
    /// (mirrors `sdk/typescript/src/types.ts` `AuditIngestRequest.pii_key_id`).
    /// Old SDKs that embedded it inside `detail` are handled by the
    /// `resolve_pii_key_id` fallback.
    #[serde(default)]
    pub pii_key_id: Option<String>,
    /// End-user id extracted by the PDP proxy from `X-Agentum-User-Id` or
    /// the OpenAI `body["user"]` field (TB2). On the JWT path, the claim's
    /// `user.id` wins over this caller-declared field (anti-spoof, same as
    /// other JWT-sourced identity). On the API-key/proxy plane this is the
    /// only per-user identity available. (TB2-followup — the PDP already
    /// sends this top-level field; central previously discarded it.)
    #[serde(default)]
    pub user_id: Option<String>,
    /// US-3b (R1b) — the RAW (unmasked) human-readable display value the R22
    /// proxy lifted from the schema-declared `display` dimension BEFORE its PII
    /// masking pass. Central encrypts it under its OWN reversible cipher
    /// (`AppState::revisions_cipher`, NOT the per-tenant agent masking key) and
    /// fills `agent_users.encrypted_display_name` fill-once. Never stored
    /// plaintext, never routed through `sanitize_detail_json`. Absent on
    /// legacy/non-R22 callers and agents with no `display_dimension` declared —
    /// backward-compat: no name captured, `display_name` stays NULL.
    #[serde(default)]
    pub display_name_plain: Option<String>,
    /// eP0b — PII-masked REQUEST prompt messages captured by the R22
    /// LLM-proxy plane (`agentum-pdp`) on the buffered request body. Present
    /// only on `llm_call` events from R22 and only when prompt capture is
    /// enabled. When present, the ingest handler additionally persists a
    /// dedicated `llm_prompt_observed` audit row (the same row
    /// `/sdk/observe-prompt` writes), giving R22 prompt parity with the SDK.
    /// Content is ALREADY DLP-redacted + 8 KB-capped at the producer — the
    /// ingest path does NOT re-mask it (it is not run through
    /// `sanitize_detail_json`). Caller-declared, same trust model as the
    /// other R22 telemetry fields.
    #[serde(default)]
    pub messages: Option<Vec<IngestRedactedMessage>>,
    /// eP0b — correlation id the R22 proxy stamped on the masked prompt, so
    /// the resulting `llm_prompt_observed` row joins back to the `llm_call` /
    /// `llm_end` events for the same request (mirrors the SDK `request_id` on
    /// `/sdk/observe-prompt`). Absent on legacy/non-R22 callers.
    #[serde(default)]
    pub prompt_request_id: Option<String>,
    /// eP1a — per-request governed-turn correlation id (UUID v4) minted once by
    /// the R22 proxy at the top of `handle_proxy`. Threaded into
    /// `AuditEvent.turn_id` so the turn's audit rows (`llm_call` /
    /// `llm_prompt_observed` / `llm_end`) join by a single id. Pure correlation
    /// — no PII, no behavior gating. Absent on legacy/non-R22 callers.
    #[serde(default)]
    pub turn_id: Option<String>,
    /// eP1b — wall-clock latency of the governed turn in milliseconds, measured
    /// by the R22 proxy from the top of `handle_proxy` to the `llm_end` emit.
    /// Present only on the two `llm_end` events. Threaded into
    /// `AuditEvent.latency_ms`. Ungated, no PII — a pure timing primitive.
    /// Absent on legacy/non-R22 callers.
    #[serde(default)]
    pub latency_ms: Option<u64>,
    /// eP1f — prompt (input) token count for the governed turn, parsed from the
    /// upstream non-streaming `usage` block by the R22 proxy and shipped on the
    /// gated `llm_turn_observed` carrier. Threaded into `AuditEvent.prompt_tokens`.
    /// Absent on legacy/non-carrier callers and streaming turns (OQ-3 deferred).
    #[serde(default)]
    pub prompt_tokens: Option<u64>,
    /// eP1f — completion (output) token count for the governed turn, parsed from
    /// the upstream non-streaming `usage` block by the R22 proxy. Threaded into
    /// `AuditEvent.completion_tokens`. Same absence rules as `prompt_tokens`.
    #[serde(default)]
    pub completion_tokens: Option<u64>,
    /// eP1f — best-effort estimated USD cost of the governed turn (OQ-4, NOT
    /// billing-grade), computed by the R22 proxy from token counts against a
    /// hardcoded price table. Threaded into `AuditEvent.cost_usd` (f64). `None`
    /// when token counts or the `(provider, model)` price are unavailable.
    #[serde(default)]
    pub cost_usd: Option<f64>,
}

/// eP0b — one PII-masked request-prompt message on the ingest wire. Shape
/// mirrors `agentum_pdp::audit_shipper::ShippedRedactedMessage` (which
/// itself mirrors the `body_filter` `RedactedMessage`). Content is already
/// redacted + capped by the producer; central stores it verbatim. All
/// fields default so a partial/older producer deserialises cleanly.
#[derive(Debug, Clone, Deserialize)]
pub struct IngestRedactedMessage {
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub message_index: u32,
    /// Already DLP-redacted + 8 KB-capped by the R22 producer.
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub original_size_bytes: u32,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub pii_kinds: Vec<String>,
}

/// Maximum number of dimensions accepted on a single ingest event. Mirrors
/// the identity-schema dimension-name regex bound (`{0,31}` → 32 chars) and
/// keeps the per-event `dim_overflow` map bounded.
const MAX_DIMENSIONS_PER_EVENT: usize = 32;
/// Maximum dimension key length (bytes). Aligns with the identity-schema
/// dimension-name max of 32 chars with headroom for legacy/implicit keys.
const MAX_DIMENSION_KEY_LEN: usize = 64;
/// Maximum dimension value length (bytes). Identity references are short
/// IDs; this cap rejects accidental free-text/PII smuggling.
const MAX_DIMENSION_VALUE_LEN: usize = 512;

/// Validate and convert a caller-supplied dimensions map into the
/// `AuditEvent.dimensions` shape. JSON `null` values are dropped (the TS type
/// allows null; a dropped key means "no value", not the literal string
/// "null"). Non-string, non-null values (numbers, bools, arrays, objects) are
/// rejected with 400 — dimensions are string-or-null only (per
/// `DimensionValue`). Oversized maps / keys / values are rejected with 400.
fn validate_and_convert_dimensions(
    raw: Option<std::collections::BTreeMap<String, serde_json::Value>>,
) -> Result<BTreeMap<String, DimensionValue>, ApiError> {
    let Some(raw) = raw else {
        return Ok(BTreeMap::new());
    };
    if raw.len() > MAX_DIMENSIONS_PER_EVENT {
        return Err(ApiError(AgentumError::Config(format!(
            "too many dimensions: {} (max {MAX_DIMENSIONS_PER_EVENT})",
            raw.len()
        ))));
    }
    let mut out: BTreeMap<String, DimensionValue> = BTreeMap::new();
    for (k, v) in raw {
        if k.len() > MAX_DIMENSION_KEY_LEN {
            return Err(ApiError(AgentumError::Config(format!(
                "dimension key too long: '{}' ({} bytes, max {MAX_DIMENSION_KEY_LEN})",
                k,
                k.len()
            ))));
        }
        match v {
            // JSON null → drop the entry entirely. The TS type permits null;
            // a null means "no value resolved", which must not persist as the
            // literal string "null".
            serde_json::Value::Null => continue,
            serde_json::Value::String(s) => {
                if s.len() > MAX_DIMENSION_VALUE_LEN {
                    return Err(ApiError(AgentumError::Config(format!(
                        "dimension value too long for key '{}' ({} bytes, max {MAX_DIMENSION_VALUE_LEN})",
                        k,
                        s.len()
                    ))));
                }
                out.insert(k, DimensionValue::String(s));
            }
            other => {
                return Err(ApiError(AgentumError::Config(format!(
                    "dimension '{}' must be a string or null, got {}",
                    k,
                    match other {
                        serde_json::Value::Number(_) => "number",
                        serde_json::Value::Bool(_) => "boolean",
                        serde_json::Value::Array(_) => "array",
                        serde_json::Value::Object(_) => "object",
                        _ => "non-string",
                    }
                ))));
            }
        }
    }
    Ok(out)
}

/// R59 — derive the deterministic `agent_user_id` for an audit event from the
/// resolved end-user id. Returns `None` when `user_id` is empty (the unbound
/// case — the event stays unattributed). The uuid5 derivation is
/// **byte-identical** to `backfill_agent_users.rs:98-101` and R57's
/// `upsert_agent_user_inner`, so events stamped here join cleanly against the
/// `agent_users` PK that those paths materialise. Pure computation — no DB
/// lookup, hot-path safe.
fn derive_agent_user_id(tenant_id: &str, agent_id: &str, user_id: &str) -> Option<String> {
    if user_id.is_empty() {
        return None;
    }
    Some(
        uuid::Uuid::new_v5(
            &uuid::Uuid::NAMESPACE_OID,
            format!("{tenant_id}:{agent_id}:{user_id}").as_bytes(),
        )
        .to_string(),
    )
}

/// eP0b — persist the R22-captured masked request prompt as a dedicated
/// `llm_prompt_observed` audit row, mirroring the storage path
/// `routes/sdk.rs::sdk_observe_prompt` uses (same `AuditEventType`, same
/// `detail` shape, same `emit_blocking` durable path). This gives the R22
/// LLM-proxy plane prompt parity with the SDK without a second ingest
/// endpoint.
///
/// Content is ALREADY redacted + 8 KB-capped by the producer
/// (`body_filter::redact_request_messages`), so it bypasses
/// `sanitize_detail_json` by design — re-masking redacted text is a no-op
/// and the markers (`[REDACTED:<kind>]`) must survive verbatim.
///
/// Off the critical section: built from already-resolved values and handed
/// to the recorder's in-process queue (`emit_blocking` does not block on
/// storage — see `agentum-audit` briefing). Best-effort like the rest of
/// the ingest telemetry.
#[allow(clippy::too_many_arguments)]
fn emit_masked_prompt_observed(
    state: &AppState,
    tenant_id: &str,
    agent_id: &str,
    session_id: &str,
    actor: &str,
    user_id: Option<&str>,
    prompt_request_id: Option<&str>,
    messages: Vec<IngestRedactedMessage>,
    detail_model: &str,
    detail_provider: &str,
    ts: chrono::DateTime<chrono::Utc>,
) {
    // Pre-truncation byte total for analytics. The producer already capped
    // each message; `original_size_bytes` is the pre-cap size, so summing it
    // reflects the true prompt size before truncation.
    let prompt_byte_count: u64 = messages.iter().map(|m| m.original_size_bytes as u64).sum();
    let wire_messages: Vec<serde_json::Value> = messages
        .iter()
        .map(|m| {
            serde_json::json!({
                "role": m.role,
                "content": m.content,
                "message_index": m.message_index,
                "original_size_bytes": m.original_size_bytes,
                "truncated": m.truncated,
                "pii_kinds": m.pii_kinds,
            })
        })
        .collect();

    let detail = serde_json::json!({
        "request_id": prompt_request_id,
        "provider": detail_provider,
        "model": detail_model,
        "messages": wire_messages,
        "prompt_byte_count": prompt_byte_count,
        "retention": "redacted",
        "server_ts": ts.to_rfc3339(),
        // R22 plane marker so dashboards can distinguish R22-captured prompts
        // from SDK `/sdk/observe-prompt` rows (`source = "sdk_observe_prompt"`).
        "source": "r22_proxy_capture",
    });

    let event = AuditEvent {
        event_type: AuditEventType::LlmPromptObserved,
        tenant_id: tenant_id.to_string(),
        agent_id: agent_id.to_string(),
        session_id: session_id.to_string(),
        actor: actor.to_string(),
        tool: detail_model.to_string(),
        resource: detail_provider.to_string(),
        outcome: "observed".to_string(),
        detail,
        user_id: user_id.map(str::to_string),
        request_id: prompt_request_id.map(str::to_string),
        // eP1a: stamp the turn_id COLUMN (== request_id) so the masked-prompt row
        // joins the governed turn on the single turn_id key, not only request_id.
        turn_id: prompt_request_id.map(str::to_string),
        ts,
        ..AuditEvent::default()
    };
    state.recorder.emit_blocking(event);
}

/// GR-16 — top-level wire field wins; fall back to the legacy
/// `detail.pii_key_id` location for pre-Y06-wire SDKs.
fn resolve_pii_key_id(req: &AuditIngestRequest) -> Option<String> {
    req.pii_key_id.clone().or_else(|| {
        req.detail
            .as_ref()
            .and_then(|d| d.get("pii_key_id"))
            .and_then(|v| v.as_str())
            .map(str::to_string)
    })
}

/// GR-20 — resolve an event's end-user id. Priority chain:
/// JWT-delegated `user_id` > proxy/SDK-supplied `dimensions["user_id"]` >
/// the PDP-supplied top-level `req.user_id` body field (TB2-followup).
/// JWT wins to preserve the anti-spoof guarantee on the JWT path. Empty
/// strings are filtered (the unbound case — the event stays unattributed).
/// Shared by the single and batch handlers so the two paths cannot drift.
/// Event types that represent one outbound governed request the agent made
/// (as opposed to the 3-4 sub-events each request fans out into — `llm_end`,
/// `llm_tool_call_observed`, `llm_tool_call_blocked`, etc.). Used by the
/// audit-fed interception-health update (GR-26) so the Overview request
/// counter stays aligned with actual LLM/MCP requests.
fn is_request_initiating(event_type: &str) -> bool {
    matches!(event_type, "llm_call" | "agent.invoke" | "mcp_tool_call")
}

/// MCP tool-call audit events that should materialise an `mcp_sessions` row
/// (GR-27) so the console MCP sessions tab populates for inproc agents that
/// never call the MCP gateway or `POST /mcp/tool-calls`. Two shapes qualify:
///   * the SDK MCP-patch plane: `mcp_tool_call` / `mcp_tool_deny`.
///   * the LLM post-flight plane: `llm_tool_call_allowed` / `_blocked` whose
///     tool name marks an MCP call — frameworks like LobeChat surface MCP tools
///     as ordinary LLM function-calls (`<plugin>____<tool>____mcp`) or the
///     stdio-patch form (`<tool>_mcp_<server>`), so they are governed at the
///     post-flight plane and never emit a distinct `mcp_tool_call`.
fn is_mcp_tool_event(event_type: &str, tool: &str) -> bool {
    matches!(event_type, "mcp_tool_call" | "mcp_tool_deny")
        || (matches!(
            event_type,
            "llm_tool_call_allowed" | "llm_tool_call_blocked"
        ) && (tool.contains("____mcp") || tool.contains("_mcp_")))
}

/// Extract the MCP server identifier (alias / registered name) from a wire-form
/// tool name, mirroring `parse_mcp_tool_name` in the R22 proxy:
///   * LobeChat form `<ident>____<tool>____mcp` → `ident`
///   * SDK stdio form `<tool>_mcp_<server>` → `server`
///
/// Returns `None` when the name isn't a recognised MCP wire form. Used to
/// back-fill `mcp_sessions.mcp_server_id` when the R22 tool-call audit event
/// carries no explicit `resource` (the PDP emitter hardcodes `resource: None`,
/// so the materialiser otherwise stores the opaque literal `"mcp"` and the
/// server_id back-fill never resolves). The extracted ident feeds
/// `resolve_server_id`, which matches it against `mcp_server_aliases`.
fn extract_mcp_ident_from_tool(tool: &str) -> Option<&str> {
    // LobeChat: `<ident>____<tool>____mcp`
    if tool.ends_with("____mcp") {
        if let Some((ident, _)) = tool.split_once("____") {
            if !ident.is_empty() {
                return Some(ident);
            }
        }
    }
    // SDK stdio: `<tool>_mcp_<server>`
    if let Some(idx) = tool.rfind("_mcp_") {
        let server = &tool[idx + "_mcp_".len()..];
        if !server.is_empty() {
            return Some(server);
        }
    }
    None
}

/// GOVERNED-CAPABILITY-LIFECYCLE Phase 4 W14 — derive the CANONICAL MCP
/// `server_id` to stamp onto `AuditEvent.mcp_server_id` (the queryable drift
/// column). Pure + DB-free so it runs inline on the ingest hot path. Two
/// sources, in priority order:
///   1. `detail.server_id` — the canonical id the G2 MCP enforcer writes into
///      the detail map (`agentum-mcp` gateway / R22 fence). When present this
///      is already the registered `server_id`, so it wins.
///   2. the canonical `mcp/{server_id}/{tool}` resource (emitted by the R22
///      fence + a canonical-vocabulary SDK) — parsed the same way as
///      `agentum-pdp::engine::parse_canonical_mcp_resource`.
///
/// Returns `None` for non-MCP events, for MCP rows whose only server reference
/// is a wire-form alias (the alias→server_id resolution is a DB lookup left to
/// the `mcp_sessions` materialiser), and for legacy rows. The column stays `''`
/// in those cases — never a guessed/alias value.
fn derive_mcp_server_id(
    resource: Option<&str>,
    detail: Option<&serde_json::Value>,
) -> Option<String> {
    // 1. Canonical id in the detail map (G2 enforcer). Empty string is treated
    //    as absent so a `"server_id": ""` placeholder never lands.
    if let Some(sid) = detail
        .and_then(|d| d.get("server_id"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(sid.to_string());
    }
    // 2. Canonical `mcp/{server_id}/{tool}` resource. `split_once` mirrors
    //    `parse_canonical_mcp_resource`: a `tool` containing further `/` is
    //    preserved verbatim; an empty server_id/tool yields None.
    if let Some(rest) = resource.and_then(|r| r.strip_prefix("mcp/")) {
        if let Some((server_id, tool)) = rest.split_once('/') {
            if !server_id.is_empty() && !tool.is_empty() {
                return Some(server_id.to_string());
            }
        }
    }
    None
}

/// BUG-4 (S5): dedupe MCP session `tools_called`. On the R22 network plane the
/// explicit `report_mcp_session` (`POST /mcp/sessions/report`, `event:"call"`)
/// is the single session writer; the audit→session materialiser must NOT ALSO
/// increment, or one executed tool counts twice. R22 tags its tool-call audit
/// with `decision_source == "proxy"`, so the materialiser yields the increment
/// to the report on that plane. All other planes (SDK inproc, gateway) keep the
/// materialiser as their session writer.
fn materialiser_owns_mcp_session(decision_source: Option<&str>) -> bool {
    decision_source != Some("proxy")
}

fn resolve_event_user_id(
    jwt_user_id: Option<&str>,
    dimensions: Option<&std::collections::BTreeMap<String, serde_json::Value>>,
    body_user_id: Option<&str>,
) -> Option<String> {
    jwt_user_id
        .map(str::to_string)
        .or_else(|| {
            dimensions.and_then(|d| {
                d.get("user_id")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            })
        })
        .or_else(|| body_user_id.map(str::to_string))
        .filter(|u| !u.is_empty())
}

/// US-3a (R4b) — env flag gating the anti-spoof `require-signed-identity`
/// posture (D5). Default OFF: the agent attests its own users, so an
/// operator-declared `identity_key` dimension carried in the wire
/// `dimensions` map is trusted (current R22 posture). When set to `true`,
/// the `identity_key` value is only honoured from a JWT-established source —
/// an unsigned wire dimension can no longer canonicalize a user. The raw
/// `user_id` fallback (backward-compat) is unaffected either way.
fn require_signed_identity_enabled() -> bool {
    std::env::var("AGENTUM_REQUIRE_SIGNED_IDENTITY").as_deref() == Ok("true")
}

/// US-3a (R4b) — normalize a canonical identity-key value: trim surrounding
/// whitespace, and lowercase when the value is email-shaped (contains a single
/// `@` with non-empty local + domain parts). Non-email values keep their case
/// so opaque ids (which may be case-sensitive) are not corrupted. Returns
/// `None` for an all-whitespace / empty value.
pub(crate) fn normalize_identity_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Email-shaped → case-insensitive (RFC-pragmatic: exactly one `@`, both
    // sides non-empty). Everything else is treated as an opaque id.
    if let Some((local, domain)) = trimmed.split_once('@') {
        if !local.is_empty() && !domain.is_empty() && !domain.contains('@') {
            return Some(trimmed.to_lowercase());
        }
    }
    Some(trimmed.to_string())
}

/// US-3a (R4b) — the tenant `identity_config` value for an ingest event,
/// resolved from the (trusted) `dimensions` map + JWT-carried user fields.
/// Mirrors `sessions::resolve_canonical_user_id` for the ingest plane, which
/// only ever consulted the raw wire `user_id` before. Returns `None` when the
/// configured field is absent so the caller falls back to the raw wire id
/// (exact backward-compat). Pure — no DB read.
fn identity_config_value(
    field: agentum_core::models::agent_user::IdentityField,
    custom_key: Option<&str>,
    jwt_email: Option<&str>,
    dimensions: Option<&std::collections::BTreeMap<String, serde_json::Value>>,
) -> Option<String> {
    use agentum_core::models::agent_user::IdentityField;
    let dim = |k: &str| {
        dimensions
            .and_then(|d| d.get(k).and_then(|v| v.as_str()))
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    match field {
        // `UserId` == the default; no override (the raw wire id path handles it).
        IdentityField::UserId => None,
        IdentityField::Email => jwt_email
            .filter(|e| !e.is_empty())
            .map(str::to_string)
            .or_else(|| dim("user_email")),
        IdentityField::Custom => custom_key.filter(|k| !k.is_empty()).and_then(dim),
    }
}

/// US-3a (R4b) — resolve the CANONICAL user string that feeds the existing
/// `uuid5(NAMESPACE_OID, "{tenant}:{agent}:{canonical}")` PK recipe.
///
/// Precedence (the input string changes; the recipe does NOT):
///   1. schema `identity_key` dimension value — normalized (trim +
///      lowercase-if-email). Anti-spoof (D5): trusted from JWT-established
///      dims OR the operator-declared wire `dimensions` map, never from the
///      unauthenticated body `user`. Under `require_signed`, only the JWT
///      source is honoured.
///   2. tenant `identity_config` (Email / Custom) — the ingest plane now
///      consults it (previously only SDK sessions did).
///   3. the raw wire `user_id` (`resolve_event_user_id`) — exact
///      backward-compat when nothing above is declared (byte-identical uuid5).
///
/// Returns `(canonical, raw_wire)`: the canonical string is what stamps the
/// audit row + materialises `agent_users`; `raw_wire` is the untransformed
/// `resolve_event_user_id` value, retained so the caller can record an
/// opaque-id→canonical alias edge when the two differ (late-binding stitch).
/// Anonymous events (no resolved wire id) yield `(None, None)` — never merged.
fn canonicalize_event_user_id(
    jwt_user_id: Option<&str>,
    jwt_email: Option<&str>,
    dimensions: Option<&std::collections::BTreeMap<String, serde_json::Value>>,
    body_user_id: Option<&str>,
    identity_key_dim: Option<&str>,
    identity_config: &agentum_core::models::agent_user::IdentityConfig,
    require_signed: bool,
) -> (Option<String>, Option<String>) {
    let raw_wire = resolve_event_user_id(jwt_user_id, dimensions, body_user_id);

    // (1) schema identity_key dimension. Anti-spoof: the value must come from
    // the operator-declared wire `dimensions` map (trusted by default) or,
    // under `require_signed`, only when a JWT established this event.
    let identity_key_value = identity_key_dim.filter(|k| !k.is_empty()).and_then(|key| {
        if require_signed && jwt_user_id.filter(|u| !u.is_empty()).is_none() {
            return None;
        }
        dimensions
            .and_then(|d| d.get(key).and_then(|v| v.as_str()))
            .and_then(normalize_identity_key)
    });
    if let Some(canon) = identity_key_value {
        return (Some(canon), raw_wire);
    }

    // (2) tenant identity_config (Email / Custom) on the ingest plane.
    if let Some(cfg_val) = identity_config_value(
        identity_config.field,
        identity_config.custom_key.as_deref(),
        jwt_email,
        dimensions,
    ) {
        return (Some(cfg_val), raw_wire);
    }

    // (3) raw wire id — exact backward-compat (byte-identical uuid5).
    (raw_wire.clone(), raw_wire)
}

/// US-3a (R4b) — the per-agent canonicalization inputs resolved once at
/// ingest: the schema `identity_key` dimension name (US-2, from the live
/// agent schema) and the tenant `identity_config` (Email / Custom field). Both
/// are best-effort: a missing/malformed schema or tenant row degrades to
/// `(None, default)` so canonicalization falls straight through to the raw
/// wire id (exact backward-compat).
#[derive(Debug, Clone, Default)]
struct CanonicalizationInputs {
    identity_key_dim: Option<String>,
    identity_config: agentum_core::models::agent_user::IdentityConfig,
}

/// US-3a (R4b) — load the canonicalization inputs for one agent. Called at
/// most ONCE per distinct agent in a batch (memoized by the caller, mirroring
/// `customer_dim_key_by_agent`), so the hot-path cost is one schema read + one
/// `tenant_settings` read per agent — not per event. Central already knows the
/// `identity_key` dimension from the same live-schema source that projects the
/// bundle (`tenant_schema_store.get_live` → `AgentSchema::parse_value`), so no
/// new data source is introduced. Errors are swallowed (degrade to defaults).
async fn load_canonicalization_inputs(
    state: &AppState,
    tenant_id: &str,
    agent_id: &str,
) -> CanonicalizationInputs {
    use agentum_identity_schema::AgentSchema;

    let identity_key_dim = match (
        uuid::Uuid::parse_str(tenant_id),
        uuid::Uuid::parse_str(agent_id),
    ) {
        (Ok(tenant_uuid), Ok(agent_uuid)) => {
            match state
                .tenant_schema_store
                .get_live(tenant_uuid, agent_uuid)
                .await
            {
                Ok(Some(stored)) => {
                    AgentSchema::parse_value(stored.definition)
                        .ok()
                        .and_then(|schema| {
                            schema
                                .dimensions
                                .iter()
                                .find(|d| d.identity_key)
                                .map(|d| d.name.clone())
                        })
                }
                _ => None,
            }
        }
        _ => None,
    };

    let identity_config = load_identity_config_for_ingest(&state.pool, tenant_id).await;

    CanonicalizationInputs {
        identity_key_dim,
        identity_config,
    }
}

/// US-3a (R4b) — read the tenant `identity_config` on the ingest plane
/// (mirrors `sessions::load_identity_config` but returns the default on any
/// error instead of surfacing it, since ingest canonicalization is
/// best-effort). Extending the ingest plane to consult `identity_config` is
/// precedence step (2); previously only the SDK session path did.
async fn load_identity_config_for_ingest(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
) -> agentum_core::models::agent_user::IdentityConfig {
    #[derive(sqlx::FromRow)]
    struct Row {
        identity_config: String,
    }
    let row: Result<Option<Row>, _> = sqlx::query_as(
        "SELECT COALESCE(CAST(identity_config AS TEXT),'') AS identity_config \
         FROM tenant_settings WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_optional(pool)
    .await;
    match row {
        Ok(Some(r)) if !r.identity_config.is_empty() => {
            serde_json::from_str(&r.identity_config).unwrap_or_default()
        }
        _ => agentum_core::models::agent_user::IdentityConfig::default(),
    }
}

/// US-3a (R4b) — best-effort late-binding stitch. When an event's canonical
/// user id was derived from an `identity_key` (or `identity_config`) and it
/// DIFFERS from the raw wire id (the opaque-id-then-email case), record the
/// deterministic `alias_user_id → canonical_user_id` edge and populate the
/// (previously dead) `agent_users.merged_from` JSONB on the canonical row with
/// the subsumed alias + reason + timestamp. Deterministic-only (D7): fires
/// solely on an exact canonical-string mismatch, never on IP/device
/// heuristics. Anonymous events never reach here (no canonical id resolves).
/// Spawns its own task; a Postgres error logs and never fails the ingest.
fn record_user_alias(
    state: &AppState,
    tenant_id: &str,
    agent_id: &str,
    alias_user_id: &str,
    canonical_user_id: &str,
) {
    // No stitch when the two are identical (raw-wire path) or either is empty.
    if alias_user_id.is_empty()
        || canonical_user_id.is_empty()
        || alias_user_id == canonical_user_id
    {
        return;
    }
    let pool = state.pool.clone();
    let tenant_id = tenant_id.to_string();
    let agent_id = agent_id.to_string();
    let alias_user_id = alias_user_id.to_string();
    let canonical_user_id = canonical_user_id.to_string();
    tokio::spawn(async move {
        if let Err(e) = record_user_alias_inner(
            &pool,
            &tenant_id,
            &agent_id,
            &alias_user_id,
            &canonical_user_id,
        )
        .await
        {
            tracing::warn!(
                agent_id = %agent_id,
                error = %e,
                "record_user_alias: late-binding alias stitch failed (non-fatal)"
            );
        }
    });
}

/// US-3a (R4b) — the DB body of [`record_user_alias`]. Idempotent
/// (`ON CONFLICT DO NOTHING` on the `(tenant, agent, alias_user_id)` unique
/// key). AnyPool-safe: TEXT ids, `merged_from` written as a JSON-in-TEXT
/// string. `merged_from` is fill-once via the COALESCE-guarded UPDATE so a
/// re-observed stitch never clobbers a recorded provenance blob.
async fn record_user_alias_inner(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    agent_id: &str,
    alias_user_id: &str,
    canonical_user_id: &str,
) -> Result<(), sqlx::Error> {
    let now = chrono::Utc::now().to_rfc3339();
    // Deterministic alias_id so retries are idempotent even before the unique
    // index short-circuits (matches the uuid5-from-string house style).
    let alias_id = uuid::Uuid::new_v5(
        &uuid::Uuid::NAMESPACE_OID,
        format!("alias:{tenant_id}:{agent_id}:{alias_user_id}").as_bytes(),
    )
    .to_string();
    sqlx::query(
        "INSERT INTO agent_user_aliases \
             (alias_id, tenant_id, agent_id, alias_user_id, canonical_user_id, first_seen_at, source) \
         VALUES ($1, $2, $3, $4, $5, $6, 'identity_key') \
         ON CONFLICT (tenant_id, agent_id, alias_user_id) DO NOTHING",
    )
    .bind(&alias_id)
    .bind(tenant_id)
    .bind(agent_id)
    .bind(alias_user_id)
    .bind(canonical_user_id)
    .bind(&now)
    .execute(pool)
    .await?;

    // Populate the canonical row's `merged_from` provenance (fill-once). The
    // canonical `agent_users` row is materialised on the same event, so this
    // UPDATE targets it by its deterministic uuid5 PK.
    let canonical_uuid = uuid::Uuid::new_v5(
        &uuid::Uuid::NAMESPACE_OID,
        format!("{tenant_id}:{agent_id}:{canonical_user_id}").as_bytes(),
    )
    .to_string();
    let merged_from = serde_json::json!({
        "subsumed": [alias_user_id],
        "reason": "identity_key_stitch",
        "ts": now,
    })
    .to_string();
    sqlx::query(
        "UPDATE agent_users \
         SET merged_from = $1 \
         WHERE agent_user_id = CAST($2 AS UUID) AND merged_from IS NULL",
    )
    .bind(&merged_from)
    .bind(&canonical_uuid)
    .execute(pool)
    .await?;
    Ok(())
}

/// P1 — resolve an end-user's tier for an audit event. Agent-forwarded
/// `dimensions["user_tier"]` wins; falls back to `no-login` for the anonymous
/// case (no resolved user_id). Returns (tier, tier_source). `None` tier means
/// "user present but agent forwarded no tier" — left for the tenant default (P2).
///
/// B1 — the forwarded tier is enum-validated via
/// [`crate::routes::sdk::validate_user_tier`] instead of trusted freeform
/// (parity with the PDP resolver): an out-of-vocab tier is NORMALIZED to
/// `DEFAULT_USER_TIER` with source `"normalized"`. `declared_vocab` is the
/// agent's schema `user_tier` enum values; `None` falls back to
/// `CANONICAL_USER_TIER_VOCAB`.
fn resolve_event_user_tier(
    resolved_user_id: Option<&str>,
    dimensions: Option<&std::collections::BTreeMap<String, serde_json::Value>>,
    declared_vocab: Option<&[String]>,
) -> (Option<String>, Option<String>) {
    let forwarded = dimensions
        .and_then(|d| d.get("user_tier").and_then(|v| v.as_str()))
        .filter(|s| !s.is_empty());
    let (validated, source) = crate::routes::sdk::validate_user_tier(forwarded, declared_vocab);
    if let Some(t) = validated {
        (Some(t), Some(source.to_string()))
    } else if resolved_user_id.is_none() {
        (Some("no-login".to_string()), Some("inferred".to_string()))
    } else {
        (None, None)
    }
}

/// B2 — extract the customer id from an audit event's forwarded `dimensions`
/// (JSON-valued) given the agent's customer dimension key
/// (`identity_model.primary_key`). Pure sibling of `sdk::extract_customer_id`
/// for the `serde_json::Value` dimension map the ingest path carries. Returns
/// `None` when the key is empty/absent or the value is empty/non-string, so the
/// ON-CONFLICT COALESCE leaves any later-known customer free to fill (fill-once).
fn extract_event_customer_id(
    dimensions: Option<&std::collections::BTreeMap<String, serde_json::Value>>,
    primary_key: Option<&str>,
) -> Option<String> {
    let key = primary_key.filter(|k| !k.is_empty())?;
    dimensions
        .and_then(|d| d.get(key).and_then(|v| v.as_str()))
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Auth source discriminant resolved by `resolve_audit_identity`. The
/// JWT branch carries the verified `agent_id` claim and the full claim set
/// (so the audit row can populate `user_id`/`user_email`/`user_trust` from
/// the upstream session JWT). The body `agent_id` is intentionally ignored
/// on the JWT path — anti-spoof. The API-key branch
/// defers to the per-event guard, which uses `identity.agent_scope` (or
/// `verify_agent_in_tenant` for tenant-wide keys) to decide which body
/// `agent_id` is acceptable.
pub(crate) enum AuthSource {
    Jwt {
        agent_id: String,
        claims: std::sync::Arc<agentum_identity::passport::AgentClaims>,
    },
    ApiKey,
}

/// Handler-level auth fork for `/audit/ingest{,/batch}`. Tries the
/// existing Bearer-JWT path first (the gateway audit shipper at
/// `agentum-gateway/src/policy_sync.rs:349-382` is a live caller and must
/// stay byte-identical), then falls back to the SDK-plane `X-API-Key` path.
/// The API-key path mirrors `api_key_middleware` in YAML/HMAC ordering and
/// rejects empty-tenant DB keys.
pub(crate) async fn resolve_audit_identity(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(OperatorIdentity, AuthSource), ApiError> {
    // 1. JWT path — preserved byte-identically. Anti-spoof: body.agent_id is
    //    ignored downstream when AuthSource::Jwt is chosen.
    if let Ok(token) = extract_bearer(headers) {
        let claims = state.verifier.verify(token).await.map_err(|_| {
            ApiError(AgentumError::PermissionDenied(
                "invalid or expired agent JWT".into(),
            ))
        })?;
        // Synthesize an `OperatorIdentity` so the rest of the handler has a
        // single shape to read tenant_id from. Role/email are not used on
        // the JWT path (`actor` is built from `claims.sub`); we set them to
        // sentinel values that would never authorize anything if leaked
        // into a downstream RBAC check.
        let identity = OperatorIdentity {
            email: claims.sub.clone(),
            role: OperatorRole::Viewer,
            // Agent JWTs are never platform identities (RBAC-03a, R-THREAD).
            platform_role: PlatformRole::None,
            tenant_id: claims.tenant_id.clone(),
            agent_scope: Some(claims.agent_id.clone()),
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
        };
        return Ok((
            identity,
            AuthSource::Jwt {
                agent_id: claims.agent_id.clone(),
                claims,
            },
        ));
    }

    // 2. API-key path. Only attempted when `X-API-Key` is present —
    //    `/audit/ingest` does NOT accept the bare `X-Agentum-Operator` HMAC
    //    path that the management API uses. When `X-API-Key` is present,
    //    resolve via the same helpers `api_key_middleware` uses.
    let api_key_owned = headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    if let Some(api_key) = api_key_owned.as_deref().filter(|v| !v.is_empty()) {
        // YAML/HMAC config-file keys first (mirrors api_key_middleware order).
        if let Some(identity) = resolve_operator_identity(
            Some(api_key),
            None,
            &state.api_keys,
            &state.operator_secret,
            state.allow_system_tenant_operators,
        ) {
            check_key_expiration(&identity)?;
            if identity.tenant_id.is_empty() {
                return Err(ApiError(AgentumError::EmptyTenantOnDbKey));
            }
            return Ok((identity, AuthSource::ApiKey));
        }

        // DB-backed keys (the runtime-provisioning path).
        match verify_db_api_key(api_key, &state.pool).await {
            Ok(Some((_, identity))) => {
                if identity.tenant_id.is_empty() {
                    return Err(ApiError(AgentumError::EmptyTenantOnDbKey));
                }
                check_key_expiration(&identity)?;
                return Ok((identity, AuthSource::ApiKey));
            }
            Ok(None) => { /* fall through to 401 */ }
            Err(e) => {
                tracing::warn!(error = %e, "audit ingest: db api key lookup failed");
            }
        }
    }

    Err(ApiError(AgentumError::PermissionDenied(
        "missing agent Bearer token".into(),
    )))
}

/// Per-event guard that turns the resolved `AuthSource` plus optional
/// body `agent_id` into the canonical agent_id used for the audit row.
/// JWT path: claim wins (anti-spoof). API-key
/// path: scoped keys must match scope; tenant-wide keys must point at an
/// agent owned by the caller's tenant.
pub(crate) async fn resolve_event_agent_id(
    state: &AppState,
    auth_source: &AuthSource,
    identity: &OperatorIdentity,
    body_agent_id: Option<&str>,
) -> Result<String, ApiError> {
    match (auth_source, body_agent_id) {
        // JWT claim wins — body.agent_id is intentionally discarded.
        (AuthSource::Jwt { agent_id, .. }, _) => Ok(agent_id.clone()),
        (AuthSource::ApiKey, Some(claimed)) => {
            if identity.agent_scope.is_some() {
                require_agent_scope_match(identity, claimed)?;
            } else {
                verify_agent_in_tenant(state, claimed, &identity.tenant_id).await?;
            }
            Ok(claimed.to_string())
        }
        (AuthSource::ApiKey, None) => Err(ApiError(AgentumError::Config(
            "agent_id required for api-key auth".into(),
        ))),
    }
}

/// Header (case-insensitive) that signals the Admin caller wants to skip
/// SDK-detail sanitization. Only `true` (case-insensitive) enables the
/// bypass; any other value is treated as absent.
const AUDIT_RAW_HEADER: &str = "x-agentum-audit-raw";

// ─── Handler ──────────────────────────────────────────────────────────────────

pub async fn ingest_audit_event(
    State(state): State<Arc<AppState>>,
    conn_info: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    ValidJson(mut req): ValidJson<AuditIngestRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Handler-level auth fork. The gateway audit shipper at
    // policy_sync.rs:349-382 still hits the JWT branch; the API-key path
    // is the SDK-plane support.
    let (identity, auth_source) = resolve_audit_identity(&state, &headers).await?;
    let tenant_id = identity.tenant_id.clone();
    // For freshness / throttle dedup we want the JWT subject when present,
    // and the operator email otherwise. Both are stable per-caller.
    let actor_for_freshness: String = match &auth_source {
        AuthSource::Jwt { claims, .. } => claims.sub.clone(),
        AuthSource::ApiKey => identity.actor(),
    };

    // Resolve canonical agent_id up-front so a malformed body fails before
    // we burn a rate-limit token or a freshness-cache slot.
    let event_agent_id =
        resolve_event_agent_id(&state, &auth_source, &identity, req.agent_id.as_deref()).await?;

    // Validate + convert identity-schema dimensions early so an oversized /
    // malformed map fails with 400 before we spend a rate-limit token.
    let dimensions = validate_and_convert_dimensions(req.dimensions.clone())?;

    // Replay-attack prevention (nonce + timestamp validation).
    // Checked BEFORE rate-limiting: nonce validation is O(1) and prevents a
    // replay attacker from exhausting the target tenant's rate-limit budget
    // using a single stolen request replayed at high frequency.
    check_freshness_headers(&headers, &state, &tenant_id, &actor_for_freshness).await?;

    // Rate-limit check (after nonce so replays are rejected cheaply).
    if let Err(retry_after) = check_audit_ingest_rate_limit(&state, &tenant_id, 1) {
        return Err(ApiError(AgentumError::RateLimitedStructured {
            retry_after_secs: retry_after as u32,
        }));
    }

    // Detail sanitization. Defense-in-depth against a
    // developer who writes `session.ingestAuditEvent({ detail: { patient_record: ... } })`
    // and stores arbitrary PII in cleartext. Admin callers can opt out with
    // `X-Agentum-Audit-Raw: true` for debugging, which emits an
    // `AuditRawBypass` audit event naming who used it.
    let bypass_override = resolve_admin_audit_raw_override(
        &headers,
        &state.operator_secret,
        state.allow_system_tenant_operators,
    )?;

    let raw_detail = req.detail.clone().unwrap_or(serde_json::json!({}));
    // Snapshot the pre-sanitize JSON for the Y07 sampler below.
    // `sanitize_detail_json` consumes its `serde_json::Value` argument
    // (walks + rewrites string leaves), so we serialise the original
    // shape here before handing it off. The clone is bounded by the
    // ingest body cap and the sampler path only operates on the
    // serialised string when it actually samples (≤1% by default).
    let raw_detail_for_health = serde_json::to_string(&raw_detail).ok();
    // US-7d-1 GAP-1: snapshot the observed-custom-MCP marker + fields from the
    // RAW (pre-sanitize) detail BEFORE `sanitize_detail_json` consumes/redacts
    // it — a `server_url`/`scope_value` that matches a DLP finding would be
    // rewritten to `[REDACTED:...]`, corrupting the proposal. `None` = not an
    // observed-custom-server event (the common case), so no clone is retained.
    let observed_custom_server_detail: Option<serde_json::Value> =
        crate::routes::mcp_proposal::is_custom_server_observed(&raw_detail)
            .then(|| raw_detail.clone());
    // GR-16 — resolve before `req.outcome` etc. are consumed below. Top-level
    // wire field wins; legacy `detail.pii_key_id` is the fallback. Stamped
    // onto the event AND forwarded to the Y07 sampler.
    let sdk_pii_key_id = resolve_pii_key_id(&req);

    let (detail_to_store, redacted_labels) = if bypass_override.is_some() {
        (raw_detail, Vec::new())
    } else {
        sanitize_detail_json(&state.dlp_detector, &state.dlp_policy, raw_detail)
    };

    // Whitelist event_type to prevent arbitrary string injection.
    let event_type: AuditEventType = req.event_type.parse().unwrap_or(AuditEventType::Unknown);

    let outcome = req.outcome.unwrap_or_else(|| "ok".into());
    let (mut risk_score, mut risk_decomposition) =
        compute_risk_with_decomposition(&event_type, &outcome);

    // Escalate risk score for denied LLM calls.
    // F-14: this runs at INGEST, before the flight-recorder chokepoint
    // canonicalizes — the inbound SDK/gateway value is still raw. Dual-accept
    // the raw `deny` and the canonical `blocked` so neither is missed during
    // the rolling-deploy back-compat window.
    if outcome == "deny" || outcome == "blocked" {
        risk_score = risk_score.max(0.75);
        // Update decomposition total to match escalated score
        if let Some(ref mut decomp) = risk_decomposition {
            decomp.total = risk_score;
        }
    }

    let event_type_str = event_type.to_string();
    // GR-27 — capture the MCP server name/url + tool before `req.resource` /
    // `req.tool` are consumed by the audit-event construction below, for the
    // mcp_sessions materialiser.
    let mcp_event_resource = req.resource.clone();
    let mcp_event_tool = req.tool.clone();
    // W14 — derive the canonical MCP server_id (detail.server_id wins, else the
    // canonical `mcp/{server_id}/{tool}` resource) to stamp the queryable
    // drift column. Pure + DB-free; `None` for non-MCP events. Computed here so
    // the (already-sanitized) detail + resource are still readable before they
    // are moved into the AuditEvent below.
    let mcp_server_id = derive_mcp_server_id(mcp_event_resource.as_deref(), Some(&detail_to_store));
    // eP0b — capture the R22 masked-prompt inputs BEFORE `req.tool` /
    // `req.resource` / `req.messages` are consumed by the AuditEvent build
    // below. `resource` carries the model on the `llm_call` event; provider
    // is recovered from the detail `host`. Emission happens after the main
    // event persists so the prompt row never blocks the primary write.
    let masked_prompt = req.messages.take().map(|msgs| {
        let model = req.resource.clone().unwrap_or_default();
        let provider = req
            .detail
            .as_ref()
            .and_then(|d| d.get("host"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        (msgs, model, provider, req.prompt_request_id.clone())
    });
    let now = chrono::Utc::now();
    let ts = parse_event_ts(req.ts.as_deref(), now);
    // Trace id resolution order:
    //   (1) explicit `trace_id` field in the SDK body (SDK observed an OTel
    //       span at emit time and passed it through),
    //   (2) `traceparent` header on the ingest request (gateway / proxy /
    //       lib instrumentation forwarded it),
    //   (3) None — non-traced request, audit row records NULL.
    let trace_id = resolve_trace_id(req.trace_id.as_deref(), &headers);

    // ── HTTP context extraction (migration 076) ──────────────────────────
    // Capture the ingest request's network context for SIEM queries and
    // PCI-DSS 10.2.1.6 (originating IP + identity of user taking action).
    // source_ip resolution order: X-Forwarded-For → X-Real-IP → socket peer.
    let source_ip = extract_source_ip_from_headers(&headers).or_else(|| {
        conn_info
            .as_ref()
            .map(|ConnectInfo(addr)| addr.ip().to_string())
    });
    let request_id = headers
        .get("x-request-id")
        .or_else(|| headers.get("x-correlation-id"))
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let user_agent = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let x_forwarded_for = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let http_context = Some(HttpContext {
        source_ip: source_ip.clone().unwrap_or_default(),
        http_method: "POST".to_string(),
        http_path: "/api/v1/audit/ingest".to_string(),
        http_status_code: 200, // Will be updated to actual status on error paths; 200 is the success case
        user_agent,
        x_forwarded_for,
        request_size_bytes: None,
        response_size_bytes: None,
        latency_ms: 0,     // Enriched post-response by middleware
        geo_country: None, // Enriched by GeoResolver in anomaly engine
    });

    // Validate detail against canonical JSON Schema if schema_version >=  "1.0".
    // Soft-fail (warning) for legacy SDKs; hard-fail (400) for schema_version >= "1.0" violations.
    if let Err(missing_fields) = state
        .audit_schema_registry
        .validate(&event_type_str, &detail_to_store)
    {
        // Check if detail declares schema_version >= "1.0" (hard-fail mode)
        let schema_version = detail_to_store
            .get("schema_version")
            .and_then(|v| v.as_str())
            .unwrap_or("0");
        let missing_str = missing_fields.join(", ");
        if schema_version != "0" && !schema_version.is_empty() {
            // Schema version >= 1.0 → hard-fail
            return Err(ApiError(AgentumError::Config(format!(
                "audit detail schema violation: missing fields: {}",
                missing_str
            ))));
        } else {
            // Legacy SDK (no schema_version or "0") → soft-fail (warning)
            tracing::warn!(
                event_type = %event_type_str,
                tenant_id = %tenant_id,
                agent_id = %event_agent_id,
                missing_fields = %missing_str,
                "legacy SDK schema violation (soft-fail)"
            );
        }
    }

    // Per-source actor + user_* projection. JWT path keeps the
    // subject + delegated user from the session JWT. API-key path
    // synthesizes an operator-style actor and leaves user_* unset — there
    // is no end-user identity attached to a service credential.
    let (actor, user_id, user_email, user_trust) = match &auth_source {
        AuthSource::Jwt { claims, .. } => (
            claims.sub.clone(),
            claims.user.as_ref().map(|u| u.id.clone()),
            claims.user.as_ref().map(|u| u.email.clone()),
            claims.user.as_ref().map(|u| u.trust.as_str().to_string()),
        ),
        AuthSource::ApiKey => (identity.actor(), None, None, None),
    };

    // Hoist the event_id so the Y07 sampler can correlate findings back
    // to the source `audit_events` row.
    let event_id = uuid::Uuid::new_v4();

    // GR-20 — mirror the batch path's user-id resolution + deterministic
    // `agent_user_id` stamping into the single-event path so one-at-a-time
    // emitters are attributed by the U01a/R32 materialiser.
    // US-3a (R4b) — canonicalize the user id BEFORE the uuid5 stamp. Precedence:
    // schema `identity_key` dim → tenant `identity_config` → raw wire id (exact
    // backward-compat). The uuid5 recipe is unchanged; only its input string.
    let canonicalization_inputs =
        load_canonicalization_inputs(&state, &tenant_id, &event_agent_id).await;
    let (resolved_event_user_id, raw_wire_user_id) = canonicalize_event_user_id(
        user_id.as_deref(),
        user_email.as_deref(),
        req.dimensions.as_ref(),
        req.user_id.as_deref(), // TB2-followup: top-level body field from PDP proxy
        canonicalization_inputs.identity_key_dim.as_deref(),
        &canonicalization_inputs.identity_config,
        require_signed_identity_enabled(),
    );
    let stamped_agent_user_id: Option<String> = resolved_event_user_id
        .as_deref()
        .and_then(|uid| derive_agent_user_id(&tenant_id, &event_agent_id, uid));

    // P3 (SUC-REWORK) — resolve the end-user tier once, BEFORE the event is
    // constructed, so it can be both stamped onto the persisted AuditEvent
    // (→ ClickHouse `audit_events.user_tier`) and reused by the agent_users
    // materialiser below. Pure (no DB calls); agent-forwarded
    // `dimensions["user_tier"]` wins, `no-login` for the anonymous case.
    // B1 — validate against the canonical vocab (closes the freeform-trust
    // hole; out-of-vocab → normalized). The audit-ingest path stays DB-read
    // free on this hot path. TODO(B1) per-agent declared vocab.
    let (event_user_tier, event_user_tier_source) = resolve_event_user_tier(
        resolved_event_user_id.as_deref(),
        req.dimensions.as_ref(),
        None,
    );

    // B2 — resolve this event's customer id from `dimensions[<primary_key>]`
    // (the customer→user→session spine). The single-event path already awaits a
    // DB read (`live_revision_for` below), so one best-effort
    // `resolve_customer_dimension_key` read is consistent; degrades to `None`.
    let event_customer_dim_key =
        crate::routes::sdk::resolve_customer_dimension_key(&state, &tenant_id, &event_agent_id)
            .await;
    let event_customer_id =
        extract_event_customer_id(req.dimensions.as_ref(), event_customer_dim_key.as_deref());

    // GR-24 — resolve the live revision governing this (tenant, agent) via
    // the 30s-TTL cache and stamp it for forensic attribution. DB errors
    // degrade soft (NULL stamp), never fail the ingest.
    let governing = state.live_revision_for(&tenant_id, &event_agent_id).await;

    // PASS2-API-01 item C — capture the action/resource for the SIEM dispatch
    // below BEFORE `req.tool` / `req.resource` are moved into the AuditEvent.
    // Web/SDK `PolicyDeny` events were never forwarded to SIEM (the endpoint
    // plane already dispatches in `endpoint_logs.rs`); this closes that gap.
    let siem_dispatch_for_deny = (event_type == AuditEventType::PolicyDeny).then(|| {
        let action = req.tool.clone().unwrap_or_default();
        let resource = req.resource.clone().unwrap_or_default();
        let request_host = source_ip.clone().unwrap_or_default();
        (action, resource, request_host)
    });

    state
        .recorder
        .emit(AuditEvent {
            event_id,
            event_type,
            ts,
            tenant_id: tenant_id.clone(),
            agent_id: event_agent_id.clone(), // JWT path: from claim (anti-spoof); API-key path: scope-checked
            session_id: req.session_id.clone(),
            actor,
            tool: req.tool.unwrap_or_default(),
            resource: req.resource.unwrap_or_default(),
            outcome: outcome.clone(),
            rule_id: None,
            risk_score,
            risk_decomposition,
            detail: detail_to_store,
            // TB2-followup — stamp the persisted `user_id` column from the
            // merged resolution (JWT > dimensions > PDP body field), not the
            // JWT-only local. JWT still wins inside `resolve_event_user_id`,
            // so anti-spoof is preserved; this populates the column for the
            // API-key/proxy plane where the JWT-only `user_id` was always None.
            user_id: resolved_event_user_id.clone(),
            user_email,
            user_trust,
            // GR-20 — deterministic uuid5(tenant:agent:user) so the U01a/R32
            // materialiser can attribute single-event emitters. `None` when
            // no end-user id resolved (event stays unattributed).
            agent_user_id: stamped_agent_user_id,
            // P3 (SUC-REWORK) — stamp the resolved end-user tier so it reaches
            // ClickHouse `audit_events.user_tier` (filterable in audit /
            // dashboards; feeds user-behavior analysis). `no-login` for
            // anonymous events even with no agent_users row.
            user_tier: event_user_tier.clone(),
            // W14 — canonical MCP server_id for the drift/promote loop's
            // queryable column. `None` (→ '') for non-MCP events.
            mcp_server_id: mcp_server_id.clone(),
            // GR-16 — Y06 PII-secret fingerprint, top-level wire field with
            // legacy detail fallback. Previously always NULL on this path.
            pii_key_id: sdk_pii_key_id.clone(),
            // GR-24 — live revision governing this event (manifest hash hex).
            governing_revision_id: governing.as_ref().map(|(id, _)| *id),
            governing_revision_hash: governing.as_ref().map(|(_, h)| h.clone()),
            resource_id: req.resource_id.clone(),
            trace_id: trace_id.clone(),
            // ── Migration 076: HTTP context from ingest boundary ──────────
            source_ip,
            request_id,
            http_context,
            // Explicit field-sets so values survive instead of being
            // overwritten by AuditEvent::default()'s empty strings / None.
            policy_hash: req.policy_hash.clone().unwrap_or_default(),
            decision_source: req.decision_source.clone().unwrap_or_default(),
            span_id: req.span_id.clone(),
            parent_span_id: req.parent_span_id.clone(),
            // Pass the dedicated cache/HITL columns through verbatim.
            // `AuditEvent::default()` zeroes them; explicit assignment is
            // required so SDK-supplied values survive the struct-update
            // fallthrough below.
            hitl_grant_id: req.hitl_grant_id,
            cache_hit: req.cache_hit,
            // eP1a — per-request governed-turn correlation id from the R22
            // proxy. Default is None; explicit assignment so the caller value
            // survives the struct-update fallthrough.
            turn_id: req.turn_id.clone(),
            // eP1b — governed-turn latency (ms) from the R22 proxy. Default is
            // None; explicit assignment so the caller value survives the
            // struct-update fallthrough.
            latency_ms: req.latency_ms,
            // eP1f — governed-turn token counts + best-effort cost from the R22
            // proxy carrier. Default is None; explicit assignment so the caller
            // values survive the struct-update fallthrough.
            prompt_tokens: req.prompt_tokens,
            completion_tokens: req.completion_tokens,
            cost_usd: req.cost_usd,
            // Identity-schema dimensions resolved agent/PDP-side. Bypass the
            // PII redactor by design — values are identity references (IDs),
            // not free text (same as central-internal dim emission). Default
            // is an empty map; explicit assignment so SDK values survive the
            // struct-update fallthrough.
            dimensions,
            ..AuditEvent::default()
        })
        .await;

    // US-7d-1 GAP-1: observe→proposal upsert on the R22/web-agent plane. The
    // R22 fence ships `mcp_tool_deny` tagged `detail.custom_server_observed`
    // through THIS single-event ingest path; without this the observed custom
    // server was denied + audited but no pending `mcp_server_proposals` row was
    // created, so the operator never saw it to govern. Idempotent + best-effort:
    // the audit row above already committed, so a proposal-upsert failure only
    // logs. Marker + fields sourced from the RAW pre-sanitize detail (above) so
    // the DLP redactor cannot corrupt them.
    if let Some(raw) = &observed_custom_server_detail {
        if let Err(e) = crate::routes::mcp_proposal::upsert_observed_mcp_proposal(
            &state.pool,
            &tenant_id,
            &event_agent_id,
            raw,
        )
        .await
        {
            tracing::warn!(
                error = %e,
                agent_id = %event_agent_id,
                "US-7d-1: observed-custom-MCP proposal upsert failed on R22 single-ingest (best-effort; audit already committed)"
            );
        }
    }

    // eP0b — persist the R22 masked request prompt as a dedicated
    // `llm_prompt_observed` row (prompt parity with the SDK). Runs after the
    // primary event so it never delays the main write; content is already
    // redacted by the producer.
    if let Some((messages, model, provider, prompt_request_id)) = masked_prompt {
        // `actor` was moved into the primary event above; the single-handler
        // build doesn't retain it. Re-derive the same actor string from the
        // auth source for the prompt row's `actor` field.
        let prompt_actor = match &auth_source {
            AuthSource::Jwt { claims, .. } => claims.sub.clone(),
            AuthSource::ApiKey => identity.actor(),
        };
        emit_masked_prompt_observed(
            &state,
            &tenant_id,
            &event_agent_id,
            &req.session_id,
            &prompt_actor,
            resolved_event_user_id.as_deref(),
            prompt_request_id.as_deref(),
            messages,
            &model,
            &provider,
            ts,
        );
    }

    // PASS2-API-01 item C — fire-and-forget SIEM dispatch for web/SDK
    // PolicyDeny events, mirroring the endpoint plane
    // (`endpoint_logs.rs::route_alertable_events_to_siem`). The
    // compliance-fanout PolicyDeny skip in `lib.rs` prevents double-send.
    if let Some((action, resource, request_host)) = siem_dispatch_for_deny {
        use agentum_lifecycle::siem::{NotificationTrigger, PolicyDenyEvent};
        state
            .siem_dispatcher
            .dispatch(NotificationTrigger::PolicyDeny(PolicyDenyEvent {
                tenant_id: tenant_id.clone(),
                agent_id: event_agent_id.clone(),
                session_id: req.session_id.clone(),
                action,
                resource,
                cedar_policy_id: None,
                request_host,
                timestamp: ts,
                request_summary: "policy deny ingested via /audit/ingest".to_string(),
            }));
    }

    // Y07 — server-side redaction-health sampler. Off the hot path: fire
    // and forget. The original ingest response returns BEFORE the sampler
    // INSERTs land, so findings can lag the source `audit_events` row by
    // tens-of-milliseconds to a few seconds (documented in the spec
    // § Risk). Bypass mode skips the sampler — the caller explicitly
    // opted into raw-mode and there is nothing to "miss".
    if bypass_override.is_none() {
        if let Some(raw_json) = raw_detail_for_health {
            spawn_pii_health_sampler(
                state.clone(),
                tenant_id.clone(),
                event_agent_id.clone(),
                event_id.to_string(),
                raw_json,
                sdk_pii_key_id.clone(),
            );
        }
    }

    // R57/GR-20 — materialise Postgres sessions + canonical `agent_users` for
    // single-event emitters, mirroring the batch path. `upsert_sdk_session`
    // detaches its own `tokio::spawn`; a Postgres error never fails the ingest.
    // The end-user tier was resolved once above (reused here; not recomputed).
    if let Some(uid) = &resolved_event_user_id {
        // US-3b (R1b): encrypt the R22-lifted RAW display value once under the
        // central cipher; fill-once into `encrypted_display_name` on both the
        // row-materialise and the session-link paths.
        let enc_display_name = encrypt_display_name(&state, req.display_name_plain.as_deref());
        // P0a/P1 — always materialise the canonical agent_users row (idempotent;
        // fills/keeps the tier) so the user is governable in /agents/:id/users
        // (was split-brain: stamped in audit, absent from the registry).
        crate::routes::sdk::materialize_agent_user(
            &state,
            &event_agent_id,
            &tenant_id,
            uid,
            event_user_tier.as_deref(),
            event_user_tier_source.as_deref(),
            event_customer_id.as_deref(),
            enc_display_name.clone(),
        );
        // Additionally link the session when present; the session-row insert is
        // an idempotent no-op when already created.
        if !req.session_id.is_empty() {
            crate::routes::sdk::upsert_sdk_session(
                &state,
                &event_agent_id,
                &tenant_id,
                &req.session_id,
                Some(uid),
                event_user_tier.as_deref(),
                event_user_tier_source.as_deref(),
                event_customer_id.as_deref(),
                enc_display_name,
            );
        }
        // US-3a (R4b) — late-binding stitch: when this event canonicalized to a
        // different string than the raw wire id it carried (opaque-id-then-email),
        // record the alias→canonical edge + fill `merged_from`. No-op when equal.
        if let Some(raw) = &raw_wire_user_id {
            record_user_alias(&state, &tenant_id, &event_agent_id, raw, uid);
        }
    }

    // GR-26 — materialise SDK-plane interception-health (Overview `last_seen` +
    // request counts) from the audit stream. Inproc agents govern locally and
    // only ship audit; they never hit `/sdk/evaluate-tool-call`, so without
    // this the Overview shows "no traffic seen" forever and the >5min banner
    // misfires. Gated to the API-key (SDK) plane so the gateway's `https-proxy`
    // `traffic_mode` is never clobbered (the gateway shipper uses the JWT path).
    if matches!(auth_source, AuthSource::ApiKey) {
        let request_delta = i64::from(is_request_initiating(&event_type_str));
        crate::routes::sdk::touch_interception_health(&state, &event_agent_id, request_delta);
    }

    // GR-27 — materialise the Postgres `mcp_sessions` table from inproc MCP
    // audit events so the console MCP sessions tab populates for agents that
    // govern locally: the SDK ships `mcp_tool_call` / `mcp_tool_deny` to
    // `/audit/ingest` (the tool-calls tab reads those from ClickHouse) but never
    // calls the MCP gateway or `POST /mcp/tool-calls`, so `mcp_sessions` stayed
    // empty. Same best-effort spawn as GR-26. `resource` carries the MCP server
    // name/url from the SDK; falls back to "mcp" for SDKs that don't set it.
    if matches!(auth_source, AuthSource::ApiKey)
        && is_mcp_tool_event(&event_type_str, mcp_event_tool.as_deref().unwrap_or(""))
        && !req.session_id.is_empty()
        // BUG-4: the R22 (`decision_source == "proxy"`) plane counts via the
        // explicit session report; skip the materialiser increment there.
        && materialiser_owns_mcp_session(req.decision_source.as_deref())
    {
        let mcp_sessions = state.mcp_sessions.clone();
        let mcp_server_store = state.mcp_server_store.clone();
        let mcp_session_id = req.session_id.clone();
        let mcp_agent_id = event_agent_id.clone();
        let mcp_tenant_id = tenant_id.clone();
        // BUG-3: the canonical `mcp/{server_id}/{tool}` resource (or an explicit
        // `detail.server_id`) resolves DIRECTLY to the registered server_id;
        // never persist the raw resource path as the session's "Server" URL.
        let canonical_server_id = mcp_server_id.clone();
        let resource_is_canonical = mcp_event_resource
            .as_deref()
            .map(|r| r.starts_with("mcp/"))
            .unwrap_or(false);
        let server_url = if resource_is_canonical {
            // We have no real upstream URL on this plane — leave it empty rather
            // than storing the resource path (which showed as a bogus "Server").
            String::new()
        } else {
            mcp_event_resource
                .clone()
                .filter(|r| !r.is_empty())
                // Fall back to the server ident parsed from the wire-form tool
                // name (see `extract_mcp_ident_from_tool`) so the session links
                // to the registered server instead of the opaque `"mcp"`.
                .or_else(|| {
                    mcp_event_tool
                        .as_deref()
                        .and_then(extract_mcp_ident_from_tool)
                        .map(str::to_string)
                })
                .unwrap_or_else(|| "mcp".to_string())
        };
        tokio::spawn(async move {
            if let Err(e) = mcp_sessions
                .upsert_and_increment(&mcp_session_id, &mcp_agent_id, &server_url, &mcp_tenant_id)
                .await
            {
                tracing::warn!(session_id = %mcp_session_id, agent_id = %mcp_agent_id,
                    error = %e, "mcp-sessions materialisation: upsert failed");
            }
            // MCP-REDESIGN Phase 1 + BUG-3: link the canonical registered
            // server_id so Sessions/Reach join to the SAME server an operator
            // authorized. Prefer the id derived directly from the canonical
            // resource/detail; else resolve the observed URL/alias, tenant-
            // scoped. Best-effort; None = the server isn't registered.
            let server_id = match canonical_server_id {
                Some(id) => Some(id),
                None => {
                    mcp_server_store
                        .resolve_server_id(&mcp_tenant_id, &server_url)
                        .await
                }
            };
            if let Some(server_id) = server_id {
                if let Err(e) = mcp_sessions
                    .set_session_server_id(&mcp_session_id, &mcp_tenant_id, &server_id)
                    .await
                {
                    tracing::warn!(session_id = %mcp_session_id,
                        error = %e, "mcp-sessions materialisation: server_id back-fill failed");
                }
            }
        });
    }

    if let Some(op) = &bypass_override {
        emit_raw_bypass_event(
            &state,
            &tenant_id,
            &event_agent_id,
            &req.session_id,
            op,
            /* event_count = */ 1,
            /* would_have_redacted = */ &[],
        )
        .await;
    }

    // Prometheus: count every ingested event by type and outcome so dashboards
    // and alerts can track audit pipeline throughput and policy decision rates.
    metrics::counter!(
        "agentum_audit_events_ingested_total",
        "event_type" => event_type_str,
        "outcome"    => outcome,
    )
    .increment(1);

    // Notify SSE subscribers that new audit data exists.
    // Send error means no live subscribers — that's fine, ignore.
    let _ = state.audit_tx.send(());

    let mut response = serde_json::json!({ "ok": true });
    // Surface the sanitization outcome so SDK clients can log/warn when
    // their developers accidentally embed PII. Absent field preserves
    // byte-level compat with older callers that only check `ok`.
    if !redacted_labels.is_empty() {
        response["sanitized"] = serde_json::json!(true);
        response["redacted_labels"] = serde_json::json!(redacted_labels);
    } else if bypass_override.is_some() {
        response["sanitized"] = serde_json::json!(false);
        response["raw_bypass"] = serde_json::json!(true);
    }
    Ok(Json(response))
}

// ─── Batch ingest ─────────────────────────────────────────────────────────────
//
// Used by the gateway-embedded `policy_sync` shipper (standalone
// transparent-proxy mode) to ship buffered events in one round-trip instead
// of N. Same Bearer-JWT auth as `/audit/ingest`; events all share the JWT's
// agent_id (tamper-safe).

#[derive(Debug, Deserialize)]
pub struct BatchIngestPayload {
    pub events: Vec<AuditIngestRequest>,
}

pub async fn ingest_audit_events_batch(
    State(state): State<Arc<AppState>>,
    conn_info: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    ValidJson(payload): ValidJson<BatchIngestPayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Handler-level auth fork. The gateway audit shipper uses the JWT
    // path; the API-key path is the SDK-plane support.
    let (identity, auth_source) = resolve_audit_identity(&state, &headers).await?;
    let tenant_id = identity.tenant_id.clone();
    let actor_for_freshness: String = match &auth_source {
        AuthSource::Jwt { claims, .. } => claims.sub.clone(),
        AuthSource::ApiKey => identity.actor(),
    };

    let total = payload.events.len();
    if total == 0 {
        return Ok(Json(serde_json::json!({ "ingested": 0 })));
    }

    // Resolve per-event agent_ids up-front. All-or-nothing semantics: a
    // single mismatched/missing agent_id rejects the whole batch (matches
    // the existing schema-violation hard-fail behaviour below).
    let mut resolved_agent_ids: Vec<String> = Vec::with_capacity(total);
    for ev in &payload.events {
        resolved_agent_ids.push(
            resolve_event_agent_id(&state, &auth_source, &identity, ev.agent_id.as_deref()).await?,
        );
    }

    // Per-source actor + user_* projection. Same rationale as the single-
    // event handler: JWT carries delegated user identity; API-key does not.
    let (actor, user_id, user_email, user_trust) = match &auth_source {
        AuthSource::Jwt { claims, .. } => (
            claims.sub.clone(),
            claims.user.as_ref().map(|u| u.id.clone()),
            claims.user.as_ref().map(|u| u.email.clone()),
            claims.user.as_ref().map(|u| u.trust.as_str().to_string()),
        ),
        AuthSource::ApiKey => (identity.actor(), None, None, None),
    };

    // Replay-attack prevention (nonce + timestamp validation).
    // Checked first so replay attackers cannot exhaust rate-limit budget
    // using a single replayed request.
    check_freshness_headers(&headers, &state, &tenant_id, &actor_for_freshness).await?;

    // Rate-limit check for the entire batch.
    if let Err(retry_after) = check_audit_ingest_rate_limit(&state, &tenant_id, total) {
        return Err(ApiError(AgentumError::RateLimitedStructured {
            retry_after_secs: retry_after as u32,
        }));
    }

    let bypass_override = resolve_admin_audit_raw_override(
        &headers,
        &state.operator_secret,
        state.allow_system_tenant_operators,
    )?;

    // Resolve source IP once for the entire batch.
    let batch_source_ip = extract_source_ip_from_headers(&headers).or_else(|| {
        conn_info
            .as_ref()
            .map(|ConnectInfo(addr)| addr.ip().to_string())
    });
    tracing::info!(
        source_ip = ?batch_source_ip,
        conn_info_present = conn_info.is_some(),
        batch_size = payload.events.len(),
        "audit_ingest_batch: resolved source_ip"
    );

    // Task 4.2 (audit + alert hierarchy, Phase 4) — resolve `project_id`
    // from `agent_id` once per batch. The ClickHouse `audit_events.project_id`
    // column already exists (Task 4.1, runtime DDL in
    // `crates/agentum-audit/src/store.rs`); this populates it at ingest so
    // the upcoming P1 risk-aggregation roll-up can scope per-project.
    //
    // Fail-soft: if the lookup errors, events still flow with `project_id=None`.
    // The single-event handler will get its own resolver in a follow-up; this
    // task is intentionally scoped to the batch path.
    let project_id_resolution: std::collections::HashMap<String, String> =
        if resolved_agent_ids.is_empty() {
            std::collections::HashMap::new()
        } else {
            use sqlx::Row;
            let ids_csv = resolved_agent_ids.join(",");
            let rows = sqlx::query(
                "SELECT agent_id::text AS agent_id, project_id::text AS project_id \
             FROM agents \
             WHERE tenant_id = $1 \
               AND agent_id::text = ANY(string_to_array($2, ',')) \
               AND project_id IS NOT NULL",
            )
            .bind(&tenant_id)
            .bind(&ids_csv)
            .fetch_all(&state.pool)
            .await
            .unwrap_or_default();
            rows.iter()
                .filter_map(|r| {
                    Some((
                        r.try_get::<String, _>("agent_id").ok()?,
                        r.try_get::<String, _>("project_id").ok()?,
                    ))
                })
                .collect()
        };

    let now = chrono::Utc::now();
    let mut aggregated_labels: BTreeSet<String> = BTreeSet::new();
    // Track the last session id we saw so the aggregate bypass event can
    // name one even though a batch may theoretically span sessions.
    let mut last_session_id: Option<String> = None;
    // Last agent_id seen, used by the bypass-event emit at the end
    // of the batch. JWT path: equal for every event. API-key path: may
    // legitimately vary per-event for tenant-wide keys.
    let mut last_agent_id: Option<String> = None;
    // R57 — collect distinct `(agent_id, session_id, user_id)` triples so the
    // R22-proxy / SDK-direct telemetry materialises a Postgres `sessions` row
    // + a canonical `agent_users` row (the Users module reads those). Deduped
    // per batch so a 50-event single-user batch fires one upsert. Both
    // `session_id` and `user_id` must be non-empty. The user identity for the
    // API-key/proxy plane arrives in the `dimensions` map (key `user_id`),
    // since the top-level `user_id` is JWT-only; the JWT-resolved value (when
    // present) wins. The upsert is fired AFTER the batch persists, off the
    // hot path, so a Postgres hiccup never blocks or fails the audit write.
    // BUG-A — keyed by `(agent_id, session_id, user_id)` → `(tier, tier_source)`
    // so the session-bound materialise threads the agent-forwarded tier through
    // `upsert_sdk_session` instead of dropping it (previously a `BTreeSet` with
    // no tier, so session-created `agent_users` rows were left `tier=NULL`).
    let mut session_user_pairs: SessionUserPairs = BTreeMap::new();
    // P0a — end-users attributed in this batch that carry NO session_id. The
    // session-linked users in `session_user_pairs` materialise via
    // `upsert_sdk_session`; this set covers the session-less remainder so they
    // still become governable `agent_users` rows (was split-brain attribution).
    // P1 — keyed by `(agent_id, user_id)` → `(tier, tier_source)` so the
    // post-loop materialise stamps the agent-forwarded tier (last-writer-wins
    // per user within the batch).
    // B2: value tuple is `(tier, tier_source, customer_id)` (see SessionUserPairs).
    let mut user_only_to_materialize: UserMaterializeMap = BTreeMap::new();
    // B2 — memoize each agent's customer dimension key
    // (`identity_model.primary_key`) so the batch loop resolves it at most once
    // per distinct agent (lightweight; the common R22-shipper batch is
    // single-agent) instead of a per-event DB read.
    let mut customer_dim_key_by_agent: BTreeMap<String, Option<String>> = BTreeMap::new();
    // US-3a (R4b) — memoize each agent's canonicalization inputs (schema
    // `identity_key` dim + tenant `identity_config`) so the batch loop resolves
    // them at most once per distinct agent (one schema read + one
    // tenant_settings read), never per event. Mirrors `customer_dim_key_by_agent`.
    let mut canonicalization_inputs_by_agent: BTreeMap<String, CanonicalizationInputs> =
        BTreeMap::new();
    // US-3a — the require-signed posture is process-wide; read the env flag once
    // per batch rather than per event.
    let require_signed = require_signed_identity_enabled();
    // GR-26 — per-agent count of request-initiating events in this batch, used
    // to materialise SDK-plane interception-health (Overview last_seen +
    // request counts) after the batch persists. Every agent seen is keyed
    // (delta 0) so `last_seen` refreshes even for sub-event-only batches.
    let mut health_request_counts: BTreeMap<String, i64> = BTreeMap::new();
    // GR-27 — one (session_id, agent_id, server_url, canonical_server_id) tuple
    // per MCP tool-call event in this batch, used to materialise `mcp_sessions`
    // after the batch persists (one increment per call so `tools_called` is
    // accurate). The 4th element (BUG-3) is the canonical registered server_id
    // when the event carried a canonical resource / `detail.server_id`.
    let mut mcp_session_upserts: Vec<(String, String, String, Option<String>)> = Vec::new();
    for (mut req, event_agent_id) in payload.events.into_iter().zip(resolved_agent_ids) {
        last_agent_id = Some(event_agent_id.clone());
        // eP0b — capture the R22 masked-prompt inputs BEFORE `req.tool` /
        // `req.resource` / `req.messages` are consumed by the AuditEvent build
        // below. The R22 shipper uses THIS batch endpoint, so this is the
        // primary prompt-capture path. `resource` carries the model on the
        // `llm_call` event; provider is recovered from the detail `host`.
        let masked_prompt = req.messages.take().map(|msgs| {
            let model = req.resource.clone().unwrap_or_default();
            let provider = req
                .detail
                .as_ref()
                .and_then(|d| d.get("host"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            (
                msgs,
                model,
                provider,
                req.prompt_request_id.clone(),
                req.session_id.clone(),
            )
        });
        // Resolve this event's end-user id: JWT-delegated `user_id` wins;
        // otherwise the proxy/SDK-supplied `dimensions["user_id"]`. Computed
        // once here and reused for both the `agent_users` upsert (R57) and the
        // R59 deterministic `agent_user_id` stamp below.
        // US-3a (R4b) — canonicalize (schema identity_key → identity_config →
        // raw wire). Inputs memoized per agent so the batch stays at one schema
        // + one tenant_settings read per distinct agent (not per event).
        let canonicalization_inputs = match canonicalization_inputs_by_agent.get(&event_agent_id) {
            Some(c) => c.clone(),
            None => {
                let c = load_canonicalization_inputs(&state, &tenant_id, &event_agent_id).await;
                canonicalization_inputs_by_agent.insert(event_agent_id.clone(), c.clone());
                c
            }
        };
        let (resolved_event_user_id, raw_wire_user_id): (Option<String>, Option<String>) =
            canonicalize_event_user_id(
                user_id.as_deref(),
                user_email.as_deref(),
                req.dimensions.as_ref(),
                req.user_id.as_deref(), // TB2-followup: top-level body field from PDP proxy
                canonicalization_inputs.identity_key_dim.as_deref(),
                &canonicalization_inputs.identity_config,
                require_signed,
            );
        // P1 — resolve this event's end-user tier (agent-forwarded
        // `dimensions["user_tier"]` wins; `no-login` fallback for anonymous).
        // B1 — enum-validate against the canonical vocab (out-of-vocab →
        // normalized). This is the batch hot path (loops over events, possibly
        // across agents), so no per-event schema read. TODO(B1) per-agent
        // declared vocab.
        let (event_user_tier, event_user_tier_source) = resolve_event_user_tier(
            resolved_event_user_id.as_deref(),
            req.dimensions.as_ref(),
            None,
        );
        // B2 — resolve this event's customer id from `dimensions[<primary_key>]`.
        // The customer dimension key is memoized per agent so a multi-event batch
        // costs at most one `identity_models` read per distinct agent (best-effort).
        let event_customer_id = {
            let key = match customer_dim_key_by_agent.get(&event_agent_id) {
                Some(k) => k.clone(),
                None => {
                    let k = crate::routes::sdk::resolve_customer_dimension_key(
                        &state,
                        &tenant_id,
                        &event_agent_id,
                    )
                    .await;
                    customer_dim_key_by_agent.insert(event_agent_id.clone(), k.clone());
                    k
                }
            };
            extract_event_customer_id(req.dimensions.as_ref(), key.as_deref())
        };
        if let Some(uid) = resolved_event_user_id.clone() {
            // US-3a (R4b) — late-binding stitch: when the canonical id differs
            // from the raw wire id this event carried, record the alias edge +
            // fill `merged_from`. No-op when equal (the raw-wire path). Fired
            // per event but idempotent + deduped on the unique key.
            if let Some(raw) = &raw_wire_user_id {
                record_user_alias(&state, &tenant_id, &event_agent_id, raw, &uid);
            }
            // US-3b (R1b): encrypt this event's RAW display value (if any) under
            // the central cipher. Threaded into the per-user tuple so the batch
            // materialiser fills `encrypted_display_name` fill-once.
            let enc_display_name = encrypt_display_name(&state, req.display_name_plain.as_deref());
            if !req.session_id.is_empty() {
                let entry = session_user_pairs
                    .entry((event_agent_id.clone(), req.session_id.clone(), uid))
                    .or_insert_with(|| {
                        (
                            event_user_tier.clone(),
                            event_user_tier_source.clone(),
                            event_customer_id.clone(),
                            None,
                        )
                    });
                // Within-batch fill-once: keep a display name already captured by
                // an earlier event for this user; only fill when still empty.
                if entry.3.is_none() {
                    entry.3 = enc_display_name;
                }
            } else {
                let entry = user_only_to_materialize
                    .entry((event_agent_id.clone(), uid))
                    .or_insert_with(|| {
                        (
                            event_user_tier.clone(),
                            event_user_tier_source.clone(),
                            event_customer_id.clone(),
                            None,
                        )
                    });
                if entry.3.is_none() {
                    entry.3 = enc_display_name;
                }
            }
        }
        // R59 — stamp a deterministic `agent_user_id` on every user-bound event
        // BEFORE it persists to ClickHouse, so the hourly U01a/R32 materialiser
        // (which `GROUP BY (agent_id, agent_user_id)` and drops empty ids) can
        // attribute proxy/SDK traffic to the canonical `agent_users` row. `None`
        // when no end-user id resolved (event stays unattributed). The request
        // payload has no wire-level `agent_user_id`, so there is no caller value
        // to clobber.
        let stamped_agent_user_id: Option<String> = resolved_event_user_id
            .as_deref()
            .and_then(|uid| derive_agent_user_id(&tenant_id, &event_agent_id, uid));
        // GR-16 — top-level wire field wins; legacy `detail.pii_key_id`
        // fallback. The batch path has no Y07 sampler — just stamp the event.
        let pii_key_id = resolve_pii_key_id(&req);
        // GR-24 — live revision governing this event. The moka cache makes the
        // hit after the first event of a given agent in-process and cheap, so
        // a per-event lookup is fine — no second per-batch memo needed.
        let governing = state.live_revision_for(&tenant_id, &event_agent_id).await;
        // Validate + convert identity-schema dimensions. All-or-nothing: a
        // single oversized/malformed map rejects the whole batch with 400,
        // mirroring the schema-violation hard-fail below.
        let dimensions = validate_and_convert_dimensions(req.dimensions.clone())?;
        // eP1c (live-found) — the R22 `llm_turn_observed` carrier payload is the
        // single source of truth: it persists directly through the normal batch
        // path below (`req.event_type` parses to `AuditEventType::LlmTurnObserved`
        // and is written like any event, keeping its proxy-built `detail`
        // {turn_id, model, provider, latency_ms, envelope_version, source} after
        // the existing `sanitize_detail_json` DLP pass). The earlier derive that
        // re-emitted a SECOND `LlmTurnObserved` row via `emit_masked_turn_observed`
        // produced duplicate rows in ClickHouse and has been removed.
        let raw_detail = req.detail.clone().unwrap_or(serde_json::json!({}));
        // US-7d-1 GAP-1: snapshot the observed-custom-MCP marker + fields from
        // the RAW (pre-sanitize) detail before `sanitize_detail_json` consumes
        // it — the DLP pass could redact a `server_url`/`scope_value` that
        // matches a finding, corrupting the proposal. `None` when not observed.
        let observed_custom_server_detail: Option<serde_json::Value> =
            crate::routes::mcp_proposal::is_custom_server_observed(&raw_detail)
                .then(|| raw_detail.clone());
        let (detail_to_store, labels) = if bypass_override.is_some() {
            (raw_detail, Vec::new())
        } else {
            sanitize_detail_json(&state.dlp_detector, &state.dlp_policy, raw_detail)
        };
        for label in &labels {
            aggregated_labels.insert((*label).to_string());
        }

        let event_type: AuditEventType = req.event_type.parse().unwrap_or(AuditEventType::Unknown);
        // GR-26 — track this agent for the post-batch interception-health update;
        // count only request-initiating event types toward the request counter.
        let health_entry = health_request_counts
            .entry(event_agent_id.clone())
            .or_insert(0);
        if is_request_initiating(&req.event_type) {
            *health_entry += 1;
        }
        // GR-27 — collect MCP tool-call events for post-batch mcp_sessions
        // materialisation (one increment per call). BUG-4: skip the R22
        // (`decision_source == "proxy"`) plane — its explicit session report is
        // the single writer there, so materialising too would double-count.
        if is_mcp_tool_event(&req.event_type, req.tool.as_deref().unwrap_or(""))
            && !req.session_id.is_empty()
            && materialiser_owns_mcp_session(req.decision_source.as_deref())
        {
            // BUG-3: derive the canonical registered server_id (detail.server_id
            // wins, else the `mcp/{server_id}/{tool}` resource) and never persist
            // the raw resource path as the session's "Server" URL.
            let canonical_server_id =
                derive_mcp_server_id(req.resource.as_deref(), Some(&detail_to_store));
            let resource_is_canonical = req
                .resource
                .as_deref()
                .map(|r| r.starts_with("mcp/"))
                .unwrap_or(false);
            let server_url = if resource_is_canonical {
                String::new()
            } else {
                req.resource
                    .clone()
                    .filter(|r| !r.is_empty())
                    // Same wire-form-ident fallback as the single-event path so
                    // batched tool-calls also link to the registered server.
                    .or_else(|| {
                        req.tool
                            .as_deref()
                            .and_then(extract_mcp_ident_from_tool)
                            .map(str::to_string)
                    })
                    .unwrap_or_else(|| "mcp".to_string())
            };
            mcp_session_upserts.push((
                req.session_id.clone(),
                event_agent_id.clone(),
                server_url,
                canonical_server_id,
            ));
        }
        // W14 — derive the canonical MCP server_id for the queryable drift
        // column (detail.server_id wins, else the canonical
        // `mcp/{server_id}/{tool}` resource). Pure + DB-free; `None` for non-MCP
        // events. Computed before `req.resource` is moved into the AuditEvent.
        let mcp_server_id = derive_mcp_server_id(req.resource.as_deref(), Some(&detail_to_store));
        let outcome = req.outcome.unwrap_or_else(|| "ok".into());
        let (mut risk_score, mut risk_decomposition) =
            compute_risk_with_decomposition(&event_type, &outcome);
        if outcome == "deny" {
            risk_score = risk_score.max(0.75);
            if let Some(ref mut decomp) = risk_decomposition {
                decomp.total = risk_score;
            }
        }

        // Per-event ts when SDK supplied it; ingest-time `now` otherwise.
        // Without this, every event in a batch would collapse to a single
        // ingest-time timestamp, losing sub-second ordering for buffered
        // shippers.
        let ts = parse_event_ts(req.ts.as_deref(), now);

        let event_type_str = event_type.to_string();
        last_session_id = Some(req.session_id.clone());
        // Per-event trace id: prefer the body-supplied value
        // (SDKs emit per-event when each event was observed under a
        // distinct span); fall back to the batch-level traceparent header.
        let trace_id = resolve_trace_id(req.trace_id.as_deref(), &headers);

        // Validate detail against canonical JSON Schema.
        // Same soft-fail / hard-fail logic as single-event ingest.
        if let Err(missing_fields) = state
            .audit_schema_registry
            .validate(&event_type_str, &detail_to_store)
        {
            let schema_version = detail_to_store
                .get("schema_version")
                .and_then(|v| v.as_str())
                .unwrap_or("0");
            let missing_str = missing_fields.join(", ");
            if schema_version != "0" && !schema_version.is_empty() {
                return Err(ApiError(AgentumError::Config(format!(
                    "audit detail schema violation in batch event {}: missing fields: {}",
                    last_session_id.as_deref().unwrap_or("unknown"),
                    missing_str
                ))));
            } else {
                tracing::warn!(
                    event_type = %event_type_str,
                    tenant_id = %tenant_id,
                    agent_id = %event_agent_id,
                    missing_fields = %missing_str,
                    "legacy SDK schema violation in batch (soft-fail)"
                );
            }
        }

        // PASS2-API-01 item C — capture the SIEM dispatch inputs BEFORE the
        // `req` fields are moved into the AuditEvent. Web/SDK batch
        // `PolicyDeny` events were never forwarded to SIEM; this closes that
        // gap, mirroring `endpoint_logs.rs::route_alertable_events_to_siem`.
        let siem_dispatch_for_deny = (event_type == AuditEventType::PolicyDeny).then(|| {
            (
                event_agent_id.clone(),
                req.session_id.clone(),
                req.tool.clone().unwrap_or_default(),
                req.resource.clone().unwrap_or_default(),
            )
        });

        state
            .recorder
            .emit(AuditEvent {
                event_id: uuid::Uuid::new_v4(),
                event_type,
                ts,
                tenant_id: tenant_id.clone(),
                agent_id: event_agent_id.clone(), // JWT: from claim; API-key: scope-checked
                session_id: req.session_id,
                actor: actor.clone(),
                tool: req.tool.unwrap_or_default(),
                resource: req.resource.unwrap_or_default(),
                outcome: outcome.clone(),
                rule_id: None,
                risk_score,
                risk_decomposition,
                detail: detail_to_store,
                // TB2-followup — stamp the persisted `user_id` column from
                // the merged resolution (JWT > dimensions > PDP body field),
                // not the JWT-only batch local. JWT still wins inside
                // `resolve_event_user_id`, preserving anti-spoof; this
                // populates the column for the API-key/proxy plane.
                user_id: resolved_event_user_id.clone(),
                user_email: user_email.clone(),
                user_trust: user_trust.clone(),
                // R59 — deterministic uuid5(tenant:agent:user) so the U01a/R32
                // materialiser can attribute this row. `None` when no end-user
                // id resolved (absent case preserved); the request payload has
                // no wire-level `agent_user_id`, so there is no caller value to
                // clobber. Matches the `AuditEvent::default()` (`None`) it
                // replaces here.
                agent_user_id: stamped_agent_user_id,
                // P3 (SUC-REWORK) — stamp the resolved end-user tier so it
                // reaches ClickHouse `audit_events.user_tier`. Reuses the value
                // resolved once above; `no-login` for anonymous events.
                user_tier: event_user_tier.clone(),
                // W14 — canonical MCP server_id for the drift/promote loop's
                // queryable column. `None` (→ '') for non-MCP events.
                mcp_server_id,
                // GR-16 — Y06 PII-secret fingerprint, top-level wire field
                // with legacy detail fallback. Previously always NULL.
                pii_key_id,
                // GR-24 — live revision governing this event (manifest hash
                // hex). Cached per (tenant, agent); NULL when unresolved.
                governing_revision_id: governing.as_ref().map(|(id, _)| *id),
                governing_revision_hash: governing.as_ref().map(|(_, h)| h.clone()),
                resource_id: req.resource_id,
                trace_id,
                source_ip: batch_source_ip.clone(),
                // Explicit field-sets so values survive instead of being
                // overwritten by AuditEvent::default()'s empty strings / None.
                policy_hash: req.policy_hash.unwrap_or_default(),
                decision_source: req.decision_source.unwrap_or_default(),
                span_id: req.span_id,
                parent_span_id: req.parent_span_id,
                // Preserve per-event cache/HITL signals through the batch
                // path. Same rationale as the single-event handler above.
                hitl_grant_id: req.hitl_grant_id,
                cache_hit: req.cache_hit,
                // eP1a — per-request governed-turn correlation id from the R22
                // proxy. Preserved through the batch path same as above.
                turn_id: req.turn_id,
                // eP1b — governed-turn latency (ms) from the R22 proxy.
                // Preserved through the batch path same as above.
                latency_ms: req.latency_ms,
                // eP1f — governed-turn token counts + best-effort cost from the
                // R22 proxy carrier. Preserved through the batch path same as above.
                prompt_tokens: req.prompt_tokens,
                completion_tokens: req.completion_tokens,
                cost_usd: req.cost_usd,
                // Identity-schema dimensions, validated above. Bypass the PII
                // redactor by design (identity references, not free text).
                dimensions,
                // Task 4.2 — stamp `project_id` from the once-per-batch
                // agent_id→project_id resolution so the P1 risk-aggregation
                // roll-up (`query_risk_aggregates`) can scope per project.
                // `None` when the agent has no project binding (fail-soft).
                project_id: project_id_resolution.get(&event_agent_id).cloned(),
                ..AuditEvent::default()
            })
            .await;

        // US-7d-1 GAP-1: observe→proposal upsert on the R22/web-agent BATCH
        // plane (the R22 audit shipper batches through here). Without this the
        // observed custom server was denied + audited but no pending
        // `mcp_server_proposals` row was created, so the operator never saw it.
        // Idempotent + best-effort: a failure must never fail the audit batch
        // (rows already committed). Marker + fields from the RAW pre-sanitize
        // detail so the DLP redactor cannot corrupt them.
        if let Some(raw) = &observed_custom_server_detail {
            if let Err(e) = crate::routes::mcp_proposal::upsert_observed_mcp_proposal(
                &state.pool,
                &tenant_id,
                &event_agent_id,
                raw,
            )
            .await
            {
                tracing::warn!(
                    error = %e,
                    agent_id = %event_agent_id,
                    "US-7d-1: observed-custom-MCP proposal upsert failed on R22 batch-ingest (best-effort; audit already committed)"
                );
            }
        }

        // eP0b — persist the R22 masked request prompt as a dedicated
        // `llm_prompt_observed` row (prompt parity with the SDK). The R22
        // shipper batches through this endpoint, so this is the primary
        // capture path. Content is already redacted by the producer.
        if let Some((messages, model, provider, prompt_request_id, prompt_session_id)) =
            masked_prompt
        {
            emit_masked_prompt_observed(
                &state,
                &tenant_id,
                &event_agent_id,
                &prompt_session_id,
                &actor,
                resolved_event_user_id.as_deref(),
                prompt_request_id.as_deref(),
                messages,
                &model,
                &provider,
                ts,
            );
        }

        // PASS2-API-01 item C — fire-and-forget SIEM dispatch for batch
        // PolicyDeny events. The compliance-fanout PolicyDeny skip in `lib.rs`
        // prevents double-send.
        if let Some((deny_agent_id, deny_session_id, action, resource)) = siem_dispatch_for_deny {
            use agentum_lifecycle::siem::{NotificationTrigger, PolicyDenyEvent};
            state
                .siem_dispatcher
                .dispatch(NotificationTrigger::PolicyDeny(PolicyDenyEvent {
                    tenant_id: tenant_id.clone(),
                    agent_id: deny_agent_id,
                    session_id: deny_session_id,
                    action,
                    resource,
                    cedar_policy_id: None,
                    request_host: batch_source_ip.clone().unwrap_or_default(),
                    timestamp: ts,
                    request_summary: "policy deny ingested via /audit/batch".to_string(),
                }));
        }

        metrics::counter!(
            "agentum_audit_events_ingested_total",
            "event_type" => event_type_str,
            "outcome" => outcome,
        )
        .increment(1);
    }

    if let Some(op) = &bypass_override {
        emit_raw_bypass_event(
            &state,
            &tenant_id,
            last_agent_id.as_deref().unwrap_or(""),
            last_session_id.as_deref().unwrap_or(""),
            op,
            total,
            &[],
        )
        .await;
    }

    // R57 — materialise Postgres sessions + canonical `agent_users` from the
    // distinct user-bound pairs in this batch. Best-effort, spawned per pair:
    // `upsert_sdk_session` already detaches its own `tokio::spawn` and resolves
    // workspace/project scope + the canonical user internally, mirroring the
    // SDK-direct write path so the two converge idempotently on the same
    // deterministic `agent_user_id`. The PDP never touches Postgres — central
    // does this from the telemetry the proxy already ships. A Postgres error
    // is logged inside the spawned task and never fails the audit write.
    for (
        (pair_agent_id, pair_session_id, pair_user_id),
        (pair_tier, pair_tier_source, pair_customer_id, pair_enc_display_name),
    ) in session_user_pairs
    {
        crate::routes::sdk::upsert_sdk_session(
            &state,
            &pair_agent_id,
            &tenant_id,
            &pair_session_id,
            Some(&pair_user_id),
            pair_tier.as_deref(),
            pair_tier_source.as_deref(),
            pair_customer_id.as_deref(),
            pair_enc_display_name,
        );
    }
    // P0a — materialise canonical `agent_users` rows for batch end-users that
    // carried no session_id (session-linked users already materialise via
    // `upsert_sdk_session` above). Without this they were stamped into audit
    // but never appeared in `/agents/:id/users` — split-brain attribution.
    // P1 — carries the agent-forwarded tier (or `no-login` fallback) so the
    // materialised row is tier-stamped.
    for (
        (mat_agent_id, mat_user_id),
        (mat_tier, mat_tier_source, mat_customer_id, mat_enc_display_name),
    ) in user_only_to_materialize
    {
        crate::routes::sdk::materialize_agent_user(
            &state,
            &mat_agent_id,
            &tenant_id,
            &mat_user_id,
            mat_tier.as_deref(),
            mat_tier_source.as_deref(),
            mat_customer_id.as_deref(),
            mat_enc_display_name,
        );
    }

    // GR-26 — materialise SDK-plane interception-health from this batch's
    // telemetry, mirroring the single-event path. API-key plane only, so the
    // gateway's JWT-shipped `https-proxy` traffic_mode is never clobbered.
    if matches!(auth_source, AuthSource::ApiKey) {
        for (health_agent_id, request_delta) in health_request_counts {
            crate::routes::sdk::touch_interception_health(&state, &health_agent_id, request_delta);
        }
        // GR-27 — materialise mcp_sessions from this batch's MCP tool-call
        // events (one increment per call), mirroring the single-event path.
        for (mcp_session_id, mcp_agent_id, server_url, canonical_server_id) in mcp_session_upserts {
            let mcp_sessions = state.mcp_sessions.clone();
            let mcp_server_store = state.mcp_server_store.clone();
            let mcp_tenant_id = tenant_id.clone();
            tokio::spawn(async move {
                if let Err(e) = mcp_sessions
                    .upsert_and_increment(
                        &mcp_session_id,
                        &mcp_agent_id,
                        &server_url,
                        &mcp_tenant_id,
                    )
                    .await
                {
                    tracing::warn!(session_id = %mcp_session_id, agent_id = %mcp_agent_id,
                        error = %e, "mcp-sessions materialisation (batch): upsert failed");
                }
                // MCP-REDESIGN Phase 1 + BUG-3: link the canonical server_id —
                // prefer the id derived from the canonical resource/detail, else
                // resolve the observed URL/alias. Best-effort, tenant-scoped.
                let server_id = match canonical_server_id {
                    Some(id) => Some(id),
                    None => {
                        mcp_server_store
                            .resolve_server_id(&mcp_tenant_id, &server_url)
                            .await
                    }
                };
                if let Some(server_id) = server_id {
                    if let Err(e) = mcp_sessions
                        .set_session_server_id(&mcp_session_id, &mcp_tenant_id, &server_id)
                        .await
                    {
                        tracing::warn!(session_id = %mcp_session_id,
                            error = %e, "mcp-sessions materialisation (batch): server_id back-fill failed");
                    }
                }
            });
        }
    }

    // One ping per batch is enough — the frontend re-fetches
    // the latest page on any tick, and per-event pings would just spam
    // identical notifications.
    let _ = state.audit_tx.send(());

    let mut response = serde_json::json!({ "ingested": total });
    if !aggregated_labels.is_empty() {
        response["sanitized"] = serde_json::json!(true);
        response["redacted_labels"] =
            serde_json::json!(aggregated_labels.into_iter().collect::<Vec<_>>());
    } else if bypass_override.is_some() {
        response["sanitized"] = serde_json::json!(false);
        response["raw_bypass"] = serde_json::json!(true);
    }
    Ok(Json(response))
}

// ─── Router ───────────────────────────────────────────────────────────────────

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::post;
    axum::Router::new()
        .route("/audit/ingest", post(ingest_audit_event))
        .route("/audit/ingest/batch", post(ingest_audit_events_batch))
        // eP2b — transparently decompress `Content-Encoding: gzip` request
        // bodies (the R22 audit up-channel sends them). Uncompressed bodies
        // (older R22 / SDKs / the gateway shipper) pass through untouched, so
        // backward compatibility is preserved. Scoped to the ingest routes
        // only, not the whole API.
        //
        // This layer runs INNER of the global 1 MB `DefaultBodyLimit`
        // (`lib.rs::build_router`), so it sees the body BEFORE that limit and
        // the post-decompression JSON could exceed 1 MB. A dedicated, larger
        // body limit on the ingest sub-router bounds the expanded payload while
        // still protecting against gzip-bomb inflation.
        .layer(axum::extract::DefaultBodyLimit::max(16 * 1024 * 1024))
        .layer(tower_http::decompression::RequestDecompressionLayer::new())
}

// ─── Risk scoring ─────────────────────────────────────────────────────────────

/// Compute a 0.0–1.0 risk score from event type and outcome.
/// High-value events (policy deny, emergency revocation) score highest.
/// Session lifecycle events score 0 — they are expected and benign.
///
/// Exposed to sibling route modules (notably `launcher::batch_audit_ingest`)
/// so that every ingest path scores events consistently — the batch path
/// previously defaulted to 0.0, undermining risk-based filtering/alerting
/// for every launcher-shipped event.
///
/// Explicit arms for `LlmToolCallBlocked`, `McpToolDeny`,
/// `CapabilityExceeded`, `ShadowDetected` — previously these
/// fell through the `_ => 0.15` catch-all, under-scoring critical events.
///
/// Also returns a `RiskDecomposition` explaining where
/// the score came from. Each match arm builds a single-component decomposition
/// with `source` (Policy/Classifier/Other), `name` (event type label), and
/// `weight=1.0` (future: multi-component weighted sums for geo+anomaly+policy).
pub(crate) fn compute_risk_score(event_type: &AuditEventType, outcome: &str) -> f32 {
    compute_risk_with_decomposition(event_type, outcome).0
}

pub(crate) fn compute_risk_with_decomposition(
    event_type: &AuditEventType,
    outcome: &str,
) -> (f32, Option<RiskDecomposition>) {
    let (score, source, name) = match event_type {
        AuditEventType::EmergencyRevocation => (1.0, RiskSource::Other, "emergency_revocation"),
        AuditEventType::PromptInjectionDetected => {
            (0.95, RiskSource::Classifier, "prompt_injection_detected")
        }
        AuditEventType::PolicyDeny => (0.85, RiskSource::Policy, "policy_deny"),
        AuditEventType::McpToolDeny => (0.85, RiskSource::Policy, "mcp_tool_deny"),
        AuditEventType::LlmToolCallBlocked => (0.85, RiskSource::Policy, "llm_tool_call_blocked"),
        AuditEventType::ShadowDetected => (0.8, RiskSource::Anomaly, "shadow_detected"),
        AuditEventType::CapabilityExceeded => (0.75, RiskSource::Policy, "capability_exceeded"),
        AuditEventType::AuthFailed => (0.7, RiskSource::Anomaly, "auth_failed"),
        AuditEventType::DataRedacted => (0.6, RiskSource::Classifier, "data_redacted"),
        // F-14: ingest-time risk classification runs before the flight-recorder
        // chokepoint canonicalizes, so the inbound value is still raw. Dual-accept
        // raw `deny` and canonical `blocked`; treat both raw `ok` and canonical
        // `allowed` as the non-failure baseline for the tool_call arm.
        AuditEventType::LlmCall if outcome == "deny" || outcome == "blocked" => {
            (0.75, RiskSource::Policy, "llm_call_denied")
        }
        AuditEventType::ToolStart | AuditEventType::ToolEnd
            if outcome != "ok" && outcome != "allowed" =>
        {
            (0.4, RiskSource::Other, "tool_call_failed")
        }
        AuditEventType::PromptNearDuplicate => {
            (0.3, RiskSource::Classifier, "prompt_near_duplicate")
        }
        AuditEventType::LlmCall => (0.1, RiskSource::Other, "llm_call"),
        AuditEventType::ToolStart | AuditEventType::ToolEnd => {
            (0.05, RiskSource::Other, "tool_call")
        }
        AuditEventType::SessionStarted | AuditEventType::SessionEnded => {
            return (0.0, None); // Zero-risk: no decomposition
        }
        _ => (0.15, RiskSource::Other, "unclassified_event"),
    };

    let decomposition = if score > 0.0 {
        Some(RiskDecomposition {
            total: score,
            components: vec![RiskComponent {
                source,
                name: name.to_string(),
                score,
                weight: 1.0,
                note: None,
            }],
        })
    } else {
        None
    };

    (score, decomposition)
}

/// Parse an optional client-supplied RFC3339 timestamp into a `DateTime<Utc>`.
/// Falls back to `default_now` (typically ingest time) when the input is
/// `None`, empty, or unparseable. Used by both the single-event ingest
/// handler and the batch handler so that SDK clients which timestamp at
/// event-creation time (rather than flush time) preserve their per-event
/// ordering across a buffered batch.
pub(crate) fn parse_event_ts(
    raw: Option<&str>,
    default_now: chrono::DateTime<chrono::Utc>,
) -> chrono::DateTime<chrono::Utc> {
    let Some(s) = raw else { return default_now };
    if s.is_empty() {
        return default_now;
    }
    chrono::DateTime::parse_from_rfc3339(s)
        .map(|dt| dt.with_timezone(&chrono::Utc))
        .unwrap_or(default_now)
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

/// Return the first well-formed trace id from the SDK body or
/// the `traceparent` header. `body` wins (it was the active span at the
/// SDK emit time; the header may be a later-propagated parent).
pub(crate) fn resolve_trace_id(body: Option<&str>, headers: &HeaderMap) -> Option<String> {
    if let Some(id) = body.and_then(|s| {
        let t = s.trim();
        if t.len() == 32 && t.chars().all(|c| c.is_ascii_hexdigit()) && !t.chars().all(|c| c == '0')
        {
            Some(t.to_ascii_lowercase())
        } else {
            None
        }
    }) {
        return Some(id);
    }
    traceparent::trace_id_from_headers(headers)
}

/// Extract the best-available caller IP from standard proxy headers.
///
/// Resolution order (most specific / most trustworthy first):
///   1. `X-Forwarded-For` (first value — leftmost = original client in
///      correctly-configured reverse proxies with `proxy_set_header X-Forwarded-For $remote_addr`)
///   2. `X-Real-IP` (Nginx convention)
///   3. `CF-Connecting-IP` (Cloudflare)
///   4. `True-Client-IP` (Akamai / Cloudflare Enterprise)
///   5. `Forwarded: for=<ip>` (RFC 7239 standard — lowest priority since
///      least commonly configured correctly)
///
/// None is returned for internal requests with no proxy headers, where the
/// caller IP is expected to be populated by a future socket-peer-addr extractor.
fn extract_source_ip_from_headers(headers: &HeaderMap) -> Option<String> {
    // X-Forwarded-For may be a comma-separated list; take the first (leftmost) value.
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        let first = xff.split(',').next().map(|s| s.trim().to_string());
        if first.as_deref().map(|s| !s.is_empty()).unwrap_or(false) {
            return first;
        }
    }
    if let Some(ip) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        if !ip.is_empty() {
            return Some(ip.to_string());
        }
    }
    if let Some(ip) = headers
        .get("cf-connecting-ip")
        .and_then(|v| v.to_str().ok())
    {
        if !ip.is_empty() {
            return Some(ip.to_string());
        }
    }
    if let Some(ip) = headers.get("true-client-ip").and_then(|v| v.to_str().ok()) {
        if !ip.is_empty() {
            return Some(ip.to_string());
        }
    }
    // RFC 7239: Forwarded: for=1.2.3.4;proto=https
    if let Some(fwd) = headers.get("forwarded").and_then(|v| v.to_str().ok()) {
        for part in fwd.split(';') {
            let part = part.trim();
            if let Some(val) = part.strip_prefix("for=") {
                let clean = val
                    .trim_matches('"')
                    .trim_start_matches('[')
                    .trim_end_matches(']');
                if !clean.is_empty() {
                    return Some(clean.to_string());
                }
            }
        }
    }
    None
}

fn extract_bearer(headers: &HeaderMap) -> Result<&str, ()> {
    let auth = headers
        .get(axum::http::header::AUTHORIZATION)
        .ok_or(())?
        .to_str()
        .map_err(|_| ())?;
    auth.strip_prefix("Bearer ").ok_or(())
}

/// If `X-Agentum-Audit-Raw: true` is set, resolve the
/// caller's operator identity from `X-Agentum-Operator` and require role
/// ≥ Admin. Returns:
/// * `Ok(None)` when the header is absent or not `true` (normal path;
///   caller sanitizes).
/// * `Ok(Some(identity))` when the header is present AND the operator
///   signature verifies AND the role is Admin or SuperAdmin (bypass
///   path).
/// * `Err(PermissionDenied)` when the header requests bypass but no
///   valid Admin operator signature accompanies it — fails closed so a
///   developer cannot ship PII to cleartext storage by forgetting to
///   sign the request.
fn resolve_admin_audit_raw_override(
    headers: &HeaderMap,
    operator_secret: &[u8],
    allow_system_tenant_operators: bool,
) -> Result<Option<OperatorIdentity>, ApiError> {
    let requested = headers
        .get(AUDIT_RAW_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if !requested {
        return Ok(None);
    }

    let op_header = headers
        .get("x-agentum-operator")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ApiError(AgentumError::PermissionDenied(
                "X-Agentum-Audit-Raw=true requires an admin X-Agentum-Operator signature".into(),
            ))
        })?;

    let identity =
        verify_operator_header(op_header, operator_secret, allow_system_tenant_operators)
            .ok_or_else(|| {
                ApiError(AgentumError::PermissionDenied(
                    "X-Agentum-Audit-Raw=true requires a valid X-Agentum-Operator signature".into(),
                ))
            })?;

    if identity.role < OperatorRole::Admin {
        return Err(ApiError(AgentumError::RoleInsufficient {
            required: OperatorRole::Admin.as_str(),
            actual: identity.role.as_str(),
        }));
    }

    Ok(Some(identity))
}

// ─── Y07 — server-side redaction-health sampler ──────────────────────────
//
// Spec: `.claude/plan/issues/Y07-redaction-health-sampler.md`.
//
// Diagnostic 1% sampler that re-runs the canonical Y01 PII patterns
// against the pre-sanitize detail of an ingested audit event and records
// one row per match in the `pii_health_findings` ClickHouse table. The
// findings let operators see what the SDK pipeline missed before the
// 100% `sanitize_detail_json` defence-in-depth caught it.
//
// **Lag.** The sampler runs in a `tokio::spawn`-ed task; the ingest
// response returns immediately. A finding may appear in ClickHouse tens
// of milliseconds to a few seconds after the source `audit_events` row.
//
// **Masked sample token (OPEN-07).** Each finding stores a masked token
// (`"<8-hex-blake3-prefix>/<char_count>c"`) in `sample_token`, NOT the raw
// matched substring (`pii.md` rule 7). The token is collision-resistant
// for cross-event correlation and contains no recoverable PII. TTL on the
// table is 30 days.

/// App-level default sample rate when no per-tenant override is configured.
const PII_HEALTH_SAMPLE_RATE_DEFAULT: f64 = 0.01;

/// Test-override env var for the sampler. When set to a parseable `f64`
/// in `[0.0, 1.0]`, takes precedence over the per-tenant + app default
/// rates. Used by the integration tests (force 100% / 0%) so they don't
/// have to seed `tenant_settings`.
const PII_HEALTH_RATE_ENV: &str = "AGENTUM_PII_HEALTH_SAMPLE_RATE";

/// Resolve the effective sample rate for a tenant. Env override wins; then
/// per-tenant `tenant_settings.pii_health_sample_rate`; then app default.
/// Returns a value clamped to `[0.0, 1.0]`. Read failures fall back to
/// the app default (the sampler must never fail the ingest hot path).
async fn resolve_pii_health_sample_rate(state: &AppState, tenant_id: &str) -> f64 {
    if let Ok(s) = std::env::var(PII_HEALTH_RATE_ENV) {
        if let Ok(v) = s.parse::<f64>() {
            return v.clamp(0.0, 1.0);
        }
    }
    let row: Option<Option<f64>> = sqlx::query_scalar::<_, Option<f64>>(
        "SELECT pii_health_sample_rate FROM tenant_settings WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_optional(&state.audit_pg_pool)
    .await
    .unwrap_or(None);
    let val = row.flatten().unwrap_or(PII_HEALTH_SAMPLE_RATE_DEFAULT);
    val.clamp(0.0, 1.0)
}

/// Spawn a fire-and-forget task that resolves the per-tenant sample
/// rate, flips a coin, and (on sample-hit) scans `raw_detail_json` with
/// the canonical detector. Each match writes one row to
/// `pii_health_findings` and increments the
/// `pii_health_findings_total{pattern,severity,tenant}` counter.
fn spawn_pii_health_sampler(
    state: Arc<AppState>,
    tenant_id: String,
    agent_id: String,
    event_id: String,
    raw_detail_json: String,
    sdk_pii_key_id: Option<String>,
) {
    tokio::spawn(async move {
        let rate = resolve_pii_health_sample_rate(&state, &tenant_id).await;
        if rate <= 0.0 {
            return;
        }
        // `rand::random::<f64>()` yields [0.0, 1.0). Sample when below
        // rate so rate=1.0 always fires and rate=0.0 never fires.
        if rand::random::<f64>() >= rate {
            return;
        }
        let findings = state.dlp_detector.scan_for_health(&raw_detail_json);
        if findings.is_empty() {
            return;
        }
        for f in findings {
            tracing::warn!(
                tenant_id = %tenant_id,
                agent_id = %agent_id,
                event_id = %event_id,
                pattern = %f.pattern_id,
                field = %f.field_path,
                severity = %f.severity,
                "pii_health: SDK missed PII"
            );
            metrics::counter!(
                "pii_health_findings_total",
                "pattern"  => f.pattern_id.clone(),
                "severity" => f.severity.clone(),
                "tenant"   => tenant_id.clone(),
            )
            .increment(1);
            let row = agentum_audit::PiiHealthFinding {
                tenant_id: tenant_id.clone(),
                agent_id: agent_id.clone(),
                event_id: event_id.clone(),
                pattern_id: f.pattern_id,
                field_path: f.field_path,
                sample_token: f.sample_token,
                severity: f.severity,
                sdk_pii_key_id: sdk_pii_key_id.clone(),
            };
            if let Err(e) = state.audit_ch_store.insert_pii_health_finding(row).await {
                tracing::warn!(
                    error = %e,
                    "pii_health: insert into pii_health_findings failed"
                );
            }
        }
    });
}

/// Walk every string leaf in `detail` and replace PII substrings with
/// `[REDACTED:<label>]`. Non-string values (numbers, bools, nulls) pass
/// through unchanged. Returns the sanitized JSON plus the sorted list of
/// unique PII labels that were redacted (for observability surfaces so
/// SDK clients can warn when their own devs embed PII).
fn sanitize_detail_json(
    detector: &agentum_dlp::Detector,
    policy: &agentum_dlp::DlpPolicy,
    value: serde_json::Value,
) -> (serde_json::Value, Vec<String>) {
    let mut labels: BTreeSet<&'static str> = BTreeSet::new();
    let sanitized = walk_and_redact(detector, policy, value, &mut labels);
    (
        sanitized,
        labels.into_iter().map(|s| s.to_string()).collect(),
    )
}

fn walk_and_redact(
    detector: &agentum_dlp::Detector,
    policy: &agentum_dlp::DlpPolicy,
    value: serde_json::Value,
    out_labels: &mut BTreeSet<&'static str>,
) -> serde_json::Value {
    match value {
        serde_json::Value::String(s) => {
            // GR-17 — route through the canonical dlp detector (the same
            // one feeding the Y07 sampler) instead of the authz
            // `DataClassifier`, so credential families (AWS/GitHub/OpenAI/
            // JWT/Bearer/…) are covered, not just PII.
            let report = detector.scan(&s);
            if report.findings.is_empty() {
                return serde_json::Value::String(s);
            }
            // OPEN-06 — consult the env-driven DlpPolicy per finding.
            // `Block`/`Redact` rewrite the span; `Warn` records the label
            // but passes the content through (defence-in-depth: the audit
            // surface still flags the leak); `Off` ignores the finding.
            let mut to_redact = agentum_dlp::ScanReport {
                findings: Vec::new(),
                highest_severity: report.highest_severity,
            };
            for f in &report.findings {
                match policy.action_for(f.kind, f.severity) {
                    agentum_dlp::DlpAction::Block | agentum_dlp::DlpAction::Redact => {
                        out_labels.insert(f.kind.redact_tag());
                        to_redact.findings.push(f.clone());
                    }
                    agentum_dlp::DlpAction::Warn => {
                        out_labels.insert(f.kind.redact_tag());
                    }
                    agentum_dlp::DlpAction::Off => {}
                }
            }
            if to_redact.findings.is_empty() {
                serde_json::Value::String(s)
            } else {
                // `Detector::redact` → `redact_in_place` emits exactly
                // `[REDACTED:<kind.redact_tag()>]`, preserving the marker
                // shape the response/storage surfaces expect.
                serde_json::Value::String(detector.redact(&s, &to_redact))
            }
        }
        serde_json::Value::Array(arr) => serde_json::Value::Array(
            arr.into_iter()
                .map(|v| walk_and_redact(detector, policy, v, out_labels))
                .collect(),
        ),
        serde_json::Value::Object(obj) => {
            let mut out = serde_json::Map::with_capacity(obj.len());
            for (k, v) in obj {
                out.insert(k, walk_and_redact(detector, policy, v, out_labels));
            }
            serde_json::Value::Object(out)
        }
        other => other,
    }
}

/// The TS SDK (`sdk/typescript/src/audit/freshness.ts`) sends
/// `x-agentum-timestamp` in Unix MILLISECONDS; the PDP shipper
/// (`agentum-pdp/src/audit_shipper.rs:229`) sends seconds. Accept both:
/// any value at or above 10^11 cannot be a contemporary seconds value
/// (10^11 s ≈ year 5138) and is treated as milliseconds.
pub(crate) fn normalize_unix_timestamp(ts: i64) -> i64 {
    if ts >= 100_000_000_000 {
        ts / 1000
    } else {
        ts
    }
}

/// Check the freshness headers (nonce + timestamp) for
/// replay-attack prevention. Returns `Ok(())` if headers are valid (or
/// feature is disabled), `Err(ApiError)` if replay detected. When a replay
/// is detected, emits a `ReplayAttempt` audit event and returns 401.
///
/// Validation rules:
///   1. The flag `tenant_settings.audit_ingest_require_freshness` defaults to
///      TRUE since migration 162 (`a2ef9cfa`), and the Rust fallback now also
///      fails CLOSED: a missing `tenant_settings` row OR a Postgres read error
///      → freshness REQUIRED. Only an explicit per-tenant `FALSE` (the
///      documented operator opt-out) makes headers optional.
///   2. If required, both `X-Agentum-Nonce` and `X-Agentum-Timestamp` are required.
///   3. Timestamp must be within `[now - AUDIT_LATE_ACCEPT_SECS, now + 10s]`.
///      The past bound is the LATE-ACCEPT window (P0-S1, owner decision
///      2026-07-06 = 24h): a spilled batch the engine replays after a central
///      outage lands with an old timestamp and must be accepted, not dropped
///      (gap G5). The future bound stays tight (10s) for clock-skew only.
///      Accepts both Unix seconds (PDP shipper) and Unix milliseconds (TS SDK)
///      via `normalize_unix_timestamp`.
///   4. Nonce must be a valid UUID (any version; v7 preferred) and not seen
///      within the late-accept window for this tenant (dedup TTL == the window,
///      so replay and lost-ack re-sends are both caught).
///
/// How far in the past central accepts an audit batch (P0-S1, gap G5). A
/// spilled-and-replayed batch carries the timestamp from when it was recorded,
/// so this bounds how long an engine may buffer audit through a central outage
/// before central refuses it. Owner decision 2026-07-06: 24 hours (matches the
/// engine spill-cap retention). The nonce-dedup TTL is pinned to this value so
/// the anti-replay memory covers the whole accept window.
const AUDIT_LATE_ACCEPT_SECS: i64 = 24 * 60 * 60;

/// Verdict of the timestamp-window check, split out so the late-accept
/// semantics (P0-S1) are unit-testable without an `AppState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FreshnessWindow {
    /// Within the live-arrival window (`[now-60s, now+10s]`) — a normal fresh
    /// batch.
    Live,
    /// Older than 60s but within the late-accept window — a spilled-replay
    /// batch the engine buffered through a central outage. Accepted.
    LateAccepted,
    /// Older than the late-accept window — reject as stale.
    TooOld,
    /// More than 10s in the future — reject (clock-skew guard).
    TooFuture,
}

/// Classify a batch timestamp's age (`now - timestamp`, seconds). Pure: the
/// nonce-dedup that makes late-accept replay-safe is applied by the caller.
fn classify_freshness_window(age_secs: i64) -> FreshnessWindow {
    if age_secs > AUDIT_LATE_ACCEPT_SECS {
        FreshnessWindow::TooOld
    } else if age_secs < -10 {
        FreshnessWindow::TooFuture
    } else if age_secs > 60 {
        FreshnessWindow::LateAccepted
    } else {
        FreshnessWindow::Live
    }
}

async fn check_freshness_headers(
    headers: &HeaderMap,
    state: &AppState,
    tenant_id: &str,
    agent_id: &str,
) -> Result<(), ApiError> {
    // Load tenant flag from DB (cached query or inline SELECT).
    // For performance, we'll use a synchronous inline query here since the
    // flag is rarely enabled and we're already in an async context.
    //
    // [Q4] Route through `audit_pg_pool` (PgPool), not `pool` (AnyPool).
    // `sqlx::AnyPool` cannot decode Postgres `BOOL` at runtime
    // (`AnyDriverError("Any driver does not support the Postgres type
    // PgTypeInfo(Bool)")`); the SELECT silently errored and
    // `.unwrap_or(None).unwrap_or(false)` returned `false`, permanently
    // disabling the freshness gate regardless of column value. Same
    // precedent as `routes/audit.rs::list_capture_triggers` for
    // `audit_capture_triggers.active` — see `state.rs:175-189`.
    // GR-25 — fail CLOSED. A row whose flag is explicitly FALSE still opts
    // out (operator decision, migration 162), but a missing row or a read
    // error now defaults the gate ON, matching the SDK's fail-closed posture.
    let require_freshness: bool = sqlx::query_scalar::<_, bool>(
        "SELECT COALESCE(audit_ingest_require_freshness, true) FROM tenant_settings WHERE tenant_id = $1"
    )
    .bind(tenant_id)
    .fetch_optional(&state.audit_pg_pool)
    .await
    .unwrap_or(None)
    .unwrap_or(true);

    if !require_freshness {
        // Feature disabled for this tenant — allow legacy SDKs without headers.
        return Ok(());
    }

    // Extract headers.
    let nonce = headers
        .get("x-agentum-nonce")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ApiError(AgentumError::PermissionDenied(
                "missing X-Agentum-Nonce header".into(),
            ))
        })?;

    let timestamp_str = headers
        .get("x-agentum-timestamp")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ApiError(AgentumError::PermissionDenied(
                "missing X-Agentum-Timestamp header".into(),
            ))
        })?;

    // Parse and validate timestamp.
    let timestamp: i64 = timestamp_str.parse().map_err(|_| {
        ApiError(AgentumError::PermissionDenied(
            "invalid X-Agentum-Timestamp (expected unix seconds)".into(),
        ))
    })?;
    // GR-25 — the TS SDK sends milliseconds, the PDP shipper sends seconds.
    // Normalize both to seconds before the window check; without this, the
    // fail-closed flip rejects every TS-SDK ingest as "too far in future".
    let timestamp = normalize_unix_timestamp(timestamp);

    let now = chrono::Utc::now().timestamp();
    let age_secs = now - timestamp;

    match classify_freshness_window(age_secs) {
        FreshnessWindow::TooOld => {
            emit_replay_attempt_event(
                state,
                tenant_id,
                agent_id,
                nonce,
                timestamp,
                "replay_window",
            )
            .await;
            return Err(ApiError(AgentumError::PermissionDenied(
                "replay_window: timestamp too old".into(),
            )));
        }
        FreshnessWindow::TooFuture => {
            emit_replay_attempt_event(
                state,
                tenant_id,
                agent_id,
                nonce,
                timestamp,
                "replay_window",
            )
            .await;
            return Err(ApiError(AgentumError::PermissionDenied(
                "replay_window: timestamp too far in future".into(),
            )));
        }
        FreshnessWindow::LateAccepted => {
            // P0-S1 (G5): a batch older than the live-arrival window but within
            // the late-accept window is a SPILLED-REPLAY landing after a central
            // outage — accept it (the nonce-dedup below covers the whole window)
            // and record that the self-heal path worked. Before this, spilled
            // batches from any outage >60s were dropped ("timestamp too old"),
            // losing the audit permanently.
            metrics::counter!("agentum_audit_ingest_late_accepted_total").increment(1);
            tracing::debug!(
                tenant_id,
                agent_id,
                age_secs,
                "audit ingest: late-accepted spilled-replay batch (within late-accept window)"
            );
        }
        FreshnessWindow::Live => {}
    }

    // Validate nonce is a valid UUID (any version).
    uuid::Uuid::parse_str(nonce).map_err(|_| {
        ApiError(AgentumError::PermissionDenied(
            "invalid X-Agentum-Nonce (expected UUID)".into(),
        ))
    })?;

    // Check if nonce has been seen before for this tenant.
    // Lazily create per-tenant cache if it doesn't exist.
    let tenant_cache = state
        .audit_ingest_nonce_cache
        .entry(tenant_id.to_string())
        .or_insert_with(|| {
            // P0-S1: the dedup TTL must cover the late-accept window so a
            // nonce is remembered for as long as a batch bearing it could still
            // be accepted (24h). This is a NET anti-replay improvement over the
            // old 5-minute memory: a replayed batch anywhere in the accept
            // window is now always caught, and a lost-ack re-send (same nonce)
            // is deduped so the engine's delete-on-2xx never double-writes.
            // Cap raised to hold a busy tenant's 24h of batches (R22 ships at
            // ≤2 batches/s ≈ 172k/day). NOTE: in-memory only — a central
            // RESTART leaves this cold for up to 24h (replay-hardening across
            // restarts is P0-S5, a persistent Postgres nonce table).
            moka::future::Cache::builder()
                .max_capacity(250_000)
                .time_to_live(std::time::Duration::from_secs(
                    AUDIT_LATE_ACCEPT_SECS as u64,
                ))
                .build()
        });

    let now_instant = std::time::Instant::now();
    // L1 (moka) fast path — reject a recently-seen nonce with no DB hit.
    if tenant_cache.get(nonce).await.is_some() {
        emit_replay_attempt_event(state, tenant_id, agent_id, nonce, timestamp, "nonce_replay")
            .await;
        return Err(ApiError(AgentumError::PermissionDenied(
            "nonce_replay: duplicate nonce detected".into(),
        )));
    }

    // L2 (persistent) — P0-S5. The moka cache goes COLD on a central restart, so
    // within the 24h late-accept window a replayed batch could slip through after
    // a restart (data-quality double-write / replay-flood). A durable
    // `INSERT ... ON CONFLICT DO NOTHING` makes the dedup survive restarts: a
    // conflict (0 rows affected) means this nonce was already recorded.
    // FAIL-OPEN on a DB error — a nonce-store blip must NEVER drop legit audit
    // (that would undo S1's whole point); the moka L1 still guards recent
    // replays. Retention is bounded by `background/audit_nonce_sweep.rs`.
    match sqlx::query(
        "INSERT INTO audit_ingest_nonces (tenant_id, nonce) VALUES ($1, $2) \
         ON CONFLICT (tenant_id, nonce) DO NOTHING",
    )
    .bind(tenant_id)
    .bind(nonce)
    .execute(&state.audit_pg_pool)
    .await
    {
        Ok(res) if res.rows_affected() == 0 => {
            // Already recorded persistently → replay (e.g. post-restart, moka cold).
            emit_replay_attempt_event(state, tenant_id, agent_id, nonce, timestamp, "nonce_replay")
                .await;
            return Err(ApiError(AgentumError::PermissionDenied(
                "nonce_replay: duplicate nonce detected".into(),
            )));
        }
        Ok(_) => {} // freshly inserted — accept.
        Err(e) => {
            metrics::counter!("agentum_audit_ingest_nonce_persist_error_total").increment(1);
            tracing::warn!(
                error = %e,
                tenant_id,
                "audit ingest: persistent nonce dedup failed — relying on in-memory L1 (fail-open)"
            );
        }
    }

    // Record in L1 for the fast path.
    tenant_cache.insert(nonce.to_string(), now_instant).await;

    Ok(())
}

/// Helper to emit a `ReplayAttempt` audit event. Fire-and-forget via tokio::spawn.
async fn emit_replay_attempt_event(
    state: &AppState,
    tenant_id: &str,
    agent_id: &str,
    nonce: &str,
    timestamp: i64,
    reason: &str,
) {
    let recorder = state.recorder.clone();
    let tenant_id_owned = tenant_id.to_string();
    let agent_id_owned = agent_id.to_string();
    let nonce_owned = nonce.to_string();
    let reason_owned = reason.to_string();

    tokio::spawn(async move {
        recorder
            .emit(AuditEvent {
                event_id: uuid::Uuid::new_v4(),
                event_type: AuditEventType::ReplayAttempt,
                ts: chrono::Utc::now(),
                tenant_id: tenant_id_owned.clone(),
                agent_id: agent_id_owned.clone(),
                session_id: String::new(),
                actor: agent_id_owned.clone(),
                tool: String::new(),
                resource: "audit_ingest".to_string(),
                outcome: "denied".to_string(),
                rule_id: None,
                risk_score: 0.8, // High risk — potential replay attack
                detail: serde_json::json!({
                    "nonce": nonce_owned,
                    "timestamp": timestamp,
                    "reason": reason_owned,
                }),
                user_id: None,
                user_email: None,
                user_trust: None,
                resource_id: Some(tenant_id_owned),
                ..AuditEvent::default()
            })
            .await;
    });
}

/// Check the per-tenant audit ingest rate limit. Returns
/// `Ok(())` if allowed, `Err(Retry-After seconds)` if throttled. When
/// throttled, emits an `AuditIngestThrottled` audit event once per
/// (tenant, minute) to prevent log flooding.
fn check_audit_ingest_rate_limit(
    state: &AppState,
    tenant_id: &str,
    event_count: usize,
) -> Result<(), u64> {
    let limiter = state.audit_ingest_limiter_for(tenant_id);
    // Check the limiter for each event in the batch — token-bucket semantics
    // allow bursts (e.g., 2000/sec rate → 5000 burst capacity).
    for _ in 0..event_count {
        if let Err(not_until) = limiter.check() {
            // Compute Retry-After from the actual time until the next token is
            // available. governor's NotUntil::wait_time_from() returns the precise
            // duration; we clamp to a minimum of 1 second to stay RFC 7231-safe
            // (a 0-second Retry-After is ambiguous) and cap at 60 seconds.
            use governor::clock::Clock;
            let clock = governor::clock::DefaultClock::default();
            let wait = not_until.wait_time_from(clock.now());
            let retry_after_sec = wait.as_secs().clamp(1, 60);
            // Emit the throttle event once per (tenant, minute).
            let now = std::time::Instant::now();
            if let Some(last) = state.audit_ingest_throttle_dedup.get(tenant_id) {
                if now.duration_since(last).as_secs() < 60 {
                    // Already emitted within the last minute — skip.
                    return Err(retry_after_sec);
                }
            }
            state
                .audit_ingest_throttle_dedup
                .insert(tenant_id.to_string(), now);
            // Capture quota before spawn — AppState is not Send, but (u32, u32) is.
            let (rate, burst) = state.audit_ingest_quota_for(tenant_id);
            // Fire-and-forget emit (async in sync context via tokio::spawn).
            let state_clone = state.recorder.clone();
            let tenant_id_owned = tenant_id.to_string();
            tokio::spawn(async move {
                state_clone
                    .emit(AuditEvent {
                        event_id: uuid::Uuid::new_v4(),
                        event_type: AuditEventType::AuditIngestThrottled,
                        ts: chrono::Utc::now(),
                        tenant_id: tenant_id_owned.clone(),
                        agent_id: String::new(),
                        session_id: String::new(),
                        actor: "system".to_string(),
                        tool: String::new(),
                        resource: "audit_ingest".to_string(),
                        outcome: "throttled".to_string(),
                        rule_id: None,
                        risk_score: 0.3,
                        detail: serde_json::json!({
                            "rate_per_sec": rate,
                            "burst": burst,
                            "retry_after_sec": retry_after_sec,
                        }),
                        user_id: None,
                        user_email: None,
                        user_trust: None,
                        resource_id: Some(tenant_id_owned),
                        ..AuditEvent::default()
                    })
                    .await;
            });
            return Err(retry_after_sec);
        }
    }
    Ok(())
}

/// Emit a single `AuditRawBypass` audit event recording the admin who
/// skipped SDK-detail sanitization. Non-blocking — swallowed errors only
/// produce log lines (via the FlightRecorder), so misbehaving audit store
/// cannot break the primary ingest path.
async fn emit_raw_bypass_event(
    state: &AppState,
    tenant_id: &str,
    agent_id: &str,
    session_id: &str,
    op: &OperatorIdentity,
    event_count: usize,
    would_have_redacted: &[String],
) {
    let now = chrono::Utc::now();
    let detail = serde_json::json!({
        "operator_email": op.email,
        "operator_role": op.role.as_str(),
        "agent_id": agent_id,
        "session_id": session_id,
        "event_count": event_count,
        // Empty today — a future hardening could rerun the sanitizer
        // *without* mutating the stored event, purely to populate this
        // list for audit-trail completeness. Deliberately cheap for now.
        "would_have_redacted": would_have_redacted,
    });
    state
        .recorder
        .emit(AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: AuditEventType::AuditRawBypass,
            ts: now,
            tenant_id: tenant_id.to_string(),
            agent_id: agent_id.to_string(),
            session_id: session_id.to_string(),
            actor: format!("op:{}", op.email),
            tool: String::new(),
            resource: String::new(),
            outcome: "ok".to_string(),
            rule_id: None,
            risk_score: 0.6,
            detail,
            user_id: None,
            user_email: Some(op.email.clone()),
            user_trust: Some("operator".to_string()),
            resource_id: Some(agent_id.to_string()),
            ..AuditEvent::default()
        })
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    // P0-S1 (G5): the late-accept window. A spilled batch the engine replays
    // after a central outage carries an old timestamp and must be accepted
    // up to 24h — while genuinely stale (>24h) and future-skewed batches are
    // still rejected. Owner decision 2026-07-06 = 24h.
    #[test]
    fn freshness_window_late_accepts_up_to_24h_and_rejects_beyond() {
        // Fresh / live-arrival batches.
        assert_eq!(classify_freshness_window(0), FreshnessWindow::Live);
        assert_eq!(classify_freshness_window(60), FreshnessWindow::Live);
        assert_eq!(classify_freshness_window(-10), FreshnessWindow::Live);

        // Spilled-replay: older than the live window, within 24h → accepted.
        assert_eq!(classify_freshness_window(61), FreshnessWindow::LateAccepted);
        assert_eq!(
            classify_freshness_window(60 * 60),
            FreshnessWindow::LateAccepted
        ); // 1h
        assert_eq!(
            classify_freshness_window(AUDIT_LATE_ACCEPT_SECS),
            FreshnessWindow::LateAccepted
        ); // exactly 24h — inclusive

        // Beyond the window → stale reject.
        assert_eq!(
            classify_freshness_window(AUDIT_LATE_ACCEPT_SECS + 1),
            FreshnessWindow::TooOld
        );

        // Future-skew guard is unchanged (tight 10s).
        assert_eq!(classify_freshness_window(-11), FreshnessWindow::TooFuture);
    }

    fn det() -> agentum_dlp::Detector {
        agentum_dlp::Detector::default_builtins()
    }

    /// OPEN-06 — the safe production default policy (redact medium+ PII,
    /// block credential kinds). Mirrors what `AppState` builds at startup
    /// when no `AGENTUM__DLP_*` env vars are set.
    fn pol() -> agentum_dlp::DlpPolicy {
        agentum_dlp::DlpPolicy::default()
    }

    // eP2b — the ingest router's `RequestDecompressionLayer` must accept BOTH
    // a `Content-Encoding: gzip` body and a plain (uncompressed) body so older
    // R22 / SDKs keep working. We mirror the layer wiring from `router()` over
    // a trivial echo handler (the real handlers need a DB-backed `AppState`),
    // so this proves the decompression seam end-to-end without the DB stack.
    #[tokio::test]
    async fn ingest_decompression_layer_accepts_gzip_and_plain() {
        use std::io::Write;
        use tower::ServiceExt;

        async fn echo(body: axum::body::Bytes) -> Vec<u8> {
            body.to_vec()
        }

        let app = axum::Router::new()
            .route("/audit/ingest/batch", axum::routing::post(echo))
            .layer(axum::extract::DefaultBodyLimit::max(16 * 1024 * 1024))
            .layer(tower_http::decompression::RequestDecompressionLayer::new());

        let payload = br#"{"events":[{"agent_id":"a","decision_source":"proxy"}]}"#;

        // 1. Plain (uncompressed, no Content-Encoding) — backward compat.
        let plain_res = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/audit/ingest/batch")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(payload.to_vec()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(plain_res.status(), axum::http::StatusCode::OK);
        let plain_out = axum::body::to_bytes(plain_res.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&plain_out[..], &payload[..]);

        // 2. Gzip body with Content-Encoding: gzip — decompressed to the same
        // bytes the handler would otherwise have seen.
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(payload).unwrap();
        let gz = enc.finish().unwrap();

        let gz_res = app
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/audit/ingest/batch")
                    .header("content-type", "application/json")
                    .header("content-encoding", "gzip")
                    .body(axum::body::Body::from(gz))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(gz_res.status(), axum::http::StatusCode::OK);
        let gz_out = axum::body::to_bytes(gz_res.into_body(), usize::MAX)
            .await
            .unwrap();
        // Decompressed body reaching the handler == the original plain payload.
        assert_eq!(&gz_out[..], &payload[..]);
    }

    #[test]
    fn extract_mcp_ident_parses_both_wire_forms() {
        // LobeChat form `<ident>____<tool>____mcp` → ident
        assert_eq!(
            extract_mcp_ident_from_tool("agentum-fs____read_text_file____mcp"),
            Some("agentum-fs")
        );
        assert_eq!(
            extract_mcp_ident_from_tool("stripe____create_charge____mcp"),
            Some("stripe")
        );
        // SDK stdio form `<tool>_mcp_<server>` → server
        assert_eq!(
            extract_mcp_ident_from_tool("read_text_file_mcp_agentum-fs"),
            Some("agentum-fs")
        );
        // Non-MCP / malformed names → None (so the materialiser keeps "mcp")
        assert_eq!(extract_mcp_ident_from_tool("chat.completion"), None);
        assert_eq!(extract_mcp_ident_from_tool("plain_tool"), None);
        assert_eq!(extract_mcp_ident_from_tool(""), None);
        // Empty ident must not be returned
        assert_eq!(extract_mcp_ident_from_tool("____read____mcp"), None);
    }

    #[test]
    fn derive_mcp_server_id_detail_wins_then_resource() {
        // W14 — `detail.server_id` (canonical id from the G2 enforcer) wins
        // over the resource.
        let detail = serde_json::json!({ "server_id": "srv-canonical" });
        assert_eq!(
            derive_mcp_server_id(Some("mcp/srv-from-resource/echo"), Some(&detail)),
            Some("srv-canonical".to_string())
        );
        // No detail id → parse the canonical `mcp/{server_id}/{tool}` resource.
        assert_eq!(
            derive_mcp_server_id(Some("mcp/srv-789/list_files"), None),
            Some("srv-789".to_string())
        );
        // A tool segment with further `/` is split once — only server_id back.
        assert_eq!(
            derive_mcp_server_id(Some("mcp/srv-1/path/to/tool"), None),
            Some("srv-1".to_string())
        );
        // An empty `"server_id": ""` placeholder is treated as absent → falls
        // through to the resource.
        let empty_detail = serde_json::json!({ "server_id": "" });
        assert_eq!(
            derive_mcp_server_id(Some("mcp/srv-fallback/echo"), Some(&empty_detail)),
            Some("srv-fallback".to_string())
        );
    }

    #[test]
    fn materialiser_yields_mcp_increment_to_report_on_proxy_plane() {
        // BUG-4: exactly one writer per executed R22 tool. The R22 network plane
        // (`decision_source == "proxy"`) counts via the explicit session report,
        // so the audit→session materialiser must NOT also increment there.
        assert!(
            !materialiser_owns_mcp_session(Some("proxy")),
            "R22 (proxy) allow must not double-count — the report owns the increment"
        );
        // Every other plane keeps the materialiser as its single session writer.
        assert!(materialiser_owns_mcp_session(Some("inproc")));
        assert!(materialiser_owns_mcp_session(Some("mcp_gateway")));
        assert!(materialiser_owns_mcp_session(None));
    }

    #[test]
    fn derive_mcp_server_id_non_mcp_and_malformed_are_none() {
        // W14 — non-MCP resources and malformed canonical forms yield None
        // (never a guessed value), so the column stays ''.
        assert_eq!(derive_mcp_server_id(Some("chat.completion"), None), None);
        assert_eq!(derive_mcp_server_id(None, None), None);
        assert_eq!(derive_mcp_server_id(Some("mcp/srv-only"), None), None);
        assert_eq!(derive_mcp_server_id(Some("mcp//tool"), None), None);
        assert_eq!(derive_mcp_server_id(Some("mcp/"), None), None);
    }

    #[test]
    fn sanitize_replaces_email_in_string_leaf() {
        let (out, labels) = sanitize_detail_json(
            &det(),
            &pol(),
            serde_json::json!({ "email": "alice@hospital.com", "note": "clean" }),
        );
        assert_eq!(
            out["email"].as_str(),
            Some("[REDACTED:EMAIL]"),
            "got: {out:#}",
        );
        assert_eq!(out["note"].as_str(), Some("clean"));
        assert!(labels.contains(&"EMAIL".to_string()));
    }

    #[test]
    fn sanitize_preserves_non_string_leaves() {
        let (out, labels) = sanitize_detail_json(
            &det(),
            &pol(),
            serde_json::json!({ "count": 7, "active": true, "missing": null }),
        );
        assert_eq!(out["count"].as_u64(), Some(7));
        assert_eq!(out["active"].as_bool(), Some(true));
        assert!(out["missing"].is_null());
        assert!(labels.is_empty());
    }

    #[test]
    fn sanitize_preserves_non_pii_substring_context() {
        let (out, _) = sanitize_detail_json(
            &det(),
            &pol(),
            serde_json::json!({ "note": "contact carol@example.com for details" }),
        );
        let note = out["note"].as_str().unwrap();
        assert!(note.starts_with("contact "), "got: {note}");
        assert!(note.contains("[REDACTED:EMAIL]"), "got: {note}");
        assert!(note.ends_with("for details"), "got: {note}");
    }

    #[test]
    fn sanitize_walks_nested_objects_and_arrays() {
        let (out, labels) = sanitize_detail_json(
            &det(),
            &pol(),
            serde_json::json!({
                "people": [
                    { "email": "a@b.com" },
                    { "email": "c@d.com" },
                ],
            }),
        );
        let first = out["people"][0]["email"].as_str().unwrap();
        let second = out["people"][1]["email"].as_str().unwrap();
        assert_eq!(first, "[REDACTED:EMAIL]");
        assert_eq!(second, "[REDACTED:EMAIL]");
        assert_eq!(labels, vec!["EMAIL".to_string()]);
    }

    // ── GR-17 — credential coverage (the whole point of the detector swap).
    // Fixtures are proven against the dlp pack in
    // `agentum-dlp/tests/classifier_precision.rs`.

    #[test]
    fn sanitize_redacts_aws_access_key() {
        let (out, labels) = sanitize_detail_json(
            &det(),
            &pol(),
            serde_json::json!({ "creds": "AKIAIOSFODNN7EXAMPLE" }),
        );
        let creds = out["creds"].as_str().unwrap();
        assert!(!creds.contains("AKIAIOSFODNN7EXAMPLE"), "got: {creds}");
        assert!(
            creds.contains("[REDACTED:AWS_ACCESS_KEY_ID]"),
            "got: {creds}"
        );
        assert!(labels.contains(&"AWS_ACCESS_KEY_ID".to_string()));
    }

    #[test]
    fn sanitize_redacts_jwt() {
        let jwt =
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMiLCJuYW1lIjoiQWxpY2UifQ.signature_part_signature";
        let (out, labels) =
            sanitize_detail_json(&det(), &pol(), serde_json::json!({ "token": jwt }));
        let token = out["token"].as_str().unwrap();
        assert!(!token.contains(jwt), "raw JWT must not survive: {token}");
        assert!(labels.contains(&"JWT".to_string()), "labels: {labels:?}");
    }

    #[test]
    fn sanitize_redacts_openai_key() {
        let (out, labels) = sanitize_detail_json(
            &det(),
            &pol(),
            serde_json::json!({ "k": "use sk-proj-AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHHIIIIJJJJKKKK" }),
        );
        let k = out["k"].as_str().unwrap();
        assert!(
            !k.contains("sk-proj-AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHHIIIIJJJJKKKK"),
            "raw OpenAI key must not survive: {k}"
        );
        assert!(
            labels.contains(&"OPENAI_KEY".to_string()),
            "labels: {labels:?}"
        );
    }

    // ── GR-16 — top-level pii_key_id wire field + resolution ─────────────

    #[test]
    fn pii_key_id_top_level_deserializes() {
        let req: AuditIngestRequest = serde_json::from_value(serde_json::json!({
            "session_id": "s1",
            "event_type": "llm_call",
            "pii_key_id": "abcd1234abcd1234",
        }))
        .expect("top-level pii_key_id must deserialize");
        assert_eq!(req.pii_key_id.as_deref(), Some("abcd1234abcd1234"));
    }

    fn ingest_req(detail: Option<serde_json::Value>, top: Option<&str>) -> AuditIngestRequest {
        AuditIngestRequest {
            session_id: "s1".to_string(),
            event_type: "llm_call".to_string(),
            outcome: None,
            tool: None,
            resource: None,
            resource_id: None,
            detail,
            ts: None,
            trace_id: None,
            agent_id: None,
            policy_hash: None,
            decision_source: None,
            span_id: None,
            parent_span_id: None,
            hitl_grant_id: None,
            cache_hit: false,
            dimensions: None,
            pii_key_id: top.map(str::to_string),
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

    #[test]
    fn resolve_pii_key_id_prefers_top_level() {
        let req = ingest_req(
            Some(serde_json::json!({ "pii_key_id": "from_detail" })),
            Some("from_top"),
        );
        assert_eq!(resolve_pii_key_id(&req).as_deref(), Some("from_top"));
    }

    #[test]
    fn resolve_pii_key_id_falls_back_to_detail() {
        let req = ingest_req(
            Some(serde_json::json!({ "pii_key_id": "from_detail" })),
            None,
        );
        assert_eq!(resolve_pii_key_id(&req).as_deref(), Some("from_detail"));
    }

    #[test]
    fn resolve_pii_key_id_none_when_absent() {
        let req = ingest_req(Some(serde_json::json!({ "other": 1 })), None);
        assert_eq!(resolve_pii_key_id(&req), None);
        let req_no_detail = ingest_req(None, None);
        assert_eq!(resolve_pii_key_id(&req_no_detail), None);
    }

    // ── GR-20 — shared user-id resolution ────────────────────────────────

    fn dims(
        pairs: &[(&str, serde_json::Value)],
    ) -> std::collections::BTreeMap<String, serde_json::Value> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect()
    }

    #[test]
    fn resolve_event_user_id_jwt_wins() {
        let d = dims(&[("user_id", serde_json::json!("from_dim"))]);
        assert_eq!(
            resolve_event_user_id(Some("from_jwt"), Some(&d), None).as_deref(),
            Some("from_jwt")
        );
    }

    #[test]
    fn resolve_event_user_id_falls_back_to_dimensions() {
        let d = dims(&[("user_id", serde_json::json!("from_dim"))]);
        assert_eq!(
            resolve_event_user_id(None, Some(&d), None).as_deref(),
            Some("from_dim")
        );
    }

    #[test]
    fn resolve_event_user_id_filters_empty() {
        // Empty JWT id + empty dimension value → None.
        let d = dims(&[("user_id", serde_json::json!(""))]);
        assert_eq!(resolve_event_user_id(Some(""), Some(&d), None), None);
        // No JWT, no dimensions, no body → None.
        assert_eq!(resolve_event_user_id(None, None, None), None);
    }

    #[test]
    fn resolve_event_user_id_falls_back_to_body_field() {
        // TB2-followup: PDP proxy plane has no JWT and no dimensions —
        // the top-level body `user_id` is the only per-user identity.
        let result = resolve_event_user_id(None, None, Some("body-user"));
        assert_eq!(result.as_deref(), Some("body-user"));
    }

    #[test]
    fn resolve_event_user_id_jwt_wins_over_body() {
        // Anti-spoof: a JWT-delegated user id outranks any caller-declared
        // body field.
        let result = resolve_event_user_id(Some("jwt-user"), None, Some("body-user"));
        assert_eq!(result.as_deref(), Some("jwt-user"));
    }

    #[test]
    fn resolve_event_user_id_dimensions_win_over_body() {
        // Priority chain: dimensions["user_id"] outranks the body field.
        let d = dims(&[("user_id", serde_json::json!("from_dim"))]);
        let result = resolve_event_user_id(None, Some(&d), Some("body-user"));
        assert_eq!(result.as_deref(), Some("from_dim"));
    }

    // ── US-3a (R4b) — user-identity canonicalization ─────────────────────

    use agentum_core::models::agent_user::{IdentityConfig, IdentityField};

    fn cfg_user_id() -> IdentityConfig {
        IdentityConfig::default()
    }

    /// (a) Two events with the SAME identity_key value but DIFFERENT wire ids
    /// collapse to ONE agent_user (byte-identical uuid5).
    #[test]
    fn canonicalize_same_identity_key_collapses_to_one_user() {
        let ik = Some("email");
        let d1 = dims(&[
            ("user_id", serde_json::json!("opaque-1")),
            ("email", serde_json::json!("alice@corp.com")),
        ]);
        let d2 = dims(&[
            ("user_id", serde_json::json!("opaque-2")),
            ("email", serde_json::json!("alice@corp.com")),
        ]);
        let (c1, _) =
            canonicalize_event_user_id(None, None, Some(&d1), None, ik, &cfg_user_id(), false);
        let (c2, _) =
            canonicalize_event_user_id(None, None, Some(&d2), None, ik, &cfg_user_id(), false);
        assert_eq!(c1.as_deref(), Some("alice@corp.com"));
        assert_eq!(c1, c2, "same identity_key → same canonical string");
        // And therefore the same uuid5 PK.
        let u1 = derive_agent_user_id("t", "a", c1.as_deref().unwrap());
        let u2 = derive_agent_user_id("t", "a", c2.as_deref().unwrap());
        assert_eq!(u1, u2);
    }

    /// (b) identity_config fallback works on the ingest plane (previously
    /// only the SDK session path consulted it).
    #[test]
    fn canonicalize_identity_config_email_fallback() {
        // No identity_key dim declared; identity_config = Email → use user_email.
        let d = dims(&[
            ("user_id", serde_json::json!("opaque")),
            ("user_email", serde_json::json!("bob@x.com")),
        ]);
        let cfg = IdentityConfig {
            field: IdentityField::Email,
            custom_key: None,
        };
        let (canon, _) = canonicalize_event_user_id(None, None, Some(&d), None, None, &cfg, false);
        assert_eq!(canon.as_deref(), Some("bob@x.com"));
    }

    #[test]
    fn canonicalize_identity_config_custom_fallback() {
        let d = dims(&[("employee_id", serde_json::json!("E-42"))]);
        let cfg = IdentityConfig {
            field: IdentityField::Custom,
            custom_key: Some("employee_id".into()),
        };
        let (canon, _) = canonicalize_event_user_id(None, None, Some(&d), None, None, &cfg, false);
        assert_eq!(canon.as_deref(), Some("E-42"));
    }

    /// (c) No schema key + no identity_config → raw user_id, byte-identical
    /// uuid5 to today (backward-compat is load-bearing).
    #[test]
    fn canonicalize_backward_compat_byte_identical_uuid5() {
        let d = dims(&[("user_id", serde_json::json!("wire-user"))]);
        let (canon, raw) =
            canonicalize_event_user_id(None, None, Some(&d), None, None, &cfg_user_id(), false);
        // The canonical string is exactly the raw wire id.
        assert_eq!(canon.as_deref(), Some("wire-user"));
        assert_eq!(canon, raw);
        // And the uuid5 matches the pre-US-3a path exactly.
        let legacy = resolve_event_user_id(None, Some(&d), None);
        assert_eq!(canon, legacy);
        assert_eq!(
            derive_agent_user_id("t", "a", canon.as_deref().unwrap()),
            derive_agent_user_id("t", "a", legacy.as_deref().unwrap())
        );
    }

    /// (d) Email normalization: `Case@X.com` == `case@x.com`.
    #[test]
    fn canonicalize_email_normalization() {
        let ik = Some("email");
        let d1 = dims(&[("email", serde_json::json!("Alice@Corp.COM"))]);
        let d2 = dims(&[("email", serde_json::json!("  alice@corp.com "))]);
        let (c1, _) =
            canonicalize_event_user_id(None, None, Some(&d1), None, ik, &cfg_user_id(), false);
        let (c2, _) =
            canonicalize_event_user_id(None, None, Some(&d2), None, ik, &cfg_user_id(), false);
        assert_eq!(c1.as_deref(), Some("alice@corp.com"));
        assert_eq!(c1, c2);
        // Non-email opaque ids keep their case (not corrupted).
        assert_eq!(
            normalize_identity_key("Opaque-ID"),
            Some("Opaque-ID".to_string())
        );
    }

    /// (f) An unauthenticated body `user` cannot re-point a JWT-established
    /// canonical id. The identity_key is read from the trusted dims map / JWT,
    /// never from the body field.
    #[test]
    fn canonicalize_body_user_cannot_repoint_jwt_canonical() {
        // JWT establishes the wire user; a spoofed body `user` and a spoofed
        // dims identity_key must not override the JWT's authority.
        // Here the identity_key dim IS in dims (operator-declared, trusted) but
        // the point is: the body field `Some("attacker")` never becomes the
        // canonical id.
        let d = dims(&[("email", serde_json::json!("victim@corp.com"))]);
        let (canon, _) = canonicalize_event_user_id(
            Some("jwt-user"),
            Some("jwt@corp.com"),
            Some(&d),
            Some("attacker"), // body user — must never win
            Some("email"),
            &cfg_user_id(),
            false,
        );
        // identity_key (trusted dim) wins over the raw wire, and the body
        // `attacker` is nowhere in the result.
        assert_eq!(canon.as_deref(), Some("victim@corp.com"));
        assert_ne!(canon.as_deref(), Some("attacker"));

        // With require_signed ON and NO JWT, an unsigned dims identity_key is
        // NOT honoured — the raw wire id (which itself excludes the body when a
        // JWT/dims user_id exists) stands. Body cannot repoint.
        let d2 = dims(&[("email", serde_json::json!("spoof@corp.com"))]);
        let (canon2, _) = canonicalize_event_user_id(
            None,
            None,
            Some(&d2),
            Some("attacker"),
            Some("email"),
            &cfg_user_id(),
            true,
        );
        // No JWT + require_signed → identity_key ignored; raw wire falls to the
        // body only because nothing else is present. But the identity_key
        // `spoof@corp.com` must NOT have become the canonical id.
        assert_ne!(canon2.as_deref(), Some("spoof@corp.com"));
    }

    /// (g) Anonymous / no-user events are never canonicalized or merged.
    #[test]
    fn canonicalize_anonymous_never_merged() {
        // No JWT, empty dims, no body → no canonical id at all.
        let (canon, raw) = canonicalize_event_user_id(
            None,
            None,
            None,
            None,
            Some("email"),
            &cfg_user_id(),
            false,
        );
        assert_eq!(canon, None);
        assert_eq!(raw, None);
    }

    /// require_signed default OFF: a trusted dims identity_key still resolves
    /// even without a JWT (current R22 "agent attests its users" posture).
    #[test]
    fn canonicalize_require_signed_off_trusts_dims() {
        let d = dims(&[("email", serde_json::json!("dave@corp.com"))]);
        let (canon, _) = canonicalize_event_user_id(
            None,
            None,
            Some(&d),
            None,
            Some("email"),
            &cfg_user_id(),
            false,
        );
        assert_eq!(canon.as_deref(), Some("dave@corp.com"));
    }

    /// require_signed ON: the identity_key is only honoured from a JWT-backed
    /// event; an unsigned dims value falls through to the raw wire id.
    #[test]
    fn canonicalize_require_signed_on_needs_jwt() {
        let d = dims(&[
            ("email", serde_json::json!("unsigned@corp.com")),
            ("user_id", serde_json::json!("wire-id")),
        ]);
        // No JWT → identity_key ignored → raw wire id (dims user_id).
        let (canon, _) = canonicalize_event_user_id(
            None,
            None,
            Some(&d),
            None,
            Some("email"),
            &cfg_user_id(),
            true,
        );
        assert_eq!(canon.as_deref(), Some("wire-id"));
        // With JWT → identity_key honoured.
        let (canon2, _) = canonicalize_event_user_id(
            Some("jwt-id"),
            None,
            Some(&d),
            None,
            Some("email"),
            &cfg_user_id(),
            true,
        );
        assert_eq!(canon2.as_deref(), Some("unsigned@corp.com"));
    }

    // ── GR-24 — revision cache key parsing ───────────────────────────────

    #[test]
    fn revision_cache_key_requires_uuid_ids() {
        use crate::state::revision_cache_key;
        let t = uuid::Uuid::new_v4().to_string();
        let a = uuid::Uuid::new_v4().to_string();
        assert!(revision_cache_key(&t, &a).is_some());
        // Non-UUID agent name → None (event stays unstamped, never an error).
        assert!(revision_cache_key(&t, "legacy-agent-name").is_none());
        // Non-UUID tenant → None.
        assert!(revision_cache_key("not-a-uuid", &a).is_none());
    }

    // ── GR-25 — millisecond timestamp normalization ──────────────────────

    #[test]
    fn normalize_unix_timestamp_passes_seconds() {
        assert_eq!(normalize_unix_timestamp(1_750_000_000), 1_750_000_000);
    }

    #[test]
    fn normalize_unix_timestamp_converts_millis() {
        assert_eq!(normalize_unix_timestamp(1_750_000_000_000), 1_750_000_000);
    }

    #[test]
    fn normalize_unix_timestamp_boundary() {
        assert_eq!(normalize_unix_timestamp(99_999_999_999), 99_999_999_999);
        assert_eq!(normalize_unix_timestamp(100_000_000_000), 100_000_000);
    }

    // ── Y07 sampler unit tests ────────────────────────────────────────

    /// The sampler reuses `agentum_dlp::Detector::scan_for_health` —
    /// verify that the canonical detector produces the JSON-path-tagged
    /// findings the sampler expects to forward to ClickHouse. This locks
    /// in the contract between the API crate and the dlp crate without
    /// requiring a ClickHouse fixture (the integration test in
    /// `crates/agentum-audit/tests/pii_health_findings.rs` covers the
    /// INSERT path).
    #[test]
    fn y07_dlp_detector_scan_for_health_returns_canonical_finding_for_email() {
        let detector = agentum_dlp::Detector::default_builtins();
        let raw_json = serde_json::to_string(&serde_json::json!({
            "args": { "body": "ping me at alice@example.com" }
        }))
        .unwrap();
        let findings = detector.scan_for_health(&raw_json);
        let email = findings
            .iter()
            .find(|f| f.pattern_id == "email")
            .expect("y07 sampler must see the email leaked into the body");
        assert_eq!(email.field_path, "detail.args.body");
        assert_eq!(email.severity, "medium");
        // OPEN-07 — masked token, NOT raw PII.
        assert!(
            email.sample_token.contains('/') && email.sample_token.ends_with('c'),
            "expected masked token, got {}",
            email.sample_token
        );
        assert!(
            !email.sample_token.contains("alice@example.com"),
            "raw PII leaked into sample_token: {}",
            email.sample_token
        );
    }

    /// Clean detail produces zero findings — the sampler should never
    /// INSERT a row for an event the SDK pipeline correctly masked.
    #[test]
    fn y07_dlp_detector_scan_for_health_empty_on_clean_detail() {
        let detector = agentum_dlp::Detector::default_builtins();
        let raw_json = serde_json::to_string(&serde_json::json!({
            "tool": "weather",
            "args": { "city": "Seattle" }
        }))
        .unwrap();
        let findings = detector.scan_for_health(&raw_json);
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    }

    /// Default rate constant locks in the spec's 1% commitment so a
    /// drive-by edit can't silently bump diagnostic traffic.
    #[test]
    fn y07_default_sample_rate_is_one_percent() {
        assert!(
            (PII_HEALTH_SAMPLE_RATE_DEFAULT - 0.01).abs() < f64::EPSILON,
            "default sample rate drifted: {PII_HEALTH_SAMPLE_RATE_DEFAULT}"
        );
    }

    #[test]
    fn sanitize_no_hit_returns_empty_labels() {
        let (_, labels) = sanitize_detail_json(
            &det(),
            &pol(),
            serde_json::json!({ "benign": "no secrets here", "n": 42 }),
        );
        assert!(labels.is_empty());
    }

    #[test]
    fn sanitize_detects_ssn_and_credit_card_alongside_email() {
        let (out, labels) = sanitize_detail_json(
            &det(),
            &pol(),
            serde_json::json!({
                "email": "x@y.com",
                "ssn": "123-45-6789",
                "card": "4111111111111111",
            }),
        );
        assert_eq!(out["email"].as_str(), Some("[REDACTED:EMAIL]"));
        assert_eq!(out["ssn"].as_str(), Some("[REDACTED:SSN]"));
        assert_eq!(out["card"].as_str(), Some("[REDACTED:CREDIT_CARD]"));
        assert!(labels.contains(&"EMAIL".to_string()));
        assert!(labels.contains(&"SSN".to_string()));
        assert!(labels.contains(&"CREDIT_CARD".to_string()));
    }

    #[test]
    fn resolve_override_returns_none_when_header_absent() {
        let hs = HeaderMap::new();
        let out = resolve_admin_audit_raw_override(&hs, b"secret", false)
            .ok()
            .flatten();
        assert!(out.is_none());
    }

    #[test]
    fn resolve_override_returns_none_for_non_true_values() {
        let mut hs = HeaderMap::new();
        hs.insert(AUDIT_RAW_HEADER, "false".parse().unwrap());
        let out = resolve_admin_audit_raw_override(&hs, b"secret", false)
            .ok()
            .flatten();
        assert!(out.is_none());
    }

    #[test]
    fn resolve_override_rejects_true_without_operator_header() {
        let mut hs = HeaderMap::new();
        hs.insert(AUDIT_RAW_HEADER, "true".parse().unwrap());
        // `resolve_admin_audit_raw_override` returns `Err(ApiError)` which
        // doesn't implement `Debug`; match on the error branch directly.
        let outcome = resolve_admin_audit_raw_override(&hs, b"secret", false);
        match outcome {
            Ok(_) => panic!("expected PermissionDenied error"),
            Err(ApiError(AgentumError::PermissionDenied(_))) => {}
            Err(ApiError(other)) => panic!("expected PermissionDenied, got: {other:?}"),
        }
    }

    // Risk decomposition tests
    #[test]
    fn risk_decomposition_for_policy_deny() {
        let (score, decomp) = compute_risk_with_decomposition(&AuditEventType::PolicyDeny, "deny");
        assert_eq!(score, 0.85);
        let decomp = decomp.expect("PolicyDeny should have decomposition");
        assert_eq!(decomp.total, 0.85);
        assert_eq!(decomp.components.len(), 1);
        assert_eq!(decomp.components[0].source, RiskSource::Policy);
        assert_eq!(decomp.components[0].name, "policy_deny");
        assert_eq!(decomp.components[0].score, 0.85);
        assert_eq!(decomp.components[0].weight, 1.0);
    }

    #[test]
    fn risk_decomposition_for_prompt_injection() {
        let (score, decomp) =
            compute_risk_with_decomposition(&AuditEventType::PromptInjectionDetected, "detected");
        assert_eq!(score, 0.95);
        let decomp = decomp.expect("PromptInjectionDetected should have decomposition");
        assert_eq!(decomp.total, 0.95);
        assert_eq!(decomp.components.len(), 1);
        assert_eq!(decomp.components[0].source, RiskSource::Classifier);
        assert_eq!(decomp.components[0].name, "prompt_injection_detected");
    }

    #[test]
    fn risk_decomposition_zero_for_session_started() {
        let (score, decomp) =
            compute_risk_with_decomposition(&AuditEventType::SessionStarted, "ok");
        assert_eq!(score, 0.0);
        assert!(
            decomp.is_none(),
            "Zero-risk events should have no decomposition"
        );
    }

    #[test]
    fn risk_decomposition_components_sum_to_total() {
        // Test all non-zero event types
        let test_cases = vec![
            (AuditEventType::EmergencyRevocation, "revoked"),
            (AuditEventType::PolicyDeny, "deny"),
            (AuditEventType::AuthFailed, "failed"),
            (AuditEventType::DataRedacted, "redacted"),
            (AuditEventType::LlmCall, "ok"),
        ];

        for (event_type, outcome) in test_cases {
            let (score, decomp) = compute_risk_with_decomposition(&event_type, outcome);
            if let Some(d) = decomp {
                // For single-component decompositions (current implementation),
                // sum of (component.score * component.weight) should equal total within ε
                let weighted_sum: f32 = d.components.iter().map(|c| c.score * c.weight).sum();
                assert!((weighted_sum - d.total).abs() < 0.001,
                    "Decomposition components don't sum to total for {:?}: weighted_sum={}, total={}",
                    event_type, weighted_sum, d.total);
                assert!(
                    (d.total - score).abs() < 0.001,
                    "Decomposition total doesn't match risk_score for {:?}",
                    event_type
                );
            }
        }
    }

    #[test]
    fn risk_decomposition_escalated_score_updates_total() {
        // Simulate the escalation logic for denied outcomes
        let event_type = AuditEventType::LlmCall;
        let outcome = "deny";
        let (mut score, mut decomp) = compute_risk_with_decomposition(&event_type, outcome);

        // Original score for LlmCall with deny
        assert_eq!(score, 0.75);

        // Escalate (same logic as ingest handlers)
        score = score.max(0.75);
        if let Some(ref mut d) = decomp {
            d.total = score;
        }

        // After escalation, total should match
        assert_eq!(decomp.as_ref().unwrap().total, 0.75);
    }

    // ── R23 — dimension validation + conversion ──────────────────────────

    fn dim_map(
        pairs: &[(&str, serde_json::Value)],
    ) -> std::collections::BTreeMap<String, serde_json::Value> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect()
    }

    #[test]
    fn dimensions_none_yields_empty_map() {
        let out = validate_and_convert_dimensions(None).expect("None must be valid");
        assert!(out.is_empty());
    }

    // ── P1 (SUC-B2B2B-TIER-REWORK) — end-user tier resolution ────────────

    #[test]
    fn user_tier_agent_forwarded_wins() {
        // B1 — "paid" is in the canonical vocab, so it passes through as `agent`.
        let dims = dim_map(&[("user_tier", serde_json::json!("paid"))]);
        let (tier, source) = resolve_event_user_tier(Some("user-123"), Some(&dims), None);
        assert_eq!(tier.as_deref(), Some("paid"));
        assert_eq!(source.as_deref(), Some("agent"));
    }

    #[test]
    fn event_customer_id_reads_primary_key_dimension() {
        // B2 — the customer id is the JSON-valued `dimensions[<primary_key>]`.
        let dims = dim_map(&[("account_id", serde_json::json!("acme"))]);
        assert_eq!(
            extract_event_customer_id(Some(&dims), Some("account_id")).as_deref(),
            Some("acme")
        );
        // primary_key absent from the dimensions → None.
        assert_eq!(
            extract_event_customer_id(Some(&dims), Some("merchant_id")),
            None
        );
        // empty / unresolved primary_key → None.
        assert_eq!(extract_event_customer_id(Some(&dims), Some("")), None);
        assert_eq!(extract_event_customer_id(Some(&dims), None), None);
        // non-string / empty-string dimension value → None.
        let numeric = dim_map(&[("account_id", serde_json::json!(42))]);
        assert_eq!(
            extract_event_customer_id(Some(&numeric), Some("account_id")),
            None
        );
        let empty = dim_map(&[("account_id", serde_json::json!(""))]);
        assert_eq!(
            extract_event_customer_id(Some(&empty), Some("account_id")),
            None
        );
    }

    #[test]
    fn user_tier_out_of_vocab_forwarded_is_normalized() {
        // B1 — a self-attested junk tier is NORMALIZED to the least-privilege
        // default with source `normalized`, never trusted as `agent` (G7 fix).
        let dims = dim_map(&[("user_tier", serde_json::json!("platinum"))]);
        let (tier, source) = resolve_event_user_tier(Some("user-123"), Some(&dims), None);
        assert_eq!(
            tier.as_deref(),
            Some(agentum_identity_schema::DEFAULT_USER_TIER)
        );
        assert_eq!(source.as_deref(), Some("normalized"));

        // A declared per-agent vocab admits its own value.
        let vocab = vec!["gold".to_string(), "silver".to_string()];
        let dims = dim_map(&[("user_tier", serde_json::json!("gold"))]);
        let (tier, source) = resolve_event_user_tier(Some("user-123"), Some(&dims), Some(&vocab));
        assert_eq!(tier.as_deref(), Some("gold"));
        assert_eq!(source.as_deref(), Some("agent"));
    }

    #[test]
    fn user_tier_anonymous_falls_back_to_no_login() {
        let (tier, source) = resolve_event_user_tier(None, None, None);
        assert_eq!(tier.as_deref(), Some("no-login"));
        assert_eq!(source.as_deref(), Some("inferred"));
    }

    #[test]
    fn user_tier_user_without_forwarded_tier_is_none() {
        let (tier, source) = resolve_event_user_tier(Some("user-123"), None, None);
        assert_eq!(tier, None);
        assert_eq!(source, None);

        // Empty forwarded tier is treated as absent.
        let dims = dim_map(&[("user_tier", serde_json::json!(""))]);
        let (tier, source) = resolve_event_user_tier(Some("user-123"), Some(&dims), None);
        assert_eq!(tier, None);
        assert_eq!(source, None);
    }

    #[test]
    fn user_tier_anonymous_with_forwarded_tier_uses_forwarded() {
        // Anonymous (no resolved user) but the agent still forwarded a tier.
        // "free" is canonical → passes through.
        let dims = dim_map(&[("user_tier", serde_json::json!("free"))]);
        let (tier, source) = resolve_event_user_tier(None, Some(&dims), None);
        assert_eq!(tier.as_deref(), Some("free"));
        assert_eq!(source.as_deref(), Some("agent"));
    }

    #[test]
    fn dimensions_string_values_threaded() {
        let raw = dim_map(&[
            ("customer_id", serde_json::json!("c1")),
            ("user_id", serde_json::json!("u1")),
        ]);
        let out = validate_and_convert_dimensions(Some(raw)).expect("valid dims");
        assert_eq!(out.len(), 2);
        assert_eq!(
            out.get("customer_id"),
            Some(&DimensionValue::String("c1".to_string()))
        );
        assert_eq!(
            out.get("user_id"),
            Some(&DimensionValue::String("u1".to_string()))
        );
    }

    #[test]
    fn dimensions_null_values_dropped_not_stored_as_literal_null() {
        let raw = dim_map(&[
            ("customer_id", serde_json::json!("c1")),
            ("env", serde_json::Value::Null),
        ]);
        let out = validate_and_convert_dimensions(Some(raw)).expect("valid dims");
        assert_eq!(out.len(), 1, "null entry must be dropped, not stored");
        assert!(out.contains_key("customer_id"));
        assert!(
            !out.contains_key("env"),
            "JSON null must not persist as a key"
        );
    }

    #[test]
    fn dimensions_too_many_rejected() {
        let mut raw = std::collections::BTreeMap::new();
        for i in 0..=MAX_DIMENSIONS_PER_EVENT {
            raw.insert(format!("d{i}"), serde_json::json!("v"));
        }
        assert!(raw.len() > MAX_DIMENSIONS_PER_EVENT);
        let err = validate_and_convert_dimensions(Some(raw)).expect_err("over-cap must reject");
        assert!(matches!(err.0, AgentumError::Config(_)));
    }

    #[test]
    fn dimensions_key_too_long_rejected() {
        let long_key = "k".repeat(MAX_DIMENSION_KEY_LEN + 1);
        let raw = dim_map(&[(long_key.as_str(), serde_json::json!("v"))]);
        let err = validate_and_convert_dimensions(Some(raw)).expect_err("long key must reject");
        assert!(matches!(err.0, AgentumError::Config(_)));
    }

    #[test]
    fn dimensions_value_too_long_rejected() {
        let long_val = "v".repeat(MAX_DIMENSION_VALUE_LEN + 1);
        let raw = dim_map(&[("k", serde_json::json!(long_val))]);
        let err = validate_and_convert_dimensions(Some(raw)).expect_err("long value must reject");
        assert!(matches!(err.0, AgentumError::Config(_)));
    }

    #[test]
    fn dimensions_non_string_value_rejected() {
        let raw = dim_map(&[("k", serde_json::json!(42))]);
        let err = validate_and_convert_dimensions(Some(raw)).expect_err("number must reject");
        assert!(matches!(err.0, AgentumError::Config(_)));
    }

    #[test]
    fn dimensions_boundary_lengths_accepted() {
        let key = "k".repeat(MAX_DIMENSION_KEY_LEN);
        let val = "v".repeat(MAX_DIMENSION_VALUE_LEN);
        let raw = dim_map(&[(key.as_str(), serde_json::json!(val))]);
        let out = validate_and_convert_dimensions(Some(raw)).expect("boundary lengths are valid");
        assert_eq!(out.len(), 1);
    }

    // ── R59 — deterministic agent_user_id stamping ───────────────────────

    /// Stamped case: a non-empty resolved user id yields the deterministic
    /// uuid5(tenant:agent:user). Must be byte-identical to the derivation in
    /// `backfill_agent_users.rs:98-101` and R57's `upsert_agent_user_inner`,
    /// so this asserts against an independently-computed uuid5.
    #[test]
    fn agent_user_id_stamped_for_resolved_user() {
        let tenant = "tenant-abc";
        let agent = "agent-xyz";
        let user = "user-42";
        let got = derive_agent_user_id(tenant, agent, user);

        let expected = uuid::Uuid::new_v5(
            &uuid::Uuid::NAMESPACE_OID,
            format!("{tenant}:{agent}:{user}").as_bytes(),
        )
        .to_string();

        assert_eq!(got, Some(expected));
    }

    /// Convergence guard: the stamp must match the exact `"{tenant}:{agent}:{user}"`
    /// format the three sites share. A pinned literal catches any drift in the
    /// separator or namespace.
    #[test]
    fn agent_user_id_format_is_pinned() {
        // uuid5(NAMESPACE_OID, "t:a:u")
        let expected = uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, b"t:a:u").to_string();
        assert_eq!(derive_agent_user_id("t", "a", "u"), Some(expected));
    }

    /// Absent case: an empty user id leaves the event unattributed (`None`),
    /// so the materialiser's empty-id filter behaviour is unchanged for
    /// service-credential traffic with no end user.
    #[test]
    fn agent_user_id_absent_when_user_empty() {
        assert_eq!(derive_agent_user_id("tenant-abc", "agent-xyz", ""), None);
    }

    /// Preserved case: the batch loop only computes a stamp when there is a
    /// resolved user id; the derivation itself never fabricates an id from an
    /// empty user. (The caller-set-preservation invariant is structural — the
    /// `AuditIngestRequest` wire shape has no `agent_user_id` field, so the
    /// loop substitutes for `AuditEvent::default()`'s `None` only.)
    #[test]
    fn agent_user_id_is_deterministic_across_calls() {
        let a = derive_agent_user_id("t1", "a1", "u1");
        let b = derive_agent_user_id("t1", "a1", "u1");
        assert!(a.is_some());
        assert_eq!(a, b, "derivation must be stable for identical inputs");
        // Distinct user → distinct id.
        assert_ne!(a, derive_agent_user_id("t1", "a1", "u2"));
    }
}
