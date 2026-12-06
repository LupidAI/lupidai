use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::{
    extract::{Extension, Path, Query, RawQuery, State},
    response::{sse::Event, Sse},
    Json,
};
use base64::Engine;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, VerifyingKey};
use futures::stream::Stream;
use serde::Deserialize;
use sqlx::Row;
use tokio::time::Duration;
use tokio_stream::wrappers::BroadcastStream;

use crate::{
    audit_redaction::redact_audit_body_for_role,
    error::ApiError,
    middleware::{
        reject_read_only_for_mutation, reject_scoped_key, require_agent_scope_match, require_role,
        OperatorIdentity, OperatorRole, PlatformRole,
    },
    state::AppState,
};
use agentum_core::{
    models::audit::{AuditEvent, AuditEventType},
    AgentumError,
};
use uuid::Uuid;

/// 2026-06-03 audit-hierarchy plan — Task 2.2 shadow flag.
///
/// `AGENTUM_ALERTS_RBAC_ENFORCE` gates the Operator-role body
/// redaction on `/audit` and `/audit/{agent_id}`. Default = enforce-on.
/// Any value OTHER than the literal `"false"` enforces; setting the
/// var to `false` restores the legacy "Operator sees raw bodies"
/// behaviour for the rollback window documented in the plan.
fn alerts_rbac_enforce_enabled() -> bool {
    std::env::var("AGENTUM_ALERTS_RBAC_ENFORCE").as_deref() != Ok("false")
}

/// Apply the Operator-role body redaction to every row of the
/// `events` array on a rendered audit-query response body. No-op for
/// roles Admin and above (the helper short-circuits on `role`); also
/// no-op when the shadow flag is set to `"false"` (rollback window).
///
/// Uses `if let Some(arr) = …` rather than `unwrap()` to honour the
/// workspace no-panic rule (CLAUDE.md cardinal: no `unwrap()` outside
/// `#[cfg(test)]`). If the response body is malformed (missing or
/// non-array `events`), this is a silent no-op — preferable to a
/// 500 since the response itself is otherwise well-formed.
fn redact_audit_response_body(body: &mut serde_json::Value, role: OperatorRole) {
    if !alerts_rbac_enforce_enabled() {
        return;
    }
    if let Some(arr) = body.get_mut("events").and_then(|v| v.as_array_mut()) {
        for row in arr.iter_mut() {
            redact_audit_body_for_role(role.clone(), row);
        }
    }
}

/// Canonical JSON projection of an `AuditEvent` for client consumption.
/// Shared between `query_audit`, `query_audit_for_agent`,
/// `query_audit_by_trace`, and the incident-snapshot detail endpoint so
/// the frontend can render any of them with one event-row component.
///
/// Adding a field to `AuditEvent` requires editing only this function;
/// downstream renderers automatically pick it up.
pub(crate) fn render_audit_event(e: &AuditEvent) -> serde_json::Value {
    // Δ-AUDIT — expand `e.dimensions` two ways for downstream consumers:
    //
    // 1. As a `"dimensions": { name: value }` object so SDK clients can
    //    enumerate the resolved dimension set without re-parsing flat
    //    keys.
    // 2. As flat `"dim_<name>": <value>` fields so the FE chip predicate
    //    (`frontend/components/audit/dimension-filter.tsx::readEventField`)
    //    can resolve a chip keyed `dim_customer_id` against
    //    `event.dim_customer_id` with no client-side allowlist. The wire
    //    contract for the chip key has `dim_` as part of the name; we
    //    keep the same on the JSON to avoid a FE schema rewrite.
    let mut json = serde_json::json!({
        "event_id": e.event_id,
        "event_type": e.event_type.to_string(),
        "ts": e.ts,
        "log_timestamp": e.log_timestamp,
        "agent_id": e.agent_id,
        "session_id": e.session_id,
        "tenant_id": e.tenant_id,
        // Workspace/project scope columns. None for historical rows and
        // for events that legitimately belong to no project (tenant-wide
        // settings changes, un-onboarded agents).
        "workspace_id": e.workspace_id,
        "project_id": e.project_id,
        "actor": e.actor,
        "tool": e.tool,
        "resource": e.resource,
        "outcome": e.outcome,
        "rule_id": e.rule_id,
        "risk_score": e.risk_score,
        "risk_decomposition": e.risk_decomposition,
        "detail": e.detail,
        "user_id": e.user_id,
        "user_email": e.user_email,
        "user_trust": e.user_trust,
        "resource_id": e.resource_id,
        "trace_id": e.trace_id,
        "severity": e.severity,
        "classification": e.classification,
        "source_ip": e.source_ip,
        "request_id": e.request_id,
        "sequence_no": e.sequence_no,
        "http_context": e.http_context,
        "before_value": e.before_value,
        "after_value": e.after_value,
        "changed_fields": e.changed_fields,
        "operator_id": e.operator_id,
        "operator_email": e.operator_email,
        "operator_role": e.operator_role,
        "tags": e.tags,
        "dimensions": e.dimensions,
    });
    // LOG-R1 — governed-turn telemetry + trace/policy-context fields that exist
    // on `AuditEvent` (populated by R22 governed turns and the Cedar decision
    // path) but were previously dropped by this projection, so the frontend Cost
    // tab, Trace tab, Policy-context panel, and turn grouping never received
    // them. Purely additive; each Option/String/bool renders via serde (null /
    // "" / false when absent), matching the existing optional-field emission
    // pattern above. Built as a separate object + merged below rather than
    // inlined into the object literal above, which would blow the `json!`
    // recursion limit given the field count.
    let governed_turn = serde_json::json!({
        "decision_source": e.decision_source,
        "turn_id": e.turn_id,
        "governing_revision_id": e.governing_revision_id,
        "governing_revision_hash": e.governing_revision_hash,
        "latency_ms": e.latency_ms,
        "prompt_tokens": e.prompt_tokens,
        "completion_tokens": e.completion_tokens,
        "cost_usd": e.cost_usd,
        "span_id": e.span_id,
        "parent_span_id": e.parent_span_id,
        "hitl_grant_id": e.hitl_grant_id,
        "cache_hit": e.cache_hit,
        "outcome_raw": e.outcome_raw,
        "pii_key_id": e.pii_key_id,
        // SUC-UI-1a follow — identity/session pivot fields. These exist on
        // `AuditEvent` (projected by the store's `query`) but were previously
        // dropped by this projection, so the console list predicate dropped
        // every server-filtered event and the detail panel could not render
        // them. Purely additive; null when absent.
        "agent_user_id": e.agent_user_id,
        "mcp_server_id": e.mcp_server_id,
        "user_tier": e.user_tier,
    });
    if let (Some(obj), serde_json::Value::Object(extra)) = (json.as_object_mut(), governed_turn) {
        for (k, v) in extra {
            obj.insert(k, v);
        }
    }
    // Flat `dim_<name>` projection for chip-key compatibility. Skips
    // `Null` variants — the FE predicate treats absent ≡ undefined,
    // emitting a JSON null would create a false-positive match against
    // a chip with an empty value.
    if let Some(obj) = json.as_object_mut() {
        for (name, value) in &e.dimensions {
            if let agentum_core::models::audit::DimensionValue::String(s) = value {
                obj.insert(format!("dim_{name}"), serde_json::Value::String(s.clone()));
            }
        }
    }
    json
}

/// W4-B7 (D2 Slice-2) — OpenAPI schema mirror of a single audit row as
/// projected by [`render_audit_event`]. This struct is **documentation-only**:
/// the handlers keep returning `Json<serde_json::Value>` (the row is built by
/// `render_audit_event`'s `json!`), so serialization is byte-identical. The
/// field set + names mirror `render_audit_event`'s `json!({...})` + the
/// `governed_turn` merge exactly. Genuinely-dynamic sub-objects
/// (`detail`, `dimensions`, `risk_decomposition`, `http_context`,
/// `before_value`, `after_value`, `tags`, plus the flat `dim_<name>`
/// projection) are typed as free-form `serde_json::Value` rather than guessing
/// a concrete shape — a wrong concrete type would generate a worse client type
/// than an open object. Adding a field here without matching
/// `render_audit_event` would drift the generated type from the wire; keep the
/// two in lockstep.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AuditEventResponse {
    pub event_id: String,
    pub event_type: String,
    pub ts: String,
    pub log_timestamp: String,
    pub agent_id: String,
    pub session_id: String,
    pub tenant_id: String,
    #[schema(nullable)]
    pub workspace_id: Option<String>,
    #[schema(nullable)]
    pub project_id: Option<String>,
    pub actor: String,
    pub tool: String,
    pub resource: String,
    pub outcome: String,
    #[schema(nullable)]
    pub rule_id: Option<String>,
    pub risk_score: f32,
    /// Free-form structured risk breakdown; shape is event-type-specific.
    #[schema(value_type = Object, nullable)]
    pub risk_decomposition: serde_json::Value,
    /// Free-form event-type-specific detail blob.
    #[schema(value_type = Object)]
    pub detail: serde_json::Value,
    #[schema(nullable)]
    pub user_id: Option<String>,
    #[schema(nullable)]
    pub user_email: Option<String>,
    #[schema(nullable)]
    pub user_trust: Option<String>,
    #[schema(nullable)]
    pub resource_id: Option<String>,
    #[schema(nullable)]
    pub trace_id: Option<String>,
    /// Categorical severity; free-form (`Severity` enum serialization).
    #[schema(value_type = Object, nullable)]
    pub severity: serde_json::Value,
    /// Broad classification bucket; free-form (`EventClassification`).
    #[schema(value_type = Object, nullable)]
    pub classification: serde_json::Value,
    #[schema(nullable)]
    pub source_ip: Option<String>,
    #[schema(nullable)]
    pub request_id: Option<String>,
    /// Per-tenant monotonic sequence number; `null` for pre-migration rows.
    #[schema(nullable)]
    pub sequence_no: Option<u64>,
    /// Structured HTTP context; free-form.
    #[schema(value_type = Object, nullable)]
    pub http_context: serde_json::Value,
    /// Resource state before the change; free-form.
    #[schema(value_type = Object, nullable)]
    pub before_value: serde_json::Value,
    /// Resource state after the change; free-form.
    #[schema(value_type = Object, nullable)]
    pub after_value: serde_json::Value,
    #[schema(nullable)]
    pub changed_fields: Option<Vec<String>>,
    #[schema(nullable)]
    pub operator_id: Option<String>,
    #[schema(nullable)]
    pub operator_email: Option<String>,
    #[schema(nullable)]
    pub operator_role: Option<String>,
    /// Arbitrary key-value tags; free-form.
    #[schema(value_type = Object, nullable)]
    pub tags: serde_json::Value,
    /// Resolved identity-schema dimensions map; free-form.
    #[schema(value_type = Object)]
    pub dimensions: serde_json::Value,
    // ── governed_turn merge (see `render_audit_event`) ──
    #[schema(nullable)]
    pub decision_source: Option<String>,
    #[schema(nullable)]
    pub turn_id: Option<String>,
    #[schema(nullable)]
    pub governing_revision_id: Option<String>,
    #[schema(nullable)]
    pub governing_revision_hash: Option<String>,
    #[schema(nullable)]
    pub latency_ms: Option<u64>,
    #[schema(nullable)]
    pub prompt_tokens: Option<u64>,
    #[schema(nullable)]
    pub completion_tokens: Option<u64>,
    #[schema(nullable)]
    pub cost_usd: Option<f64>,
    #[schema(nullable)]
    pub span_id: Option<String>,
    #[schema(nullable)]
    pub parent_span_id: Option<String>,
    #[schema(nullable)]
    pub hitl_grant_id: Option<String>,
    pub cache_hit: bool,
    #[schema(nullable)]
    pub outcome_raw: Option<String>,
    #[schema(nullable)]
    pub pii_key_id: Option<String>,
    // ── SUC-UI-1a identity/session pivot fields (see `render_audit_event`) ──
    #[schema(nullable)]
    pub agent_user_id: Option<String>,
    #[schema(nullable)]
    pub mcp_server_id: Option<String>,
    #[schema(nullable)]
    pub user_tier: Option<String>,
}

/// W4-B7 (D2 Slice-2) — OpenAPI schema mirror of the paginated audit-query
/// envelope assembled at the end of [`query_audit`] /
/// [`query_audit_workspace`] / [`query_audit_for_agent`]. Documentation-only:
/// the handlers keep returning `Json<serde_json::Value>` built from a `json!`,
/// so serialization is byte-identical.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AuditQueryResponse {
    pub events: Vec<AuditEventResponse>,
    pub total: u64,
    pub page_count: u64,
    pub limit: u32,
    pub offset: i64,
}

#[derive(Debug, Deserialize)]
pub struct AuditQuery {
    pub agent_id: Option<String>,
    pub event_type: Option<String>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    pub user_email: Option<String>,
    pub user_trust: Option<String>,
    pub resource_id: Option<String>,
    #[serde(default = "default_limit")]
    pub limit: u32,
    pub offset: Option<i64>,
    /// Opt out of the cross-tenant widen (`tenant_id = ? OR
    /// target_tenant_id = ?`) and restore the legacy single-dimension
    /// view. Default `false` so operators of regulated tenants see
    /// SuperAdmin actions performed against their data; set
    /// `?exclude_inbound_super_admin=true` to suppress inbound
    /// cross-tenant rows.
    #[serde(default)]
    pub exclude_inbound_super_admin: bool,
    /// Filter to a single workspace. Compared against the
    /// per-row `workspace_id` populated by the resolver at write
    /// time. The comparison is pushed into the SQL `WHERE` clause
    /// so paginated `total` reflects the narrowed page.
    #[serde(default)]
    pub workspace_id: Option<String>,
    /// Filter to a single project. Same shape and lifecycle as
    /// `workspace_id` above.
    #[serde(default)]
    pub project_id: Option<String>,
    /// Filter to a single `tool`. Supports a trailing/embedded
    /// `%` wildcard (`?tool=workspace.%`), in which case the store uses
    /// `tool LIKE`; otherwise an exact `tool =` match. Routed through the
    /// store's `ch_string_safe` injection guard.
    #[serde(default)]
    pub tool: Option<String>,
    /// Filter to a SET of event types via a comma-separated
    /// list of snake_case names (`?event_types=agent_registered,state_transition`).
    /// The handler splits on commas, trims, and drops empty segments; the
    /// store validates each against the same `VALID_EVENT_TYPES` whitelist
    /// the single `event_type` param uses and emits `event_type IN (...)`.
    /// Composes (AND) with the single `event_type` filter. Backs the
    /// Agent-detail Audit tab's agent-modification preset.
    #[serde(default)]
    pub event_types: Option<String>,
    /// LOG-R1c — FacetRail filter: narrow to one ADR-0010 decision plane id
    /// (`inproc`/`proxy`/`mcp_gateway`/…). Pushed into the SQL `WHERE` clause
    /// so paginated `total` reflects the narrowed page. `None` adds no
    /// predicate.
    #[serde(default)]
    pub decision_source: Option<String>,
    /// LOG-R1c — FacetRail filter: narrow to one governed turn's 4-event
    /// lifecycle. Same lifecycle as `decision_source` above. `None` adds no
    /// predicate.
    #[serde(default)]
    pub turn_id: Option<String>,
    /// SUC-UI-1a — pivot filter: narrow to one canonical end-user
    /// (`?agent_user_id=`). Backs the Users-drawer "View audit" pivot.
    /// Pushed into the SQL `WHERE` clause so paginated `total` reflects the
    /// narrowed page. `None` adds no predicate.
    #[serde(default)]
    pub agent_user_id: Option<String>,
    /// SUC-UI-1a — pivot filter: narrow to one session (`?session_id=`).
    /// Backs the Sessions-row "View audit" pivot. Same lifecycle as
    /// `agent_user_id`.
    #[serde(default)]
    pub session_id: Option<String>,
    /// SUC-UI-1a — pivot filter: narrow to one MCP server
    /// (`?mcp_server_id=`). Same lifecycle as `agent_user_id`.
    #[serde(default)]
    pub mcp_server_id: Option<String>,
    /// SUC-UI-1a — pivot filter: narrow to one user tier (`?user_tier=`).
    /// Same lifecycle as `agent_user_id`.
    #[serde(default)]
    pub user_tier: Option<String>,
    /// U2 / AUD-2 — server-side free-text search (`?q=`): case-insensitive
    /// substring over the row's plaintext columns + `detail`, bound (never
    /// interpolated), at most `MAX_FEED_SEARCH_CHARS` characters.
    #[serde(default)]
    pub q: Option<String>,
    /// U2 / AUD-1 — include "Test a command" dry runs (`policy_simulated`)
    /// in the feed. Default `false`: they are hidden unless asked for, or
    /// unless the caller filters by that event type.
    #[serde(default)]
    pub include_simulated: bool,
}

/// U2 (AUD-1 / AUD-2) — the operator-feed refinement for one request.
///
/// Simulations are hidden unless `include_simulated` is set or the caller
/// explicitly filters by `policy_simulated` (so the type stays filterable).
/// A blank `?q=` is no search; an over-long / control-character one is a
/// 400 (never silently truncated).
pub(crate) fn feed_refine(
    text: Option<&str>,
    include_simulated: bool,
    event_type: Option<&str>,
    event_types: &[String],
) -> Result<agentum_audit::store::AuditFeedRefine, ApiError> {
    use agentum_audit::store::{AuditFeedRefine, POLICY_SIMULATED_EVENT_TYPE};
    let asks_for_simulations = event_type == Some(POLICY_SIMULATED_EVENT_TYPE)
        || event_types
            .iter()
            .any(|t| t.as_str() == POLICY_SIMULATED_EVENT_TYPE);
    let refine = AuditFeedRefine {
        hide_simulations: !(include_simulated || asks_for_simulations),
        text: text
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_string),
    };
    refine
        .validate()
        .map_err(|_| ApiError(AgentumError::BadRequest("invalid_search_text".to_string())))?;
    Ok(refine)
}

/// Split a comma-separated `event_types` query param into a
/// trimmed, empty-dropped `Vec<String>`. Whitelist validation happens in
/// the store (same `VALID_EVENT_TYPES` gate the single `event_type` uses),
/// so this only normalises the wire shape. Mirrors how the single `tool`
/// filter splits `tool_patterns` at the route boundary.
pub(crate) fn parse_event_types(raw: Option<&str>) -> Vec<String> {
    raw.map(|s| {
        s.split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .collect()
    })
    .unwrap_or_default()
}

/// V01a — parse `?dim[<key>]=<value>` bracket-notation query
/// params into a `HashMap<String, String>`.
///
/// Why a manual parser: `axum::extract::Query<T>` uses `serde_urlencoded`
/// which does NOT support bracket notation / nested maps.
/// `axum-extra::extract::Query` (the `serde_qs`-backed extractor) does,
/// but pulling it in is a new workspace dep for a single ~15-line helper.
/// The parser stays here so every audit-query handler reaches for the
/// same wire contract.
///
/// Wire shape:
///   `?dim[account_id]=acme&dim[user_class]=paying` → `{account_id: acme,
///   user_class: paying}`
///
/// Semantics:
///   - Keys with whitespace, unbalanced brackets, or duplicate entries
///     are dropped silently here; the store's `validate_dim_filters`
///     applies the authoritative `^[a-z][a-z0-9_]{0,31}$` shape gate and
///     surfaces `UnknownDimension` on a bad key.
///   - Duplicate `?dim[k]=a&dim[k]=b` → last-wins. Explicitly disallowing
///     multi-value (per spec § Out of scope) means the store will treat
///     the collapsed value as a single equality filter.
///   - Values are URL-decoded via `percent-encoding`-style fallback: the
///     incoming raw query already had its '&' / '=' delimiters split, so
///     the value as received is the percent-encoded form; we
///     decode `%XX` sequences and `+` → space to match HTML form semantics.
///   - Non-`dim[...]` keys are ignored. The caller still uses
///     `Query<AuditQuery>` for the rest of the params.
pub(crate) fn parse_dim_filters(raw_query: Option<&str>) -> HashMap<String, String> {
    let mut out: HashMap<String, String> = HashMap::new();
    let Some(qs) = raw_query else {
        return out;
    };
    for pair in qs.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = match pair.split_once('=') {
            Some(parts) => parts,
            None => continue,
        };
        // Match `dim[<key>]` with literal brackets. Anything else is for
        // a different extractor.
        let k_decoded = url_decode(k_raw);
        let Some(rest) = k_decoded.strip_prefix("dim[") else {
            continue;
        };
        let Some(key) = rest.strip_suffix(']') else {
            continue;
        };
        if key.is_empty() {
            continue;
        }
        let value = url_decode(v_raw);
        // Last-wins per spec § Out of scope. Multi-value variant is
        // deliberately disallowed; a future range/IN-list extension can
        // ride a different wire shape (e.g. `dim[k][]=`).
        out.insert(key.to_string(), value);
    }
    out
}

/// Minimal URL-decode (`%XX` + `+` → space) for the dim-filter parser.
/// Inlined here to avoid pulling `percent-encoding` for one call site;
/// we do not need full RFC-3986 escape coverage for either the
/// `^[a-z][a-z0-9_]{0,31}$` key shape or for the conservative value set
/// (`ch_string_safe` rejects `'` and `\` downstream, so the store's
/// guard catches anything ambiguous).
fn url_decode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                match (hi, lo) {
                    (Some(h), Some(l)) => {
                        out.push(((h << 4) | l) as u8 as char);
                        i += 3;
                    }
                    _ => {
                        out.push(bytes[i] as char);
                        i += 1;
                    }
                }
            }
            b => {
                out.push(b as char);
                i += 1;
            }
        }
    }
    out
}

fn default_limit() -> u32 {
    100
}

/// Route-layer scope filter.
///
/// Two filters apply in series:
///
/// 1. **Opt-in query-param filter** (`?workspace_id=` / `?project_id=`)
///    drops rows that don't match the caller-supplied scope. The
///    underlying `AuditStore::query` trait carries scope params
///    and SQL-pushes the same predicates; this post-filter is
///    therefore a defence-in-depth no-op for the opt-in case (still
///    enforced once, but in two places). Retained for the always-on
///    path below which is route-layer-only.
///
/// 2. **Always-on per-row scope enforcement** —
///    `allowed_projects = Some(set)` means the caller does NOT hold
///    tenant-wide audit access; every row whose `project_id` is not
///    in `set` is dropped. Rows with NULL `project_id` (tenant-wide
///    events or historical) are also dropped when a filter
///    is in force. `allowed_projects = None` means tenant-wide audit
///    access (TenantOwner / TenantAdmin / TenantAuditor / SuperAdmin
///    via the cascade) — no filter is applied.
///
/// This replaces the previous opt-in-only behaviour where an operator
/// with project-scoped audit access could `GET /audit` without a
/// query param and see EVERY row in the tenant.
///
/// The opt-in `?workspace_id=` / `?project_id=` narrowing
/// case is pushed into the SQL `WHERE` clause via the trait's
/// scope params; paginated `total` matches the narrowed page. The
/// always-on `allowed_projects` post-filter below is independent and
/// kept (workspace-plane grants do not today expand into their child
/// project ids — under-permissive, not over-permissive; see
/// `allowed_project_ids_for_audit` doc).
pub(crate) fn apply_scope_filter(
    events: Vec<AuditEvent>,
    workspace_id: Option<&str>,
    project_id: Option<&str>,
    allowed_projects: Option<&HashSet<String>>,
) -> Vec<AuditEvent> {
    if workspace_id.is_none() && project_id.is_none() && allowed_projects.is_none() {
        return events;
    }
    events
        .into_iter()
        .filter(|e| {
            if let Some(ws) = workspace_id {
                match &e.workspace_id {
                    Some(row_ws) if row_ws == ws => {}
                    _ => return false,
                }
            }
            if let Some(p) = project_id {
                match &e.project_id {
                    Some(row_p) if row_p == p => {}
                    _ => return false,
                }
            }
            // Always-on per-row enforcement. NULL
            // project_id rows are NOT visible to operators without
            // tenant-wide audit access.
            if let Some(allowed) = allowed_projects {
                match &e.project_id {
                    Some(row_p) if allowed.contains(row_p) => {}
                    _ => return false,
                }
            }
            true
        })
        .collect()
}

/// Flatten the operator's allowed-projects set
/// into the three count-narrowing dispositions the `count`/`query` join
/// needs to honour for `total == events.length` parity.
///
/// `None`        → tenant-wide audit access. The handler runs `count` with
///                 no `project_id IN (…)` predicate.
/// `Some(empty)` → operator has zero project grants. The handler MUST
///                 short-circuit and return `total = 0, events = []`
///                 without touching the store — `apply_scope_filter`
///                 would drop every row anyway, and an `IN ()` predicate
///                 is not portable SQL. Without this branch, `count`
///                 would over-report against a post-filter that drops
///                 everything (a count-only leak).
/// `Some(set)`   → restrict the count to these project ids. The handler
///                 passes the `Vec` to `count`, which interpolates it
///                 into `project_id IN ('p1','p2',…)`.
///
/// Used in concert with `apply_scope_filter`, which keeps the same set as
/// defence-in-depth on the events array.
pub(crate) enum CountScopeDisposition {
    /// `None` arm — tenant-wide audit access; no narrowing.
    Unrestricted,
    /// `Some(empty)` arm — short-circuit the handler.
    EmptyAllowedSet,
    /// `Some(set)` arm — bind `set` as `project_id IN (…)`.
    Narrowed(Vec<String>),
}

pub(crate) fn allowed_projects_to_count_filter(
    allowed: Option<&HashSet<String>>,
) -> CountScopeDisposition {
    match allowed {
        None => CountScopeDisposition::Unrestricted,
        Some(set) if set.is_empty() => CountScopeDisposition::EmptyAllowedSet,
        Some(set) => CountScopeDisposition::Narrowed(set.iter().cloned().collect()),
    }
}

/// Workspace → project-id list helper.
///
/// Returns every `projects.project_id` (as string) under the given
/// workspace that hasn't been soft-deleted. Used by the workspace-aggregate
/// audit handlers (`timeline_audit`, `cost_rollup`, `audit_stream_workspace`)
/// to push the workspace's project set into the ClickHouse / Postgres
/// `project_id IN (…)` clause, and to populate the snapshot set the SSE
/// filter compares each broadcast event against.
///
/// Project lists are small at v1 scale (single-digit to low-double-digit
/// per workspace); this is a single round-trip per request, no cache.
async fn workspace_project_ids(
    pool: &sqlx::AnyPool,
    workspace_id: &Uuid,
) -> Result<Vec<String>, AgentumError> {
    let rows = sqlx::query(
        "SELECT project_id::text AS project_id FROM projects \
         WHERE workspace_id = $1::uuid AND deleted_at IS NULL",
    )
    .bind(workspace_id.to_string())
    .fetch_all(pool)
    .await
    .map_err(AgentumError::Database)?;
    rows.into_iter()
        .map(|r| {
            r.try_get::<String, _>("project_id")
                .map_err(AgentumError::Database)
        })
        .collect()
}

// NOTE: `maybe_emit_audit_accessed` was removed from audit query endpoints.
// Dashboard reads should not generate meta-events — it creates a circular
// feedback loop (query → emit → query → emit). Compliance report endpoints
// in compliance.rs retain their own `maybe_emit_audit_accessed` for SOC2.

#[utoipa::path(
    get,
    path = "/workspaces/{workspace_id}/projects/{project_id}/audit",
    tag = "audit",
    params(
        ("workspace_id" = String, Path, description = "Workspace UUID"),
        ("project_id" = String, Path, description = "Project UUID"),
        ("agent_id" = Option<String>, Query, description = "Narrow to a single agent within the project"),
        ("event_type" = Option<String>, Query, description = "Filter by event type"),
        ("user_email" = Option<String>, Query, description = "Filter by user email"),
        ("user_trust" = Option<String>, Query, description = "Filter by user trust level (trusted|verified|service)"),
        ("resource_id" = Option<String>, Query, description = "Filter by resource ID"),
        ("limit" = Option<i64>, Query, description = "Max results (default 100)"),
        ("offset" = Option<i64>, Query, description = "Pagination offset"),
    ),
    responses(
        (status = 200, description = "Audit events", body = AuditQueryResponse),
    ),
)]
pub async fn query_audit(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
    Query(q): Query<AuditQuery>,
    RawQuery(raw_qs): RawQuery,
) -> Result<Json<serde_json::Value>, ApiError> {
    // V01a — `?dim[<key>]=<value>` bracket-notation lives on the raw
    // query string because `axum::extract::Query` (serde_urlencoded)
    // doesn't support nested maps. See `parse_dim_filters` doc.
    let dim_filters = parse_dim_filters(raw_qs.as_deref());
    // The router-attached `require_action(ProjectAuditRead)` already gated.
    reject_scoped_key(&op)?;
    // Reject conflicting query params: the path is authoritative for scope.
    // Defence-in-depth against a caller pinning `?project_id=` to a sibling
    // project the URL path didn't authorise.
    let path_ws = workspace_id.to_string();
    let path_p = project_id.to_string();
    reject_conflicting_scope_params(&q, &path_ws, &path_p)?;
    // Rate limit audit queries to prevent insider exfiltration.
    // 120 requests/min per operator is generous for dashboard usage but blocks
    // automated scripts. NIST AU-9: protect audit information from exfiltration.
    let rate_key = format!("{}:{}", op.tenant_id, op.email);
    if state.audit_query_limiter.check(&rate_key).is_err() {
        return Err(ApiError(agentum_core::AgentumError::RateLimited(
            op.email.clone(),
        )));
    }
    let _start = std::time::Instant::now();
    // Audit-dump anomaly detector. Record before any
    // further work so the rule fires even if the query itself errors out,
    // which is the more suspicious pattern (scanner hunting for 200s).
    state
        .anomaly
        .record_audit_query(&op.tenant_id, &op.email)
        .await;
    // Flush buffered events before querying so callers see the latest data.
    state.recorder.flush().await;
    let offset = q.offset.unwrap_or(0).max(0);
    // Cap limit at 500 to prevent excessive result sets
    let limit = q.limit.min(500);

    // Normalise the comma-separated `?event_types=` param once.
    // Empty → no `event_type IN (...)` predicate; non-empty → the store
    // validates each entry against `VALID_EVENT_TYPES` and ANDs the IN-list.
    let event_types = parse_event_types(q.event_types.as_deref());
    // U2 — hide simulations by default; server-side free-text search.
    let refine = feed_refine(
        q.q.as_deref(),
        q.include_simulated,
        q.event_type.as_deref(),
        &event_types,
    )?;

    // Compute the operator's accessible project
    // set BEFORE the `count`/`query` join so it can be pushed into the SQL
    // `WHERE` clause for BOTH calls. Without this, a project-scoped operator
    // could observe `total > events.length` for cross-project rows the
    // post-filter would drop — a count-only leak that lets them infer the
    // existence of rows in sibling projects.
    //
    // `None` = tenant-wide audit access (TenantAuditor/Owner/SuperAdmin —
    // no narrowing). `Some(set)` = restrict to these project ids.
    let allowed_projects =
        crate::middleware::scope_access::allowed_project_ids_for_audit_for_op(&state, &op)
            .await
            .map_err(ApiError)?;
    let allowed_disposition = allowed_projects_to_count_filter(allowed_projects.as_ref());

    // `Some(empty_set)` short-circuit: the operator holds zero project
    // grants, so `apply_scope_filter` would drop every row regardless of
    // what `count`/`query` return. Skip the DB round-trip and return an
    // empty page — both `total` and `page_count` are 0, so no count leak.
    if matches!(allowed_disposition, CountScopeDisposition::EmptyAllowedSet) {
        return Ok(Json(serde_json::json!({
            "events": Vec::<serde_json::Value>::new(),
            "total": 0usize,
            "page_count": 0usize,
            "limit": limit,
            "offset": offset,
        })));
    }
    let allowed_projects_slice: &[String] = match &allowed_disposition {
        CountScopeDisposition::Narrowed(v) => v.as_slice(),
        // Unrestricted (and EmptyAllowedSet, which we already returned for)
        // both pass an empty slice — the store treats `&[]` as "no
        // narrowing predicate", matching `apply_scope_filter`'s `None` arm.
        _ => &[],
    };

    // count() and query() touch the same table but are fully independent reads —
    // dispatch both concurrently so latency = max(count, query) rather than their sum.
    let tenant_id = op.tenant_id.clone();
    let (total_result, events_result) = tokio::join!(
        state.audit_store.count_refined(
            Some(tenant_id.as_str()),
            q.agent_id.as_deref(),
            q.event_type.as_deref(),
            // Multi-value `?event_types=` filter.
            &event_types,
            q.from,
            q.to,
            q.user_email.as_deref(),
            q.user_trust.as_deref(),
            q.resource_id.as_deref(),
            // Single-value `?tool=` filter. No multi-pattern filter at this
            // route.
            q.tool.as_deref(),
            &[],
            // Path captures override any opt-in query params. The handler
            // asserted equality above, so this is the single source of
            // scope for both `count` and `query`.
            Some(path_ws.as_str()),
            Some(path_p.as_str()),
            // V01a — dim pushdown for COUNT so paginated `total`
            // honours the same narrowing as the rows.
            &dim_filters,
            // Operator scope narrowing for `total` parity with
            // `apply_scope_filter` below.
            allowed_projects_slice,
            // LOG-R1c — FacetRail facet filters.
            q.decision_source.as_deref(),
            q.turn_id.as_deref(),
            // SUC-UI-1a — identity/session pivot filters.
            q.agent_user_id.as_deref(),
            q.session_id.as_deref(),
            q.mcp_server_id.as_deref(),
            q.user_tier.as_deref(),
            &refine,
        ),
        state.audit_store.query_refined(
            Some(tenant_id.as_str()),
            q.agent_id.as_deref(),
            q.event_type.as_deref(),
            // Multi-value `?event_types=` filter.
            &event_types,
            q.from,
            q.to,
            q.user_email.as_deref(),
            q.user_trust.as_deref(),
            q.resource_id.as_deref(),
            // Single-value `?tool=` filter.
            q.tool.as_deref(),
            &[],
            Some(path_ws.as_str()),
            Some(path_p.as_str()),
            // V01a — dim pushdown.
            &dim_filters,
            limit,
            offset,
            // Operator audit feed — widen by default so SuperAdmin
            // actions targeting this tenant are visible. Operators can
            // opt out via `?exclude_inbound_super_admin=true`.
            !q.exclude_inbound_super_admin,
            // LOG-R1c — FacetRail facet filters.
            q.decision_source.as_deref(),
            q.turn_id.as_deref(),
            // SUC-UI-1a — identity/session pivot filters.
            q.agent_user_id.as_deref(),
            q.session_id.as_deref(),
            q.mcp_server_id.as_deref(),
            q.user_tier.as_deref(),
            &refine,
        ),
    );
    let absolute_total = total_result.unwrap_or(0) as usize;
    let events = events_result?;

    // Pass the path scope (not the query params) to the post-filter. With
    // the path-scope already pushed into the store call above, this is a
    // no-op for the common case; it remains the defence-in-depth catch for
    // the SuperAdmin inbound widen. The per-row `allowed_projects`
    // post-filter is kept as defence-in-depth even though `count` now
    // honours the same set.
    let events = apply_scope_filter(
        events,
        Some(path_ws.as_str()),
        Some(path_p.as_str()),
        allowed_projects.as_ref(),
    );

    let items: Vec<_> = events.iter().map(render_audit_event).collect();

    let response = Json(serde_json::json!({
        "events": items,
        "total": absolute_total,
        "page_count": items.len(),
        "limit": limit,
        "offset": offset,
    }));

    Ok(response)
}

#[utoipa::path(
    get,
    path = "/workspaces/{workspace_id}/audit/events",
    tag = "audit",
    params(
        ("workspace_id" = String, Path, description = "Workspace UUID"),
        ("project_id" = Option<String>, Query, description = "Optional narrowing filter to a single project inside the workspace"),
        ("agent_id" = Option<String>, Query, description = "Narrow to a single agent within the workspace"),
        ("event_type" = Option<String>, Query, description = "Filter by event type"),
        ("user_email" = Option<String>, Query, description = "Filter by user email"),
        ("user_trust" = Option<String>, Query, description = "Filter by user trust level (trusted|verified|service)"),
        ("resource_id" = Option<String>, Query, description = "Filter by resource ID"),
        ("limit" = Option<i64>, Query, description = "Max results (default 100)"),
        ("offset" = Option<i64>, Query, description = "Pagination offset"),
    ),
    responses(
        (status = 200, description = "Audit events"),
    ),
)]
/// Workspace-aggregate audit events feed.
///
/// Sibling of `query_audit` (project-scoped) and `tenant_audit::query_audit`
/// (tenant-scoped). Wire shape and per-row enforcement match `query_audit`;
/// the only differences are the single `Path<Uuid>` capture (no project
/// segment) and the accepted-but-not-required `?project_id=` narrowing
/// filter. The path workspace is authoritative for scope.
pub async fn query_audit_workspace(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(workspace_id): Path<Uuid>,
    Query(q): Query<AuditQuery>,
    RawQuery(raw_qs): RawQuery,
) -> Result<Json<serde_json::Value>, ApiError> {
    // V01a — `?dim[<key>]=<value>` bracket-notation lives on the raw
    // query string (serde_urlencoded doesn't support nested maps).
    let dim_filters = parse_dim_filters(raw_qs.as_deref());
    // The router-attached `require_action(WorkspaceAuditRead)` already gated.
    reject_scoped_key(&op)?;
    let path_ws = workspace_id.to_string();

    // Defence-in-depth: a caller pinning `?workspace_id=` to a different
    // workspace would otherwise bypass the route's scope guard. The path
    // is authoritative.
    if let Some(qws) = &q.workspace_id {
        if qws != &path_ws {
            return Err(ApiError(AgentumError::Config(
                "workspace_id query param conflicts with path".into(),
            )));
        }
    }
    // `?project_id=` is accepted as a narrowing filter inside the workspace —
    // no equality check required, because the workspace is already pinned by
    // the path. The `audit_store` query will AND the filter.
    let path_p = q.project_id.as_deref();

    // Shared rate-limit bucket with sibling audit queries (`query_audit`,
    // `query_audit_for_agent`, `tenant_audit::query_audit`). 120 req/min per
    // operator; a single operator should not multiply their quota by hitting
    // different scopes.
    let rate_key = format!("{}:{}", op.tenant_id, op.email);
    if state.audit_query_limiter.check(&rate_key).is_err() {
        return Err(ApiError(agentum_core::AgentumError::RateLimited(
            op.email.clone(),
        )));
    }
    let _start = std::time::Instant::now();
    // Anomaly detector. Record before any further work so the rule fires
    // even if the query itself errors out.
    state
        .anomaly
        .record_audit_query(&op.tenant_id, &op.email)
        .await;
    // Flush buffered events before querying so callers see the latest data.
    state.recorder.flush().await;
    let offset = q.offset.unwrap_or(0).max(0);
    // Cap limit at 500 to prevent excessive result sets.
    let limit = q.limit.min(500);

    // Normalise the comma-separated `?event_types=` param once.
    let event_types = parse_event_types(q.event_types.as_deref());

    // Compute the operator's accessible project set BEFORE the
    // `count`/`query` join so it can be pushed into the SQL `WHERE` clause
    // for COUNT. Mirrors the post-filter applied below so paginated `total`
    // cannot exceed `events.length`.
    let allowed_projects =
        crate::middleware::scope_access::allowed_project_ids_for_audit_for_op(&state, &op)
            .await
            .map_err(ApiError)?;
    let allowed_disposition = allowed_projects_to_count_filter(allowed_projects.as_ref());

    // Short-circuit when the operator holds zero project grants.
    // `apply_scope_filter` would drop every row below; skip the DB
    // round-trip and return empty.
    if matches!(allowed_disposition, CountScopeDisposition::EmptyAllowedSet) {
        return Ok(Json(serde_json::json!({
            "events": Vec::<serde_json::Value>::new(),
            "total": 0usize,
            "page_count": 0usize,
            "limit": limit,
            "offset": offset,
        })));
    }
    let allowed_projects_slice: &[String] = match &allowed_disposition {
        CountScopeDisposition::Narrowed(v) => v.as_slice(),
        _ => &[],
    };

    let tenant_id = op.tenant_id.clone();
    let (total_result, events_result) = tokio::join!(
        state.audit_store.count(
            Some(tenant_id.as_str()),
            q.agent_id.as_deref(),
            q.event_type.as_deref(),
            &event_types,
            q.from,
            q.to,
            q.user_email.as_deref(),
            q.user_trust.as_deref(),
            q.resource_id.as_deref(),
            q.tool.as_deref(),
            &[],
            // Path workspace is the authoritative scope; project is an
            // optional narrowing filter from the query string.
            Some(path_ws.as_str()),
            path_p,
            // V01a — dim pushdown for COUNT parity.
            &dim_filters,
            // Operator scope narrowing for `total` parity with
            // `apply_scope_filter` below.
            allowed_projects_slice,
            // LOG-R1c — FacetRail facet filters.
            q.decision_source.as_deref(),
            q.turn_id.as_deref(),
            // SUC-UI-1a — identity/session pivot filters.
            q.agent_user_id.as_deref(),
            q.session_id.as_deref(),
            q.mcp_server_id.as_deref(),
            q.user_tier.as_deref(),
        ),
        state.audit_store.query(
            Some(tenant_id.as_str()),
            q.agent_id.as_deref(),
            q.event_type.as_deref(),
            &event_types,
            q.from,
            q.to,
            q.user_email.as_deref(),
            q.user_trust.as_deref(),
            q.resource_id.as_deref(),
            q.tool.as_deref(),
            &[],
            Some(path_ws.as_str()),
            path_p,
            // V01a — dim pushdown.
            &dim_filters,
            limit,
            offset,
            // Same default as `query_audit` — widen by default so
            // SuperAdmin actions targeting this tenant are visible.
            !q.exclude_inbound_super_admin,
            // LOG-R1c — FacetRail facet filters.
            q.decision_source.as_deref(),
            q.turn_id.as_deref(),
            // SUC-UI-1a — identity/session pivot filters.
            q.agent_user_id.as_deref(),
            q.session_id.as_deref(),
            q.mcp_server_id.as_deref(),
            q.user_tier.as_deref(),
        ),
    );
    let absolute_total = total_result.unwrap_or(0) as usize;
    let events = events_result?;

    // Per-row enforcement, identical to `query_audit`. The
    // route-level `WorkspaceAuditRead` gate is necessary but not sufficient;
    // this protects against a future store bug returning foreign-scope rows
    // and applies the operator's `allowed_project_ids_for_audit` cascade.
    // Kept as defence-in-depth even though `count` now honours the
    // same set.
    let events = apply_scope_filter(
        events,
        Some(path_ws.as_str()),
        path_p,
        allowed_projects.as_ref(),
    );

    let items: Vec<_> = events.iter().map(render_audit_event).collect();

    // When the caller passed `?project_id=` and the project
    // is endpoint-mode, surface an advisory pointing them at the
    // project-scoped endpoint-plane route. SDK-plane `/audit` continues
    // to return the (likely empty) SDK rows for backwards compat;
    // tenant admins doing cross-plane slicing keep this view.
    let advisory = crate::routes::projects_audit::build_project_kind_advisory(
        &state.pool,
        q.project_id.as_deref(),
        &op.tenant_id,
        agentum_core::models::project::ProjectKind::Agent,
        "use /workspaces/{ws}/projects/{p}/audit/events",
    )
    .await;

    let mut body = serde_json::json!({
        "events": items,
        "total": absolute_total,
        "page_count": items.len(),
        "limit": limit,
        "offset": offset,
    });
    if let Some(adv) = advisory {
        if let Some(map) = body.as_object_mut() {
            map.insert("advisory".to_string(), adv);
        }
    }

    // 2026-06-03 plan Task 2.2 — strip body fields the caller's role
    // is not allowed to see. Operator-only; Admin/Owner/SuperAdmin
    // pass through. Gated by `AGENTUM_ALERTS_RBAC_ENFORCE` (default on).
    redact_audit_response_body(&mut body, op.role.clone());

    Ok(Json(body))
}

#[utoipa::path(
    get,
    path = "/audit/{agent_id}",
    tag = "audit",
    params(
        ("agent_id" = String, Path, description = "Agent ID to filter audit events"),
        ("event_type" = Option<String>, Query, description = "Filter by event type"),
        ("limit" = Option<i64>, Query, description = "Max results (default 100)"),
        ("offset" = Option<i64>, Query, description = "Pagination offset"),
    ),
    responses(
        (status = 200, description = "Audit events for agent", body = AuditQueryResponse),
    ),
)]
pub async fn query_audit_for_agent(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<String>,
    Query(q): Query<AuditQuery>,
    RawQuery(raw_qs): RawQuery,
) -> Result<Json<serde_json::Value>, ApiError> {
    let dim_filters = parse_dim_filters(raw_qs.as_deref());
    // B3-P1 — project-RBAC gate. Replaces the coarse `require_role(Viewer)`:
    // resolve the agent's project, require ProjectAuditRead. The key-scope match
    // and the `allowed_project_ids_for_audit` row filter below stay in place as
    // defence in depth. superadmin / platform roles bypass via the gate.
    crate::middleware::scope_access::require_project_action_for_agent(
        &state,
        &op,
        &agent_id,
        crate::middleware::scope_access::Action::ProjectAuditRead,
    )
    .await
    .map_err(ApiError)?;
    require_agent_scope_match(&op, &agent_id)?;
    // Rate limit (shared bucket with query_audit).
    let rate_key = format!("{}:{}", op.tenant_id, op.email);
    if state.audit_query_limiter.check(&rate_key).is_err() {
        return Err(ApiError(agentum_core::AgentumError::RateLimited(
            op.email.clone(),
        )));
    }
    let _start = std::time::Instant::now();
    state
        .anomaly
        .record_audit_query(&op.tenant_id, &op.email)
        .await;
    state.recorder.flush().await;
    let offset = q.offset.unwrap_or(0).max(0);
    // Cap limit at 500 to prevent excessive result sets
    let limit = q.limit.min(500);

    // Same `?event_types=` normalisation as `query_audit`. This
    // is the handler the Agent-detail Audit tab calls with the
    // agent-modification preset (`agent_registered,state_transition,…`).
    let event_types = parse_event_types(q.event_types.as_deref());

    // Compute the operator's accessible project
    // set BEFORE the `count`/`query` join so it can be pushed into the SQL
    // `WHERE` clause for COUNT. Mirrors the post-filter applied below.
    let allowed_projects =
        crate::middleware::scope_access::allowed_project_ids_for_audit_for_op(&state, &op)
            .await
            .map_err(ApiError)?;
    let allowed_disposition = allowed_projects_to_count_filter(allowed_projects.as_ref());

    // Short-circuit on empty allowed set (operator has zero project
    // grants). `apply_scope_filter` would drop every row.
    if matches!(allowed_disposition, CountScopeDisposition::EmptyAllowedSet) {
        return Ok(Json(serde_json::json!({
            "events": Vec::<serde_json::Value>::new(),
            "total": 0usize,
            "page_count": 0usize,
            "limit": limit,
            "agent_id": &agent_id,
            "offset": offset,
        })));
    }
    let allowed_projects_slice: &[String] = match &allowed_disposition {
        CountScopeDisposition::Narrowed(v) => v.as_slice(),
        _ => &[],
    };

    let tenant_id = op.tenant_id.clone();
    let (total_result, events_result) = tokio::join!(
        state.audit_store.count(
            Some(tenant_id.as_str()),
            Some(agent_id.as_str()),
            q.event_type.as_deref(),
            // Multi-value `?event_types=` filter.
            &event_types,
            q.from,
            q.to,
            q.user_email.as_deref(),
            q.user_trust.as_deref(),
            q.resource_id.as_deref(),
            // Single-value `?tool=` filter, same as `query_audit`.
            q.tool.as_deref(),
            &[],
            // Same SQL pushdown as `query_audit`.
            q.workspace_id.as_deref(),
            q.project_id.as_deref(),
            // V01a — dim pushdown for COUNT parity.
            &dim_filters,
            // Operator scope narrowing for `total` parity with
            // `apply_scope_filter` below.
            allowed_projects_slice,
            // LOG-R1c — FacetRail facet filters.
            q.decision_source.as_deref(),
            q.turn_id.as_deref(),
            // SUC-UI-1a — identity/session pivot filters.
            q.agent_user_id.as_deref(),
            q.session_id.as_deref(),
            q.mcp_server_id.as_deref(),
            q.user_tier.as_deref(),
        ),
        state.audit_store.query(
            Some(tenant_id.as_str()),
            Some(agent_id.as_str()),
            q.event_type.as_deref(),
            // Multi-value `?event_types=` filter.
            &event_types,
            q.from,
            q.to,
            q.user_email.as_deref(),
            q.user_trust.as_deref(),
            q.resource_id.as_deref(),
            // Single-value `?tool=` filter, same as `query_audit`.
            q.tool.as_deref(),
            &[],
            q.workspace_id.as_deref(),
            q.project_id.as_deref(),
            // V01a — dim pushdown.
            &dim_filters,
            limit,
            offset,
            // Per-agent audit feed — same default as `query_audit`.
            !q.exclude_inbound_super_admin,
            // LOG-R1c — FacetRail facet filters.
            q.decision_source.as_deref(),
            q.turn_id.as_deref(),
            // SUC-UI-1a — identity/session pivot filters.
            q.agent_user_id.as_deref(),
            q.session_id.as_deref(),
            q.mcp_server_id.as_deref(),
            q.user_tier.as_deref(),
        ),
    );
    let absolute_total = total_result.unwrap_or(0) as usize;
    let events = events_result?;

    // Same per-row enforcement as `query_audit`. An
    // operator who can pass the agent-scope match on `agent_id` is
    // not automatically allowed to read that agent's audit if they
    // lack `ProjectAuditRead` on the agent's project.
    // `allowed_projects` was computed BEFORE the join (pushed into
    // count); kept as defence-in-depth here.
    let events = apply_scope_filter(
        events,
        q.workspace_id.as_deref(),
        q.project_id.as_deref(),
        allowed_projects.as_ref(),
    );

    let items: Vec<_> = events.iter().map(render_audit_event).collect();

    let mut body = serde_json::json!({
        "events": items,
        "total": absolute_total,
        "page_count": items.len(),
        "limit": limit,
        "agent_id": &agent_id,
        "offset": offset,
    });

    // 2026-06-03 plan Task 2.2 — same Operator body-redaction as
    // `query_audit`. Response shape carries the same `events` array.
    redact_audit_response_body(&mut body, op.role.clone());

    Ok(Json(body))
}

#[utoipa::path(
    post,
    path = "/workspaces/{workspace_id}/projects/{project_id}/audit/prune",
    tag = "audit",
    params(
        ("workspace_id" = String, Path, description = "Workspace UUID"),
        ("project_id" = String, Path, description = "Project UUID"),
        ("days" = Option<u32>, Query, description = "Prune events older than this many days (default 90)"),
    ),
    responses(
        (status = 200, description = "Pruned audit events"),
    ),
)]
pub async fn prune_audit_log(
    State(state): State<Arc<AppState>>,
    Extension(_op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // The router-attached `require_action(ProjectAuditWrite)` middleware
    // already gated. Path captures are authoritative for scope; the store
    // pushes them into the DELETE WHERE clause.
    let days: u32 = params
        .get("days")
        .and_then(|d| d.parse().ok())
        .unwrap_or(90);
    if days < 7 {
        return Err(ApiError(AgentumError::Config(
            "days must be at least 7 to prevent accidental audit log truncation".into(),
        )));
    }

    let ws_str = workspace_id.to_string();
    let p_str = project_id.to_string();
    let pruned = state
        .audit_store
        .prune_older_than(days, Some(ws_str.as_str()), Some(p_str.as_str()))
        .await?;
    Ok(Json(serde_json::json!({
        "pruned": pruned,
        "older_than_days": days,
        "workspace_id": ws_str,
        "project_id": p_str,
    })))
}

#[derive(Debug, Deserialize)]
pub struct TimelineQuery {
    pub agent_id: Option<String>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    #[serde(default = "default_bucket")]
    pub bucket: String,
}

fn default_bucket() -> String {
    "hour".to_string()
}

pub async fn timeline_audit(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(workspace_id): Path<Uuid>,
    Query(q): Query<TimelineQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // The router-attached `require_action(WorkspaceAuditRead)` already gated.
    reject_scoped_key(&op)?;
    // Shared rate-limit bucket with query_audit (120 req/min per operator).
    // Timeline aggregation is heavier than a point query; rate limiting also
    // covers the GROUP BY analytics endpoint.
    let rate_key = format!("{}:{}", op.tenant_id, op.email);
    if state.audit_query_limiter.check(&rate_key).is_err() {
        return Err(ApiError(agentum_core::AgentumError::RateLimited(
            op.email.clone(),
        )));
    }
    let _start = std::time::Instant::now();

    // Whitelist-validate bucket param — safe to embed directly in SQL after this check.
    let bucket = match q.bucket.as_str() {
        "day" => "day",
        "week" => "week",
        _ => "hour",
    };

    // Default time range: hour→last 24h, day→last 7d, week→last 30d
    let now = Utc::now();
    let default_from = match bucket {
        "day" => now - chrono::Duration::days(7),
        "week" => now - chrono::Duration::days(30),
        _ => now - chrono::Duration::hours(24),
    };
    let from_dt = q.from.unwrap_or(default_from);
    let to_dt = q.to.unwrap_or(now);

    // SQL-side project scope filter.
    //
    // The handler aggregates with `GROUP BY date_trunc(...)`. Post-filtering
    // the aggregated buckets is meaningless: each `events`/`avg_risk`/...
    // value is summed across every matching row before we ever see it.
    // The filter MUST be pushed into the WHERE clause BEFORE aggregation.
    //
    // Contract for `allowed_projects`:
    //   - `None`              → tenant-wide audit access (e.g. TenantAuditor,
    //                           TenantOwner, legacy Admin+). No project
    //                           clause added.
    //   - `Some(empty_set)`   → operator holds zero permitted projects.
    //                           Short-circuit to empty buckets without
    //                           touching the DB.
    //   - `Some(non_empty)`   → emit `AND project_id IN ($N, $N+1, ...)`
    //                           with positional binds for each id. Rows
    //                           with `project_id IS NULL` (tenant-wide
    //                           events) are excluded — matches the strict
    //                           per-row policy applied by `apply_scope_filter`.
    //
    // Workspace-aggregate path. Build the
    // workspace's own project list and intersect with the operator's
    // `allowed_project_ids_for_audit` set so a WorkspaceEditor whose
    // grant is project-narrow within the workspace still cannot see
    // siblings even though the route is workspace-aggregate. When the
    // operator has tenant-wide audit access (`None`), the workspace's
    // project list is the bound; no widen.
    let ws_projects = workspace_project_ids(&state.pool, &workspace_id)
        .await
        .map_err(ApiError)?;
    let operator_allowed =
        crate::middleware::scope_access::allowed_project_ids_for_audit_for_op(&state, &op)
            .await
            .map_err(ApiError)?;
    let intersected: HashSet<String> = match operator_allowed {
        None => ws_projects.into_iter().collect(),
        Some(set) => ws_projects
            .into_iter()
            .filter(|p| set.contains(p))
            .collect(),
    };
    let allowed_projects: Option<HashSet<String>> = Some(intersected);

    if let Some(ref set) = allowed_projects {
        if set.is_empty() {
            // Operator has no project access in this workspace (or the
            // workspace has zero projects); aggregation over an empty row
            // set is just zero buckets. Skip the DB round-trip.
            return Ok(Json(serde_json::json!({
                "buckets": [],
                "bucket": bucket,
                "total_events": 0i64,
            })));
        }
    }

    // Route the aggregation through `state.audit_store` so timeline charts
    // read production audit data from ClickHouse rather than the empty
    // Postgres shadow table (PASS2-AUDIT-01). The store dispatches
    // `toStartOf{Hour,Day,Week}(ts)` (CH) or `date_trunc` (Postgres dev/test)
    // by the whitelisted bucket width.
    //
    // `allowed_projects` is always `Some(non_empty_set)` here — the `None`
    // (tenant-wide) case is collapsed to the workspace project list above and
    // the empty-set case short-circuited before this point. Pass the project
    // ids as the store's narrowing slice.
    let project_filter: Vec<String> = match &allowed_projects {
        Some(set) => set.iter().cloned().collect(),
        None => Vec::new(),
    };
    let buckets_data = state
        .audit_store
        .query_timeline(
            &op.tenant_id,
            q.agent_id.as_deref(),
            from_dt,
            to_dt,
            agentum_audit::store::TimelineBucketWidth::from_label(bucket),
            &project_filter,
        )
        .await
        .map_err(ApiError)?;

    let total_events: i64 = buckets_data.iter().map(|r| r.events).sum();
    let buckets: Vec<serde_json::Value> = buckets_data
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "ts": r.bucket,
                "events": r.events,
                "avg_risk": r.avg_risk,
                "denies": r.denies,
                "data_redacted": r.data_redacted,
            })
        })
        .collect();

    let response = Json(serde_json::json!({
        "buckets": &buckets,
        "bucket": bucket,
        "total_events": total_events,
    }));

    Ok(response)
}

/// R99 — timeline-only query params on top of [`AuditQuery`] (the project
/// list's own filter struct, extracted from the same query string). They
/// carry the audit-console facets the list applies to its page client-side
/// so the pressure map can aggregate them in ClickHouse.
#[derive(Debug, Default, Deserialize)]
pub struct ProjectTimelineQuery {
    #[serde(default = "default_bucket")]
    pub bucket: String,
    /// Comma-separated agent ids (FacetRail multi-select).
    #[serde(default)]
    pub agent_ids: Option<String>,
    /// Comma-separated canonical F-14 outcome keys (FacetRail).
    #[serde(default)]
    pub outcomes: Option<String>,
    /// `outcome:` search token — case-insensitive substring of `outcome`.
    #[serde(default)]
    pub outcome: Option<String>,
    /// `risk:` search token bounds on `risk_score` (0..1).
    #[serde(default)]
    pub risk_min: Option<f64>,
    #[serde(default)]
    pub risk_max: Option<f64>,
    /// Comma-separated FacetRail risk bands (`0-25,25-50,50-75,75-100`).
    #[serde(default)]
    pub risk_bands: Option<String>,
}

/// R99 — validated, owned form of [`ProjectTimelineQuery`]'s facets.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct ParsedTimelineFacets {
    pub agent_ids: Vec<String>,
    pub outcomes: Vec<String>,
    pub outcome: Option<String>,
    pub risk_min: Option<f64>,
    pub risk_max: Option<f64>,
    pub risk_bands: Vec<String>,
}

impl ParsedTimelineFacets {
    fn as_store(&self) -> agentum_audit::store::AuditTimelineFacets<'_> {
        agentum_audit::store::AuditTimelineFacets {
            agent_ids: &self.agent_ids,
            outcomes: &self.outcomes,
            outcome_contains: self.outcome.as_deref(),
            risk_min: self.risk_min,
            risk_max: self.risk_max,
            risk_bands: &self.risk_bands,
        }
    }
}

/// R99 — validate the timeline facets at the route boundary so bad input is
/// a 400 (`invalid_timeline_facet`), never a store-level 500. The store
/// re-validates every value before interpolation (defence in depth).
pub(crate) fn parse_timeline_facets(
    q: &ProjectTimelineQuery,
) -> Result<ParsedTimelineFacets, ApiError> {
    let bad = || ApiError(AgentumError::BadRequest("invalid_timeline_facet".to_string()));
    let token = |s: &str| {
        !s.is_empty()
            && s.len() <= 64
            && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    let agent_ids = parse_event_types(q.agent_ids.as_deref());
    if agent_ids
        .iter()
        .any(|a| a.len() > 64 || !a.chars().all(|c| c.is_ascii_hexdigit() || c == '-'))
    {
        return Err(bad());
    }
    let outcomes: Vec<String> = parse_event_types(q.outcomes.as_deref())
        .into_iter()
        .map(|o| o.to_ascii_lowercase())
        .collect();
    if !outcomes.iter().all(|o| token(o)) {
        return Err(bad());
    }
    let outcome = q
        .outcome
        .as_deref()
        .map(str::trim)
        .filter(|o| !o.is_empty())
        .map(str::to_string);
    if outcome.as_deref().is_some_and(|o| !token(o)) {
        return Err(bad());
    }
    for v in [q.risk_min, q.risk_max].into_iter().flatten() {
        if !v.is_finite() {
            return Err(bad());
        }
    }
    let risk_bands = parse_event_types(q.risk_bands.as_deref());
    if !risk_bands
        .iter()
        .all(|b| matches!(b.as_str(), "0-25" | "25-50" | "50-75" | "75-100"))
    {
        return Err(bad());
    }
    Ok(ParsedTimelineFacets {
        agent_ids,
        outcomes,
        outcome,
        risk_min: q.risk_min,
        risk_max: q.risk_max,
        risk_bands,
    })
}

/// Path is authoritative for scope: reject a `?workspace_id=` /
/// `?project_id=` that disagrees with it (defence in depth against pinning
/// a sibling project the URL did not authorise). Shared by the project
/// audit list and the project timeline.
fn reject_conflicting_scope_params(
    q: &AuditQuery,
    path_ws: &str,
    path_p: &str,
) -> Result<(), ApiError> {
    if q.workspace_id.as_deref().is_some_and(|w| w != path_ws) {
        return Err(ApiError(AgentumError::Config(
            "workspace_id query param conflicts with path".into(),
        )));
    }
    if q.project_id.as_deref().is_some_and(|p| p != path_p) {
        return Err(ApiError(AgentumError::Config(
            "project_id query param conflicts with path".into(),
        )));
    }
    Ok(())
}

/// R99 — whitelist the bucket label and resolve the window the same way
/// [`timeline_audit`] does (hour → 24 h, day → 7 d, week → 30 d).
fn timeline_window(
    bucket_param: &str,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> (&'static str, DateTime<Utc>, DateTime<Utc>) {
    let bucket = match bucket_param {
        "day" => "day",
        "week" => "week",
        _ => "hour",
    };
    let default_from = match bucket {
        "day" => now - chrono::Duration::days(7),
        "week" => now - chrono::Duration::days(30),
        _ => now - chrono::Duration::hours(24),
    };
    (bucket, from.unwrap_or(default_from), to.unwrap_or(now))
}

/// R99 — response body of the project timeline: the buckets plus the
/// totals the pressure map's accessible label reads (events, denies,
/// flagged, peak bucket), so the client never re-derives them from rows.
pub(crate) fn shape_project_timeline(
    project_id: &str,
    bucket: &str,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    rows: &[agentum_audit::store::RefinedTimelineBucket],
) -> serde_json::Value {
    let total_events: i64 = rows.iter().map(|r| r.events).sum();
    let total_denies: i64 = rows.iter().map(|r| r.denies).sum();
    let total_flagged: i64 = rows.iter().map(|r| r.flagged).sum();
    // First bucket wins a tie (ascending order), like the console.
    let peak = rows
        .iter()
        .filter(|r| r.events > 0)
        .fold(None::<&agentum_audit::store::RefinedTimelineBucket>, |best, r| {
            match best {
                Some(b) if b.events >= r.events => Some(b),
                _ => Some(r),
            }
        })
        .map(|r| serde_json::json!({ "ts": r.bucket, "events": r.events }));
    let buckets: Vec<serde_json::Value> = rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "ts": r.bucket,
                "events": r.events,
                "avg_risk": r.avg_risk,
                "denies": r.denies,
                "flagged": r.flagged,
                "data_redacted": r.data_redacted,
            })
        })
        .collect();
    serde_json::json!({
        "project_id": project_id,
        "bucket": bucket,
        "buckets": buckets,
        "total_events": total_events,
        "total_denies": total_denies,
        "total_flagged": total_flagged,
        "peak": peak,
        "window": { "from": from, "to": to },
    })
}

/// R99 — `GET /workspaces/:ws/projects/:p/audit/timeline`.
///
/// Project-scoped pressure-map aggregate. Takes EXACTLY the project audit
/// list's filters ([`AuditQuery`]: agent, type(s), window, user/trust/
/// resource/tool, decision_source/turn, identity pivots, `dim[...]`, `q`,
/// `include_simulated`) plus the console facets in [`ProjectTimelineQuery`],
/// and aggregates them in ClickHouse (`query_timeline_refined`, one
/// `GROUP BY`, no row fetch). Scope = every row tagged with the path
/// project — all its agents, including endpoint device agents — inside the
/// caller's tenant, narrowed by the operator's audit project allowlist.
/// Gated like the list: `require_action(ProjectAuditRead)` on the router,
/// scoped keys rejected, shared audit-query rate-limit bucket.
pub async fn timeline_audit_project(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
    Query(q): Query<AuditQuery>,
    Query(tq): Query<ProjectTimelineQuery>,
    RawQuery(raw_qs): RawQuery,
) -> Result<Json<serde_json::Value>, ApiError> {
    // The router-attached `require_action(ProjectAuditRead)` already gated.
    reject_scoped_key(&op)?;
    let path_ws = workspace_id.to_string();
    let path_p = project_id.to_string();
    reject_conflicting_scope_params(&q, &path_ws, &path_p)?;
    // Shared rate-limit bucket with the list (120 req/min per operator).
    let rate_key = format!("{}:{}", op.tenant_id, op.email);
    if state.audit_query_limiter.check(&rate_key).is_err() {
        return Err(ApiError(AgentumError::RateLimited(op.email.clone())));
    }
    let dim_filters = parse_dim_filters(raw_qs.as_deref());
    let facets = parse_timeline_facets(&tq)?;
    let (bucket, from_dt, to_dt) = timeline_window(&tq.bucket, q.from, q.to, Utc::now());
    if from_dt > to_dt {
        return Err(ApiError(AgentumError::BadRequest(
            "time_window_invalid".to_string(),
        )));
    }
    let event_types = parse_event_types(q.event_types.as_deref());
    let refine = feed_refine(
        q.q.as_deref(),
        q.include_simulated,
        q.event_type.as_deref(),
        &event_types,
    )?;

    // Operator project allowlist, exactly as the list computes it. An
    // operator with zero grants sees zero buckets (no DB round-trip).
    let allowed_projects =
        crate::middleware::scope_access::allowed_project_ids_for_audit_for_op(&state, &op)
            .await
            .map_err(ApiError)?;
    let allowed_disposition = allowed_projects_to_count_filter(allowed_projects.as_ref());
    if matches!(allowed_disposition, CountScopeDisposition::EmptyAllowedSet) {
        return Ok(Json(shape_project_timeline(
            &path_p,
            bucket,
            from_dt,
            to_dt,
            &[],
        )));
    }
    let allowed_projects_slice: &[String] = match &allowed_disposition {
        CountScopeDisposition::Narrowed(v) => v.as_slice(),
        _ => &[],
    };

    state.recorder.flush().await;
    let filter = agentum_audit::store::AuditRefinedFilter {
        tenant_id: Some(op.tenant_id.as_str()),
        agent_id: q.agent_id.as_deref(),
        event_type: q.event_type.as_deref(),
        event_types: &event_types,
        from: Some(from_dt),
        to: Some(to_dt),
        user_email: q.user_email.as_deref(),
        user_trust: q.user_trust.as_deref(),
        resource_id: q.resource_id.as_deref(),
        tool: q.tool.as_deref(),
        tool_patterns: &[],
        // Path captures are the single source of scope.
        workspace_id: Some(path_ws.as_str()),
        project_id: Some(path_p.as_str()),
        dim: Some(&dim_filters),
        allowed_projects: allowed_projects_slice,
        decision_source: q.decision_source.as_deref(),
        turn_id: q.turn_id.as_deref(),
        agent_user_id: q.agent_user_id.as_deref(),
        session_id: q.session_id.as_deref(),
        mcp_server_id: q.mcp_server_id.as_deref(),
        user_tier: q.user_tier.as_deref(),
        refine: Some(&refine),
    };
    let rows = state
        .audit_store
        .query_timeline_refined(
            &filter,
            &facets.as_store(),
            agentum_audit::store::TimelineBucketWidth::from_label(bucket),
        )
        .await
        .map_err(ApiError)?;
    Ok(Json(shape_project_timeline(
        &path_p, bucket, from_dt, to_dt, &rows,
    )))
}

/// `GET /api/v1/audit/events` — Server-Sent Events stream.
///
/// Pushes a notification (`event: change\ndata: tick`)
/// every time the audit ingest path receives a new event or batch. Clients
/// invalidate their query cache and re-fetch the latest page on each tick;
/// no PII flows through this stream (event body is the literal "tick").
///
/// The notification is process-wide (no tenant filter on the channel) — the
/// frontend already issues tenant-scoped queries on its `/audit` GET, so a
/// cross-tenant tick at most causes a no-op refetch on a dashboard whose
/// tenant didn't actually change. This trades a small efficiency loss for
/// not having to fan-out N broadcast channels per active tenant.
pub async fn audit_events(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((_workspace_id, _project_id)): Path<(Uuid, Uuid)>,
) -> Result<
    axum::response::sse::Sse<
        impl futures::Stream<Item = Result<axum::response::sse::Event, std::convert::Infallible>>,
    >,
    ApiError,
> {
    // The router-attached `require_action(ProjectAuditRead)` already gated.
    //
    // The broadcast channel
    // (`state.audit_tx: broadcast::Sender<()>`) stays process-wide; the
    // tick carries no event content so a cross-project tick at most
    // causes a no-op refetch on the dashboard. Per-project tick channel
    // partitioning is deferred.
    reject_scoped_key(&op)?;
    let rx = state.audit_tx.subscribe();
    let stream = futures::stream::unfold(rx, |mut rx| async move {
        match rx.recv().await {
            // A successful recv OR a Lagged are both handled the same way:
            // ping the client. Lagged means we missed N ticks; one tick to
            // the client is enough to trigger a refetch that catches up.
            Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => Some((
                Ok(axum::response::sse::Event::default()
                    .event("change")
                    .data("tick")),
                rx,
            )),
            // Sender dropped (process shutting down). Close the stream.
            Err(tokio::sync::broadcast::error::RecvError::Closed) => None,
        }
    });
    Ok(axum::response::sse::Sse::new(stream).keep_alive(axum::response::sse::KeepAlive::default()))
}

#[derive(Debug, Deserialize)]
pub struct VerifyQuery {
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
}

/// Parse an Ed25519 public key from PEM-encoded text.
/// Supports two formats:
/// 1. Raw Ed25519 key: `-----BEGIN ED25519 PUBLIC KEY-----` (32-byte base64 payload)
/// 2. SubjectPublicKeyInfo: `-----BEGIN PUBLIC KEY-----` (DER-wrapped, 44+ bytes)
///
/// Returns the parsed VerifyingKey or an error string.
pub(crate) fn parse_ed25519_public_key_pem(pem: &str) -> Result<VerifyingKey, String> {
    // Simple PEM parser: find the base64 block between headers, decode it.
    let base64_data = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect::<String>();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&base64_data)
        .map_err(|e| format!("base64 decode failed: {e}"))?;

    // Try raw 32-byte format first (what DbIntegritySigner writes).
    if decoded.len() == 32 {
        let key_bytes: [u8; 32] = decoded
            .try_into()
            .map_err(|_| "32-byte slice conversion failed".to_string())?;
        return VerifyingKey::from_bytes(&key_bytes)
            .map_err(|e| format!("Ed25519 key invalid: {e}"));
    }

    // Fall back to SubjectPublicKeyInfo (DER, ≥ 44 bytes).
    // The actual key bytes start at offset 12 in the typical encoding.
    if decoded.len() >= 44 {
        let key_bytes: [u8; 32] = decoded[12..44]
            .try_into()
            .map_err(|_| "failed to extract 32-byte key from DER".to_string())?;
        return VerifyingKey::from_bytes(&key_bytes)
            .map_err(|e| format!("Ed25519 key invalid: {e}"));
    }

    Err(format!(
        "PEM payload {} bytes, expected 32 (raw) or ≥ 44 (DER)",
        decoded.len()
    ))
}

/// A verifying-key row from `audit_integrity_keys` with its anchor-cert columns
/// (M1-A2). The tuple carried by the cert (`anchor_key_id`/`created_at`/…) is
/// re-canonicalised at verify time from these CURRENT values so a DBA who mutates
/// any of them (e.g. substitutes `public_key_pem`, un-rotates a key) breaks the
/// anchor signature and is rejected.
struct IntegrityKeyRow {
    public_key_pem: String,
    anchor_signature: Option<String>,
    anchor_key_id: Option<String>,
    cert_signed_at: Option<String>,
    created_at: String,
    rotated_at: Option<String>,
}

/// Outcome of resolving + anchor-checking a verifying-key row (M1-A2, adversarial
/// amendment 1). The anchored-vs-degrade decision is a CONFIG fact
/// (`is_configured()`), never a per-row column-presence check — a DBA must not be
/// able to `NULL` one row's `anchor_signature` to ride the degrade branch.
enum AnchorCheck {
    /// The pubkey is trusted (unanchored deploy, or anchored deploy with a valid
    /// cert). Carries the PEM to verify the batch/ledger signature with.
    Trusted(String),
    /// The `signing_key_id` is not present in `audit_integrity_keys`.
    KeyNotFound,
    /// Anchored deploy, but the row carries no anchor cert (NULL columns) — the
    /// per-row-downgrade attack. Fail-closed `break_reason: "anchor_cert_missing"`.
    CertMissing,
    /// Anchored deploy, cert present but does not verify against the pinned anchor
    /// (substituted pubkey / un-rotate / cross-tenant replay). Fail-closed
    /// `break_reason: "anchor_cert_invalid"`.
    CertInvalid,
}

/// Resolve a tenant-scoped `audit_integrity_keys` row and apply the config-gated
/// fail-closed anchor check (M1-A2). Shared by all three verify sites.
///
/// * Unanchored deploy (`is_configured() == false`) → `Trusted` if the key row
///   exists (verify behaves as before; the caller surfaces `anchor_status`).
/// * Anchored deploy → recompute the cert bytes from the row's CURRENT values and
///   `verify_cert`; NULL cert → `CertMissing`, failed verify → `CertInvalid`,
///   valid → `Trusted`.
async fn resolve_and_anchor_check_key(
    state: &Arc<AppState>,
    key_id: &str,
    tenant_id: &str,
) -> Result<AnchorCheck, ApiError> {
    use sqlx::Row;
    // `cert_signed_at` is a TEXT column (migration 218) — read it verbatim.
    // `created_at`/`rotated_at` are TIMESTAMPTZ — cast to TEXT for the AnyPool.
    let row_opt = sqlx::query(
        "SELECT public_key_pem, anchor_signature, anchor_key_id, cert_signed_at, \
                CAST(created_at AS TEXT) AS created_at, \
                CAST(rotated_at AS TEXT) AS rotated_at \
         FROM audit_integrity_keys WHERE key_id = $1 AND tenant_id = $2",
    )
    .bind(key_id)
    .bind(tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| AgentumError::Gateway(format!("audit_integrity_keys select: {e}")))?;

    let Some(row) = row_opt else {
        return Ok(AnchorCheck::KeyNotFound);
    };
    let key_row = IntegrityKeyRow {
        public_key_pem: row.try_get("public_key_pem").unwrap_or_default(),
        anchor_signature: row.try_get("anchor_signature").ok().flatten(),
        anchor_key_id: row.try_get("anchor_key_id").ok().flatten(),
        cert_signed_at: row.try_get("cert_signed_at").ok().flatten(),
        created_at: row.try_get("created_at").unwrap_or_default(),
        rotated_at: row.try_get("rotated_at").ok().flatten(),
    };

    // The load-bearing decision: CONFIG-level, never per-row (amendment 1).
    if !state.audit_anchor_keyring.is_configured() {
        return Ok(AnchorCheck::Trusted(key_row.public_key_pem));
    }

    // Anchored: every trusted row MUST carry a valid cert. A NULLed cert column
    // is the downgrade attack — reject it, do NOT fall through to Trusted.
    let (Some(anchor_signature), Some(anchor_key_id), Some(cert_signed_at)) = (
        key_row.anchor_signature.as_deref(),
        key_row.anchor_key_id.as_deref(),
        key_row.cert_signed_at.as_deref(),
    ) else {
        return Ok(AnchorCheck::CertMissing);
    };

    // Parse the three timestamps that feed the cert bytes. The signer bound
    // NORMALISED (micros-precision) RFC3339 forms; we reconstruct the same
    // normalised forms from the DB round-tripped values so the recompute matches
    // byte-for-byte regardless of TIMESTAMPTZ text representation. Any
    // unparseable timestamp is fail-closed.
    let Some(signed_at) = parse_pg_timestamp(cert_signed_at) else {
        return Ok(AnchorCheck::CertInvalid);
    };
    let Some(created_at) = parse_pg_timestamp(&key_row.created_at) else {
        return Ok(AnchorCheck::CertInvalid);
    };
    // rotated_at present-but-unparseable is a corrupted row → fail-closed;
    // absent (NULL) is the normal active-key case → bind "".
    let rotated_at_norm: Option<String> = match key_row.rotated_at.as_deref() {
        Some(raw) => match parse_pg_timestamp(raw) {
            Some(t) => Some(agentum_audit::normalize_cert_timestamp(t)),
            None => return Ok(AnchorCheck::CertInvalid),
        },
        None => None,
    };

    let cert_bytes = agentum_audit::canonical_anchor_cert_bytes(
        anchor_key_id,
        key_id,
        tenant_id,
        &key_row.public_key_pem,
        &agentum_audit::normalize_cert_timestamp(created_at),
        rotated_at_norm.as_deref(),
        &agentum_audit::normalize_cert_timestamp(signed_at),
    );

    // M1-F: tenant-aware verify. A per-tenant/BYOK anchor is accepted ONLY for
    // its own tenant; a cert whose anchor is scoped to a different tenant is
    // rejected fail-closed (cross-tenant trust-root isolation). Global anchors
    // still verify any tenant's cert (backward compat).
    if state.audit_anchor_keyring.verify_cert_for_tenant(
        &cert_bytes,
        anchor_key_id,
        anchor_signature,
        signed_at,
        tenant_id,
    ) {
        Ok(AnchorCheck::Trusted(key_row.public_key_pem))
    } else {
        Ok(AnchorCheck::CertInvalid)
    }
}

/// The per-batch external-root-witness verdict (M1-E). Orthogonal, key-agnostic
/// cross-check of the DB `merkle_root` against the value that was WORM /
/// transparency-log-anchored externally when the batch was created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExternalWitness {
    /// No `audit_integrity_anchors` row for the batch (the common case on most
    /// tiers). Nothing to cross-check.
    NotAnchored,
    /// The tenant's tier does not enable external anchoring (a paid feature).
    /// We do not fetch.
    Disabled,
    /// Fetch OK and the external root MATCHES the current DB `merkle_root`.
    Verified,
    /// Fetch OK but the external root DIFFERS from the DB `merkle_root`. STRONG
    /// tamper: the immutable external witness contradicts the DB. Flags the
    /// batch tampered.
    Mismatch,
    /// Fetch failed (store unreachable / entry gone / parse error). Informational
    /// ONLY — never fails the verify, never a mismatch.
    Unavailable,
}

impl ExternalWitness {
    fn as_str(self) -> &'static str {
        match self {
            ExternalWitness::NotAnchored => "not_anchored",
            ExternalWitness::Disabled => "disabled",
            ExternalWitness::Verified => "verified",
            ExternalWitness::Mismatch => "mismatch",
            ExternalWitness::Unavailable => "unavailable",
        }
    }
}

/// Compute the external-root-witness status for a single batch (M1-E).
///
/// * No anchor row → `NotAnchored` (no fetch).
/// * Tier does not enable external anchoring → `Disabled` (no fetch).
/// * Anchored + enabled → fetch the externally-witnessed root and compare to the
///   batch's current `merkle_root`: equal → `Verified`, differ → `Mismatch`
///   (STRONG tamper), fetch fails → `Unavailable` (informational; never fails
///   the verify).
///
/// Never fails the whole verify: a DB error looking up the anchor row is folded
/// into `Unavailable` (the internal chain + key-anchor already gave the primary
/// verdict). No `unwrap`/`expect`/`panic`.
async fn compute_external_witness(
    state: &Arc<AppState>,
    tenant_id: &str,
    batch_id: i64,
    db_merkle_root: &str,
) -> ExternalWitness {
    // 1) Tier gate — external anchoring is a paid feature. Reuse the tier-limits
    //    pattern: WORM / transparency-log anchoring rides with compliance
    //    profiles (pro + enterprise), so `allow_compliance_profiles` is the gate.
    let tier = match crate::routes::quota::fetch_tenant_tier(state, tenant_id).await {
        Ok(t) => t,
        // Tier lookup failure is not a tamper signal — degrade to informational.
        Err(_) => return ExternalWitness::Unavailable,
    };
    if !agentum_core::tier_limits::limits_for_tier(&tier).allow_compliance_profiles {
        return ExternalWitness::Disabled;
    }

    // 2) Look up the batch's anchor row (most recent, if several).
    let row_opt = sqlx::query(
        "SELECT anchor_backend, rekor_uuid, rekor_entry_url, s3_bucket, s3_key, s3_version_id \
         FROM audit_integrity_anchors \
         WHERE tenant_id = $1 AND batch_id = $2 \
         ORDER BY anchored_at DESC LIMIT 1",
    )
    .bind(tenant_id)
    .bind(batch_id)
    .fetch_optional(&state.pool)
    .await;

    let row = match row_opt {
        Ok(Some(r)) => r,
        Ok(None) => return ExternalWitness::NotAnchored,
        // DB error is not a tamper signal — informational.
        Err(_) => return ExternalWitness::Unavailable,
    };

    // Optional S3 region from tenant_settings (write path does not store it on
    // the anchor row). A lookup failure just leaves the default region.
    let s3_region: Option<String> =
        sqlx::query_scalar("SELECT anchor_s3_region FROM tenant_settings WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten();

    let anchor_row = agentum_audit::AnchorRow {
        anchor_backend: row
            .try_get::<String, _>("anchor_backend")
            .unwrap_or_default(),
        rekor_uuid: row.try_get::<String, _>("rekor_uuid").ok(),
        rekor_entry_url: row.try_get::<String, _>("rekor_entry_url").ok(),
        s3_bucket: row.try_get::<String, _>("s3_bucket").ok(),
        s3_key: row.try_get::<String, _>("s3_key").ok(),
        s3_version_id: row.try_get::<String, _>("s3_version_id").ok(),
        s3_region,
    };

    // 3) Fetch + compare via the pure classifier (unit-tested below).
    let fetched = agentum_audit::fetch_anchored_root(&anchor_row).await;
    classify_witness_fetch(fetched, db_merkle_root)
}

/// Pure classification of a witness fetch result against the DB `merkle_root`
/// (M1-E). Extracted from [`compute_external_witness`] so the load-bearing
/// verified/mismatch/unavailable decision is unit-testable without an
/// `AppState`.
///
/// * `Ok(Some(root))` matching the DB root → `Verified`.
/// * `Ok(Some(root))` differing → `Mismatch` (STRONG tamper).
/// * `Ok(None)` (no locator to fetch by) → `Unavailable` (informational).
/// * `Err(_)` (store unreachable / parse fail) → `Unavailable` — NEVER a mismatch,
///   NEVER a hard verify failure.
fn classify_witness_fetch(
    fetched: Result<Option<String>, agentum_audit::AnchorError>,
    db_merkle_root: &str,
) -> ExternalWitness {
    match fetched {
        Ok(Some(external_root)) => {
            if external_root == db_merkle_root {
                ExternalWitness::Verified
            } else {
                ExternalWitness::Mismatch
            }
        }
        Ok(None) => ExternalWitness::Unavailable,
        Err(_) => ExternalWitness::Unavailable,
    }
}

/// Build the per-batch `external_witness` array + the `external_witness_summary`
/// roll-up from the accumulated (batch_id, status) pairs (M1-E).
fn witness_report(witnesses: &[(i64, ExternalWitness)]) -> (serde_json::Value, serde_json::Value) {
    let per_batch: Vec<serde_json::Value> = witnesses
        .iter()
        .map(|(batch_id, w)| {
            serde_json::json!({ "batch_id": batch_id, "external_witness": w.as_str() })
        })
        .collect();
    let mut verified = 0u64;
    let mut mismatch = 0u64;
    let mut unavailable = 0u64;
    let mut not_anchored = 0u64;
    let mut disabled = 0u64;
    for (_, w) in witnesses {
        match w {
            ExternalWitness::Verified => verified += 1,
            ExternalWitness::Mismatch => mismatch += 1,
            ExternalWitness::Unavailable => unavailable += 1,
            ExternalWitness::NotAnchored => not_anchored += 1,
            ExternalWitness::Disabled => disabled += 1,
        }
    }
    let summary = serde_json::json!({
        "verified": verified,
        "mismatch": mismatch,
        "unavailable": unavailable,
        "not_anchored": not_anchored,
        "disabled": disabled,
    });
    (serde_json::Value::Array(per_batch), summary)
}

/// Parse a Postgres/ClickHouse timestamp string into a UTC `DateTime`. Handles
/// RFC3339 (`T` separator, `+00:00`), the Postgres `CAST(... AS TEXT)` form
/// (space separator, `+00` offset), and a bare naive `YYYY-MM-DD HH:MM:SS[.f]`.
/// Fail-closed: an unparseable string yields `None`.
fn parse_pg_timestamp(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    if let Ok(t) = DateTime::parse_from_rfc3339(s) {
        return Some(t.with_timezone(&Utc));
    }
    // Postgres `CAST(timestamptz AS TEXT)` → `2026-07-12 00:00:00.123456+00`.
    // Normalise the space separator and short offset to RFC3339 and retry.
    let candidate = s.replacen(' ', "T", 1);
    let candidate = if candidate.ends_with("+00") {
        format!("{}:00", candidate)
    } else {
        candidate
    };
    if let Ok(t) = DateTime::parse_from_rfc3339(&candidate) {
        return Some(t.with_timezone(&Utc));
    }
    // Bare naive form (no offset) — assume UTC.
    chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f")
        .map(|t| DateTime::<Utc>::from_naive_utc_and_offset(t, Utc))
        .ok()
}

/// W4 B1-3 — Load the tenant's SIGNATURE-VERIFIED erasure ledger and return a
/// map `event_id -> original_leaf_hash` of APPROVED hash substitutions.
///
/// This is the security crux of erasure-aware verify. The erasure sweeper
/// rewrites PII columns to `[ERASED]`, so a redacted event's recomputed leaf
/// diverges from the committed merkle root. Shape-A substitutes the original
/// leaf hash back in — but ONLY when the covering `erasure_log` row is itself
/// tamper-evident. A compromised DBA who forges a row (chosen event_ids +
/// chosen "original" hashes, or an unsigned/absent row) must NOT be able to
/// launder a real tamper as an approved erasure. Therefore each ledger row's
/// OWN Ed25519 signature + `prev_hash` chain is verified BEFORE any of its
/// substitutions are trusted; substitutions from rows that fail either check
/// are dropped entirely, and the divergence they would have covered surfaces
/// as `merkle_mismatch` (TAMPERED), never as verified.
///
/// The per-tenant `prev_hash` chain is walked in `requested_at` order: each
/// signed row's `prev_hash` must equal the prior signed row's `signature`
/// (empty/NULL on the first). A broken backlink means a ledger row was deleted
/// or reordered — the rows AT AND AFTER the break are treated as untrusted.
///
/// Pre-migration rows (NULL signature) contribute nothing: their redactions
/// remain the documented "deliberate break" (reported, never laundered).
async fn load_verified_erasure_substitutions(
    state: &Arc<AppState>,
    tenant_id: &str,
) -> Result<HashMap<Uuid, String>, ApiError> {
    // Load ALL erasure ledger rows for the tenant in chain order. We must walk
    // the whole chain (not just in-range rows) because `prev_hash` links to the
    // immediately-prior row regardless of the verify window.
    let rows = sqlx::query(
        "SELECT id, tenant_id, subject_type, subject_hmac, event_hashes, \
                signature, signing_key_id, prev_hash, \
                CAST(requested_at AS TEXT) AS requested_at \
         FROM erasure_log \
         WHERE tenant_id = $1 \
         ORDER BY requested_at ASC, id ASC",
    )
    .bind(tenant_id)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| AgentumError::Gateway(format!("erasure_log fetch: {e}")))?;

    // Decode rows into the pure `EraseLedgerRow` shape. A signed row with an
    // unparseable requested_at / event_hashes map is decoded WITHOUT a
    // signature so the pure trust function treats it as unsigned (drops it +
    // breaks the chain).
    let mut ledger: Vec<agentum_audit::EraseLedgerRow> = Vec::with_capacity(rows.len());
    // Pre-resolve public verifying keys keyed by signing_key_id so the trust
    // closure can be synchronous + DB-free.
    let mut keys: HashMap<String, VerifyingKey> = HashMap::new();
    for row in &rows {
        let erasure_id: String = row.try_get("id").unwrap_or_default();
        let subject_type: String = row.try_get("subject_type").unwrap_or_default();
        let subject_hmac: String = row.try_get("subject_hmac").unwrap_or_default();
        let signature: Option<String> = row.try_get("signature").ok().flatten();
        let signing_key_id: Option<String> = row.try_get("signing_key_id").ok().flatten();
        let event_hashes_json: Option<String> = row.try_get("event_hashes").ok().flatten();
        let prev_hash: Option<String> = row.try_get("prev_hash").ok().flatten();
        let requested_at_str: String = row.try_get("requested_at").unwrap_or_default();

        let event_hashes: std::collections::BTreeMap<String, String> = event_hashes_json
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default();

        let requested_at = DateTime::parse_from_rfc3339(&requested_at_str)
            .map(|t| t.with_timezone(&Utc))
            .or_else(|_| {
                chrono::NaiveDateTime::parse_from_str(&requested_at_str, "%Y-%m-%d %H:%M:%S%.f")
                    .map(|t| DateTime::<Utc>::from_naive_utc_and_offset(t, Utc))
            })
            .ok();

        // A row we cannot fully decode (bad ts, or missing map on a signed row)
        // is neutralised by stripping its signature — the pure function then
        // treats it as unsigned (no substitutions + chain break).
        let usable =
            requested_at.is_some() && !(signature.is_some() && event_hashes_json.is_none());
        let (signature, signing_key_id) = if usable {
            (signature, signing_key_id)
        } else {
            (None, None)
        };

        // Pre-fetch the verifying key for signed rows.
        //
        // M1-A2: the key is resolved through the SAME config-gated fail-closed
        // anchor check as the base chain. A key that fails the anchor check
        // (anchored deploy, NULL/invalid cert) is UNTRUSTED — we do NOT insert it
        // into `keys`, so the sync trust closure below returns false for its
        // signatures and the ledger row's substitutions are dropped (the
        // divergence it would have covered surfaces as a merkle mismatch =
        // TAMPERED), same posture as the base chain.
        if let Some(kid) = signing_key_id.as_deref() {
            if !keys.contains_key(kid) {
                if let AnchorCheck::Trusted(pem) =
                    resolve_and_anchor_check_key(state, kid, tenant_id).await?
                {
                    if let Ok(vk) = parse_ed25519_public_key_pem(&pem) {
                        keys.insert(kid.to_string(), vk);
                    }
                }
            }
        }

        ledger.push(agentum_audit::EraseLedgerRow {
            erasure_id,
            tenant_id: tenant_id.to_string(),
            subject_type,
            subject_hmac,
            event_hashes,
            signature,
            signing_key_id,
            prev_hash,
            requested_at: requested_at.unwrap_or_else(Utc::now),
        });
    }

    // Delegate the anti-laundering trust decision to the pure, unit-tested
    // function. The closure verifies the Ed25519 signature under the resolved
    // public key; a missing key or malformed signature returns `false`
    // (untrusted).
    use ed25519_dalek::Verifier;
    let subs = agentum_audit::verified_erasure_substitutions(
        &ledger,
        |signing_key_id, canonical, signature_hex| {
            let Some(vk) = keys.get(signing_key_id) else {
                return false;
            };
            let Ok(sig_bytes) = hex::decode(signature_hex) else {
                return false;
            };
            let Ok(ed_sig) = Signature::try_from(sig_bytes.as_slice()) else {
                return false;
            };
            vk.verify(canonical, &ed_sig).is_ok()
        },
    );

    Ok(subs)
}

/// Outcome of the M2 (W4) covering-batch integrity pre-check run before an
/// erasure snapshot is signed.
pub(crate) enum CoveringBatchCheck {
    /// Every `audit_integrity` batch that covers one of the matched event_ids
    /// currently verifies against its signed merkle root (and signature, where
    /// present). Safe to snapshot the "original" leaf hashes.
    Clean,
    /// A covering batch fails integrity verification — the events being erased
    /// come from an already-tampered batch. `batch_id` and `reason` identify it.
    /// The caller MUST refuse the erasure (do not snapshot a tampered "original").
    Tampered { batch_id: i64, reason: String },
}

/// M2 (W4) — Confirm the events about to be erased come from `audit_integrity`
/// batches that CURRENTLY verify against their signed merkle root, BEFORE the
/// erasure ledger row snapshots + signs their "original" leaf hashes.
///
/// Threat: if ClickHouse is tampered BEFORE the erasure request, a naive
/// `schedule_erasure` would snapshot the tampered hash as the "original" leaf,
/// so a later `/audit/verify` would accept the tampered value as approved. This
/// pre-check refuses that: you cannot snapshot an "original" from an
/// already-tampered batch.
///
/// Scope is limited to the batches that actually cover one of `event_ids` — we
/// do NOT re-verify the whole tenant history. The path is Postgres +
/// ClickHouse READ-only (no writes).
///
/// The complementary control is the `TODO(W4)` two-person SoD gate: a second
/// approver reviews the hashes on the ledger row before the sweep runs.
///
/// Fail-CLOSED: any DB/store error while checking bubbles up as `Err`, and the
/// caller refuses the erasure rather than silently snapshotting.
pub(crate) async fn verify_batches_covering_events(
    state: &Arc<AppState>,
    tenant_id: &str,
    events: &[AuditEvent],
) -> Result<CoveringBatchCheck, ApiError> {
    if events.is_empty() {
        return Ok(CoveringBatchCheck::Clean);
    }

    // The set of event_ids we are about to snapshot. A batch is "covering" iff
    // it committed at least one of these.
    let target_ids: HashSet<Uuid> = events.iter().map(|e| e.event_id).collect();

    // Bound the integrity fetch to the [min_ts, max_ts] window of the matched
    // events, so we only pull the batches that could possibly cover them.
    let (mut min_ts, mut max_ts) = (events[0].ts, events[0].ts);
    for e in events {
        if e.ts < min_ts {
            min_ts = e.ts;
        }
        if e.ts > max_ts {
            max_ts = e.ts;
        }
    }

    // Pad the window generously. The event `ts` we compare against comes back
    // from the audit store, which may TRUNCATE sub-second precision (ClickHouse
    // DateTime64), while `audit_integrity.first_ts/last_ts` retain the exact
    // emit-time microseconds. Without slack, `fetch_range`'s
    // `first_ts <= to`/`last_ts >= from` overlap can miss the covering batch by
    // a few hundred microseconds — which would let a tampered batch slip
    // through the check. The event_ids intersection filter below still scopes
    // us to the truly-covering batches, so a wider fetch is safe.
    let pad = chrono::Duration::minutes(1);
    let records = state
        .audit_integrity
        .fetch_range(tenant_id, min_ts - pad, max_ts + pad)
        .await?;

    for rec in &records {
        // Only verify batches that actually cover one of the erasure targets.
        if !rec.event_ids.iter().any(|id| target_ids.contains(id)) {
            continue;
        }

        // Re-fetch the batch's events by its ts window, then select exactly the
        // recorded event_ids in the stored order — mirrors `verify_audit_chain`.
        let empty_dim: HashMap<String, String> = HashMap::new();
        let batch_events = state
            .audit_store
            .query(
                Some(tenant_id),
                None,
                None,
                &[],
                Some(rec.first_ts),
                Some(rec.last_ts),
                None,
                None,
                None,
                None,
                &[],
                None,
                None,
                &empty_dim,
                10_000,
                0,
                // Include cross-tenant SuperAdmin actions whose target was this
                // tenant, matching what the chain committed.
                true,
                None,
                None,
                // SUC-UI-1a — chain-verify does not filter on pivot columns.
                None,
                None,
                None,
                None,
            )
            .await?;

        let mut by_id: HashMap<Uuid, &AuditEvent> = HashMap::with_capacity(batch_events.len());
        for ev in &batch_events {
            by_id.insert(ev.event_id, ev);
        }

        let mut leaves: Vec<String> = Vec::with_capacity(rec.event_ids.len());
        for id in &rec.event_ids {
            match by_id.get(id) {
                Some(ev) => leaves.push(agentum_audit::event_hash_hex(ev)),
                None => {
                    return Ok(CoveringBatchCheck::Tampered {
                        batch_id: rec.batch_id,
                        reason: format!("event {id} missing from audit store"),
                    });
                }
            }
        }
        if leaves.len() as i64 != rec.event_count {
            return Ok(CoveringBatchCheck::Tampered {
                batch_id: rec.batch_id,
                reason: format!(
                    "event_count mismatch: chain says {}, store has {}",
                    rec.event_count,
                    leaves.len()
                ),
            });
        }

        // Merkle-root recompute (invariant I1: reuse the shared hashing — do NOT
        // reimplement canonical bytes / merkle root).
        let computed_root = agentum_audit::merkle_root(&leaves);
        if computed_root != rec.merkle_root {
            return Ok(CoveringBatchCheck::Tampered {
                batch_id: rec.batch_id,
                reason: "merkle_root mismatch — batch tampered".to_string(),
            });
        }

        // Signature verification for signed batches (post-migration 061).
        // Pre-migration batches (signature = NULL) stay merkle-only verified.
        if let (Some(sig_hex), Some(key_id)) = (&rec.signature, &rec.signing_key_id) {
            // M1-A2: config-gated fail-closed anchor check before trusting the
            // verifying key. In an anchored deploy a NULL/failed cert is a
            // Tampered result — the covering-batch pre-check refuses to snapshot
            // an "original" from a batch whose signing key is not anchor-certified.
            let pub_key_pem = match resolve_and_anchor_check_key(state, key_id, &rec.tenant_id)
                .await?
            {
                AnchorCheck::Trusted(pem) => pem,
                AnchorCheck::KeyNotFound => {
                    return Ok(CoveringBatchCheck::Tampered {
                        batch_id: rec.batch_id,
                        reason: format!(
                            "signing_key_id {key_id} not found in audit_integrity_keys"
                        ),
                    });
                }
                AnchorCheck::CertMissing => {
                    return Ok(CoveringBatchCheck::Tampered {
                        batch_id: rec.batch_id,
                        reason: format!(
                            "anchor_cert_missing: verifying key {key_id} has no anchor cert in an anchored deploy"
                        ),
                    });
                }
                AnchorCheck::CertInvalid => {
                    return Ok(CoveringBatchCheck::Tampered {
                        batch_id: rec.batch_id,
                        reason: format!(
                            "anchor_cert_invalid: verifying key {key_id} anchor cert failed verification"
                        ),
                    });
                }
            };

            let verifying_key = match parse_ed25519_public_key_pem(&pub_key_pem) {
                Ok(k) => k,
                Err(e) => {
                    return Ok(CoveringBatchCheck::Tampered {
                        batch_id: rec.batch_id,
                        reason: format!("failed to parse public_key_pem: {e}"),
                    });
                }
            };

            let sig_bytes = match hex::decode(sig_hex) {
                Ok(b) => b,
                Err(e) => {
                    return Ok(CoveringBatchCheck::Tampered {
                        batch_id: rec.batch_id,
                        reason: format!("signature hex decode failed: {e}"),
                    });
                }
            };

            let signature = match Signature::try_from(sig_bytes.as_slice()) {
                Ok(s) => s,
                Err(e) => {
                    return Ok(CoveringBatchCheck::Tampered {
                        batch_id: rec.batch_id,
                        reason: format!("invalid Ed25519 signature: {e}"),
                    });
                }
            };

            let canonical = agentum_audit::canonical_row_bytes(
                &rec.tenant_id,
                &rec.merkle_root,
                rec.previous_root.as_deref(),
                rec.event_count,
                rec.first_ts,
                rec.last_ts,
                &rec.event_ids,
            );

            use ed25519_dalek::Verifier;
            if verifying_key.verify(&canonical, &signature).is_err() {
                return Ok(CoveringBatchCheck::Tampered {
                    batch_id: rec.batch_id,
                    reason: "signature verification failed".to_string(),
                });
            }
        }
    }

    Ok(CoveringBatchCheck::Clean)
}

/// `GET /api/v1/audit/verify?from=&to=`.
///
/// Walks the tenant's hash chain over the time range, re-fetches the events
/// committed by each batch's merkle root, re-hashes them, and compares
/// roots. Also checks that each batch's `previous_root` equals the prior
/// batch's `merkle_root` (per-tenant chain linkage). Also verifies
/// Ed25519 signatures over signed batches (post-migration 061).
///
/// Returns `{valid: true, batches_checked: N}` on success or
/// `{valid: false, break_at: <batch_id>, break_reason: "...", detail: "..."}` on the first
/// divergence (callers can drill into the exact failing batch from there).
/// `break_reason` is one of: `"chain_gap"`, `"merkle_mismatch"`, `"signature_mismatch"`.
///
/// Defaults: `from = now - 24h`, `to = now`. Viewer role suffices (the
/// verification output does not leak event contents).
pub async fn verify_audit_chain(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((_workspace_id, _project_id)): Path<(Uuid, Uuid)>,
    Query(q): Query<VerifyQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // The router-attached `require_action(ProjectAuditRead)` already gated.
    //
    // Tenant-wide query body unchanged. The Merkle
    // re-hash MUST stay tenant-wide for chain integrity; the path scope
    // controls *who can ask*. Output is a boolean + `break_at` batch_id
    // only — no event content leaks across projects.
    reject_scoped_key(&op)?;
    // Rate limit chain verification. A Merkle walk re-hashes every
    // event in the range; without a guard a caller could hammer this to cause
    // sustained DB read load. Shared bucket with query_audit.
    let rate_key = format!("{}:{}", op.tenant_id, op.email);
    if state.audit_query_limiter.check(&rate_key).is_err() {
        return Err(ApiError(agentum_core::AgentumError::RateLimited(
            op.email.clone(),
        )));
    }
    // Flush so any in-flight batches are committed + integrity-rowed before
    // we start walking.
    state.recorder.flush().await;

    let now = Utc::now();
    let to = q.to.unwrap_or(now);
    let from = q.from.unwrap_or(to - chrono::Duration::hours(24));
    if from > to {
        return Err(ApiError(AgentumError::Config("from must be <= to".into())));
    }

    let records = state
        .audit_integrity
        .fetch_range(&op.tenant_id, from, to)
        .await?;

    // M1-A2: surface whether the anchor cross-check was ENFORCED (config-level
    // fact, never per-row). Auditors read this to know the verify posture.
    let anchor_status = if state.audit_anchor_keyring.is_configured() {
        "anchored"
    } else {
        "unanchored"
    };

    // Empty range is trivially valid (nothing to verify).
    if records.is_empty() {
        return Ok(Json(serde_json::json!({
            "valid": true,
            "batches_checked": 0,
            "anchor_status": anchor_status,
        })));
    }

    // Need the immediately-prior batch's merkle root to check the first
    // record's `previous_root` linkage (unless the first record in-range
    // is itself the tenant's very first batch — `previous_root IS NULL`).
    let mut expected_prev: Option<String> = {
        // Fetch the tenant's batch just before `from`, if any.
        let row_opt = sqlx::query(
            "SELECT merkle_root FROM audit_integrity \
             WHERE tenant_id = $1 AND last_ts < CAST($2 AS TIMESTAMPTZ) \
             ORDER BY batch_id DESC LIMIT 1",
        )
        .bind(&op.tenant_id)
        .bind(from.to_rfc3339())
        .fetch_optional(&state.pool)
        .await
        .map_err(|e| AgentumError::Gateway(format!("audit_integrity prev select: {e}")))?;
        row_opt.and_then(|r| {
            use sqlx::Row;
            r.try_get::<String, _>("merkle_root").ok()
        })
    };

    // W4 B1-3 — Load the tenant's SIGNATURE-VERIFIED erasure substitutions
    // once, up front. Only rows whose OWN Ed25519 signature + prev_hash chain
    // verify contribute an `event_id -> original_leaf_hash` entry; a forged or
    // unsigned ledger row contributes nothing, so a live divergence it would
    // have "covered" surfaces as a merkle mismatch (TAMPERED) rather than being
    // laundered as approved.
    let erasure_subs = load_verified_erasure_substitutions(&state, &op.tenant_id).await?;
    // Track which event_ids we actually substituted, for the "approved delta"
    // report shape.
    let mut substituted_event_ids: Vec<String> = Vec::new();

    // M1-E — accumulate the per-batch external-root-witness verdicts as we walk.
    // Computed for each batch that passes its internal checks; a `Mismatch` is a
    // STRONG (key-agnostic) tamper signal surfaced as a hard verify failure after
    // the walk. `Unavailable` is informational and NEVER fails the verify.
    let mut witnesses: Vec<(i64, ExternalWitness)> = Vec::with_capacity(records.len());

    let mut batches_checked = 0usize;
    for rec in &records {
        // 1) Chain-linkage check.
        match (expected_prev.as_deref(), rec.previous_root.as_deref()) {
            (Some(expected), Some(actual)) if expected == actual => {}
            (None, None) => {}
            _ => {
                return Ok(Json(serde_json::json!({
                    "valid": false,
                    "break_at": rec.batch_id,
                    "break_reason": "chain_gap",
                    "detail": "previous_root does not match prior batch's merkle_root",
                    "anchor_status": anchor_status,
                })));
            }
        }

        // 2) Re-hash events in the batch. Fetch each by a query that scopes
        //    by tenant + the batch's ts window; then filter down to the
        //    recorded event_id list to tolerate ts overlaps. We fetch up
        //    to 10 000 events per batch window — enough slack for the
        //    typical 1000-event batch plus high-concurrency siblings
        //    (integrity/audit tests may run in parallel against the same
        //    tenant).
        let empty_dim: HashMap<String, String> = HashMap::new();
        let events = state
            .audit_store
            .query(
                Some(op.tenant_id.as_str()),
                None,
                None,
                &[], // integrity batch does not filter on event_types.
                Some(rec.first_ts),
                Some(rec.last_ts),
                None,
                None,
                None,
                None, // integrity batch does not filter on tool.
                &[],
                None, // integrity batch is tenant-wide; no scope narrowing.
                None,
                // V01a — integrity verification does not narrow by dimension.
                &empty_dim,
                10_000,
                0,
                // Integrity verification spans this tenant's full
                // audit; widen so cross-tenant SuperAdmin actions whose
                // target was this tenant are included in the Merkle
                // re-hash (matches what the chain committed).
                true,
                // LOG-R1c — this call site does not filter on facet columns.
                None,
                None,
                // SUC-UI-1a — integrity verification does not filter on pivot columns.
                None,
                None,
                None,
                None,
            )
            .await?;

        // Index fetched events by event_id; select exactly the batch's members
        // in the stored order.
        let mut by_id: std::collections::HashMap<
            uuid::Uuid,
            &agentum_core::models::audit::AuditEvent,
        > = std::collections::HashMap::with_capacity(events.len());
        for ev in &events {
            by_id.insert(ev.event_id, ev);
        }
        let mut selected: Vec<&agentum_core::models::audit::AuditEvent> =
            Vec::with_capacity(rec.event_ids.len());
        for id in &rec.event_ids {
            match by_id.get(id) {
                Some(ev) => selected.push(ev),
                None => {
                    return Ok(Json(serde_json::json!({
                        "valid": false,
                        "break_at": rec.batch_id,
                        "break_reason": "merkle_mismatch",
                        "detail": format!("event {id} missing from audit store"),
                        "anchor_status": anchor_status,
                    })));
                }
            }
        }
        if selected.len() as i64 != rec.event_count {
            return Ok(Json(serde_json::json!({
                "valid": false,
                "break_at": rec.batch_id,
                "break_reason": "merkle_mismatch",
                "detail": format!(
                    "event_count mismatch: chain says {}, store has {}",
                    rec.event_count,
                    selected.len()
                ),
                "anchor_status": anchor_status,
            })));
        }

        // Merkle leaves must be hashed in the recorded order (ascending by
        // event_id, which is how the flight recorder arranged them).
        //
        // W4 B1-3 shape-A substitution: compute the LIVE leaf; if it diverges
        // from the committed one AND the event is covered by a signature-
        // verified erasure ledger row, substitute the snapshotted ORIGINAL leaf
        // hash so the redaction (PII → `[ERASED]`) verifies GREEN. If the live
        // leaf matches, no substitution is needed. If it diverges with NO
        // verified ledger entry, we keep the live (diverged) leaf so the root
        // mismatch reports TAMPERED. We cannot compare the live leaf to the
        // committed leaf directly (only the committed ROOT is stored), so we
        // substitute whenever a verified original hash exists for the event —
        // the ledger's original hash is exactly what the committed root was
        // built from, so a substitution can only make a genuinely-erased batch
        // verify, never mask a tamper in a NON-substituted event.
        let mut leaves: Vec<String> = Vec::with_capacity(selected.len());
        for ev in &selected {
            let live = agentum_audit::event_hash_hex(ev);
            match erasure_subs.get(&ev.event_id) {
                Some(original) if *original != live => {
                    // Redacted event with an approved original hash: substitute.
                    substituted_event_ids.push(ev.event_id.to_string());
                    leaves.push(original.clone());
                }
                _ => leaves.push(live),
            }
        }
        let computed_root = agentum_audit::merkle_root(&leaves);
        if computed_root != rec.merkle_root {
            return Ok(Json(serde_json::json!({
                "valid": false,
                "break_at": rec.batch_id,
                "break_reason": "merkle_mismatch",
                "detail": "merkle_root mismatch — one or more events were tampered",
                "anchor_status": anchor_status,
            })));
        }

        // 3) Signature verification. For batches with a non-null
        //    signature, verify the Ed25519 signature over the row's canonical bytes.
        //    Pre-migration batches (signature = NULL) skip this check and remain
        //    merkle-only verified for backward compatibility.
        if let (Some(sig_hex), Some(key_id)) = (&rec.signature, &rec.signing_key_id) {
            // M1-A2: resolve the verifying-key row and apply the config-gated
            // fail-closed anchor check BEFORE trusting its pubkey. In an anchored
            // deploy a NULL cert or a cert that fails to verify against the pinned
            // anchor (substituted pubkey / un-rotate / cross-tenant replay) is
            // rejected here — the DBA-substitution hole is closed.
            let pub_key_pem = match resolve_and_anchor_check_key(&state, key_id, &rec.tenant_id)
                .await?
            {
                AnchorCheck::Trusted(pem) => pem,
                AnchorCheck::KeyNotFound => {
                    return Ok(Json(serde_json::json!({
                        "valid": false,
                        "break_at": rec.batch_id,
                        "break_reason": "signature_mismatch",
                        "detail": format!("signing_key_id {key_id} not found in audit_integrity_keys"),
                        "anchor_status": anchor_status,
                    })));
                }
                AnchorCheck::CertMissing => {
                    return Ok(Json(serde_json::json!({
                        "valid": false,
                        "break_at": rec.batch_id,
                        "break_reason": "anchor_cert_missing",
                        "detail": format!("verifying key {key_id} has no anchor cert in an anchored deploy"),
                        "anchor_status": anchor_status,
                    })));
                }
                AnchorCheck::CertInvalid => {
                    return Ok(Json(serde_json::json!({
                        "valid": false,
                        "break_at": rec.batch_id,
                        "break_reason": "anchor_cert_invalid",
                        "detail": format!("verifying key {key_id} anchor cert failed verification"),
                        "anchor_status": anchor_status,
                    })));
                }
            };

            // Parse PEM and decode signature hex.
            let verifying_key = match parse_ed25519_public_key_pem(&pub_key_pem) {
                Ok(k) => k,
                Err(e) => {
                    return Ok(Json(serde_json::json!({
                        "valid": false,
                        "break_at": rec.batch_id,
                        "break_reason": "signature_mismatch",
                        "detail": format!("failed to parse public_key_pem: {e}"),
                        "anchor_status": anchor_status,
                    })));
                }
            };

            let sig_bytes = match hex::decode(sig_hex) {
                Ok(b) => b,
                Err(e) => {
                    return Ok(Json(serde_json::json!({
                        "valid": false,
                        "break_at": rec.batch_id,
                        "break_reason": "signature_mismatch",
                        "detail": format!("signature hex decode failed: {e}"),
                        "anchor_status": anchor_status,
                    })));
                }
            };

            let signature = match Signature::try_from(sig_bytes.as_slice()) {
                Ok(s) => s,
                Err(e) => {
                    return Ok(Json(serde_json::json!({
                        "valid": false,
                        "break_at": rec.batch_id,
                        "break_reason": "signature_mismatch",
                        "detail": format!("invalid Ed25519 signature: {e}"),
                        "anchor_status": anchor_status,
                    })));
                }
            };

            // Reconstruct canonical row bytes (same encoding as integrity.rs:119-151).
            let canonical = agentum_audit::canonical_row_bytes(
                &rec.tenant_id,
                &rec.merkle_root,
                rec.previous_root.as_deref(),
                rec.event_count,
                rec.first_ts,
                rec.last_ts,
                &rec.event_ids,
            );

            // Verify signature.
            use ed25519_dalek::Verifier;
            if let Err(e) = verifying_key.verify(&canonical, &signature) {
                return Ok(Json(serde_json::json!({
                    "valid": false,
                    "break_at": rec.batch_id,
                    "break_reason": "signature_mismatch",
                    "detail": format!("Ed25519 signature verification failed: {e}"),
                    "anchor_status": anchor_status,
                })));
            }
        }

        // 4) Sequence gap detection. For batches where events
        //    have sequence_no assigned (post-migration 064), verify there are no
        //    gaps. Even if merkle chain + signatures remain intact, missing
        //    sequence numbers indicate wholesale batch deletion (insider attack).
        let with_seq: Vec<u64> = selected.iter().filter_map(|e| e.sequence_no).collect();
        if !with_seq.is_empty() {
            // Verify consecutive monotonic sequence within this batch.
            // We allow the batch to have a mix of sequence_no and None (transition period),
            // but events with sequence_no must be consecutive.
            let mut sorted_seq = with_seq.clone();
            sorted_seq.sort_unstable();
            let min_seq = sorted_seq[0];
            let max_seq = sorted_seq[sorted_seq.len() - 1];
            let expected_count = (max_seq - min_seq + 1) as usize;
            if sorted_seq.len() != expected_count {
                return Ok(Json(serde_json::json!({
                    "valid": false,
                    "break_at": rec.batch_id,
                    "break_reason": "sequence_gap",
                    "detail": format!(
                        "sequence_no gap detected: range {}..{} should have {} events, found {}",
                        min_seq, max_seq, expected_count, sorted_seq.len()
                    ),
                    "anchor_status": anchor_status,
                })));
            }
        }

        // 5) M1-E external-root-witness cross-check. Orthogonal + key-agnostic:
        //    even a DBA who re-signed the tampered root (and forged a key row)
        //    cannot rewrite the WORM/transparency-log witness. Computed only once
        //    the batch has passed its internal checks; failures are folded into
        //    `Unavailable` and never break the verify.
        let witness =
            compute_external_witness(&state, &rec.tenant_id, rec.batch_id, &rec.merkle_root).await;
        witnesses.push((rec.batch_id, witness));

        expected_prev = Some(rec.merkle_root.clone());
        batches_checked += 1;
    }

    let (witness_per_batch, witness_summary) = witness_report(&witnesses);

    // M1-E — a `Mismatch` is a STRONG tamper signal: the immutable external
    // witness contradicts the DB `merkle_root`. Flag the batch tampered as a hard
    // verify failure (not just a soft status). `Unavailable` must NEVER reach
    // here — it is informational only.
    if let Some((break_batch, _)) = witnesses
        .iter()
        .find(|(_, w)| *w == ExternalWitness::Mismatch)
    {
        return Ok(Json(serde_json::json!({
            "valid": false,
            "break_at": break_batch,
            "break_reason": "external_witness_mismatch",
            "detail": "external witness (WORM/transparency-log) root contradicts the DB merkle_root — batch tampered",
            "anchor_status": anchor_status,
            "external_witness": witness_per_batch,
            "external_witness_summary": witness_summary,
        })));
    }

    // W4 B1-3 — Report the approved delta: distinguish a clean verify from one
    // that verified only because signature-verified erasure substitutions were
    // applied, and record exactly which event_ids were substituted.
    if substituted_event_ids.is_empty() {
        Ok(Json(serde_json::json!({
            "valid": true,
            "batches_checked": batches_checked,
            "anchor_status": anchor_status,
            "external_witness": witness_per_batch,
            "external_witness_summary": witness_summary,
        })))
    } else {
        Ok(Json(serde_json::json!({
            "valid": true,
            "batches_checked": batches_checked,
            "verified_with_approved_erasures": substituted_event_ids.len(),
            "substituted_event_ids": substituted_event_ids,
            "anchor_status": anchor_status,
            "external_witness": witness_per_batch,
            "external_witness_summary": witness_summary,
        })))
    }
}

/// `GET /api/v1/audit/verify/:event_id`.
///
/// Returns merkle inclusion proof data for a single event. Used by the detail-panel
/// Integrity tab to show batch membership + signature + anchor receipts.
///
/// Response schema:
/// ```json
/// {
///   "event_id": "...",
///   "batch_id": 123,
///   "merkle_root": "abc...",
///   "sibling_hashes": ["def...", "ghi..."],  // merkle proof siblings
///   "previous_root": "xyz...",  // chain linkage
///   "signature": "...",  // Ed25519 sig hex (null if unsigned)
///   "signing_key_id": "k_...",
///   "signed_at": "2026-04-22T...",
///   "sequence_no": 48012,  // null if unsequenced
///   "anchor_receipts": [
///     {"backend": "rekor", "log_index": 123, "uuid": "...", "entry_url": "..."},
///     {"backend": "s3", "bucket": "...", "key": "...", "version_id": "..."}
///   ]
/// }
/// ```
///
/// Returns 404 if event doesn't exist or isn't committed to an integrity batch yet.
/// Viewer-role gate (same as verify_audit_chain).
pub async fn verify_event_inclusion(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((_workspace_id, project_id, event_id_str)): Path<(Uuid, Uuid, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // The router-attached `require_action(ProjectAuditRead)` already gated.
    // Defence-in-depth `WHERE project_id =` cross-check below: 404 (not
    // 403) on mismatch so the endpoint cannot be used as an oracle for
    // "does event X exist in project Y" (positive existence signal).
    reject_scoped_key(&op)?;
    // Rate limit per-event inclusion proof. Fetches up to 10 000
    // events to rebuild the Merkle tree; shared bucket with query_audit.
    let rate_key = format!("{}:{}", op.tenant_id, op.email);
    if state.audit_query_limiter.check(&rate_key).is_err() {
        return Err(ApiError(agentum_core::AgentumError::RateLimited(
            op.email.clone(),
        )));
    }

    // Parse event_id UUID.
    let event_id = uuid::Uuid::parse_str(&event_id_str)
        .map_err(|_| ApiError(AgentumError::NotFound("invalid event_id format".into())))?;

    // Fetch the target event directly by id (tenant-scoped) to get its
    // `ts` (for the batch lookup), `project_id` (for the defence-in-depth
    // cross-project check), and `sequence_no` (for the response). The
    // previous `query(..., limit=1, ...)` fetched a single arbitrary
    // event and `.find`-ed for the target — which almost never matched,
    // so real events 404'd. `get_event_by_id` does a
    // `WHERE event_id = $1 AND tenant_id = $2` lookup.
    let event = state
        .audit_store
        .get_event_by_id(op.tenant_id.as_str(), &event_id_str)
        .await?
        .ok_or_else(|| ApiError(AgentumError::NotFound("event not found".into())))?;

    // Defence-in-depth cross-project check.
    // The event lives somewhere in the tenant; if it does NOT belong to
    // the path's project, return 404 (not 403). A 403 would leak the
    // positive "event X exists in project Y" signal to a caller scoped
    // to project Z; the 404 collapses "wrong project" into the same
    // shape as "no such event".
    let path_project_str = project_id.to_string();
    if event.project_id.as_deref() != Some(path_project_str.as_str()) {
        return Err(ApiError(AgentumError::NotFound(format!(
            "event {event_id} not found in project {project_id}"
        ))));
    }

    // Fetch the integrity batch that contains this event.
    // Query: SELECT * FROM audit_integrity WHERE tenant_id = $1 AND first_ts <= $2 AND last_ts >= $3
    // and $event_ids @> ARRAY[$4].
    let ts_str = event.ts.to_rfc3339();
    let event_id_str2 = event_id.to_string();
    let batch_row = sqlx::query(
        "SELECT batch_id, merkle_root, previous_root, event_count, first_ts, last_ts, \
                event_ids, signature, signing_key_id, signed_at \
         FROM audit_integrity \
         WHERE tenant_id = $1 AND first_ts <= CAST($2 AS TIMESTAMPTZ) AND last_ts >= CAST($2 AS TIMESTAMPTZ) \
         AND $3 = ANY(event_ids) \
         LIMIT 1"
    )
    .bind(&op.tenant_id)
    .bind(&ts_str)
    .bind(&event_id_str2)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| AgentumError::Gateway(format!("audit_integrity batch lookup: {e}")))?
    .ok_or_else(|| ApiError(AgentumError::NotFound(
        "event not yet committed to an integrity batch".into(),
    )))?;

    use sqlx::Row;
    let batch_id: i64 = batch_row
        .try_get("batch_id")
        .map_err(|e| AgentumError::Gateway(format!("batch_id decode: {e}")))?;
    let merkle_root: String = batch_row
        .try_get("merkle_root")
        .map_err(|e| AgentumError::Gateway(format!("merkle_root decode: {e}")))?;
    let previous_root: Option<String> = batch_row.try_get("previous_root").ok();
    let event_ids: Vec<uuid::Uuid> = {
        let ids_str: String = batch_row
            .try_get("event_ids")
            .map_err(|e| AgentumError::Gateway(format!("event_ids decode: {e}")))?;
        serde_json::from_str::<Vec<String>>(&ids_str)
            .unwrap_or_default()
            .iter()
            .filter_map(|s| uuid::Uuid::parse_str(s).ok())
            .collect()
    };
    let signature: Option<String> = batch_row.try_get("signature").ok();
    let signing_key_id: Option<String> = batch_row.try_get("signing_key_id").ok();
    let signed_at: Option<String> = batch_row
        .try_get::<Option<String>, _>("signed_at")
        .ok()
        .flatten();

    // Compute merkle inclusion proof siblings. For a tree with N leaves, the proof
    // requires log2(N) sibling hashes. We fetch all events in the batch, re-hash them
    // in the recorded order, and compute the proof path.
    let batch_events = state
        .audit_store
        .query(
            Some(op.tenant_id.as_str()),
            None,
            None,
            &[], // merkle proof does not filter on event_types.
            Some({
                let s: String = batch_row
                    .try_get("first_ts")
                    .map_err(|e| AgentumError::Gateway(format!("first_ts decode: {e}")))?;
                s.parse::<chrono::DateTime<chrono::FixedOffset>>()
                    .map_err(|e| AgentumError::Gateway(format!("first_ts parse: {e}")))?
                    .with_timezone(&chrono::Utc)
            }),
            Some({
                let s: String = batch_row
                    .try_get("last_ts")
                    .map_err(|e| AgentumError::Gateway(format!("last_ts decode: {e}")))?;
                s.parse::<chrono::DateTime<chrono::FixedOffset>>()
                    .map_err(|e| AgentumError::Gateway(format!("last_ts parse: {e}")))?
                    .with_timezone(&chrono::Utc)
            }),
            None,
            None,
            None,
            None, // merkle proof does not filter on tool.
            &[],
            None, // merkle proof spans the full batch; no scope narrowing.
            None,
            // V01a — merkle proof does not narrow by dimension.
            &HashMap::new(),
            10_000,
            0,
            // Merkle proof must reproduce the same row set that the
            // chain recorded — widen so cross-tenant SuperAdmin events
            // captured in the batch are re-hashed.
            true,
            // LOG-R1c — this call site does not filter on facet columns.
            None,
            None,
            // SUC-UI-1a — merkle proof does not filter on pivot columns.
            None,
            None,
            None,
            None,
        )
        .await?;

    // Index by event_id + select in recorded order.
    let mut by_id: std::collections::HashMap<uuid::Uuid, &agentum_core::models::audit::AuditEvent> =
        std::collections::HashMap::with_capacity(batch_events.len());
    for ev in &batch_events {
        by_id.insert(ev.event_id, ev);
    }
    let mut ordered_events = Vec::with_capacity(event_ids.len());
    for id in &event_ids {
        if let Some(ev) = by_id.get(id) {
            ordered_events.push(*ev);
        }
    }

    // Find target event index.
    let target_idx = ordered_events
        .iter()
        .position(|e| e.event_id == event_id)
        .ok_or_else(|| ApiError(AgentumError::NotFound("event not in batch".into())))?;

    // Compute leaf hashes.
    let leaves: Vec<String> = ordered_events
        .iter()
        .map(|e| agentum_audit::event_hash_hex(e))
        .collect();

    // Compute merkle proof siblings (ascending the tree from leaf to root).
    let sibling_hashes = compute_merkle_proof(&leaves, target_idx);

    // Fetch anchor receipts.
    let anchor_rows = sqlx::query(
        "SELECT anchor_backend, rekor_uuid, rekor_log_index, rekor_entry_url, \
                s3_bucket, s3_key, s3_version_id \
         FROM audit_integrity_anchors \
         WHERE batch_id = $1 \
         ORDER BY anchored_at ASC",
    )
    .bind(batch_id)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| AgentumError::Gateway(format!("anchor_receipts query: {e}")))?;

    let mut anchor_receipts = Vec::new();
    for row in anchor_rows {
        let backend: String = row
            .try_get("anchor_backend")
            .map_err(|e| AgentumError::Gateway(format!("anchor_backend decode: {e}")))?;
        if backend == "rekor" {
            anchor_receipts.push(serde_json::json!({
                "backend": "rekor",
                "log_index": row.try_get::<Option<i64>, _>("rekor_log_index").ok().flatten(),
                "uuid": row.try_get::<Option<String>, _>("rekor_uuid").ok().flatten(),
                "entry_url": row.try_get::<Option<String>, _>("rekor_entry_url").ok().flatten(),
            }));
        } else if backend == "s3" {
            anchor_receipts.push(serde_json::json!({
                "backend": "s3",
                "bucket": row.try_get::<Option<String>, _>("s3_bucket").ok().flatten(),
                "key": row.try_get::<Option<String>, _>("s3_key").ok().flatten(),
                "version_id": row.try_get::<Option<String>, _>("s3_version_id").ok().flatten(),
            }));
        }
    }

    Ok(Json(serde_json::json!({
        "event_id": event_id.to_string(),
        "batch_id": batch_id,
        "merkle_root": merkle_root,
        "sibling_hashes": sibling_hashes,
        "previous_root": previous_root,
        "signature": signature,
        "signing_key_id": signing_key_id,
        "signed_at": signed_at,
        "sequence_no": event.sequence_no,
        "anchor_receipts": anchor_receipts,
    })))
}

/// Compute merkle inclusion proof siblings for a target leaf index.
/// Returns sibling hashes in bottom-up order (leaf level → root).
fn compute_merkle_proof(leaves: &[String], target_idx: usize) -> Vec<String> {
    if leaves.is_empty() || target_idx >= leaves.len() {
        return vec![];
    }

    let mut siblings = Vec::new();
    let mut level: Vec<[u8; 32]> = leaves
        .iter()
        .map(|h| {
            let bytes = hex::decode(h).unwrap_or_else(|_| {
                use sha2::{Digest, Sha256};
                Sha256::digest(h.as_bytes()).to_vec()
            });
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes[..32.min(bytes.len())]);
            arr
        })
        .collect();

    let mut current_idx = target_idx;

    while level.len() > 1 {
        // Sibling is the adjacent node at this level.
        let sibling_idx = if current_idx.is_multiple_of(2) {
            current_idx + 1
        } else {
            current_idx - 1
        };

        // If sibling exists, record it; otherwise duplicate left (Bitcoin-style).
        let sibling = if sibling_idx < level.len() {
            level[sibling_idx]
        } else {
            level[current_idx]
        };
        siblings.push(hex::encode(sibling));

        // Move to next level.
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            let left = level[i];
            let right = if i + 1 < level.len() {
                level[i + 1]
            } else {
                left
            };
            use sha2::{Digest, Sha256};
            let mut hasher = Sha256::new();
            hasher.update(left);
            hasher.update(right);
            let out = hasher.finalize();
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&out);
            next.push(arr);
            i += 2;
        }

        current_idx /= 2;
        level = next;
    }

    siblings
}

/// `GET /api/v1/audit/integrity/public-key/:tenant_id`.
///
/// Returns the active Ed25519 public key for the given tenant's integrity chain.
/// External auditors use this to verify signatures offline. The endpoint returns
/// the most-recently-created non-rotated key (rotated_at IS NULL), or all keys
/// if the tenant has rotated keys (old batches verify under old keys).
///
/// Response: `{ key_id, public_key_pem, created_at, rotated_at }` or
/// `{ keys: [{...}, {...}] }` if multiple keys exist (rotated keys).
///
/// Viewer-role gate (public keys are non-sensitive; they only allow verification,
/// not signing).
/// RBAC-03b / D12: cross-tenant guard for the public verifying-key READ.
/// `true` ⇒ the request must be rejected. Only a platform operator
/// (SuperAdmin/Support/Auditor) may read another tenant's public key.
fn reject_cross_tenant_public_key_read(op: &OperatorIdentity, tenant_id: &str) -> bool {
    op.tenant_id != tenant_id && !op.can_read_all_tenants()
}

/// RBAC-03b / D12: cross-tenant guard for the legal-hold RELEASE (write).
/// `true` ⇒ reject. SuperAdmin-only cross-tenant; Support/Auditor excluded.
fn reject_cross_tenant_legal_hold_release(op: &OperatorIdentity, tenant_id: &str) -> bool {
    tenant_id != op.tenant_id && !matches!(op.platform_role, PlatformRole::SuperAdmin)
}

/// Credential + tenant gate for `POST /audit/integrity/rotate-key/:tenant_id`.
///
/// The route's `require_action(TenantAuditWrite)` layer resolves against the
/// CALLER's own tenant (a `:tenant_id` capture is not a scope the
/// scope-access middleware understands), so without the path-tenant check
/// below any tenant admin could rotate another tenant's audit signing keys.
/// Cross-tenant rotation is a platform WRITE: SuperAdmin only, same rule as
/// the legal-hold release. Agent-scoped and read-only keys are refused (a
/// tenant-wide mutation).
fn authorize_integrity_key_rotate(op: &OperatorIdentity, tenant_id: &str) -> Result<(), ApiError> {
    require_role(op, OperatorRole::Admin)?;
    reject_scoped_key(op)?;
    reject_read_only_for_mutation(op)?;
    if tenant_id != op.tenant_id && !matches!(op.platform_role, PlatformRole::SuperAdmin) {
        return Err(ApiError(AgentumError::PermissionDenied(
            "cannot rotate another tenant's audit integrity key".into(),
        )));
    }
    Ok(())
}

pub async fn get_integrity_public_key(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;

    if reject_cross_tenant_public_key_read(&op, &tenant_id) {
        return Err(ApiError(AgentumError::Unauthorized {
            reason: "cannot access other tenant's public keys",
        }));
    }

    // Fetch all keys for the tenant, ordered by created_at DESC.
    // If there's only one active key, return it as a single object.
    // If multiple (rotation occurred), return them all as an array.
    // We use String for timestamps because the pool is sqlx::Any (not Postgres-specific).
    // M1-C (adversarial amendment 2): each key row also carries its anchor-cert
    // columns (`anchor_signature`, `anchor_key_id`, `cert_signed_at`) so an
    // external offline verifier can independently check the cert against an
    // out-of-band anchor pubkey. Without these an auditor cannot tell a genuine
    // key from a DBA-substituted one. The anchor PUBLIC key is deliberately NOT
    // embedded — it must reach the auditor out-of-band.
    let keys = fetch_integrity_key_rows(&state.pool, &tenant_id).await?;

    // M1-C: config-level fact (never per-row) — did this deploy pin an anchor?
    let anchor_status = if state.audit_anchor_keyring.is_configured() {
        "anchored"
    } else {
        "unanchored"
    };

    if keys.is_empty() {
        return Ok(Json(serde_json::json!({
            "keys": [],
            "anchor_status": anchor_status,
            "note": "no keys exist yet — first signature creates one automatically"
        })));
    }

    // If exactly one key and it's not rotated, return it directly (with cert).
    if keys.len() == 1 && keys[0].rotated_at.is_none() {
        let k = &keys[0];
        return Ok(Json(serde_json::json!({
            "key_id": k.key_id,
            "public_key_pem": k.public_key_pem,
            "created_at": k.created_at,
            "rotated_at": k.rotated_at,
            "anchor_signature": k.anchor_signature,
            "anchor_key_id": k.anchor_key_id,
            "cert_signed_at": k.cert_signed_at,
            "anchor_status": anchor_status,
        })));
    }

    // Multiple keys or one rotated key — return all (each with its cert fields).
    let keys_json: Vec<_> = keys.iter().map(export_key_json).collect();

    Ok(Json(serde_json::json!({
        "keys": keys_json,
        "anchor_status": anchor_status,
    })))
}

/// A verifying-key row plus its anchor-cert columns, as needed by the external
/// auditor export (M1-C). Distinct from the verify-side `IntegrityKeyRow`
/// (which carries only what `resolve_and_anchor_check_key` recomputes) — the
/// export contract also surfaces `key_id` so a bundle is self-describing.
struct ExportKeyRow {
    key_id: String,
    public_key_pem: String,
    created_at: String,
    rotated_at: Option<String>,
    anchor_signature: Option<String>,
    anchor_key_id: Option<String>,
    cert_signed_at: Option<String>,
}

/// Normalise a DB timestamp string to the EXACT textual form the anchor cert
/// was signed over (`normalize_cert_timestamp` = micros-precision RFC3339-`Z`).
///
/// M1-G: the export previously emitted `created_at`/`rotated_at` in raw Postgres
/// `CAST(... AS TEXT)` form (`2026-07-13 04:57:18.729989+00` — space separator,
/// `+00` offset), but the cert was signed over the NORMALISED form. An offline
/// verifier (`verify-bundle`) recomputes `canonical_anchor_cert_bytes` over the
/// bundle strings, so the raw form produced different bytes and every cert
/// failed. Normalising here makes the bundle carry exactly the signed strings.
///
/// Fail-soft: an unparseable value falls back to the raw string (the verifier's
/// own normalisation is the final defence, and we never want to drop data or
/// panic on a corrupted row). `cert_signed_at` is already normalised (TEXT
/// column, migration 218) and is left untouched by callers.
fn normalize_export_ts(raw: &str) -> String {
    match parse_pg_timestamp(raw) {
        Some(t) => agentum_audit::normalize_cert_timestamp(t),
        None => raw.to_string(),
    }
}

/// JSON shape for one exported key row (shared by `get_integrity_public_key`
/// and the offline export bundle).
fn export_key_json(k: &ExportKeyRow) -> serde_json::Value {
    // M1-G: emit `created_at`/`rotated_at` in the canonical signed form so any
    // offline verifier recomputes the same `canonical_anchor_cert_bytes`.
    let created_at = normalize_export_ts(&k.created_at);
    let rotated_at = k.rotated_at.as_deref().map(normalize_export_ts);
    serde_json::json!({
        "key_id": k.key_id,
        "public_key_pem": k.public_key_pem,
        "created_at": created_at,
        "rotated_at": rotated_at,
        "anchor_signature": k.anchor_signature,
        "anchor_key_id": k.anchor_key_id,
        "cert_signed_at": k.cert_signed_at,
    })
}

/// Fetch every `audit_integrity_keys` row for a tenant (active + retired) with
/// its anchor-cert columns. `created_at`/`rotated_at` are TIMESTAMPTZ and must
/// be CAST to TEXT for the sqlx Any driver; `cert_signed_at` is already TEXT
/// (migration 218). NULL `rotated_at` is COALESCE'd to '' then mapped back to
/// None so the JSON contract still emits `null` for un-rotated keys.
async fn fetch_integrity_key_rows(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
) -> Result<Vec<ExportKeyRow>, ApiError> {
    use sqlx::Row;
    let rows = sqlx::query(
        "SELECT key_id, public_key_pem, \
                CAST(created_at AS TEXT) AS created_at, \
                COALESCE(CAST(rotated_at AS TEXT), '') AS rotated_at, \
                anchor_signature, anchor_key_id, cert_signed_at \
         FROM audit_integrity_keys \
         WHERE tenant_id = $1 \
         ORDER BY created_at DESC",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
    .map_err(|e| AgentumError::Gateway(format!("audit_integrity_keys select: {e}")))?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let rotated_at: Option<String> = match row.try_get::<String, _>("rotated_at") {
            Ok(s) if s.is_empty() => None,
            Ok(s) => Some(s),
            Err(_) => None,
        };
        out.push(ExportKeyRow {
            key_id: row.try_get("key_id").unwrap_or_default(),
            public_key_pem: row.try_get("public_key_pem").unwrap_or_default(),
            created_at: row.try_get("created_at").unwrap_or_default(),
            rotated_at,
            anchor_signature: row.try_get("anchor_signature").ok().flatten(),
            anchor_key_id: row.try_get("anchor_key_id").ok().flatten(),
            cert_signed_at: row.try_get("cert_signed_at").ok().flatten(),
        });
    }
    Ok(out)
}

/// `GET /api/v1/audit/integrity/export/:tenant_id`.
///
/// M1-C — self-contained offline export bundle (`audit-export.json`). Returns
/// everything an external auditor needs to verify the FULL tamper-evidence
/// chain WITHOUT trusting the running system: every verifying-key row + its
/// anchor cert, and every `audit_integrity` chain row with its signature +
/// canonical-bytes inputs. The auditor supplies the anchor PUBLIC key
/// out-of-band (release artifact / onboarding fingerprint) — it is deliberately
/// NOT in this bundle (design-depth Q2 out-of-band trust model).
///
/// Same auth gate as `get_integrity_public_key` (Viewer + cross-tenant guard).
pub async fn export_integrity_bundle(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;

    if reject_cross_tenant_public_key_read(&op, &tenant_id) {
        return Err(ApiError(AgentumError::Unauthorized {
            reason: "cannot export other tenant's integrity bundle",
        }));
    }

    let anchor_status = if state.audit_anchor_keyring.is_configured() {
        "anchored"
    } else {
        "unanchored"
    };

    // Keys: every row (active + retired) with cert columns.
    let keys = fetch_integrity_key_rows(&state.pool, &tenant_id).await?;
    let keys_json: Vec<_> = keys.iter().map(export_key_json).collect();

    // Batches: the whole `audit_integrity` chain for this tenant, ordered ASC by
    // batch_id (chain order). Emit every field that feeds `canonical_row_bytes`
    // (tenant_id/merkle_root/previous_root/event_count/first_ts/last_ts/event_ids)
    // plus the signature + signing_key_id + signed_at, so the offline verifier can
    // recompute the exact signed bytes and walk the prev_root→merkle_root chain.
    // Lower bound = the Unix epoch (comfortably predates any batch); a broader
    // `MIN_UTC` renders a year Postgres cannot cast to TIMESTAMPTZ.
    let from = chrono::DateTime::<Utc>::from_timestamp(0, 0).unwrap_or_else(Utc::now);
    let records = state
        .audit_integrity
        .fetch_range(&tenant_id, from, Utc::now())
        .await?;
    let batches_json: Vec<_> = records
        .iter()
        .map(|r| {
            serde_json::json!({
                "batch_id": r.batch_id,
                "tenant_id": r.tenant_id,
                "merkle_root": r.merkle_root,
                "previous_root": r.previous_root,
                "event_count": r.event_count,
                "first_ts": r.first_ts.to_rfc3339(),
                "last_ts": r.last_ts.to_rfc3339(),
                "event_ids": r.event_ids.iter().map(|id| id.to_string()).collect::<Vec<_>>(),
                "signature": r.signature,
                "signing_key_id": r.signing_key_id,
                "signed_at": r.signed_at.map(|t| t.to_rfc3339()),
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "format": "agentum-audit-export-v1",
        "tenant_id": tenant_id,
        "exported_at": Utc::now().to_rfc3339(),
        "anchor_status": anchor_status,
        "keys": keys_json,
        "batches": batches_json,
        "note": "Offline verification: run `lupid audit verify-bundle --bundle <file> \
                 --anchor-pubkey <pem-or-hex>`. The anchor PUBLIC key is NOT included in \
                 this bundle — obtain it out-of-band (signed release artifact / onboarding \
                 fingerprint), never from the operator's DB. It is a separate verify input.",
    })))
}

/// `POST /api/v1/audit/integrity/rotate-key/:tenant_id`.
///
/// Creates a new active Ed25519 signing key for the tenant and marks the previous
/// key as rotated (sets rotated_at = now()). Old batches continue to verify under
/// the old public key; new batches (signed after this call) use the new key.
///
/// This is primarily for security hygiene (periodic key rotation, 90-day or annual)
/// or incident response (suspected private-key leak).
///
/// Admin-role gate (key rotation affects all future signatures for the tenant)
/// plus a path-tenant check: only the caller's own tenant, unless SuperAdmin.
pub async fn rotate_integrity_key(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize_integrity_key_rotate(&op, &tenant_id)?;

    // Mark the current active key (rotated_at IS NULL) as rotated. Old rotated
    // rows are NEVER deleted — past segments must stay verifiable under their
    // old public key (the inventory endpoint returns all keys; this is a design
    // invariant, not a leak).
    let now = Utc::now();
    // M1-A2: bind the NORMALISED rotated_at (micros precision) into both the row
    // and the re-signed cert, so the value survives the TIMESTAMPTZ round-trip
    // and the verify-side cert recompute reproduces these exact bytes.
    let now_str = agentum_audit::normalize_cert_timestamp(now);

    // M1-A2 amendment 3: `rotated_at` is bound into the anchor cert, so the OLD
    // row's existing cert (signed over rotated_at="") no longer matches once
    // rotated_at is set — it MUST be re-signed. Capture the active rows BEFORE
    // the UPDATE so we can re-sign each over its new rotated_at (single-row
    // re-sign of a legitimate state change — NOT a mass historical re-bless).
    let active_rows: Vec<(String, String, String)> = {
        use sqlx::Row;
        let rows = sqlx::query(
            "SELECT key_id, public_key_pem, CAST(created_at AS TEXT) AS created_at \
             FROM audit_integrity_keys WHERE tenant_id = $1 AND rotated_at IS NULL",
        )
        .bind(&tenant_id)
        .fetch_all(&state.pool)
        .await
        .map_err(|e| AgentumError::Gateway(format!("audit_integrity_keys active select: {e}")))?;
        rows.into_iter()
            .map(|r| {
                (
                    r.try_get::<String, _>("key_id").unwrap_or_default(),
                    r.try_get::<String, _>("public_key_pem").unwrap_or_default(),
                    r.try_get::<String, _>("created_at").unwrap_or_default(),
                )
            })
            .collect()
    };

    let updated = sqlx::query(
        "UPDATE audit_integrity_keys \
         SET rotated_at = CAST($1 AS TIMESTAMPTZ) \
         WHERE tenant_id = $2 AND rotated_at IS NULL",
    )
    .bind(&now_str)
    .bind(&tenant_id)
    .execute(&state.pool)
    .await
    .map_err(|e| AgentumError::Gateway(format!("audit_integrity_keys rotate: {e}")))?;
    let rotated_count = updated.rows_affected();

    // Re-sign the just-rotated rows' certs over the new rotated_at (anchored
    // deploy only; unanchored is a no-op). Fail-closed on a signing error — a
    // rotated row without a valid cert would fail verify in an anchored deploy.
    if let Some((anchor_key_id, _)) = state.audit_anchor_keyring.sign_eligible_key() {
        let cert_signed_at = agentum_audit::normalize_cert_timestamp(Utc::now());
        for (key_id, public_key_pem, created_at_raw) in &active_rows {
            let created_at_norm = parse_pg_timestamp(created_at_raw)
                .map(agentum_audit::normalize_cert_timestamp)
                .unwrap_or_else(|| created_at_raw.clone());
            let cert_bytes = agentum_audit::canonical_anchor_cert_bytes(
                anchor_key_id,
                key_id,
                &tenant_id,
                public_key_pem,
                &created_at_norm,
                Some(&now_str),
                &cert_signed_at,
            );
            let (cert_anchor_key_id, anchor_signature) = state
                .audit_anchor_keyring
                .sign_cert(&cert_bytes)
                .ok_or_else(|| {
                    ApiError(AgentumError::Gateway(
                        "anchor cert re-sign failed: sign-eligible anchor vanished".to_string(),
                    ))
                })?;
            // cert_signed_at is TEXT (migration 218) — store verbatim.
            sqlx::query(
                "UPDATE audit_integrity_keys \
                 SET anchor_signature = $1, anchor_key_id = $2, cert_signed_at = $3 \
                 WHERE key_id = $4 AND tenant_id = $5",
            )
            .bind(&anchor_signature)
            .bind(&cert_anchor_key_id)
            .bind(&cert_signed_at)
            .bind(key_id)
            .bind(&tenant_id)
            .execute(&state.pool)
            .await
            .map_err(|e| {
                AgentumError::Gateway(format!("audit_integrity_keys rotate re-sign: {e}"))
            })?;
        }
    }

    // SEC-9: eager replacement mint. The signer's lazy mint-on-next-`sign()`
    // would leave a window with NO active key (until the next batch flush).
    // Synchronously force-mint the replacement so an active key always exists
    // immediately after rotation. `force_create_for_tenant` inserts a fresh
    // active row AND overwrites the signer's in-memory cache, so subsequent
    // signatures use the new key rather than the just-rotated one.
    let new_key_id = state
        .integrity_signer
        .force_create_for_tenant(&tenant_id)
        .await
        .map_err(ApiError)?;

    // No-key-to-rotate case (first-use tenant): `rotated_count == 0` means there
    // was no active key. Rather than return a confusing `rotated_count: 0`
    // "success", we still mint the first key above and say so clearly.
    let note = if rotated_count == 0 {
        "no active key to rotate; a new active key has been created"
    } else {
        "previous key rotated; a new active key has been created immediately"
    };

    Ok(Json(serde_json::json!({
        "rotated_count": rotated_count,
        "rotated_at": now.to_rfc3339(),
        "new_key_id": new_key_id,
        "note": note,
    })))
}

/// A NULL-cert `audit_integrity_keys` row that is a candidate for
/// `anchor-bless` (M1-B). One per uncertified verifying key in scope.
struct UncertifiedKeyRow {
    key_id: String,
    tenant_id: String,
    public_key_pem: String,
    created_at: String,
    rotated_at: Option<String>,
}

/// The ClickHouse cross-check (M1-B, adversarial amendment 4) verdict for one
/// uncertified verifying-key row.
///
/// A key is blessed ONLY if it actually SIGNED at least one integrity batch that
/// verifies against its `public_key_pem` — a heuristic (NOT a proof) that the
/// key was really used by the signer, not planted by a DBA who never signed with
/// it. Fail-closed: any doubt maps to `Refused`, never `Bless`.
#[derive(Debug, PartialEq, Eq)]
enum BlessDecision {
    /// ≥1 stored batch signed by this key verifies under its pubkey → bless.
    Bless,
    /// Zero verifying batches (never-used → likely DBA-planted) → REFUSE.
    RefusedNoVerifyingBatch,
}

/// Pure decision core for the M1-B cross-check, unit-testable without a DB.
///
/// Given a candidate row's `public_key_pem` and the set of `(canonical_row_bytes,
/// signature_hex)` pairs for every stored batch whose `signing_key_id` equals the
/// candidate's `key_id`, return [`BlessDecision::Bless`] iff at least ONE pair's
/// Ed25519 signature verifies under the row's pubkey.
///
/// Fail-closed on every branch: an unparseable pubkey, a malformed signature, or
/// zero verifying batches all yield [`BlessDecision::RefusedNoVerifyingBatch`].
///
/// HEURISTIC, NOT PROOF (documented residual): a DBA who also forged a matching
/// batch *before* the bless — i.e. minted their own key AND signed a batch with
/// it — still slips through. The cross-check raises the bar (a merely-planted,
/// never-used key is rejected) but does not close the "plant-and-sign" path; that
/// is the external-root-witness follow-up in the design roadmap.
fn decide_bless(public_key_pem: &str, candidate_batches: &[(Vec<u8>, String)]) -> BlessDecision {
    use ed25519_dalek::Verifier;
    let Ok(verifying_key) = parse_ed25519_public_key_pem(public_key_pem) else {
        return BlessDecision::RefusedNoVerifyingBatch;
    };
    for (canonical, signature_hex) in candidate_batches {
        let Ok(sig_bytes) = hex::decode(signature_hex) else {
            continue;
        };
        let Ok(signature) = Signature::try_from(sig_bytes.as_slice()) else {
            continue;
        };
        if verifying_key.verify(canonical, &signature).is_ok() {
            return BlessDecision::Bless;
        }
    }
    BlessDecision::RefusedNoVerifyingBatch
}

/// Load the `(canonical_row_bytes, signature_hex)` pairs for every stored
/// `audit_integrity` batch whose `signing_key_id` == `key_id` (tenant-scoped).
///
/// NB the batch integrity rows (merkle roots + Ed25519 batch signatures) live in
/// the Postgres `audit_integrity` table (migration 053) — the same rows the
/// verify sites read via [`IntegrityStore::fetch_range`]. (The spec's
/// "ClickHouse" wording refers to this integrity ledger; the audit *events*
/// themselves are in ClickHouse, but the batch signatures we cross-check are
/// Postgres.) Only batches with a non-NULL signature contribute.
async fn load_signed_batches_for_key(
    state: &Arc<AppState>,
    key_id: &str,
    tenant_id: &str,
) -> Result<Vec<(Vec<u8>, String)>, ApiError> {
    let rows = sqlx::query(
        "SELECT tenant_id, merkle_root, previous_root, event_count, \
                CAST(first_ts AS TEXT) AS first_ts, CAST(last_ts AS TEXT) AS last_ts, \
                event_ids, signature \
         FROM audit_integrity \
         WHERE signing_key_id = $1 AND tenant_id = $2 AND signature IS NOT NULL",
    )
    .bind(key_id)
    .bind(tenant_id)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| AgentumError::Gateway(format!("audit_integrity bless cross-check select: {e}")))?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let Some(signature_hex): Option<String> = row.try_get("signature").ok().flatten() else {
            continue;
        };
        let row_tenant: String = row.try_get("tenant_id").unwrap_or_default();
        let merkle_root: String = row.try_get("merkle_root").unwrap_or_default();
        let previous_root: Option<String> = row.try_get("previous_root").ok().flatten();
        // sqlx::Any decodes INTEGER as i32 on some backends, i64 on others.
        let event_count: i64 = match row.try_get::<i64, _>("event_count") {
            Ok(v) => v,
            Err(_) => row.try_get::<i32, _>("event_count").unwrap_or_default() as i64,
        };
        let (Some(first_ts), Some(last_ts)) = (
            row.try_get::<String, _>("first_ts")
                .ok()
                .and_then(|s| parse_pg_timestamp(&s)),
            row.try_get::<String, _>("last_ts")
                .ok()
                .and_then(|s| parse_pg_timestamp(&s)),
        ) else {
            // A batch we cannot reconstruct cannot contribute a verifying pair;
            // skip it (fail-closed — it simply does not count toward blessing).
            continue;
        };
        let event_ids_json: String = row.try_get("event_ids").unwrap_or_default();
        let event_ids: Vec<Uuid> = serde_json::from_str::<Vec<String>>(&event_ids_json)
            .unwrap_or_default()
            .iter()
            .filter_map(|s| Uuid::parse_str(s).ok())
            .collect();

        // Reconstruct the SAME canonical bytes the signer signed (identical to
        // the base-chain verify site).
        let canonical = agentum_audit::canonical_row_bytes(
            &row_tenant,
            &merkle_root,
            previous_root.as_deref(),
            event_count,
            first_ts,
            last_ts,
            &event_ids,
        );
        out.push((canonical, signature_hex));
    }
    Ok(out)
}

/// `POST /api/v1/audit/integrity/anchor-bless/:tenant_id` (and `.../all`).
///
/// M1-B one-time bootstrap. Anchor-certifies EXISTING NULL-cert
/// `audit_integrity_keys` rows so an anchored deploy does not fail-close every
/// historical batch (adversarial amendment 1) — but ONLY after the ClickHouse /
/// integrity-ledger cross-check (amendment 4): a row is blessed ONLY if ≥1 stored
/// batch it signed verifies against its `public_key_pem`. Rows with ZERO
/// verifying batches are REFUSED (never-used → likely DBA-planted) and reported
/// suspicious.
///
/// Guarded like the sibling `rotate_integrity_key`: the router attaches
/// `require_action(TenantAuditWrite)`; the handler keeps a belt-and-suspenders
/// `require_role(Admin)`.
///
/// HARD invariants:
/// * NO auto-bless at boot — this explicit operator command is the ONLY path.
/// * Fail-closed: no sign-eligible anchor configured → clean error (cannot bless
///   without an anchor). Any doubt on a row (no verifying batch) → REFUSE.
/// * `dry_run` changes NOTHING (reports would-bless vs would-refuse only).
/// * Idempotent — re-running only touches still-NULL-cert rows.
pub async fn anchor_bless_keys(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(scope): Path<String>,
    Query(q): Query<AnchorBlessQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Belt-and-suspenders: the route_layer already gated TenantAuditWrite.
    require_role(&op, OperatorRole::Admin)?;

    // No sign-eligible anchor → cannot bless. Clean, explicit error (fail-closed).
    let Some((anchor_key_id, _)) = state.audit_anchor_keyring.sign_eligible_key() else {
        return Err(ApiError(AgentumError::Config(
            "no sign-eligible audit anchor configured; set AGENTUM_AUDIT_ANCHOR_KEY \
             (or AGENTUM_AUDIT_ANCHOR_VAULT_REF) before running anchor-bless"
                .to_string(),
        )));
    };
    let anchor_key_id = anchor_key_id.to_string();
    let dry_run = q.dry_run.unwrap_or(false);

    // Scope: `:tenant_id` == the literal `all` blesses every tenant's uncertified
    // rows (cross-tenant); an operator without cross-tenant reach is rejected. A
    // concrete tenant blesses only that tenant, and a scoped operator may not
    // reach past its own tenant.
    let all_scope = scope == "all";
    if all_scope {
        if !op.can_read_all_tenants() {
            return Err(ApiError(AgentumError::Unauthorized {
                reason: "anchor-bless --all requires a platform operator",
            }));
        }
    } else if scope != op.tenant_id && !op.can_read_all_tenants() {
        return Err(ApiError(AgentumError::Unauthorized {
            reason: "cannot anchor-bless another tenant",
        }));
    }

    // Load the uncertified (NULL anchor_signature) rows in scope. `created_at`
    // and `rotated_at` are TIMESTAMPTZ → CAST to TEXT for the AnyPool.
    let rows = {
        let base = "SELECT key_id, tenant_id, public_key_pem, \
                CAST(created_at AS TEXT) AS created_at, \
                CAST(rotated_at AS TEXT) AS rotated_at \
             FROM audit_integrity_keys WHERE anchor_signature IS NULL";
        if all_scope {
            sqlx::query(base).fetch_all(&state.pool).await
        } else {
            sqlx::query(&format!("{base} AND tenant_id = $1"))
                .bind(&scope)
                .fetch_all(&state.pool)
                .await
        }
        .map_err(|e| AgentumError::Gateway(format!("audit_integrity_keys bless select: {e}")))?
    };

    let candidates: Vec<UncertifiedKeyRow> = rows
        .into_iter()
        .map(|r| UncertifiedKeyRow {
            key_id: r.try_get("key_id").unwrap_or_default(),
            tenant_id: r.try_get("tenant_id").unwrap_or_default(),
            public_key_pem: r.try_get("public_key_pem").unwrap_or_default(),
            created_at: r.try_get("created_at").unwrap_or_default(),
            rotated_at: r.try_get("rotated_at").ok().flatten(),
        })
        .collect();

    let mut blessed: Vec<serde_json::Value> = Vec::new();
    let mut refused: Vec<serde_json::Value> = Vec::new();

    for row in &candidates {
        // Cross-check: does this key actually verify ≥1 stored batch it signed?
        let signed_batches =
            load_signed_batches_for_key(&state, &row.key_id, &row.tenant_id).await?;
        let batch_total = signed_batches.len();
        match decide_bless(&row.public_key_pem, &signed_batches) {
            BlessDecision::RefusedNoVerifyingBatch => {
                refused.push(serde_json::json!({
                    "key_id": row.key_id,
                    "tenant_id": row.tenant_id,
                    "reason": "no_verifying_batch",
                    "batches_examined": batch_total,
                }));
            }
            BlessDecision::Bless => {
                if dry_run {
                    blessed.push(serde_json::json!({
                        "key_id": row.key_id,
                        "tenant_id": row.tenant_id,
                        "dry_run": true,
                    }));
                    continue;
                }
                // Anchor-sign the cert over the row's CURRENT values. Reconstruct
                // the same normalised timestamps the verify site recomputes.
                let created_at_norm = parse_pg_timestamp(&row.created_at)
                    .map(agentum_audit::normalize_cert_timestamp)
                    .unwrap_or_else(|| row.created_at.clone());
                let rotated_at_norm: Option<String> = match row.rotated_at.as_deref() {
                    Some(raw) if !raw.trim().is_empty() => {
                        parse_pg_timestamp(raw).map(agentum_audit::normalize_cert_timestamp)
                    }
                    _ => None,
                };
                let cert_signed_at = agentum_audit::normalize_cert_timestamp(Utc::now());
                let cert_bytes = agentum_audit::canonical_anchor_cert_bytes(
                    &anchor_key_id,
                    &row.key_id,
                    &row.tenant_id,
                    &row.public_key_pem,
                    &created_at_norm,
                    rotated_at_norm.as_deref(),
                    &cert_signed_at,
                );
                let (cert_anchor_key_id, anchor_signature) = state
                    .audit_anchor_keyring
                    .sign_cert(&cert_bytes)
                    .ok_or_else(|| {
                        ApiError(AgentumError::Gateway(
                            "anchor cert sign failed: sign-eligible anchor vanished".to_string(),
                        ))
                    })?;
                // Idempotency + concurrency guard: only touch rows still NULL.
                sqlx::query(
                    "UPDATE audit_integrity_keys \
                     SET anchor_signature = $1, anchor_key_id = $2, cert_signed_at = $3 \
                     WHERE key_id = $4 AND tenant_id = $5 AND anchor_signature IS NULL",
                )
                .bind(&anchor_signature)
                .bind(&cert_anchor_key_id)
                .bind(&cert_signed_at)
                .bind(&row.key_id)
                .bind(&row.tenant_id)
                .execute(&state.pool)
                .await
                .map_err(|e| {
                    AgentumError::Gateway(format!("audit_integrity_keys bless update: {e}"))
                })?;
                blessed.push(serde_json::json!({
                    "key_id": row.key_id,
                    "tenant_id": row.tenant_id,
                    "batches_verified": batch_total,
                }));
            }
        }
    }

    // Emit an audit event recording the bless (count blessed, count
    // refused-suspicious, operator, anchor_key_id). Skipped on dry-run — nothing
    // changed.
    if !dry_run {
        use agentum_core::models::audit::{EventClassification, Severity};
        let detail = serde_json::json!({
            "scope": scope,
            "anchor_key_id": anchor_key_id,
            "blessed_count": blessed.len(),
            "refused_suspicious_count": refused.len(),
            "candidates_examined": candidates.len(),
            "operator": op.email,
        });
        state
            .recorder
            .emit(AuditEvent {
                event_id: uuid::Uuid::new_v4(),
                event_type: AuditEventType::AuditLoggingConfigChanged,
                ts: Utc::now(),
                tenant_id: op.tenant_id.clone(),
                agent_id: String::new(),
                session_id: String::new(),
                actor: op.actor(),
                tool: "/api/v1/audit/integrity/anchor-bless".to_string(),
                resource: format!("audit://{scope}"),
                outcome: "anchor_bless".to_string(),
                rule_id: None,
                risk_score: 0.7,
                detail,
                user_id: Some(op.email.clone()),
                user_email: Some(op.email.clone()),
                resource_id: Some(scope.clone()),
                severity: Some(Severity::Critical),
                classification: Some(EventClassification::Security),
                ..AuditEvent::default()
            })
            .await;
    }

    Ok(Json(serde_json::json!({
        "scope": scope,
        "dry_run": dry_run,
        "anchor_key_id": anchor_key_id,
        "candidates_examined": candidates.len(),
        "blessed_count": blessed.len(),
        "refused_suspicious_count": refused.len(),
        "blessed": blessed,
        "refused_suspicious": refused,
    })))
}

/// Query params for [`anchor_bless_keys`].
#[derive(Debug, Deserialize)]
pub struct AnchorBlessQuery {
    /// When true, report what WOULD be blessed vs refused and change NOTHING.
    pub dry_run: Option<bool>,
}

/// US-4 (R4c) — normalize a `canonical_user_id` for backfill grouping. Reuses
/// the SAME normalization US-3a applies at ingest
/// (`audit_ingest::normalize_identity_key`: trim + lowercase-if-email) so two
/// rows that only differ by case/whitespace on an email collapse to one group.
/// Returns `None` for an all-whitespace / empty value (never merged). Delegates
/// to the ingest helper — do NOT fork the normalization.
fn normalize_canonical_for_backfill(raw: &str) -> Option<String> {
    crate::routes::audit_ingest::normalize_identity_key(raw)
}

/// US-4 (R4c) — one `agent_users` row loaded for the backfill sweep. Ids are
/// the stored canonical STRINGS + the deterministic uuid5 PK; the backfill
/// groups by the NORMALIZED canonical string (the only data-available key —
/// the original wire dimensions are not stored).
#[derive(Debug, Clone)]
struct BackfillUserRow {
    agent_user_id: String,
    tenant_id: String,
    agent_id: String,
    canonical_user_id: String,
    first_seen_at: String,
    total_sessions: i64,
    total_requests: i64,
    total_tool_calls: i64,
}

/// Query params for [`canonicalize_users`].
#[derive(Debug, Deserialize)]
pub struct CanonicalizeUsersQuery {
    /// Restrict the sweep to one agent (within the resolved tenant scope).
    pub agent_id: Option<String>,
    /// When true, report what WOULD be merged and change NOTHING (the default
    /// when omitted — the CLI sends `dry_run=true` unless `--apply` is passed).
    pub dry_run: Option<bool>,
}

/// `POST /api/v1/audit/canonicalize-users/:tenant_id` (and `.../all`).
///
/// US-4 (R4c) — opt-in backfill that COLLAPSES EXISTING duplicate `agent_users`
/// rows into a single canonical user. Forward-only ingest canonicalization
/// (US-3a) only fixes NEW traffic; this command cleans up the rows that landed
/// before the identity key was declared (e.g. r4's 48 one-per-id rows).
///
/// Guarded exactly like the sibling `anchor_bless_keys`: the router attaches
/// `require_action(TenantAuditWrite)`; the handler keeps a belt-and-suspenders
/// `require_role(Admin)`. `:tenant_id == "all"` sweeps every tenant
/// (platform-operator only); a concrete tenant sweeps only that tenant and a
/// scoped operator may not reach past its own tenant.
///
/// Grouping (deterministic-only, D7): per `(tenant, agent)`, load the
/// `agent_users` rows and group by the NORMALIZED `canonical_user_id` (reusing
/// US-3a's `normalize_identity_key`). The original wire dimensions are NOT
/// stored, so the normalized canonical string is the only data-available
/// deterministic key. Rows whose normalized key collides = the same human.
///
/// For each group with >1 row: the SURVIVOR is the earliest `first_seen_at`
/// (id tie-break for determinism). Each subsumed row gets an
/// `agent_user_aliases` edge (`alias_user_id = subsumed.canonical_user_id →
/// canonical_user_id = survivor.canonical_user_id`) so US-3a's read-time
/// resolution maps the subsumed uuid5 to the survivor's uuid5 WITHOUT rewriting
/// immutable ClickHouse rows; the survivor's `merged_from` JSONB gets the
/// subsumed ids + reason + ts; and the activity counters are SUMMED into the
/// survivor.
///
/// HARD invariants:
/// * Anonymous rows (`is_anonymous = true`) are NEVER merged (D7 — anonymity
///   one-directional). They are skipped before grouping.
/// * `dry_run` (the default) reports would-merge groups and changes NOTHING.
/// * Deterministic normalization-based grouping ONLY — no probabilistic /
///   IP / device merge.
/// * Idempotent: a re-run only merges rows still distinct (already-aliased
///   subsumed rows resolve to the survivor's group and re-emit the same edge
///   via `ON CONFLICT DO NOTHING` / `merged_from` fill-once).
pub async fn canonicalize_users(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(scope): Path<String>,
    Query(q): Query<CanonicalizeUsersQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Belt-and-suspenders: the route_layer already gated TenantAuditWrite.
    require_role(&op, OperatorRole::Admin)?;

    // Default to dry-run when the flag is omitted — the CLI is dry-run-first.
    let dry_run = q.dry_run.unwrap_or(true);
    let agent_filter = q.agent_id.filter(|a| !a.is_empty());

    // Scope: `all` = cross-tenant sweep (platform-operator only); a concrete
    // tenant sweeps only that tenant and a scoped operator may not reach past
    // its own tenant. Mirrors `anchor_bless_keys`.
    let all_scope = scope == "all";
    if all_scope {
        if !op.can_read_all_tenants() {
            return Err(ApiError(AgentumError::Unauthorized {
                reason: "canonicalize-users --all requires a platform operator",
            }));
        }
    } else if scope != op.tenant_id && !op.can_read_all_tenants() {
        return Err(ApiError(AgentumError::Unauthorized {
            reason: "cannot canonicalize-users for another tenant",
        }));
    }

    // Load the non-anonymous rows in scope. Anonymous rows are NEVER merged
    // (D7), so they are excluded at the source via `WHERE is_anonymous = FALSE`.
    // The BOOL column is deliberately NOT SELECTed — `sqlx::AnyPool` cannot
    // decode a Postgres BOOL (CLAUDE.md cardinal). `first_seen_at` is
    // TIMESTAMPTZ → CAST to TEXT for the AnyPool; counters are decoded as i64.
    let mut sql = String::from(
        "SELECT CAST(agent_user_id AS TEXT) AS agent_user_id, tenant_id, agent_id, \
                canonical_user_id, \
                CAST(first_seen_at AS TEXT) AS first_seen_at, \
                CAST(total_sessions AS BIGINT) AS total_sessions, \
                CAST(total_requests AS BIGINT) AS total_requests, \
                CAST(total_tool_calls AS BIGINT) AS total_tool_calls \
         FROM agent_users WHERE is_anonymous = FALSE",
    );
    if !all_scope {
        sql.push_str(" AND tenant_id = $1");
    }
    let rows = {
        let mut query = sqlx::query(&sql);
        if !all_scope {
            query = query.bind(&scope);
        }
        query
            .fetch_all(&state.pool)
            .await
            .map_err(|e| AgentumError::Gateway(format!("agent_users backfill select: {e}")))?
    };

    let mut users: Vec<BackfillUserRow> = rows
        .into_iter()
        .map(|r| BackfillUserRow {
            agent_user_id: r.try_get("agent_user_id").unwrap_or_default(),
            tenant_id: r.try_get("tenant_id").unwrap_or_default(),
            agent_id: r.try_get("agent_id").unwrap_or_default(),
            canonical_user_id: r.try_get("canonical_user_id").unwrap_or_default(),
            first_seen_at: r.try_get("first_seen_at").unwrap_or_default(),
            total_sessions: r.try_get::<i64, _>("total_sessions").unwrap_or(0),
            total_requests: r.try_get::<i64, _>("total_requests").unwrap_or(0),
            total_tool_calls: r.try_get::<i64, _>("total_tool_calls").unwrap_or(0),
        })
        // Honour the optional agent filter. Anonymity is enforced by the
        // `WHERE is_anonymous = FALSE` clause (the BOOL column is NOT SELECTed —
        // `sqlx::AnyPool` cannot decode a Postgres BOOL; see CLAUDE.md).
        .filter(|u| {
            agent_filter
                .as_deref()
                .map(|a| a == u.agent_id)
                .unwrap_or(true)
        })
        .collect();

    // Group by (tenant, agent, normalized-canonical). A stable sort by
    // first_seen_at then agent_user_id makes the earliest-survivor pick
    // deterministic even when timestamps tie.
    users.sort_by(|a, b| {
        a.first_seen_at
            .cmp(&b.first_seen_at)
            .then_with(|| a.agent_user_id.cmp(&b.agent_user_id))
    });

    let mut groups: std::collections::BTreeMap<(String, String, String), Vec<BackfillUserRow>> =
        std::collections::BTreeMap::new();
    for u in users {
        let Some(norm) = normalize_canonical_for_backfill(&u.canonical_user_id) else {
            // Empty / whitespace canonical string — cannot form an identity key.
            continue;
        };
        groups
            .entry((u.tenant_id.clone(), u.agent_id.clone(), norm))
            .or_default()
            .push(u);
    }

    let mut merged_groups: Vec<serde_json::Value> = Vec::new();
    let mut total_aliased: usize = 0;

    for ((tenant_id, agent_id, norm_key), members) in &groups {
        if members.len() < 2 {
            continue; // Distinct users are never merged.
        }
        // Earliest first_seen_at (already sorted) → the survivor.
        let survivor = &members[0];
        let subsumed: Vec<&BackfillUserRow> = members.iter().skip(1).collect();

        let subsumed_ids: Vec<String> = subsumed
            .iter()
            .map(|s| s.canonical_user_id.clone())
            .collect();

        if dry_run {
            // Dry-run reports the full group (all still-distinct rows would be
            // aliased) and changes NOTHING.
            total_aliased += subsumed.len();
            merged_groups.push(serde_json::json!({
                "tenant_id": tenant_id,
                "agent_id": agent_id,
                "normalized_key": norm_key,
                "survivor_user_id": survivor.agent_user_id,
                "survivor_canonical_user_id": survivor.canonical_user_id,
                "subsumed_count": subsumed.len(),
                "subsumed_canonical_user_ids": subsumed_ids,
                "dry_run": true,
            }));
            continue;
        }

        // Write each alias edge (subsumed canonical → survivor canonical) so
        // US-3a's read-time resolution maps the subsumed uuid5 to the survivor's
        // uuid5. Idempotent via ON CONFLICT DO NOTHING: a row already aliased by
        // a prior run inserts ZERO rows. Only the NEWLY-aliased rows contribute
        // to the counter roll-up, so a re-run never double-counts (D: idempotent).
        let now = Utc::now().to_rfc3339();
        let mut newly_aliased: Vec<&&BackfillUserRow> = Vec::new();
        for s in &subsumed {
            let alias_id = uuid::Uuid::new_v5(
                &uuid::Uuid::NAMESPACE_OID,
                format!("backfill:{tenant_id}:{agent_id}:{}", s.canonical_user_id).as_bytes(),
            )
            .to_string();
            let inserted = sqlx::query(
                "INSERT INTO agent_user_aliases \
                     (alias_id, tenant_id, agent_id, alias_user_id, canonical_user_id, first_seen_at, source) \
                 VALUES ($1, $2, $3, $4, $5, $6, 'backfill') \
                 ON CONFLICT (tenant_id, agent_id, alias_user_id) DO NOTHING",
            )
            .bind(&alias_id)
            .bind(tenant_id)
            .bind(agent_id)
            .bind(&s.canonical_user_id)
            .bind(&survivor.canonical_user_id)
            .bind(&now)
            .execute(&state.pool)
            .await
            .map_err(|e| AgentumError::Gateway(format!("agent_user_aliases backfill insert: {e}")))?;
            if inserted.rows_affected() > 0 {
                newly_aliased.push(s);
            }
        }

        // Nothing new to merge in this group (a fully re-run group) → skip the
        // roll-up + report entirely so the run is a true no-op for it.
        if newly_aliased.is_empty() {
            continue;
        }

        let newly_ids: Vec<String> = newly_aliased
            .iter()
            .map(|s| s.canonical_user_id.clone())
            .collect();
        total_aliased += newly_aliased.len();
        merged_groups.push(serde_json::json!({
            "tenant_id": tenant_id,
            "agent_id": agent_id,
            "normalized_key": norm_key,
            "survivor_user_id": survivor.agent_user_id,
            "survivor_canonical_user_id": survivor.canonical_user_id,
            "subsumed_count": newly_aliased.len(),
            "subsumed_canonical_user_ids": newly_ids,
        }));

        // Sum ONLY the newly-aliased subsumed counters into the survivor.
        let add_sessions: i64 = newly_aliased.iter().map(|s| s.total_sessions).sum();
        let add_requests: i64 = newly_aliased.iter().map(|s| s.total_requests).sum();
        let add_tool_calls: i64 = newly_aliased.iter().map(|s| s.total_tool_calls).sum();
        sqlx::query(
            "UPDATE agent_users \
             SET total_sessions = total_sessions + $1, \
                 total_requests = total_requests + $2, \
                 total_tool_calls = total_tool_calls + $3 \
             WHERE agent_user_id = CAST($4 AS UUID)",
        )
        .bind(add_sessions)
        .bind(add_requests)
        .bind(add_tool_calls)
        .bind(&survivor.agent_user_id)
        .execute(&state.pool)
        .await
        .map_err(|e| AgentumError::Gateway(format!("agent_users counter roll-up: {e}")))?;

        // Append the subsumed provenance to the survivor's `merged_from` JSONB
        // (fill-once via the COALESCE-guarded UPDATE, matching US-3a's ingest
        // stitch so a re-run never clobbers a recorded blob).
        let merged_from = serde_json::json!({
            "subsumed": newly_ids,
            "reason": "canonicalize_backfill",
            "ts": now,
        })
        .to_string();
        sqlx::query(
            "UPDATE agent_users \
             SET merged_from = $1 \
             WHERE agent_user_id = CAST($2 AS UUID) AND merged_from IS NULL",
        )
        .bind(&merged_from)
        .bind(&survivor.agent_user_id)
        .execute(&state.pool)
        .await
        .map_err(|e| AgentumError::Gateway(format!("agent_users merged_from fill: {e}")))?;
    }

    // Emit an audit event recording the backfill. Skipped on dry-run — nothing
    // changed.
    if !dry_run {
        use agentum_core::models::audit::{EventClassification, Severity};
        let detail = serde_json::json!({
            "scope": scope,
            "agent_id": agent_filter,
            "merged_group_count": merged_groups.len(),
            "aliased_user_count": total_aliased,
            "operator": op.email,
        });
        state
            .recorder
            .emit(AuditEvent {
                event_id: uuid::Uuid::new_v4(),
                event_type: AuditEventType::AuditLoggingConfigChanged,
                ts: Utc::now(),
                tenant_id: op.tenant_id.clone(),
                agent_id: agent_filter.clone().unwrap_or_default(),
                session_id: String::new(),
                actor: op.actor(),
                tool: "/api/v1/audit/canonicalize-users".to_string(),
                resource: format!("audit://{scope}"),
                outcome: "canonicalize_users".to_string(),
                rule_id: None,
                risk_score: 0.5,
                detail,
                user_id: Some(op.email.clone()),
                user_email: Some(op.email.clone()),
                resource_id: Some(scope.clone()),
                severity: Some(Severity::Info),
                classification: Some(EventClassification::Security),
                ..AuditEvent::default()
            })
            .await;
    }

    Ok(Json(serde_json::json!({
        "scope": scope,
        "dry_run": dry_run,
        "agent_id": agent_filter,
        "merged_group_count": merged_groups.len(),
        "aliased_user_count": total_aliased,
        "merged_groups": merged_groups,
    })))
}

/// US-4 (R4c) — test-only bridge to US-3a's private read-time alias resolution
/// (`users::resolve_canonical_agent_user_id`), so the backfill tests can assert
/// that a subsumed row's uuid5 resolves to the survivor's uuid5 after a merge.
#[cfg(test)]
pub(crate) async fn resolve_canonical_agent_user_id_for_test(
    state: &AppState,
    tenant_id: &str,
    incoming: &uuid::Uuid,
) -> uuid::Uuid {
    crate::routes::users::resolve_canonical_agent_user_id(state, tenant_id, incoming).await
}

/// Server-Sent Events stream of audit events.
/// Filter params: `event_type=X,Y,Z`, `agent_id`, `min_risk_score`.
/// Viewer-role gate. 30-minute connection timeout. The `Last-Event-ID` header
/// drives replay-from-sequence (currently uses `event_id` UUID; will upgrade
/// to `sequence_no`). Each event: `event: audit\ndata: {...}\n\n`.
/// The stream subscribes to the flight recorder's broadcast channel; lagged
/// receivers skip missed events (bounded channel, drop-oldest under back-pressure).
#[derive(Debug, Deserialize)]
pub struct StreamQuery {
    pub event_type: Option<String>, // comma-separated list
    pub agent_id: Option<String>,
    pub min_risk_score: Option<f32>,
}

/// SSE scope discriminator.
///
/// The broadcast channel (`state.recorder.subscribe()`) is process-wide
/// and shared across every subscriber. Forking into N
/// per-project channels would force the producer to know every
/// subscriber's scope at emit-time. Instead we filter at stream-out
/// using a snapshot of the operator's scope captured at subscription
/// time. `StreamScope` is that snapshot.
#[derive(Clone)]
enum StreamScope {
    /// Project-scoped subscriber: emit only events whose `project_id`
    /// matches this string. Strict semantics — NULL-project rows are
    /// dropped (matches `apply_scope_filter` policy).
    Project(String),
    /// Workspace-aggregate subscriber: emit only events whose
    /// `project_id` is in this set. Same NULL-project semantics.
    Workspace(HashSet<String>),
}

/// Common SSE event filter used by the
/// project-scoped and workspace-aggregate audit_stream variants.
///
/// Hot path: O(1) string compare (Project) or O(1) HashSet lookup
/// (Workspace), plus the existing tenant / event_type / agent_id /
/// risk_score filters. Returns the serialised `Event` for emit, or
/// `None` to drop the event.
fn audit_stream_event_filter(
    event: &AuditEvent,
    tenant_id: &str,
    scope: &StreamScope,
    event_type_filter: &Option<Vec<AuditEventType>>,
    agent_id_filter: &Option<String>,
    min_risk_score: Option<f32>,
) -> Option<Event> {
    // Tenant-scoped access: only emit events matching operator's tenant.
    if event.tenant_id != tenant_id {
        return None;
    }

    // Scope filter. Strict semantics
    // (matches `apply_scope_filter`): a project-scoped
    // subscriber NEVER sees NULL-project rows; a workspace-aggregate
    // subscriber sees only events whose project_id is in its snapshot.
    match scope {
        StreamScope::Project(p) => match &event.project_id {
            Some(row_p) if row_p == p => {}
            _ => return None,
        },
        StreamScope::Workspace(allowed) => match &event.project_id {
            Some(row_p) if allowed.contains(row_p) => {}
            _ => return None,
        },
    }

    // Suppress meta-events from the live stream:
    // - AuditAccessed: viewing the audit page → feedback loop
    // - PromptNearDuplicate: background dedup worker noise
    if matches!(
        event.event_type,
        AuditEventType::AuditAccessed | AuditEventType::PromptNearDuplicate
    ) {
        return None;
    }

    // Apply filters.
    if let Some(ref types) = event_type_filter {
        if !types.contains(&event.event_type) {
            return None;
        }
    }
    if let Some(ref agent) = agent_id_filter {
        if event.agent_id != *agent {
            return None;
        }
    }
    if let Some(min_risk) = min_risk_score {
        if event.risk_score < min_risk {
            return None;
        }
    }

    // Serialize event as JSON data payload.
    // Use `event_id` as SSE `id` field (will upgrade to `sequence_no`).
    match serde_json::to_string(event) {
        Ok(json) => Some(
            Event::default()
                .event("audit")
                .id(event.event_id.to_string())
                .data(json),
        ),
        Err(e) => {
            tracing::warn!(event_id = %event.event_id, "SSE serialization failed: {}", e);
            None
        }
    }
}

/// Assemble the SSE stream and keep-alive
/// shape from a captured `StreamScope` snapshot + the existing filter
/// params. Shared between `audit_stream_project` and
/// `audit_stream_workspace`.
fn build_audit_sse_stream(
    state: &Arc<AppState>,
    tenant_id: String,
    scope: StreamScope,
    q: StreamQuery,
) -> Sse<impl Stream<Item = Result<Event, std::convert::Infallible>>> {
    // Parse event_type filter (comma-separated list → Vec).
    let event_type_filter: Option<Vec<AuditEventType>> = q.event_type.as_ref().map(|s| {
        s.split(',')
            .filter_map(|t| t.trim().parse::<AuditEventType>().ok())
            .collect()
    });
    let agent_id_filter = q.agent_id.clone();
    let min_risk_score = q.min_risk_score;

    // Subscribe to the flight recorder's broadcast channel (shared).
    let rx = state.recorder.subscribe();
    let broadcast_stream = BroadcastStream::new(rx);

    // Construct the SSE stream with filtering and 30-minute timeout.
    use futures::stream::StreamExt as _;
    let stream = tokio_stream::StreamExt::timeout(broadcast_stream, Duration::from_secs(1800))
        .filter_map(move |result| {
            let tenant_id = tenant_id.clone();
            let scope = scope.clone();
            let agent_id_filter = agent_id_filter.clone();
            let event_type_filter = event_type_filter.clone();

            async move {
                match result {
                    Ok(Ok(event)) => audit_stream_event_filter(
                        &event,
                        &tenant_id,
                        &scope,
                        &event_type_filter,
                        &agent_id_filter,
                        min_risk_score,
                    )
                    .map(Ok),
                    Ok(Err(tokio_stream::wrappers::errors::BroadcastStreamRecvError::Lagged(n))) => {
                        // Receiver is too slow; broadcast channel dropped `n` events.
                        // This is expected under back-pressure — skip and continue.
                        tracing::debug!(tenant_id = %tenant_id, lagged = n, "SSE receiver lagged, skipping events");
                        metrics::counter!("agentum_audit_sse_lagged_total", "tenant_id" => tenant_id.clone()).increment(n);
                        None
                    }
                    Err(_) => {
                        // 30-minute timeout elapsed — close stream; client must reconnect.
                        tracing::debug!(tenant_id = %tenant_id, "SSE 30-min timeout, closing stream");
                        None
                    }
                }
            }
        });

    Sse::new(stream).keep_alive(
        axum::response::sse::KeepAlive::new()
            .interval(Duration::from_secs(30))
            .text("ping"),
    )
}

/// `GET /api/v1/workspaces/{ws}/projects/{p}/audit/stream`
///
/// Project-scoped SSE audit tail. The path's
/// `project_id` is captured at subscribe time and frozen into the
/// filter snapshot; the broadcast channel itself stays process-wide.
pub async fn audit_stream_project(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((_workspace_id, project_id)): Path<(Uuid, Uuid)>,
    Query(q): Query<StreamQuery>,
) -> Result<Sse<impl Stream<Item = Result<Event, std::convert::Infallible>>>, ApiError> {
    // Router-attached `require_action(ProjectAuditRead)` already gated.
    reject_scoped_key(&op)?;
    let scope = StreamScope::Project(project_id.to_string());
    Ok(build_audit_sse_stream(
        &state,
        op.tenant_id.clone(),
        scope,
        q,
    ))
}

/// `GET /api/v1/workspaces/{ws}/audit/stream`
///
/// Workspace-aggregate SSE audit tail.
/// Snapshots the workspace's project list at subscribe time and
/// intersects with the operator's `allowed_project_ids_for_audit` set
/// (same pattern as `timeline_audit`). The snapshot is frozen for the
/// life of the SSE connection; a project added to the workspace mid-
/// stream does NOT appear in this subscriber's tail until reconnect.
pub async fn audit_stream_workspace(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(workspace_id): Path<Uuid>,
    Query(q): Query<StreamQuery>,
) -> Result<Sse<impl Stream<Item = Result<Event, std::convert::Infallible>>>, ApiError> {
    // Router-attached `require_action(WorkspaceAuditRead)` already gated.
    reject_scoped_key(&op)?;
    let ws_projects = workspace_project_ids(&state.pool, &workspace_id)
        .await
        .map_err(ApiError)?;
    let operator_allowed =
        crate::middleware::scope_access::allowed_project_ids_for_audit_for_op(&state, &op)
            .await
            .map_err(ApiError)?;
    let allowed: HashSet<String> = match operator_allowed {
        None => ws_projects.into_iter().collect(),
        Some(set) => ws_projects
            .into_iter()
            .filter(|p| set.contains(p))
            .collect(),
    };
    let scope = StreamScope::Workspace(allowed);
    Ok(build_audit_sse_stream(
        &state,
        op.tenant_id.clone(),
        scope,
        q,
    ))
}

/// `GET /api/v1/metrics/audit-critical-dropped`.
///
/// Returns the current value of the `agentum_audit_critical_dropped_total`
/// counter. This metric tracks compliance-critical events (PolicyDeny,
/// ApprovalGranted, etc.) that were dropped due to slow subscribers on the
/// lossless MPSC path.
///
/// Response: JSON object with `total_dropped` (u64) and `last_hour_dropped` (u64).
/// The `last_hour_dropped` field is computed by parsing the Prometheus text
/// format and subtracting the value from 60 minutes ago (tracked in-memory).
///
/// This endpoint is intended for dashboard polling (30-second interval) to
/// render the critical-drop banner.
pub async fn get_audit_critical_dropped(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;

    // Parse Prometheus text format to extract agentum_audit_critical_dropped_total.
    let prometheus_text = state.prometheus.render();
    let mut total_dropped: u64 = 0;

    for line in prometheus_text.lines() {
        if line.starts_with("agentum_audit_critical_dropped_total ") {
            if let Some(value_str) = line.split_whitespace().nth(1) {
                total_dropped = value_str.parse().unwrap_or(0);
            }
            break;
        }
    }

    // For last_hour_dropped, we'd need to track historical values in AppState.
    // Since the primary use case is "counter still rising" (any non-zero
    // indicates active problem), we'll return total_dropped only. Frontend
    // can track delta client-side.
    Ok(Json(serde_json::json!({
        "total_dropped": total_dropped,
        // Frontend will compute delta by comparing consecutive poll results.
        "timestamp": Utc::now().to_rfc3339(),
    })))
}

/// `GET /api/v1/audit/integrity/anchors`.
///
/// Returns anchor receipts (Rekor log_index + UUID, or S3 version_id) for the
/// tenant's integrity batches. Auditors use this endpoint to cross-check the
/// local integrity chain against external witnesses (Rekor public API or S3
/// Object Lock bucket). Query params:
/// - `from` (RFC3339, required): start of time range
/// - `to` (RFC3339, required): end of time range
/// - `batch_id` (optional): filter to a specific batch
///
/// Response: JSON array of anchor receipts, ordered by `anchored_at ASC`.
pub async fn get_integrity_anchors(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Result<axum::Json<Vec<serde_json::Value>>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;

    let tenant_id = &op.tenant_id;
    let from_str = params
        .get("from")
        .ok_or_else(|| ApiError(AgentumError::Config("missing required param: from".into())))?;
    let to_str = params
        .get("to")
        .ok_or_else(|| ApiError(AgentumError::Config("missing required param: to".into())))?;

    let from = DateTime::parse_from_rfc3339(from_str)
        .map_err(|_| {
            ApiError(AgentumError::Config(
                "invalid from timestamp (not RFC3339)".into(),
            ))
        })?
        .with_timezone(&Utc);
    let to = DateTime::parse_from_rfc3339(to_str)
        .map_err(|_| {
            ApiError(AgentumError::Config(
                "invalid to timestamp (not RFC3339)".into(),
            ))
        })?
        .with_timezone(&Utc);

    let batch_id_filter = params.get("batch_id").and_then(|s| s.parse::<i64>().ok());

    // Query anchor receipts for this tenant in the given time range.
    // If batch_id is specified, filter to that batch.
    let query_sql = if batch_id_filter.is_some() {
        "SELECT anchor_id, batch_id, anchor_backend, rekor_uuid, rekor_log_index, rekor_entry_url, \
                s3_bucket, s3_key, s3_version_id, CAST(anchored_at AS TEXT) AS anchored_at \
         FROM audit_integrity_anchors \
         WHERE tenant_id = $1 AND batch_id = $2 \
         ORDER BY anchored_at ASC"
    } else {
        "SELECT anchor_id, batch_id, anchor_backend, rekor_uuid, rekor_log_index, rekor_entry_url, \
                s3_bucket, s3_key, s3_version_id, CAST(anchored_at AS TEXT) AS anchored_at \
         FROM audit_integrity_anchors \
         WHERE tenant_id = $1 AND anchored_at >= CAST($2 AS TIMESTAMPTZ) AND anchored_at <= CAST($3 AS TIMESTAMPTZ) \
         ORDER BY anchored_at ASC"
    };

    let rows = if let Some(batch_id) = batch_id_filter {
        sqlx::query(query_sql)
            .bind(tenant_id)
            .bind(batch_id)
            .fetch_all(&state.pool)
            .await
            .map_err(|e| {
                ApiError(AgentumError::Gateway(format!(
                    "audit_integrity_anchors query: {e}"
                )))
            })?
    } else {
        sqlx::query(query_sql)
            .bind(tenant_id)
            .bind(from.to_rfc3339())
            .bind(to.to_rfc3339())
            .fetch_all(&state.pool)
            .await
            .map_err(|e| {
                ApiError(AgentumError::Gateway(format!(
                    "audit_integrity_anchors query: {e}"
                )))
            })?
    };

    let anchors: Vec<serde_json::Value> = rows
        .iter()
        .map(|row: &sqlx::any::AnyRow| {
            serde_json::json!({
                "anchor_id": row.try_get::<String, _>("anchor_id").ok(),
                "batch_id": row.try_get::<i64, _>("batch_id").ok(),
                "anchor_backend": row.try_get::<String, _>("anchor_backend").ok(),
                "rekor_uuid": row.try_get::<String, _>("rekor_uuid").ok(),
                "rekor_log_index": row.try_get::<i64, _>("rekor_log_index").ok(),
                "rekor_entry_url": row.try_get::<String, _>("rekor_entry_url").ok(),
                "s3_bucket": row.try_get::<String, _>("s3_bucket").ok(),
                "s3_key": row.try_get::<String, _>("s3_key").ok(),
                "s3_version_id": row.try_get::<String, _>("s3_version_id").ok(),
                "anchored_at": row.try_get::<String, _>("anchored_at").ok(),
            })
        })
        .collect();

    state.recorder.flush().await;
    Ok(axum::Json(anchors))
}

/// `GET /api/v1/audit/legal-holds`.
///
/// List all legal holds for the operator's tenant, optionally filtered by
/// subject_kind and subject_id. Viewer-role gate. Returns holds in chronological
/// order (opened_at DESC). Active holds (released_at IS NULL) appear first,
/// followed by released holds.
pub async fn list_legal_holds(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    let subject_kind_filter = params.get("subject_kind");
    let subject_id_filter = params.get("subject_id");

    let mut query_str = "SELECT hold_id, tenant_id, subject_kind, subject_id, opened_at, opened_by, reason, expires_at, released_at \
        FROM audit_legal_holds \
        WHERE tenant_id = $1".to_string();
    let mut bind_count = 1;

    if subject_kind_filter.is_some() {
        bind_count += 1;
        query_str.push_str(&format!(" AND subject_kind = ${}", bind_count));
    }
    if subject_id_filter.is_some() {
        bind_count += 1;
        query_str.push_str(&format!(" AND subject_id = ${}", bind_count));
    }

    query_str.push_str(" ORDER BY (released_at IS NULL) DESC, opened_at DESC");

    let mut query = sqlx::query_as::<
        _,
        (
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            Option<String>,
            Option<String>,
        ),
    >(&query_str)
    .bind(&op.tenant_id);

    if let Some(sk) = subject_kind_filter {
        query = query.bind(sk);
    }
    if let Some(sid) = subject_id_filter {
        query = query.bind(sid);
    }

    let rows = query
        .fetch_all(&state.pool)
        .await
        .map_err(|e| ApiError(AgentumError::Database(e)))?;

    let holds: Vec<serde_json::Value> = rows
        .into_iter()
        .map(
            |(
                hold_id,
                tenant_id,
                subject_kind,
                subject_id,
                opened_at,
                opened_by,
                reason,
                expires_at,
                released_at,
            )| {
                serde_json::json!({
                    "hold_id": hold_id,
                    "tenant_id": tenant_id,
                    "subject_kind": subject_kind,
                    "subject_id": subject_id,
                    "opened_at": opened_at,
                    "opened_by": opened_by,
                    "reason": reason,
                    "expires_at": expires_at,
                    "released_at": released_at,
                })
            },
        )
        .collect();

    state.recorder.flush().await;
    Ok(Json(serde_json::json!({ "holds": holds })))
}

/// `POST /api/v1/audit/legal-holds`.
///
/// Open a legal hold on a subject. Admin-only. Blocks retention and erasure for
/// all events matching the subject until the hold is released. Emits a
/// LegalHoldOpened event. Request body:
/// ```json
/// {
///   "subject_kind": "user" | "agent" | "tenant" | "session" | "trace",
///   "subject_id": "...",
///   "reason": "...",
///   "expires_at": "RFC3339" // optional
/// }
/// ```
pub async fn open_legal_hold(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;

    let subject_kind = body["subject_kind"]
        .as_str()
        .ok_or_else(|| ApiError(AgentumError::Config("subject_kind required".into())))?;
    let subject_id = body["subject_id"]
        .as_str()
        .ok_or_else(|| ApiError(AgentumError::Config("subject_id required".into())))?;
    let reason = body["reason"]
        .as_str()
        .ok_or_else(|| ApiError(AgentumError::Config("reason required".into())))?;

    let valid_kinds = ["tenant", "agent", "user", "session", "trace"];
    if !valid_kinds.contains(&subject_kind) {
        return Err(ApiError(AgentumError::Config(format!(
            "subject_kind must be one of: {}",
            valid_kinds.join(", ")
        ))));
    }

    let expires_at: Option<String> = body["expires_at"].as_str().map(|s| s.to_string());

    let hold_id = uuid::Uuid::new_v4().to_string();
    let opened_at = Utc::now();

    sqlx::query(
        "INSERT INTO audit_legal_holds \
            (hold_id, tenant_id, subject_kind, subject_id, opened_at, opened_by, reason, expires_at, released_at) \
         VALUES ($1, $2, $3, $4, CAST($5 AS TIMESTAMPTZ), $6, $7, CAST($8 AS TIMESTAMPTZ), NULL)",
    )
    .bind(&hold_id)
    .bind(&op.tenant_id)
    .bind(subject_kind)
    .bind(subject_id)
    .bind(opened_at.to_rfc3339())
    .bind(&op.email)
    .bind(reason)
    .bind(expires_at.as_deref())
    .execute(&state.pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;

    // Emit LegalHoldOpened event.
    let event = AuditEvent {
        event_type: AuditEventType::LegalHoldOpened,
        tenant_id: op.tenant_id.clone(),
        actor: op.email.clone(),
        outcome: "allow".to_string(),
        resource: format!("legal_hold:{}", subject_kind),
        resource_id: Some(hold_id.clone()),
        detail: serde_json::json!({
            "hold_id": hold_id,
            "subject_kind": subject_kind,
            "subject_id": subject_id,
            "reason": reason,
            "expires_at": expires_at,
        }),
        ..AuditEvent::default()
    };
    state.audit_emitter.emit(event).await;
    state.recorder.flush().await;

    Ok(Json(serde_json::json!({
        "hold_id": hold_id,
        "tenant_id": op.tenant_id,
        "subject_kind": subject_kind,
        "subject_id": subject_id,
        "opened_at": opened_at.to_rfc3339(),
        "opened_by": op.email,
        "reason": reason,
        "expires_at": expires_at,
    })))
}

/// `DELETE /api/v1/audit/legal-holds/:hold_id`.
///
/// Release a legal hold. Admin-only. Marks the hold as released (sets released_at
/// to now()). Events previously under the hold become eligible for retention and
/// erasure. Emits a LegalHoldReleased event.
pub async fn release_legal_hold(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(hold_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;

    // Fetch the hold to verify it exists and is owned by this tenant.
    let hold_opt: Option<(String, String, String, String, Option<String>)> = sqlx::query_as(
        "SELECT tenant_id, subject_kind, subject_id, opened_at, released_at \
         FROM audit_legal_holds \
         WHERE hold_id = $1",
    )
    .bind(&hold_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;

    let (tenant_id, subject_kind, subject_id, opened_at, released_at_opt) =
        hold_opt.ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "legal hold {hold_id} not found"
            )))
        })?;

    if reject_cross_tenant_legal_hold_release(&op, &tenant_id) {
        return Err(ApiError(AgentumError::Unauthorized {
            reason: "cannot release hold for other tenant",
        }));
    }

    if let Some(released_at_ts) = released_at_opt {
        return Err(ApiError(AgentumError::Config(format!(
            "hold {hold_id} already released at {released_at_ts}"
        ))));
    }

    let released_at_ts = Utc::now();
    sqlx::query(
        "UPDATE audit_legal_holds \
         SET released_at = CAST($1 AS TIMESTAMPTZ) \
         WHERE hold_id = $2",
    )
    .bind(released_at_ts.to_rfc3339())
    .bind(&hold_id)
    .execute(&state.pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;

    // Emit LegalHoldReleased event.
    let event = AuditEvent {
        event_type: AuditEventType::LegalHoldReleased,
        tenant_id: op.tenant_id.clone(),
        actor: op.email.clone(),
        outcome: "allow".to_string(),
        resource: format!("legal_hold:{}", subject_kind),
        resource_id: Some(hold_id.clone()),
        detail: serde_json::json!({
            "hold_id": hold_id,
            "subject_kind": subject_kind,
            "subject_id": subject_id,
            "opened_at": opened_at,
            "released_by": op.email,
        }),
        ..AuditEvent::default()
    };
    state.audit_emitter.emit(event).await;
    state.recorder.flush().await;

    Ok(Json(serde_json::json!({
        "hold_id": hold_id,
        "released_at": released_at_ts.to_rfc3339(),
        "released_by": op.email,
    })))
}

// ---------------------------------------------------------------------------
// LLM cost rollup
// ---------------------------------------------------------------------------

/// `GET /api/v1/audit/cost-rollup?from=&to=&group_by=agent|user|tool|model`
///
/// Aggregates LLM costs from `LlmCall` events within the query window. Returns
/// `{ total_usd, event_count, rows: [...] }` where `rows` are grouped by the
/// requested dimension. Emits a `FinOpsReviewed` audit event (60-sec dedup per
/// tenant) to satisfy audit-of-auditors requirements.
///
/// DoD: (a) accurate dollar totals vs pricing book, (b) unknown-model events
/// carry `cost_usd: null`, (c) hot-reload via `/admin/pricing/reload`, (d)
/// monthly rollup emits `FinOpsReviewed` event.
async fn cost_rollup(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(workspace_id): Path<Uuid>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // The router-attached `require_action(WorkspaceAuditRead)` already gated.
    reject_scoped_key(&op)?;

    let from = params
        .get("from")
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok());
    let to = params
        .get("to")
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok());
    let group_by = params
        .get("group_by")
        .map(|s| s.as_str())
        .unwrap_or("model");

    // Validate group_by parameter
    if !matches!(group_by, "agent" | "user" | "tool" | "model") {
        return Err(ApiError(AgentumError::Config(
            "group_by must be one of: agent, user, tool, model".to_string(),
        )));
    }

    // Workspace-aggregate scope. Build the
    // workspace's project list and intersect with the operator's
    // `allowed_project_ids_for_audit` set (same pattern as
    // `timeline_audit`). Push the result into the SQL `project_id IN
    // (…)` clause; rows with NULL `project_id` are excluded — matches
    // the strict `apply_scope_filter` per-row policy.
    let ws_projects = workspace_project_ids(&state.pool, &workspace_id)
        .await
        .map_err(ApiError)?;
    let operator_allowed =
        crate::middleware::scope_access::allowed_project_ids_for_audit_for_op(&state, &op)
            .await
            .map_err(ApiError)?;
    let intersected: Vec<String> = match operator_allowed {
        None => ws_projects,
        Some(set) => ws_projects
            .into_iter()
            .filter(|p| set.contains(p))
            .collect(),
    };
    // Empty intersection → zero rows. Skip the DB round-trip.
    if intersected.is_empty() {
        return Ok(Json(serde_json::json!({
            "total_usd": 0.0_f64,
            "event_count": 0usize,
            "group_by": group_by,
            "rows": Vec::<serde_json::Value>::new(),
        })));
    }

    // Build the SQL with positional binds for time-range + project list.
    // $1 = tenant_id, then up to 2 time binds, then N project_id binds.
    let mut sql = String::from(
        "SELECT agent_id, actor, resource, detail FROM audit_events \
         WHERE tenant_id = $1 AND event_type = 'llm_call'",
    );
    let mut next_bind: usize = 2;
    let mut time_binds: Vec<String> = Vec::new();
    if let Some(f) = from {
        sql.push_str(&format!(" AND ts >= ${next_bind}"));
        next_bind += 1;
        time_binds.push(f.to_rfc3339());
    }
    if let Some(t) = to {
        sql.push_str(&format!(" AND ts <= ${next_bind}"));
        next_bind += 1;
        time_binds.push(t.to_rfc3339());
    }
    let project_placeholders: Vec<String> = (0..intersected.len())
        .map(|i| format!("${}", next_bind + i))
        .collect();
    sql.push_str(&format!(
        " AND project_id IN ({}) LIMIT 10000",
        project_placeholders.join(",")
    ));

    let mut qb = sqlx::query(&sql).bind(&op.tenant_id);
    for v in &time_binds {
        qb = qb.bind(v);
    }
    for p in &intersected {
        qb = qb.bind(p);
    }
    let rows = qb
        .fetch_all(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

    // Aggregate in-memory. Store exact f64 totals per group — round only at serialization.
    // (key) → (event_count, cost_usd_exact)
    let mut grouped: HashMap<String, (usize, f64)> = HashMap::new();
    for row in &rows {
        let detail: serde_json::Value = row
            .try_get::<String, _>("detail")
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or(serde_json::json!({}));

        // Prefer pre-computed cost_usd from the event; fall back to PricingBook lookup.
        let cost_usd = if let Some(c) = detail.get("cost_usd").and_then(|v| v.as_f64()) {
            c
        } else {
            let model = detail.get("model").and_then(|v| v.as_str()).unwrap_or("");
            let input = detail
                .get("input_tokens")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let output = detail
                .get("output_tokens")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            state
                .pricing
                .load()
                .compute_cost(model, input, output)
                .unwrap_or(0.0)
        };

        let key = match group_by {
            "agent" => row
                .try_get::<String, _>("agent_id")
                .unwrap_or_else(|_| "unknown".to_string()),
            "user" => row
                .try_get::<String, _>("actor")
                .unwrap_or_else(|_| "unknown".to_string()),
            "tool" => row
                .try_get::<String, _>("resource")
                .unwrap_or_else(|_| "unknown".to_string()),
            "model" => detail
                .get("model")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string(),
            _ => "unknown".to_string(),
        };

        let entry = grouped.entry(key).or_insert((0, 0.0));
        entry.0 += 1;
        entry.1 += cost_usd;
    }

    // Compute totals from exact (unrounded) accumulators before truncation.
    let total_usd_exact: f64 = grouped.values().map(|(_, c)| c).sum();
    let total_events: usize = grouped.values().map(|(n, _)| n).sum();

    let mut result_rows: Vec<_> = grouped
        .into_iter()
        .map(|(key, (count, cost))| {
            serde_json::json!({
                group_by: key,
                "event_count": count,
                "cost_usd": (cost * 10_000.0).round() / 10_000.0,
            })
        })
        .collect();
    result_rows.sort_by(|a, b| {
        let a_cost = a["cost_usd"].as_f64().unwrap_or(0.0);
        let b_cost = b["cost_usd"].as_f64().unwrap_or(0.0);
        b_cost.partial_cmp(&a_cost).unwrap()
    });
    result_rows.truncate(100);

    let total_usd = (total_usd_exact * 10_000.0).round() / 10_000.0;

    // Emit FinOpsReviewed audit event (60-second dedup per tenant +
    // workspace + operator so workspace-aggregate variant tracks the
    // narrower scope it serves).
    let dedup_key = (
        op.tenant_id.clone(),
        op.email.clone(),
        format!("cost-rollup:{workspace_id}"),
    );
    if state.audit_access_dedup.get(&dedup_key).await.is_none() {
        state
            .audit_access_dedup
            .insert(dedup_key.clone(), std::time::Instant::now())
            .await;

        let event = AuditEvent {
            event_type: AuditEventType::FinOpsReviewed,
            tenant_id: op.tenant_id.clone(),
            // Populate workspace_id from path
            // capture so the FinOpsReviewed meta-event itself is
            // workspace-scoped (matches the rollup it documents).
            workspace_id: Some(workspace_id.to_string()),
            agent_id: "SYSTEM".to_string(),
            session_id: String::new(),
            actor: op.email.clone(),
            resource: op.tenant_id.clone(),
            outcome: "reviewed".to_string(),
            detail: serde_json::json!({
                "workspace_id": workspace_id.to_string(),
                "from": from.map(|f| f.to_rfc3339()),
                "to": to.map(|t| t.to_rfc3339()),
                "total_usd": total_usd,
                "event_count": total_events,
                "group_by": group_by,
                "top_5": result_rows.iter().take(5).cloned().collect::<Vec<_>>(),
            }),
            risk_score: 0.0,
            ts: chrono::Utc::now(),
            ..AuditEvent::default()
        };
        state.audit_emitter.emit(event).await;
    }

    state.recorder.flush().await;

    Ok(Json(serde_json::json!({
        "total_usd": total_usd,
        "event_count": total_events,
        "group_by": group_by,
        "rows": result_rows,
    })))
}

/// `POST /api/v1/admin/pricing/reload`
///
/// Hot-reload the pricing book from `agentum.yaml`. Requires Admin role.
/// Returns count of models loaded. The pricing Arc in AppState is replaced
/// atomically; ongoing LLM calls may use old or new pricing (last-write-wins
/// race, acceptable for pricing updates which are infrequent and typically
/// additive). All new LLM calls after the reload completes use the new book.
async fn reload_pricing(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;

    // Re-load config from disk using AgentumConfig::load() (reads agentum.yaml + env overrides)
    let cfg = agentum_core::config::AgentumConfig::load().map_err(ApiError)?;

    // Build new pricing book
    let new_book = agentum_audit::PricingBook::from_models(cfg.pricing_models.clone());
    let model_count = new_book.len();

    // Atomically swap the live book in. `state.pricing` is an `ArcSwap`, so this
    // is lock-free and applies immediately: every cost computation started after
    // this `store()` reads the new book; in-flight ones finish against whichever
    // snapshot they `.load()`ed (last-write-wins, no torn reads, no restart).
    state.pricing.store(Arc::new(new_book));

    tracing::info!(
        reloaded_by = %op.email,
        model_count,
        "pricing book hot-reloaded from agentum.yaml"
    );

    Ok(Json(serde_json::json!({
        "status": "reloaded",
        "model_count": model_count,
        "reloaded_by": op.email,
    })))
}

// `query_audit_by_trace` is deleted. Its fanout-by-W3C-trace_id body
// now lives in `routes::tenant_audit::trace_cross_workspace`, gated by
// `Action::TenantAuditReadCrossWorkspace`. The legacy flat path
// `GET /audit/trace/:trace_id` is no longer routed (project-scoped
// operators lose this surface by design).

/// Create a conditional-capture trigger for chain-of-thought.
/// Admin-only gate. Accepts `{scope, risk_score_threshold?, expires_at, reason}`.
/// Scope pattern: "session:<uuid>" | "agent:<uuid>" | "tenant".
/// Creates an active row in `audit_capture_triggers`. SDKs poll this table every 30s
/// via `GET /audit/capture?scope=...`; when an active trigger exists, framework
/// wrappers (LangChain, CrewAI, AutoGen) emit `AgentReasoningStep` events.
#[axum::debug_handler]
pub async fn create_capture_trigger(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(payload): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;

    let scope = payload
        .get("scope")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ApiError(AgentumError::Gateway("missing scope".to_string())))?;

    // Validate scope pattern (enforced at DB level too via CHECK constraint)
    let scope_valid = scope == "tenant"
        || scope.starts_with("session:") && scope.len() == 44
        || scope.starts_with("agent:") && scope.len() == 42;
    if !scope_valid {
        return Err(ApiError(AgentumError::Gateway(
            "scope must be 'tenant' or 'session:<uuid>' or 'agent:<uuid>'".to_string(),
        )));
    }

    let risk_score_threshold: Option<f32> = payload
        .get("risk_score_threshold")
        .and_then(|v| v.as_f64().map(|f| f as f32));

    let expires_at_str = payload
        .get("expires_at")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            ApiError(AgentumError::Gateway(
                "missing expires_at (RFC3339)".to_string(),
            ))
        })?;
    let expires_at: DateTime<Utc> = expires_at_str.parse().map_err(|_| {
        ApiError(AgentumError::Gateway(
            "invalid expires_at RFC3339 timestamp".to_string(),
        ))
    })?;

    let reason = payload
        .get("reason")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ApiError(AgentumError::Gateway("missing reason".to_string())))?;

    // Check 7-day max expiry (also enforced at DB level)
    let max_expires = chrono::Utc::now() + chrono::Duration::days(7);
    if expires_at > max_expires {
        return Err(ApiError(AgentumError::Gateway(
            "expires_at must be within 7 days".to_string(),
        )));
    }

    let trigger_id = uuid::Uuid::new_v4().to_string();

    sqlx::query(
        r#"
        INSERT INTO audit_capture_triggers (
            trigger_id, tenant_id, scope, active, risk_score_threshold,
            expires_at, opened_by, reason
        ) VALUES ($1, $2, $3, true, $4, $5::timestamptz, $6, $7)
        "#,
    )
    .bind(&trigger_id)
    .bind(&op.tenant_id)
    .bind(scope)
    .bind(risk_score_threshold)
    .bind(expires_at.to_rfc3339())
    .bind(&op.email)
    .bind(reason)
    .execute(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!("Failed to insert capture trigger: {}", e);
        AgentumError::Gateway(format!("insert capture trigger failed: {e}"))
    })?;

    Ok(Json(serde_json::json!({
        "trigger_id": trigger_id,
        "scope": scope,
        "expires_at": expires_at,
        "opened_by": op.email,
    })))
}

/// List active capture triggers.
/// Viewer-role gate. Tenant-scoped. Optional `?scope=...` filter.
/// Returns all non-released triggers ordered by created_at DESC.
#[axum::debug_handler]
pub async fn list_capture_triggers(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;

    let scope_filter = params.get("scope");

    let query_str = if scope_filter.is_some() {
        r#"
        SELECT trigger_id, scope, active, risk_score_threshold,
               expires_at::TEXT, opened_by, reason, created_at::TEXT
        FROM audit_capture_triggers
        WHERE tenant_id = $1 AND released_at IS NULL AND scope = $2
        ORDER BY created_at DESC
        "#
    } else {
        r#"
        SELECT trigger_id, scope, active, risk_score_threshold,
               expires_at::TEXT, opened_by, reason, created_at::TEXT
        FROM audit_capture_triggers
        WHERE tenant_id = $1 AND released_at IS NULL
        ORDER BY created_at DESC
        "#
    };

    let mut query = sqlx::query(query_str).bind(&op.tenant_id);
    if let Some(scope) = scope_filter {
        query = query.bind(scope);
    }

    // Route through `audit_pg_pool` (PgPool). `state.pool` is an
    // `sqlx::AnyPool` which CANNOT decode Postgres `BOOL` columns at runtime
    // (`AnyDriverError("Any driver does not support the Postgres type
    // PgTypeInfo(Bool)")`). Before this migration, `try_get::<bool>("active")`
    // ALWAYS errored and `.unwrap_or(false)` silently returned `false` for
    // every row regardless of the actual DB value — silent data corruption.
    // The `.unwrap_or(false)` below is retained as a schema-aligned default
    // (the column is `NOT NULL DEFAULT TRUE`, so it only fires on a column
    // that has been DROPped after deployment — defensive).
    let rows = query.fetch_all(&state.audit_pg_pool).await.map_err(|e| {
        tracing::error!("Failed to list capture triggers: {}", e);
        AgentumError::Gateway(format!("list capture triggers failed: {e}"))
    })?;

    let triggers: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|row| {
            serde_json::json!({
                "trigger_id": row.try_get::<String, _>("trigger_id").unwrap_or_default(),
                "scope": row.try_get::<String, _>("scope").unwrap_or_default(),
                "active": row.try_get::<bool, _>("active").unwrap_or(false),
                "risk_score_threshold": row.try_get::<Option<f32>, _>("risk_score_threshold").ok().flatten(),
                "expires_at": row.try_get::<String, _>("expires_at").unwrap_or_default(),
                "opened_by": row.try_get::<String, _>("opened_by").unwrap_or_default(),
                "reason": row.try_get::<String, _>("reason").unwrap_or_default(),
                "created_at": row.try_get::<String, _>("created_at").unwrap_or_default(),
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "triggers": triggers,
        "count": triggers.len(),
    })))
}

/// Release (soft-delete) a capture trigger.
/// Admin-only gate. Sets `released_at = now()` so it becomes inactive.
/// SDKs will stop emitting reasoning events for this scope within 30s (cache TTL).
#[axum::debug_handler]
pub async fn delete_capture_trigger(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(trigger_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;

    let result = sqlx::query(
        r#"
        UPDATE audit_capture_triggers
        SET released_at = now()
        WHERE trigger_id = $1 AND tenant_id = $2 AND released_at IS NULL
        "#,
    )
    .bind(&trigger_id)
    .bind(&op.tenant_id)
    .execute(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!("Failed to release capture trigger: {}", e);
        AgentumError::Gateway(format!("release capture trigger failed: {e}"))
    })?;

    if result.rows_affected() == 0 {
        return Err(ApiError(AgentumError::NotFound(format!(
            "trigger {} not found or already released",
            trigger_id
        ))));
    }

    Ok(Json(serde_json::json!({
        "trigger_id": trigger_id,
        "released_at": chrono::Utc::now().to_rfc3339(),
    })))
}

/// `GET /api/v1/audit/verify-sequence` — Sequence-gap detection.
///
/// Queries the `audit_sequence_gaps` view (created in migration 075) to report any
/// discontinuities in the per-tenant monotonic sequence counter. A gap means one or
/// more events with those sequence numbers are missing — this is the primary
/// indicator of an insider-deletion attack.
///
/// Requires Admin role: gap reports contain security-sensitive forensic information.
///
/// Response:
/// ```json
/// {
///   "gaps_found": 2,
///   "checked_at": "2026-04-23T...",
///   "gaps": [
///     {
///       "gap_after_seq": 100,
///       "gap_before_seq": 105,
///       "gap_size": 4,
///       "gap_after_ts": "...",
///       "gap_before_ts": "..."
///     }
///   ]
/// }
/// ```
///
/// If `gaps_found > 0`, an `AuditSequenceGapDetected` event is also emitted so the
/// anomaly and alerting pipeline can escalate (PCI-DSS 10.3.3).
pub async fn verify_sequence(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;

    // Flush in-flight events so sequence numbers are fully committed before we scan.
    state.recorder.flush().await;

    let rows = sqlx::query(
        "SELECT gap_after_seq, gap_before_seq, gap_size, \
                CAST(gap_after_ts AS TEXT) AS gap_after_ts, \
                CAST(gap_before_ts AS TEXT) AS gap_before_ts \
         FROM audit_sequence_gaps \
         WHERE tenant_id = $1 \
         ORDER BY gap_after_seq ASC",
    )
    .bind(&op.tenant_id)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| {
        ApiError(AgentumError::Gateway(format!(
            "audit_sequence_gaps query: {e}"
        )))
    })?;

    let gaps: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            serde_json::json!({
                "gap_after_seq":  row.try_get::<i64, _>("gap_after_seq").ok(),
                "gap_before_seq": row.try_get::<i64, _>("gap_before_seq").ok(),
                "gap_size":       row.try_get::<i64, _>("gap_size").ok(),
                "gap_after_ts":   row.try_get::<Option<String>, _>("gap_after_ts").ok().flatten(),
                "gap_before_ts":  row.try_get::<Option<String>, _>("gap_before_ts").ok().flatten(),
            })
        })
        .collect();

    let gaps_found = gaps.len();

    // If any gaps are detected, emit a high-severity security event so the
    // anomaly pipeline and SIEM receive an alert immediately.
    if gaps_found > 0 {
        use agentum_core::models::audit::{EventClassification, Severity};
        let detail = serde_json::json!({
            "gaps_found": gaps_found,
            "gaps": &gaps,
            "checked_by": op.email,
        });
        state
            .recorder
            .emit(AuditEvent {
                event_id: uuid::Uuid::new_v4(),
                event_type: AuditEventType::AuditSequenceGapDetected,
                ts: Utc::now(),
                tenant_id: op.tenant_id.clone(),
                agent_id: String::new(),
                session_id: String::new(),
                actor: op.actor(),
                tool: "/api/v1/audit/verify-sequence".to_string(),
                resource: format!("audit://{}", op.tenant_id),
                outcome: "gap_detected".to_string(),
                rule_id: None,
                risk_score: 0.95,
                detail,
                user_id: Some(op.email.clone()),
                user_email: Some(op.email.clone()),
                resource_id: Some(op.tenant_id.clone()),
                severity: Some(Severity::Critical),
                classification: Some(EventClassification::Security),
                ..AuditEvent::default()
            })
            .await;
    }

    Ok(Json(serde_json::json!({
        "gaps_found": gaps_found,
        "checked_at": Utc::now().to_rfc3339(),
        "gaps": gaps,
    })))
}

/// Project-scoped audit routes.
///
/// Mounted at `/api/v1/workspaces/:workspace_id/projects/:project_id/...`.
/// Each route is gated by a router-attached `require_action(...)`
/// middleware so the RBAC system (not legacy `require_role`) is
/// the single source of truth for access. Path captures are
/// authoritative for scope — the handlers reject any conflicting
/// `?workspace_id=` / `?project_id=` query params and override the
/// store-call scope params with the path values.
pub fn project_router(state: Arc<AppState>) -> axum::Router<Arc<AppState>> {
    use crate::middleware::scope_access::{require_action, Action};
    use axum::middleware as axum_middleware;
    use axum::routing::{get, post};

    axum::Router::new()
        // GET /workspaces/:ws/projects/:p/audit
        .route(
            "/workspaces/:workspace_id/projects/:project_id/audit",
            get(query_audit).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectAuditRead),
            )),
        )
        // R99 — GET /workspaces/:ws/projects/:p/audit/timeline. Same gate
        // as the list it mirrors, so the per-project audit-read grant
        // authorises both.
        .route(
            "/workspaces/:workspace_id/projects/:project_id/audit/timeline",
            get(timeline_audit_project).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectAuditRead),
            )),
        )
        // POST /workspaces/:ws/projects/:p/audit/prune
        //
        // `ProjectAuditWrite` (not the read action) gates the
        // destructive prune. The tenant-cross writes stay on the
        // read gate pending a dedicated audit-write action.
        .route(
            "/workspaces/:workspace_id/projects/:project_id/audit/prune",
            post(prune_audit_log).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectAuditWrite),
            )),
        )
        // Project-scoped audit verify + SSE.
        //
        // `verify_audit_chain` and `verify_event_inclusion` are gated by
        // `ProjectAuditRead` (tenant-wide query body unchanged; the route
        // just controls *who can ask*). The SSE `events` tick
        // (`audit_events`) and event tail (`audit_stream_project`) are
        // gated by the same action.
        .route(
            "/workspaces/:workspace_id/projects/:project_id/audit/verify",
            get(verify_audit_chain).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectAuditRead),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/audit/verify/:event_id",
            get(verify_event_inclusion).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectAuditRead),
            )),
        )
        // GET /workspaces/:ws/projects/:p/audit/events moved to
        // projects_audit.rs::router(). Removed here to fix the
        // axum "Overlapping method route" panic at router init.
        .route(
            "/workspaces/:workspace_id/projects/:project_id/audit/stream",
            get(audit_stream_project).route_layer(axum_middleware::from_fn_with_state(
                state,
                require_action(Action::ProjectAuditRead),
            )),
        )
}

/// Workspace-aggregate audit routes.
///
/// Mounted at `/api/v1/workspaces/:workspace_id/...`. Each route is
/// gated by a router-attached `require_action(WorkspaceAuditRead)`
/// middleware. The handlers internally narrow the SQL `project_id IN
/// (…)` clause to the workspace's project list intersected with the
/// operator's `allowed_project_ids_for_audit` set, so a WorkspaceEditor
/// whose grant is project-narrow within the workspace still cannot see
/// siblings (matches `apply_scope_filter` strict policy).
pub fn workspace_router(state: Arc<AppState>) -> axum::Router<Arc<AppState>> {
    use crate::middleware::scope_access::{require_action, Action};
    use axum::middleware as axum_middleware;
    use axum::routing::get;

    axum::Router::new()
        // `GET /workspaces/:ws/audit/events` moved to
        // `crates/agentum-api/src/routes/workspace_audit.rs::router()`.
        // That file is the architecturally-correct home (dedicated
        // 404-invariant resolver, dedicated audit-shell consumer);
        // registering it here too caused an axum
        // "Overlapping method route" panic on router init.
        // GET /workspaces/:ws/audit/timeline
        .route(
            "/workspaces/:workspace_id/audit/timeline",
            get(timeline_audit).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::WorkspaceAuditRead),
            )),
        )
        // GET /workspaces/:ws/audit/cost-rollup
        .route(
            "/workspaces/:workspace_id/audit/cost-rollup",
            get(cost_rollup).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::WorkspaceAuditRead),
            )),
        )
        // GET /workspaces/:ws/audit/stream
        .route(
            "/workspaces/:workspace_id/audit/stream",
            get(audit_stream_workspace).route_layer(axum_middleware::from_fn_with_state(
                state,
                require_action(Action::WorkspaceAuditRead),
            )),
        )
}

/// Flat-path admin remnants.
///
/// The three flat
/// paths below survive as a deliberate carve-out:
///
/// - `GET /metrics/audit-critical-dropped` — operator telemetry.
/// - `GET /audit/integrity/public-key/:tenant_id` +
///   `POST /audit/integrity/rotate-key/:tenant_id` — administrative
///   tenant-key management.
/// - `POST /admin/pricing/reload` — operator-pricing reload; colocated
///   in this file (not an audit route per se) and preserved for ABI
///   continuity until its dedicated home is decided.
///
/// Each retains its handler-level `require_role` gate, except the
/// rotate-key route which now uses an `Action`-based gate
/// (`TenantAuditWrite`) — see the
/// route-attached `route_layer` below. This function is the permanent
/// home for those four routes.
pub fn flat_admin_remnants_router(state: Arc<AppState>) -> axum::Router<Arc<AppState>> {
    use crate::middleware::scope_access::{require_action, Action};
    use axum::middleware as axum_middleware;
    use axum::routing::{get, post};
    axum::Router::new()
        .route(
            "/metrics/audit-critical-dropped",
            get(get_audit_critical_dropped),
        )
        .route(
            "/audit/integrity/public-key/:tenant_id",
            get(get_integrity_public_key),
        )
        // M1-C — self-contained offline auditor export bundle. Same auth as the
        // public-key read (Viewer + cross-tenant guard); no route_layer needed
        // (the handler enforces both).
        .route(
            "/audit/integrity/export/:tenant_id",
            get(export_integrity_bundle),
        )
        // Destructive tenant-cross key
        // rotation now gates on `TenantAuditWrite` (TenantAdmin+ /
        // TenantOwner / TenantSuperAdmin) via a per-route `route_layer`,
        // replacing the handler-internal `require_role(Admin)` gate.
        // The handler still keeps the legacy `require_role` call as a
        // belt-and-suspenders defence (the action middleware fires
        // first; the inner check is redundant but harmless).
        .route(
            "/audit/integrity/rotate-key/:tenant_id",
            post(rotate_integrity_key).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantAuditWrite),
            )),
        )
        // M1-B one-time anchor bootstrap. Same `TenantAuditWrite` gate as
        // rotate-key: certifying which verifying keys are trusted is an
        // audit-key admin operation. `:tenant_id` accepts the literal `all`
        // for a cross-tenant sweep (platform-operator only; enforced in the
        // handler).
        .route(
            "/audit/integrity/anchor-bless/:tenant_id",
            post(anchor_bless_keys).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantAuditWrite),
            )),
        )
        // US-4 (R4c) — opt-in backfill that collapses EXISTING duplicate
        // `agent_users` rows into a canonical user. Same `TenantAuditWrite` gate
        // as anchor-bless (an identity-registry admin mutation). `:tenant_id`
        // accepts the literal `all` for a cross-tenant sweep (platform-operator
        // only; enforced in the handler). Dry-run by default.
        .route(
            "/audit/canonicalize-users/:tenant_id",
            post(canonicalize_users).route_layer(axum_middleware::from_fn_with_state(
                state,
                require_action(Action::TenantAuditWrite),
            )),
        )
        .route("/admin/pricing/reload", post(reload_pricing))
}

#[cfg(test)]
mod d12_cross_tenant_guard_tests {
    //! RBAC-03b / D12: regression tests for the previously-inverted
    //! cross-tenant guards on the public-key READ and legal-hold-release WRITE.
    use super::{
        authorize_integrity_key_rotate, reject_cross_tenant_legal_hold_release,
        reject_cross_tenant_public_key_read, OperatorIdentity, OperatorRole, PlatformRole,
    };
    use agentum_core::AgentumError;

    fn op(role: OperatorRole, platform_role: PlatformRole, tenant: &str) -> OperatorIdentity {
        OperatorIdentity {
            email: "op@example.test".into(),
            role,
            platform_role,
            tenant_id: tenant.into(),
            agent_scope: None,
            expires_at: None,
            ip_allow_cidrs: None,
            scope_features: None,
        }
    }

    #[test]
    fn public_key_read_denies_tenant_admin_cross_tenant() {
        // Regression for the inversion: a tenant Admin must NOT read another
        // tenant's public key.
        let admin = op(OperatorRole::Admin, PlatformRole::None, "tenant-a");
        assert!(reject_cross_tenant_public_key_read(&admin, "tenant-b"));
    }

    #[test]
    fn public_key_read_allows_super_admin_cross_tenant() {
        // Regression for the inversion: a SuperAdmin (role != Admin) was wrongly
        // rejected before; now allowed.
        let sa = op(
            OperatorRole::SuperAdmin,
            PlatformRole::SuperAdmin,
            "tenant-a",
        );
        assert!(!reject_cross_tenant_public_key_read(&sa, "tenant-b"));
    }

    #[test]
    fn public_key_read_allows_platform_support_and_auditor_cross_tenant() {
        for pr in [PlatformRole::Support, PlatformRole::Auditor] {
            let reader = op(OperatorRole::Viewer, pr, "tenant-a");
            assert!(
                !reject_cross_tenant_public_key_read(&reader, "tenant-b"),
                "{pr:?} must read cross-tenant public key"
            );
        }
    }

    #[test]
    fn public_key_read_allows_own_tenant() {
        let viewer = op(OperatorRole::Viewer, PlatformRole::None, "tenant-a");
        assert!(!reject_cross_tenant_public_key_read(&viewer, "tenant-a"));
    }

    #[test]
    fn legal_hold_release_denies_auditor_cross_tenant() {
        // Auditor is a platform READ role — must NOT release a hold cross-tenant.
        let auditor = op(OperatorRole::Viewer, PlatformRole::Auditor, "tenant-a");
        assert!(reject_cross_tenant_legal_hold_release(&auditor, "tenant-b"));
    }

    #[test]
    fn legal_hold_release_denies_support_cross_tenant() {
        let support = op(OperatorRole::Viewer, PlatformRole::Support, "tenant-a");
        assert!(reject_cross_tenant_legal_hold_release(&support, "tenant-b"));
    }

    #[test]
    fn legal_hold_release_denies_tenant_admin_cross_tenant() {
        // Regression: the inverted guard let a tenant Admin pass cross-tenant.
        let admin = op(OperatorRole::Admin, PlatformRole::None, "tenant-a");
        assert!(reject_cross_tenant_legal_hold_release(&admin, "tenant-b"));
    }

    #[test]
    fn legal_hold_release_allows_super_admin_cross_tenant() {
        let sa = op(
            OperatorRole::SuperAdmin,
            PlatformRole::SuperAdmin,
            "tenant-a",
        );
        assert!(!reject_cross_tenant_legal_hold_release(&sa, "tenant-b"));
    }

    #[test]
    fn legal_hold_release_allows_own_tenant() {
        let admin = op(OperatorRole::Admin, PlatformRole::None, "tenant-a");
        assert!(!reject_cross_tenant_legal_hold_release(&admin, "tenant-a"));
    }

    // Integrity-key rotation: the route's `require_action(TenantAuditWrite)`
    // resolves against the caller's own tenant, so the handler must check the
    // `:tenant_id` path segment itself.

    #[test]
    fn rotate_key_denies_tenant_admin_cross_tenant() {
        // Regression: a tenant-a admin could rotate tenant-b's signing keys.
        let admin = op(OperatorRole::Admin, PlatformRole::None, "tenant-a");
        let err = authorize_integrity_key_rotate(&admin, "tenant-b").unwrap_err();
        assert!(
            matches!(err.0, AgentumError::PermissionDenied(_)),
            "got {:?}",
            err.0
        );
    }

    #[test]
    fn rotate_key_denies_owner_cross_tenant() {
        let owner = op(OperatorRole::Owner, PlatformRole::None, "tenant-a");
        assert!(authorize_integrity_key_rotate(&owner, "tenant-b").is_err());
    }

    #[test]
    fn rotate_key_denies_platform_readers_cross_tenant() {
        for pr in [PlatformRole::Support, PlatformRole::Auditor] {
            let reader = op(OperatorRole::Viewer, pr, "tenant-a");
            assert!(
                authorize_integrity_key_rotate(&reader, "tenant-b").is_err(),
                "{pr:?} must not rotate another tenant's key"
            );
        }
    }

    #[test]
    fn rotate_key_allows_own_tenant_admin() {
        let admin = op(OperatorRole::Admin, PlatformRole::None, "tenant-a");
        assert!(authorize_integrity_key_rotate(&admin, "tenant-a").is_ok());
    }

    #[test]
    fn rotate_key_allows_super_admin_cross_tenant() {
        let sa = op(
            OperatorRole::SuperAdmin,
            PlatformRole::SuperAdmin,
            "tenant-a",
        );
        assert!(authorize_integrity_key_rotate(&sa, "tenant-b").is_ok());
    }

    #[test]
    fn rotate_key_denies_operator_own_tenant() {
        let operator = op(OperatorRole::Operator, PlatformRole::None, "tenant-a");
        assert!(authorize_integrity_key_rotate(&operator, "tenant-a").is_err());
    }

    #[test]
    fn rotate_key_rejects_agent_scoped_key() {
        let mut admin = op(OperatorRole::Admin, PlatformRole::None, "tenant-a");
        admin.agent_scope = Some("agent-1".into());
        let err = authorize_integrity_key_rotate(&admin, "tenant-a").unwrap_err();
        assert!(matches!(err.0, AgentumError::PermissionDenied(_)));
    }

    #[test]
    fn rotate_key_rejects_read_only_key() {
        let mut admin = op(OperatorRole::Admin, PlatformRole::None, "tenant-a");
        admin.scope_features = Some(vec!["read_only".into()]);
        let err = authorize_integrity_key_rotate(&admin, "tenant-a").unwrap_err();
        assert!(matches!(err.0, AgentumError::PermissionDenied(_)));
    }
}

#[cfg(test)]
mod m1c_export_shape_tests {
    //! M1-C — the auditor export must carry each key's anchor-cert fields
    //! (`anchor_signature`/`anchor_key_id`/`cert_signed_at`) so an offline
    //! verifier can independently check the cert. Pure-function shape test; the
    //! full handler round-trip (build chain → export → verify-bundle) is proven
    //! by the agentum-cli `bundle_round_trip_all_pass` test (no Postgres here).
    use super::{export_key_json, ExportKeyRow};

    #[test]
    fn export_key_json_includes_cert_fields() {
        let row = ExportKeyRow {
            key_id: "key-1".into(),
            public_key_pem:
                "-----BEGIN ED25519 PUBLIC KEY-----\nAAAA\n-----END ED25519 PUBLIC KEY-----".into(),
            created_at: "2026-07-12T00:00:00.000000Z".into(),
            rotated_at: None,
            anchor_signature: Some("deadbeef".into()),
            anchor_key_id: Some("anchor-1".into()),
            cert_signed_at: Some("2026-07-12T01:00:00.000000Z".into()),
        };
        let j = export_key_json(&row);
        assert_eq!(j["key_id"], "key-1");
        assert_eq!(j["anchor_signature"], "deadbeef");
        assert_eq!(j["anchor_key_id"], "anchor-1");
        assert_eq!(j["cert_signed_at"], "2026-07-12T01:00:00.000000Z");
        // rotated_at absent → JSON null (contract preserved).
        assert!(j["rotated_at"].is_null());
    }

    // (M1-G, spec case a) The export must emit `created_at`/`rotated_at` in the
    // NORMALISED micros-precision RFC3339-`Z` form — the exact strings the
    // anchor cert was signed over — even when the DB row carries the raw
    // Postgres `CAST(... AS TEXT)` shape (space separator, short `+00` offset).
    #[test]
    fn export_key_json_normalises_raw_pg_timestamps() {
        let row = ExportKeyRow {
            key_id: "key-1".into(),
            public_key_pem: "pem".into(),
            // Raw Postgres text form, as `CAST(created_at AS TEXT)` returns.
            created_at: "2026-07-13 04:57:18.729989+00".into(),
            rotated_at: Some("2026-07-13 05:00:00.123456+00".into()),
            anchor_signature: Some("deadbeef".into()),
            anchor_key_id: Some("anchor-1".into()),
            cert_signed_at: Some("2026-07-13T05:00:00.000000Z".into()),
        };
        let j = export_key_json(&row);
        // Normalised to micros-precision RFC3339-`Z` (the signed form).
        assert_eq!(j["created_at"], "2026-07-13T04:57:18.729989Z");
        assert_eq!(j["rotated_at"], "2026-07-13T05:00:00.123456Z");
        // cert_signed_at (already TEXT/normalised) is passed through untouched.
        assert_eq!(j["cert_signed_at"], "2026-07-13T05:00:00.000000Z");
    }

    // (M1-G, spec case b) The FORMAT-SEAM regression the in-process unit test
    // missed: a cert is signed over the NORMALISED timestamps, but the DB row
    // stores the raw-PG text. The export must emit strings that reproduce the
    // signed `canonical_anchor_cert_bytes` byte-for-byte — proving an offline
    // verifier that recomputes over the bundle strings will match the cert.
    #[test]
    fn export_emits_strings_matching_signed_cert_bytes() {
        // Server signs the cert over the normalised form.
        let created_norm = "2026-07-13T04:57:18.729989Z";
        let rotated_norm = "2026-07-13T05:00:00.123456Z";
        let cert_signed_at = "2026-07-13T06:00:00.000000Z";
        let signed_bytes = agentum_audit::canonical_anchor_cert_bytes(
            "anchor-1",
            "key-1",
            "tenant-A",
            "pem",
            created_norm,
            Some(rotated_norm),
            cert_signed_at,
        );

        // DB row carries the RAW Postgres text form for the timestamptz columns.
        let row = ExportKeyRow {
            key_id: "key-1".into(),
            public_key_pem: "pem".into(),
            created_at: "2026-07-13 04:57:18.729989+00".into(),
            rotated_at: Some("2026-07-13 05:00:00.123456+00".into()),
            anchor_signature: Some("sig".into()),
            anchor_key_id: Some("anchor-1".into()),
            cert_signed_at: Some(cert_signed_at.into()),
        };
        let j = export_key_json(&row);

        // Recompute cert bytes over the EXPORTED strings — must equal the signed
        // bytes. Before M1-G the raw-PG strings produced different bytes here.
        let exported_bytes = agentum_audit::canonical_anchor_cert_bytes(
            j["anchor_key_id"].as_str().unwrap(),
            j["key_id"].as_str().unwrap(),
            "tenant-A",
            j["public_key_pem"].as_str().unwrap(),
            j["created_at"].as_str().unwrap(),
            j["rotated_at"].as_str(),
            j["cert_signed_at"].as_str().unwrap(),
        );
        assert_eq!(
            exported_bytes, signed_bytes,
            "exported timestamps must reproduce the signed cert bytes"
        );
    }

    #[test]
    fn export_key_json_null_cert_for_unanchored_row() {
        // An unanchored (never-blessed) row carries NULL cert columns; the
        // export must surface them as JSON null, not omit them, so the offline
        // verifier can detect the weaker posture.
        let row = ExportKeyRow {
            key_id: "key-U".into(),
            public_key_pem: "pem".into(),
            created_at: "2026-07-12T00:00:00.000000Z".into(),
            rotated_at: None,
            anchor_signature: None,
            anchor_key_id: None,
            cert_signed_at: None,
        };
        let j = export_key_json(&row);
        assert!(j["anchor_signature"].is_null());
        assert!(j["anchor_key_id"].is_null());
        assert!(j["cert_signed_at"].is_null());
    }
}

#[cfg(test)]
mod parse_dim_filters_tests {
    //! V01a — wire-level parser for `?dim[<key>]=<value>` bracket
    //! notation. Pure-function tests; no DB / network dependency.
    use super::parse_dim_filters;

    #[test]
    fn empty_query_returns_empty_map() {
        assert!(parse_dim_filters(None).is_empty());
        assert!(parse_dim_filters(Some("")).is_empty());
    }

    #[test]
    fn single_dim_pair_parses() {
        let out = parse_dim_filters(Some("dim[account_id]=acme"));
        assert_eq!(out.len(), 1);
        assert_eq!(out.get("account_id").map(String::as_str), Some("acme"));
    }

    #[test]
    fn multi_dim_pairs_parse_and_compose() {
        let out = parse_dim_filters(Some("dim[account_id]=acme&dim[user_class]=paying"));
        assert_eq!(out.len(), 2);
        assert_eq!(out.get("account_id").map(String::as_str), Some("acme"));
        assert_eq!(out.get("user_class").map(String::as_str), Some("paying"));
    }

    #[test]
    fn non_dim_params_are_ignored() {
        // Surrounding `limit`/`from` are owned by `Query<AuditQuery>`;
        // the parser must not pull them into the dim map.
        let out = parse_dim_filters(Some(
            "limit=100&dim[account_id]=acme&from=2024-01-01T00:00:00Z",
        ));
        assert_eq!(out.len(), 1);
        assert_eq!(out.get("account_id").map(String::as_str), Some("acme"));
    }

    #[test]
    fn url_encoded_value_decodes() {
        // Space and `+` and `%20` all decode to ' '.
        let out = parse_dim_filters(Some("dim[plan]=Acme%20Premium&dim[region]=us+east"));
        assert_eq!(out.get("plan").map(String::as_str), Some("Acme Premium"));
        assert_eq!(out.get("region").map(String::as_str), Some("us east"));
    }

    #[test]
    fn last_value_wins_on_duplicate_key() {
        // Per spec § Out of scope — multi-value dim is disallowed; the
        // parser collapses duplicates to last-wins so the downstream
        // store sees a single equality predicate.
        let out = parse_dim_filters(Some("dim[account_id]=first&dim[account_id]=second"));
        assert_eq!(out.len(), 1);
        assert_eq!(out.get("account_id").map(String::as_str), Some("second"));
    }

    #[test]
    fn malformed_pairs_are_dropped_silently() {
        // No `=`, empty key, missing close-bracket — none should panic.
        let out = parse_dim_filters(Some("dim[=oops&dim]=bad&garbage&dim[ok]=fine"));
        assert_eq!(out.len(), 1);
        assert_eq!(out.get("ok").map(String::as_str), Some("fine"));
    }

    #[test]
    fn non_bracket_dim_key_is_ignored() {
        // `?dim=foo` (no bracket) doesn't match the wire shape; the
        // dim map stays empty. The handler's `Query<AuditQuery>` will
        // also reject it (no such field), but the parser is defensive
        // either way.
        let out = parse_dim_filters(Some("dim=foo"));
        assert!(out.is_empty());
    }
}

#[cfg(test)]
mod apply_scope_filter_tests {
    //! Pure-function tests for the per-row scope filter.
    //!
    //! These exercise the `allowed_projects` branch. The four cases below
    //! all use synthetic `AuditEvent` literals so the
    //! tests have no DB / network dependency.
    use super::apply_scope_filter;
    use agentum_core::models::audit::AuditEvent;
    use std::collections::HashSet;

    fn ev_with_project(project_id: Option<&str>) -> AuditEvent {
        AuditEvent {
            tenant_id: "t1".to_string(),
            project_id: project_id.map(|s| s.to_string()),
            ..AuditEvent::default()
        }
    }

    #[test]
    fn allowed_none_returns_all() {
        // `allowed = None` means tenant-wide audit access — no filter
        // applied. Rows with NULL project_id (e.g. tenant.settings
        // events) and rows pointing at any project should both pass
        // through untouched.
        let rows = vec![
            ev_with_project(None),
            ev_with_project(Some("p1")),
            ev_with_project(Some("p2")),
        ];
        let out = apply_scope_filter(rows, None, None, None);
        assert_eq!(out.len(), 3);
    }

    #[test]
    fn allowed_set_drops_other_projects() {
        // Operator can read p1 only — rows targeting p2 (or anything
        // else) must be dropped. Defends against the cross-project leak
        // that motivated this whole helper.
        let mut allowed = HashSet::new();
        allowed.insert("p1".to_string());
        let rows = vec![
            ev_with_project(Some("p1")),
            ev_with_project(Some("p2")),
            ev_with_project(Some("p3")),
        ];
        let out = apply_scope_filter(rows, None, None, Some(&allowed));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].project_id.as_deref(), Some("p1"));
    }

    #[test]
    fn allowed_set_drops_null_project_id() {
        // Strict-NULL policy: when an `allowed_projects` filter is in
        // force, rows with NULL project_id (legitimately tenant-wide or
        // historical) must NOT be visible to a project-scoped operator.
        let mut allowed = HashSet::new();
        allowed.insert("p1".to_string());
        let rows = vec![ev_with_project(None), ev_with_project(None)];
        let out = apply_scope_filter(rows, None, None, Some(&allowed));
        assert!(out.is_empty());
    }

    #[test]
    fn allowed_set_keeps_matching() {
        // Sanity inverse of `allowed_set_drops_other_projects`: every
        // row that *is* in the operator's allowed set survives.
        let mut allowed = HashSet::new();
        allowed.insert("p1".to_string());
        allowed.insert("p7".to_string());
        let rows = vec![
            ev_with_project(Some("p1")),
            ev_with_project(Some("p1")),
            ev_with_project(Some("p7")),
        ];
        let out = apply_scope_filter(rows, None, None, Some(&allowed));
        assert_eq!(out.len(), 3);
    }
}

#[cfg(test)]
mod allowed_projects_to_count_filter_tests {
    //! Unit tests for the helper that flattens the operator's
    //! `Option<HashSet<String>>` audit-scope into the three
    //! count-narrowing dispositions the handlers honour to keep
    //! `total == events.length` after `apply_scope_filter`.
    //!
    //! These pin the contract the three handlers in this file rely on:
    //! `query_audit`, `query_audit_workspace`, and `query_audit_for_agent`
    //! all compute `allowed_projects` BEFORE the `tokio::join!(count, query)`
    //! and route it through this helper. Without that parity, a project-
    //! scoped operator can observe `total > events.length` and infer the
    //! existence of rows in sibling projects (count-only leak).
    use super::{allowed_projects_to_count_filter, CountScopeDisposition};
    use std::collections::HashSet;

    #[test]
    fn none_returns_unrestricted() {
        // `None` = tenant-wide audit access (TenantAuditor / TenantOwner /
        // SuperAdmin). Handlers must add NO `project_id IN (…)` predicate.
        let out = allowed_projects_to_count_filter(None);
        assert!(matches!(out, CountScopeDisposition::Unrestricted));
    }

    #[test]
    fn some_empty_returns_empty_allowed_set() {
        // `Some(empty_set)` — operator has zero project grants. The
        // handler MUST short-circuit (return total=0, events=[]) rather
        // than pass an empty `Vec` down to `count`, otherwise the absent
        // predicate would let `count` return the tenant-wide total while
        // `apply_scope_filter` drops every row — the original leak.
        let allowed = HashSet::new();
        let out = allowed_projects_to_count_filter(Some(&allowed));
        assert!(matches!(out, CountScopeDisposition::EmptyAllowedSet));
    }

    #[test]
    fn some_one_returns_narrowed_singleton() {
        // The canonical project-scoped operator case: one grant. The
        // handler binds this as `project_id IN ('p1')` in count.
        let mut allowed = HashSet::new();
        allowed.insert("p1".to_string());
        let out = allowed_projects_to_count_filter(Some(&allowed));
        match out {
            CountScopeDisposition::Narrowed(v) => {
                assert_eq!(v.len(), 1);
                assert_eq!(v[0], "p1");
            }
            other => panic!(
                "expected Narrowed, got {:?}",
                std::mem::discriminant(&other)
            ),
        }
    }

    #[test]
    fn some_many_returns_narrowed_with_all_ids() {
        // Multiple project grants flatten to a Vec with all ids. Set
        // ordering is non-deterministic, so collect into a HashSet for
        // comparison.
        let mut allowed = HashSet::new();
        allowed.insert("p1".to_string());
        allowed.insert("p2".to_string());
        allowed.insert("p3".to_string());
        let out = allowed_projects_to_count_filter(Some(&allowed));
        match out {
            CountScopeDisposition::Narrowed(v) => {
                assert_eq!(v.len(), 3);
                let got: HashSet<String> = v.into_iter().collect();
                let want: HashSet<String> =
                    ["p1", "p2", "p3"].iter().map(|s| s.to_string()).collect();
                assert_eq!(got, want);
            }
            other => panic!(
                "expected Narrowed, got {:?}",
                std::mem::discriminant(&other)
            ),
        }
    }
}

#[cfg(test)]
mod redact_audit_response_body_tests {
    //! 2026-06-03 plan Task 2.2 — operator-vs-admin redaction wiring
    //! at the response-builder boundary. The unit-level coverage lives
    //! here (and not in `crates/agentum-integration-tests/tests/audit_redaction.rs`)
    //! because the store's `TryFrom<ClickHouseAuditRow> for AuditEvent`
    //! currently drops `before_value` / `after_value` on read; a
    //! synthetic body lets us pin the operator-vs-admin differential
    //! without depending on the round-trip carrying the field.
    use super::{alerts_rbac_enforce_enabled, redact_audit_response_body};
    use crate::middleware::auth::OperatorRole;
    use serde_json::json;

    /// Scrub-and-restore guard for `AGENTUM_ALERTS_RBAC_ENFORCE`.
    /// Required because the env var is process-global and the unset
    /// default test must run with the var truly absent.
    /// Serialises every test that touches the variable: the tests run on
    /// parallel threads and one setting `false` while another asserts
    /// redaction made the suite flaky.
    static ENFORCE_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct EnforceEnvGuard {
        prev: Option<String>,
        // Dropped after `Drop::drop` restores the variable.
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    impl EnforceEnvGuard {
        fn set(value: Option<&str>) -> Self {
            let lock = ENFORCE_ENV_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let prev = std::env::var("AGENTUM_ALERTS_RBAC_ENFORCE").ok();
            match value {
                Some(v) => std::env::set_var("AGENTUM_ALERTS_RBAC_ENFORCE", v),
                None => std::env::remove_var("AGENTUM_ALERTS_RBAC_ENFORCE"),
            }
            Self { prev, _lock: lock }
        }
    }

    impl Drop for EnforceEnvGuard {
        fn drop(&mut self) {
            match &self.prev {
                Some(v) => std::env::set_var("AGENTUM_ALERTS_RBAC_ENFORCE", v),
                None => std::env::remove_var("AGENTUM_ALERTS_RBAC_ENFORCE"),
            }
        }
    }

    fn sample_body() -> serde_json::Value {
        json!({
            "events": [
                {
                    "event_id": "evt-1",
                    "agent_id": "a1",
                    "tool": "echo",
                    "prompt": "user secret",
                    "tool_args": { "x": 1 },
                    "tool_input": "the input",
                    "tool_output": "the output",
                    "mcp_payload": { "kind": "secret" },
                    "before_value": { "k": "v0" },
                    "after_value": { "k": "v1" }
                },
                {
                    "event_id": "evt-2",
                    "agent_id": "a2",
                    "tool": "fetch",
                    "prompt": "another secret"
                }
            ],
            "total": 2,
            "offset": 0
        })
    }

    #[test]
    fn enforce_default_is_on_when_var_unset() {
        let _g = EnforceEnvGuard::set(None);
        assert!(
            alerts_rbac_enforce_enabled(),
            "default (unset) must enforce"
        );
    }

    #[test]
    fn enforce_disabled_only_for_literal_false() {
        let _g = EnforceEnvGuard::set(Some("false"));
        assert!(
            !alerts_rbac_enforce_enabled(),
            "literal \"false\" disables enforcement"
        );
    }

    #[test]
    fn enforce_any_other_value_keeps_enforcing() {
        for v in ["true", "1", "yes", "FALSE", "off", "", "0"] {
            let _g = EnforceEnvGuard::set(Some(v));
            assert!(
                alerts_rbac_enforce_enabled(),
                "value {v:?} must still enforce (only the literal \"false\" disables)"
            );
        }
    }

    #[test]
    fn operator_strips_body_fields_on_every_row() {
        let _g = EnforceEnvGuard::set(Some("true"));
        let mut body = sample_body();
        redact_audit_response_body(&mut body, OperatorRole::Operator);

        let arr = body["events"].as_array().expect("events array");
        for ev in arr {
            for field in [
                "prompt",
                "tool_args",
                "tool_input",
                "tool_output",
                "mcp_payload",
                "before_value",
                "after_value",
            ] {
                if ev.get(field).is_some() {
                    assert!(
                        ev[field].is_null(),
                        "field {field} on event {} must be JSON null for Operator; got {:?}",
                        ev["event_id"],
                        ev[field]
                    );
                }
            }
            // Metadata must survive.
            assert!(ev["agent_id"].is_string(), "agent_id preserved");
            assert!(ev["tool"].is_string(), "tool preserved");
        }
    }

    #[test]
    fn admin_response_body_unchanged() {
        let _g = EnforceEnvGuard::set(Some("true"));
        let mut body = sample_body();
        let before = body.clone();
        redact_audit_response_body(&mut body, OperatorRole::Admin);
        assert_eq!(body, before, "Admin must see the unredacted body verbatim");
    }

    #[test]
    fn owner_response_body_unchanged() {
        let _g = EnforceEnvGuard::set(Some("true"));
        let mut body = sample_body();
        let before = body.clone();
        redact_audit_response_body(&mut body, OperatorRole::Owner);
        assert_eq!(body, before, "Owner must see the unredacted body verbatim");
    }

    #[test]
    fn super_admin_response_body_unchanged() {
        let _g = EnforceEnvGuard::set(Some("true"));
        let mut body = sample_body();
        let before = body.clone();
        redact_audit_response_body(&mut body, OperatorRole::SuperAdmin);
        assert_eq!(
            body, before,
            "SuperAdmin must see the unredacted body verbatim"
        );
    }

    #[test]
    fn rollback_flag_false_disables_redaction_for_operator() {
        let _g = EnforceEnvGuard::set(Some("false"));
        let mut body = sample_body();
        let before = body.clone();
        redact_audit_response_body(&mut body, OperatorRole::Operator);
        assert_eq!(
            body, before,
            "AGENTUM_ALERTS_RBAC_ENFORCE=false must restore legacy raw-body behaviour"
        );
    }

    #[test]
    fn malformed_body_without_events_is_silent_noop() {
        // Defence-in-depth: a body that doesn't carry an `events`
        // array (or where it isn't an array) must not panic or
        // mutate. Mirrors the workspace no-`unwrap()` rule.
        let _g = EnforceEnvGuard::set(Some("true"));
        let mut body = json!({ "total": 0, "limit": 10, "offset": 0 });
        let before = body.clone();
        redact_audit_response_body(&mut body, OperatorRole::Operator);
        assert_eq!(body, before, "missing events array must no-op");

        let mut body2 = json!({ "events": "not-an-array" });
        let before2 = body2.clone();
        redact_audit_response_body(&mut body2, OperatorRole::Operator);
        assert_eq!(body2, before2, "non-array events must no-op");
    }
}

#[cfg(test)]
mod render_audit_event_governed_turn_tests {
    //! LOG-R1 — the JSON projection must expose the governed-turn telemetry +
    //! trace/policy-context fields that live on `AuditEvent` but were dropped
    //! before. Pure-function tests on `render_audit_event`; no DB / network.
    use super::render_audit_event;
    use agentum_core::models::audit::AuditEvent;
    use uuid::Uuid;

    #[test]
    fn new_fields_appear_with_their_values_when_set() {
        let gov_rev =
            Uuid::parse_str("11111111-1111-1111-1111-111111111111").expect("valid uuid literal");
        let hitl =
            Uuid::parse_str("22222222-2222-2222-2222-222222222222").expect("valid uuid literal");
        let ev = AuditEvent {
            decision_source: "proxy".to_string(),
            turn_id: Some("turn-abc".to_string()),
            governing_revision_id: Some(gov_rev),
            governing_revision_hash: Some("deadbeef".to_string()),
            latency_ms: Some(1234),
            prompt_tokens: Some(10),
            completion_tokens: Some(20),
            cost_usd: Some(0.0025),
            span_id: Some("00f067aa0ba902b7".to_string()),
            parent_span_id: Some("0000000000000001".to_string()),
            hitl_grant_id: Some(hitl),
            cache_hit: true,
            outcome_raw: Some("would_block".to_string()),
            pii_key_id: Some("abcd1234ef567890".to_string()),
            // SUC-UI-1a follow — identity/session pivot fields.
            agent_user_id: Some("user-alpha".to_string()),
            mcp_server_id: Some("srv-canonical-123".to_string()),
            user_tier: Some("pro".to_string()),
            ..AuditEvent::default()
        };

        let json = render_audit_event(&ev);

        assert_eq!(json["decision_source"], "proxy");
        assert_eq!(json["turn_id"], "turn-abc");
        assert_eq!(json["governing_revision_id"], gov_rev.to_string());
        assert_eq!(json["governing_revision_hash"], "deadbeef");
        assert_eq!(json["latency_ms"], 1234);
        assert_eq!(json["prompt_tokens"], 10);
        assert_eq!(json["completion_tokens"], 20);
        assert_eq!(json["cost_usd"], 0.0025);
        assert_eq!(json["span_id"], "00f067aa0ba902b7");
        assert_eq!(json["parent_span_id"], "0000000000000001");
        assert_eq!(json["hitl_grant_id"], hitl.to_string());
        assert_eq!(json["cache_hit"], true);
        assert_eq!(json["outcome_raw"], "would_block");
        assert_eq!(json["pii_key_id"], "abcd1234ef567890");
        // SUC-UI-1a follow — the identity/session pivot fields must project
        // into the response so the console list predicate + detail panel see
        // them (previously dropped despite being set on `AuditEvent`).
        assert_eq!(json["agent_user_id"], "user-alpha");
        assert_eq!(json["mcp_server_id"], "srv-canonical-123");
        assert_eq!(json["user_tier"], "pro");
    }

    #[test]
    fn optional_fields_are_null_and_scalars_defaulted_when_unset() {
        let ev = AuditEvent::default();
        let json = render_audit_event(&ev);

        // Optional fields render as JSON null when absent.
        for key in [
            "turn_id",
            "governing_revision_id",
            "governing_revision_hash",
            "latency_ms",
            "prompt_tokens",
            "completion_tokens",
            "cost_usd",
            "span_id",
            "parent_span_id",
            "hitl_grant_id",
            "outcome_raw",
            "pii_key_id",
            // SUC-UI-1a follow — identity/session pivot fields.
            "agent_user_id",
            "mcp_server_id",
            "user_tier",
        ] {
            assert!(
                json.get(key).is_some(),
                "{key} must be present in the projection"
            );
            assert!(json[key].is_null(), "{key} must be null when unset");
        }

        // `decision_source` is a plain String (empty by default), `cache_hit`
        // a bool (false by default) — they are not Options.
        assert_eq!(json["decision_source"], "");
        assert_eq!(json["cache_hit"], false);
    }
}

/// M1-B — the ClickHouse/integrity-ledger cross-check decision core.
///
/// These exercise the pure [`decide_bless`] logic without a DB (the DB-touching
/// bless route is exercised by the integration path); they cover the bless
/// scenarios the spec enumerates: a key WITH a verifying batch → Bless; a key
/// with NO verifying batch (never-used / DBA-planted) → Refuse; and the
/// fail-closed branches (wrong-key signature, malformed inputs).
#[cfg(test)]
mod anchor_bless_cross_check_tests {
    use super::{decide_bless, BlessDecision};
    use ed25519_dalek::{Signer, SigningKey};

    fn signing_key(byte: u8) -> SigningKey {
        SigningKey::from_bytes(&[byte; 32])
    }

    fn public_key_pem(sk: &SigningKey) -> String {
        format!(
            "-----BEGIN ED25519 PUBLIC KEY-----\n{}\n-----END ED25519 PUBLIC KEY-----",
            base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                sk.verifying_key().to_bytes()
            )
        )
    }

    fn sample_canonical() -> Vec<u8> {
        agentum_audit::canonical_row_bytes(
            "tenant-x",
            "merkle-root-abc",
            None,
            3,
            chrono::Utc::now(),
            chrono::Utc::now(),
            &[],
        )
    }

    // (a) a key row WITH a verifying batch it actually signed → Bless.
    #[test]
    fn key_with_verifying_batch_is_blessed() {
        let sk = signing_key(1);
        let canonical = sample_canonical();
        let sig = hex::encode(sk.sign(&canonical).to_bytes());
        let batches = vec![(canonical, sig)];
        assert_eq!(
            decide_bless(&public_key_pem(&sk), &batches),
            BlessDecision::Bless
        );
    }

    // (b) a key row with NO batches at all → REFUSED (never-used / DBA-planted).
    #[test]
    fn key_with_no_batches_is_refused() {
        let sk = signing_key(2);
        assert_eq!(
            decide_bless(&public_key_pem(&sk), &[]),
            BlessDecision::RefusedNoVerifyingBatch
        );
    }

    // A batch present but signed by a DIFFERENT key (the DBA-planted key never
    // produced a signature that verifies under ITS pubkey) → REFUSED.
    #[test]
    fn batch_signed_by_other_key_is_refused() {
        let planted = signing_key(3);
        let real_signer = signing_key(4);
        let canonical = sample_canonical();
        // The batch carries a signature made by a DIFFERENT key.
        let sig = hex::encode(real_signer.sign(&canonical).to_bytes());
        let batches = vec![(canonical, sig)];
        assert_eq!(
            decide_bless(&public_key_pem(&planted), &batches),
            BlessDecision::RefusedNoVerifyingBatch
        );
    }

    // Fail-closed: malformed signature hex / unparseable pubkey do not bless.
    #[test]
    fn malformed_inputs_fail_closed() {
        let sk = signing_key(5);
        let canonical = sample_canonical();
        // Malformed sig hex → skipped → no verifying batch → refuse.
        let batches = vec![(canonical.clone(), "not-hex".to_string())];
        assert_eq!(
            decide_bless(&public_key_pem(&sk), &batches),
            BlessDecision::RefusedNoVerifyingBatch
        );
        // Unparseable pubkey → refuse even with an otherwise-valid signature.
        let good_sig = hex::encode(sk.sign(&canonical).to_bytes());
        assert_eq!(
            decide_bless("not-a-pem", &[(canonical, good_sig)]),
            BlessDecision::RefusedNoVerifyingBatch
        );
    }

    // A key with a mix: one non-verifying batch and one verifying → Bless (≥1).
    #[test]
    fn any_verifying_batch_blesses() {
        let sk = signing_key(6);
        let other = signing_key(7);
        let c1 = agentum_audit::canonical_row_bytes(
            "t",
            "root-1",
            None,
            1,
            chrono::Utc::now(),
            chrono::Utc::now(),
            &[],
        );
        let c2 = agentum_audit::canonical_row_bytes(
            "t",
            "root-2",
            None,
            1,
            chrono::Utc::now(),
            chrono::Utc::now(),
            &[],
        );
        let batches = vec![
            (c1.clone(), hex::encode(other.sign(&c1).to_bytes())), // wrong key
            (c2.clone(), hex::encode(sk.sign(&c2).to_bytes())),    // right key
        ];
        assert_eq!(
            decide_bless(&public_key_pem(&sk), &batches),
            BlessDecision::Bless
        );
    }
}

/// M1-E external-root-witness: the verify-time classification + report shape.
/// The fetch/parse mechanics (Rekor GET, S3 parse) are covered by wiremock/pure
/// tests in `agentum-audit::anchor`; here we prove the load-bearing verify-side
/// decisions: (a) verified-match, (b) MISMATCH → tamper break, (c) unavailable
/// → non-fatal, plus the roll-up summary.
#[cfg(test)]
mod external_witness_tests {
    use super::*;

    #[test]
    fn classify_verified_when_external_matches_db() {
        // (a) fetch OK + external root == DB root → verified.
        let w = classify_witness_fetch(Ok(Some("ROOT_A".to_string())), "ROOT_A");
        assert_eq!(w, ExternalWitness::Verified);
    }

    #[test]
    fn classify_mismatch_when_external_differs_from_db() {
        // (b) THE proof: a DBA changed the DB merkle_root so it differs from the
        // immutable external witness → mismatch (STRONG tamper).
        let w = classify_witness_fetch(Ok(Some("EXTERNAL_ROOT".to_string())), "TAMPERED_DB_ROOT");
        assert_eq!(w, ExternalWitness::Mismatch);
    }

    #[test]
    fn classify_unavailable_on_fetch_error_never_mismatch() {
        // (c) store unreachable → unavailable, NOT mismatch, NOT a hard failure.
        let w = classify_witness_fetch(
            Err(agentum_audit::AnchorError::Transport("down".to_string())),
            "ANY_ROOT",
        );
        assert_eq!(w, ExternalWitness::Unavailable);
        // A missing locator (Ok(None)) is also informational, not a mismatch.
        let w2 = classify_witness_fetch(Ok(None), "ANY_ROOT");
        assert_eq!(w2, ExternalWitness::Unavailable);
    }

    #[test]
    fn mismatch_flags_batch_tampered_in_verify_response() {
        // The verify handler's post-loop logic: any Mismatch → a hard
        // `external_witness_mismatch` break naming the offending batch.
        let witnesses = vec![
            (10i64, ExternalWitness::Verified),
            (11i64, ExternalWitness::Mismatch),
            (12i64, ExternalWitness::Unavailable),
        ];
        let (per_batch, summary) = witness_report(&witnesses);

        // Roll-up counts.
        assert_eq!(summary["verified"], 1);
        assert_eq!(summary["mismatch"], 1);
        assert_eq!(summary["unavailable"], 1);
        assert_eq!(summary["not_anchored"], 0);
        assert_eq!(summary["disabled"], 0);

        // The mismatch is detected and would drive valid:false at batch 11 — this
        // mirrors the handler's `find(|(_, w)| *w == Mismatch)` break path.
        let break_batch = witnesses
            .iter()
            .find(|(_, w)| *w == ExternalWitness::Mismatch)
            .map(|(b, _)| *b);
        assert_eq!(break_batch, Some(11));

        // Per-batch array carries the string statuses.
        let arr = per_batch.as_array().unwrap();
        assert_eq!(arr[1]["batch_id"], 11);
        assert_eq!(arr[1]["external_witness"], "mismatch");
    }

    #[test]
    fn witness_status_strings_are_stable() {
        // (d) not_anchored + (e) disabled surface as their stable status strings.
        assert_eq!(ExternalWitness::NotAnchored.as_str(), "not_anchored");
        assert_eq!(ExternalWitness::Disabled.as_str(), "disabled");
        assert_eq!(ExternalWitness::Verified.as_str(), "verified");
        assert_eq!(ExternalWitness::Mismatch.as_str(), "mismatch");
        assert_eq!(ExternalWitness::Unavailable.as_str(), "unavailable");
    }

    #[test]
    fn no_mismatch_means_no_break() {
        // Clean/unavailable/not_anchored/disabled mix → no mismatch → no break.
        let witnesses = vec![
            (1i64, ExternalWitness::Verified),
            (2i64, ExternalWitness::NotAnchored),
            (3i64, ExternalWitness::Disabled),
            (4i64, ExternalWitness::Unavailable),
        ];
        assert!(!witnesses
            .iter()
            .any(|(_, w)| *w == ExternalWitness::Mismatch));
        let (_, summary) = witness_report(&witnesses);
        assert_eq!(summary["mismatch"], 0);
    }
}

#[cfg(test)]
mod u2_feed_refine_tests {
    //! U2 (AUD-1 / AUD-2) — request → [`AuditFeedRefine`] mapping.
    use super::feed_refine;

    #[test]
    fn simulations_hidden_by_default() {
        let r = feed_refine(None, false, None, &[]).expect("ok");
        assert!(r.hide_simulations);
        assert!(r.text.is_none());
    }

    #[test]
    fn simulations_shown_when_asked_or_filtered_by_type() {
        assert!(
            !feed_refine(None, true, None, &[])
                .expect("ok")
                .hide_simulations
        );
        assert!(
            !feed_refine(None, false, Some("policy_simulated"), &[])
                .expect("ok")
                .hide_simulations
        );
        let types = vec![
            "decision_emitted".to_string(),
            "policy_simulated".to_string(),
        ];
        assert!(
            !feed_refine(None, false, None, &types)
                .expect("ok")
                .hide_simulations
        );
        // Filtering by another type keeps them hidden.
        assert!(
            feed_refine(None, false, Some("state_transition"), &[])
                .expect("ok")
                .hide_simulations
        );
    }

    #[test]
    fn search_text_is_trimmed_blank_ignored_and_bounded() {
        assert_eq!(
            feed_refine(Some("  curl "), false, None, &[])
                .expect("ok")
                .text
                .as_deref(),
            Some("curl")
        );
        assert!(feed_refine(Some("   "), false, None, &[])
            .expect("ok")
            .text
            .is_none());
        let long = "x".repeat(agentum_audit::store::MAX_FEED_SEARCH_CHARS + 1);
        assert!(feed_refine(Some(&long), false, None, &[]).is_err());
        assert!(feed_refine(Some("a\u{0}b"), false, None, &[]).is_err());
    }
}

#[cfg(test)]
mod r99_project_timeline_tests {
    use super::*;
    use agentum_audit::store::RefinedTimelineBucket;

    /// Parse a query string exactly as the axum `Query` extractor does.
    fn qs_parse<T: serde::de::DeserializeOwned>(qs: &str) -> Result<T, String> {
        let uri: axum::http::Uri = format!("/t?{qs}").parse().map_err(|e| format!("{e}"))?;
        Query::<T>::try_from_uri(&uri)
            .map(|q| q.0)
            .map_err(|e| e.to_string())
    }

    const QS: &str = "agent_id=44444444-4444-4444-4444-444444444444\
        &event_type=policy_deny&q=rm%20-rf&decision_source=proxy\
        &from=2026-10-10T00:00:00Z&to=2026-10-11T00:00:00Z\
        &bucket=day&outcomes=blocked,Filtered&outcome=block\
        &risk_min=0.6&risk_bands=0-25,75-100\
        &agent_ids=44444444-4444-4444-4444-444444444444";

    #[test]
    fn list_and_timeline_params_parse_from_one_query_string() {
        let list: AuditQuery = qs_parse(QS).expect("list query");
        assert_eq!(list.event_type.as_deref(), Some("policy_deny"));
        assert_eq!(list.q.as_deref(), Some("rm -rf"));
        assert_eq!(list.decision_source.as_deref(), Some("proxy"));
        assert!(list.from.is_some() && list.to.is_some());

        let tq: ProjectTimelineQuery = qs_parse(QS).expect("timeline query");
        assert_eq!(tq.bucket, "day");
        let facets = parse_timeline_facets(&tq).expect("facets");
        assert_eq!(facets.outcomes, vec!["blocked", "filtered"]);
        assert_eq!(facets.outcome.as_deref(), Some("block"));
        assert_eq!(facets.risk_min, Some(0.6));
        assert_eq!(facets.risk_bands, vec!["0-25", "75-100"]);
        assert_eq!(facets.agent_ids.len(), 1);

        let dims = parse_dim_filters(Some(&format!("{QS}&dim[account_id]=acme")));
        assert_eq!(dims.get("account_id").map(String::as_str), Some("acme"));
    }

    #[test]
    fn timeline_defaults_to_hour_bucket_without_facets() {
        let tq: ProjectTimelineQuery = qs_parse("").expect("empty");
        assert_eq!(tq.bucket, "hour");
        assert_eq!(
            parse_timeline_facets(&tq).expect("facets"),
            ParsedTimelineFacets::default()
        );
    }

    #[test]
    fn invalid_facets_are_bad_requests() {
        for qs in [
            "outcomes=blocked'%20OR%201=1",
            "outcome=a;b",
            "risk_bands=0-100",
            "agent_ids=not-a-uuid!",
            "risk_min=NaN",
        ] {
            let tq: ProjectTimelineQuery = qs_parse(qs).expect(qs);
            let err = parse_timeline_facets(&tq).expect_err(qs);
            assert!(
                matches!(&err.0, AgentumError::BadRequest(m) if m == "invalid_timeline_facet"),
                "{qs}: {err:?}"
            );
        }
    }

    #[test]
    fn path_scope_wins_over_conflicting_query_params() {
        let ws = "22222222-2222-2222-2222-222222222222";
        let p = "33333333-3333-3333-3333-333333333333";
        let ok: AuditQuery =
            qs_parse(&format!("workspace_id={ws}&project_id={p}"))
                .expect("q");
        assert!(reject_conflicting_scope_params(&ok, ws, p).is_ok());
        let sibling: AuditQuery = qs_parse(
            "project_id=99999999-9999-9999-9999-999999999999",
        )
        .expect("q");
        assert!(reject_conflicting_scope_params(&sibling, ws, p).is_err());
        let other_ws: AuditQuery = qs_parse(
            "workspace_id=99999999-9999-9999-9999-999999999999",
        )
        .expect("q");
        assert!(reject_conflicting_scope_params(&other_ws, ws, p).is_err());
    }

    #[test]
    fn window_whitelists_bucket_and_defaults_per_width() {
        let now = Utc::now();
        let (b, from, to) = timeline_window("minute; DROP", None, None, now);
        assert_eq!(b, "hour");
        assert_eq!(to, now);
        assert_eq!(now - from, chrono::Duration::hours(24));
        let (b, from, _) = timeline_window("week", None, None, now);
        assert_eq!(b, "week");
        assert_eq!(now - from, chrono::Duration::days(30));
    }

    fn row(ts: &str, events: i64, denies: i64, flagged: i64) -> RefinedTimelineBucket {
        RefinedTimelineBucket {
            bucket: ts.to_string(),
            events,
            avg_risk: 0.5,
            denies,
            flagged,
            data_redacted: 0,
        }
    }

    #[test]
    fn response_shape_carries_totals_and_peak() {
        let now = Utc::now();
        let rows = [
            row("2026-10-10 10:00:00", 3, 1, 0),
            row("2026-10-10 11:00:00", 7, 2, 1),
            row("2026-10-10 12:00:00", 7, 0, 4),
        ];
        let v = shape_project_timeline("p1", "hour", now, now, &rows);
        assert_eq!(v["project_id"], "p1");
        assert_eq!(v["bucket"], "hour");
        assert_eq!(v["total_events"], 17);
        assert_eq!(v["total_denies"], 3);
        assert_eq!(v["total_flagged"], 5);
        // Ties resolve to the earliest bucket.
        assert_eq!(v["peak"]["ts"], "2026-10-10 11:00:00");
        assert_eq!(v["peak"]["events"], 7);
        let b = &v["buckets"][1];
        for key in ["ts", "events", "avg_risk", "denies", "flagged", "data_redacted"] {
            assert!(b.get(key).is_some(), "bucket missing {key}");
        }
        assert!(v["window"]["from"].is_string());
    }

    #[test]
    fn empty_response_has_null_peak_and_zero_totals() {
        let now = Utc::now();
        let v = shape_project_timeline("p1", "hour", now, now, &[]);
        assert_eq!(v["total_events"], 0);
        assert!(v["peak"].is_null());
        assert_eq!(v["buckets"].as_array().map(Vec::len), Some(0));
    }
}

/// Agent-scoped API keys are stored with their creator's email and role; the
/// audit reads must not hand them the creator's audit log. The creator's own
/// unscoped key reads exactly what it did before. DB-backed (Postgres +
/// ClickHouse); skips when the data tier is unreachable.
#[cfg(test)]
mod agent_scoped_key_audit_read_tests {
    use super::*;
    use crate::routes::launcher::agent_key_harness::{seed, state_or_skip};

    fn audit_query() -> AuditQuery {
        serde_json::from_value(serde_json::json!({})).expect("empty audit query")
    }

    fn is_forbidden<T>(r: &Result<T, ApiError>) -> bool {
        matches!(r, Err(ApiError(AgentumError::PermissionDenied(_))))
    }

    #[tokio::test]
    async fn audit_reads_refuse_agent_scoped_key_of_powerful_creator() {
        let Some(state) = state_or_skip("audit_reads_scoped_key").await else {
            return;
        };
        let fx = seed(&state).await;

        // The scoped key (role Owner; creator holds TenantOwner +
        // WorkspaceOwner) reads neither the project feed nor its own
        // agent's audit trail.
        let r = query_audit(
            State(state.clone()),
            Extension(fx.scoped_op()),
            Path((fx.workspace_id, fx.agent_project_id)),
            Query(audit_query()),
            RawQuery(None),
        )
        .await;
        assert!(is_forbidden(&r), "scoped key read the project audit feed");
        let r = query_audit_for_agent(
            State(state.clone()),
            Extension(fx.scoped_op()),
            Path(fx.sdk_agent_id.clone()),
            Query(audit_query()),
            RawQuery(None),
        )
        .await;
        assert!(is_forbidden(&r), "scoped key read its agent's audit trail");

        // Seed one event on the agent's project; without ClickHouse the
        // unscoped half has nothing to compare against.
        let event_id = Uuid::new_v4();
        let ev = AuditEvent {
            event_id,
            event_type: AuditEventType::PolicyAllow,
            ts: Utc::now(),
            tenant_id: fx.tenant_id.clone(),
            agent_id: fx.sdk_agent_id.clone(),
            session_id: "secreads-session".into(),
            actor: "secreads".into(),
            tool: "secreads_tool".into(),
            resource: "/secreads".into(),
            outcome: "allow".into(),
            workspace_id: Some(fx.workspace_id.to_string()),
            project_id: Some(fx.agent_project_id.to_string()),
            detail: serde_json::json!({}),
            ..AuditEvent::default()
        };
        if let Err(e) = state.audit_store.write_batch(&[ev]).await {
            eprintln!("skip unscoped half: ClickHouse write failed ({e})");
            return;
        }

        // The creator's unscoped key sees the event (ClickHouse async inserts
        // may lag a moment).
        let want = event_id.to_string();
        let mut seen = false;
        for _ in 0..25 {
            let Json(body) = query_audit(
                State(state.clone()),
                Extension(fx.unscoped_op()),
                Path((fx.workspace_id, fx.agent_project_id)),
                Query(audit_query()),
                RawQuery(None),
            )
            .await
            .expect("unscoped owner key reads the project audit feed");
            seen = body["events"]
                .as_array()
                .is_some_and(|evs| evs.iter().any(|e| e["event_id"] == want));
            if seen {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        assert!(seen, "unscoped owner key lost the project's audit event");
    }
}
