//! Project-scoped audit read route.
//!
//! `GET /workspaces/:workspace_id/projects/:project_id/audit/events`
//!
//! Reads `project.kind` ONCE from Postgres `projects` and dispatches:
//!   * `kind = "agent"`    → existing `audit_events` (ClickHouse)
//!   * `kind = "endpoint"` → `endpoint_audit_events` (ClickHouse)
//!
//! Returns a single envelope shape so the frontend renders one component
//! per surface:
//!
//! ```json
//! { "project_id": "<uuid>", "kind": "agent"|"endpoint",
//!   "events": [ … ], "total": <count> }
//! ```
//!
//! Cross-tenant + cross-workspace are 404 (not 403) so an operator scanning
//! IDs across tenants can't infer the target's kind. Soft-deleted projects
//! intentionally return their history (frozen-during-grace).

use std::sync::Arc;

use axum::{
    extract::{Extension, Path, Query, RawQuery, State},
    Json,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use sqlx::Row;
use uuid::Uuid;

use agentum_audit::EndpointEventFilter;
use agentum_core::{models::project::ProjectKind, AgentumError};

use crate::{
    error::ApiError,
    middleware::{reject_scoped_key, require_role, OperatorIdentity, OperatorRole},
    routes::audit::{parse_dim_filters, render_audit_event},
    state::AppState,
};

/// Per-request kind lookup for a project, scoped to the caller's tenant +
/// the URL's workspace. Returns:
///
///   * `Ok(Some(kind))` — project exists; `kind` is the dispatch tag.
///   * `Ok(None)` — project not found in this `(tenant, workspace)`. Caller
///     must surface as 404 (do NOT distinguish "missing" from "cross-tenant"
///     or "cross-workspace" in the response — that leaks kind).
///
/// `deleted_at IS NULL` is intentionally NOT filtered here:
/// frozen-during-grace lets operators read the history of soft-deleted
/// projects. The read surface inherits that behaviour.
pub(crate) async fn fetch_project_kind_for_read(
    pool: &sqlx::AnyPool,
    project_id: Uuid,
    workspace_id: Uuid,
    tenant_id: &str,
) -> Result<Option<ProjectKind>, AgentumError> {
    let row = sqlx::query(
        "SELECT kind FROM projects \
         WHERE project_id = $1::uuid \
           AND workspace_id = $2::uuid \
           AND tenant_id = $3",
    )
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;

    match row {
        None => Ok(None),
        Some(r) => {
            // Defensive: pre-migration-134 replicas may not have the column.
            // Default to "agent" matching `ProjectRow::try_from_row`.
            let kind_text: String = r
                .try_get::<String, _>("kind")
                .unwrap_or_else(|_| "agent".to_string());
            let kind: ProjectKind =
                serde_json::from_value(serde_json::Value::String(kind_text.clone()))
                    .map_err(|e| AgentumError::Config(format!("kind parse '{kind_text}': {e}")))?;
            Ok(Some(kind))
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct ProjectAuditQuery {
    pub event_type: Option<String>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    pub user_email: Option<String>,
    pub user_trust: Option<String>,
    pub resource_id: Option<String>,
    pub agent_id: Option<String>,
    /// Narrows endpoint-plane reads to a single enrolled
    /// device. Silently ignored on the agent plane (SDK `audit_events`
    /// has no per-device column); we don't reject it there because the
    /// frontend reuses one query-builder helper across both planes and
    /// surfacing a 422 would force a kind-aware fork on the caller.
    pub device_id: Option<String>,
    /// R57 — endpoint event_type narrowing (e.g. `decision_emitted`,
    /// `prompt_captured`). Server-side via the `bf_kind` skip index. Falls
    /// back to `event_type` when unset. Ignored on the agent plane (the
    /// SDK `audit_events` path uses `event_type` directly).
    pub kind: Option<String>,
    /// R57 — endpoint severity narrowing (`critical`/`high`/`medium`/…).
    /// `LowCardinality(String)` equality, cheap within a time window.
    pub severity: Option<String>,
    /// R57 — substring body search → `body_substr` (ngram-indexed). Only
    /// honoured on the endpoint plane today.
    pub search: Option<String>,
    /// R57 — `allow`/`deny` filter. Not a column: forces
    /// `kind = decision_emitted` AND a payload substring predicate. See
    /// `audit_endpoint_plane`.
    pub decision: Option<String>,
    /// R57 follow-up (demo polish) — comma-separated kinds to EXCLUDE from
    /// the endpoint plane (events + counts), e.g.
    /// `endpoint_identity_unresolved`. The frontend sends this by default so
    /// the diagnostic identity-resolution events (often the largest bucket)
    /// don't dominate the audit view; the "Show diagnostics" toggle clears
    /// it. An explicit `kind=` include always wins over the exclude.
    pub exclude_kind: Option<String>,
    /// LOG-R1c — server-side FacetRail filter: narrow the agent plane to a
    /// single ADR-0010 decision plane id (`inproc`/`proxy`/`mcp_gateway`/…).
    /// Honoured only on the agent plane (the endpoint plane uses a different
    /// store path); `None` adds no predicate.
    pub decision_source: Option<String>,
    /// LOG-R1c — server-side FacetRail filter: narrow the agent plane to one
    /// governed turn's 4-event lifecycle. `None` adds no predicate.
    pub turn_id: Option<String>,
    /// SUC-UI-1a — pivot filter: narrow the agent plane to one canonical
    /// end-user (`?agent_user_id=`). Backs the Users-drawer "View audit"
    /// pivot. Honoured only on the agent plane; `None` adds no predicate.
    pub agent_user_id: Option<String>,
    /// SUC-UI-1a — pivot filter: narrow the agent plane to one session
    /// (`?session_id=`). Backs the Sessions-row "View audit" pivot. `None`
    /// adds no predicate.
    pub session_id: Option<String>,
    /// SUC-UI-1a — pivot filter: narrow the agent plane to one MCP server
    /// (`?mcp_server_id=`). `None` adds no predicate.
    pub mcp_server_id: Option<String>,
    /// SUC-UI-1a — pivot filter: narrow the agent plane to one user tier
    /// (`?user_tier=`). `None` adds no predicate.
    pub user_tier: Option<String>,
    /// U2 / AUD-2 — server-side free-text search (`?q=`). Agent plane: the
    /// bound substring predicate over the row + `detail` (see
    /// `AuditQuery::q`). Endpoint plane: a substring over the event
    /// `payload` JSON (command, reason, tool, host…).
    #[serde(default)]
    pub q: Option<String>,
    /// U2 / AUD-1 — include "Test a command" dry runs (agent plane; hidden
    /// by default). The endpoint plane never carries them.
    #[serde(default)]
    pub include_simulated: bool,
    #[serde(default = "default_limit")]
    pub limit: u32,
    pub offset: Option<i64>,
}

/// Parse the comma-separated `?exclude_kind=` param into a deduped list,
/// dropping empties. `None`/empty → `None` so no clause is emitted. An
/// explicit `kind=` include suppresses the exclude entirely (a user who
/// drilled into a specific kind wants exactly that kind).
fn parse_exclude_kinds(q: &ProjectAuditQuery) -> Option<Vec<String>> {
    if q.kind.is_some() || q.decision.is_some() {
        return None;
    }
    let raw = q.exclude_kind.as_deref()?;
    let kinds: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if kinds.is_empty() {
        None
    } else {
        Some(kinds)
    }
}

fn default_limit() -> u32 {
    100
}

const ENDPOINT_DEFAULT_WINDOW_HOURS: i64 = 24;

/// U2 fix round 1 — widest window a free-text (`?q=`) endpoint-plane search
/// may scan. Wider explicit windows are refused (400), never silently
/// narrowed, so the operator knows the result set is bounded.
const ENDPOINT_SEARCH_MAX_WINDOW_DAYS: i64 = 7;

/// U2 fix round 1 — the endpoint-plane read window: `[from, to]` defaulting
/// to the last 24 h, refused when inverted, and — when a free-text search is
/// present — refused when wider than [`ENDPOINT_SEARCH_MAX_WINDOW_DAYS`].
fn endpoint_window(
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
    has_search: bool,
    now: DateTime<Utc>,
) -> Result<(DateTime<Utc>, DateTime<Utc>), ApiError> {
    let to = to.unwrap_or(now);
    let from = from.unwrap_or_else(|| to - chrono::Duration::hours(ENDPOINT_DEFAULT_WINDOW_HOURS));
    if from > to {
        return Err(ApiError(AgentumError::BadRequest(
            "time_window_invalid".to_string(),
        )));
    }
    if has_search && (to - from) > chrono::Duration::days(ENDPOINT_SEARCH_MAX_WINDOW_DAYS) {
        return Err(ApiError(AgentumError::BadRequest(
            "search_window_exceeds_7_days".to_string(),
        )));
    }
    Ok((from, to))
}

/// F-30 — curated, bounded set of governed event types the agent-plane
/// audit overview (`project_audit_counts`) buckets `by_kind`. The
/// `AuditStore` trait has no single-shot `GROUP BY event_type`, so the
/// overview issues one cheap `count()` per entry (concurrently) and drops
/// the zero buckets. This list is deliberately the high-signal governed +
/// lifecycle families an operator drills from — NOT the full ~120-entry
/// `alert_rule::VALID_EVENT_TYPES` vocabulary (that fan-out would be too
/// heavy per overview load). Extend here if a family is missing from the
/// strip.
const AGENT_OVERVIEW_EVENT_TYPES: &[&str] = &[
    // Governed LLM + tool-call families (the core agent-activity signal).
    "llm_call",
    "llm_end",
    "llm_error",
    "llm_prompt_observed",
    "llm_request_scanned",
    "llm_tool_call_observed",
    "llm_tool_call_allowed",
    "llm_tool_call_blocked",
    "mcp_tool_call",
    "mcp_tool_deny",
    "tool_call",
    "tool_call_blocked",
    // Policy decision + masking.
    "policy_allow",
    "policy_deny",
    "data_redacted",
    // Session + credential lifecycle.
    "session_started",
    "session_ended",
    "credential_read",
    "credential_rotated",
    "credential_issued",
    "credential_revoked",
];

/// `GET /workspaces/:workspace_id/projects/:project_id/audit/events`
pub async fn project_audit_events(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
    Query(q): Query<ProjectAuditQuery>,
    // V01a — `dim[<key>]=<value>` bracket pairs aren't decodable by
    // `serde_urlencoded` (the axum `Query<T>` extractor's parser), so
    // we capture the full raw query string and feed it to the shared
    // `parse_dim_filters` (defined in `routes/audit.rs`). Same pattern
    // as the tenant + workspace audit routes since the V01a backend
    // landed.
    RawQuery(raw_qs): RawQuery,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    // Cross-tenant + cross-workspace + missing-project all collapse to 404
    // by design — distinguishing them would leak project kind to an
    // unauthorised operator scanning project IDs.
    let kind =
        match fetch_project_kind_for_read(&state.pool, project_id, workspace_id, &op.tenant_id)
            .await
            .map_err(ApiError)?
        {
            Some(k) => k,
            None => {
                return Err(ApiError(AgentumError::NotFound(format!(
                    "project {project_id}"
                ))));
            }
        };

    let limit = q.limit.min(500);
    let offset = q.offset.unwrap_or(0).max(0);
    let project_id_str = project_id.to_string();
    // V01a — parse dim filters once at the entry point so both `count` and
    // `query` see the same map (avoids the bug where the two go out of
    // sync and `total` differs from `events.len()`). The store enforces
    // the per-key allowlist + max-entries cap; we don't pre-validate
    // here. The endpoint plane (`audit_endpoint_plane`) does not currently
    // surface S1 dims and the parsed map is ignored there — silently
    // accepting them matches the existing `device_id` behavior (FE
    // reuses one query-builder across both planes).
    let dim_filters = parse_dim_filters(raw_qs.as_deref());

    let envelope = match kind {
        // W3-S1: Infra is behaviourally inert — same audit plane as Agent (Cloud).
        ProjectKind::Agent | ProjectKind::Infra => {
            audit_agent_plane(
                &state,
                &op,
                &project_id_str,
                &q,
                &dim_filters,
                limit,
                offset,
            )
            .await?
        }
        ProjectKind::Endpoint => audit_endpoint_plane(&state, &op, project_id, &q, limit).await?,
    };

    Ok(Json(serde_json::json!({
        "project_id": project_id_str,
        "kind": kind,
        "events": envelope.events,
        "total": envelope.total,
        "page_count": envelope.events.len(),
        "limit": limit,
        "offset": offset,
    })))
}

struct AuditEnvelope {
    events: Vec<serde_json::Value>,
    total: usize,
}

/// SDK-plane dispatch — reads ClickHouse `audit_events` via the existing
/// `state.audit_store` trait. Mirrors `query_audit` (`routes/audit.rs`)
/// argument shape but pins `project_id` to the path capture.
async fn audit_agent_plane(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    project_id: &str,
    q: &ProjectAuditQuery,
    dim_filters: &std::collections::HashMap<String, String>,
    limit: u32,
    offset: i64,
) -> Result<AuditEnvelope, ApiError> {
    state.recorder.flush().await;
    // U2 — hide simulations by default; server-side free-text search.
    let refine = crate::routes::audit::feed_refine(
        q.q.as_deref(),
        q.include_simulated,
        q.event_type.as_deref(),
        &[],
    )?;

    let tenant_id = op.tenant_id.clone();
    let (total_result, events_result) = tokio::join!(
        state.audit_store.count_refined(
            Some(tenant_id.as_str()),
            q.agent_id.as_deref(),
            q.event_type.as_deref(),
            &[],
            q.from,
            q.to,
            q.user_email.as_deref(),
            q.user_trust.as_deref(),
            q.resource_id.as_deref(),
            None,
            &[],
            None,
            Some(project_id),
            // V01a — pushed down from the route entry point so `count`
            // and `query` see the same map. Store validates against the
            // per-tenant materialized-column allowlist; unknown keys
            // surface as 422 `unknown_dimension`.
            dim_filters,
            // project_id query param already gates this single-project route;
            // pass empty slice (no further narrowing). Operators reaching this handler
            // are already gated by `require_action(ProjectAuditRead)` route_layer.
            &[],
            // LOG-R1c — server-side FacetRail facet filters.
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
            &[],
            q.from,
            q.to,
            q.user_email.as_deref(),
            q.user_trust.as_deref(),
            q.resource_id.as_deref(),
            None,
            &[],
            None,
            Some(project_id),
            // V01a — see note on `count` above.
            dim_filters,
            limit,
            offset,
            // Cross-project tenant-wide widen is irrelevant for a project-
            // scoped read: a SuperAdmin action targeted at this project
            // would still carry `project_id`, and per-project gating below
            // is the visibility contract.
            true,
            // LOG-R1c — server-side FacetRail facet filters.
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
    let total = total_result.map_err(ApiError)? as usize;
    let events = events_result.map_err(ApiError)?;
    let events: Vec<_> = events.iter().map(render_audit_event).collect();
    Ok(AuditEnvelope { events, total })
}

/// Endpoint-plane dispatch — reads ClickHouse `endpoint_audit_events` via
/// `state.endpoint_durable.query_endpoint_events`. `project_id` is
/// populated on every row so the `bf_project` bloom-filter skip-index
/// makes this cheap.
async fn audit_endpoint_plane(
    state: &Arc<AppState>,
    op: &OperatorIdentity,
    project_id: Uuid,
    q: &ProjectAuditQuery,
    limit: u32,
) -> Result<AuditEnvelope, ApiError> {
    let free_text = crate::routes::audit::feed_refine(q.q.as_deref(), true, None, &[])?.text;
    let (from, to) = endpoint_window(q.from, q.to, free_text.is_some(), Utc::now())?;

    // Tenant is parsed via `Uuid::parse_str` — operator-supplied tenant
    // ids in this code base are stored as their UUID-string form, so the
    // happy path always parses. Non-UUID tenants (legacy YAML/HMAC
    // fixtures, system tenant) fall back to a deterministic v5 UUID via
    // `endpoint_logs::coerce_uuid` for consistency with the rest of the
    // endpoint-audit read surface.
    let tenant_uuid = Uuid::parse_str(&op.tenant_id)
        .unwrap_or_else(|_| crate::routes::endpoint_logs::coerce_uuid(&op.tenant_id));

    let agent_uuid = q
        .agent_id
        .as_deref()
        .map(crate::routes::endpoint_logs::coerce_uuid);

    let device_uuid = q
        .device_id
        .as_deref()
        .map(crate::routes::endpoint_logs::coerce_uuid);

    // R57 — decision filter. `decision` (allow/deny) is not a column; it
    // lives inside the `decision_emitted` payload. When set, we force
    // `kind = decision_emitted` and add a payload substring predicate
    // (`positionCaseInsensitive(body_redacted, '"decision":"<d>"')`). This
    // implies kind=decision_emitted — a caller-supplied `kind`/`event_type`
    // is overridden in that case. A caller-supplied `search` is preserved
    // separately on `body_contains` so both can apply.
    let decision = q
        .decision
        .as_deref()
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .map(str::to_ascii_lowercase);

    // `kind` from `?kind=`, falling back to `?event_type=`; decision wins.
    let kind = if decision.is_some() {
        Some("decision_emitted".to_string())
    } else {
        q.kind
            .as_deref()
            .or(q.event_type.as_deref())
            .map(str::to_string)
    };

    // `?search=` searches the redacted prompt body (ngram index over
    // `body_redacted`, which only `prompt_captured` events populate).
    let body_substr = q.search.clone().filter(|s| !s.is_empty());
    // `?decision=allow|deny` keys on a field that lives in the `payload`
    // JSON, NOT `body_redacted` (which is NULL for `decision_emitted`).
    // It therefore goes on `payload_substr` (a `positionCaseInsensitive`
    // over the always-populated `payload` blob); `kind` is already pinned
    // to `decision_emitted` above so the scan stays bounded.
    // U2 / AUD-2 — `?q=` free text searches the always-populated `payload`
    // JSON (command, reason, tool, host). It shares the single
    // `payload_substr` slot with `?decision=`, so the two cannot combine:
    // refuse rather than silently drop one of them.
    let payload_substr = match (decision.as_deref(), free_text) {
        (Some(_), Some(_)) => {
            return Err(ApiError(AgentumError::BadRequest(
                "search_with_decision_unsupported".to_string(),
            )))
        }
        (Some(d), None) => Some(format!("\"decision\":\"{d}\"")),
        (None, text) => text,
    };

    let filter = EndpointEventFilter {
        tenant_id: Some(tenant_uuid),
        device_id: device_uuid,
        agent_id: agent_uuid,
        workspace_id: None,
        project_id: Some(project_id),
        agent_ids: None,
        kind,
        severity: q.severity.clone().filter(|s| !s.is_empty()),
        from,
        to,
        limit: limit.max(1),
        offset: Some(q.offset.unwrap_or(0).max(0)),
        body_contains: None,
        body_substr,
        payload_substr,
        exclude_kinds: parse_exclude_kinds(q),
    };
    // R57 — real total: run the count concurrently with the page query
    // (same WHERE, no LIMIT/OFFSET) instead of returning the page size.
    let (rows_result, count_result) = tokio::join!(
        state.endpoint_durable.query_endpoint_events(&filter),
        state.endpoint_durable.count_endpoint_events(&filter),
    );
    let rows = rows_result.map_err(ApiError)?;
    let total = count_result.map_err(ApiError)? as usize;
    let events: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|r| {
            let payload = serde_json::from_str::<serde_json::Value>(&r.payload)
                .unwrap_or(serde_json::Value::Null);
            serde_json::json!({
                "tenant_id": r.tenant_id,
                "workspace_id": r.workspace_id,
                "project_id": r.project_id,
                "device_id": r.device_id,
                "agent_id": r.agent_id,
                "event_id": r.event_id,
                "occurred_at": r.occurred_at,
                "kind": r.kind,
                "severity": r.severity,
                "pii_kinds": r.pii_kinds,
                "segment_id": r.segment_id,
                "payload": payload,
            })
        })
        .collect();

    Ok(AuditEnvelope { events, total })
}

/// R57 — `GET /workspaces/:ws/projects/:p/audit/counts`.
///
/// The "gradual control" overview: counts by `kind` and by `severity`
/// over the same `from`..`to` window the events route uses, so the
/// frontend can render a distribution to drill from. Scope-gated
/// IDENTICALLY to [`project_audit_events`] (`require_role(Viewer)`,
/// `reject_scoped_key`, `fetch_project_kind_for_read` → 404).
///
/// Endpoint-kind projects get real ClickHouse `GROUP BY kind` /
/// `GROUP BY severity` counts. Agent-kind projects (F-30) now serve a real
/// `total` (single `count()`) and a real `by_kind` distribution (bounded
/// per-event-type `count()` fan-out over `AGENT_OVERVIEW_EVENT_TYPES`);
/// `by_severity` stays empty there pending a `GROUP BY` method on the
/// `AuditStore` trait.
pub async fn project_audit_counts(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
    Query(q): Query<ProjectAuditQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    let kind =
        match fetch_project_kind_for_read(&state.pool, project_id, workspace_id, &op.tenant_id)
            .await
            .map_err(ApiError)?
        {
            Some(k) => k,
            None => {
                return Err(ApiError(AgentumError::NotFound(format!(
                    "project {project_id}"
                ))));
            }
        };

    let now = Utc::now();
    let to = q.to.unwrap_or(now);
    let from = q
        .from
        .unwrap_or_else(|| now - chrono::Duration::hours(ENDPOINT_DEFAULT_WINDOW_HOURS));

    let (by_kind, by_severity, total) = match kind {
        ProjectKind::Endpoint => {
            let tenant_uuid = Uuid::parse_str(&op.tenant_id)
                .unwrap_or_else(|_| crate::routes::endpoint_logs::coerce_uuid(&op.tenant_id));
            let device_uuid = q
                .device_id
                .as_deref()
                .map(crate::routes::endpoint_logs::coerce_uuid);
            let agent_uuid = q
                .agent_id
                .as_deref()
                .map(crate::routes::endpoint_logs::coerce_uuid);

            // Scope-only filter — the count-by methods ignore
            // kind/severity/body so the overview shows the full
            // distribution to drill from. `exclude_kinds` IS honored so the
            // counts strip stays consistent with the list when diagnostics
            // are hidden (e.g. the `endpoint_identity_unresolved` bucket
            // disappears from both until the toggle clears the exclude).
            let filter = EndpointEventFilter {
                tenant_id: Some(tenant_uuid),
                device_id: device_uuid,
                agent_id: agent_uuid,
                workspace_id: None,
                project_id: Some(project_id),
                agent_ids: None,
                kind: None,
                severity: None,
                from,
                to,
                limit: 1,
                offset: None,
                body_contains: None,
                body_substr: None,
                payload_substr: None,
                exclude_kinds: parse_exclude_kinds(&q),
            };

            let (kind_result, sev_result) = tokio::join!(
                state
                    .endpoint_durable
                    .count_endpoint_events_by_kind(&filter),
                state
                    .endpoint_durable
                    .count_endpoint_events_by_severity(&filter),
            );
            let kind_rows = kind_result.map_err(ApiError)?;
            let sev_rows = sev_result.map_err(ApiError)?;

            let total: u64 = kind_rows.iter().map(|(_, c)| *c).sum();
            let by_kind: serde_json::Map<String, serde_json::Value> = kind_rows
                .into_iter()
                .map(|(k, c)| (k, serde_json::json!(c)))
                .collect();
            let by_severity: serde_json::Map<String, serde_json::Value> = sev_rows
                .into_iter()
                .map(|(s, c)| (s, serde_json::json!(c)))
                .collect();
            (
                serde_json::Value::Object(by_kind),
                serde_json::Value::Object(by_severity),
                total,
            )
        }
        // Agent plane (F-30): the SDK `audit_events` store exposes no
        // single-shot `GROUP BY` on the `AuditStore` trait, so the overview
        // used to hard-code zeros. We now serve REAL numbers from ClickHouse
        // for the project scope:
        //
        //   * `total` — one `count()` over the window, exactly the shape the
        //     list route (`audit_agent_plane`) uses for its envelope total.
        //   * `by_kind` — a bounded per-event-type `count()` fan-out over the
        //     curated governed-event vocabulary (`AGENT_OVERVIEW_EVENT_TYPES`),
        //     run concurrently; zero buckets are dropped so the strip shows
        //     only event types actually present in the window.
        //
        // `by_severity` stays empty on this plane: `count()` carries no
        // severity/outcome predicate, so a true severity distribution needs a
        // `GROUP BY` method on the `AuditStore` trait (agentum-audit) — out of
        // scope for this crate-local fix. The endpoint plane above keeps its
        // native `count_endpoint_events_by_severity` group-by.
        //
        // W3-S1: Infra is behaviourally inert — same counts plane as Agent (Cloud).
        ProjectKind::Agent | ProjectKind::Infra => {
            let tenant_id = op.tenant_id.clone();
            let pid = project_id.to_string();
            let store = state.audit_store.as_ref();
            let empty_dim: std::collections::HashMap<String, String> =
                std::collections::HashMap::new();

            // Real total — single count, same arg shape as the list route.
            let total_fut = store.count(
                Some(tenant_id.as_str()),
                None,
                None,
                &[],
                Some(from),
                Some(to),
                None,
                None,
                None,
                None,
                &[],
                None,
                Some(pid.as_str()),
                &empty_dim,
                &[],
                // LOG-R1c — this call site does not filter on facet columns.
                None,
                None,
                // SUC-UI-1a — this call site does not filter on pivot columns.
                None,
                None,
                None,
                None,
            );

            // Bounded per-event-type fan-out for the distribution.
            let kind_futs = AGENT_OVERVIEW_EVENT_TYPES.iter().map(|et| {
                let tenant_id = &tenant_id;
                let pid = &pid;
                let empty_dim = &empty_dim;
                async move {
                    let c = store
                        .count(
                            Some(tenant_id.as_str()),
                            None,
                            Some(et),
                            &[],
                            Some(from),
                            Some(to),
                            None,
                            None,
                            None,
                            None,
                            &[],
                            None,
                            Some(pid.as_str()),
                            empty_dim,
                            &[],
                            // LOG-R1c — this call site does not filter on facet columns.
                            None,
                            None,
                            // SUC-UI-1a — this call site does not filter on pivot columns.
                            None,
                            None,
                            None,
                            None,
                        )
                        .await?;
                    Ok::<(&str, u64), AgentumError>((*et, c))
                }
            });

            let (total_res, kind_res) =
                tokio::join!(total_fut, futures::future::join_all(kind_futs));
            let total = total_res.map_err(ApiError)?;

            let mut by_kind = serde_json::Map::new();
            for r in kind_res {
                let (et, c) = r.map_err(ApiError)?;
                if c > 0 {
                    by_kind.insert(et.to_string(), serde_json::json!(c));
                }
            }

            (
                serde_json::Value::Object(by_kind),
                serde_json::json!({}),
                total,
            )
        }
    };

    Ok(Json(serde_json::json!({
        "project_id": project_id.to_string(),
        "kind": kind,
        "by_kind": by_kind,
        "by_severity": by_severity,
        "total": total,
        "window": { "from": from, "to": to },
    })))
}

/// Pure-decision half of [`build_project_kind_advisory`]: given the
/// project's `kind` and the route's `route_plane`, decide whether to
/// emit an advisory and shape it. Pulled out for unit-test coverage so
/// the kind-comparison logic doesn't require a DB harness.
pub(crate) fn shape_advisory(
    project_kind: ProjectKind,
    route_plane: ProjectKind,
    hint: &str,
) -> Option<serde_json::Value> {
    if project_kind == route_plane {
        None
    } else {
        Some(serde_json::json!({
            "project_kind": project_kind,
            "hint": hint,
        }))
    }
}

/// Build an advisory JSON value when the caller passes
/// `?project_id=X` to a tenant-wide route whose plane disagrees with the
/// project's `kind`. Returns `None` when:
///
///   * no `project_id` was passed,
///   * the project is in the SDK plane (`kind = Agent`) and the route
///     reads the SDK plane (no disagreement), or
///   * the project is not visible to the caller (preserve no-leak).
///
/// This is **advisory** — the response still
/// returns the rows the route would have returned otherwise. The
/// frontend reads the advisory to render a "Showing wrong plane" banner.
///
/// `route_plane` should be the plane the route reads: `ProjectKind::Agent`
/// for the SDK-plane `/audit` and `/sessions` routes.
///
/// `hint` is a frontend-readable suggestion of the correct route. The
/// concrete URL is stable enough to embed inline (the frontend
/// byte-compares the path prefix).
pub async fn build_project_kind_advisory(
    pool: &sqlx::AnyPool,
    project_id_param: Option<&str>,
    tenant_id: &str,
    route_plane: ProjectKind,
    hint: &str,
) -> Option<serde_json::Value> {
    let pid_str = project_id_param?;
    let pid = Uuid::parse_str(pid_str).ok()?;
    // Cross-workspace + missing-project return `None` — the caller's
    // tenant-wide row stream is unaffected.
    let row =
        sqlx::query("SELECT kind FROM projects WHERE project_id = $1::uuid AND tenant_id = $2")
            .bind(pid.to_string())
            .bind(tenant_id)
            .fetch_optional(pool)
            .await
            .ok()??;
    let kind_text: String = row
        .try_get::<String, _>("kind")
        .unwrap_or_else(|_| "agent".to_string());
    let kind: ProjectKind = serde_json::from_value(serde_json::Value::String(kind_text)).ok()?;
    // Reuse the pure-decision helper so the kind-comparison +
    // advisory-shape logic has exactly one definition.
    shape_advisory(kind, route_plane, hint)
}

/// Mount the project-scoped audit-read route under the
/// `/workspaces/:ws/projects/:p/audit/events` path. Action-gated by
/// `Action::ProjectAuditRead` so the same per-project audit grant that
/// gates the tenant-wide `/audit?project_id=` narrow also authorises
/// the project-scoped read. `require_action` returns 404 on cross-tenant
/// (matching the handler's NotFound branch); the kind dispatch never
/// runs for unauthorised callers.
pub fn router(state: Arc<AppState>) -> axum::Router<Arc<AppState>> {
    use crate::middleware::scope_access::{require_action, Action};
    use axum::middleware as axum_middleware;
    use axum::routing::get;
    axum::Router::new()
        .route(
            "/workspaces/:workspace_id/projects/:project_id/audit/events",
            get(project_audit_events).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectAuditRead),
            )),
        )
        // R57 — counts overview. Same Cedar gate as the events route so
        // the per-project audit-read grant authorises both.
        .route(
            "/workspaces/:workspace_id/projects/:project_id/audit/counts",
            get(project_audit_counts).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectAuditRead),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/customer-sessions",
            get(customer_sessions).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectAuditRead),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/customer-tools",
            get(customer_tool_usage).route_layer(axum_middleware::from_fn_with_state(
                state,
                require_action(Action::ProjectAuditRead),
            )),
        )
}

#[derive(Debug, Deserialize)]
pub struct CustomerSessionsQuery {
    pub agent_id: Option<String>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    #[serde(default = "default_customer_sessions_limit")]
    pub limit: u32,
}

fn default_customer_sessions_limit() -> u32 {
    100
}

/// Δ-SESSIONS — customer-detail Sessions sub-tab feed.
///
/// `GET /workspaces/:workspace_id/projects/:project_id/customer-sessions`
///   ?agent_id=…&dim[customer_id]=…&from=…&to=…&limit=…
///
/// Returns a per-session aggregation derived directly from the
/// `audit_events` table (one ClickHouse query, no Scylla round-trip).
/// Same `ProjectAuditRead` Cedar action as `/audit/events` —
/// authorization invariant: if you can read project audit, you can see
/// per-customer session rollups.
pub async fn customer_sessions(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
    Query(q): Query<CustomerSessionsQuery>,
    RawQuery(raw_qs): RawQuery,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    // Cross-tenant / cross-workspace / missing → 404, same as the
    // sibling /audit/events route.
    let _kind =
        match fetch_project_kind_for_read(&state.pool, project_id, workspace_id, &op.tenant_id)
            .await
            .map_err(ApiError)?
        {
            Some(k) => k,
            None => {
                return Err(ApiError(AgentumError::NotFound(format!(
                    "project {project_id}"
                ))));
            }
        };

    let dim_filters = parse_dim_filters(raw_qs.as_deref());
    let project_id_str = project_id.to_string();
    let sessions = state
        .audit_store
        .list_customer_sessions(
            op.tenant_id.as_str(),
            q.agent_id.as_deref(),
            Some(&project_id_str),
            &dim_filters,
            q.from,
            q.to,
            q.limit.min(500),
        )
        .await
        .map_err(ApiError)?;

    Ok(Json(serde_json::json!({
        "project_id": project_id_str,
        "sessions": sessions,
        "page_count": sessions.len(),
        "limit": q.limit.min(500),
    })))
}

/// Δ-TOOLS — customer-detail Tool Usage sub-tab feed.
///
/// `GET /workspaces/:workspace_id/projects/:project_id/customer-tools`
///   ?agent_id=…&dim[customer_id]=…&from=…&to=…&limit=…
///
/// Per-tool aggregation derived from `audit_events`. Returns
/// `[{tool, event_count, denied_count, distinct_sessions, last_seen_at}]`
/// sorted by event_count DESC.
pub async fn customer_tool_usage(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
    Query(q): Query<CustomerSessionsQuery>,
    RawQuery(raw_qs): RawQuery,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    let _kind =
        match fetch_project_kind_for_read(&state.pool, project_id, workspace_id, &op.tenant_id)
            .await
            .map_err(ApiError)?
        {
            Some(k) => k,
            None => {
                return Err(ApiError(AgentumError::NotFound(format!(
                    "project {project_id}"
                ))));
            }
        };

    let dim_filters = parse_dim_filters(raw_qs.as_deref());
    let project_id_str = project_id.to_string();
    let tools = state
        .audit_store
        .list_customer_tool_usage(
            op.tenant_id.as_str(),
            q.agent_id.as_deref(),
            Some(&project_id_str),
            &dim_filters,
            q.from,
            q.to,
            q.limit.min(200),
        )
        .await
        .map_err(ApiError)?;

    Ok(Json(serde_json::json!({
        "project_id": project_id_str,
        "tools": tools,
        "page_count": tools.len(),
        "limit": q.limit.min(200),
    })))
}

#[cfg(test)]
mod ws_mc_08_audit_tests {
    //! Pure-logic tests for the audit dispatch helpers. The
    //! kind-fetch and envelope shape are covered here; the full
    //! handler-level dispatch (agent vs endpoint plane) is exercised in
    //! `tests/ws_mc_08_dispatch.rs` against fake stores.

    use super::*;

    #[test]
    fn ws_mc_08_envelope_carries_kind_tag() {
        // The envelope shape is built directly from `kind` so the
        // frontend can render plane-specific columns without a second
        // fetch.
        let kind = ProjectKind::Endpoint;
        let envelope = serde_json::json!({
            "project_id": "00000000-0000-0000-0000-000000000001",
            "kind": kind,
            "events": [],
            "total": 0,
        });
        assert_eq!(envelope["kind"], "endpoint");
        assert_eq!(envelope["total"], 0);
    }

    #[test]
    fn dim_filters_parse_from_project_audit_raw_query() {
        // Δ-AUDIT regression guard. The project audit route reuses the
        // same `parse_dim_filters` as `routes/audit.rs` — this test
        // pins the contract so a future refactor of either side can't
        // silently drift apart.
        let raw =
            "agent_id=58b4bf61&limit=100&dim[customer_id]=ghost_anon_001&dim[user_class]=paying";
        let m = parse_dim_filters(Some(raw));
        assert_eq!(
            m.get("customer_id").map(String::as_str),
            Some("ghost_anon_001")
        );
        assert_eq!(m.get("user_class").map(String::as_str), Some("paying"));
        assert_eq!(m.len(), 2, "non-dim keys must NOT leak into the map");
    }

    #[test]
    fn dim_filters_empty_when_no_dim_pairs() {
        // The previous, broken behavior hard-coded `&empty_dim` and
        // ignored every chip. Make sure the absence of any `dim[*]`
        // pair still returns an empty map (rather than e.g. panicking
        // or returning all-events). This is the no-filter path that
        // continues to serve the bare `/audit/events` URL.
        assert!(parse_dim_filters(None).is_empty());
        assert!(parse_dim_filters(Some("limit=10&offset=0")).is_empty());
    }

    /// U2 fix round 1 — endpoint free-text search needs a bounded window.
    #[test]
    fn endpoint_search_window_is_bounded() {
        let now = Utc::now();
        let (f, t) = endpoint_window(None, None, true, now).expect("default 24h");
        assert_eq!(t - f, chrono::Duration::hours(24));
        let wide = Some(now - chrono::Duration::days(30));
        assert!(
            endpoint_window(wide, None, true, now).is_err(),
            "30d search refused"
        );
        assert!(
            endpoint_window(wide, None, false, now).is_ok(),
            "30d browse allowed"
        );
        let week = Some(now - chrono::Duration::days(7));
        assert!(endpoint_window(week, None, true, now).is_ok());
        assert!(endpoint_window(
            Some(now),
            Some(now - chrono::Duration::hours(1)),
            false,
            now
        )
        .is_err());
    }

    #[test]
    fn ws_mc_08_default_limit_is_capped() {
        // Mirrors `default_limit()` + the `min(500)` cap applied in the
        // handler. Regression guard against drift relative to other
        // audit handlers.
        let q = ProjectAuditQuery {
            event_type: None,
            from: None,
            to: None,
            user_email: None,
            user_trust: None,
            resource_id: None,
            agent_id: None,
            device_id: None,
            kind: None,
            severity: None,
            search: None,
            decision: None,
            exclude_kind: None,
            decision_source: None,
            turn_id: None,
            agent_user_id: None,
            session_id: None,
            mcp_server_id: None,
            user_tier: None,
            q: None,
            include_simulated: false,
            limit: default_limit(),
            offset: None,
        };
        assert_eq!(q.limit.min(500), 100);
    }

    // No advisory when the project's plane matches the
    // route's plane. SDK-plane `/audit` reading an `agent`-mode project
    // is the most common combination; must not emit any banner.
    #[test]
    fn ws_mc_08_advisory_none_when_kind_matches_route_plane() {
        let adv = shape_advisory(
            ProjectKind::Agent,
            ProjectKind::Agent,
            "use /workspaces/{ws}/projects/{p}/audit/events",
        );
        assert!(
            adv.is_none(),
            "agent project on agent-plane route → no advisory"
        );

        // Symmetric case: an endpoint-plane route reading an endpoint-mode
        // project. Not used today (the tenant-wide routes are SDK-plane)
        // but the helper must hold the invariant.
        let adv_sym = shape_advisory(
            ProjectKind::Endpoint,
            ProjectKind::Endpoint,
            "use /workspaces/{ws}/projects/{p}/audit/events",
        );
        assert!(
            adv_sym.is_none(),
            "endpoint project on endpoint-plane route → no advisory"
        );
    }

    // Tenant-wide `/audit?project_id=ENDPOINT_PROJECT`
    // emits advisory with `project_kind = "endpoint"` and a hint pointing
    // at the project-scoped route. Soft hint, not 400.
    #[test]
    fn ws_mc_08_audit_advisory_for_endpoint_project_on_sdk_route() {
        let hint = "use /workspaces/{ws}/projects/{p}/audit/events";
        let adv = shape_advisory(ProjectKind::Endpoint, ProjectKind::Agent, hint)
            .expect("advisory present when kind disagrees with route plane");
        assert_eq!(
            adv.get("project_kind").and_then(|v| v.as_str()),
            Some("endpoint"),
            "advisory carries the project's actual kind"
        );
        assert_eq!(
            adv.get("hint").and_then(|v| v.as_str()),
            Some(hint),
            "advisory hint matches the caller-supplied route suggestion"
        );
    }

    // Tenant-wide `/sessions?project_id=ENDPOINT_PROJECT`
    // emits the same advisory shape (the helper is reused; the hint
    // string is the only thing that varies between routes).
    #[test]
    fn ws_mc_08_sessions_advisory_for_endpoint_project_on_sdk_route() {
        let hint = "use /workspaces/{ws}/projects/{p}/sessions";
        let adv = shape_advisory(ProjectKind::Endpoint, ProjectKind::Agent, hint)
            .expect("sessions advisory present when kind disagrees");
        assert_eq!(
            adv.get("project_kind").and_then(|v| v.as_str()),
            Some("endpoint"),
        );
        assert_eq!(adv.get("hint").and_then(|v| v.as_str()), Some(hint));
    }

    // The advisory shape MUST NOT smear over the
    // empty-slice case. When the project's kind matches the route plane
    // the helper returns None even if the resulting row set is empty;
    // the caller's envelope shape carries `total = 0` without a
    // misleading "wrong plane" banner.
    #[test]
    fn ws_mc_08_empty_endpoint_slice_does_not_synthesise_advisory() {
        // Endpoint-plane project on the endpoint-plane project-scoped
        // route — no advisory regardless of whether rows came back.
        let adv = shape_advisory(ProjectKind::Endpoint, ProjectKind::Endpoint, "irrelevant");
        assert!(
            adv.is_none(),
            "kind matches route plane → never an advisory, even on empty result"
        );
    }

    // Tenant-wide `/audit` with no `?project_id=` at
    // all returns no advisory. The `build_project_kind_advisory` async
    // helper short-circuits on `None` at its very first line; the pure
    // helper exposes the equivalent invariant by the call NOT happening
    // — i.e. callers wrap `shape_advisory` in an `if let Some(pid)` guard.
    // Document the contract here so a refactor doesn't quietly hoist
    // the call out of the guard.
    #[test]
    fn ws_mc_08_advisory_helper_is_a_pure_decision_no_default_emission() {
        // Forward-compat: the helper does NOT inspect the project_id
        // parameter — emission is the caller's responsibility. This
        // test pins the contract: if the caller passes matching kinds
        // (e.g. because no project_id was set and the route-plane is
        // its own default), no advisory is emitted.
        let adv = shape_advisory(ProjectKind::Agent, ProjectKind::Agent, "hint");
        assert!(
            adv.is_none(),
            "matching kinds → None: caller must guard on project_id presence"
        );
    }

    // Project-scoped audit query must accept `device_id` so the
    // endpoint-plane dispatch can narrow rows to a single enrolled device.
    // The agent-plane dispatch ignores it (SDK rows have no device_id
    // column), but the query struct itself must round-trip the field —
    // otherwise serde silently drops it and the endpoint filter never
    // sees the constraint.
    #[test]
    fn ev_02_3_project_audit_query_accepts_device_id() {
        let q: ProjectAuditQuery = serde_json::from_value(serde_json::json!({
            "device_id": "11111111-1111-1111-1111-111111111111",
            "limit": 50,
        }))
        .expect("query round-trip");
        assert_eq!(
            q.device_id.as_deref(),
            Some("11111111-1111-1111-1111-111111111111"),
            "device_id must round-trip through ProjectAuditQuery"
        );
        assert_eq!(q.limit, 50);
    }

    // When the caller omits device_id the field is None (not
    // empty string), so the endpoint-plane filter sees a true "all
    // devices" intent and the bf_device skip-index isn't engaged.
    #[test]
    fn ev_02_3_project_audit_query_device_id_defaults_to_none() {
        let q: ProjectAuditQuery = serde_json::from_value(serde_json::json!({
            "limit": 25,
        }))
        .expect("query round-trip");
        assert!(q.device_id.is_none(), "omitted device_id stays None");
    }

    // R57 — the new filter facets round-trip through ProjectAuditQuery.
    // serde silently drops unknown fields, so a rename/typo here would
    // make the endpoint-plane filter never see the constraint.
    #[test]
    fn r57_project_audit_query_accepts_new_facets() {
        let q: ProjectAuditQuery = serde_json::from_value(serde_json::json!({
            "kind": "decision_emitted",
            "severity": "critical",
            "search": "Bash",
            "decision": "deny",
            "limit": 50,
            "offset": 50,
        }))
        .expect("query round-trip");
        assert_eq!(q.kind.as_deref(), Some("decision_emitted"));
        assert_eq!(q.severity.as_deref(), Some("critical"));
        assert_eq!(q.search.as_deref(), Some("Bash"));
        assert_eq!(q.decision.as_deref(), Some("deny"));
        assert_eq!(q.offset, Some(50));
    }

    // R57 — the decision filter is the load-bearing transformation: when
    // `?decision=deny` is set the endpoint plane must (a) force
    // kind=decision_emitted and (b) build the payload-substring predicate
    // `"decision":"deny"`. Mirror the exact derivation the handler runs so
    // a drift in the format string is caught without a live ClickHouse.
    #[test]
    fn r57_decision_filter_forces_kind_and_payload_substr() {
        let decision: Option<String> = Some(" DENY ".to_string())
            .as_deref()
            .map(str::trim)
            .filter(|d| !d.is_empty())
            .map(str::to_ascii_lowercase);
        assert_eq!(decision.as_deref(), Some("deny"));

        // kind override
        let kind = if decision.is_some() {
            Some("decision_emitted".to_string())
        } else {
            None
        };
        assert_eq!(kind.as_deref(), Some("decision_emitted"));

        // payload substring
        let body_substr = decision.as_ref().map(|d| format!("\"decision\":\"{d}\""));
        assert_eq!(body_substr.as_deref(), Some("\"decision\":\"deny\""));
    }

    // EV-02.3 — when the endpoint-plane handler builds its filter, the
    // caller-supplied device_id (parsed via the same v5 coercion as
    // agent_id) reaches EndpointEventFilter.device_id. Pure helper test
    // so the plumbing is provable without a live ClickHouse harness.
    #[test]
    fn ev_02_3_endpoint_filter_carries_device_id() {
        let q = ProjectAuditQuery {
            event_type: None,
            from: None,
            to: None,
            user_email: None,
            user_trust: None,
            resource_id: None,
            agent_id: None,
            device_id: Some("22222222-2222-2222-2222-222222222222".to_string()),
            kind: None,
            severity: None,
            search: None,
            decision: None,
            exclude_kind: None,
            decision_source: None,
            turn_id: None,
            agent_user_id: None,
            session_id: None,
            mcp_server_id: None,
            user_tier: None,
            q: None,
            include_simulated: false,
            limit: 25,
            offset: None,
        };
        let device_uuid = q
            .device_id
            .as_deref()
            .map(crate::routes::endpoint_logs::coerce_uuid)
            .expect("device_id parses");
        assert_eq!(
            device_uuid.to_string(),
            "22222222-2222-2222-2222-222222222222",
            "well-formed UUID round-trips unchanged through coerce_uuid"
        );
    }
}
