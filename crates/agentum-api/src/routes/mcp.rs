use std::sync::Arc;

use axum::{
    extract::{Extension, Path, Query, State},
    http::{HeaderMap, StatusCode},
    middleware as axum_middleware, Json, Router,
};
use serde::Deserialize;
use uuid::Uuid;

use crate::{
    error::ApiError,
    middleware::{
        reject_scoped_key, require_agent_scope_match,
        scope_access::{require_action, Action},
        OperatorIdentity,
    },
    routes::audit_ingest::{resolve_audit_identity, resolve_event_agent_id},
    state::AppState,
};

#[derive(Debug, Deserialize)]
pub struct SessionsQuery {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
    /// Optional status filter: `active` / `terminated`. Absent (or `all`)
    /// returns every status, so the UI's All / Active / Terminated pills all
    /// work — previously both queries hard-coded `status = 'active'`, leaving
    /// the Terminated and All views permanently empty.
    pub status: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ToolCallsQuery {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// ENGINE-LIVE-ASSESSMENT 2026-06-20 (MCP §): the LIVE governed tool-call
/// vocabulary the `/mcp/tool-calls` observability read consumes, UNIONed with
/// the legacy strings for back-compat with historical rows.
///
/// Allow lane: `llm_tool_call_allowed` (R22 grant-fence permit) +
/// `llm_tool_call_observed` (observe-mode: a permitted, monitored call) +
/// legacy `mcp_tool_call`.
const MCP_TOOL_CALL_ALLOW_EVENT_TYPES: &[&str] = &[
    "llm_tool_call_allowed",
    "llm_tool_call_observed",
    "mcp_tool_call",
];

/// Deny lane: `llm_tool_call_blocked` (R22 grant-fence deny / Cedar deny) +
/// legacy `mcp_tool_deny`.
const MCP_TOOL_CALL_DENY_EVENT_TYPES: &[&str] = &["llm_tool_call_blocked", "mcp_tool_deny"];

/// CONSOLE-COHERENCE-FIXES BUG-1: the `llm_tool_call_*` lanes are a generic
/// LLM-function-call vocabulary — frameworks like LobeChat emit ordinary plugin
/// calls (`lobe-agent-documents____listDocuments`,
/// `lobe-activator____activateTools`) on the SAME event types as real MCP calls.
/// To keep the MCP "Tool Calls" feed MCP-only we narrow the `llm_tool_call_*`
/// rows to the MCP wire forms, mirroring the ingest-side discriminator
/// `is_mcp_tool_event` (`audit_ingest.rs`): the LobeChat form
/// `<plugin>____<tool>____mcp` (`tool.contains("____mcp")`) and the SDK stdio
/// form `<tool>_mcp_<server>` (`tool.contains("_mcp_")`). The legacy
/// `mcp_tool_call` / `mcp_tool_deny` event types are MCP-only by definition, so
/// they are read on a separate, unfiltered arm and never narrowed by these
/// patterns (their tool names are raw, e.g. `listDocuments`).
const MCP_TOOL_NAME_LIKE_PATTERNS: &[&str] = &["%____mcp%", "%_mcp_%"];

/// Partition a lane's UNIONed vocabulary into the generic-LLM arm (the
/// `llm_tool_call_*` event types, which carry ALL LLM function-calls and so
/// must be narrowed by `MCP_TOOL_NAME_LIKE_PATTERNS`) and the legacy MCP-only
/// arm (`mcp_tool_call` / `mcp_tool_deny`, MCP-only by definition — read
/// unfiltered). Driven off the existing pinned constants so a future emit-side
/// rename stays a single-source-of-truth change.
fn split_tool_call_lane(event_types: &[&str]) -> (Vec<String>, Vec<String>) {
    let mut llm = Vec::new();
    let mut legacy = Vec::new();
    for et in event_types {
        if et.starts_with("llm_tool_call_") {
            llm.push((*et).to_string());
        } else {
            legacy.push((*et).to_string());
        }
    }
    (llm, legacy)
}

/// Resolve `(workspace_id, project_id)` for a session by chaining
/// session → `agent_id` → `agent_resolver`. Returns 404 when the session
/// does not exist OR when the resolved scope does not match the URL
/// `(ws, project)` (cross-project / cross-workspace access). The 404
/// (vs 403) is intentional: the existence of the session itself leaks
/// across project boundaries otherwise.
///
/// `mcp_sessions` carries `agent_id` + `tenant_id` columns
/// (`migrations/010_mcp_sessions.sql` + `migrations/020_multi_tenant.sql`)
/// but no `workspace_id` / `project_id`, so we cannot filter the row by
/// scope directly — the agent_id chain is the single source of truth,
/// same as for every other audit/session/usage write that needs scope.
async fn assert_session_in_project(
    state: &Arc<AppState>,
    session_id: &str,
    url_ws: Uuid,
    url_pj: Uuid,
) -> Result<agentum_mcp::McpSession, ApiError> {
    let session = state.mcp_sessions.get(session_id).await?;
    let scope = state
        .agent_resolver
        .resolve(&session.agent_id)
        .await
        .map_err(agentum_core::AgentumError::Database)?;
    match scope {
        // Return the already-fetched session so callers don't re-query it.
        Some(s) if s.workspace_id == url_ws && s.project_id == url_pj => Ok(session),
        _ => Err(ApiError(agentum_core::AgentumError::NotFound(format!(
            "mcp session not found: {session_id}"
        )))),
    }
}

/// GET /api/v1/workspaces/{ws}/projects/{p}/mcp/sessions
/// Returns active MCP gateway sessions scoped to a project, with pagination
/// and the true total count. RBAC gate: `ProjectMcpSessionRead`
/// (applied at the route layer in `project_router`).
pub async fn list_mcp_sessions(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((_workspace_id, project_id)): Path<(Uuid, Uuid)>,
    Query(q): Query<SessionsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    reject_scoped_key(&op)?;
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let offset = q.offset.unwrap_or(0).max(0);

    // `mcp_sessions` has no `project_id`; filter through the 1:1
    // `agents.project_id` invariant (mig 113). The IN-subquery keeps
    // the query single-shot rather than two-trips.
    let tenant_id = op.tenant_id.clone();
    // None → no status filter (return all); "all" is treated as no filter.
    let status_filter = q
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
        .map(str::to_string);

    // Liveness TTL (migration 195): an `active` session whose last tool call
    // (`last_seen_at`) is older than the window is stale (crashed/disconnected
    // agent that never terminated) and is hidden. NULL last_seen_at
    // (pre-migration / discovery-only) stays visible. The clause only narrows
    // `active` rows, so a `status=terminated` filter is unaffected.
    let stale_cutoff = (chrono::Utc::now()
        - chrono::Duration::minutes(agentum_mcp::session_store::STALE_SESSION_TTL_MINUTES))
    .to_rfc3339();

    let total: i64 = sqlx::query_scalar(
        r#"SELECT COUNT(*)
           FROM mcp_sessions
           WHERE tenant_id = $1
             AND ($3::text IS NULL OR status = $3)
             AND (status <> 'active' OR last_seen_at IS NULL OR last_seen_at >= $4)
             AND agent_id IN (
                 SELECT agent_id FROM agents
                 WHERE project_id = $2 AND tenant_id = $1
             )"#,
    )
    .bind(&tenant_id)
    .bind(project_id)
    .bind(&status_filter)
    .bind(&stale_cutoff)
    .fetch_one(&state.workspaces_pg_pool)
    .await
    .map_err(agentum_core::AgentumError::Database)?;

    #[derive(sqlx::FromRow)]
    struct SessionRow {
        session_id: String,
        agent_id: String,
        transport: String,
        mcp_server_url: String,
        // `connected_at` is TEXT in the original migration
        // (`010_mcp_sessions.sql:9`), kept as a string to match
        // `McpSession::connected_at` (`crates/agentum-mcp/src/session_store.rs:9`).
        connected_at: String,
        // `tools_called` is `INTEGER` (INT4) in migration 010 — decode as i32,
        // not i64, or the row fails to decode (latent while the table was empty;
        // surfaced once GR-27 began materialising mcp_sessions). Serialised to a
        // JSON number downstream, so the width change is transparent.
        tools_called: i32,
        status: String,
    }

    let rows: Vec<SessionRow> = sqlx::query_as(
        r#"SELECT COALESCE(session_id,'') AS session_id, agent_id, transport, mcp_server_url,
                  connected_at, tools_called, status
           FROM mcp_sessions
           WHERE tenant_id = $1
             AND ($5::text IS NULL OR status = $5)
             AND (status <> 'active' OR last_seen_at IS NULL OR last_seen_at >= $6)
             AND agent_id IN (
                 SELECT agent_id FROM agents
                 WHERE project_id = $2 AND tenant_id = $1
             )
           ORDER BY connected_at DESC
           LIMIT $3 OFFSET $4"#,
    )
    .bind(&tenant_id)
    .bind(project_id)
    .bind(limit)
    .bind(offset)
    .bind(&status_filter)
    .bind(&stale_cutoff)
    .fetch_all(&state.workspaces_pg_pool)
    .await
    .map_err(agentum_core::AgentumError::Database)?;

    let sessions: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "session_id": r.session_id,
                "agent_id": r.agent_id,
                "transport": r.transport,
                "mcp_server_url": r.mcp_server_url,
                "connected_at": r.connected_at,
                "tools_called": r.tools_called,
                "status": r.status,
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "sessions": sessions,
        "total": total,
        "offset": offset,
        "limit": limit,
    })))
}

/// GET /api/v1/workspaces/{ws}/projects/{p}/mcp/sessions/:id
/// Returns details for a single MCP session. 404 on cross-project access.
pub async fn get_mcp_session(
    State(state): State<Arc<AppState>>,
    Extension(_op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id, session_id)): Path<(Uuid, Uuid, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let session = assert_session_in_project(&state, &session_id, workspace_id, project_id).await?;
    Ok(Json(serde_json::json!(session)))
}

/// POST /api/v1/workspaces/{ws}/projects/{p}/mcp/sessions/:id/terminate
/// Force-terminate an active MCP session. 404 on cross-project access.
pub async fn terminate_mcp_session(
    State(state): State<Arc<AppState>>,
    Extension(_op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id, session_id)): Path<(Uuid, Uuid, String)>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    assert_session_in_project(&state, &session_id, workspace_id, project_id).await?;
    state.mcp_sessions.terminate(&session_id).await?;
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({"session_id": session_id, "terminated": true})),
    ))
}

/// GET /api/v1/workspaces/{ws}/projects/{p}/mcp/tool-calls
/// Returns governed tool-call audit events, newest first, with pagination,
/// filtered to the project. RBAC gate: `ProjectAuditRead` (the tool-call log
/// is audit-adjacent).
///
/// ENGINE-LIVE-ASSESSMENT 2026-06-20 (MCP §): reads the LIVE R22/MCP-redesign
/// vocabulary — allow lane = `llm_tool_call_allowed` + `llm_tool_call_observed`,
/// deny lane = `llm_tool_call_blocked` — UNIONed with the legacy
/// `mcp_tool_call` / `mcp_tool_deny` strings for back-compat with historical
/// rows. (Previously read only the legacy strings, which the live plane no
/// longer emits, so the operator's tool-call log was empty/synthetic.)
/// Queries the audit_store (ClickHouse in production, Postgres in dev) so data
/// written via FlightRecorder is always visible — unlike state.pool which only
/// has the Postgres replica.
pub async fn list_mcp_tool_calls(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
    Query(q): Query<ToolCallsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    reject_scoped_key(&op)?;
    let limit = q.limit.unwrap_or(100).clamp(1, 500) as u32;
    let offset = q.offset.unwrap_or(0).max(0);

    // ENGINE-LIVE-ASSESSMENT 2026-06-20 (MCP §): read the LIVE governed
    // tool-call vocabulary. The R22/MCP-redesign enforcement plane writes
    // `llm_tool_call_allowed` / `llm_tool_call_blocked` / `llm_tool_call_observed`
    // (proven live in ClickHouse: 52/48/80 rows for the governed agent), while
    // this handler previously read the DEAD legacy `mcp_tool_call` /
    // `mcp_tool_deny` strings (1 / 0 rows) — so the operator's tool-call log
    // was empty/synthetic for the very agent being governed. We UNION the
    // legacy strings so historical rows still surface.
    //
    //   * allow lane  = llm_tool_call_allowed + llm_tool_call_observed
    //                   (observe-mode is a permitted, monitored call) + legacy
    //                   mcp_tool_call
    //   * deny lane   = llm_tool_call_blocked + legacy mcp_tool_deny
    //
    // `query`/`count` accept a multi-value `event_types` (`event_type IN (...)`,
    // each entry validated against `VALID_EVENT_TYPES`), so we pass the union as
    // one slice per lane instead of N single-type queries.
    // BUG-1: split each lane into a generic-LLM arm (narrowed by the MCP
    // wire-form tool patterns so LobeChat plugin calls don't leak) and a
    // legacy MCP-only arm (read unfiltered). See `MCP_TOOL_NAME_LIKE_PATTERNS`.
    let (allow_llm_event_types, allow_legacy_event_types) =
        split_tool_call_lane(MCP_TOOL_CALL_ALLOW_EVENT_TYPES);
    let (deny_llm_event_types, deny_legacy_event_types) =
        split_tool_call_lane(MCP_TOOL_CALL_DENY_EVENT_TYPES);
    let mcp_tool_patterns: Vec<String> = MCP_TOOL_NAME_LIKE_PATTERNS
        .iter()
        .map(|s| s.to_string())
        .collect();

    // Fetch limit+offset rows from each lane so pagination over the merged
    // sorted set is correct.
    let fetch = (limit as i64 + offset).min(500) as u32;
    let tenant = op.tenant_id.clone();
    let workspace_filter = Some(workspace_id.to_string());
    let project_filter = Some(project_id.to_string());

    let empty_dim: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let (
        deny_llm_count_res,
        deny_legacy_count_res,
        allow_llm_count_res,
        allow_legacy_count_res,
        deny_llm_events_res,
        deny_legacy_events_res,
        allow_llm_events_res,
        allow_legacy_events_res,
    ) = tokio::join!(
        // Deny lane — generic-LLM arm, narrowed to MCP wire forms.
        state.audit_store.count(
            Some(tenant.as_str()),
            None,
            None,
            &deny_llm_event_types,
            None,
            None,
            None,
            None,
            None,
            None,
            &mcp_tool_patterns,
            workspace_filter.as_deref(),
            project_filter.as_deref(),
            // V01a — MCP tool-call telemetry does not narrow by dimension.
            &empty_dim,
            // Path-scoped MCP telemetry; the route_layer already gates
            // access to this (workspace, project). No additional per-project
            // allowlist narrowing applies.
            &[],
            // LOG-R1c — this call site does not filter on facet columns.
            None,
            None,
            // SUC-UI-1a — this call site does not filter on pivot columns.
            None,
            None,
            None,
            None,
        ),
        // Deny lane — legacy MCP-only arm, read unfiltered.
        state.audit_store.count(
            Some(tenant.as_str()),
            None,
            None,
            &deny_legacy_event_types,
            None,
            None,
            None,
            None,
            None,
            None,
            &[],
            workspace_filter.as_deref(),
            project_filter.as_deref(),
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
        ),
        // Allow lane — generic-LLM arm, narrowed to MCP wire forms.
        state.audit_store.count(
            Some(tenant.as_str()),
            None,
            None,
            &allow_llm_event_types,
            None,
            None,
            None,
            None,
            None,
            None,
            &mcp_tool_patterns,
            workspace_filter.as_deref(),
            project_filter.as_deref(),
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
        ),
        // Allow lane — legacy MCP-only arm, read unfiltered.
        state.audit_store.count(
            Some(tenant.as_str()),
            None,
            None,
            &allow_legacy_event_types,
            None,
            None,
            None,
            None,
            None,
            None,
            &[],
            workspace_filter.as_deref(),
            project_filter.as_deref(),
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
        ),
        state.audit_store.query(
            Some(tenant.as_str()),
            None,
            None,
            &deny_llm_event_types,
            None,
            None,
            None,
            None,
            None,
            None,
            &mcp_tool_patterns,
            workspace_filter.as_deref(),
            project_filter.as_deref(),
            &empty_dim,
            fetch,
            0,
            // MCP tool-call telemetry — read-only counter; no widen
            // so SuperAdmin cross-tenant actions don't appear in per-
            // tenant tool-call analytics.
            false,
            // LOG-R1c — this call site does not filter on facet columns.
            None,
            None,
            // SUC-UI-1a — this call site does not filter on pivot columns.
            None,
            None,
            None,
            None,
        ),
        state.audit_store.query(
            Some(tenant.as_str()),
            None,
            None,
            &deny_legacy_event_types,
            None,
            None,
            None,
            None,
            None,
            None,
            &[],
            workspace_filter.as_deref(),
            project_filter.as_deref(),
            &empty_dim,
            fetch,
            0,
            false,
            // LOG-R1c — this call site does not filter on facet columns.
            None,
            None,
            // SUC-UI-1a — this call site does not filter on pivot columns.
            None,
            None,
            None,
            None,
        ),
        state.audit_store.query(
            Some(tenant.as_str()),
            None,
            None,
            &allow_llm_event_types,
            None,
            None,
            None,
            None,
            None,
            None,
            &mcp_tool_patterns,
            workspace_filter.as_deref(),
            project_filter.as_deref(),
            &empty_dim,
            fetch,
            0,
            false,
            // LOG-R1c — this call site does not filter on facet columns.
            None,
            None,
            // SUC-UI-1a — this call site does not filter on pivot columns.
            None,
            None,
            None,
            None,
        ),
        state.audit_store.query(
            Some(tenant.as_str()),
            None,
            None,
            &allow_legacy_event_types,
            None,
            None,
            None,
            None,
            None,
            None,
            &[],
            workspace_filter.as_deref(),
            project_filter.as_deref(),
            &empty_dim,
            fetch,
            0,
            false,
            // LOG-R1c — this call site does not filter on facet columns.
            None,
            None,
            // SUC-UI-1a — this call site does not filter on pivot columns.
            None,
            None,
            None,
            None,
        ),
    );

    let deny_count =
        (deny_llm_count_res.unwrap_or(0) + deny_legacy_count_res.unwrap_or(0)) as usize;
    let allow_count =
        (allow_llm_count_res.unwrap_or(0) + allow_legacy_count_res.unwrap_or(0)) as usize;
    let total = deny_count + allow_count;

    // Merge and sort newest-first, then apply offset/limit
    let mut all_events = deny_llm_events_res.unwrap_or_default();
    all_events.extend(deny_legacy_events_res.unwrap_or_default());
    all_events.extend(allow_llm_events_res.unwrap_or_default());
    all_events.extend(allow_legacy_events_res.unwrap_or_default());
    all_events.sort_by_key(|e| std::cmp::Reverse(e.ts));

    let items: Vec<serde_json::Value> = all_events
        .into_iter()
        .skip(offset as usize)
        .take(limit as usize)
        .map(|e| {
            serde_json::json!({
                "event_id": e.event_id,
                "ts": e.ts,
                "agent_id": e.agent_id,
                "session_id": e.session_id,
                "tool": e.tool,
                "resource": e.resource,
                "outcome": e.outcome,
                "detail": e.detail,
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "tool_calls": items,
        "total": total,
        "allow_count": allow_count,
        "deny_count": deny_count,
        "offset": offset,
        "limit": limit,
    })))
}

/// POST /api/v1/workspaces/{ws}/projects/{p}/mcp/tool-calls
/// Record an MCP tool call from an SDK client that calls upstream directly
/// (not through the MCP gateway). Updates both mcp_sessions and audit_events.
/// RBAC gate: `ProjectAgentConfigure` (operator-recorded write against the
/// project's agent).
#[derive(Debug, Deserialize)]
pub struct RecordToolCallBody {
    pub agent_id: String,
    pub session_id: String,
    pub tool_name: String,
    pub server_url: Option<String>,
    pub outcome: Option<String>, // "allow" | "deny"
    pub detail: Option<serde_json::Value>,
}

pub async fn record_tool_call(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
    Json(body): Json<RecordToolCallBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_agent_scope_match(&op, &body.agent_id)?;

    // Both IDs must be valid UUIDs to prevent forged entries with arbitrary strings.
    uuid::Uuid::parse_str(&body.agent_id).map_err(|_| {
        ApiError(agentum_core::AgentumError::Config(
            "agent_id must be a valid UUID".into(),
        ))
    })?;
    uuid::Uuid::parse_str(&body.session_id).map_err(|_| {
        ApiError(agentum_core::AgentumError::Config(
            "session_id must be a valid UUID".into(),
        ))
    })?;

    // Chain through agent_resolver to assert the body's `agent_id` belongs
    // to the URL `(workspace_id, project_id)`. 404 (not 403) on mismatch so
    // existence of the agent doesn't leak across project boundaries.
    let scope = state
        .agent_resolver
        .resolve(&body.agent_id)
        .await
        .map_err(agentum_core::AgentumError::Database)?;
    match scope {
        Some(s) if s.workspace_id == workspace_id && s.project_id == project_id => {}
        _ => {
            return Err(ApiError(agentum_core::AgentumError::NotFound(format!(
                "agent not found in project: {}",
                body.agent_id
            ))));
        }
    }

    // If the MCP session already exists, validate ownership and status.
    // If it doesn't exist yet, allow upsert_and_increment to create it below.
    match state.mcp_sessions.get(&body.session_id).await {
        Ok(existing) => {
            if existing.agent_id != body.agent_id {
                return Err(ApiError(agentum_core::AgentumError::Config(
                    "agent_id does not match the session owner".into(),
                )));
            }
            if existing.status == "terminated" {
                return Err(ApiError(agentum_core::AgentumError::Config(
                    "cannot record tool calls against a terminated session".into(),
                )));
            }
        }
        Err(_) => {
            // Session doesn't exist yet — upsert_and_increment will create it.
        }
    }

    let server_url = body.server_url.as_deref().unwrap_or("unknown");
    let outcome = body.outcome.as_deref().unwrap_or("allow");

    // 1. Upsert MCP session (same as gateway does)
    state
        .mcp_sessions
        .upsert_and_increment(&body.session_id, &body.agent_id, server_url, &op.tenant_id)
        .await?;

    // 2. Emit audit event
    // F-14: classifies the INBOUND outcome from the SDK observer, BEFORE the
    // flight-recorder chokepoint canonicalizes. Keep accepting the raw `deny`
    // SDK observers send today and also accept the canonical `blocked` so a
    // canonical-emitting SDK is classified correctly during the dual-accept
    // window. Do NOT narrow the inbound accept set (legacy observers break).
    let event_type = if outcome == "deny" || outcome == "blocked" {
        agentum_core::models::audit::AuditEventType::McpToolDeny
    } else {
        agentum_core::models::audit::AuditEventType::McpToolCall
    };

    state
        .recorder
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type,
            ts: chrono::Utc::now(),
            tenant_id: op.tenant_id.clone(),
            agent_id: body.agent_id.clone(),
            session_id: body.session_id.clone(),
            actor: op.actor(),
            tool: body.tool_name.clone(),
            resource: server_url.to_string(),
            outcome: outcome.to_string(),
            rule_id: None,
            // F-14: dual-accept the raw `deny` + canonical `blocked` inbound value.
            risk_score: if outcome == "deny" || outcome == "blocked" {
                0.85
            } else {
                0.1
            },
            detail: body.detail.clone().unwrap_or(serde_json::json!({})),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    Ok(Json(serde_json::json!({
        "recorded": true,
        "session_id": body.session_id,
        "tool_name": body.tool_name,
        "outcome": outcome,
    })))
}

/// Body for `POST /api/v1/mcp/sessions/report` — the agent-authed MCP session
/// lifecycle ingest (S5-A). Mirrors the shared contract in
/// `.claude/plan/issues/S5-SEAM5-MCP-EXECUTION-GOVERNANCE.md`.
#[derive(Debug, Deserialize)]
pub struct McpSessionReportBody {
    pub session_id: String,
    /// Optional; when present it must resolve to the same agent as the bearer
    /// key (enforced by `resolve_event_agent_id`, 403 on mismatch). Absent →
    /// resolved from the key (agent-scoped key) or required otherwise.
    pub agent_id: Option<String>,
    pub mcp_server_url: String,
    #[allow(dead_code)] // Part of the wire contract; the store keys sessions by URL/id.
    pub mcp_server_name: Option<String>,
    #[allow(dead_code)] // Wire contract; `McpSessionStore` currently persists 'http'.
    pub transport: Option<String>,
    pub event: String,
    #[allow(dead_code)] // Wire contract; the tool name is audited on the tool-call plane.
    pub tool_name: Option<String>,
}

/// POST /api/v1/mcp/sessions/report
///
/// Agent-authed MCP session lifecycle ingest (S5-A). Lets the SDK / in-process
/// MCP host tell central about its **sessions** so the console "MCP → Sessions"
/// tab is populated for web-agents (the zero-code R22 plane never sees the
/// JSON-RPC session hop).
///
/// Auth: the SAME agent-key extractor as `POST /api/v1/audit/ingest`
/// (`resolve_audit_identity` — agent Bearer JWT first, then SDK `X-API-Key`).
/// `tenant_id` + `agent_id` are resolved from the key; a body `agent_id` must
/// match (else 403), via `resolve_event_agent_id`. Mounted OUTSIDE
/// `api_key_middleware` (agent-authed, not operator/project-scoped).
///
/// Dispatch on `event`:
/// - `initialize` → `ensure_session(...)` (+ best-effort canonical
///   `mcp_server_id` link when the URL matches a registered server).
/// - `call` → `upsert_and_increment(...)` (tools_called++, last_seen_at=now).
/// - `terminate` → `terminate(...)` (status='terminated').
///
/// Reporting is **fail-open**: a store error is logged at warn and the route
/// still returns `200 {"ok": true}` — a session-report failure must never
/// break the agent. Invalid `event` / missing required field → `400`.
///
/// Idempotency: both the SDK plane and the gateway plane may report the same
/// `session_id`; the upsert on `session_id` makes double-reports harmless
/// (a `call` is counted per report, by design — one report per executed tool).
pub async fn report_mcp_session(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<McpSessionReportBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Auth: identical extractor to `/audit/ingest` (agent bearer / X-API-Key).
    let (identity, auth_source) = resolve_audit_identity(&state, &headers).await?;
    let tenant_id = identity.tenant_id.clone();
    let agent_id =
        resolve_event_agent_id(&state, &auth_source, &identity, body.agent_id.as_deref()).await?;

    // Required-field validation → 400 (before touching the store).
    if body.session_id.trim().is_empty() {
        return Err(ApiError(agentum_core::AgentumError::Config(
            "session_id is required".into(),
        )));
    }
    if body.mcp_server_url.trim().is_empty() {
        return Err(ApiError(agentum_core::AgentumError::Config(
            "mcp_server_url is required".into(),
        )));
    }

    // Dispatch on the event. Store errors are fail-open on this reporting path.
    match body.event.as_str() {
        "initialize" => {
            if let Err(e) = state
                .mcp_sessions
                .ensure_session(
                    &body.session_id,
                    &agent_id,
                    &body.mcp_server_url,
                    &tenant_id,
                )
                .await
            {
                tracing::warn!(
                    error = %e,
                    session_id = %body.session_id,
                    "mcp session report: ensure_session failed (fail-open)"
                );
            } else if let Some(server_id) = state
                .mcp_server_store
                .server_id_by_url_cached(&body.mcp_server_url)
                .await
            {
                // Best-effort canonical link; NULL when the URL isn't a
                // registered server. Fill-if-null in the store.
                if let Err(e) = state
                    .mcp_sessions
                    .set_session_server_id(&body.session_id, &tenant_id, &server_id)
                    .await
                {
                    tracing::warn!(
                        error = %e,
                        session_id = %body.session_id,
                        "mcp session report: set_session_server_id failed (fail-open)"
                    );
                }
            }
        }
        "call" => {
            // BUG-5: never resurrect a terminated session. Mirror
            // `record_tool_call`'s terminated-guard (this fail-open reporting
            // path logs + skips rather than erroring). `upsert_and_increment` is
            // itself terminate-safe, so this is belt-and-suspenders + a log.
            let terminated = matches!(
                state.mcp_sessions.get(&body.session_id).await,
                Ok(s) if s.status == "terminated"
            );
            if terminated {
                tracing::warn!(
                    session_id = %body.session_id,
                    "mcp session report: 'call' on a terminated session — skipping increment"
                );
            } else if let Err(e) = state
                .mcp_sessions
                .upsert_and_increment(
                    &body.session_id,
                    &agent_id,
                    &body.mcp_server_url,
                    &tenant_id,
                )
                .await
            {
                tracing::warn!(
                    error = %e,
                    session_id = %body.session_id,
                    "mcp session report: upsert_and_increment failed (fail-open)"
                );
            } else if let Some(server_id) = state
                .mcp_server_store
                .server_id_by_url_cached(&body.mcp_server_url)
                .await
            {
                // BUG-3: link the canonical registered server_id so the console
                // "Server" column + "Open server" resolve (mirror the
                // `initialize` branch). Fill-if-null in the store.
                if let Err(e) = state
                    .mcp_sessions
                    .set_session_server_id(&body.session_id, &tenant_id, &server_id)
                    .await
                {
                    tracing::warn!(
                        error = %e,
                        session_id = %body.session_id,
                        "mcp session report: set_session_server_id failed (fail-open)"
                    );
                }
            }
        }
        "terminate" => {
            // `terminate` returns NotFound on a 0-row UPDATE; that's benign for
            // the reporting path (the agent may terminate a session central
            // never saw) — log and still return 200.
            if let Err(e) = state.mcp_sessions.terminate(&body.session_id).await {
                tracing::warn!(
                    error = %e,
                    session_id = %body.session_id,
                    "mcp session report: terminate failed (fail-open)"
                );
            }
        }
        other => {
            return Err(ApiError(agentum_core::AgentumError::Config(format!(
                "invalid event '{other}': expected initialize | call | terminate"
            ))));
        }
    }

    Ok(Json(serde_json::json!({ "ok": true })))
}

/// Agent-authed MCP router. Mounted under `/api/v1` OUTSIDE
/// `api_key_middleware` (mirrors `audit_ingest::router()`), so the SDK / MCP
/// host can POST with the same agent Bearer / `X-API-Key` it uses for
/// `/audit/ingest`. The handler performs its own agent-key auth.
pub fn agent_router() -> Router<Arc<AppState>> {
    use axum::routing::post;
    Router::new().route("/mcp/sessions/report", post(report_mcp_session))
}

/// Project-scoped router. `mcp_sessions` and the `mcp_tool_calls`
/// audit-adjacent surface are nested under
/// `/workspaces/:workspace_id/projects/:project_id/mcp/...`. The flat
/// `/api/v1/mcp/sessions*` paths are removed; the flat
/// `/api/v1/mcp/servers*` paths remain in `mcp_servers.rs` because servers
/// are tenant-shared.
pub fn project_router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    use axum::routing::{get, post};
    Router::new()
        // GET /workspaces/:ws/projects/:p/mcp/sessions                → ProjectMcpSessionRead
        .route(
            "/workspaces/:workspace_id/projects/:project_id/mcp/sessions",
            get(list_mcp_sessions).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectMcpSessionRead),
            )),
        )
        // GET /workspaces/:ws/projects/:p/mcp/sessions/:id            → ProjectMcpSessionRead
        .route(
            "/workspaces/:workspace_id/projects/:project_id/mcp/sessions/:id",
            get(get_mcp_session).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectMcpSessionRead),
            )),
        )
        // POST /workspaces/:ws/projects/:p/mcp/sessions/:id/terminate → ProjectAgentConfigure
        // Terminate is a session-lifecycle WRITE — it force-disconnects an
        // agent's MCP session. It was previously gated on the *read* action
        // `ProjectMcpSessionRead`, which let ProjectViewers terminate sessions.
        // Gate on `ProjectAgentConfigure` (an agent-management write action that
        // ProjectViewer does NOT hold — see the role test asserting
        // `!set.contains(ProjectAgentConfigure)`); a dedicated
        // `ProjectMcpSessionTerminate` action can replace this when the RBAC
        // vocabulary review lands.
        .route(
            "/workspaces/:workspace_id/projects/:project_id/mcp/sessions/:id/terminate",
            post(terminate_mcp_session).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectAgentConfigure),
            )),
        )
        // GET /workspaces/:ws/projects/:p/mcp/tool-calls              → ProjectAuditRead
        // (the tool-call log is audit-adjacent; reads through the audit_store)
        .route(
            "/workspaces/:workspace_id/projects/:project_id/mcp/tool-calls",
            get(list_mcp_tool_calls).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectAuditRead),
            )),
        )
        // POST /workspaces/:ws/projects/:p/mcp/tool-calls             → ProjectAgentConfigure
        .route(
            "/workspaces/:workspace_id/projects/:project_id/mcp/tool-calls",
            post(record_tool_call).route_layer(axum_middleware::from_fn_with_state(
                state,
                require_action(Action::ProjectAgentConfigure),
            )),
        )
}

#[cfg(test)]
mod tests {
    use super::{
        split_tool_call_lane, MCP_TOOL_CALL_ALLOW_EVENT_TYPES, MCP_TOOL_CALL_DENY_EVENT_TYPES,
        MCP_TOOL_NAME_LIKE_PATTERNS,
    };
    use agentum_core::models::audit::AuditEventType;
    use std::str::FromStr;

    /// Minimal SQL `LIKE` matcher (only `%` wildcards, no `_` single-char or
    /// escapes — sufficient for the MCP wire-form patterns under test). Mirrors
    /// the `tool LIKE $n` predicate the store pushes for `tool_patterns`.
    fn sql_like(value: &str, pattern: &str) -> bool {
        let parts: Vec<&str> = pattern.split('%').collect();
        // No `%` at all → exact match.
        if parts.len() == 1 {
            return value == pattern;
        }
        let mut idx = 0usize;
        for (i, part) in parts.iter().enumerate() {
            if part.is_empty() {
                continue;
            }
            if i == 0 {
                // Anchored prefix (pattern did not start with `%`).
                if !value[idx..].starts_with(part) {
                    return false;
                }
                idx += part.len();
            } else if i == parts.len() - 1 {
                // Anchored suffix (pattern did not end with `%`).
                if !value[idx..].ends_with(part) {
                    return false;
                }
            } else if let Some(found) = value[idx..].find(part) {
                idx += found + part.len();
            } else {
                return false;
            }
        }
        true
    }

    /// Does any MCP wire-form pattern match this tool name? (OR-of-LIKEs, the
    /// exact composition the store applies for `tool_patterns`.)
    fn matches_mcp_patterns(tool: &str) -> bool {
        MCP_TOOL_NAME_LIKE_PATTERNS
            .iter()
            .any(|p| sql_like(tool, p))
    }

    /// ENGINE-LIVE-ASSESSMENT 2026-06-20 (MCP §): pin the exact event-type set
    /// the `/mcp/tool-calls` observability read consumes. The original bug was
    /// reading a DEAD vocabulary (`mcp_tool_call` / `mcp_tool_deny`) that the
    /// live R22/MCP-redesign plane no longer emits — so the operator's log was
    /// empty. This pins the live + legacy union so a future emit-side rename is
    /// a visible, deliberate change to both lanes.
    #[test]
    fn tool_call_lanes_pin_live_and_legacy_vocabulary() {
        assert_eq!(
            MCP_TOOL_CALL_ALLOW_EVENT_TYPES,
            &[
                "llm_tool_call_allowed",
                "llm_tool_call_observed",
                "mcp_tool_call",
            ],
            "allow lane drifted — must read the LIVE R22 vocab + legacy mcp_tool_call",
        );
        assert_eq!(
            MCP_TOOL_CALL_DENY_EVENT_TYPES,
            &["llm_tool_call_blocked", "mcp_tool_deny"],
            "deny lane drifted — must read the LIVE R22 vocab + legacy mcp_tool_deny",
        );
    }

    /// Every event type both lanes read must be a RECOGNISED `AuditEventType`
    /// (not `Unknown`) — guards against re-introducing a dead string the store
    /// would reject against `VALID_EVENT_TYPES` / parse to `Unknown`.
    #[test]
    fn tool_call_lane_event_types_are_recognised() {
        for et in MCP_TOOL_CALL_ALLOW_EVENT_TYPES
            .iter()
            .chain(MCP_TOOL_CALL_DENY_EVENT_TYPES.iter())
        {
            let parsed = AuditEventType::from_str(et)
                .unwrap_or_else(|_| panic!("event type '{et}' is not a known AuditEventType"));
            assert_ne!(
                parsed,
                AuditEventType::Unknown,
                "event type '{et}' parsed to Unknown — it is a dead/unrecognised string",
            );
        }
    }

    /// The two lanes must be disjoint so a single row is never double-counted
    /// across `allow_count` + `deny_count`.
    #[test]
    fn tool_call_lanes_are_disjoint() {
        for a in MCP_TOOL_CALL_ALLOW_EVENT_TYPES {
            assert!(
                !MCP_TOOL_CALL_DENY_EVENT_TYPES.contains(a),
                "event type '{a}' is in BOTH lanes — would be double-counted",
            );
        }
    }

    /// CONSOLE-COHERENCE-FIXES BUG-1: the MCP wire-form patterns applied to the
    /// `llm_tool_call_*` arms must EXCLUDE generic LobeChat plugin calls and
    /// INCLUDE the two recognised MCP wire forms. The patterns mirror the
    /// ingest-side discriminator `is_mcp_tool_event`
    /// (`tool.contains("____mcp") || tool.contains("_mcp_")`).
    #[test]
    fn mcp_tool_patterns_exclude_generic_plugin_calls_and_include_mcp() {
        // Generic LobeChat plugin calls — must NOT surface in the MCP feed.
        for generic in [
            "lobe-agent-documents____listDocuments",
            "lobe-activator____activateTools",
            "listDocuments",
            "web_search",
        ] {
            assert!(
                !matches_mcp_patterns(generic),
                "generic plugin call '{generic}' leaked into the MCP feed",
            );
        }

        // Real MCP wire forms — must surface.
        for mcp in [
            "lobe-agent-documents____listDocuments____mcp", // LobeChat MCP form
            "filesystem____read_file____mcp",
            "read_file_mcp_filesystem", // SDK stdio form
        ] {
            assert!(
                matches_mcp_patterns(mcp),
                "real MCP wire-form call '{mcp}' was excluded from the MCP feed",
            );
        }
    }

    /// The patterns under test must stay in lock-step with the ingest
    /// discriminator's substring checks (`____mcp`, `_mcp_`).
    #[test]
    fn mcp_tool_patterns_match_ingest_discriminator_substrings() {
        assert_eq!(
            MCP_TOOL_NAME_LIKE_PATTERNS,
            &["%____mcp%", "%_mcp_%"],
            "MCP tool-name patterns drifted from the `is_mcp_tool_event` substrings",
        );
    }

    /// `split_tool_call_lane` must route the live `llm_tool_call_*` vocabulary
    /// to the narrowed arm and the legacy `mcp_tool_*` strings to the
    /// unfiltered arm.
    #[test]
    fn split_routes_llm_vs_legacy_arms() {
        let (allow_llm, allow_legacy) = split_tool_call_lane(MCP_TOOL_CALL_ALLOW_EVENT_TYPES);
        assert_eq!(
            allow_llm,
            vec!["llm_tool_call_allowed", "llm_tool_call_observed"],
        );
        assert_eq!(allow_legacy, vec!["mcp_tool_call"]);

        let (deny_llm, deny_legacy) = split_tool_call_lane(MCP_TOOL_CALL_DENY_EVENT_TYPES);
        assert_eq!(deny_llm, vec!["llm_tool_call_blocked"]);
        assert_eq!(deny_legacy, vec!["mcp_tool_deny"]);
    }
}
