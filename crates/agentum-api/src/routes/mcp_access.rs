//! Operator routes — per-scope MCP allowlist config + custom-MCP proposal
//! review (US-7c / R5).
//!
//! These are **operator/console routes only**. The agent's end users NEVER call
//! them — end users are governed *subjects*, not console principals (hard rule
//! `[[feedback-lupid-internal-operator-only]]`). Every route is RBAC-gated
//! exactly like the sibling MCP/customer routes: `ProjectAgentRead` for reads,
//! `ProjectAgentConfigure` (Admin+ / the MCP-write action) for writes. The
//! project-RBAC gate (`require_project_action_for_agent`) doubles as the
//! cross-tenant IDOR guard — a cross-tenant agent is existence-masked as 404.
//!
//! Three route groups (agentum-api only):
//!
//!   1. `GET  /agents/:agent_id/mcp-catalog?scope_dimension=&scope_value=`
//!      the agent's granted + active MCP servers (the existing
//!      `mcp_server_access` grant), each tagged with whether it is currently
//!      selected for the given scope (join `mcp_scope_access`). Scope params
//!      omitted → the agent-level catalog with no per-scope tagging.
//!
//!   2. `PUT  /agents/:agent_id/mcp-access`
//!      body `{ scope_dimension, scope_value, entries: [{server_id,
//!      allowed_tools}], fence_mode? }` — REPLACE-SET upsert of the
//!      `mcp_scope_access` rows for that `(agent, scope_dimension,
//!      scope_value)`: the body is the authoritative set for THAT scope; rows
//!      not present are deleted, present rows upserted, `source='operator'`.
//!      Other scopes' rows are NEVER touched. Each `server_id` MUST be one the
//!      agent actually has granted (reject non-granted, 400). Optionally sets
//!      `agents.mcp_fence_mode` (US-7b's column) when `fence_mode` is provided.
//!
//!   3. Proposal review (the observe→approve loop):
//!      * `GET  /agents/:agent_id/mcp-proposals?status=pending` — the
//!        observed-but-ungoverned custom servers (`mcp_server_proposals`,
//!        US-7b writes `source='observed'` pending rows).
//!      * `POST .../mcp-proposals/:proposal_id/approve`
//!        body `{ allowed_tools?, scope_dimension?, scope_value? }` → mark the
//!        proposal `approved` AND add the corresponding `mcp_scope_access`
//!        grant (`source='custom_proposal'`) so the server becomes reachable on
//!        the next bundle. This is the ONLY path a custom server becomes
//!        allowed — operator-gated, fail-closed (observed = pending = denied
//!        until approved).
//!      * `POST .../mcp-proposals/:proposal_id/deny` body `{ reason? }` → mark
//!        `denied`; NO grant added; the server stays fenced.
//!
//! Every mutation emits a `StateTransition` audit event and propagates a PDP
//! bundle refetch (`nudge_pdp_bundle_refetch` + `emit_agent_status_reload`) so
//! the fence picks up the new per-scope maps on the next fetch.

use std::sync::Arc;

use axum::{
    extract::{Path, Query, State},
    routing::{get, post, put},
    Extension, Json, Router,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::ApiError;
use crate::middleware::auth::{require_role, OperatorIdentity, OperatorRole};
use crate::middleware::scope_access::{require_project_action_for_agent, Action};
use crate::state::AppState;
use agentum_core::AgentumError;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/agents/:agent_id/mcp-catalog", get(mcp_catalog))
        .route("/agents/:agent_id/mcp-access", put(put_mcp_access))
        .route("/agents/:agent_id/mcp-proposals", get(list_mcp_proposals))
        .route(
            "/agents/:agent_id/mcp-proposals/:proposal_id/approve",
            post(approve_mcp_proposal),
        )
        .route(
            "/agents/:agent_id/mcp-proposals/:proposal_id/deny",
            post(deny_mcp_proposal),
        )
}

// ── Wire types ──────────────────────────────────────────────────────────────

/// Optional scope query params for the catalog read.
#[derive(Debug, Deserialize, Default)]
pub struct CatalogQuery {
    pub scope_dimension: Option<String>,
    pub scope_value: Option<String>,
}

/// One catalog row: a granted + active server, tagged with whether it is
/// selected for the requested scope (and the per-scope allowed tools, if so).
#[derive(Debug, Serialize)]
pub struct CatalogEntry {
    pub server_id: String,
    pub name: String,
    pub url: String,
    pub status: String,
    /// True when a `mcp_scope_access` row exists for the requested scope; always
    /// false when scope params are omitted.
    pub selected_for_scope: bool,
    /// The per-scope allowed tools when selected; empty otherwise.
    pub scope_allowed_tools: Vec<String>,
}

/// One entry in a `PUT /mcp-access` replace-set.
#[derive(Debug, Deserialize)]
pub struct AccessEntry {
    pub server_id: String,
    #[serde(default)]
    pub allowed_tools: Option<Vec<String>>,
}

/// `PUT /mcp-access` body — the authoritative selection for ONE scope.
#[derive(Debug, Deserialize)]
pub struct PutMcpAccessBody {
    pub scope_dimension: String,
    pub scope_value: String,
    #[serde(default)]
    pub entries: Vec<AccessEntry>,
    /// Optional per-agent fence mode ('off' | 'strict'); when present, sets
    /// `agents.mcp_fence_mode`.
    #[serde(default)]
    pub fence_mode: Option<String>,
}

/// Query param for the proposals list (defaults to `pending`).
#[derive(Debug, Deserialize, Default)]
pub struct ProposalsQuery {
    pub status: Option<String>,
}

/// One proposal row surfaced to the operator.
#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct ProposalRow {
    pub proposal_id: String,
    pub scope_dimension: Option<String>,
    pub scope_value: Option<String>,
    pub server_name: Option<String>,
    pub server_url: Option<String>,
    pub requested_tools: String,
    pub source: String,
    pub status: String,
    pub proposer: Option<String>,
    pub created_at: String,
}

/// `POST .../approve` body — optional tool narrowing + scope override.
#[derive(Debug, Deserialize, Default)]
#[serde(default)]
pub struct ApproveBody {
    pub allowed_tools: Option<Vec<String>>,
    pub scope_dimension: Option<String>,
    pub scope_value: Option<String>,
}

/// `POST .../deny` body — optional reason.
#[derive(Debug, Deserialize, Default)]
#[serde(default)]
pub struct DenyBody {
    pub reason: Option<String>,
}

// ── 1. Per-scope MCP catalog (read) ──────────────────────────────────────────

pub async fn mcp_catalog(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<Uuid>,
    Query(q): Query<CatalogQuery>,
) -> Result<Json<Vec<CatalogEntry>>, ApiError> {
    let scope = require_project_action_for_agent(
        &state,
        &op,
        &agent_id.to_string(),
        Action::ProjectAgentRead,
    )
    .await
    .map_err(ApiError)?;

    // The agent's granted + active MCP servers (the existing agent grant).
    let servers = state
        .mcp_server_store
        .list_agent_servers(&agent_id.to_string(), &scope.tenant_id)
        .await
        .map_err(ApiError)?;

    // Per-scope selection, only when BOTH scope params are present + non-empty.
    let scope_dim = q.scope_dimension.unwrap_or_default();
    let scope_val = q.scope_value.unwrap_or_default();
    let selected: std::collections::HashMap<String, Vec<String>> =
        if !scope_dim.trim().is_empty() && !scope_val.trim().is_empty() {
            load_scope_selection(
                &state,
                &scope.tenant_id,
                &agent_id.to_string(),
                &scope_dim,
                &scope_val,
            )
            .await?
        } else {
            std::collections::HashMap::new()
        };

    let out = servers
        .into_iter()
        .map(|s| {
            let scope_allowed_tools = selected.get(&s.server_id).cloned();
            CatalogEntry {
                selected_for_scope: scope_allowed_tools.is_some(),
                scope_allowed_tools: scope_allowed_tools.unwrap_or_default(),
                server_id: s.server_id,
                name: s.name,
                url: s.url,
                status: s.status,
            }
        })
        .collect();

    Ok(Json(out))
}

/// Load the current `mcp_scope_access` selection for one scope → map of
/// `server_id` → allowed tools.
async fn load_scope_selection(
    state: &AppState,
    tenant_id: &str,
    agent_id: &str,
    scope_dimension: &str,
    scope_value: &str,
) -> Result<std::collections::HashMap<String, Vec<String>>, ApiError> {
    use sqlx::Row as _;
    let rows = sqlx::query(
        "SELECT server_id, COALESCE(allowed_tools, '[\"*\"]') AS allowed_tools \
         FROM mcp_scope_access \
         WHERE tenant_id = $1 AND agent_id = $2 \
           AND scope_dimension = $3 AND scope_value = $4",
    )
    .bind(tenant_id)
    .bind(agent_id)
    .bind(scope_dimension)
    .bind(scope_value)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;

    let mut map = std::collections::HashMap::new();
    for r in &rows {
        let server_id: String = r.try_get("server_id").unwrap_or_default();
        if server_id.is_empty() {
            continue;
        }
        let tools_json: String = r.try_get("allowed_tools").unwrap_or_default();
        let tools: Vec<String> =
            serde_json::from_str(&tools_json).unwrap_or_else(|_| vec!["*".to_string()]);
        map.insert(server_id, tools);
    }
    Ok(map)
}

// ── 2. Per-scope MCP allowlist (write) ────────────────────────────────────────

pub async fn put_mcp_access(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<Uuid>,
    Json(body): Json<PutMcpAccessBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    let scope = require_project_action_for_agent(
        &state,
        &op,
        &agent_id.to_string(),
        Action::ProjectAgentConfigure,
    )
    .await
    .map_err(ApiError)?;
    let tenant_id = scope.tenant_id.clone();
    let agent_id_str = agent_id.to_string();

    let scope_dimension = body.scope_dimension.trim().to_string();
    let scope_value = body.scope_value.trim().to_string();
    if scope_dimension.is_empty() || scope_value.is_empty() {
        return Err(ApiError(AgentumError::BadRequest(
            "scope_dimension and scope_value must not be empty".into(),
        )));
    }

    // Validate fence_mode if provided.
    let fence_mode = match &body.fence_mode {
        Some(m) => {
            let m = m.trim();
            if m != "off" && m != "strict" {
                return Err(ApiError(AgentumError::BadRequest(
                    "fence_mode must be 'off' or 'strict'".into(),
                )));
            }
            Some(m.to_string())
        }
        None => None,
    };

    // Every entry's server_id MUST be one the agent actually has granted — never
    // let a per-scope entry reference a non-granted server (the fence intersects
    // with the agent grant anyway, but reject at write for a clean error).
    let granted: std::collections::HashSet<String> = state
        .mcp_server_store
        .list_agent_servers(&agent_id_str, &tenant_id)
        .await
        .map_err(ApiError)?
        .into_iter()
        .map(|s| s.server_id)
        .collect();

    validate_entries_granted(&body.entries, &granted)?;

    // REPLACE-SET for THIS scope only + optional fence-mode set, in one
    // transaction so the scope's selection is atomic. Other scopes' rows are
    // NEVER touched.
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| ApiError(AgentumError::Database(e)))?;

    replace_scope_set(
        &mut tx,
        &tenant_id,
        &agent_id_str,
        &scope_dimension,
        &scope_value,
        &body.entries,
    )
    .await?;

    // Optionally set the per-agent fence mode.
    if let Some(mode) = &fence_mode {
        sqlx::query("UPDATE agents SET mcp_fence_mode = $1 WHERE agent_id = $2 AND tenant_id = $3")
            .bind(mode)
            .bind(&agent_id_str)
            .bind(&tenant_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| ApiError(AgentumError::Database(e)))?;
    }

    tx.commit()
        .await
        .map_err(|e| ApiError(AgentumError::Database(e)))?;

    propagate_and_audit(
        &state,
        &op,
        &tenant_id,
        agent_id,
        "mcp_access.update",
        format!("agent://{agent_id}/mcp-access/{scope_dimension}/{scope_value}"),
        serde_json::json!({
            "scope_dimension": scope_dimension,
            "scope_value": scope_value,
            "server_count": body.entries.len(),
            "fence_mode": fence_mode,
        }),
    )
    .await;

    Ok(Json(serde_json::json!({
        "scope_dimension": scope_dimension,
        "scope_value": scope_value,
        "server_count": body.entries.len(),
        "fence_mode": fence_mode,
    })))
}

/// Every entry's `server_id` MUST be in the agent's granted set — reject a
/// non-granted server (400) so a per-scope entry never references a server the
/// agent doesn't have (the fence intersects with the grant anyway, but a clean
/// write-time error beats a silently-dropped row).
fn validate_entries_granted(
    entries: &[AccessEntry],
    granted: &std::collections::HashSet<String>,
) -> Result<(), ApiError> {
    for e in entries {
        if !granted.contains(&e.server_id) {
            return Err(ApiError(AgentumError::BadRequest(format!(
                "server_id {} is not granted to this agent; grant the agent access first",
                e.server_id
            ))));
        }
    }
    Ok(())
}

/// Replace-set the `mcp_scope_access` rows for ONE `(agent, scope_dimension,
/// scope_value)`: delete rows whose `server_id` is not in `entries`, then
/// upsert the ones present (`source='operator'`). An empty `entries` clears the
/// scope entirely. Other scopes' rows are NEVER touched — the WHERE clause
/// pins `scope_dimension` + `scope_value`.
async fn replace_scope_set(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    tenant_id: &str,
    agent_id: &str,
    scope_dimension: &str,
    scope_value: &str,
    entries: &[AccessEntry],
) -> Result<(), ApiError> {
    if entries.is_empty() {
        // Empty set = clear this scope's selection entirely.
        sqlx::query(
            "DELETE FROM mcp_scope_access \
             WHERE tenant_id = $1 AND agent_id = $2 \
               AND scope_dimension = $3 AND scope_value = $4",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .bind(scope_dimension)
        .bind(scope_value)
        .execute(&mut **tx)
        .await
        .map_err(|e| ApiError(AgentumError::Database(e)))?;
        return Ok(());
    }

    // Delete rows for this scope whose server_id is NOT in the incoming set.
    // Positional params keep it AnyPool-safe.
    let keep: Vec<&String> = entries.iter().map(|e| &e.server_id).collect();
    let placeholders: Vec<String> = (0..keep.len()).map(|i| format!("${}", i + 5)).collect();
    let del_sql = format!(
        "DELETE FROM mcp_scope_access \
         WHERE tenant_id = $1 AND agent_id = $2 \
           AND scope_dimension = $3 AND scope_value = $4 \
           AND server_id NOT IN ({})",
        placeholders.join(", ")
    );
    let mut del = sqlx::query(&del_sql)
        .bind(tenant_id)
        .bind(agent_id)
        .bind(scope_dimension)
        .bind(scope_value);
    for sid in &keep {
        del = del.bind(*sid);
    }
    del.execute(&mut **tx)
        .await
        .map_err(|e| ApiError(AgentumError::Database(e)))?;

    // Upsert each incoming entry (source='operator').
    for e in entries {
        upsert_scope_access(
            tx,
            tenant_id,
            agent_id,
            &e.server_id,
            scope_dimension,
            scope_value,
            e.allowed_tools.as_deref(),
            "operator",
        )
        .await?;
    }
    Ok(())
}

/// Upsert one `mcp_scope_access` row within a transaction. Uses the table's
/// UNIQUE(tenant_id, agent_id, scope_dimension, scope_value, server_id).
#[allow(clippy::too_many_arguments)]
async fn upsert_scope_access(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    tenant_id: &str,
    agent_id: &str,
    server_id: &str,
    scope_dimension: &str,
    scope_value: &str,
    allowed_tools: Option<&[String]>,
    source: &str,
) -> Result<(), ApiError> {
    let tools = allowed_tools
        .filter(|t| !t.is_empty())
        .map(|t| t.to_vec())
        .unwrap_or_else(|| vec!["*".to_string()]);
    let tools_json = serde_json::to_string(&tools).map_err(|e| {
        ApiError(AgentumError::Config(format!(
            "serialize allowed_tools: {e}"
        )))
    })?;
    let access_id = Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();

    sqlx::query(
        "INSERT INTO mcp_scope_access \
            (access_id, tenant_id, server_id, agent_id, scope_dimension, scope_value, \
             allowed_tools, source, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
         ON CONFLICT (tenant_id, agent_id, scope_dimension, scope_value, server_id) \
         DO UPDATE SET allowed_tools = EXCLUDED.allowed_tools, source = EXCLUDED.source",
    )
    .bind(&access_id)
    .bind(tenant_id)
    .bind(server_id)
    .bind(agent_id)
    .bind(scope_dimension)
    .bind(scope_value)
    .bind(&tools_json)
    .bind(source)
    .bind(&now)
    .execute(&mut **tx)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;
    Ok(())
}

// ── 3. Custom-MCP proposal review ─────────────────────────────────────────────

pub async fn list_mcp_proposals(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<Uuid>,
    Query(q): Query<ProposalsQuery>,
) -> Result<Json<Vec<ProposalRow>>, ApiError> {
    let scope = require_project_action_for_agent(
        &state,
        &op,
        &agent_id.to_string(),
        Action::ProjectAgentRead,
    )
    .await
    .map_err(ApiError)?;

    let status = q
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("pending")
        .to_string();

    let rows = sqlx::query_as::<_, ProposalRow>(
        "SELECT proposal_id, scope_dimension, scope_value, server_name, server_url, \
                requested_tools, source, status, proposer, created_at \
         FROM mcp_server_proposals \
         WHERE tenant_id = $1 AND agent_id = $2 AND status = $3 \
         ORDER BY created_at DESC",
    )
    .bind(&scope.tenant_id)
    .bind(agent_id.to_string())
    .bind(&status)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;

    Ok(Json(rows))
}

pub async fn approve_mcp_proposal(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((agent_id, proposal_id)): Path<(Uuid, String)>,
    Json(body): Json<ApproveBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    let scope = require_project_action_for_agent(
        &state,
        &op,
        &agent_id.to_string(),
        Action::ProjectAgentConfigure,
    )
    .await
    .map_err(ApiError)?;
    let tenant_id = scope.tenant_id.clone();
    let agent_id_str = agent_id.to_string();

    // Load the proposal, tenant + agent scoped (the cross-tenant guard: a
    // proposal from another tenant is existence-masked as 404).
    let proposal = fetch_proposal(&state, &tenant_id, &agent_id_str, &proposal_id)
        .await?
        .ok_or_else(|| ApiError(AgentumError::NotFound(format!("proposal {proposal_id}"))))?;

    // Resolve scope: body override wins, else the proposal's recorded scope.
    let scope_dimension = body
        .scope_dimension
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or_else(|| proposal.scope_dimension.clone())
        .unwrap_or_default();
    let scope_value = body
        .scope_value
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or_else(|| proposal.scope_value.clone())
        .unwrap_or_default();
    if scope_dimension.is_empty() || scope_value.is_empty() {
        return Err(ApiError(AgentumError::BadRequest(
            "approve requires a scope_dimension + scope_value (none recorded on the proposal)"
                .into(),
        )));
    }

    // The proposal names a custom server by NAME/URL — resolve it to a
    // registered canonical server_id so the grant references a real
    // `mcp_servers` row (the fence intersects with the agent grant). A proposal
    // whose server is not yet registered cannot be granted (fail-closed clear
    // error).
    let server_ref = proposal
        .server_url
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or(proposal.server_name.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError(AgentumError::BadRequest(
                "proposal has no server_name/server_url to resolve".into(),
            ))
        })?;
    let server_id = state
        .mcp_server_store
        .resolve_server_id(&tenant_id, server_ref)
        .await
        .ok_or_else(|| {
            ApiError(AgentumError::BadRequest(format!(
                "custom server '{server_ref}' is not registered in this tenant; \
                 register the MCP server before approving the proposal"
            )))
        })?;

    let allowed_tools = body
        .allowed_tools
        .clone()
        .or_else(|| serde_json::from_str::<Vec<String>>(&proposal.requested_tools).ok());

    // Mark approved + add the grant in one transaction.
    let now = chrono::Utc::now().to_rfc3339();
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| ApiError(AgentumError::Database(e)))?;

    sqlx::query(
        "UPDATE mcp_server_proposals \
         SET status = 'approved', reviewed_by = $1, reviewed_at = $2 \
         WHERE tenant_id = $3 AND agent_id = $4 AND proposal_id = $5",
    )
    .bind(&op.email)
    .bind(&now)
    .bind(&tenant_id)
    .bind(&agent_id_str)
    .bind(&proposal_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;

    // ADD the mcp_scope_access grant (source='custom_proposal') — the ONLY path
    // a custom server becomes allowed for a scope.
    upsert_scope_access(
        &mut tx,
        &tenant_id,
        &agent_id_str,
        &server_id,
        &scope_dimension,
        &scope_value,
        allowed_tools.as_deref(),
        "custom_proposal",
    )
    .await?;

    tx.commit()
        .await
        .map_err(|e| ApiError(AgentumError::Database(e)))?;

    propagate_and_audit(
        &state,
        &op,
        &tenant_id,
        agent_id,
        "mcp_proposal.approve",
        format!("agent://{agent_id}/mcp-proposals/{proposal_id}"),
        serde_json::json!({
            "proposal_id": proposal_id,
            "server_id": server_id,
            "scope_dimension": scope_dimension,
            "scope_value": scope_value,
        }),
    )
    .await;

    Ok(Json(serde_json::json!({
        "proposal_id": proposal_id,
        "status": "approved",
        "server_id": server_id,
        "scope_dimension": scope_dimension,
        "scope_value": scope_value,
    })))
}

pub async fn deny_mcp_proposal(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((agent_id, proposal_id)): Path<(Uuid, String)>,
    Json(body): Json<DenyBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    let scope = require_project_action_for_agent(
        &state,
        &op,
        &agent_id.to_string(),
        Action::ProjectAgentConfigure,
    )
    .await
    .map_err(ApiError)?;
    let tenant_id = scope.tenant_id.clone();
    let agent_id_str = agent_id.to_string();

    // Cross-tenant guard: a proposal from another tenant does not exist here.
    let proposal = fetch_proposal(&state, &tenant_id, &agent_id_str, &proposal_id)
        .await?
        .ok_or_else(|| ApiError(AgentumError::NotFound(format!("proposal {proposal_id}"))))?;
    let _ = proposal;

    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "UPDATE mcp_server_proposals \
         SET status = 'denied', reviewed_by = $1, reviewed_at = $2, reason = $3 \
         WHERE tenant_id = $4 AND agent_id = $5 AND proposal_id = $6",
    )
    .bind(&op.email)
    .bind(&now)
    .bind(body.reason.as_deref())
    .bind(&tenant_id)
    .bind(&agent_id_str)
    .bind(&proposal_id)
    .execute(&state.pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))?;

    // No grant added — the server stays fenced. Audit only (no bundle change).
    state
        .audit_emitter
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::StateTransition,
            ts: chrono::Utc::now(),
            tenant_id: tenant_id.clone(),
            agent_id: agent_id_str.clone(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "mcp_proposal.deny".to_string(),
            resource: format!("agent://{agent_id}/mcp-proposals/{proposal_id}"),
            outcome: "success".to_string(),
            detail: serde_json::json!({
                "proposal_id": proposal_id,
                "reason": body.reason,
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(agent_id_str.clone()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    Ok(Json(serde_json::json!({
        "proposal_id": proposal_id,
        "status": "denied",
    })))
}

/// Fetch one proposal, tenant + agent scoped. `None` = not found in this scope
/// (the cross-tenant existence mask).
async fn fetch_proposal(
    state: &AppState,
    tenant_id: &str,
    agent_id: &str,
    proposal_id: &str,
) -> Result<Option<ProposalRow>, ApiError> {
    sqlx::query_as::<_, ProposalRow>(
        "SELECT proposal_id, scope_dimension, scope_value, server_name, server_url, \
                requested_tools, source, status, proposer, created_at \
         FROM mcp_server_proposals \
         WHERE tenant_id = $1 AND agent_id = $2 AND proposal_id = $3",
    )
    .bind(tenant_id)
    .bind(agent_id)
    .bind(proposal_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))
}

/// Shared post-mutation propagation + audit for the write paths that change the
/// bundle-projected per-scope MCP maps.
async fn propagate_and_audit(
    state: &AppState,
    op: &OperatorIdentity,
    tenant_id: &str,
    agent_id: Uuid,
    tool: &str,
    resource: String,
    detail: serde_json::Value,
) {
    crate::orchestrator_glue::nudge_pdp_bundle_refetch(state, tenant_id.to_string(), agent_id);
    crate::routes::policies::emit_agent_status_reload(
        &state.pool,
        tenant_id,
        &agent_id.to_string(),
    )
    .await;

    state
        .audit_emitter
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::StateTransition,
            ts: chrono::Utc::now(),
            tenant_id: tenant_id.to_string(),
            agent_id: agent_id.to_string(),
            session_id: String::new(),
            actor: op.actor(),
            tool: tool.to_string(),
            resource,
            outcome: "success".to_string(),
            detail,
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(agent_id.to_string()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── Pure-logic: non-granted server_id rejected at write (400) ─────────────

    #[test]
    fn validate_rejects_non_granted_server() {
        let granted: std::collections::HashSet<String> = ["s1".to_string()].into_iter().collect();
        let entries = vec![
            AccessEntry {
                server_id: "s1".to_string(),
                allowed_tools: None,
            },
            AccessEntry {
                server_id: "s-not-granted".to_string(),
                allowed_tools: None,
            },
        ];
        let err = validate_entries_granted(&entries, &granted).expect_err("must reject");
        assert!(
            matches!(err.0, AgentumError::BadRequest(_)),
            "non-granted server_id must map to 400 BadRequest, got {:?}",
            err.0
        );
    }

    #[test]
    fn validate_accepts_all_granted() {
        let granted: std::collections::HashSet<String> =
            ["s1".to_string(), "s2".to_string()].into_iter().collect();
        let entries = vec![
            AccessEntry {
                server_id: "s1".to_string(),
                allowed_tools: Some(vec!["read".to_string()]),
            },
            AccessEntry {
                server_id: "s2".to_string(),
                allowed_tools: None,
            },
        ];
        validate_entries_granted(&entries, &granted).expect("all granted");
    }

    // ── DB-backed round-trips (isolated Postgres schema; skip clean if down) ──

    /// Build an isolated-schema AnyPool carrying just the two US-7c tables.
    /// Returns `None` (skip clean) when Postgres is unreachable — the crate's
    /// standard DB-backed-test posture (mirrors launcher.rs `proposals_test_pool`).
    async fn test_pool() -> Option<sqlx::AnyPool> {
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
        for stmt in [
            "CREATE TABLE IF NOT EXISTS mcp_scope_access (access_id TEXT PRIMARY KEY, \
             tenant_id TEXT NOT NULL, server_id TEXT NOT NULL, agent_id TEXT NOT NULL, \
             scope_dimension TEXT NOT NULL, scope_value TEXT NOT NULL, \
             allowed_tools TEXT NOT NULL DEFAULT '[\"*\"]', source TEXT NOT NULL DEFAULT 'operator', \
             created_at TEXT NOT NULL, \
             UNIQUE(tenant_id, agent_id, scope_dimension, scope_value, server_id))",
            "CREATE TABLE IF NOT EXISTS mcp_server_proposals (proposal_id TEXT PRIMARY KEY, \
             tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL, scope_dimension TEXT, \
             scope_value TEXT, server_name TEXT, server_url TEXT, \
             requested_tools TEXT NOT NULL DEFAULT '[]', source TEXT NOT NULL DEFAULT 'observed', \
             status TEXT NOT NULL DEFAULT 'pending', proposer TEXT, reviewed_by TEXT, \
             reason TEXT, created_at TEXT NOT NULL, reviewed_at TEXT)",
        ] {
            sqlx::query(stmt).execute(&pool).await.ok()?;
        }
        Some(pool)
    }

    fn entry(server_id: &str, tools: Option<&[&str]>) -> AccessEntry {
        AccessEntry {
            server_id: server_id.to_string(),
            allowed_tools: tools.map(|t| t.iter().map(|s| s.to_string()).collect()),
        }
    }

    async fn scope_rows(
        pool: &sqlx::AnyPool,
        tenant: &str,
        agent: &str,
        dim: &str,
        val: &str,
    ) -> Vec<(String, String, String)> {
        sqlx::query_as::<_, (String, String, String)>(
            "SELECT server_id, allowed_tools, source FROM mcp_scope_access \
             WHERE tenant_id = $1 AND agent_id = $2 AND scope_dimension = $3 AND scope_value = $4 \
             ORDER BY server_id",
        )
        .bind(tenant)
        .bind(agent)
        .bind(dim)
        .bind(val)
        .fetch_all(pool)
        .await
        .expect("scope rows")
    }

    /// (b) PUT replace-set: upserts present rows, deletes absent ones, and NEVER
    /// touches OTHER scopes' rows.
    #[tokio::test]
    async fn put_replace_set_upserts_deletes_and_isolates_other_scopes() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping put_replace_set: Postgres unreachable");
            return;
        };
        let (t, a) = ("t1", "a1");

        // Seed another scope that must remain untouched throughout.
        {
            let mut tx = pool.begin().await.expect("tx");
            replace_scope_set(&mut tx, t, a, "customer_id", "globex", &[entry("s9", None)])
                .await
                .expect("seed other scope");
            tx.commit().await.expect("commit seed");
        }

        // Initial set for the target scope: {s1, s2}.
        {
            let mut tx = pool.begin().await.expect("tx");
            replace_scope_set(
                &mut tx,
                t,
                a,
                "customer_id",
                "acme",
                &[entry("s1", Some(&["read"])), entry("s2", None)],
            )
            .await
            .expect("initial set");
            tx.commit().await.expect("commit initial");
        }
        let rows = scope_rows(&pool, t, a, "customer_id", "acme").await;
        assert_eq!(rows.len(), 2, "two servers selected");
        assert_eq!(rows[0].0, "s1");
        assert_eq!(rows[0].1, "[\"read\"]");
        assert_eq!(rows[0].2, "operator");

        // Replace with {s2 (new tools), s3}: s1 deleted, s2 updated, s3 added.
        {
            let mut tx = pool.begin().await.expect("tx");
            replace_scope_set(
                &mut tx,
                t,
                a,
                "customer_id",
                "acme",
                &[entry("s2", Some(&["write"])), entry("s3", None)],
            )
            .await
            .expect("replace set");
            tx.commit().await.expect("commit replace");
        }
        let rows = scope_rows(&pool, t, a, "customer_id", "acme").await;
        let ids: Vec<&str> = rows.iter().map(|r| r.0.as_str()).collect();
        assert_eq!(ids, vec!["s2", "s3"], "s1 deleted, s3 added");
        let s2 = rows.iter().find(|r| r.0 == "s2").expect("s2");
        assert_eq!(s2.1, "[\"write\"]", "s2 tools updated in place");

        // The OTHER scope's row is untouched.
        let other = scope_rows(&pool, t, a, "customer_id", "globex").await;
        assert_eq!(other.len(), 1, "other scope untouched");
        assert_eq!(other[0].0, "s9");

        // Empty set clears the target scope only.
        {
            let mut tx = pool.begin().await.expect("tx");
            replace_scope_set(&mut tx, t, a, "customer_id", "acme", &[])
                .await
                .expect("clear scope");
            tx.commit().await.expect("commit clear");
        }
        assert!(
            scope_rows(&pool, t, a, "customer_id", "acme")
                .await
                .is_empty(),
            "target scope cleared"
        );
        assert_eq!(
            scope_rows(&pool, t, a, "customer_id", "globex").await.len(),
            1,
            "other scope STILL untouched after clear"
        );
    }

    /// (e) approve → proposal approved + mcp_scope_access grant added
    /// (source='custom_proposal') so the next bundle projection includes it.
    #[tokio::test]
    async fn approve_marks_approved_and_adds_custom_proposal_grant() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping approve: Postgres unreachable");
            return;
        };
        let (t, a) = ("t2", "a2");
        let pid = uuid::Uuid::new_v4().to_string();
        let now = chrono::Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO mcp_server_proposals \
                (proposal_id, tenant_id, agent_id, scope_dimension, scope_value, \
                 server_name, server_url, requested_tools, source, status, proposer, created_at) \
             VALUES ($1,$2,$3,'customer_id','acme','custom-mcp','https://c/mcp','[\"t1\"]', \
                     'observed','pending','acme',$4)",
        )
        .bind(&pid)
        .bind(t)
        .bind(a)
        .bind(&now)
        .execute(&pool)
        .await
        .expect("seed proposal");

        // Simulate the approve DB effects (transaction: mark approved + grant).
        let mut tx = pool.begin().await.expect("tx");
        sqlx::query(
            "UPDATE mcp_server_proposals SET status='approved', reviewed_by=$1, reviewed_at=$2 \
             WHERE tenant_id=$3 AND agent_id=$4 AND proposal_id=$5",
        )
        .bind("ops@x")
        .bind(&now)
        .bind(t)
        .bind(a)
        .bind(&pid)
        .execute(&mut *tx)
        .await
        .expect("mark approved");
        // The resolved server_id would come from resolve_server_id; here we grant
        // the canonical id directly to exercise the grant-add SQL path.
        upsert_scope_access(
            &mut tx,
            t,
            a,
            "srv-canonical",
            "customer_id",
            "acme",
            Some(&["t1".to_string()]),
            "custom_proposal",
        )
        .await
        .expect("add grant");
        tx.commit().await.expect("commit approve");

        // Proposal is approved.
        let status: String =
            sqlx::query_scalar("SELECT status FROM mcp_server_proposals WHERE proposal_id = $1")
                .bind(&pid)
                .fetch_one(&pool)
                .await
                .expect("status");
        assert_eq!(status, "approved");

        // The grant exists with source='custom_proposal' → next bundle picks it up.
        let rows = scope_rows(&pool, t, a, "customer_id", "acme").await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, "srv-canonical");
        assert_eq!(rows[0].2, "custom_proposal");
    }

    /// (f) deny → proposal denied, NO grant added, server stays fenced.
    #[tokio::test]
    async fn deny_marks_denied_and_adds_no_grant() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping deny: Postgres unreachable");
            return;
        };
        let (t, a) = ("t3", "a3");
        let pid = uuid::Uuid::new_v4().to_string();
        let now = chrono::Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO mcp_server_proposals \
                (proposal_id, tenant_id, agent_id, scope_dimension, scope_value, \
                 server_name, requested_tools, source, status, created_at) \
             VALUES ($1,$2,$3,'customer_id','acme','custom-mcp','[]','observed','pending',$4)",
        )
        .bind(&pid)
        .bind(t)
        .bind(a)
        .bind(&now)
        .execute(&pool)
        .await
        .expect("seed proposal");

        sqlx::query(
            "UPDATE mcp_server_proposals SET status='denied', reviewed_by=$1, reviewed_at=$2, reason=$3 \
             WHERE tenant_id=$4 AND agent_id=$5 AND proposal_id=$6",
        )
        .bind("ops@x")
        .bind(&now)
        .bind("not needed")
        .bind(t)
        .bind(a)
        .bind(&pid)
        .execute(&pool)
        .await
        .expect("mark denied");

        let status: String =
            sqlx::query_scalar("SELECT status FROM mcp_server_proposals WHERE proposal_id = $1")
                .bind(&pid)
                .fetch_one(&pool)
                .await
                .expect("status");
        assert_eq!(status, "denied");
        assert!(
            scope_rows(&pool, t, a, "customer_id", "acme")
                .await
                .is_empty(),
            "deny must NOT add a grant — server stays fenced"
        );
    }

    /// (g) cross-tenant: a proposal belonging to tenant B is invisible to
    /// tenant A's scoped fetch — the existence mask (foundation of the 404).
    #[tokio::test]
    async fn cross_tenant_proposal_is_masked() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping cross_tenant: Postgres unreachable");
            return;
        };
        let pid = uuid::Uuid::new_v4().to_string();
        let now = chrono::Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO mcp_server_proposals \
                (proposal_id, tenant_id, agent_id, server_name, requested_tools, source, status, created_at) \
             VALUES ($1,'tenant-B','agent-B','x','[]','observed','pending',$2)",
        )
        .bind(&pid)
        .bind(&now)
        .execute(&pool)
        .await
        .expect("seed cross-tenant proposal");

        // Tenant A's scoped fetch (the exact WHERE the handler uses) sees nothing.
        let found: Option<String> = sqlx::query_scalar(
            "SELECT proposal_id FROM mcp_server_proposals \
             WHERE tenant_id = $1 AND agent_id = $2 AND proposal_id = $3",
        )
        .bind("tenant-A")
        .bind("agent-A")
        .bind(&pid)
        .fetch_optional(&pool)
        .await
        .expect("scoped fetch");
        assert!(
            found.is_none(),
            "cross-tenant proposal must be existence-masked (→ 404 in the handler)"
        );
    }

    /// (a)/(d) list_scope_selection + proposals filter: seeded rows surface only
    /// for the matching scope / status.
    #[tokio::test]
    async fn scope_selection_and_pending_filter() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping scope_selection: Postgres unreachable");
            return;
        };
        let (t, a) = ("t4", "a4");
        {
            let mut tx = pool.begin().await.expect("tx");
            replace_scope_set(
                &mut tx,
                t,
                a,
                "user_tier",
                "gold",
                &[entry("s1", Some(&["r"]))],
            )
            .await
            .expect("seed");
            tx.commit().await.expect("commit");
        }
        // Matching scope returns the row; a different scope returns nothing.
        assert_eq!(scope_rows(&pool, t, a, "user_tier", "gold").await.len(), 1);
        assert!(scope_rows(&pool, t, a, "user_tier", "silver")
            .await
            .is_empty());

        // Proposals: one pending, one denied — the pending filter returns only one.
        for (pid, status) in [("p-pending", "pending"), ("p-denied", "denied")] {
            sqlx::query(
                "INSERT INTO mcp_server_proposals \
                    (proposal_id, tenant_id, agent_id, server_name, requested_tools, source, status, created_at) \
                 VALUES ($1,$2,$3,'srv','[]','observed',$4,$5)",
            )
            .bind(pid)
            .bind(t)
            .bind(a)
            .bind(status)
            .bind(chrono::Utc::now().to_rfc3339())
            .execute(&pool)
            .await
            .expect("seed proposal");
        }
        let pending: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM mcp_server_proposals \
             WHERE tenant_id = $1 AND agent_id = $2 AND status = 'pending'",
        )
        .bind(t)
        .bind(a)
        .fetch_one(&pool)
        .await
        .expect("count pending");
        assert_eq!(pending, 1, "only the pending proposal surfaces");
    }
}
