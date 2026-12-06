//! `agent_revisions_push_principals` management endpoints.
//!
//! - `GET    /api/v1/agents/:agent_id/push-principals`
//! - `POST   /api/v1/agents/:agent_id/push-principals`
//! - `DELETE /api/v1/agents/:agent_id/push-principals` (JSON body — see below)
//!
//! ## DELETE shape note
//!
//! The DELETE accepts a JSON body `{oidc_iss, oidc_sub_pattern}` rather than
//! URL params. This is intentional — the composite key contains slashes,
//! colons, and asterisks that double-URL-encode into illegible paths.
//! RFC 9110 §9.3.5 permits DELETE-with-body; axum handles it cleanly.
//! Frontend and CLI (`lupid revision push-principals revoke`)
//! both send the JSON body shape.
//!
//! All three routes require an operator session with
//! `Action::ProjectRevisionPush` on the agent's project — the same RBAC
//! gate as `issue_push_token`. They are mounted **inside**
//! `api_key_middleware`, so `OperatorIdentity` is in request extensions.
//!
//! ## Audit trail
//!
//! Successful `add_handler` emits `AuditEventType::PushPrincipalAdded`;
//! successful `revoke_handler` emits `AuditEventType::PushPrincipalRevoked`.
//! Both events route to the lossless MPSC path (`is_compliance_critical = true`)
//! so the operator + composite key + scope (workspace/project) are preserved
//! under burst. The audit emit is best-effort — `audit_emitter.emit` returns
//! unit and the control change is already durable in Postgres before the
//! emit, matching the codebase pattern for control-plane events such as
//! `AgentRegistered` (see `routes/projects.rs::create_project`).

use std::sync::Arc;

use axum::{
    extract::{Path, State},
    http::StatusCode,
    routing::get,
    Extension, Json, Router,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use agentum_core::models::audit::{AuditEvent, AuditEventType};
use agentum_core::AgentumError;

use crate::dao::push_principals;
use crate::error::ApiError;
use crate::middleware::auth::{reject_read_only_for_mutation, reject_scoped_key, OperatorIdentity};
use crate::middleware::scope_access::{effective_actions_for_op, Action, ResourceRef};
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct AddRequest {
    pub oidc_iss: String,
    pub oidc_sub_pattern: String,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RevokeRequest {
    pub oidc_iss: String,
    pub oidc_sub_pattern: String,
}

#[derive(Debug, Serialize)]
pub struct PushPrincipalView {
    pub tenant_id: Uuid,
    pub agent_id: Uuid,
    pub oidc_iss: String,
    pub oidc_sub_pattern: String,
    pub description: Option<String>,
    pub created_by: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub revoked_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl From<push_principals::PushPrincipal> for PushPrincipalView {
    fn from(p: push_principals::PushPrincipal) -> Self {
        Self {
            tenant_id: p.tenant_id,
            agent_id: p.agent_id,
            oidc_iss: p.oidc_iss,
            oidc_sub_pattern: p.oidc_sub_pattern,
            description: p.description,
            created_by: p.created_by,
            created_at: p.created_at,
            revoked_at: p.revoked_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ListResponse {
    pub principals: Vec<PushPrincipalView>,
}

/// Resolve agent → scope, validate the operator has
/// `ProjectRevisionPush`, and return `(tenant_uuid, scope_struct)`.
async fn gate(
    state: &AppState,
    op: &OperatorIdentity,
    agent_id: Uuid,
) -> Result<(Uuid, agentum_core::models::project::ProjectScope), ApiError> {
    let scope = state
        .agent_resolver
        .resolve(&agent_id.to_string())
        .await
        .map_err(AgentumError::Database)?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "agent {agent_id} is not attached to a project"
            )))
        })?;
    // Cross-tenant: existence-masked 404, and never echo the foreign tenant id.
    if op.tenant_id != scope.tenant_id {
        return Err(ApiError(AgentumError::NotFound(format!(
            "agent {agent_id} is not attached to a project"
        ))));
    }
    let tenant_uuid = Uuid::parse_str(&scope.tenant_id).map_err(|e| {
        ApiError(AgentumError::Config(format!(
            "agent_resolver returned malformed tenant_id `{}`: {e}",
            scope.tenant_id
        )))
    })?;
    let resource = ResourceRef::Project {
        tenant_id: scope.tenant_id.clone(),
        workspace_id: scope.workspace_id,
        project_id: scope.project_id,
        cascade_tenant_admins: false,
    };
    // Scope-aware: an agent-scoped key never inherits its creator's
    // `ProjectRevisionPush` (it is outside the agent-runtime action set).
    let actions = effective_actions_for_op(state, op, &resource)
        .await
        .map_err(ApiError)?;
    if !actions.contains(&Action::ProjectRevisionPush) {
        return Err(ApiError(AgentumError::PermissionDenied(format!(
            "operator {} lacks revision:push on project {} (need ProjectAdmin / ProjectEditor / \
             WorkspaceOwner / WorkspaceAdmin / WorkspaceEditor on a project they created)",
            op.email, scope.project_id
        ))));
    }
    Ok((tenant_uuid, scope))
}

pub async fn list_handler(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<Uuid>,
) -> Result<Json<ListResponse>, ApiError> {
    let (tenant_uuid, _scope) = gate(&state, &op, agent_id).await?;
    let rows = push_principals::list_for_agent(&state.pool, tenant_uuid, agent_id)
        .await
        .map_err(ApiError)?;
    Ok(Json(ListResponse {
        principals: rows.into_iter().map(Into::into).collect(),
    }))
}

pub async fn add_handler(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<Uuid>,
    Json(body): Json<AddRequest>,
) -> Result<(StatusCode, Json<PushPrincipalView>), ApiError> {
    // A push principal lets an external OIDC identity push revisions for this
    // agent: never configurable by the agent's own key or a read-only key.
    reject_scoped_key(&op)?;
    reject_read_only_for_mutation(&op)?;
    let (tenant_uuid, scope) = gate(&state, &op, agent_id).await?;
    // Server-side validation runs inside the DAO; surface the typed
    // Config error as 422 via ApiError.
    let principal = push_principals::add(
        &state.pool,
        tenant_uuid,
        agent_id,
        body.oidc_iss.trim(),
        body.oidc_sub_pattern.trim(),
        body.description.as_deref(),
        &op.email,
    )
    .await
    .map_err(ApiError)?;

    // Emit a `PushPrincipalAdded` audit row after the insert
    // commits. Best-effort: `audit_emitter.emit` is fire-and-forget, and the
    // Postgres row is already durable above. Workspace/project come from
    // the scope already resolved by `gate()`.
    let agent_id_str = agent_id.to_string();
    state
        .audit_emitter
        .emit(AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: AuditEventType::PushPrincipalAdded,
            ts: Utc::now(),
            tenant_id: scope.tenant_id.clone(),
            workspace_id: Some(scope.workspace_id.to_string()),
            project_id: Some(scope.project_id.to_string()),
            agent_id: agent_id_str.clone(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "add_push_principal".into(),
            resource: format!("agent://{agent_id_str}/push-principals"),
            outcome: "success".into(),
            rule_id: None,
            risk_score: 0.1,
            detail: serde_json::json!({
                "oidc_iss": principal.oidc_iss,
                "oidc_sub_pattern": principal.oidc_sub_pattern,
                "description": principal.description,
                "created_by": op.email,
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            operator_email: Some(op.email.clone()),
            resource_id: Some(agent_id_str),
            ..AuditEvent::default()
        })
        .await;

    Ok((StatusCode::CREATED, Json(principal.into())))
}

pub async fn revoke_handler(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(agent_id): Path<Uuid>,
    Json(body): Json<RevokeRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    reject_scoped_key(&op)?;
    reject_read_only_for_mutation(&op)?;
    let (tenant_uuid, scope) = gate(&state, &op, agent_id).await?;
    let oidc_iss = body.oidc_iss.trim();
    let oidc_sub_pattern = body.oidc_sub_pattern.trim();

    // Look up the row BEFORE the soft-delete so the audit row
    // carries the original `created_by` / `created_at` (the UPDATE returns
    // no row body, and after the UPDATE `revoked_at` is no longer NULL).
    // Best-effort: if the lookup itself errors we still attempt the revoke
    // — the audit row will be emitted with `original_created_*` as null.
    let prior = push_principals::find_by_key(
        &state.pool,
        tenant_uuid,
        agent_id,
        oidc_iss,
        oidc_sub_pattern,
    )
    .await
    .ok()
    .flatten();

    let updated = push_principals::revoke(
        &state.pool,
        tenant_uuid,
        agent_id,
        oidc_iss,
        oidc_sub_pattern,
    )
    .await
    .map_err(ApiError)?;
    if !updated {
        return Err(ApiError(AgentumError::NotFound(format!(
            "no active push-principal row for ({}, {}, {})",
            agent_id, body.oidc_iss, body.oidc_sub_pattern
        ))));
    }

    let agent_id_str = agent_id.to_string();
    state
        .audit_emitter
        .emit(AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: AuditEventType::PushPrincipalRevoked,
            ts: Utc::now(),
            tenant_id: scope.tenant_id.clone(),
            workspace_id: Some(scope.workspace_id.to_string()),
            project_id: Some(scope.project_id.to_string()),
            agent_id: agent_id_str.clone(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "revoke_push_principal".into(),
            resource: format!("agent://{agent_id_str}/push-principals"),
            outcome: "success".into(),
            rule_id: None,
            risk_score: 0.1,
            detail: serde_json::json!({
                "oidc_iss": oidc_iss,
                "oidc_sub_pattern": oidc_sub_pattern,
                "revoked_by": op.email,
                "original_created_by": prior.as_ref().map(|p| p.created_by.clone()),
                "original_created_at": prior.as_ref().map(|p| p.created_at.to_rfc3339()),
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            operator_email: Some(op.email.clone()),
            resource_id: Some(agent_id_str),
            ..AuditEvent::default()
        })
        .await;

    Ok((StatusCode::OK, Json(serde_json::json!({ "revoked": true }))))
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new().route(
        "/agents/:agent_id/push-principals",
        get(list_handler).post(add_handler).delete(revoke_handler),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Smoke test that the router builds with all three
    /// handlers (incl. the JSON-body DELETE shape — see the module
    /// doc-comment for the rationale). Audit-row shape assertions live in
    /// `crates/agentum-integration-tests/` once Postgres + ClickHouse
    /// fixtures are available; the FromStr/Display + severity/classification
    /// round-trip for the two new event types lives in
    /// `agentum_core::models::audit::tests::push_principal_variants_parse_and_classify`.
    #[test]
    fn route_paths_compile() {
        let _r: axum::Router<Arc<AppState>> = router();
    }
}
