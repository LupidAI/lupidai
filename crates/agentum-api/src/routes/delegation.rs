use std::collections::HashMap;
use std::sync::Arc;

use axum::{
    extract::{Extension, Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::{TimeZone, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use agentum_authn::delegation::DelegationClaims;

use agentum_core::AgentumError;

use crate::{
    error::ApiError,
    middleware::{require_agent_scope_match, OperatorIdentity},
    state::AppState,
};

/// Project-scoped path extractor. The router mounts the delegation
/// handlers under
/// `/workspaces/:workspace_id/projects/:project_id/agents/:id/delegate*`,
/// so both the path-level `require_action` middleware and the handler-side
/// resolver scope-check read from this struct.
#[derive(Deserialize)]
pub struct AgentScopedPath {
    workspace_id: Uuid,
    project_id: Uuid,
    /// The delegating agent's UUID.
    id: Uuid,
}

/// Maximum delegation chain depth.  Re-delegating a token whose `depth` is
/// already at this limit is rejected to prevent unbounded chain growth.
const MAX_DELEGATION_DEPTH: u32 = 3;

// ---------------------------------------------------------------------------
// Request / response types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct IssueDelegationBody {
    pub delegate_id: String,
    pub scopes: Vec<String>,
    pub ttl_seconds: Option<u64>,
    pub session_id: Option<String>,
    /// For re-delegation: depth of the incoming token being re-delegated.
    /// Omit (or pass 0) for a fresh top-level delegation.
    pub current_depth: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct IssueDelegationResponse {
    pub delegation_token: String,
    pub delegator: String,
    pub delegate: String,
    pub depth: u32,
    pub expires_at: String,
}

#[derive(Debug, Serialize)]
pub struct VerifyDelegationResponse {
    pub valid: bool,
    pub claims: Option<DelegationClaims>,
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// POST /workspaces/{workspace_id}/projects/{project_id}/agents/{id}/delegate
///
/// Issues a short-lived delegation token granting `delegate_id` limited
/// authority to act on behalf of the agent identified by `:id`.
#[utoipa::path(
    post,
    path = "/workspaces/{workspace_id}/projects/{project_id}/agents/{id}/delegate",
    tag = "delegation",
    params(
        ("workspace_id" = String, Path, description = "Workspace UUID"),
        ("project_id" = String, Path, description = "Project UUID"),
        ("id" = String, Path, description = "Delegating agent UUID"),
    ),
    responses(
        (status = 201, description = "Delegation token issued"),
        (status = 404, description = "Agent not found"),
    ),
)]
pub async fn issue_delegation(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(p): Path<AgentScopedPath>,
    Json(body): Json<IssueDelegationBody>,
) -> Result<(StatusCode, Json<IssueDelegationResponse>), ApiError> {
    let agent_id = p.id;
    // Defence-in-depth: confirm the URL-asserted (workspace, project) tuple
    // matches the agent's actual scope before the handler body runs. The
    // route-layer `require_action` gate already verified
    // `ProjectAgentConfigure` on the URL tuple; this stops a same-tenant
    // operator who admins another project from routing a delegation against
    // an agent they do not own. 404 (not 403) to avoid leaking the
    // cross-scope membership. Mirrors `verify_agent_scope` in
    // routes/users.rs.
    let scope = state
        .agent_resolver
        .resolve(&agent_id.to_string())
        .await
        .map_err(AgentumError::Database)?
        .ok_or_else(|| {
            ApiError(AgentumError::ResourceNotFound {
                resource_kind: "agent",
                id: agent_id.to_string(),
            })
        })?;
    if scope.workspace_id != p.workspace_id || scope.project_id != p.project_id {
        return Err(ApiError(AgentumError::ResourceNotFound {
            resource_kind: "agent",
            id: agent_id.to_string(),
        }));
    }

    // Scoped-API-key SDK guard (distinct from RBAC; gates the scoped-key
    // family from issuing delegations on a foreign agent).
    require_agent_scope_match(&op, &agent_id.to_string())?;

    // Enforce max delegation depth before touching the DB.
    let current_depth = body.current_depth.unwrap_or(0);
    if current_depth >= MAX_DELEGATION_DEPTH {
        return Err(ApiError(AgentumError::Config(format!(
            "delegation depth cannot exceed {MAX_DELEGATION_DEPTH}"
        ))));
    }

    // Resolve the delegating agent.
    let delegator = state.registry.lookup(&agent_id).await?;

    // Tenant isolation: non-SuperAdmin operators may only delegate on behalf
    // of agents in their own tenant.  Return 404 (not 403) to avoid leaking
    // whether the agent UUID exists in another tenant.
    if !op.role.is_super_admin() && delegator.tenant_id != op.tenant_id {
        return Err(ApiError(AgentumError::NotFound(format!(
            "agent not found: {agent_id}"
        ))));
    }

    // Obtain the delegator's PKCS#8 PEM private key.
    let private_key_pem = state
        .registry
        .get_decrypted_private_key_pem(&delegator.agent_id)
        .await?;

    // Issue the delegation token. current_depth = 0 for fresh delegations;
    // callers pass the incoming token's depth for re-delegation chains.
    let token = state.delegation_issuer.issue(
        &delegator.agent_id.to_string(),
        &body.delegate_id,
        &private_key_pem,
        body.scopes,
        body.session_id,
        body.ttl_seconds,
        current_depth,
    )?;

    // Decode the token we just issued to extract metadata for the response.
    // We verify against the delegator's registered public key.
    let claims = state
        .delegation_issuer
        .verify(&token, &delegator.public_key_pem)?;

    let expires_at = Utc
        .timestamp_opt(claims.exp, 0)
        .single()
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_else(|| "unknown".to_string());

    Ok((
        StatusCode::CREATED,
        Json(IssueDelegationResponse {
            delegation_token: token,
            delegator: claims.delegator.clone(),
            delegate: claims.sub.clone(),
            depth: claims.depth,
            expires_at,
        }),
    ))
}

/// GET /workspaces/{workspace_id}/projects/{project_id}/agents/{id}/delegate/verify?token=<jwt>
///
/// Verifies a delegation token that was ostensibly issued by the agent
/// identified by `:id` and returns the embedded claims on success.
#[utoipa::path(
    get,
    path = "/workspaces/{workspace_id}/projects/{project_id}/agents/{id}/delegate/verify",
    tag = "delegation",
    params(
        ("workspace_id" = String, Path, description = "Workspace UUID"),
        ("project_id" = String, Path, description = "Project UUID"),
        ("id" = String, Path, description = "Delegating agent UUID"),
        ("token" = String, Query, description = "Delegation JWT to verify"),
    ),
    responses(
        (status = 200, description = "Delegation verification result"),
        (status = 404, description = "Agent not found"),
    ),
)]
pub async fn verify_delegation(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(p): Path<AgentScopedPath>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<VerifyDelegationResponse>, ApiError> {
    let agent_id = p.id;
    // Defence-in-depth scope check (see `issue_delegation` for the
    // rationale). The route-layer `require_action(ProjectAgentRead)`
    // already gated the URL tuple.
    let scope = state
        .agent_resolver
        .resolve(&agent_id.to_string())
        .await
        .map_err(AgentumError::Database)?
        .ok_or_else(|| {
            ApiError(AgentumError::ResourceNotFound {
                resource_kind: "agent",
                id: agent_id.to_string(),
            })
        })?;
    if scope.workspace_id != p.workspace_id || scope.project_id != p.project_id {
        return Err(ApiError(AgentumError::ResourceNotFound {
            resource_kind: "agent",
            id: agent_id.to_string(),
        }));
    }

    require_agent_scope_match(&op, &agent_id.to_string())?;
    let token = params.get("token").cloned().unwrap_or_default();

    // Resolve the (purported) delegator to get its public key.
    let delegator = state.registry.lookup(&agent_id).await?;

    // Tenant isolation: non-SuperAdmin operators may only verify tokens
    // issued by agents in their own tenant.  Return 404 to avoid leaking
    // whether the agent UUID exists in another tenant.
    if !op.role.is_super_admin() && delegator.tenant_id != op.tenant_id {
        return Err(ApiError(AgentumError::NotFound(format!(
            "agent not found: {agent_id}"
        ))));
    }

    match state
        .delegation_issuer
        .verify(&token, &delegator.public_key_pem)
    {
        Ok(claims) => Ok(Json(VerifyDelegationResponse {
            valid: true,
            claims: Some(claims),
        })),
        Err(_) => Ok(Json(VerifyDelegationResponse {
            valid: false,
            claims: None,
        })),
    }
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router(state: Arc<AppState>) -> axum::Router<Arc<AppState>> {
    use crate::middleware::scope_access::{require_action, Action};
    use axum::middleware::from_fn_with_state;
    use axum::routing::{get, post};
    axum::Router::new()
        .route(
            "/workspaces/:workspace_id/projects/:project_id/agents/:id/delegate",
            post(issue_delegation).route_layer(from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectAgentConfigure),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/agents/:id/delegate/verify",
            get(verify_delegation).route_layer(from_fn_with_state(
                state,
                require_action(Action::ProjectAgentRead),
            )),
        )
}
