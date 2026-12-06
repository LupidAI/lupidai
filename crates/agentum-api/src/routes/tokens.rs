use std::sync::Arc;

use axum::{
    extract::{Extension, State},
    http::StatusCode,
    Json,
};
use serde::Deserialize;

use crate::{
    error::ApiError,
    middleware::{require_agent_scope_match, require_role, OperatorIdentity, OperatorRole},
    state::AppState,
};

#[derive(Debug, Deserialize)]
pub struct IssueTokenBody {
    pub agent_id: String,
    pub session_id: String,
    pub allowed_tools: Vec<String>,
    pub data_classes: Vec<String>,
    pub ttl_minutes: Option<i64>,
}

#[utoipa::path(
    post,
    path = "/tokens",
    tag = "tokens",
    responses(
        (status = 201, description = "Token issued"),
        (status = 400, description = "Bad request"),
        (status = 404, description = "Agent not found"),
    ),
)]
pub async fn issue_token(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(body): Json<IssueTokenBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_role(&op, OperatorRole::Operator)?;
    require_agent_scope_match(&op, &body.agent_id)?;
    // Validate agent exists and is active before issuing a capability token
    let agent_id_uuid: uuid::Uuid = body
        .agent_id
        .parse()
        .map_err(agentum_core::AgentumError::Uuid)?;
    let _ = state.registry.lookup(&agent_id_uuid).await?;
    let token = state.capability_issuer.issue(
        &body.agent_id,
        &body.session_id,
        body.allowed_tools,
        body.data_classes,
        body.ttl_minutes.unwrap_or(30),
        None,
        0,
    )?;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "token": token,
            "agent_id": body.agent_id,
            "session_id": body.session_id,
        })),
    ))
}

#[derive(Debug, Deserialize)]
pub struct ElevateTokenBody {
    /// The existing capability token to extend.
    pub token: String,
    /// Additional tools to grant on top of the existing set.
    pub additional_tools: Vec<String>,
    /// Optional extended TTL (minutes). Defaults to 30.
    pub ttl_minutes: Option<i64>,
}

/// Elevate an existing capability token by merging in additional tool permissions.
/// The resulting token is a fresh issuance — original token remains valid until it expires.
#[utoipa::path(
    post,
    path = "/tokens/elevate",
    tag = "tokens",
    responses(
        (status = 201, description = "Elevated token issued"),
        (status = 400, description = "Bad request"),
    ),
)]
pub async fn elevate_token(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(body): Json<ElevateTokenBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_role(&op, OperatorRole::Operator)?;
    let claims = state.capability_issuer.verify(&body.token)?;
    require_agent_scope_match(&op, &claims.sub)?;

    // Merge existing + additional tools, deduplicating
    let mut merged_tools = claims.allowed_tools.clone();
    for tool in &body.additional_tools {
        if !merged_tools.contains(tool) {
            merged_tools.push(tool.clone());
        }
    }

    let elevated = state.capability_issuer.issue(
        &claims.sub,
        &claims.session_id,
        merged_tools,
        claims.data_classes.clone(),
        body.ttl_minutes.unwrap_or(30),
        claims.delegated_from.clone(),
        claims.delegation_depth,
    )?;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "token": elevated,
            "agent_id": claims.sub,
            "session_id": claims.session_id,
            "elevated": true,
        })),
    ))
}

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::post;
    axum::Router::new()
        .route("/tokens", post(issue_token))
        .route("/tokens/elevate", post(elevate_token))
}
