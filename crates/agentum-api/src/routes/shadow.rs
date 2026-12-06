use std::sync::Arc;

use axum::{
    extract::{Extension, Path, State},
    http::StatusCode,
    Json,
};
use serde::Deserialize;

use crate::{
    error::ApiError,
    middleware::{reject_scoped_key, require_role, OperatorIdentity, OperatorRole},
    state::AppState,
};

#[derive(Debug, Deserialize)]
pub struct RecordShadowBody {
    pub source_ip: String,
    pub endpoint: String,
    pub detected_framework: Option<String>,
}

#[utoipa::path(
    get,
    path = "/shadow",
    tag = "shadow",
    responses((status = 200, description = "Shadow agents")),
)]
pub async fn list_shadow(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;
    let agents = state
        .shadow_detector
        .list_unregistered(&op.tenant_id)
        .await?;
    Ok(Json(serde_json::json!({
        "shadow_agents": agents,
        "total": agents.len(),
    })))
}

/// Record a new shadow agent observation (called by gateway probe).
#[utoipa::path(
    post,
    path = "/shadow",
    tag = "shadow",
    responses(
        (status = 201, description = "Shadow observation recorded"),
        (status = 400, description = "Bad request"),
    ),
)]
pub async fn record_shadow(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(body): Json<RecordShadowBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_role(&op, OperatorRole::Operator)?;

    // Input validation
    if body.source_ip.trim().is_empty() {
        return Err(ApiError(agentum_core::AgentumError::Config(
            "source_ip must not be empty".into(),
        )));
    }
    if body.source_ip.len() > 45 {
        // max IPv6 length is 45 chars (full form with zone ID)
        return Err(ApiError(agentum_core::AgentumError::Config(
            "source_ip too long".into(),
        )));
    }
    if body.endpoint.trim().is_empty() {
        return Err(ApiError(agentum_core::AgentumError::Config(
            "endpoint must not be empty".into(),
        )));
    }
    if body.endpoint.len() > 500 {
        return Err(ApiError(agentum_core::AgentumError::Config(
            "endpoint must not exceed 500 characters".into(),
        )));
    }
    if let Some(ref fw) = body.detected_framework {
        if fw.len() > 100 {
            return Err(ApiError(agentum_core::AgentumError::Config(
                "detected_framework must not exceed 100 characters".into(),
            )));
        }
    }

    let shadow_id = state
        .shadow_detector
        .record(
            &body.source_ip,
            &body.endpoint,
            body.detected_framework.as_deref(),
            &op.tenant_id,
        )
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "shadow_id": shadow_id,
            "source_ip": body.source_ip,
            "endpoint": body.endpoint,
        })),
    ))
}

/// Promote a shadow agent: mark it as a registered/known agent.
#[utoipa::path(
    post,
    path = "/shadow/{id}/promote",
    tag = "shadow",
    params(
        ("id" = String, Path, description = "Shadow agent ID"),
    ),
    responses(
        (status = 200, description = "Shadow agent promoted"),
        (status = 404, description = "Shadow agent not found"),
    ),
)]
pub async fn promote_shadow(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(shadow_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    state
        .shadow_detector
        .promote(&shadow_id, &op.tenant_id)
        .await?;
    Ok(Json(serde_json::json!({
        "shadow_id": shadow_id,
        "promoted": true,
    })))
}

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::{get, post};
    axum::Router::new()
        .route("/shadow", get(list_shadow))
        .route("/shadow", post(record_shadow))
        .route("/shadow/:id/promote", post(promote_shadow))
}
