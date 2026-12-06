use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use serde_json::json;
use std::sync::Arc;

use crate::state::AppState;

/// GET /health/live — liveness probe. Always returns 200 as long as the server is running.
#[utoipa::path(
    get,
    path = "/health/live",
    tag = "health",
    responses(
        (status = 200, description = "Service alive"),
    ),
)]
pub async fn liveness() -> impl IntoResponse {
    Json(json!({
        "status": "alive",
        "service": "agentum-api",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

/// GET /health/ready — readiness probe. Checks DB connectivity and key subsystems.
#[utoipa::path(
    get,
    path = "/health/ready",
    tag = "health",
    responses(
        (status = 200, description = "Service ready"),
        (status = 503, description = "Service not ready"),
    ),
)]
pub async fn readiness(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let db_ok = sqlx::query("SELECT 1").fetch_one(&state.pool).await.is_ok();

    let blocklist_size = state.blocklist.len();

    if db_ok {
        (
            StatusCode::OK,
            Json(json!({
                "status": "ready",
                "checks": {
                    "database": "ok",
                    "blocklist_entries": blocklist_size,
                }
            })),
        )
            .into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "status": "not_ready",
                "checks": {
                    "database": "unavailable",
                }
            })),
        )
            .into_response()
    }
}

/// GET /health — combined backward-compatible check. Returns 200 if ready, 503 otherwise.
#[utoipa::path(
    get,
    path = "/health",
    tag = "health",
    responses(
        (status = 200, description = "Service healthy"),
        (status = 503, description = "Service unavailable"),
    ),
)]
pub async fn health(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let db_ok = sqlx::query("SELECT 1").fetch_one(&state.pool).await.is_ok();

    if db_ok {
        (
            StatusCode::OK,
            Json(json!({
                "status": "ok",
                "service": "agentum-api",
                "version": env!("CARGO_PKG_VERSION"),
            })),
        )
            .into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "status": "degraded",
                "service": "agentum-api",
            })),
        )
            .into_response()
    }
}

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::get;
    axum::Router::new()
        .route("/health", get(health))
        .route("/health/live", get(liveness))
        .route("/health/ready", get(readiness))
        // Versioned aliases — some monitoring setups expect /api/v1/health
        .route("/api/v1/health", get(health))
        .route("/api/v1/health/live", get(liveness))
        .route("/api/v1/health/ready", get(readiness))
}
