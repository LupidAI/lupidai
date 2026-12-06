//! Kubernetes cluster governance API routes — cluster listing, pod injection status,
//! and rolling restart triggers.

use std::sync::Arc;

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json, Router,
};

use crate::{error::ApiError, state::AppState};

// ---------------------------------------------------------------------------
// GET /clusters — list registered clusters for the tenant
// ---------------------------------------------------------------------------

async fn list_clusters(
    State(_state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Query clusters table (from migration 033 — not yet created in our sprints).
    // For now, return empty list.
    Ok(Json(serde_json::json!({
        "clusters": [],
        "total": 0
    })))
}

// ---------------------------------------------------------------------------
// GET /clusters/:id/namespaces/:ns/governance-status — pod injection status
// ---------------------------------------------------------------------------

async fn governance_status(
    State(_state): State<Arc<AppState>>,
    Path((cluster_id, namespace)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // In production: queries K8s API for pod injection status.
    // Returns mock data until cluster integration is wired.
    Ok(Json(serde_json::json!({
        "cluster_id": cluster_id,
        "namespace": namespace,
        "total_pods": 0,
        "injected_pods": 0,
        "pending_pods": 0,
        "pending_pod_names": [],
        "governance_percentage": 100.0
    })))
}

// ---------------------------------------------------------------------------
// POST /clusters/:id/namespaces/:ns/rolling-restart — trigger deployment restart
// ---------------------------------------------------------------------------

async fn rolling_restart(
    State(_state): State<Arc<AppState>>,
    Path((cluster_id, namespace)): Path<(String, String)>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    // In production: calls K8s API to restart deployments in the namespace.
    tracing::info!(cluster_id, namespace, "Rolling restart requested");
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "status": "accepted",
            "cluster_id": cluster_id,
            "namespace": namespace,
            "message": "Rolling restart initiated"
        })),
    ))
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router() -> Router<Arc<AppState>> {
    use axum::routing::{get, post};
    Router::new()
        .route("/clusters", get(list_clusters))
        .route(
            "/clusters/:id/namespaces/:ns/governance-status",
            get(governance_status),
        )
        .route(
            "/clusters/:id/namespaces/:ns/rolling-restart",
            post(rolling_restart),
        )
}
