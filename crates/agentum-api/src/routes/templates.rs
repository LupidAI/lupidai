//! Workspace-template catalog endpoint for the frontend wizard.
//!
//! Mounted at `/api/v1/templates/workspaces`. Gated by `Action::TenantRead`
//! wired as a `route_layer` (mirroring the `/tenant/addons` pattern in
//! `routes/addons.rs`). The catalog is identity-independent, so the
//! handler itself takes no operator argument — auth is enforced by the
//! `route_layer` above.

use std::sync::Arc;

use axum::{middleware as axum_middleware, response::IntoResponse, routing::get, Json, Router};
use serde_json::json;

use crate::middleware::scope_access::{require_action, Action};
use crate::state::AppState;

pub fn router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
        .route(
            // Relative path; nested under /api/v1 by build_router.
            "/templates/workspaces",
            get(list_workspace_templates).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantRead),
            )),
        )
        .with_state(state)
}

async fn list_workspace_templates() -> impl IntoResponse {
    Json(json!({
        "templates": agentum_core::templates::WORKSPACE_TEMPLATES,
    }))
}
