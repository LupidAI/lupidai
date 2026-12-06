use std::sync::Arc;

use axum::{
    extract::{Extension, Path, Query, State},
    Json,
};
use serde::Deserialize;

use agentum_lifecycle::{OrphanDetector, MAX_ORPHAN_RESULTS};

use crate::{
    error::ApiError,
    middleware::{reject_scoped_key, OperatorIdentity},
    state::AppState,
};

/// Workspace-scoped path extractor for the orphan-detection routes. The
/// router mounts these handlers under `/workspaces/:workspace_id/orphans*`,
/// so the middleware-level `require_action` gate and the handler-side
/// detector filter both read `workspace_id` from this struct.
#[derive(Deserialize)]
pub struct WorkspaceAgentsPath {
    workspace_id: uuid::Uuid,
}

/// Query parameters accepted by `GET /workspaces/{ws}/orphans`.
#[derive(Debug, Deserialize)]
pub struct OrphansQuery {
    /// Number of days of inactivity that classifies an agent as orphaned.
    /// Defaults to 30.
    pub threshold_days: Option<i64>,
}

/// `GET /workspaces/{workspace_id}/orphans`
///
/// Returns every active agent in the workspace that has not been seen for at
/// least `threshold_days` days (and was also created at least that long ago).
///
/// ### Query parameters
/// | name             | type | default | description                          |
/// |------------------|------|---------|--------------------------------------|
/// | `threshold_days` | i64  | 30      | Inactivity window in days            |
///
/// ### Response `200`
/// ```json
/// { "orphans": [...], "total": <N> }
/// ```
#[utoipa::path(
    get,
    path = "/workspaces/{workspace_id}/orphans",
    tag = "orphans",
    params(
        ("workspace_id" = String, Path, description = "Workspace UUID"),
        ("threshold_days" = Option<i64>, Query, description = "Inactivity window in days (default 30)"),
    ),
    responses((status = 200, description = "Orphaned agents")),
)]
pub async fn list_orphans(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(p): Path<WorkspaceAgentsPath>,
    Query(q): Query<OrphansQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    reject_scoped_key(&op)?;
    let threshold_days = q.threshold_days.unwrap_or(30);
    // Push the workspace filter into the SQL via the constructor's
    // `Option<Uuid>` arg. The detector adds a JOIN against `projects` and
    // predicates on `workspace_id` when `Some`.
    let detector = OrphanDetector::new(
        state.pool.clone(),
        threshold_days,
        &op.tenant_id,
        Some(p.workspace_id),
    );
    let mut orphans = detector.detect().await?;
    // The query fetches at most 1001 rows; if we got more than MAX_ORPHAN_RESULTS
    // the result was truncated — pop the extra sentinel row and signal the caller.
    let truncated = orphans.len() > MAX_ORPHAN_RESULTS;
    orphans.truncate(MAX_ORPHAN_RESULTS);
    let total = orphans.len();
    Ok(Json(serde_json::json!({
        "orphans": orphans,
        "total": total,
        "truncated": truncated,
    })))
}

/// `POST /workspaces/{workspace_id}/orphans/detect`
///
/// Runs orphan detection in the workspace and persists a `"warning"` severity
/// alert for every orphaned agent found.  Idempotent in the sense that it
/// always re-scans; the underlying notifier deduplicates against existing
/// unacked alerts so repeated callers do not produce alert storms.
///
/// ### Query parameters
/// | name             | type | default | description                          |
/// |------------------|------|---------|--------------------------------------|
/// | `threshold_days` | i64  | 30      | Inactivity window in days            |
///
/// ### Response `200`
/// ```json
/// { "orphans": [...], "total": <N>, "alerts_created": <N> }
/// ```
#[utoipa::path(
    post,
    path = "/workspaces/{workspace_id}/orphans/detect",
    tag = "orphans",
    params(
        ("workspace_id" = String, Path, description = "Workspace UUID"),
        ("threshold_days" = Option<i64>, Query, description = "Inactivity window in days (default 30)"),
    ),
    responses((status = 200, description = "Orphan detection results with alerts created")),
)]
pub async fn detect_and_alert_orphans(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(p): Path<WorkspaceAgentsPath>,
    Query(q): Query<OrphansQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let threshold_days = q.threshold_days.unwrap_or(30);
    let detector = OrphanDetector::new(
        state.pool.clone(),
        threshold_days,
        &op.tenant_id,
        Some(p.workspace_id),
    );
    let (mut orphans, alerts_created) = detector.detect_and_alert(&state.notifier).await?;
    let truncated = orphans.len() > MAX_ORPHAN_RESULTS;
    orphans.truncate(MAX_ORPHAN_RESULTS);
    let total = orphans.len();
    Ok(Json(serde_json::json!({
        "orphans": orphans,
        "total": total,
        "alerts_created": alerts_created,
        "truncated": truncated,
    })))
}

/// Mount orphan-detection endpoints.
///
/// Routes live under `/workspaces/:workspace_id/` with `require_action`
/// gates at the route layer. `WorkspaceRead` gates the read-only list
/// endpoint; the dedicated `WorkspaceOrphanDetect` variant gates the
/// side-effecting POST that materializes alerts.
pub fn router(state: Arc<AppState>) -> axum::Router<Arc<AppState>> {
    use crate::middleware::scope_access::{require_action, Action};
    use axum::middleware::from_fn_with_state;
    use axum::routing::{get, post};
    axum::Router::new()
        .route(
            "/workspaces/:workspace_id/orphans",
            get(list_orphans).route_layer(from_fn_with_state(
                state.clone(),
                require_action(Action::WorkspaceRead),
            )),
        )
        .route(
            "/workspaces/:workspace_id/orphans/detect",
            post(detect_and_alert_orphans).route_layer(from_fn_with_state(
                state,
                require_action(Action::WorkspaceOrphanDetect),
            )),
        )
}
