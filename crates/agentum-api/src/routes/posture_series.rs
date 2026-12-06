//! Task 0.3 — time-bucketed posture series endpoint.
//!
//! Exposes three routes (tenant-scoped, workspace-scoped, project-scoped):
//!
//! * `GET /tenant/posture/series?since=1h|24h|7d|30d`
//! * `GET /workspaces/:workspace_id/posture/series?since=...`
//! * `GET /workspaces/:workspace_id/projects/:project_id/posture/series?since=...`
//!
//! All return the same JSON shape:
//!
//! ```json
//! {
//!   "bucket_seconds": 1800,
//!   "buckets": [
//!     {"ts": "2026-06-05T12:00:00+00:00", "deny": 3, "anom": 0, "hitl": 1, "ok": 142}
//!   ]
//! }
//! ```
//!
//! ## Horizon → bucket table
//!
//! | `since` | Window  | Bucket |
//! |---------|---------|--------|
//! | `1h`    | 1 h     | 1 min  |
//! | `24h`   | 24 h    | 30 min |
//! | `7d`    | 7 d     | 1 h    |
//! | `30d`   | 30 d    | 6 h    |
//! | other   | → 400   |        |
//!
//! ## Cedar gate
//!
//! The two workspace/project routes use `Action::WorkspaceAuditRead` — same
//! gate used by `workspace_posture.rs`, `workspace_audit.rs`, and `firings.rs`.
//! The middleware 404s on cross-tenant / unknown-workspace lookups so an
//! attacker scanning UUIDs can't infer workspace existence.
//!
//! The tenant route uses `Action::TenantAuditReadCrossWorkspace` — the same
//! cross-workspace tenant gate as `GET /tenant/risk` (`observability_risk.rs`).
//! It has no workspace UUID in the path: the rollup aggregates every workspace
//! in the caller's tenant.
//!
//! ## Tenant scoping
//!
//! Every ClickHouse query is scoped by `tenant_id` sourced from
//! `OperatorIdentity`. Workspace and project IDs are passed through
//! `ch_string_safe`-validated inline parameters inside the audit store's
//! implementation — never interpolated directly from the URL path here.

use std::sync::Arc;

use axum::{
    extract::{Extension, Path, Query, State},
    middleware as axum_middleware,
    routing::get,
    Json, Router,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use agentum_audit::PostureSeriesBucket;
use agentum_core::AgentumError;

use crate::{
    error::ApiError,
    middleware::scope_access::{require_action, Action},
    middleware::{reject_scoped_key, require_role, OperatorIdentity, OperatorRole},
    state::AppState,
};

// ───── Horizon → bucket mapping ─────────────────────────────────────────────

/// Maps a `since` query-parameter value to `(window_secs, bucket_secs)`.
///
/// Returns `None` for unrecognised values — the handler maps this to a
/// `400 Bad Request`. The mapping is the single source of truth shared by
/// both handler paths and the unit tests.
pub fn bucket_for(since: &str) -> Option<(u64, u64)> {
    match since {
        "1h" => Some((3_600, 60)),          // 1 h window, 1 min bucket
        "24h" => Some((86_400, 1_800)),     // 24 h window, 30 min bucket
        "7d" => Some((604_800, 3_600)),     // 7 d window, 1 h bucket
        "30d" => Some((2_592_000, 21_600)), // 30 d window, 6 h bucket
        _ => None,
    }
}

// ───── Query parameters ──────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct PostureSeriesQuery {
    /// Time horizon: `"1h"`, `"24h"`, `"7d"`, or `"30d"`.
    ///
    /// Missing `since` defaults to `"24h"` (most-used horizon on the
    /// observability page per the plan's UX notes). Callers that need
    /// a strict "no default" policy can pass `?since=` (empty string) to
    /// get a 400 immediately.
    #[serde(default = "default_since")]
    pub since: String,
}

fn default_since() -> String {
    "24h".to_string()
}

// ───── Response shape ────────────────────────────────────────────────────────

/// Wire response for both workspace-scoped and project-scoped series routes.
#[derive(Debug, Serialize)]
pub struct PostureSeriesResponse {
    /// Width of each time bucket in seconds. Derived from `since`.
    pub bucket_seconds: u64,
    /// Ordered list of time buckets (ascending `ts`). May be empty for
    /// windows with no audit events.
    pub buckets: Vec<PostureSeriesBucket>,
}

// ───── Handlers ─────────────────────────────────────────────────────────────

/// `GET /tenant/posture/series`
///
/// Tenant-wide rollup: aggregates audit events across **all** workspaces and
/// projects in the caller's tenant into the same time-bucketed posture series.
/// Cedar gate: `TenantAuditReadCrossWorkspace` (the cross-workspace tenant gate
/// `GET /tenant/risk` uses). Passing `None` for both the workspace and project
/// scope drops the per-scope `WHERE` clause, so the single ClickHouse query
/// sums tenant-wide in one pass — no per-workspace fan-out / N+1.
pub async fn get_tenant_posture_series(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(params): Query<PostureSeriesQuery>,
) -> Result<Json<PostureSeriesResponse>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    let Some((window_secs, bucket_secs)) = bucket_for(&params.since) else {
        return Err(ApiError(AgentumError::BadRequest(format!(
            "invalid since value '{}'; must be one of: 1h, 24h, 7d, 30d",
            params.since
        ))));
    };

    let buckets = state
        .audit_store
        .posture_series(&op.tenant_id, None, None, window_secs, bucket_secs)
        .await
        .map_err(ApiError)?;

    Ok(Json(PostureSeriesResponse {
        bucket_seconds: bucket_secs,
        buckets,
    }))
}

/// `GET /workspaces/:workspace_id/posture/series`
///
/// Workspace-scoped series: counts all audit events in the workspace
/// regardless of project. Cedar gate: `WorkspaceAuditRead`.
pub async fn get_workspace_posture_series(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(workspace_id): Path<Uuid>,
    Query(params): Query<PostureSeriesQuery>,
) -> Result<Json<PostureSeriesResponse>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    let Some((window_secs, bucket_secs)) = bucket_for(&params.since) else {
        return Err(ApiError(AgentumError::BadRequest(format!(
            "invalid since value '{}'; must be one of: 1h, 24h, 7d, 30d",
            params.since
        ))));
    };

    let workspace_id_str = workspace_id.to_string();
    let buckets = state
        .audit_store
        .posture_series(
            &op.tenant_id,
            Some(&workspace_id_str),
            None,
            window_secs,
            bucket_secs,
        )
        .await
        .map_err(ApiError)?;

    Ok(Json(PostureSeriesResponse {
        bucket_seconds: bucket_secs,
        buckets,
    }))
}

/// `GET /workspaces/:workspace_id/projects/:project_id/posture/series`
///
/// Project-scoped series: counts only audit events belonging to the given
/// project. Cedar gate: `WorkspaceAuditRead` (reuses the workspace gate — the
/// project UUID is already validated to belong to this workspace by the
/// scope-access middleware).
pub async fn get_project_posture_series(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
    Query(params): Query<PostureSeriesQuery>,
) -> Result<Json<PostureSeriesResponse>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    let Some((window_secs, bucket_secs)) = bucket_for(&params.since) else {
        return Err(ApiError(AgentumError::BadRequest(format!(
            "invalid since value '{}'; must be one of: 1h, 24h, 7d, 30d",
            params.since
        ))));
    };

    let workspace_id_str = workspace_id.to_string();
    let project_id_str = project_id.to_string();
    let buckets = state
        .audit_store
        .posture_series(
            &op.tenant_id,
            Some(&workspace_id_str),
            Some(&project_id_str),
            window_secs,
            bucket_secs,
        )
        .await
        .map_err(ApiError)?;

    Ok(Json(PostureSeriesResponse {
        bucket_seconds: bucket_secs,
        buckets,
    }))
}

// ───── Router ────────────────────────────────────────────────────────────────

/// Mount the three series routes.
///
/// The two workspace/project routes sit under the `WorkspaceAuditRead` gate:
/// the `require_action` middleware validates the workspace UUID against the
/// operator's tenant and 404s on unknown/cross-tenant workspaces — the same
/// posture used by `workspace_posture.rs` and `workspace_audit.rs`.
///
/// The tenant route sits under `TenantAuditReadCrossWorkspace` (the gate
/// `/tenant/risk` uses): no workspace UUID in the path, tenant-wide rollup.
pub fn router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/tenant/posture/series",
            get(get_tenant_posture_series).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::TenantAuditReadCrossWorkspace),
            )),
        )
        .route(
            "/workspaces/:workspace_id/posture/series",
            get(get_workspace_posture_series).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::WorkspaceAuditRead),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/posture/series",
            get(get_project_posture_series).route_layer(axum_middleware::from_fn_with_state(
                state,
                require_action(Action::WorkspaceAuditRead),
            )),
        )
}

// ───── Tests ─────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // ── bucket_for mapping ───────────────────────────────────────────────────

    #[test]
    fn bucket_for_known_horizons() {
        let (w, b) = bucket_for("1h").expect("1h must map");
        assert_eq!(w, 3_600, "1h window must be 3600s");
        assert_eq!(b, 60, "1h bucket must be 60s (1 min)");

        let (w, b) = bucket_for("24h").expect("24h must map");
        assert_eq!(w, 86_400, "24h window must be 86400s");
        assert_eq!(b, 1_800, "24h bucket must be 1800s (30 min)");

        let (w, b) = bucket_for("7d").expect("7d must map");
        assert_eq!(w, 604_800, "7d window must be 604800s");
        assert_eq!(b, 3_600, "7d bucket must be 3600s (1 h)");

        let (w, b) = bucket_for("30d").expect("30d must map");
        assert_eq!(w, 2_592_000, "30d window must be 2592000s");
        assert_eq!(b, 21_600, "30d bucket must be 21600s (6 h)");
    }

    #[test]
    fn bucket_for_unknown_horizon_returns_none() {
        assert!(bucket_for("").is_none(), "empty string must return None");
        assert!(bucket_for("2h").is_none(), "2h is not a valid horizon");
        assert!(bucket_for("1d").is_none(), "1d is not a valid horizon");
        assert!(bucket_for("3m").is_none(), "3m is not a valid horizon");
        assert!(
            bucket_for("weekly").is_none(),
            "free-form text must return None"
        );
    }

    // ── bucket counts ────────────────────────────────────────────────────────

    #[test]
    fn bucket_for_1h_has_60_buckets() {
        let (window, bucket) = bucket_for("1h").unwrap();
        assert_eq!(window / bucket, 60, "1h / 1min = 60 buckets");
    }

    #[test]
    fn bucket_for_24h_has_48_buckets() {
        let (window, bucket) = bucket_for("24h").unwrap();
        assert_eq!(window / bucket, 48, "24h / 30min = 48 buckets");
    }

    #[test]
    fn bucket_for_7d_has_168_buckets() {
        let (window, bucket) = bucket_for("7d").unwrap();
        assert_eq!(window / bucket, 168, "7d / 1h = 168 buckets");
    }

    #[test]
    fn bucket_for_30d_has_120_buckets() {
        let (window, bucket) = bucket_for("30d").unwrap();
        assert_eq!(window / bucket, 120, "30d / 6h = 120 buckets");
    }

    // ── wire shape ───────────────────────────────────────────────────────────

    #[test]
    fn posture_series_response_serializes_expected_shape() {
        let resp = PostureSeriesResponse {
            bucket_seconds: 1_800,
            buckets: vec![PostureSeriesBucket {
                ts: "2026-06-05T12:00:00+00:00".to_string(),
                deny: 3,
                masked: 5,
                anom: 1,
                hitl: 0,
                ok: 142,
            }],
        };
        let v = serde_json::to_value(&resp).expect("serialize");
        assert_eq!(v["bucket_seconds"], 1_800);
        let b0 = &v["buckets"][0];
        assert_eq!(b0["ts"], "2026-06-05T12:00:00+00:00");
        assert_eq!(b0["deny"], 3);
        assert_eq!(b0["masked"], 5);
        assert_eq!(b0["anom"], 1);
        assert_eq!(b0["hitl"], 0);
        assert_eq!(b0["ok"], 142);
    }

    #[test]
    fn posture_series_response_empty_buckets_serializes_as_array() {
        let resp = PostureSeriesResponse {
            bucket_seconds: 3_600,
            buckets: vec![],
        };
        let v = serde_json::to_value(&resp).expect("serialize");
        assert!(v["buckets"].is_array());
        assert!(
            v["buckets"].as_array().unwrap().is_empty(),
            "empty buckets must serialize as []"
        );
    }

    #[test]
    fn default_since_is_24h() {
        assert_eq!(default_since(), "24h");
    }
}
