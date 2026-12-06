//! Workspace-scoped alert-firings heatmap
//! (`docs/superpowers/plans/2026-06-07-workspace-alerts-page.md` — Task 2.1).
//!
//! `GET /workspaces/:workspace_id/alerts/heatmap`
//!
//! Three dimensions:
//!   * `projects-rules` (default) — y = project_id, x = rule_id
//!   * `endpoints-rules`          — y = device_id,  x = rule_id
//!   * `time-projects`            — y = project_id, x = hour bucket
//!
//! Window: `24h | 7d | 30d` (default `7d`).
//!
//! Cells are sparse (only non-zero counts surface) and the result is
//! capped at 500 cells in the SQL itself — the cap is a hard bound on
//! response size, not a query-shaping hint.
//!
//! ## Cedar gate
//!
//! `Action::WorkspaceAuditRead` — same gate as `workspace_alerts`,
//! `workspace_posture`, `workspace_audit`, `firing_correlations`. The
//! `require_action` middleware 404s on cross-tenant / unknown workspace,
//! so an attacker scanning IDs can't infer the existence of workspaces
//! they have no grant on.
//!
//! ## SQL injection posture
//!
//! `x_col` and `y_col` come from a server-side allowlisted `match` in
//! [`select_axes`] — never from the caller. `interval` comes from
//! [`window_to_interval`] which returns one of three `'static str`
//! literals. The only caller-supplied values bound at runtime are
//! `tenant_id` ($1) and `workspace_id` ($2), both via `.bind(...)`.
//!
//! ## `rule_id` lives in `detail` JSON, not as a column
//!
//! Mig 137 added `workspace_id` / `project_id` / `device_id` to `alerts`
//! but `rule_id` is still stamped into `detail` by the alert sink. The
//! heatmap extracts it with `(detail::jsonb ->> 'rule_id')`. Rows whose
//! `detail` is non-JSON (legacy / hand-inserted) cast-fail and are
//! filtered with the `detail IS JSON` guard so a malformed row can't
//! poison the whole response.

use std::sync::Arc;

use axum::{
    extract::{Extension, Path, Query, State},
    middleware as axum_middleware,
    routing::get,
    Json, Router,
};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use agentum_core::AgentumError;

use crate::error::ApiError;
use crate::middleware::scope_access::{require_action, Action};
use crate::middleware::{reject_scoped_key, require_role, OperatorIdentity, OperatorRole};
use crate::state::AppState;

/// Hard cap on the number of cells the SQL returns. Surfaced as a
/// `LIMIT` clause inside the generated query so a workspace with
/// thousands of `(rule, project)` pairs can't blow the response budget.
/// 500 chosen to match the plan's headline figure; the frontend
/// renders sparse cells and will paginate / drill-down beyond that.
pub(crate) const WS_ALERTS_HEATMAP_MAX_CELLS: i64 = 500;

/// Query string for `GET /workspaces/:workspace_id/alerts/heatmap`.
#[derive(Debug, Deserialize)]
pub struct HeatmapQuery {
    #[serde(default = "default_dim")]
    pub dim: String,
    #[serde(default = "default_window")]
    pub window: String,
}

fn default_dim() -> String {
    "projects-rules".to_string()
}

fn default_window() -> String {
    "7d".to_string()
}

/// One non-zero `(x, y, count)` triple. Sparse — zero-count cells are
/// not emitted.
#[derive(Debug, Serialize)]
pub struct Cell {
    pub x: String,
    pub y: String,
    pub count: i64,
}

#[derive(Debug, Serialize)]
pub struct HeatmapMeta {
    /// Reserved for the v1.5 RBAC-filtered surface; today the gate is
    /// at the Cedar layer and the SQL doesn't further restrict, so
    /// always `false` in v1. Kept on the wire so the contract is
    /// future-proof.
    pub filtered_by_rbac: bool,
    pub x_axis_total: usize,
    pub y_axis_total: usize,
}

#[derive(Debug, Serialize)]
pub struct HeatmapResponse {
    pub dim: String,
    pub window: String,
    pub cells: Vec<Cell>,
    pub meta: HeatmapMeta,
}

/// Translate a `window` query-string value to a Postgres `INTERVAL`
/// literal. Returns `BadRequest` on anything outside the allowlist so
/// the caller can branch on a stable error code without substring
/// matching the message.
fn window_to_interval(window: &str) -> Result<&'static str, AgentumError> {
    match window {
        "24h" => Ok("1 day"),
        "7d" => Ok("7 days"),
        "30d" => Ok("30 days"),
        _ => Err(AgentumError::BadRequest(
            "invalid_heatmap_window".to_string(),
        )),
    }
}

/// Translate a `dim` query-string value to the `(x_col, y_col)` SQL
/// fragments that build the heatmap projection. The fragments are
/// `'static str` literals chosen from a fixed allowlist — never
/// caller-supplied — so the SQL builder can interpolate them without
/// quoting concerns.
///
/// `rule_id` is extracted from `alerts.detail` (JSON-as-TEXT) because
/// it isn't a top-level column on the table; see the module docstring.
fn select_axes(dim: &str) -> Result<(&'static str, &'static str), AgentumError> {
    match dim {
        // y = project (workspace-level rows fall under the
        // `__workspace__` synthetic bucket so the frontend renders
        // them in a single sentinel row), x = rule.
        "projects-rules" => Ok((
            "COALESCE(detail::jsonb ->> 'rule_id', '__unknown_rule__')",
            "COALESCE(project_id::text, '__workspace__')",
        )),
        // y = device, x = rule. Endpoint-plane firings without an
        // attached agent surface under `__no_device__`.
        "endpoints-rules" => Ok((
            "COALESCE(detail::jsonb ->> 'rule_id', '__unknown_rule__')",
            "COALESCE(device_id::text, '__no_device__')",
        )),
        // y = project, x = hour bucket. `date_trunc` returns a
        // `timestamptz`; cast to text for a stable wire shape.
        "time-projects" => Ok((
            "date_trunc('hour', first_seen_at::timestamptz)::text",
            "COALESCE(project_id::text, '__workspace__')",
        )),
        _ => Err(AgentumError::BadRequest("invalid_heatmap_dim".to_string())),
    }
}

/// Build the heatmap SQL. Both axes and the interval literal come from
/// server-side allowlists — no caller-supplied SQL fragments. The
/// `tenant_id` ($1) and `workspace_id` ($2) bindings stay parameterised.
///
/// The `detail IS JSON` guard skips rows with malformed `detail` so a
/// single bad row can't fail the cast for the whole projection. This
/// is Postgres-15+ syntax; the workspace pins to 15.x.
fn build_heatmap_sql(dim: &str, window: &str) -> Result<String, AgentumError> {
    let (x_col, y_col) = select_axes(dim)?;
    let interval = window_to_interval(window)?;
    Ok(format!(
        "SELECT {x_col} AS x, \
                {y_col} AS y, \
                COUNT(*)::bigint AS c \
           FROM alerts \
          WHERE tenant_id = $1 \
            AND workspace_id = $2::uuid \
            AND first_seen_at::timestamptz >= NOW() - INTERVAL '{interval}' \
            AND (detail IS NULL OR detail IS JSON) \
          GROUP BY 1, 2 \
          ORDER BY c DESC \
          LIMIT {limit}",
        x_col = x_col,
        y_col = y_col,
        interval = interval,
        limit = WS_ALERTS_HEATMAP_MAX_CELLS,
    ))
}

/// `GET /workspaces/:workspace_id/alerts/heatmap`
///
/// Workspace-rollup heatmap of alert firings. The route layer
/// (`require_action(WorkspaceAuditRead)`) handles cross-tenant /
/// unknown-workspace 404 and Cedar-deny 403; inside the handler we
/// additionally workspace-scope the SQL so an attacker who guessed a
/// workspace_id from another tenant can't enumerate via this surface.
pub async fn get_workspace_alerts_heatmap(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(workspace_id): Path<Uuid>,
    Query(q): Query<HeatmapQuery>,
) -> Result<Json<HeatmapResponse>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    let sql = build_heatmap_sql(&q.dim, &q.window)?;

    let rows = sqlx::query(&sql)
        .bind(&op.tenant_id)
        .bind(workspace_id.to_string())
        .fetch_all(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

    let cells: Vec<Cell> = rows
        .iter()
        .map(|r| Cell {
            x: r.try_get::<String, _>("x").unwrap_or_default(),
            y: r.try_get::<String, _>("y").unwrap_or_default(),
            count: r.try_get::<i64, _>("c").unwrap_or(0),
        })
        .collect();

    let x_axis_total = cells
        .iter()
        .map(|c| c.x.as_str())
        .collect::<std::collections::HashSet<_>>()
        .len();
    let y_axis_total = cells
        .iter()
        .map(|c| c.y.as_str())
        .collect::<std::collections::HashSet<_>>()
        .len();

    Ok(Json(HeatmapResponse {
        dim: q.dim,
        window: q.window,
        cells,
        meta: HeatmapMeta {
            filtered_by_rbac: false,
            x_axis_total,
            y_axis_total,
        },
    }))
}

/// Query string for `GET /workspaces/:workspace_id/alerts/timeline`.
#[derive(Debug, Deserialize)]
pub struct TimelineQuery {
    #[serde(default = "default_window")]
    pub window: String,
    #[serde(default = "default_bucket")]
    pub bucket: String,
}

fn default_bucket() -> String {
    "hour".to_string()
}

/// One time bucket on the timeline with severity-stacked counts. Zero
/// severities are emitted as 0 — the frontend stacks all four channels
/// every bucket.
#[derive(Debug, Serialize)]
pub struct TimelineBucket {
    pub bucket_start: String,
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
}

#[derive(Debug, Serialize)]
pub struct TimelineResponse {
    pub window: String,
    pub bucket: String,
    pub buckets: Vec<TimelineBucket>,
    /// Reserved for the next-phase prev-vs-current ratio. Always `None`
    /// in this slice; kept on the wire so the frontend contract is
    /// stable when the next task fills it in.
    pub prev_period_ratio: Option<f64>,
}

/// Build the timeline SQL. The interval literal comes from the existing
/// `window_to_interval` allowlist; the `date_trunc` unit comes from a
/// fixed-string allowlist here. Only `tenant_id` ($1) and `workspace_id`
/// ($2) are caller-supplied and bound via `.bind(...)`.
fn build_timeline_sql(window: &str, bucket: &str) -> Result<String, AgentumError> {
    let interval = window_to_interval(window)?;
    let trunc = match bucket {
        "hour" => "hour",
        "day" => "day",
        other => {
            return Err(AgentumError::BadRequest(format!(
                "invalid_timeline_bucket: {other}"
            )))
        }
    };
    Ok(format!(
        "SELECT date_trunc('{trunc}', first_seen_at::timestamptz)::text AS bucket_start, \
                COALESCE(severity, 'low') AS severity, \
                COUNT(*)::bigint AS c \
           FROM alerts \
          WHERE tenant_id = $1 \
            AND workspace_id = $2::uuid \
            AND first_seen_at::timestamptz >= NOW() - INTERVAL '{interval}' \
          GROUP BY 1, 2 \
          ORDER BY 1 ASC",
        trunc = trunc,
        interval = interval,
    ))
}

/// `GET /workspaces/:workspace_id/alerts/timeline`
///
/// Per-bucket severity counts over the requested window. Bucket is
/// `hour | day` (default `hour`); window is `24h | 7d | 30d` (default
/// `7d`, inherited from `default_window`). The handler mirrors
/// `get_workspace_alerts_heatmap` for auth defence-in-depth: Cedar gate
/// upstream + viewer role + scoped-key reject inside.
pub async fn get_workspace_alerts_timeline(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(workspace_id): Path<Uuid>,
    Query(q): Query<TimelineQuery>,
) -> Result<Json<TimelineResponse>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    let sql = build_timeline_sql(&q.window, &q.bucket)?;

    let rows = sqlx::query(&sql)
        .bind(&op.tenant_id)
        .bind(workspace_id.to_string())
        .fetch_all(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

    use std::collections::BTreeMap;
    let mut by_bucket: BTreeMap<String, TimelineBucket> = BTreeMap::new();
    for r in &rows {
        let bucket_start: String = r.try_get("bucket_start").unwrap_or_default();
        let severity: String = r.try_get("severity").unwrap_or_default();
        let c: i64 = r.try_get("c").unwrap_or(0);
        let entry = by_bucket
            .entry(bucket_start.clone())
            .or_insert(TimelineBucket {
                bucket_start,
                critical: 0,
                high: 0,
                medium: 0,
                low: 0,
            });
        match severity.as_str() {
            "critical" => entry.critical += c,
            "high" => entry.high += c,
            "medium" => entry.medium += c,
            _ => entry.low += c,
        }
    }

    Ok(Json(TimelineResponse {
        window: q.window,
        bucket: q.bucket,
        buckets: by_bucket.into_values().collect(),
        prev_period_ratio: None,
    }))
}

/// Mount the route. Cedar gate `WorkspaceAuditRead` — same gate used
/// by `workspace_alerts`, `workspace_posture`, `workspace_audit`,
/// `firing_correlations`.
pub fn router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/workspaces/:workspace_id/alerts/heatmap",
            get(get_workspace_alerts_heatmap).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::WorkspaceAuditRead),
            )),
        )
        .route(
            "/workspaces/:workspace_id/alerts/timeline",
            get(get_workspace_alerts_timeline).route_layer(axum_middleware::from_fn_with_state(
                state,
                require_action(Action::WorkspaceAuditRead),
            )),
        )
}

#[cfg(test)]
mod tests {
    //! Pure-logic tests for the heatmap handler. The full Postgres
    //! seed + HTTP round-trip is deferred — the SQL builder is the
    //! interesting bit and is unit-testable in isolation. Mirrors the
    //! convention `workspace_alerts.rs::tests` set for Task 1.2.

    use super::*;

    #[test]
    fn window_to_interval_valid_values() {
        // Pin the three accepted windows. Drift here would silently
        // change the SQL contract with the frontend / dashboard.
        assert_eq!(window_to_interval("24h").unwrap(), "1 day");
        assert_eq!(window_to_interval("7d").unwrap(), "7 days");
        assert_eq!(window_to_interval("30d").unwrap(), "30 days");
    }

    #[test]
    fn window_to_interval_invalid_returns_error() {
        // Anything outside the allowlist must surface as `BadRequest`
        // with the stable `invalid_heatmap_window` code so the frontend
        // can branch on it without substring-matching the message.
        let err = window_to_interval("bogus").unwrap_err();
        match err {
            AgentumError::BadRequest(code) => {
                assert_eq!(code, "invalid_heatmap_window");
            }
            other => panic!("expected BadRequest, got {other:?}"),
        }
        // Empty / numeric / common typos all rejected.
        assert!(window_to_interval("").is_err());
        assert!(window_to_interval("1d").is_err());
        assert!(window_to_interval("24H").is_err());
    }

    #[test]
    fn select_axes_for_known_dims() {
        // Each dim returns a distinct (x_col, y_col) pair — the SQL
        // fragments are server-side allowlisted strings, so this test
        // pins the contract between the handler and the builder.
        let (x_pr, y_pr) = select_axes("projects-rules").unwrap();
        let (x_er, y_er) = select_axes("endpoints-rules").unwrap();
        let (x_tp, y_tp) = select_axes("time-projects").unwrap();

        // projects-rules and endpoints-rules share the rule_id x-axis
        // but split on the y-axis (project vs device).
        assert!(x_pr.contains("rule_id"));
        assert!(x_er.contains("rule_id"));
        assert!(y_pr.contains("project_id"));
        assert!(y_er.contains("device_id"));

        // time-projects swaps the x-axis to the hour bucket.
        assert!(x_tp.contains("date_trunc('hour'"));
        assert!(y_tp.contains("project_id"));

        // Unknown dim must surface the stable code.
        let err = select_axes("unknown").unwrap_err();
        match err {
            AgentumError::BadRequest(code) => assert_eq!(code, "invalid_heatmap_dim"),
            other => panic!("expected BadRequest, got {other:?}"),
        }
    }

    #[test]
    fn heatmap_caps_at_500_cells_in_sql() {
        // Pin the SQL invariants: the 500-cell cap lives in the
        // generated string (not just at deserialise time), and both
        // tenant + workspace binds are present in the WHERE clause.
        let sql = build_heatmap_sql("projects-rules", "7d").unwrap();
        assert!(
            sql.contains("LIMIT 500"),
            "heatmap SQL must hard-cap at 500 cells; got: {sql}"
        );
        assert!(
            sql.contains("tenant_id = $1"),
            "heatmap SQL must bind tenant_id at $1; got: {sql}"
        );
        assert!(
            sql.contains("workspace_id = $2"),
            "heatmap SQL must bind workspace_id at $2; got: {sql}"
        );
        // And the interval came from the allowlist, not the caller.
        assert!(sql.contains("INTERVAL '7 days'"));
    }

    #[test]
    fn ws_alerts_heatmap_max_cells_pinned_to_500() {
        // Plan §Task 2.1 pins the cap at 500. Drift would silently
        // change the response-size contract with the frontend.
        assert_eq!(WS_ALERTS_HEATMAP_MAX_CELLS, 500);
    }

    // -----------------------------------------------------------------
    // Timeline (Task 3.1) — pure-logic tests for `build_timeline_sql`.
    // Mirrors the heatmap tests above: the SQL builder is the
    // interesting bit and is unit-testable in isolation. Full HTTP
    // round-trip is deferred to integration tests.
    // -----------------------------------------------------------------

    #[test]
    fn timeline_sql_contains_tenant_and_workspace_binds() {
        // The handler binds tenant_id at $1 and workspace_id at $2; if
        // either disappears the workspace gate evaporates. Pin both,
        // plus the date_trunc unit and the interval literal sourced
        // from `window_to_interval`.
        let sql = build_timeline_sql("24h", "hour").unwrap();
        assert!(sql.contains("tenant_id = $1"), "got: {sql}");
        assert!(sql.contains("workspace_id = $2"), "got: {sql}");
        assert!(sql.contains("date_trunc('hour'"), "got: {sql}");
        assert!(sql.contains("INTERVAL '1 day'"), "got: {sql}");
    }

    #[test]
    fn timeline_sql_bucket_day_uses_day_trunc() {
        // Bucket=day must swap the trunc unit; the rest of the shape
        // stays identical so the handler/response code is bucket-agnostic.
        let sql = build_timeline_sql("7d", "day").unwrap();
        assert!(sql.contains("date_trunc('day'"), "got: {sql}");
        assert!(sql.contains("INTERVAL '7 days'"), "got: {sql}");
    }

    #[test]
    fn timeline_sql_invalid_bucket_returns_bad_request() {
        // Anything outside `hour|day` must surface as BadRequest with
        // the stable code prefix so the frontend can branch on it.
        let err = build_timeline_sql("24h", "week").unwrap_err();
        match err {
            AgentumError::BadRequest(code) => {
                assert!(
                    code.contains("invalid_timeline_bucket"),
                    "expected invalid_timeline_bucket code, got: {code}"
                );
            }
            other => panic!("expected BadRequest, got {other:?}"),
        }
    }

    #[test]
    fn timeline_sql_invalid_window_returns_error() {
        // Window validation is delegated to `window_to_interval`; the
        // builder must surface its error rather than silently defaulting.
        let err = build_timeline_sql("5m", "hour").unwrap_err();
        match err {
            AgentumError::BadRequest(code) => {
                assert_eq!(code, "invalid_heatmap_window");
            }
            other => panic!("expected BadRequest, got {other:?}"),
        }
    }

    #[test]
    fn timeline_default_bucket_is_hour() {
        // `?bucket=` omitted must default to "hour" and `?window=` to
        // "7d" (inherited from the heatmap's `default_window`). Empty
        // JSON object exercises both serde defaults at once.
        let q: TimelineQuery = serde_json::from_str("{}").unwrap();
        assert_eq!(q.bucket, "hour");
        assert_eq!(q.window, "7d");
    }
}
