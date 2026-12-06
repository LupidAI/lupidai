//! Workspace-scoped alert firings list
//! (`docs/superpowers/plans/2026-06-07-workspace-alerts-page.md` — Task 1.2).
//!
//! `GET /workspaces/:workspace_id/alerts`
//!
//! Sibling of [`crate::routes::projects_alerts::list_project_alerts`].
//! The two handlers share the SQL builder (`build_alerts_list_sql`) and
//! cursor codec (`decode_list_cursor` / `encode_list_cursor`) so the
//! filter shape stays in lockstep across project- and workspace-scoped
//! reads. The workspace variant intentionally does NOT bind a
//! `project_id` predicate, so rows with `project_id IS NULL` (workspace-
//! level alerts) surface alongside project-scoped ones in the workspace
//! inbox.
//!
//! ## Cedar gate
//!
//! `Action::WorkspaceAuditRead` — same gate used by `workspace_posture`,
//! `workspace_audit`, `firing_correlations`. The `require_action`
//! middleware 404s on cross-tenant / unknown workspace, so an attacker
//! scanning IDs can't infer the existence of workspaces they have no
//! grant on.
//!
//! ## Limit clamp
//!
//! `WS_ALERTS_LIST_MAX = 200` per the plan. `AlertsListQuery::new`
//! clamps `limit` at the type boundary so the per-handler ceiling can't
//! drift between scopes — same primitive the project sibling uses with
//! its own `PROJECT_ALERTS_LIST_MAX` constant.

use std::sync::Arc;

use axum::{
    extract::{Extension, Path, Query, State},
    middleware as axum_middleware,
    routing::get,
    Json, Router,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use agentum_core::AgentumError;

use crate::error::ApiError;
use crate::middleware::scope_access::{require_action, Action};
use crate::middleware::{reject_scoped_key, require_role, OperatorIdentity, OperatorRole};
use crate::routes::projects_alerts::{
    build_alerts_list_sql, decode_list_cursor, encode_list_cursor, AlertsListQuery, AlertsScope,
    AlertsSqlParts, FiringListItem, ListCursor,
};
use crate::state::AppState;

/// SQL for `GET /workspaces/:workspace_id/alerts/:firing_id`.
///
/// Workspace-scoped firing detail. The `WHERE tenant_id = $1 AND
/// workspace_id = $2 AND alert_id = $3` predicate collapses every
/// non-matching id triple (cross-tenant, cross-workspace, unknown alert)
/// to a single 404 — the handler turns `fetch_optional` `None` into
/// `AgentumError::NotFound` so we never leak existence.
///
/// `project_id` is intentionally COALESCE'd to empty string instead of
/// being filtered out: this endpoint is the workspace alerts page's
/// fallback for firings whose `project_id IS NULL` (workspace-wide
/// rules), and the frontend keys off the empty-string sentinel to render
/// the "workspace-scoped" badge. Filtering `WHERE project_id IS NULL`
/// here would prevent the same handler from serving project-scoped rows
/// when a caller falls back to the workspace lookup.
///
/// Extracted to a `&'static str` so the inline unit tests can pin the
/// bind ordering and column list without standing up a live Postgres.
fn workspace_firing_detail_sql() -> &'static str {
    "SELECT alert_id, ts, first_seen_at, \
            COALESCE(alert_type,'unknown') AS alert_type, \
            severity, COALESCE(status,'open') AS status, \
            COALESCE(title,'') AS title, \
            COALESCE(detail,'{}') AS detail, \
            COALESCE(incident_id,'') AS incident_id, \
            COALESCE(CAST(device_id AS TEXT),'') AS device_id, \
            COALESCE(CAST(project_id AS TEXT),'') AS project_id, \
            COALESCE(CAST(rule_id AS TEXT),'') AS rule_id \
     FROM alerts \
     WHERE tenant_id = $1 AND workspace_id = $2::uuid AND alert_id = $3 \
     LIMIT 1"
}

/// Wire shape for `GET /workspaces/:workspace_id/alerts/:firing_id`.
///
/// Distinct from the list handler's inline `Row` (whose columns are
/// chosen for [`FiringListItem`]) because the detail surface needs
/// `project_id` (the whole point of this endpoint is to surface
/// workspace-wide firings where `project_id IS NULL`) and `rule_id` as
/// first-class columns; nullable columns are COALESCE'd to empty string
/// in SQL to side-step the sqlx::Any NULL-decode pathology.
#[derive(Debug, sqlx::FromRow, Serialize)]
pub struct WorkspaceFiringRow {
    pub alert_id: String,
    pub ts: String,
    pub first_seen_at: String,
    pub alert_type: String,
    pub severity: String,
    pub status: String,
    pub title: String,
    pub detail: String,
    pub incident_id: String,
    pub device_id: String,
    pub project_id: String,
    pub rule_id: String,
}

/// `GET /workspaces/:workspace_id/alerts/:firing_id`
///
/// Single-row firing detail used by the workspace alerts page when a
/// firing has `project_id IS NULL` (workspace-wide rule). The route
/// layer (`require_action(WorkspaceAuditRead)`) handles cross-tenant /
/// unknown-workspace 404; inside the handler we additionally
/// tenant+workspace-scope the SQL so an attacker who guessed an
/// alert_id from another workspace can't enumerate via this surface.
///
/// Defence-in-depth: `require_role(Viewer)` + `reject_scoped_key`
/// mirror the list handler so a future route-layer regression
/// (Cedar gate misconfigured, scoped-API-key reaching here) still
/// rejects at the handler boundary.
pub async fn get_workspace_firing(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, firing_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<WorkspaceFiringRow>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    let row: Option<WorkspaceFiringRow> = sqlx::query_as(workspace_firing_detail_sql())
        .bind(&op.tenant_id)
        .bind(workspace_id.to_string())
        .bind(firing_id.to_string())
        .fetch_optional(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

    row.map(Json)
        .ok_or_else(|| ApiError(AgentumError::NotFound(format!("firing '{firing_id}'"))))
}

/// Per-page row ceiling. The workspace inbox sees rolled-up firings
/// from every project under the workspace; 200 is the design's headline
/// page size and is the upper bound `AlertsListQuery::new` clamps to.
pub(crate) const WS_ALERTS_LIST_MAX: i64 = 200;

/// Query string for `GET /workspaces/:workspace_id/alerts`.
///
/// `limit` is `u32` so a negative caller value is impossible at the
/// wire boundary; the handler casts to `i64` and clamps via
/// `AlertsListQuery::new`. `status` / `severity` are CSV strings the
/// SQL builder splits and binds; `cursor` is the opaque base64 token
/// produced by [`encode_list_cursor`] on the prior page's last row.
#[derive(Debug, Deserialize, Default)]
pub struct WorkspaceAlertsQuery {
    #[serde(default = "default_limit")]
    pub limit: u32,
    pub cursor: Option<String>,
    pub status: Option<String>,
    pub severity: Option<String>,
}

fn default_limit() -> u32 {
    50
}

/// Wire shape for `GET /workspaces/:workspace_id/alerts`.
///
/// Reuses [`FiringListItem`] from the project-scoped sibling so the
/// frontend can render either source with one row component.
#[derive(Debug, Serialize)]
pub struct WorkspaceAlertsListResponse {
    pub items: Vec<FiringListItem>,
    /// Clamped page-size echoed back so the frontend can compute
    /// "is there another page" without re-clamping client-side.
    pub limit: i64,
    /// Base64-url cursor for the next page, or `None` when this page
    /// reached the end of the result set.
    pub next_cursor: Option<String>,
}

/// `GET /workspaces/:workspace_id/alerts`
///
/// Workspace-rollup list of firings. The route layer
/// (`require_action(WorkspaceAuditRead)`) handles cross-tenant /
/// unknown-workspace 404 and Cedar-deny 403; inside the handler we
/// additionally workspace-scope the SQL so an attacker who guessed an
/// alert_id from another workspace can't enumerate via this surface.
pub async fn list_workspace_alerts(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(workspace_id): Path<Uuid>,
    Query(q): Query<WorkspaceAlertsQuery>,
) -> Result<Json<WorkspaceAlertsListResponse>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    // Cursor: `{ first_seen_at, alert_id }`. Two firings can share a
    // `first_seen_at` (sub-second dedup-key fan-out), so the cursor
    // tiebreaks on `alert_id` — same pagination shape the project
    // sibling uses.
    let cursor = match q.cursor.as_deref() {
        Some(raw) => Some(decode_list_cursor(raw)?),
        None => None,
    };

    let scope = AlertsScope::Workspace {
        tenant: op.tenant_id.clone(),
        workspace: workspace_id.to_string(),
    };
    let qbuilt = AlertsListQuery::new(
        q.limit as i64,
        WS_ALERTS_LIST_MAX,
        cursor,
        q.status.clone(),
        q.severity.clone(),
    );
    let limit = qbuilt.limit;
    let AlertsSqlParts {
        list_sql,
        where_sql: _,
        binds,
    } = build_alerts_list_sql(&scope, &qbuilt);

    #[derive(sqlx::FromRow)]
    struct Row {
        alert_id: String,
        ts: String,
        alert_type: String,
        severity: String,
        status: String,
        title: String,
        detail: String,
        first_seen_at: String,
        last_seen_at: String,
        occurrence_count: i64,
        dedup_key: String,
        device_id: String,
        incident_id: String,
    }

    let mut q_list = sqlx::query_as::<_, Row>(&list_sql);
    for b in &binds {
        q_list = q_list.bind(b);
    }
    q_list = q_list.bind(qbuilt.limit);

    let rows = q_list
        .fetch_all(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

    let items: Vec<FiringListItem> = rows
        .into_iter()
        .map(|r| {
            let detail_val: serde_json::Value = serde_json::from_str(&r.detail)
                .unwrap_or(serde_json::Value::Object(Default::default()));
            let rule_id = detail_val
                .get("rule_id")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let incident_id = if r.incident_id.is_empty() {
                None
            } else {
                Some(r.incident_id)
            };
            let device_id = if r.device_id.is_empty() {
                None
            } else {
                Some(r.device_id)
            };
            FiringListItem {
                alert_id: r.alert_id,
                ts: r.ts,
                rule_id,
                alert_type: r.alert_type,
                severity: r.severity,
                status: r.status,
                title: r.title,
                detail: detail_val,
                first_seen_at: r.first_seen_at,
                last_seen_at: r.last_seen_at,
                occurrence_count: r.occurrence_count,
                dedup_key: r.dedup_key,
                device_id,
                incident_id,
            }
        })
        .collect();

    // Only emit a next-cursor when the page filled — an under-filled
    // page is definitionally the end of the result set, and a cursor
    // pointing past the end would be a footgun for the frontend.
    let next_cursor = if (items.len() as i64) == limit {
        items.last().map(|last| {
            encode_list_cursor(&ListCursor {
                first_seen_at: last.first_seen_at.clone(),
                alert_id: last.alert_id.clone(),
            })
        })
    } else {
        None
    };

    Ok(Json(WorkspaceAlertsListResponse {
        items,
        limit,
        next_cursor,
    }))
}

/// Mount the routes. Cedar gate `WorkspaceAuditRead` — same gate used
/// by `workspace_posture`, `workspace_audit`, `firing_correlations`.
/// Two routes share the same gate: the list endpoint and the
/// firing-detail endpoint added for the workspace alerts page (Phase 5
/// of `docs/superpowers/plans/2026-06-07-workspace-alerts-page.md`).
pub fn router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    // NOTE: `GET /workspaces/:ws/alerts` (workspace alerts LIST) is owned by
    // `routes::alerts::list_workspace_alerts` (returns `AlertsResponse`).
    // view-all.tsx reads `items ?? alerts`, so it renders OURS `.alerts` via
    // its fallback; the command-palette / lupi-shell widgets read `.alerts`
    // directly. This router contributes only the workspace firing-detail route
    // to avoid an Axum route overlap. (Cursor pagination via the retained
    // `list_workspace_alerts` here is a follow-up wire-up.)
    Router::new().route(
        "/workspaces/:workspace_id/alerts/:firing_id",
        get(get_workspace_firing).route_layer(axum_middleware::from_fn_with_state(
            state,
            require_action(Action::WorkspaceAuditRead),
        )),
    )
}

#[cfg(test)]
mod tests {
    //! Pure-logic tests for the workspace-alerts handler. The
    //! integration coverage (Postgres seed + HTTP round-trip) is
    //! deferred — the SQL builder is already pinned by
    //! `projects_alerts::alerts_query_builder_tests` and the
    //! `AlertsListQuery::new` clamp is the only handler-local
    //! invariant worth a unit test here.

    use super::*;

    #[test]
    fn limit_clamps_to_ws_alerts_list_max() {
        // Caller passes `u32::MAX`; the handler casts to `i64` and
        // hands `AlertsListQuery::new` the page-size ceiling. The
        // clamped `limit` is what the SQL `LIMIT` will bind.
        let scope = AlertsScope::Workspace {
            tenant: "t".into(),
            workspace: "w".into(),
        };
        let q = AlertsListQuery::new(u32::MAX as i64, WS_ALERTS_LIST_MAX, None, None, None);
        assert_eq!(q.limit, WS_ALERTS_LIST_MAX);
        // And the builder consumes the clamped value end-to-end.
        let parts = build_alerts_list_sql(&scope, &q);
        assert!(
            parts
                .list_sql
                .contains(&format!("LIMIT ${}", parts.binds.len() + 1)),
            "LIMIT placeholder must follow the bind list"
        );
    }

    #[test]
    fn limit_clamps_zero_to_one() {
        // Floor is 1 so a caller passing `0` still produces a valid
        // `LIMIT` clause — same boundary the project sibling enforces.
        let q = AlertsListQuery::new(0, WS_ALERTS_LIST_MAX, None, None, None);
        assert_eq!(q.limit, 1);
    }

    #[test]
    fn workspace_scope_does_not_bind_project_id() {
        // Defence-in-depth assertion that the handler's scope plumbs
        // through to a query without a project predicate. The SQL
        // builder unit tests in `projects_alerts` already cover this;
        // we re-pin it here so a refactor of the builder that breaks
        // the workspace-scope contract surfaces in this crate's tests.
        let scope = AlertsScope::Workspace {
            tenant: "t".into(),
            workspace: "w".into(),
        };
        let q = AlertsListQuery::new(50, WS_ALERTS_LIST_MAX, None, None, None);
        let parts = build_alerts_list_sql(&scope, &q);
        assert!(parts.list_sql.contains("tenant_id = $1"));
        assert!(parts.list_sql.contains("workspace_id = $2"));
        assert!(
            !parts.list_sql.contains("project_id ="),
            "workspace scope must not bind project_id"
        );
    }

    #[test]
    fn ws_alerts_list_max_pinned_to_200() {
        // Plan §Task 1.2 pins the workspace ceiling at 200. Drift
        // would silently change the page-size contract with the
        // frontend.
        assert_eq!(WS_ALERTS_LIST_MAX, 200);
    }

    // --- Task 5.1: workspace-scoped firing detail SQL ---

    #[test]
    fn workspace_firing_detail_sql_binds_tenant_workspace_alert() {
        // Bind ordering is the contract — the handler passes
        // (tenant_id, workspace_id, alert_id) in that order, and a
        // refactor that reshuffles the WHERE clause would silently
        // mis-scope the lookup. Pin both the predicate text and the
        // single-row guard so the handler can't accidentally start
        // returning fan-out rows.
        let sql = workspace_firing_detail_sql();
        assert!(sql.contains("tenant_id = $1"), "tenant_id bound first");
        assert!(
            sql.contains("workspace_id = $2"),
            "workspace_id bound second"
        );
        assert!(sql.contains("alert_id = $3"), "alert_id bound third");
        assert!(sql.contains("LIMIT 1"), "detail surface is single-row");
    }

    #[test]
    fn workspace_firing_detail_sql_coalesces_nullable_columns() {
        // The whole point of this endpoint is to surface firings whose
        // `project_id IS NULL` (workspace-wide rules). The SQL must
        // COALESCE project_id to empty string — filtering it out would
        // break the contract; decoding raw NULL would trip sqlx::Any's
        // NULL-decode pathology that already bites `device_id` /
        // `incident_id` elsewhere in this crate.
        let sql = workspace_firing_detail_sql();
        assert!(
            sql.contains("COALESCE(CAST(project_id AS TEXT),'')"),
            "project_id must COALESCE to empty string, not be filtered out"
        );
        assert!(
            sql.contains("COALESCE(CAST(device_id AS TEXT),'')"),
            "device_id COALESCE'd same as the project sibling"
        );
        assert!(
            sql.contains("COALESCE(CAST(rule_id AS TEXT),'')"),
            "rule_id COALESCE'd — mig 147 column is UUID-nullable"
        );
        assert!(
            sql.contains("COALESCE(incident_id,'')"),
            "incident_id COALESCE'd — already TEXT, no CAST needed"
        );
    }

    #[test]
    fn workspace_firing_detail_sql_selects_all_expected_columns() {
        // The frontend reads a fixed 12-column shape; a refactor that
        // drops or renames any of these would break the page silently
        // (JSON missing-field is permissive on serde deserialise side).
        let sql = workspace_firing_detail_sql();
        for col in [
            "alert_id",
            "ts",
            "first_seen_at",
            "AS alert_type",
            "severity",
            "AS status",
            "AS title",
            "AS detail",
            "AS incident_id",
            "AS device_id",
            "AS project_id",
            "AS rule_id",
        ] {
            assert!(
                sql.contains(col),
                "workspace firing-detail SQL missing column fragment `{col}`"
            );
        }
    }
}
