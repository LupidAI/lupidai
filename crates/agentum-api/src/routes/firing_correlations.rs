//! Workspace-rollup "recent firings" surface.
//!
//! `POST /workspaces/:workspace_id/audit/recent-firings`
//!
//! Returns the most-recent firings in a workspace (optionally narrowed
//! to a single project) within a `[from, to]` window, each row carrying
//! its reconstructed `contributing_event_ids` so the frontend can build
//! an in-memory `event_id → firing[]` map and paint badges on the audit
//! page without a per-row round-trip.
//!
//! ## Cedar gate + 404-not-403 invariant
//!
//! `Action::WorkspaceAuditRead`. Same gate the sibling routes
//! ([`workspace_posture`], [`workspace_audit`]) consume. The
//! `require_action` middleware resolves `:workspace_id` against the
//! operator's tenant via `url_scope` + `resolve_resource_ref` and:
//!
//!   - **404**s an unknown / cross-tenant workspace (the leak-prevention
//!     posture the rest of the workspace surface honours).
//!   - **403**s an in-tenant principal lacking the action.
//!
//! By the time the handler runs, `op.tenant_id` is the correct tenant
//! and `workspace_id` has been authorised. SQL predicates still bind
//! both `(tenant_id, workspace_id)` as defence-in-depth.
//!
//! ## Reconstruction helper reuse
//!
//! Mirrors the body of `projects_alerts::contributing_events_for_rule`
//! (that function is private to its module, so we re-implement the
//! same three steps here) — compile the rule's predicate, pull
//! matching event IDs from ClickHouse via
//! [`reconstruct_rule_evidence`], cap at [`CONTRIBUTING_EVENTS_CAP`].
//! The cap matches `projects_alerts::CONTRIBUTING_EVENTS_CAP` (512) so
//! the per-firing payload size is consistent between the per-firing
//! detail endpoint and this rollup.
//!
//! ## Loop shape
//!
//! Up to `MAX_FIRINGS_RETURNED` (50) alerts × one ClickHouse query per
//! alert. We deliberately run the reconstruction loop sequentially:
//! `tokio::try_join!` over 50 dynamic futures would force a
//! `FuturesUnordered`-style aggregation and add borrow-of-`state`
//! noise without meaningful latency gain — the ClickHouse path is the
//! bottleneck and CH pools requests internally. If profiling later
//! shows wall-clock time dominated by serial CH round-trips, switch to
//! `futures::stream::iter(...).buffer_unordered(N)`; the helper's
//! `Ok(Vec::new())` fallback keeps a single slow reconstruction from
//! turning into a 500.

use std::sync::Arc;

use axum::{
    extract::{Extension, Path, State},
    middleware as axum_middleware,
    routing::post,
    Json, Router,
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use agentum_core::AgentumError;
use agentum_lifecycle::rule_compiler::compile;
use agentum_lifecycle::rule_registry::{decode_rule_row, RuleRow, RULE_ROW_COLUMNS};
use agentum_lifecycle::scheduled_rules::reconstruct_rule_evidence;

use crate::{
    error::ApiError,
    middleware::scope_access::{require_action, Action},
    middleware::{reject_scoped_key, require_role, OperatorIdentity, OperatorRole},
    state::AppState,
};

/// Hard cap on the firings returned in a single response. Larger pages
/// route the operator to the project-scoped alerts list (which paginates
/// with a cursor). 50 keeps the per-request CH reconstruction cost
/// bounded at `50 × CONTRIBUTING_EVENTS_CAP` rows in the worst case.
const MAX_FIRINGS_RETURNED: usize = 50;

/// Default window when neither `from` nor `to` is supplied. Matches the
/// posture dashboard's "Recent firings" rail default — the frontend
/// flips between 1h / 6h / 24h / 7d via the `from`/`to` params, this is
/// the no-param landing.
const DEFAULT_WINDOW_HOURS: i64 = 24;

/// Per-firing cap on the `contributing_event_ids` list. Matches
/// `projects_alerts::CONTRIBUTING_EVENTS_CAP` so the payload size of
/// one firing row is consistent between this rollup and the per-firing
/// detail endpoint. The project audit page is the unbounded surface
/// when an operator needs the full set.
const CONTRIBUTING_EVENTS_CAP: u32 = 512;

// ───── Wire shapes ───────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct RecentFiringsBody {
    /// Optional ISO-8601 lower bound; defaults to
    /// `now - DEFAULT_WINDOW_HOURS`.
    pub from: Option<DateTime<Utc>>,
    /// Optional ISO-8601 upper bound; defaults to `now`.
    pub to: Option<DateTime<Utc>>,
    /// Optional project filter; when present, only firings in this
    /// project are returned. The middleware has already authorised the
    /// workspace; the project narrowing is a *facet*, not a gate (Cedar
    /// `ProjectAlertsView` is the right gate for a project-scoped
    /// surface, but this rollup is by design workspace-scoped and the
    /// project filter just narrows the rows the operator already has
    /// `WorkspaceAuditRead` over).
    pub project_id: Option<Uuid>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct RecentFiring {
    pub alert_id: String,
    pub rule_id: String,
    pub rule_name: String,
    pub severity: String,
    pub project_id: String,
    pub project_name: String,
    pub device_id: Option<String>,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    /// Audit event IDs in `[first_seen_at, last_seen_at]` matching the
    /// rule's compiled predicate. Capped at [`CONTRIBUTING_EVENTS_CAP`].
    /// Empty when the rule has been deleted, the audit store is not
    /// ClickHouse-backed (test fakes), or the rule fails to compile —
    /// none of those is a server error; the alert row is still useful.
    pub contributing_event_ids: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct RecentFiringsResponse {
    pub firings: Vec<RecentFiring>,
    /// `true` when the alert window contained more than
    /// [`MAX_FIRINGS_RETURNED`] firings — the response is truncated and
    /// the operator should narrow the window or filter by project.
    pub truncated: bool,
}

// ───── Handler ───────────────────────────────────────────────────────

/// `POST /workspaces/:workspace_id/audit/recent-firings`
pub async fn get_recent_firings(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(workspace_id): Path<Uuid>,
    Json(body): Json<RecentFiringsBody>,
) -> Result<Json<RecentFiringsResponse>, ApiError> {
    // The `require_action(WorkspaceAuditRead)` route layer already
    // resolved + authorised the workspace; the handler enforces the
    // (tenant, workspace) scope in SQL as defence-in-depth.
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    let (from, to) = resolve_window(&body, Utc::now());

    // Fetch one more than the cap so the response can flag truncation.
    let limit = (MAX_FIRINGS_RETURNED as i64) + 1;
    let alert_rows = fetch_recent_alerts(
        &state,
        &op.tenant_id,
        workspace_id,
        body.project_id,
        from,
        to,
        limit,
    )
    .await?;

    let total_queried = alert_rows.len();

    // Reconstruct contributing events sequentially. See module docs for
    // why we deliberately avoid `try_join!` over the dynamic futures.
    let mut firings: Vec<RecentFiring> =
        Vec::with_capacity(total_queried.min(MAX_FIRINGS_RETURNED));
    for row in alert_rows.into_iter().take(MAX_FIRINGS_RETURNED) {
        let firing = build_firing(&state, &op.tenant_id, row).await;
        firings.push(firing);
    }

    Ok(Json(build_response(firings, total_queried)))
}

// ───── Helpers ───────────────────────────────────────────────────────

/// Resolve the `[from, to]` window, defaulting absent bounds against
/// `now` and a 24h lookback. Extracted as a pure helper so the four
/// inline tests can pin its behaviour without spinning up Postgres or
/// ClickHouse.
fn resolve_window(body: &RecentFiringsBody, now: DateTime<Utc>) -> (DateTime<Utc>, DateTime<Utc>) {
    let to = body.to.unwrap_or(now);
    let from = body
        .from
        .unwrap_or_else(|| to - ChronoDuration::hours(DEFAULT_WINDOW_HOURS));
    (from, to)
}

/// Assemble the wire response and set the `truncated` flag. Pure helper
/// to keep the cap behaviour testable without Postgres / ClickHouse.
/// `total_queried` is the raw alert count returned by Postgres (we
/// over-fetch by one so this is `> MAX_FIRINGS_RETURNED` iff the
/// underlying window had more than the cap).
fn build_response(mut firings: Vec<RecentFiring>, total_queried: usize) -> RecentFiringsResponse {
    let truncated = total_queried > MAX_FIRINGS_RETURNED;
    if firings.len() > MAX_FIRINGS_RETURNED {
        firings.truncate(MAX_FIRINGS_RETURNED);
    }
    RecentFiringsResponse { firings, truncated }
}

/// Row decode for the workspace-scoped alerts query. Mirrors the
/// columns `projects_alerts::FiringAlertRow` reads plus a JOIN to
/// `projects` for `project_name`. `project_id` is `Option<String>`
/// because `alerts.project_id` was added in mig 137 and pre-existing
/// rows can have NULLs (which we then skip on the rollup since they
/// have no project context to render).
#[derive(sqlx::FromRow)]
struct WorkspaceAlertRow {
    alert_id: String,
    severity: String,
    detail: String,
    project_id: Option<String>,
    project_name: Option<String>,
    device_id: Option<String>,
    first_seen_at: String,
    last_seen_at: String,
}

/// Fetch the most-recent alerts in the workspace within `[from, to]`,
/// optionally narrowed to a single project. `limit` is the
/// `MAX_FIRINGS_RETURNED + 1` over-fetch used by the handler to detect
/// truncation.
///
/// The WHERE clause is scoped to `(tenant_id, workspace_id)` —
/// defence-in-depth on top of the `require_action(WorkspaceAuditRead)`
/// middleware. Rows with NULL `project_id` are excluded because the
/// rollup is project-keyed (the frontend renders a project chip per
/// row); the few legacy rows in that state surface via the
/// project-scoped list instead.
async fn fetch_recent_alerts(
    state: &AppState,
    tenant_id: &str,
    workspace_id: Uuid,
    project_id: Option<Uuid>,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<WorkspaceAlertRow>, ApiError> {
    let from_str = from.to_rfc3339();
    let to_str = to.to_rfc3339();

    let mut sql = String::from(
        "SELECT a.alert_id, \
                a.severity, \
                COALESCE(a.detail,'{}') AS detail, \
                a.project_id::text AS project_id, \
                p.name AS project_name, \
                COALESCE(CAST(a.device_id AS TEXT), '') AS device_id, \
                COALESCE(a.first_seen_at,'') AS first_seen_at, \
                COALESCE(a.last_seen_at,'') AS last_seen_at \
         FROM alerts a \
         LEFT JOIN projects p ON p.project_id = a.project_id \
         WHERE a.tenant_id = $1 \
           AND a.workspace_id = $2::uuid \
           AND a.project_id IS NOT NULL \
           AND a.last_seen_at >= $3 \
           AND a.last_seen_at <= $4",
    );

    // The optional project filter is appended as $5 when present so the
    // bind sequence stays linear with the SQL.
    if project_id.is_some() {
        sql.push_str(" AND a.project_id = $5::uuid");
    }
    sql.push_str(" ORDER BY a.last_seen_at DESC, a.alert_id DESC LIMIT ");
    // `limit` is constructed from `MAX_FIRINGS_RETURNED + 1` and never
    // touches user input; inlining the constant keeps the bind count
    // stable across the with-/without-project branches.
    sql.push_str(&limit.to_string());

    let mut q = sqlx::query_as::<_, WorkspaceAlertRow>(&sql)
        .bind(tenant_id)
        .bind(workspace_id.to_string())
        .bind(&from_str)
        .bind(&to_str);
    if let Some(pid) = project_id {
        q = q.bind(pid.to_string());
    }

    let rows = q
        .fetch_all(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    Ok(rows)
}

/// Build one `RecentFiring` from a `WorkspaceAlertRow`. Failures in
/// the reconstruction step (CH outage, missing rule, etc.) degrade to
/// an empty `contributing_event_ids` rather than failing the whole
/// response — the rolled-up row is still useful on its own.
async fn build_firing(state: &AppState, tenant_id: &str, row: WorkspaceAlertRow) -> RecentFiring {
    // Parse the alert's lifecycle timestamps. Parse-misses degrade to
    // `Utc::now()` so the downstream `[from, to]` reconstruction stays
    // well-formed (returns empty rather than 500).
    let first_seen_at = parse_rfc3339_or_now(&row.first_seen_at);
    let last_seen_at = parse_rfc3339_or_now(&row.last_seen_at);

    // Pull the `rule_id` marker stamped into `detail` by `AlertSink::fire`.
    // Older / hand-fired rows won't have one; in that case we fall back to
    // "(deleted rule)" + an empty contributing-events list.
    let detail_val: serde_json::Value =
        serde_json::from_str(&row.detail).unwrap_or(serde_json::Value::Null);
    let rule_id_opt = detail_val
        .get("rule_id")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let rule_opt = match rule_id_opt.as_deref() {
        Some(rid) => load_rule_opt(state, tenant_id, rid).await.unwrap_or(None),
        None => None,
    };
    let rule_id = rule_id_opt.unwrap_or_default();
    let rule_name = rule_opt
        .as_ref()
        .map(|r| r.name.clone())
        .unwrap_or_else(|| "(deleted rule)".to_string());

    let contributing_event_ids = if let Some(rule) = rule_opt {
        contributing_events_for_rule(state, tenant_id, &rule, first_seen_at, last_seen_at)
            .await
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    RecentFiring {
        alert_id: row.alert_id,
        rule_id,
        rule_name,
        severity: row.severity,
        project_id: row.project_id.unwrap_or_default(),
        project_name: row.project_name.unwrap_or_default(),
        // The query COALESCEs a NULL `device_id` to '' so the Any driver
        // never decodes an all-NULL column as untyped SQL NULL (which 500s
        // the whole query). Map the sentinel back to `None` so the public
        // `device_id: Option<String>` contract still emits null for
        // web-agent rows that have no endpoint device.
        device_id: row.device_id.filter(|s| !s.is_empty()),
        first_seen_at,
        last_seen_at,
        contributing_event_ids,
    }
}

/// Best-effort rule fetch — `None` when the rule has been deleted or
/// never existed. Mirrors `projects_alerts::load_rule_opt` exactly; we
/// inline rather than depending on a sibling-module private because
/// the body is small and the dependency would introduce a public
/// surface only this module would consume.
async fn load_rule_opt(
    state: &AppState,
    tenant_id: &str,
    rule_id: &str,
) -> Result<Option<agentum_core::models::alert_rule::AlertRule>, ApiError> {
    let row: Option<RuleRow> = sqlx::query_as::<_, RuleRow>(&format!(
        "SELECT {RULE_ROW_COLUMNS} FROM alert_rules \
         WHERE rule_id = $1 AND tenant_id = $2"
    ))
    .bind(rule_id)
    .bind(tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    match row {
        None => Ok(None),
        Some(r) => decode_rule_row(r).map(Some).map_err(ApiError),
    }
}

/// Compile the rule's predicate and pull matching `audit_events` IDs
/// from ClickHouse within `[from, to]`. Capped at
/// [`CONTRIBUTING_EVENTS_CAP`]. Mirrors the body of
/// `projects_alerts::contributing_events_for_rule` (private to that
/// module) — same fallbacks (empty Vec on test backends, missing
/// `ClickHousePlan`, or compile failures) so a single firing without
/// CH context never blocks the rollup.
async fn contributing_events_for_rule(
    state: &AppState,
    tenant_id: &str,
    rule: &agentum_core::models::alert_rule::AlertRule,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<Vec<String>, AgentumError> {
    let Some(ch) = state.audit_store.clickhouse_client() else {
        return Ok(Vec::new());
    };

    let compiled = match compile(rule) {
        Ok(c) => c,
        Err(_) => return Ok(Vec::new()),
    };
    let Some(plan) = compiled.clickhouse else {
        return Ok(Vec::new());
    };

    let rows = reconstruct_rule_evidence(
        ch,
        tenant_id,
        from.timestamp(),
        to.timestamp(),
        &plan.predicate_sql,
        CONTRIBUTING_EVENTS_CAP,
        plan.data_plane,
    )
    .await?;

    // `reconstruct_rule_evidence` returns rows `ORDER BY ts DESC`; sort
    // ascending on `(ts, event_id)` so the response is stable across
    // runs (mirrors the per-firing detail endpoint's invariant).
    let mut sortable: Vec<(u32, String)> = rows.into_iter().map(|r| (r.ts, r.event_id)).collect();
    sortable.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    Ok(sortable.into_iter().map(|(_, id)| id).collect())
}

/// Parse an RFC3339 timestamp string, returning `Utc::now()` on a parse
/// miss. Mirrors `projects_alerts::parse_rfc3339_or_now` — defaulting
/// to "now" collapses the downstream reconstruction window to the
/// present (zero matches) rather than 500-ing on a malformed legacy
/// row.
fn parse_rfc3339_or_now(raw: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(raw)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

// ───── Router ────────────────────────────────────────────────────────

/// Mount the route. Cedar gate `WorkspaceAuditRead` — same gate
/// `workspace_posture` and `workspace_audit` consume; the middleware
/// 404s on unknown / cross-tenant workspaces and 403s in-tenant
/// principals lacking the action.
pub fn router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new().route(
        "/workspaces/:workspace_id/audit/recent-firings",
        post(get_recent_firings).route_layer(axum_middleware::from_fn_with_state(
            state,
            require_action(Action::WorkspaceAuditRead),
        )),
    )
}

// ───── Tests ─────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    //! Pure-logic tests for the recent-firings helpers. The
    //! full handler (live Postgres + ClickHouse + Cedar middleware) is
    //! exercised in `crates/agentum-integration-tests/` against a
    //! seeded fixture; these cover the window-defaulting and the
    //! truncation-flag invariants so a refactor of those helpers can't
    //! silently change the wire shape.

    use super::*;

    #[test]
    fn body_defaults_to_24h_window_when_from_to_absent() {
        let body = RecentFiringsBody {
            from: None,
            to: None,
            project_id: None,
        };
        let now = chrono::DateTime::parse_from_rfc3339("2026-06-02T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let (from, to) = resolve_window(&body, now);
        assert_eq!(to, now);
        assert_eq!(to - from, chrono::Duration::hours(DEFAULT_WINDOW_HOURS));
    }

    #[test]
    fn body_respects_explicit_window() {
        // chrono's `to_rfc3339()` renders UTC offsets as `+00:00`
        // rather than the `Z` shorthand the input string uses; compare
        // the parsed `DateTime<Utc>` values directly so the equality
        // test is robust to that rendering choice.
        let from_s = "2026-06-01T00:00:00Z";
        let to_s = "2026-06-01T01:00:00Z";
        let from_dt: DateTime<Utc> = from_s.parse().unwrap();
        let to_dt: DateTime<Utc> = to_s.parse().unwrap();
        let body = RecentFiringsBody {
            from: Some(from_dt),
            to: Some(to_dt),
            project_id: None,
        };
        let (from, to) = resolve_window(&body, Utc::now());
        assert_eq!(from, from_dt);
        assert_eq!(to, to_dt);
    }

    #[test]
    fn truncated_flag_set_when_alerts_exceed_cap() {
        let firings: Vec<RecentFiring> = (0..MAX_FIRINGS_RETURNED).map(sample).collect();
        let response = build_response(firings, /* total_queried= */ MAX_FIRINGS_RETURNED + 3);
        assert!(response.truncated);
        assert_eq!(response.firings.len(), MAX_FIRINGS_RETURNED);
    }

    #[test]
    fn truncated_flag_clear_when_alerts_within_cap() {
        let response = build_response(vec![sample(0)], /* total_queried= */ 1);
        assert!(!response.truncated);
    }

    fn sample(i: usize) -> RecentFiring {
        RecentFiring {
            alert_id: format!("alt_{i}"),
            rule_id: "r_1".into(),
            rule_name: "x".into(),
            severity: "critical".into(),
            project_id: Uuid::nil().to_string(),
            project_name: "p".into(),
            device_id: None,
            first_seen_at: Utc::now(),
            last_seen_at: Utc::now(),
            contributing_event_ids: vec![],
        }
    }
}
