//! EV-BE-ENDPOINT-ACTIVITY (audit/activity/posture refinement plan,
//! Phase 4 Task 4.1) — project-scoped Activity Drawer read surface.
//!
//! `GET /workspaces/:workspace_id/projects/:project_id/activity`
//!
//! Reads `endpoint_audit_events` via [`AuditStore::query_endpoint_activity`]
//! and enriches every row with the most-recent firings whose
//! `contributing_event_ids` include the row's `event_id`. The frontend's
//! Activity drawer renders the rolled-up firing chips inline without a
//! per-row round-trip.
//!
//! ## Cedar gate
//!
//! `Action::WorkspaceAuditRead` — same workspace-audit gate the sibling
//! [`firing_correlations`] and [`workspace_posture`] routes consume.
//! `require_action` resolves `:workspace_id` against the operator's
//! tenant and 404s cross-tenant lookups; the SQL predicates still bind
//! both `(tenant_id, workspace_id, project_id)` as defence-in-depth.
//!
//! ## Filter parameters
//!
//! All filters are query-string params:
//!
//!   - `sni` / `verdict` / `kind` — comma-separated multi-value
//!     allow-lists. Empty (or absent) = no filter.
//!   - `from_ts` / `to_ts` — RFC3339 bounds; default to a 24h lookback
//!     ending at `now`.
//!   - `device_id` — optional UUID narrowing (single device).
//!   - `has_firing` — when `true`, only rows whose `event_id` appears in
//!     the reverse-lookup map of recent firings are returned.
//!   - `limit` — page size, defaults to 50, capped at 200 by the audit
//!     store impl as defence-in-depth.
//!
//! ## Firings reverse-lookup
//!
//! Mirrors the [`firing_correlations`] reconstruction loop: pull the
//! window's recent alerts, compile each rule, reconstruct
//! `contributing_event_ids` via [`reconstruct_rule_evidence`], invert
//! into an `event_id → Vec<RecentFiring>` map. Failure of any single
//! reconstruction degrades to an empty contribution list rather than
//! 500-ing the whole drawer.

use std::collections::HashMap;
use std::sync::Arc;

use axum::{
    extract::{Extension, Path, Query, State},
    middleware as axum_middleware,
    routing::get,
    Json, Router,
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use agentum_audit::{EndpointActivityFilter, EndpointActivityRow};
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

/// Default page size when the caller omits `?limit=`. The audit store
/// impl caps at 200 regardless of what the caller passes.
const DEFAULT_LIMIT: u32 = 50;

/// Hard upper-bound for the route's own clamp. The audit store impl
/// applies the same cap as defence-in-depth.
const MAX_LIMIT: u32 = 200;

/// Phase 4.5 Task 4.5.1 — max number of event_ids accepted in the
/// `event_id_in` filter. Requests above this cap are rejected with 400
/// rather than silently truncated; the firing triage wall already
/// clamps `contributing_event_ids` client-side to the same cap before
/// sending the request, so reaching this branch indicates a caller bug.
const MAX_EVENT_ID_IN: usize = 200;

/// Default window length when neither `from_ts` nor `to_ts` is supplied.
const DEFAULT_WINDOW_HOURS: i64 = 24;

/// Per-firing cap on `contributing_event_ids`. Matches
/// `firing_correlations::CONTRIBUTING_EVENTS_CAP` so payload sizes are
/// consistent across the audit / activity surfaces.
const CONTRIBUTING_EVENTS_CAP: u32 = 512;

/// Hard cap on the number of alerts the firings reverse-lookup will
/// inspect per request. Matches `firing_correlations::MAX_FIRINGS_RETURNED`.
const MAX_FIRINGS_INSPECTED: usize = 50;

// ───── Wire shapes ───────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct ActivityQueryParams {
    /// Comma-separated SNI allow-list. Empty / absent = no filter.
    pub sni: Option<String>,
    /// Comma-separated verdict allow-list (`allow|deny|transform|…`).
    pub verdict: Option<String>,
    /// Comma-separated `kind` allow-list (event-kind discriminants).
    pub kind: Option<String>,
    /// RFC3339 lower bound. Defaults to `to_ts - 24h`.
    pub from_ts: Option<DateTime<Utc>>,
    /// RFC3339 upper bound. Defaults to `now`.
    pub to_ts: Option<DateTime<Utc>>,
    /// Optional UUID narrowing — when set, only this device's rows
    /// appear in the response.
    pub device_id: Option<String>,
    /// When `true`, only rows whose `event_id` appears in the firings
    /// reverse-lookup map are returned (post-query filter, applied
    /// after the audit-store read).
    #[serde(default)]
    pub has_firing: bool,
    /// Phase 4.5 Task 4.5.1 — comma-separated list of event_ids to
    /// restrict the query to. Empty/absent = no filter. Capped at 200
    /// entries server-side; over-limit requests return 400.
    pub event_id_in: Option<String>,
    /// Page size; defaults to 50, audit store caps at 200.
    pub limit: Option<u32>,
}

/// Single Activity drawer row — the audit-store row payload plus the
/// list of recent firings whose `contributing_event_ids` include this
/// `event_id`.
#[derive(Debug, Serialize)]
pub struct ActivityRowOut {
    #[serde(flatten)]
    pub row: EndpointActivityRow,
    /// Firings whose `contributing_event_ids` include this row's
    /// `event_id`. Empty when no firing references this event (the
    /// drawer renders no chip). Capped at the per-row firing list size
    /// by the upstream reconstruction; we do not impose an additional
    /// cap here.
    pub firings: Vec<RecentFiringChip>,
}

/// Minimal firing fields rendered in the Activity drawer's per-row
/// chip. Trimmed down from `firing_correlations::RecentFiring` because
/// the drawer doesn't need the full rule metadata — the alerts surface
/// is the deep-link target.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RecentFiringChip {
    pub firing_id: String,
    pub rule_id: String,
    pub severity: String,
    pub started_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct ActivityResponse {
    pub events: Vec<ActivityRowOut>,
}

// ───── Handler ───────────────────────────────────────────────────────

/// `GET /workspaces/:workspace_id/projects/:project_id/activity`
pub async fn get_project_activity(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
    Query(q): Query<ActivityQueryParams>,
) -> Result<Json<ActivityResponse>, ApiError> {
    inner_get_activity(state, op, workspace_id, project_id, None, q).await
}

/// `GET /workspaces/:workspace_id/projects/:project_id/devices/:device_id/activity`
///
/// Device-scope sibling of [`get_project_activity`]. Reuses the same
/// inner handler with the path-captured `device_id` overriding any
/// stray `?device_id=` query param. The `device_id` path capture is a
/// `String` (not `Uuid`) to match Postgres `devices.device_id` TEXT and
/// the ClickHouse `UUID toString` round-trip semantics already pinned
/// by Task 4.1.
pub async fn get_device_activity(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id, device_id)): Path<(Uuid, Uuid, String)>,
    Query(q): Query<ActivityQueryParams>,
) -> Result<Json<ActivityResponse>, ApiError> {
    inner_get_activity(state, op, workspace_id, project_id, Some(device_id), q).await
}

/// Shared activity-list logic for both the project-scope and the
/// device-scope routes. When `path_device_id` is `Some`, it overrides
/// any stray `?device_id=` value the caller supplied (the path capture
/// is the authoritative scope on the device-scope route).
async fn inner_get_activity(
    state: Arc<AppState>,
    op: OperatorIdentity,
    workspace_id: Uuid,
    project_id: Uuid,
    path_device_id: Option<String>,
    q: ActivityQueryParams,
) -> Result<Json<ActivityResponse>, ApiError> {
    // The `require_action(WorkspaceAuditRead)` route layer already
    // resolved + authorised the workspace; the handler enforces the
    // (tenant, workspace, project) scope in the audit-store filter as
    // defence-in-depth.
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    let (from_ts, to_ts) = resolve_window(q.from_ts, q.to_ts, Utc::now());
    let limit = q.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);

    // Path-captured device_id wins over any stray query-param value —
    // the device-scope route's path is the authoritative scope.
    let device_id = merge_device_id(path_device_id, q.device_id.clone());

    // Phase 4.5 Task 4.5.1 — parse and cap the `event_id_in` filter
    // BEFORE handing to the audit store. Over-cap input → 400 so a
    // misbehaving caller learns instead of getting a silently truncated
    // result set.
    let event_id_in = parse_csv_param(q.event_id_in.as_deref());
    if let Some(ref ids) = event_id_in {
        if ids.len() > MAX_EVENT_ID_IN {
            return Err(ApiError(AgentumError::Config(format!(
                "event_id_in exceeds cap of {MAX_EVENT_ID_IN} entries (got {})",
                ids.len()
            ))));
        }
        // Reject non-UUID entries with 400 instead of leaking the
        // audit-store's `invalid event_id format` error as a 500.
        if let Some(bad) = ids.iter().find(|s| Uuid::parse_str(s).is_err()) {
            return Err(ApiError(AgentumError::Config(format!(
                "event_id_in contains non-UUID value: {bad}"
            ))));
        }
    }

    let filter = EndpointActivityFilter {
        tenant_id: op.tenant_id.clone(),
        workspace_id: workspace_id.to_string(),
        project_id: project_id.to_string(),
        device_id,
        sni_in: parse_csv_param(q.sni.as_deref()),
        verdict_in: parse_csv_param(q.verdict.as_deref()),
        kind_in: parse_csv_param(q.kind.as_deref()),
        event_id_in,
        from_ts: Some(from_ts),
        to_ts: Some(to_ts),
        limit,
    };

    let rows: Vec<EndpointActivityRow> = state
        .audit_store
        .query_endpoint_activity(&filter)
        .await
        .map_err(ApiError)?;

    // Build the `event_id → firings` reverse-lookup map by inspecting
    // recent alerts in `[from_ts, to_ts]` and reconstructing each
    // rule's `contributing_event_ids`. Failure of any single
    // reconstruction degrades to an empty entry rather than failing
    // the entire response.
    let firings_by_event = build_firings_index(
        &state,
        &op.tenant_id,
        workspace_id,
        project_id,
        from_ts,
        to_ts,
    )
    .await;

    let mut events: Vec<ActivityRowOut> = rows
        .into_iter()
        .map(|row| {
            let firings = firings_by_event
                .get(&row.event_id)
                .cloned()
                .unwrap_or_default();
            ActivityRowOut { row, firings }
        })
        .collect();

    if q.has_firing {
        events.retain(|e| !e.firings.is_empty());
    }

    Ok(Json(ActivityResponse { events }))
}

// ───── Helpers ───────────────────────────────────────────────────────

/// Merge the path-captured `device_id` with the optional query-string
/// `device_id`. The path capture wins when present; falling back to
/// the query param keeps the project-scope route's existing
/// `?device_id=` narrowing intact.
pub(crate) fn merge_device_id(
    path_device_id: Option<String>,
    query_device_id: Option<String>,
) -> Option<String> {
    path_device_id.or(query_device_id)
}

/// Parse a comma-separated query-string param into a `Some(Vec)` of
/// trimmed non-empty entries, or `None` when the param is absent /
/// blank. The audit store's "empty list = no filter" idiom collapses
/// the "no values" case to the no-predicate path.
pub(crate) fn parse_csv_param(raw: Option<&str>) -> Option<Vec<String>> {
    let raw = raw?;
    let parts: Vec<String> = raw
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts)
    }
}

/// Resolve the `[from_ts, to_ts]` window, defaulting absent bounds
/// against `now` and a 24h lookback. Extracted as a pure helper for
/// inline tests.
pub(crate) fn resolve_window(
    from_ts: Option<DateTime<Utc>>,
    to_ts: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> (DateTime<Utc>, DateTime<Utc>) {
    let to = to_ts.unwrap_or(now);
    let from = from_ts.unwrap_or_else(|| to - ChronoDuration::hours(DEFAULT_WINDOW_HOURS));
    (from, to)
}

/// Build the `event_id → Vec<RecentFiringChip>` reverse-lookup map
/// for the window. Single-firing reconstruction failures degrade to an
/// absent entry; a full-CH-outage degrades the whole map to empty —
/// the drawer still renders the audit rows.
async fn build_firings_index(
    state: &AppState,
    tenant_id: &str,
    workspace_id: Uuid,
    project_id: Uuid,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> HashMap<String, Vec<RecentFiringChip>> {
    let alert_rows = match fetch_recent_project_alerts(
        state,
        tenant_id,
        workspace_id,
        project_id,
        from,
        to,
        MAX_FIRINGS_INSPECTED as i64,
    )
    .await
    {
        Ok(rows) => rows,
        Err(_) => return HashMap::new(),
    };

    let mut map: HashMap<String, Vec<RecentFiringChip>> = HashMap::new();
    for row in alert_rows {
        let detail_val: serde_json::Value =
            serde_json::from_str(&row.detail).unwrap_or(serde_json::Value::Null);
        let Some(rule_id) = detail_val
            .get("rule_id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
        else {
            continue;
        };

        let first_seen_at = parse_rfc3339_or_now(&row.first_seen_at);
        let last_seen_at = parse_rfc3339_or_now(&row.last_seen_at);

        let rule_opt = load_rule_opt(state, tenant_id, &rule_id)
            .await
            .unwrap_or(None);
        let Some(rule) = rule_opt else { continue };

        let event_ids = match contributing_events_for_rule(
            state,
            tenant_id,
            &rule,
            first_seen_at,
            last_seen_at,
        )
        .await
        {
            Ok(ids) => ids,
            Err(_) => continue,
        };

        let chip = RecentFiringChip {
            firing_id: row.alert_id.clone(),
            rule_id: rule_id.clone(),
            severity: row.severity.clone(),
            started_at: first_seen_at,
        };
        for eid in event_ids {
            map.entry(eid).or_default().push(chip.clone());
        }
    }
    map
}

#[derive(sqlx::FromRow)]
struct AlertRowMin {
    alert_id: String,
    severity: String,
    detail: String,
    first_seen_at: String,
    last_seen_at: String,
}

async fn fetch_recent_project_alerts(
    state: &AppState,
    tenant_id: &str,
    workspace_id: Uuid,
    project_id: Uuid,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<AlertRowMin>, AgentumError> {
    let from_str = from.to_rfc3339();
    let to_str = to.to_rfc3339();

    // `limit` is constructed from the in-crate `MAX_FIRINGS_INSPECTED`
    // constant and never touches user input; inlining it keeps the
    // bind count linear.
    let sql = format!(
        "SELECT a.alert_id, \
                a.severity, \
                COALESCE(a.detail,'{{}}') AS detail, \
                COALESCE(a.first_seen_at,'') AS first_seen_at, \
                COALESCE(a.last_seen_at,'') AS last_seen_at \
         FROM alerts a \
         WHERE a.tenant_id = $1 \
           AND a.workspace_id = $2::uuid \
           AND a.project_id = $3::uuid \
           AND a.last_seen_at >= $4 \
           AND a.last_seen_at <= $5 \
         ORDER BY a.last_seen_at DESC, a.alert_id DESC LIMIT {limit}"
    );

    let rows = sqlx::query_as::<_, AlertRowMin>(&sql)
        .bind(tenant_id)
        .bind(workspace_id.to_string())
        .bind(project_id.to_string())
        .bind(&from_str)
        .bind(&to_str)
        .fetch_all(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    Ok(rows)
}

async fn load_rule_opt(
    state: &AppState,
    tenant_id: &str,
    rule_id: &str,
) -> Result<Option<agentum_core::models::alert_rule::AlertRule>, AgentumError> {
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
        Some(r) => decode_rule_row(r).map(Some),
    }
}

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

    Ok(rows.into_iter().map(|r| r.event_id).collect())
}

fn parse_rfc3339_or_now(raw: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(raw)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

// ───── Router ────────────────────────────────────────────────────────

/// Mount the project-scope and device-scope Activity routes:
///
///   - `GET /workspaces/:ws/projects/:p/activity`
///   - `GET /workspaces/:ws/projects/:p/devices/:device_id/activity`
///
/// Both routes share the same Cedar gate (`Action::WorkspaceAuditRead`)
/// and the same handler body via [`inner_get_activity`] — the
/// device-scope variant simply pins `device_id` from the path capture.
/// The shared gate matches the sibling recent-firings /
/// workspace-posture surfaces; do not swap to a per-device gate
/// without revisiting the audit-read grant model.
pub fn router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/workspaces/:workspace_id/projects/:project_id/activity",
            get(get_project_activity).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::WorkspaceAuditRead),
            )),
        )
        .route(
            "/workspaces/:workspace_id/projects/:project_id/devices/:device_id/activity",
            get(get_device_activity).route_layer(axum_middleware::from_fn_with_state(
                state,
                require_action(Action::WorkspaceAuditRead),
            )),
        )
}

// ───── Tests ─────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    //! Pure-helper coverage for the EV-BE-ENDPOINT-ACTIVITY route.
    //! Full handler integration is exercised in
    //! `crates/agentum-integration-tests/tests/ev_be_endpoint_activity.rs`
    //! (stub) against fake stores + a test Postgres.

    use super::*;

    #[test]
    fn parse_csv_param_splits_correctly() {
        assert_eq!(parse_csv_param(None), None);
        assert_eq!(parse_csv_param(Some("")), None);
        assert_eq!(parse_csv_param(Some(" , ,  ")), None);
        assert_eq!(
            parse_csv_param(Some("a,b,c")),
            Some(vec!["a".to_string(), "b".to_string(), "c".to_string()])
        );
        // Trim whitespace and drop empties so a stray trailing comma
        // doesn't poison the allow-list.
        assert_eq!(
            parse_csv_param(Some(" allow, deny , ,transform")),
            Some(vec![
                "allow".to_string(),
                "deny".to_string(),
                "transform".to_string()
            ])
        );
    }

    #[test]
    fn default_time_window_is_24h() {
        let now: DateTime<Utc> = "2026-01-15T12:00:00Z".parse().unwrap();
        let (from, to) = resolve_window(None, None, now);
        assert_eq!(to, now, "absent to_ts → now");
        assert_eq!(
            to - from,
            ChronoDuration::hours(DEFAULT_WINDOW_HOURS),
            "absent from_ts → to - 24h"
        );
    }

    #[test]
    fn explicit_bounds_passed_through() {
        let now: DateTime<Utc> = "2026-01-15T12:00:00Z".parse().unwrap();
        let from: DateTime<Utc> = "2026-01-14T00:00:00Z".parse().unwrap();
        let to: DateTime<Utc> = "2026-01-15T00:00:00Z".parse().unwrap();
        let (rf, rt) = resolve_window(Some(from), Some(to), now);
        assert_eq!(rf, from);
        assert_eq!(rt, to);
    }

    #[test]
    fn from_only_anchors_to_now() {
        // Caller supplies `from_ts` only — the upper bound defaults to
        // `now`, not to `from + 24h`. The window can be larger or
        // smaller than 24h depending on `from`.
        let now: DateTime<Utc> = "2026-01-15T12:00:00Z".parse().unwrap();
        let from: DateTime<Utc> = "2026-01-10T00:00:00Z".parse().unwrap();
        let (rf, rt) = resolve_window(Some(from), None, now);
        assert_eq!(rf, from);
        assert_eq!(rt, now);
    }

    #[test]
    fn has_firing_intersect_logic() {
        // In-memory simulation of the post-query `has_firing` retain.
        // Pins the contract: rows whose `event_id` is absent from the
        // reverse-lookup map are filtered out when `has_firing=true`.
        let chip = RecentFiringChip {
            firing_id: "f1".into(),
            rule_id: "r1".into(),
            severity: "high".into(),
            started_at: Utc::now(),
        };
        let mut map: HashMap<String, Vec<RecentFiringChip>> = HashMap::new();
        map.insert("evt-A".to_string(), vec![chip.clone()]);

        // Build a fake `ActivityRowOut` set; only `event_id` matters
        // for the intersect logic, the other fields are placeholders.
        fn fake_row(event_id: &str) -> EndpointActivityRow {
            EndpointActivityRow {
                event_id: event_id.to_string(),
                ts: Utc::now(),
                device_id: None,
                kind: "endpoint.request_received".to_string(),
                sni: None,
                prompt_preview: None,
                verdict: None,
                process_path: None,
                tier: None,
                policy_hash: None,
                decision_source: None,
                process_pid: None,
                process_uid: None,
                advice: None,
            }
        }

        let mut events: Vec<ActivityRowOut> = vec![
            ActivityRowOut {
                row: fake_row("evt-A"),
                firings: map.get("evt-A").cloned().unwrap_or_default(),
            },
            ActivityRowOut {
                row: fake_row("evt-B"),
                firings: map.get("evt-B").cloned().unwrap_or_default(),
            },
        ];
        events.retain(|e| !e.firings.is_empty());
        assert_eq!(events.len(), 1, "only evt-A has a firing");
        assert_eq!(events[0].row.event_id, "evt-A");
        assert_eq!(events[0].firings.len(), 1);
        assert_eq!(events[0].firings[0].firing_id, "f1");
    }

    #[test]
    fn device_path_overrides_query_param_device_id() {
        // The device-scope route's path capture is authoritative —
        // any stray `?device_id=` query value must lose. The project-
        // scope route (no path capture) still honours the query param.
        // Sanity-pins the merge helper so the contract is testable
        // without spinning up an Axum router.
        let path = Some("dev-from-path".to_string());
        let query = Some("dev-from-query".to_string());
        assert_eq!(
            merge_device_id(path.clone(), query.clone()),
            Some("dev-from-path".to_string()),
            "path capture wins when both are present",
        );
        assert_eq!(
            merge_device_id(None, query.clone()),
            Some("dev-from-query".to_string()),
            "query param honoured when no path capture",
        );
        assert_eq!(
            merge_device_id(path, None),
            Some("dev-from-path".to_string()),
            "path capture used when query absent",
        );
        assert_eq!(
            merge_device_id(None, None),
            None,
            "absent path + absent query → None (no filter)",
        );
    }

    #[test]
    fn event_id_in_csv_parses() {
        // Phase 4.5 Task 4.5.1 — comma-separated parse path pins the
        // wire convention (single repeated param is not supported by
        // axum's `Query<Struct>` derive for `Option<String>`; CSV is
        // the codebase convention for multi-value query params).
        assert_eq!(parse_csv_param(None), None);
        let ids = parse_csv_param(Some(
            "11111111-1111-1111-1111-111111111111,22222222-2222-2222-2222-222222222222",
        ))
        .expect("csv parsed");
        assert_eq!(ids.len(), 2);
        assert_eq!(ids[0], "11111111-1111-1111-1111-111111111111");
        assert_eq!(ids[1], "22222222-2222-2222-2222-222222222222");
    }

    #[test]
    fn event_id_in_cap_constant_is_200() {
        // Sanity-pin so the frontend's client-side cap stays in lockstep
        // with the server-side cap. If this changes, update the wall
        // composer (`firing-triage-wall.tsx`) too.
        assert_eq!(MAX_EVENT_ID_IN, 200);
    }

    #[test]
    fn limit_clamp_via_min_max() {
        // The route clamps `limit` to `[1, 200]` before passing to the
        // audit store. The store applies the same cap as defence-
        // in-depth. We exercise the clamp arithmetic here so the cap
        // contract is pinned at the route boundary.
        let clamp = |raw: u32| raw.clamp(1, MAX_LIMIT);
        assert_eq!(clamp(0), 1, "0 → 1 (post-clamp floor)");
        assert_eq!(clamp(50), 50);
        assert_eq!(clamp(200), 200);
        assert_eq!(clamp(10_000), 200, "above cap → 200");
    }
}
