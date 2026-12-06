//! Operator alerts routes scoped under
//! `/workspaces/{ws}/projects/{p}/alerts*` (project plane) and
//! `/workspaces/{ws}/alerts*` (workspace plane).
//!
//! The flat `/alerts*` paths are deleted — the BFF
//! (`frontend/lib/api.ts`) and integration tests have been cut over.
//! There is no 308 shim; un-cutover callers
//! get 404 at the old paths (verifiable via `curl /api/v1/alerts → 404`).
//!
//! Authorisation is enforced by `require_action(...)` middleware
//! attached as a `route_layer` on each mount in [`router`]. The
//! per-handler `require_role(...)` calls used by the old flat router
//! are removed; `reject_scoped_key(...)` is preserved where it was, as
//! the SDK never calls these routes and a scoped admin key has no
//! business mutating dashboard alerts.

use std::collections::HashSet;
use std::sync::Arc;

use axum::{
    extract::{Extension, Path, Query, RawQuery, State},
    http::StatusCode,
    Json,
};
use chrono::Utc;
use serde::Deserialize;
use uuid::Uuid;

use crate::{
    error::ApiError,
    middleware::{reject_scoped_key, OperatorIdentity, OperatorRole},
    routes::audit::parse_dim_filters,
    state::AppState,
};
use agentum_core::{models::alert::AlertStatus, AgentumError};

#[derive(Debug, Deserialize)]
pub struct AlertsQuery {
    pub agent_id: Option<String>,
    pub severity: Option<String>,
    /// Filter by lifecycle status. Accepts a single status or a
    /// comma-separated list (e.g. `?status=open,investigating`). When
    /// omitted, the dashboard's default is "open or investigating".
    pub status: Option<String>,
    /// Filter to alerts fired by a specific alert-rule.
    pub rule_id: Option<String>,
    /// Filter by alert origin. `tenant_rule` ⇒ only user-defined-rule
    /// fires; `system` ⇒ everything that is NOT a tenant-rule fire.
    pub source: Option<String>,
    /// Scope filter fields.
    /// `workspace_id` / `project_id` are normally satisfied by the
    /// route_layer URL captures and the `allowed_project_ids_for_alerts`
    /// helper, but explicit query-param narrowing is supported for the
    /// few places the FE drills down further. `device_id` is endpoint-plane
    /// only (migration 145 `alerts_workspace_project_device.sql` added the
    /// nullable column).
    pub workspace_id: Option<uuid::Uuid>,
    pub project_id: Option<uuid::Uuid>,
    pub device_id: Option<uuid::Uuid>,
    #[serde(default = "default_limit")]
    pub limit: u32,
}

/// Composes the additional WHERE fragments + binds for the new
/// `workspace_id` / `device_id` direct column filters added in migration
/// 145. `project_id` retains the existing narrow_agent flow (agents-join
/// 1:1 lookup) because the writer doesn't yet stamp `alerts.project_id`
/// on every emit; the agents-join is still the safer source-of-truth
/// until that wire-up lands as a follow-on.
///
/// `start_idx` is the next available positional parameter index; the
/// returned `next_idx` is what the caller should continue from.
pub(crate) fn compose_scope_filter_clauses(
    workspace_id: Option<uuid::Uuid>,
    device_id: Option<uuid::Uuid>,
    start_idx: usize,
) -> (Vec<String>, Vec<String>, usize) {
    let mut conditions: Vec<String> = Vec::new();
    let mut binds: Vec<String> = Vec::new();
    let mut idx = start_idx;
    if let Some(ws) = workspace_id {
        conditions.push(format!("workspace_id = ${idx}::uuid"));
        binds.push(ws.to_string());
        idx += 1;
    }
    if let Some(dev) = device_id {
        conditions.push(format!("device_id = ${idx}::uuid"));
        binds.push(dev.to_string());
        idx += 1;
    }
    (conditions, binds, idx)
}

/// F-24 — build the project-scope predicate for the project Alerts list.
///
/// `agent_placeholders` are the `$N` markers for the project's agent
/// IN-list; `project_bind_idx` is the positional index of the project_id
/// bind (one past the last agent bind). The caller binds `project_id`
/// (stringified) at `project_bind_idx` unconditionally.
///
/// Two arms:
///   - rows whose `agent_id` is in the project's agent set (agent-scoped
///     + system-bridge alerts — unchanged behaviour), OR
///   - rows whose first-class `project_id` column matches this project
///     (the NULL-agent custom-rule fires that were previously invisible).
///
/// When the project has no agents the `agent_id IN ()` form is invalid
/// SQL, so the predicate collapses to the `project_id` arm alone (still
/// surfaces orphan-project rule alerts).
pub(crate) fn compose_project_scope_predicate(
    agent_placeholders: &[String],
    project_bind_idx: usize,
) -> String {
    if agent_placeholders.is_empty() {
        format!("project_id = ${project_bind_idx}::uuid")
    } else {
        format!(
            "(agent_id IN ({}) OR project_id = ${}::uuid)",
            agent_placeholders.join(","),
            project_bind_idx
        )
    }
}

#[derive(Debug, Deserialize)]
pub struct WorkspaceAlertsQuery {
    pub severity: Option<String>,
    pub status: Option<String>,
    pub rule_id: Option<String>,
    pub source: Option<String>,
    #[serde(default = "default_workspace_limit")]
    pub limit: u32,
}

fn default_limit() -> u32 {
    100
}

fn default_workspace_limit() -> u32 {
    50
}

/// Parse the comma-separated `?status=` value into a list of validated
/// `AlertStatus.as_str()` tokens. `None` ⇒ default `(open,
/// investigating)`. `Some("all")` ⇒ empty list (no status filter).
fn parse_status_filter(raw: Option<&str>) -> Result<Vec<String>, ApiError> {
    Ok(match raw {
        None => vec!["open".to_string(), "investigating".to_string()],
        Some("all") => Vec::new(),
        Some(raw) => {
            let mut out = Vec::new();
            for tok in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let parsed: AlertStatus = tok
                    .parse()
                    .map_err(|e: String| ApiError(AgentumError::Config(e)))?;
                out.push(parsed.as_str().to_string());
            }
            out
        }
    })
}

/// `?source=` → fixed SQL fragment. No bind — the keys map to literal
/// strings that have been whitelist-validated.
fn source_clause_for(source: Option<&str>) -> Option<&'static str> {
    match source {
        Some("tenant_rule") => Some("(detail::jsonb)->>'source' = 'tenant_rule'"),
        Some("system") => Some("COALESCE((detail::jsonb)->>'source','system') <> 'tenant_rule'"),
        _ => None,
    }
}

/// Row shape returned by the alerts list / readback SQL. Shared between
/// project-scoped and workspace-scoped list handlers.
#[derive(sqlx::FromRow)]
struct AlertRow {
    alert_id: String,
    ts: String,
    agent_id: String,
    alert_type: String,
    severity: String,
    title: String,
    detail: String,
    acked: i64,
    acked_by: String,
    acked_at: String,
    // Lifecycle columns. COALESCE keeps the row decode robust
    // against historical rows where some are NULL.
    status: String,
    incident_id: String,
    assigned_to: String,
    first_seen_at: String,
    last_seen_at: String,
    occurrence_count: i64,
    dedup_key: String,
}

fn row_to_json(r: &AlertRow) -> serde_json::Value {
    let detail_val: serde_json::Value =
        serde_json::from_str(&r.detail).unwrap_or(serde_json::json!({}));
    let opt = |s: &str| {
        if s.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::json!(s)
        }
    };
    serde_json::json!({
        "alert_id": r.alert_id,
        "ts": r.ts,
        "agent_id": opt(&r.agent_id),
        "alert_type": r.alert_type,
        "severity": r.severity,
        "title": r.title,
        "detail": detail_val,
        "acked": r.acked != 0,
        "acked_by": opt(&r.acked_by),
        "acked_at": opt(&r.acked_at),
        "status": r.status,
        "incident_id": opt(&r.incident_id),
        "assigned_to": opt(&r.assigned_to),
        "first_seen_at": opt(&r.first_seen_at),
        "last_seen_at": opt(&r.last_seen_at),
        "occurrence_count": r.occurrence_count,
        "dedup_key": opt(&r.dedup_key),
    })
}

const ALERT_SELECT_COLUMNS: &str = "SELECT COALESCE(alert_id,'') AS alert_id, ts, \
    COALESCE(agent_id,'') AS agent_id, alert_type, severity, title, \
    COALESCE(detail,'{}') AS detail, COALESCE(acked,0) AS acked, \
    COALESCE(acked_by,'') AS acked_by, COALESCE(acked_at,'') AS acked_at, \
    COALESCE(status,'open') AS status, COALESCE(incident_id,'') AS incident_id, \
    COALESCE(assigned_to,'') AS assigned_to, \
    COALESCE(first_seen_at,'') AS first_seen_at, \
    COALESCE(last_seen_at,'') AS last_seen_at, \
    COALESCE(occurrence_count,1) AS occurrence_count, \
    COALESCE(dedup_key,'') AS dedup_key";

/// Resolve **all** `agent_id`s bound to a project.
///
/// The "1 project = 1 agent" invariant that the old single-row
/// `fetch_optional` assumed is violated by live data (a project can host
/// several agents). A single non-deterministic pick made firings from the
/// other agents invisible across the Alerts tab, Overview rails, and posture
/// stat-band. Callers MUST scope to every agent in the project
/// (`agent_id IN (...)`), not one.
///
/// Returns an empty `Vec` for an orphan project — the caller maps that to
/// "empty result, not 404" so the operator sees a forensically-correct
/// "no alerts" view rather than a confusing 404. The `ORDER BY agent_id` makes
/// the (rare) "pick one for attribution on create" path deterministic.
async fn project_agent_ids(
    state: &AppState,
    tenant_id: &str,
    project_id: Uuid,
) -> Result<Vec<String>, ApiError> {
    sqlx::query_scalar::<_, String>(
        "SELECT agent_id FROM agents WHERE project_id = $1 AND tenant_id = $2 \
         ORDER BY agent_id ASC",
    )
    .bind(project_id)
    .bind(tenant_id)
    .fetch_all(&state.workspaces_pg_pool)
    .await
    .map_err(|e| ApiError(AgentumError::Database(e)))
}

/// Cross-tenant + cross-scope guard for `:alert_id` routes. The
/// `require_action` middleware already gates on the URL's
/// `(workspace_id, project_id)`; this layer adds the resource→scope
/// check so an attacker can't ack an alert in project A by hitting the
/// URL of project B they have rights to.
///
/// Returns:
///   - `Ok(())` when the alert exists, belongs to the operator's
///     tenant, and matches the URL workspace + project.
///   - `Err(ApiError(NotFound))` otherwise — masks cross-scope existence.
async fn assert_alert_in_scope(
    state: &AppState,
    operator_tenant: &str,
    alert_id: &str,
    url_workspace: Uuid,
    url_project: Uuid,
) -> Result<(), ApiError> {
    let scope = state
        .alert_resolver
        .resolve(alert_id)
        .await
        .map_err(|e| ApiError(AgentumError::Database(e)))?;
    match scope {
        Some(s)
            if s.tenant_id == operator_tenant
                && s.workspace_id == url_workspace
                && s.project_id == url_project =>
        {
            Ok(())
        }
        _ => Err(ApiError(AgentumError::NotFound(format!(
            "alert not found: {alert_id}"
        )))),
    }
}

// ───── Handlers ─────────────────────────────────────────────────────────────

#[utoipa::path(
    get,
    path = "/workspaces/{workspace_id}/projects/{project_id}/alerts",
    tag = "alerts",
    responses((status = 200, description = "Alert list (project-scoped)")),
)]
pub async fn list_alerts(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((_workspace_id, project_id)): Path<(Uuid, Uuid)>,
    Query(q): Query<AlertsQuery>,
    // Δ-ALERTS — `dim[<key>]=<value>` is bracket-encoded onto the URL
    // so `serde_urlencoded` (the Query<T> backend) can't decode it.
    // Same shape as the audit routes; same `parse_dim_filters` helper.
    RawQuery(raw_qs): RawQuery,
) -> Result<Json<serde_json::Value>, ApiError> {
    reject_scoped_key(&op)?;
    let limit = (q.limit as i64).min(500);
    let severity_filter = q.severity.as_deref();
    let rule_id_filter = q.rule_id.as_deref();
    let source_clause = source_clause_for(q.source.as_deref());
    let status_filter_list = parse_status_filter(q.status.as_deref())?;

    // The URL captures the project; resolve EVERY agent bound to it. A
    // project can host more than one agent (the old "1:1" assumption is
    // violated by live data), so the alert list must span all of them — a
    // single non-deterministic pick hid firings from the other agents.
    //
    // F-24 — an "orphan" project (no attached agent) is NOT trivially
    // empty: custom alert-rule fires are written with `agent_id = NULL`
    // and carry only `project_id`, so the project may own alerts even with
    // zero agents. We therefore no longer short-circuit on the empty-agent
    // case; the scope predicate below admits NULL-agent rows by
    // `project_id` regardless of the agent set.
    let project_agents = project_agent_ids(state.as_ref(), &op.tenant_id, project_id).await?;

    // The operator may still narrow further via `?agent_id=`. We intersect
    // with the project agents so a spoofed query param can't reach across
    // projects within the same tenant.
    if let Some(explicit) = q.agent_id.as_deref() {
        if !project_agents.iter().any(|a| a.as_str() == explicit) {
            return Err(ApiError(AgentumError::PermissionDenied(
                "agent_id does not belong to this project".into(),
            )));
        }
    }

    // When `?agent_id=` narrows to a single project agent, scope to it;
    // otherwise span the full project agent set. Either way these are the
    // `agent_id IN (...)` binds occupying positions $2..$(2+N-1).
    let agent_binds: Vec<String> = match q.agent_id.as_deref() {
        Some(explicit) => vec![explicit.to_string()],
        None => project_agents.clone(),
    };

    // Build dynamic WHERE clause for cross-DB compatibility. Params:
    //   $1 = tenant_id, $2..$(1+N) = agent_id IN-list, then
    //   severity/rule_id/status binds.
    let tenant_id = op.tenant_id.clone();
    let agent_placeholders: Vec<String> = (0..agent_binds.len())
        .map(|i| format!("${}", i + 2))
        .collect();
    // F-24 — custom alert-rule fires are written with `agent_id = NULL`
    // (cross-agent dedup, `alert_sink.rs`) but carry the firing rule's
    // `project_id`. The old `agent_id IN (...)` clause excluded those
    // NULL-agent rows, so a correctly-fired tenant rule was invisible on
    // the project Alerts tab. Widen the scope predicate to also admit rows
    // whose first-class `project_id` column matches this project's URL
    // capture (bound at `$(2+N)`, right after the agent IN-list). The
    // `tenant_id = $1` guard above already fences cross-tenant rows, and
    // `?agent_id=` narrowing still intersects with `project_agents`, so a
    // spoofed param cannot reach across projects. Agent-scoped /
    // system-bridge alerts continue to match via the `agent_id IN (...)`
    // arm — no regression.
    let project_bind_idx = 2 + agent_binds.len();
    let scope_predicate = compose_project_scope_predicate(&agent_placeholders, project_bind_idx);
    let mut conditions: Vec<String> = vec!["tenant_id = $1".to_string(), scope_predicate];
    let mut param_idx: usize = project_bind_idx + 1;

    if severity_filter.is_some() {
        conditions.push(format!("severity = ${param_idx}"));
        param_idx += 1;
    }
    if rule_id_filter.is_some() {
        conditions.push(format!("(detail::jsonb)->>'rule_id' = ${param_idx}"));
        param_idx += 1;
    }
    if let Some(frag) = source_clause {
        conditions.push(frag.to_string());
    }
    // workspace_id + device_id direct column filters from migration 145.
    // `project_id` keeps its existing narrow_agent flow (above); these are
    // additional explicit narrows when the FE drills into a specific
    // workspace or device row.
    let (scope_conditions, scope_binds, next_idx) =
        compose_scope_filter_clauses(q.workspace_id, q.device_id, param_idx);
    conditions.extend(scope_conditions);
    param_idx = next_idx;
    // Δ-ALERTS — dim push-down. The alerts table is on Postgres (no
    // materialised `dim_<key>` columns), so we reach into the
    // `detail::jsonb` payload that the alerter writes alongside the
    // dispatch metadata. Per-key sanitisation enforces the
    // `^[a-z][a-z0-9_]{0,31}$` shape; values are bound (never
    // interpolated). Empty map adds no predicate. As of this ticket
    // the alert engine does NOT yet propagate `dim_*` keys into
    // `alert.detail` — V05 follow-up — so for existing fixtures the
    // filter correctly returns zero matches rather than the previous
    // unfiltered "all project alerts" bleed.
    let dim_filters = parse_dim_filters(raw_qs.as_deref());
    let mut dim_sorted: Vec<(&String, &String)> = dim_filters.iter().collect();
    dim_sorted.sort_by(|a, b| a.0.cmp(b.0));
    let mut dim_binds: Vec<String> = Vec::with_capacity(dim_sorted.len());
    for (key, value) in &dim_sorted {
        if !key
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
            || key.is_empty()
            || key.len() > 32
        {
            return Err(ApiError(AgentumError::Config(format!(
                "invalid dim key in alerts query: {key}"
            ))));
        }
        conditions.push(format!("(detail::jsonb)->>'dim_{key}' = ${param_idx}"));
        dim_binds.push((*value).clone());
        param_idx += 1;
    }
    if !status_filter_list.is_empty() {
        let placeholders: Vec<String> = status_filter_list
            .iter()
            .map(|_| {
                let p = format!("${param_idx}");
                param_idx += 1;
                p
            })
            .collect();
        conditions.push(format!("status IN ({})", placeholders.join(",")));
    }
    let where_clause = format!("WHERE {}", conditions.join(" AND "));

    let list_sql = format!(
        "{ALERT_SELECT_COLUMNS} FROM alerts {where_clause} ORDER BY ts DESC LIMIT ${param_idx}",
    );
    // F-24 — bound at `$(2+N)`, matching the `project_id = $X::uuid` arm
    // appended to the scope predicate above. Stringified so the AnyPool
    // path casts via `::uuid` (same shape as `compose_scope_filter_clauses`).
    let project_bind = project_id.to_string();
    let mut list_q = sqlx::query_as::<_, AlertRow>(&list_sql);
    list_q = list_q.bind(&tenant_id);
    for a in &agent_binds {
        list_q = list_q.bind(a);
    }
    list_q = list_q.bind(&project_bind);
    if let Some(v) = severity_filter {
        list_q = list_q.bind(v);
    }
    if let Some(v) = rule_id_filter {
        list_q = list_q.bind(v);
    }
    // Scope binds (workspace_id, device_id) MUST match the order they
    // were appended to `conditions` (source clause is literal, no bind).
    for b in &scope_binds {
        list_q = list_q.bind(b);
    }
    // Δ-ALERTS dim binds — same position as `conditions` (after scope,
    // before status).
    for v in &dim_binds {
        list_q = list_q.bind(v);
    }
    for s in &status_filter_list {
        list_q = list_q.bind(s);
    }
    list_q = list_q.bind(limit);

    let rows = list_q
        .fetch_all(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    let items: Vec<serde_json::Value> = rows.iter().map(row_to_json).collect();

    let count_sql = format!("SELECT COUNT(*) FROM alerts {where_clause}");
    let mut count_q = sqlx::query_scalar::<_, i64>(&count_sql);
    count_q = count_q.bind(&tenant_id);
    for a in &agent_binds {
        count_q = count_q.bind(a);
    }
    count_q = count_q.bind(&project_bind);
    if let Some(v) = severity_filter {
        count_q = count_q.bind(v);
    }
    if let Some(v) = rule_id_filter {
        count_q = count_q.bind(v);
    }
    // Mirror list_q bind order (scope binds, then dim binds, then status binds).
    for b in &scope_binds {
        count_q = count_q.bind(b);
    }
    for v in &dim_binds {
        count_q = count_q.bind(v);
    }
    for s in &status_filter_list {
        count_q = count_q.bind(s);
    }
    let unacked_sql = format!(
        "SELECT COUNT(*) FROM alerts {where_clause} AND status IN ('open','investigating')",
    );
    let mut unacked_q = sqlx::query_scalar::<_, i64>(&unacked_sql);
    unacked_q = unacked_q.bind(&tenant_id);
    for a in &agent_binds {
        unacked_q = unacked_q.bind(a);
    }
    unacked_q = unacked_q.bind(&project_bind);
    if let Some(v) = severity_filter {
        unacked_q = unacked_q.bind(v);
    }
    if let Some(v) = rule_id_filter {
        unacked_q = unacked_q.bind(v);
    }
    // Δ-ALERTS — match the WHERE clause's bind order. Scope binds are
    // intentionally NOT re-bound here to preserve the pre-existing
    // call-shape of this query (separate ticket); dim binds go in the
    // same relative position as in list_q/count_q.
    for b in &scope_binds {
        unacked_q = unacked_q.bind(b);
    }
    for v in &dim_binds {
        unacked_q = unacked_q.bind(v);
    }
    for s in &status_filter_list {
        unacked_q = unacked_q.bind(s);
    }
    let (total_res, unacked_res) = tokio::join!(
        count_q.fetch_one(&state.pool),
        unacked_q.fetch_one(&state.pool)
    );
    let total: usize = total_res.map_err(AgentumError::Database)? as usize;
    let unacked_count = unacked_res.map_err(AgentumError::Database)? as usize;

    Ok(Json(serde_json::json!({
        "alerts": items,
        "total": total,
        "unacked_count": unacked_count,
        "limit": limit,
    })))
}

/// Workspace-aggregate alerts list backing the command-palette,
/// lupi-shell, the workspace Alerts page, the top-bar bell and the
/// workspace sparklines. Scope (same predicate as
/// `firings.rs::FIRING_WORKSPACE_SCOPE`, so every listed row's detail
/// resolves): the row's own `workspace_id`, OR a legacy/tenant-wide row
/// (NULL `workspace_id`) whose agent belongs to a project in this
/// workspace. Rule-engine firings are written with no agent but with the
/// firing's workspace (R17: a device's audit-chain-gap alert); matching on
/// the agent alone hid them from this list.
/// `require_action(Action::WorkspaceAlertsView)` already gated on the URL
/// workspace; the in-band tenant filter (`alerts.tenant_id`) is defence in
/// depth.
#[utoipa::path(
    get,
    path = "/workspaces/{workspace_id}/alerts",
    tag = "alerts",
    responses((status = 200, description = "Alert list (workspace-aggregate)")),
)]
pub async fn list_workspace_alerts(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(workspace_id): Path<Uuid>,
    Query(q): Query<WorkspaceAlertsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    reject_scoped_key(&op)?;
    // Workspace-aggregate default + max are tighter than the project
    // case because this surface backs at-a-glance widgets (palette,
    // sparkline).
    let limit = (q.limit as i64).min(200);
    let severity_filter = q.severity.as_deref();
    let rule_id_filter = q.rule_id.as_deref();
    let source_clause = source_clause_for(q.source.as_deref());
    let status_filter_list = parse_status_filter(q.status.as_deref())?;

    let tenant_id = op.tenant_id.clone();
    // `workspace_id` is bound as a TEXT and cast `$2::uuid` so the
    // AnyPool driver doesn't have to translate `uuid::Uuid` itself
    // (SQLite test pool can't bind UUIDs natively).
    let workspace_id_str = workspace_id.to_string();
    let mut conditions: Vec<String> = vec![
        "tenant_id = $1".to_string(),
        "(workspace_id = $2::uuid \
         OR (workspace_id IS NULL AND agent_id IN (SELECT agent_id FROM agents \
         WHERE project_id IN (SELECT project_id FROM projects \
         WHERE workspace_id = $2::uuid AND tenant_id = $1))))"
            .to_string(),
    ];
    let mut param_idx: usize = 3;

    if severity_filter.is_some() {
        conditions.push(format!("severity = ${param_idx}"));
        param_idx += 1;
    }
    if rule_id_filter.is_some() {
        conditions.push(format!("(detail::jsonb)->>'rule_id' = ${param_idx}"));
        param_idx += 1;
    }
    if let Some(frag) = source_clause {
        conditions.push(frag.to_string());
    }
    if !status_filter_list.is_empty() {
        let placeholders: Vec<String> = status_filter_list
            .iter()
            .map(|_| {
                let p = format!("${param_idx}");
                param_idx += 1;
                p
            })
            .collect();
        conditions.push(format!("status IN ({})", placeholders.join(",")));
    }
    let where_clause = format!("WHERE {}", conditions.join(" AND "));

    let list_sql = format!(
        "{ALERT_SELECT_COLUMNS} FROM alerts {where_clause} ORDER BY ts DESC LIMIT ${param_idx}",
    );
    let mut list_q = sqlx::query_as::<_, AlertRow>(&list_sql);
    list_q = list_q.bind(&tenant_id).bind(&workspace_id_str);
    if let Some(v) = severity_filter {
        list_q = list_q.bind(v);
    }
    if let Some(v) = rule_id_filter {
        list_q = list_q.bind(v);
    }
    for s in &status_filter_list {
        list_q = list_q.bind(s);
    }
    list_q = list_q.bind(limit);

    let rows = list_q
        .fetch_all(&state.pool)
        .await
        .map_err(AgentumError::Database)?;
    let items: Vec<serde_json::Value> = rows.iter().map(row_to_json).collect();

    let count_sql = format!("SELECT COUNT(*) FROM alerts {where_clause}");
    let mut count_q = sqlx::query_scalar::<_, i64>(&count_sql);
    count_q = count_q.bind(&tenant_id).bind(&workspace_id_str);
    if let Some(v) = severity_filter {
        count_q = count_q.bind(v);
    }
    if let Some(v) = rule_id_filter {
        count_q = count_q.bind(v);
    }
    for s in &status_filter_list {
        count_q = count_q.bind(s);
    }
    let unacked_sql = format!(
        "SELECT COUNT(*) FROM alerts {where_clause} AND status IN ('open','investigating')",
    );
    let mut unacked_q = sqlx::query_scalar::<_, i64>(&unacked_sql);
    unacked_q = unacked_q.bind(&tenant_id).bind(&workspace_id_str);
    if let Some(v) = severity_filter {
        unacked_q = unacked_q.bind(v);
    }
    if let Some(v) = rule_id_filter {
        unacked_q = unacked_q.bind(v);
    }
    for s in &status_filter_list {
        unacked_q = unacked_q.bind(s);
    }
    let (total_res, unacked_res) = tokio::join!(
        count_q.fetch_one(&state.pool),
        unacked_q.fetch_one(&state.pool)
    );
    let total: usize = total_res.map_err(AgentumError::Database)? as usize;
    let unacked_count = unacked_res.map_err(AgentumError::Database)? as usize;

    Ok(Json(serde_json::json!({
        "alerts": items,
        "total": total,
        "unacked_count": unacked_count,
        "limit": limit,
    })))
}

#[utoipa::path(
    post,
    path = "/workspaces/{workspace_id}/projects/{project_id}/alerts/{id}/ack",
    tag = "alerts",
    responses(
        (status = 200, description = "Alert acknowledged"),
        (status = 404, description = "Alert not found or already acked"),
    ),
)]
pub async fn ack_alert(
    State(state): State<Arc<AppState>>,
    Extension(operator): Extension<OperatorIdentity>,
    Path((workspace_id, project_id, alert_id)): Path<(Uuid, Uuid, String)>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    assert_alert_in_scope(
        state.as_ref(),
        &operator.tenant_id,
        &alert_id,
        workspace_id,
        project_id,
    )
    .await?;

    let now = Utc::now().to_rfc3339();
    let acked_by = operator.actor();

    let result = sqlx::query(
        "UPDATE alerts SET acked = 1, acked_by = $1, acked_at = $2 \
         WHERE alert_id = $3 AND acked = 0 AND tenant_id = $4",
    )
    .bind(&acked_by)
    .bind(&now)
    .bind(&alert_id)
    .bind(&operator.tenant_id)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    if result.rows_affected() == 0 {
        return Err(ApiError(AgentumError::NotFound(format!(
            "alert not found or already acked: {alert_id}"
        ))));
    }

    let _ = state.alerts_tx.send(());

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "alert_id": alert_id,
            "acked": true,
            "acked_at": now,
        })),
    ))
}

/// Inject an alert directly (used by gateway, gateway probe, and tests).
#[utoipa::path(
    post,
    path = "/workspaces/{workspace_id}/projects/{project_id}/alerts",
    tag = "alerts",
    responses(
        (status = 201, description = "Alert created"),
        (status = 400, description = "Bad request"),
    ),
)]
pub async fn create_alert(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((_workspace_id, project_id)): Path<(Uuid, Uuid)>,
    Json(body): Json<serde_json::Value>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let alert_id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let body_agent_id = body["agent_id"].as_str();
    let alert_type = body["alert_type"].as_str().unwrap_or("unknown");
    let severity = body["severity"].as_str().unwrap_or("info");
    let title = body["title"].as_str().unwrap_or("").trim();

    if title.is_empty() {
        return Err(ApiError(AgentumError::InvalidKey(
            "title is required".into(),
        )));
    }
    if title.len() > 500 {
        return Err(ApiError(AgentumError::InvalidKey(
            "title too long (max 500 chars)".into(),
        )));
    }
    const VALID_SEVERITIES: &[&str] = &["info", "warning", "critical"];
    if !VALID_SEVERITIES.contains(&severity) {
        return Err(ApiError(AgentumError::InvalidKey(format!(
            "severity must be one of: {}",
            VALID_SEVERITIES.join(", ")
        ))));
    }
    if alert_type.len() > 100 {
        return Err(ApiError(AgentumError::InvalidKey(
            "alert_type too long (max 100 chars)".into(),
        )));
    }
    if let Some(id) = body_agent_id {
        Uuid::parse_str(id).map_err(|_| {
            ApiError(AgentumError::InvalidKey(
                "agent_id must be a valid UUID".into(),
            ))
        })?;
    }

    // The project's agents are the authoritative scope. If the body provides
    // an `agent_id`, it must be one of them; if it omits one, attribute the
    // new alert to the first project agent (deterministic via the
    // `ORDER BY agent_id` in `project_agent_ids`). A project can host more
    // than one agent — the old "1:1" assumption is violated by live data. An
    // orphan project (no agent) can't host alerts — bail with a clear error.
    let project_agents = project_agent_ids(state.as_ref(), &op.tenant_id, project_id).await?;
    if project_agents.is_empty() {
        return Err(ApiError(AgentumError::Config(
            "cannot create alert in a project with no onboarded agent".into(),
        )));
    }
    let project_agent = match body_agent_id {
        Some(body_agent) => {
            if !project_agents.iter().any(|a| a.as_str() == body_agent) {
                return Err(ApiError(AgentumError::PermissionDenied(
                    "agent_id does not belong to this project".into(),
                )));
            }
            body_agent.to_string()
        }
        // Safe: non-empty checked above.
        None => project_agents[0].clone(),
    };

    let detail = body.get("detail").cloned().unwrap_or(serde_json::json!({}));
    let detail_str = serde_json::to_string(&detail).unwrap_or_default();

    // 2026-06-03 plan Task 1.2 — promote rule_id / workspace_id /
    // project_id off the detail JSON onto first-class columns
    // (mig 137 + 147). All three are nullable; absent ⇒ NULL.
    // Parse-and-tolerate: a malformed UUID is treated the same as
    // absent so the existing `POST /alerts` callers (gateway probe,
    // ad-hoc HMAC injectors, legacy tests) keep working without
    // sending the new fields.
    fn parse_uuid(v: Option<&serde_json::Value>) -> Option<String> {
        let s = v.and_then(|x| x.as_str())?;
        Uuid::parse_str(s).ok().map(|u| u.to_string())
    }
    let rule_id_col = parse_uuid(body.get("rule_id"));
    let workspace_id_col = parse_uuid(body.get("workspace_id"));
    let project_id_col = parse_uuid(body.get("project_id"));

    sqlx::query(
        "INSERT INTO alerts \
           (alert_id, ts, tenant_id, agent_id, alert_type, severity, title, detail, \
            rule_id, workspace_id, project_id) \
         VALUES ($1, $2, $3, NULLIF($4, ''), $5, $6, $7, $8, \
                 NULLIF($9, '')::uuid, NULLIF($10, '')::uuid, NULLIF($11, '')::uuid)",
    )
    .bind(&alert_id)
    .bind(&now)
    .bind(&op.tenant_id)
    .bind(&project_agent)
    .bind(alert_type)
    .bind(severity)
    .bind(title)
    .bind(&detail_str)
    // AnyPool encodes a bare `None` as a typed NULL that Postgres reads as
    // integer, so `$9::uuid` fails with "cannot cast integer to uuid". Bind
    // the empty string for absent ids and let `NULLIF(.., '')::uuid` produce
    // a real NULL — same pattern as `agent_id` above.
    .bind(rule_id_col.unwrap_or_default())
    .bind(workspace_id_col.unwrap_or_default())
    .bind(project_id_col.unwrap_or_default())
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let _ = state.alerts_tx.send(());

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "alert_id": alert_id,
            "ts": now,
        })),
    ))
}

/// Whether a failed alert-webhook DLQ entry of the caller's tenant belongs
/// to the workspace being drained. Mirrors the visibility rule of
/// [`list_workspace_alerts`]: the entry's workspace is this workspace, or it
/// has no workspace and its agent is bound to a project in this workspace.
/// Tenant-level entries (no workspace, no agent) are only returned to a
/// tenant admin (`include_tenant_level`).
fn dlq_entry_in_workspace(
    entry_workspace_id: Option<Uuid>,
    entry_agent_id: Option<&str>,
    workspace_id: Uuid,
    workspace_agent_ids: &HashSet<String>,
    include_tenant_level: bool,
) -> bool {
    match (entry_workspace_id, entry_agent_id) {
        (Some(ws), _) => ws == workspace_id,
        (None, Some(agent)) => workspace_agent_ids.contains(agent),
        (None, None) => include_tenant_level,
    }
}

/// Workspace-scoped webhook DLQ drain. `require_action(...)` enforces
/// `WorkspaceAlertsBulkTransition` (re-used pending a dedicated
/// `WorkspaceAlertsDlqRead` action).
///
/// The alert-webhook DLQ is one per process and shared by every tenant, so
/// this drains only entries owned by the caller's tenant that belong to the
/// URL workspace ([`dlq_entry_in_workspace`]). Everything else stays queued.
#[utoipa::path(
    get,
    path = "/workspaces/{workspace_id}/alerts/dlq",
    tag = "alerts",
    responses((status = 200, description = "Dead letter queue entries")),
)]
pub async fn get_alerts_dlq(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(workspace_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    reject_scoped_key(&op)?;
    // Agents bound to a project in this workspace (same sub-select as
    // `list_workspace_alerts`), for entries that carry an agent but no
    // workspace. A query error fails closed: nothing is drained.
    let workspace_agent_ids: HashSet<String> = sqlx::query_scalar::<_, String>(
        "SELECT CAST(agent_id AS TEXT) FROM agents WHERE project_id IN \
         (SELECT project_id FROM projects WHERE workspace_id = $2::uuid AND tenant_id = $1)",
    )
    .bind(&op.tenant_id)
    .bind(workspace_id.to_string())
    .fetch_all(&state.pool)
    .await
    .map_err(AgentumError::Database)?
    .into_iter()
    .collect();
    let include_tenant_level = op.role >= OperatorRole::Admin;
    let entries = state.notifier.drain_dlq_for(&op.tenant_id, |e| {
        dlq_entry_in_workspace(
            e.workspace_id,
            e.agent_id.as_deref(),
            workspace_id,
            &workspace_agent_ids,
            include_tenant_level,
        )
    });
    let total = entries.len();
    Ok(Json(serde_json::json!({
        "dlq": entries,
        "total": total,
    })))
}

/// Body for `PATCH /alerts/:id`. `status` is the new lifecycle state;
/// `assigned_to` optionally claims the alert for an operator. Either
/// field may be absent — the handler treats absence as "leave alone".
#[derive(Debug, Deserialize)]
pub struct PatchAlertBody {
    pub status: Option<String>,
    pub assigned_to: Option<String>,
}

#[utoipa::path(
    patch,
    path = "/workspaces/{workspace_id}/projects/{project_id}/alerts/{id}",
    tag = "alerts",
    responses(
        (status = 200, description = "Alert updated"),
        (status = 400, description = "Invalid status or transition"),
        (status = 404, description = "Alert not found"),
    ),
)]
pub async fn patch_alert(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id, alert_id)): Path<(Uuid, Uuid, String)>,
    Json(body): Json<PatchAlertBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    assert_alert_in_scope(
        state.as_ref(),
        &op.tenant_id,
        &alert_id,
        workspace_id,
        project_id,
    )
    .await?;

    if let Some(s) = body.status.as_deref() {
        let target: AlertStatus = s
            .parse()
            .map_err(|e: String| ApiError(AgentumError::Config(e)))?;
        state
            .notifier
            .transition_status(&alert_id, target, &op.actor(), &op.tenant_id)
            .await?;
    }
    if let Some(actor) = body.assigned_to.as_deref() {
        let trimmed = actor.trim();
        let result = if trimmed.is_empty() {
            sqlx::query(
                "UPDATE alerts SET assigned_to = NULL \
                 WHERE alert_id = $1 AND tenant_id = $2",
            )
            .bind(&alert_id)
            .bind(&op.tenant_id)
            .execute(&state.pool)
            .await
            .map_err(AgentumError::Database)?
        } else {
            sqlx::query(
                "UPDATE alerts SET assigned_to = $1 \
                 WHERE alert_id = $2 AND tenant_id = $3",
            )
            .bind(trimmed)
            .bind(&alert_id)
            .bind(&op.tenant_id)
            .execute(&state.pool)
            .await
            .map_err(AgentumError::Database)?
        };
        if result.rows_affected() == 0 {
            return Err(ApiError(AgentumError::NotFound(format!(
                "alert not found: {alert_id}"
            ))));
        }
    }

    let _ = state.alerts_tx.send(());
    Ok(Json(
        serde_json::json!({"alert_id": alert_id, "updated": true}),
    ))
}

/// Body for `POST /alerts/bulk-transition`. List of alert IDs +
/// target status. Each row is validated individually so a bad ID in
/// the batch doesn't fail the whole call.
#[derive(Debug, Deserialize)]
pub struct BulkTransitionBody {
    pub alert_ids: Vec<String>,
    pub status: String,
}

#[utoipa::path(
    post,
    path = "/workspaces/{workspace_id}/alerts/bulk-transition",
    tag = "alerts",
    responses((status = 200, description = "Bulk transition complete")),
)]
pub async fn bulk_transition(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(workspace_id): Path<Uuid>,
    Json(body): Json<BulkTransitionBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let target: AlertStatus = body
        .status
        .parse()
        .map_err(|e: String| ApiError(AgentumError::Config(e)))?;
    if body.alert_ids.is_empty() {
        return Ok(Json(serde_json::json!({"updated": 0, "requested": 0})));
    }
    if body.alert_ids.len() > 500 {
        return Err(ApiError(AgentumError::Config(
            "alert_ids: max 500 per call".into(),
        )));
    }
    // Resolve each alert and drop any whose scope doesn't fall inside
    // the URL workspace (every project under the workspace is in scope
    // for the bulk op). Mismatched alerts are silently filtered rather
    // than 404-ing the whole batch; the response `updated` < `requested`
    // surfaces the gap.
    let mut filtered: Vec<String> = Vec::with_capacity(body.alert_ids.len());
    for aid in &body.alert_ids {
        let scope = state
            .alert_resolver
            .resolve(aid)
            .await
            .map_err(|e| ApiError(AgentumError::Database(e)))?;
        if let Some(s) = scope {
            if s.tenant_id == op.tenant_id && s.workspace_id == workspace_id {
                filtered.push(aid.clone());
            }
        }
    }
    if filtered.is_empty() {
        return Ok(Json(serde_json::json!({
            "updated": 0,
            "requested": body.alert_ids.len(),
        })));
    }
    let updated = state
        .notifier
        .bulk_transition_status(&filtered, target, &op.actor(), &op.tenant_id)
        .await?;
    let _ = state.alerts_tx.send(());
    Ok(Json(serde_json::json!({
        "updated": updated,
        "requested": body.alert_ids.len(),
    })))
}

/// Workspace-scoped SSE — tenant-wide broadcast channel filtered at
/// stream-out by the operator's scope snapshot (tenant + URL workspace).
/// The change-tick payload is empty (`data: changed`); subscribers
/// re-fetch from `GET /workspaces/{ws}/alerts` for the actual list.
///
/// True per-project channel partitioning is deferred. Today every tick
/// passes — a tick anywhere in the tenant triggers a re-fetch, and the
/// re-fetch is URL-scoped, so the user only ever sees workspace-scoped
/// rows.
pub async fn alerts_events(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(_workspace_id): Path<Uuid>,
) -> Result<
    axum::response::sse::Sse<
        impl futures::Stream<Item = Result<axum::response::sse::Event, std::convert::Infallible>>,
    >,
    crate::error::ApiError,
> {
    reject_scoped_key(&op)?;
    let rx = state.alerts_tx.subscribe();
    let stream = futures::stream::unfold(rx, |mut rx| async move {
        match rx.recv().await {
            Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => Some((
                Ok(axum::response::sse::Event::default().data("changed")),
                rx,
            )),
            Err(tokio::sync::broadcast::error::RecvError::Closed) => None,
        }
    });
    Ok(axum::response::sse::Sse::new(stream).keep_alive(axum::response::sse::KeepAlive::default()))
}

// ───── Router ───────────────────────────────────────────────────────────────

/// Build the alerts sub-router with two scope buckets — project and
/// workspace. Each route is gated by `require_action(Action::*)` as a
/// `route_layer` so the URL's `(workspace_id [, project_id])` capture
/// is what the middleware authorises against.
pub fn router(state: Arc<AppState>) -> axum::Router<Arc<AppState>> {
    use crate::middleware::scope_access::{require_action, Action};
    use axum::middleware as axum_middleware;
    use axum::routing::{get, patch, post};

    axum::Router::new()
        // ── Project plane ───────────────────────────────────────────────
        // GET    /workspaces/:ws/projects/:p/alerts        → ProjectAlertsView
        .route(
            "/workspaces/:workspace_id/projects/:project_id/alerts",
            get(list_alerts).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectAlertsView),
            )),
        )
        // POST   /workspaces/:ws/projects/:p/alerts        → ProjectAlertsAcknowledge
        .route(
            "/workspaces/:workspace_id/projects/:project_id/alerts",
            post(create_alert).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectAlertsAcknowledge),
            )),
        )
        // PATCH  /workspaces/:ws/projects/:p/alerts/:id    → ProjectAlertsAcknowledge
        .route(
            "/workspaces/:workspace_id/projects/:project_id/alerts/:id",
            patch(patch_alert).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectAlertsAcknowledge),
            )),
        )
        // POST   /workspaces/:ws/projects/:p/alerts/:id/ack → ProjectAlertsAcknowledge
        .route(
            "/workspaces/:workspace_id/projects/:project_id/alerts/:id/ack",
            post(ack_alert).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectAlertsAcknowledge),
            )),
        )
        // ── Workspace plane ────────────────────────────────────────────
        // GET    /workspaces/:ws/alerts                    → WorkspaceAlertsView
        .route(
            "/workspaces/:workspace_id/alerts",
            get(list_workspace_alerts).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::WorkspaceAlertsView),
            )),
        )
        // POST   /workspaces/:ws/alerts/bulk-transition    → WorkspaceAlertsBulkTransition
        .route(
            "/workspaces/:workspace_id/alerts/bulk-transition",
            post(bulk_transition).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::WorkspaceAlertsBulkTransition),
            )),
        )
        // GET    /workspaces/:ws/alerts/dlq                → WorkspaceAlertsBulkTransition
        .route(
            "/workspaces/:workspace_id/alerts/dlq",
            get(get_alerts_dlq).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::WorkspaceAlertsBulkTransition),
            )),
        )
        // GET    /workspaces/:ws/alerts/events (SSE)       → WorkspaceAlertsView
        .route(
            "/workspaces/:workspace_id/alerts/events",
            get(alerts_events).route_layer(axum_middleware::from_fn_with_state(
                state,
                require_action(Action::WorkspaceAlertsView),
            )),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    // EV-02.1 — `?workspace_id=X` must produce a `workspace_id = $N::uuid`
    // condition + matching bind. Replaces the legacy "reserved no-op"
    // semantics now that mig 137 added the column.
    #[test]
    fn workspace_id_emits_direct_column_filter() {
        let ws = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        let (conditions, binds, next_idx) = compose_scope_filter_clauses(Some(ws), None, 2);
        assert_eq!(conditions, vec!["workspace_id = $2::uuid".to_string()]);
        assert_eq!(binds, vec![ws.to_string()]);
        assert_eq!(
            next_idx, 3,
            "param_idx advances exactly once per bound clause"
        );
    }

    // EV-02.1 — `?device_id=X` must produce a `device_id = $N::uuid`
    // condition + matching bind. Legacy SDK-plane rows keep `device_id`
    // = NULL and are correctly excluded from a device-scoped read.
    #[test]
    fn device_id_emits_direct_column_filter() {
        let dev = Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap();
        let (conditions, binds, next_idx) = compose_scope_filter_clauses(None, Some(dev), 2);
        assert_eq!(conditions, vec!["device_id = $2::uuid".to_string()]);
        assert_eq!(binds, vec![dev.to_string()]);
        assert_eq!(next_idx, 3);
    }

    // EV-02.1 — combining workspace_id + device_id appends both
    // conditions in a deterministic order (workspace first, device
    // second) so the bind iterator threads cleanly into `query.bind()`.
    #[test]
    fn workspace_and_device_compose_in_stable_order() {
        let ws = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        let dev = Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap();
        let (conditions, binds, next_idx) = compose_scope_filter_clauses(Some(ws), Some(dev), 2);
        assert_eq!(
            conditions,
            vec![
                "workspace_id = $2::uuid".to_string(),
                "device_id = $3::uuid".to_string(),
            ],
            "workspace_id binds first so device_id positions deterministically"
        );
        assert_eq!(binds, vec![ws.to_string(), dev.to_string()]);
        assert_eq!(next_idx, 4);
    }

    // EV-02.1 — when neither narrowing param is provided, the helper
    // contributes zero conditions / zero binds. param_idx must NOT
    // advance — the caller's downstream filters keep their positional
    // indices stable.
    #[test]
    fn no_narrowing_keeps_param_idx_stable() {
        let (conditions, binds, next_idx) = compose_scope_filter_clauses(None, None, 5);
        assert!(conditions.is_empty());
        assert!(binds.is_empty());
        assert_eq!(next_idx, 5, "no clauses emitted → no parameter consumed");
    }

    // F-24 — the project-scope predicate must admit BOTH agent-scoped rows
    // (agent_id IN (...)) AND the NULL-agent custom-rule rows that carry
    // only `project_id`. With agents present, both arms appear OR'd.
    #[test]
    fn project_scope_predicate_unions_agent_and_project() {
        let placeholders = vec!["$2".to_string(), "$3".to_string()];
        let pred = compose_project_scope_predicate(&placeholders, 4);
        assert_eq!(pred, "(agent_id IN ($2,$3) OR project_id = $4::uuid)");
    }

    // F-24 — an orphan project (no attached agents) must NOT produce the
    // invalid `agent_id IN ()` form; the predicate collapses to the
    // project_id arm so NULL-agent rule alerts still surface.
    #[test]
    fn project_scope_predicate_collapses_when_no_agents() {
        let pred = compose_project_scope_predicate(&[], 2);
        assert_eq!(pred, "project_id = $2::uuid");
    }

    // EV-02.1 — AlertsQuery must accept ?device_id=<uuid>. Without this
    // round-trip the serde decoder silently drops the field and the
    // handler builds a WHERE clause that ignores the operator's scope.
    #[test]
    fn alerts_query_accepts_device_id() {
        let q: AlertsQuery = serde_json::from_value(serde_json::json!({
            "device_id": "22222222-2222-2222-2222-222222222222",
            "limit": 50,
        }))
        .expect("query round-trip");
        assert_eq!(
            q.device_id,
            Some(Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap())
        );
    }

    // Alert-webhook DLQ drain scope. The tenant boundary is enforced by the
    // notifier (`AlertWebhookDlq::drain_for`, tested in agentum-lifecycle);
    // this is the workspace boundary inside the caller's tenant.
    #[test]
    fn dlq_entry_scope_matches_workspace_alert_visibility() {
        let ws = Uuid::new_v4();
        let other_ws = Uuid::new_v4();
        let agents: HashSet<String> = ["agent-in-ws".to_string()].into_iter().collect();

        // Entry stamped with this workspace → in scope.
        assert!(dlq_entry_in_workspace(Some(ws), None, ws, &agents, false));
        // Entry stamped with another workspace → out, even if its agent is ours.
        assert!(!dlq_entry_in_workspace(
            Some(other_ws),
            Some("agent-in-ws"),
            ws,
            &agents,
            true
        ));
        // No workspace, agent bound to this workspace → in.
        assert!(dlq_entry_in_workspace(
            None,
            Some("agent-in-ws"),
            ws,
            &agents,
            false
        ));
        // No workspace, agent elsewhere → out.
        assert!(!dlq_entry_in_workspace(
            None,
            Some("agent-elsewhere"),
            ws,
            &agents,
            true
        ));
        // Tenant-level entry → only for a tenant admin.
        assert!(!dlq_entry_in_workspace(None, None, ws, &agents, false));
        assert!(dlq_entry_in_workspace(None, None, ws, &agents, true));
    }
}
