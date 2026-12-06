//! R12b (issue #4 / WS1+WS2+WS5) — the ONE events API behind the console's
//! event explorer, at three scopes:
//!
//! * `GET /workspaces/:ws/projects/:p/events` — `ProjectAuditRead`
//! * `GET /workspaces/:ws/events`             — `WorkspaceAuditRead`
//! * `GET /tenant/events`                     — `TenantAuditReadCrossWorkspace`
//!
//! Every plane (SDK, LLM proxy, endpoint) in one newest-first list. Filters
//! run on the SERVER and take several values each (comma-separated):
//! `plane`, `event_type`, `agent_id`, `device_id`, `outcome`, `severity`;
//! single-valued `session_id`, `user_email`, `risk_min`, `q` (free text),
//! `from` / `to` (RFC 3339), `include_simulated`. Paging is a stable keyset
//! cursor (`before=<next_cursor>`); live updates poll `after=<head_cursor>`
//! — ClickHouse-backed, so it works across API replicas (no in-process
//! broadcast). `facets=true` adds server-side counts per dimension. Agent and
//! device names are resolved; a failing count is an ERROR, never a silent
//! `total = 0`. The store logic is `agentum_audit::unified`.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::{
    extract::{Path, Query, RawQuery, State},
    middleware as axum_middleware,
    routing::get,
    Extension, Json, Router,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use uuid::Uuid;

use agentum_audit::unified::{Cursor, Plane, UnifiedPage, UnifiedQuery};
use agentum_core::AgentumError;

use crate::error::ApiError;
use crate::middleware::auth::OperatorIdentity;
use crate::middleware::scope_access::{require_action, Action};
use crate::state::AppState;

pub fn router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/workspaces/:workspace_id/projects/:project_id/events",
            get(project_events).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::ProjectAuditRead),
            )),
        )
        .route(
            "/workspaces/:workspace_id/events",
            get(workspace_events).route_layer(axum_middleware::from_fn_with_state(
                state.clone(),
                require_action(Action::WorkspaceAuditRead),
            )),
        )
        .route(
            "/tenant/events",
            get(tenant_events).route_layer(axum_middleware::from_fn_with_state(
                state,
                require_action(Action::TenantAuditReadCrossWorkspace),
            )),
        )
}

/// Wire query. Lists are comma-separated.
#[derive(Debug, Default, Deserialize)]
pub struct EventsParams {
    #[serde(default)]
    pub plane: Option<String>,
    #[serde(default)]
    pub event_type: Option<String>,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub device_id: Option<String>,
    /// Specific event ids (comma-separated) — deep links to one event.
    #[serde(default)]
    pub event_id: Option<String>,
    /// Fleet ids (comma-separated): narrows to the fleets' member devices.
    #[serde(default)]
    pub fleet_id: Option<String>,
    #[serde(default)]
    pub outcome: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub user_email: Option<String>,
    #[serde(default)]
    pub risk_min: Option<f32>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub from: Option<DateTime<Utc>>,
    #[serde(default)]
    pub to: Option<DateTime<Utc>>,
    #[serde(default)]
    pub before: Option<String>,
    #[serde(default)]
    pub after: Option<String>,
    #[serde(default)]
    pub limit: Option<u32>,
    #[serde(default)]
    pub include_simulated: bool,
    #[serde(default)]
    pub facets: bool,
}

fn list(v: &Option<String>) -> Vec<String> {
    v.as_deref()
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Turn wire params into a validated query (scope applied by the caller).
pub(crate) fn build_query(
    p: &EventsParams,
    tenant_id: &str,
    raw: Option<&str>,
) -> Result<UnifiedQuery, AgentumError> {
    let planes = list(&p.plane)
        .iter()
        .map(|s| {
            Plane::parse(s).ok_or_else(|| AgentumError::BadRequest(format!("unknown plane: {s}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let q = UnifiedQuery {
        tenant_id: tenant_id.to_string(),
        endpoint_tenant_uuid: crate::routes::endpoint_logs::coerce_uuid(tenant_id).to_string(),
        planes,
        event_types: list(&p.event_type),
        agent_ids: list(&p.agent_id),
        device_ids: list(&p.device_id),
        outcomes: list(&p.outcome),
        severities: list(&p.severity),
        event_ids: list(&p.event_id),
        session_id: p.session_id.clone().filter(|s| !s.is_empty()),
        user_email: p.user_email.clone().filter(|s| !s.is_empty()),
        risk_min: p.risk_min,
        q: p.q.clone().filter(|s| !s.trim().is_empty()),
        from: p.from,
        to: p.to,
        before: p.before.as_deref().map(Cursor::decode).transpose()?,
        after: p.after.as_deref().map(Cursor::decode).transpose()?,
        limit: p.limit.unwrap_or(100),
        include_simulated: p.include_simulated,
        facets: p.facets,
        // `dim[k]=v` pivots (same wire form as the legacy audit feed).
        dim: crate::routes::audit::parse_dim_filters(raw)
            .into_iter()
            .collect(),
        ..Default::default()
    };
    q.validate()?;
    Ok(q)
}

/// Resolve `fleet_id=` to the fleets' member devices (tenant-scoped) and
/// narrow `q.device_ids` to them (intersecting an explicit device filter).
/// Returns `false` when the narrowing leaves no device — the caller answers
/// with an empty page instead of querying. Fleets are a device concept, so
/// SDK / proxy rows (no device) drop out by design.
async fn apply_fleets(
    state: &AppState,
    p: &EventsParams,
    q: &mut UnifiedQuery,
) -> Result<bool, ApiError> {
    let fleets = list(&p.fleet_id);
    if fleets.is_empty() {
        return Ok(true);
    }
    if let Some(bad) = fleets.iter().find(|f| Uuid::parse_str(f).is_err()) {
        return Err(ApiError(AgentumError::BadRequest(format!(
            "invalid fleet_id: {bad}"
        ))));
    }
    let members: Vec<(String,)> = sqlx::query_as(
        "SELECT device_id FROM devices \
          WHERE tenant_id = $1 AND fleet_id::text = ANY(string_to_array($2, ','))",
    )
    .bind(&q.tenant_id)
    .bind(fleets.join(","))
    .fetch_all(&state.pool)
    .await
    .map_err(|e| {
        // Not best-effort: silently dropping the fleet filter would show
        // other fleets' events under this fleet's heading.
        tracing::error!(error = %e, "fleet member lookup failed");
        ApiError(AgentumError::Database(e))
    })?;
    let members: HashSet<String> = members.into_iter().map(|(d,)| d).collect();
    q.device_ids = if q.device_ids.is_empty() {
        let mut v: Vec<String> = members.into_iter().collect();
        v.sort();
        v
    } else {
        q.device_ids
            .iter()
            .filter(|d| members.contains(*d))
            .cloned()
            .collect()
    };
    if q.device_ids.is_empty() {
        return Ok(false);
    }
    // Member ids come from Postgres, not the caller, but keep the
    // interpolation guard uniform.
    q.validate().map_err(ApiError)?;
    Ok(true)
}

async fn run(state: &AppState, mut q: UnifiedQuery) -> Result<Json<UnifiedPage>, ApiError> {
    // Make events still in the in-process buffer visible to this read.
    state.recorder.flush().await;
    if q.after.is_some() {
        q.facets = false;
    }
    let mut page = state.unified_events.query_unified(&q).await.map_err(|e| {
        // Never a silent empty page: a store failure is a 5xx the console
        // shows as an error state.
        tracing::error!(error = %e, "unified events query failed");
        ApiError(e)
    })?;
    resolve_names(state, &q.tenant_id, &mut page).await;
    Ok(Json(page))
}

/// Agent, device, workspace and project names for the page rows and facet
/// buckets (one query each). Best-effort: a lookup failure leaves the ids in place.
async fn resolve_names(state: &AppState, tenant_id: &str, page: &mut UnifiedPage) {
    let mut agents: HashSet<String> = page
        .events
        .iter()
        .filter_map(|e| e.agent_id.clone())
        .collect();
    let mut devices: HashSet<String> = page
        .events
        .iter()
        .filter_map(|e| e.device_id.clone())
        .collect();
    if let Some(f) = &page.facets {
        agents.extend(f.agent.iter().map(|b| b.value.clone()));
        devices.extend(f.device.iter().map(|b| b.value.clone()));
    }
    let agent_names = lookup(
        state,
        "SELECT agent_id::text AS k, name AS v FROM agents \
          WHERE tenant_id = $1 AND agent_id::text = ANY(string_to_array($2, ','))",
        tenant_id,
        &agents,
    )
    .await;
    let device_names = lookup(
        state,
        "SELECT device_id AS k, machine_hostname AS v FROM devices \
          WHERE tenant_id = $1 AND device_id = ANY(string_to_array($2, ','))",
        tenant_id,
        &devices,
    )
    .await;
    let workspaces: HashSet<String> = page
        .events
        .iter()
        .filter_map(|e| e.workspace_id.clone())
        .collect();
    let projects: HashSet<String> = page
        .events
        .iter()
        .filter_map(|e| e.project_id.clone())
        .collect();
    let workspace_names = lookup(
        state,
        "SELECT workspace_id::text AS k, name AS v FROM workspaces \
          WHERE tenant_id = $1 AND workspace_id::text = ANY(string_to_array($2, ','))",
        tenant_id,
        &workspaces,
    )
    .await;
    let project_names = lookup(
        state,
        "SELECT project_id::text AS k, name AS v FROM projects \
          WHERE tenant_id = $1 AND project_id::text = ANY(string_to_array($2, ','))",
        tenant_id,
        &projects,
    )
    .await;
    for e in &mut page.events {
        e.workspace_name = e
            .workspace_id
            .as_ref()
            .and_then(|w| workspace_names.get(w).cloned());
        e.project_name = e
            .project_id
            .as_ref()
            .and_then(|p| project_names.get(p).cloned());
        e.agent_name = e
            .agent_id
            .as_ref()
            .and_then(|a| agent_names.get(a).cloned());
        e.device_name = e
            .device_id
            .as_ref()
            .and_then(|d| device_names.get(d).cloned());
    }
    if let Some(f) = page.facets.as_mut() {
        for b in &mut f.agent {
            b.label = agent_names.get(&b.value).cloned();
        }
        for b in &mut f.device {
            b.label = device_names.get(&b.value).cloned();
        }
    }
}

async fn lookup(
    state: &AppState,
    sql: &str,
    tenant_id: &str,
    ids: &HashSet<String>,
) -> HashMap<String, String> {
    let ids: Vec<&String> = ids.iter().filter(|i| Uuid::parse_str(i).is_ok()).collect();
    if ids.is_empty() {
        return HashMap::new();
    }
    let joined = ids.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(",");
    match sqlx::query_as::<_, (String, String)>(sql)
        .bind(tenant_id)
        .bind(joined)
        .fetch_all(&state.pool)
        .await
    {
        Ok(rows) => rows.into_iter().collect(),
        Err(e) => {
            tracing::warn!(error = %e, "event name lookup failed (ids shown instead)");
            HashMap::new()
        }
    }
}

async fn project_events(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
    Query(p): Query<EventsParams>,
    RawQuery(raw): RawQuery,
) -> Result<Json<UnifiedPage>, ApiError> {
    // Agent-scoped API keys cannot read scope-wide feeds (parity with the
    // legacy audit handlers).
    crate::middleware::reject_scoped_key(&op)?;
    let mut q = build_query(&p, &op.tenant_id, raw.as_deref()).map_err(ApiError)?;
    q.workspace_id = Some(workspace_id.to_string());
    q.project_ids = Some(vec![project_id.to_string()]);
    if !apply_fleets(&state, &p, &mut q).await? {
        return Ok(Json(UnifiedPage::default()));
    }
    run(&state, q).await
}

async fn workspace_events(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(workspace_id): Path<Uuid>,
    Query(p): Query<EventsParams>,
    RawQuery(raw): RawQuery,
) -> Result<Json<UnifiedPage>, ApiError> {
    // Agent-scoped API keys cannot read scope-wide feeds (parity with the
    // legacy audit handlers).
    crate::middleware::reject_scoped_key(&op)?;
    let mut q = build_query(&p, &op.tenant_id, raw.as_deref()).map_err(ApiError)?;
    q.workspace_id = Some(workspace_id.to_string());
    if !apply_fleets(&state, &p, &mut q).await? {
        return Ok(Json(UnifiedPage::default()));
    }
    run(&state, q).await
}

async fn tenant_events(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(p): Query<EventsParams>,
    RawQuery(raw): RawQuery,
) -> Result<Json<UnifiedPage>, ApiError> {
    // Agent-scoped API keys cannot read scope-wide feeds (parity with the
    // legacy audit handlers).
    crate::middleware::reject_scoped_key(&op)?;
    let mut q = build_query(&p, &op.tenant_id, raw.as_deref()).map_err(ApiError)?;
    if !apply_fleets(&state, &p, &mut q).await? {
        return Ok(Json(UnifiedPage::default()));
    }
    run(&state, q).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn params_become_a_validated_query() {
        let p = EventsParams {
            plane: Some("sdk, endpoint".into()),
            event_type: Some("tool_use_denied,decision_emitted".into()),
            outcome: Some("denied".into()),
            before: Some("1700000000000000_abc".into()),
            limit: Some(9999),
            ..Default::default()
        };
        let q = build_query(&p, "00000000-0000-0000-0000-000000000001", None).unwrap();
        assert_eq!(q.planes, vec![Plane::Sdk, Plane::Endpoint]);
        assert_eq!(q.event_types.len(), 2);
        assert_eq!(q.effective_limit(), agentum_audit::unified::MAX_LIMIT);
        assert_eq!(q.before.unwrap().ts_us, 1_700_000_000_000_000);
    }

    #[test]
    fn dimension_pivots_are_parsed_from_the_raw_query() {
        let q = build_query(
            &EventsParams::default(),
            "00000000-0000-0000-0000-000000000001",
            Some("dim%5Bcustomer%5D=acme&limit=5"),
        )
        .unwrap();
        assert_eq!(q.dim.get("customer").map(String::as_str), Some("acme"));
    }

    #[test]
    fn bad_params_are_400s() {
        for p in [
            EventsParams {
                plane: Some("cloud".into()),
                ..Default::default()
            },
            EventsParams {
                agent_id: Some("x'".into()),
                ..Default::default()
            },
            EventsParams {
                before: Some("nope".into()),
                ..Default::default()
            },
        ] {
            assert!(matches!(
                build_query(&p, "00000000-0000-0000-0000-000000000001", None),
                Err(AgentumError::BadRequest(_))
            ));
        }
    }
}
