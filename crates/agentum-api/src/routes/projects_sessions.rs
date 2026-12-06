//! Project-scoped sessions read route.
//!
//! `GET /workspaces/:workspace_id/projects/:project_id/sessions`
//!
//! Reads `project.kind` ONCE from Postgres `projects` and dispatches.
//! Both planes today read the same Postgres `sessions` table filtered by
//! `project_id` — the v1 endpoint plane has no session writer of its own
//! yet, so all sessions for an endpoint-mode project still land in the
//! same authoritative row store. The dispatch tag in the envelope is
//! taken from `project.kind` so the frontend can render plane-specific
//! columns (e.g. `device_id` only on endpoint) without a second fetch.
//!
//! Cross-tenant + cross-workspace are 404 (not 403) so an operator
//! scanning IDs across tenants can't infer the target's kind.

use std::sync::Arc;

use axum::{
    extract::{Extension, Path, Query, State},
    Json,
};
use serde::Deserialize;
use uuid::Uuid;

use agentum_core::{models::project::ProjectKind, AgentumError};
// SESSION_KIND_ENDPOINT — canonical "endpoint" tag re-exported by
// `agentum_scylla`. Used as the dispatch tag asserted into
// the envelope when reading an endpoint-mode project so the wire shape
// stays byte-stable across plane refactors. Imported even when not
// directly read in this module so a downstream rename surfaces here.
use agentum_scylla::SESSION_KIND_ENDPOINT;

use crate::{
    error::ApiError,
    middleware::{reject_scoped_key, require_role, OperatorIdentity, OperatorRole},
    routes::projects_audit::fetch_project_kind_for_read,
    state::AppState,
};

/// LOG-R3 Fix A — project a session's governed customer/tier (from the
/// ClickHouse audit plane) into the two optional Sessions DTO fields, mapping
/// an absent lookup or an empty string to JSON `null`.
fn governed_session_fields(
    g: Option<&agentum_audit::SessionGovernedTier>,
) -> (serde_json::Value, serde_json::Value) {
    let pick = |s: Option<&str>| {
        s.filter(|v| !v.is_empty())
            .map_or(serde_json::Value::Null, |v| serde_json::json!(v))
    };
    (
        pick(g.map(|t| t.customer.as_str())),
        pick(g.map(|t| t.tier.as_str())),
    )
}

#[derive(Debug, Deserialize)]
pub struct ProjectSessionsQuery {
    pub agent_id: Option<String>,
    pub status: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// `GET /workspaces/:workspace_id/projects/:project_id/sessions`
pub async fn project_sessions(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path((workspace_id, project_id)): Path<(Uuid, Uuid)>,
    Query(q): Query<ProjectSessionsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    // Cross-tenant + cross-workspace + missing-project all collapse to
    // 404 — same kind-leak rationale as `projects_audit::project_audit_events`.
    let kind =
        match fetch_project_kind_for_read(&state.pool, project_id, workspace_id, &op.tenant_id)
            .await
            .map_err(ApiError)?
        {
            Some(k) => k,
            None => {
                return Err(ApiError(AgentumError::NotFound(format!(
                    "project {project_id}"
                ))));
            }
        };

    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let offset = q.offset.unwrap_or(0).max(0);
    let agent_filter = q.agent_id.as_deref();
    let status_filter = q.status.as_deref();
    let project_id_str = project_id.to_string();

    // Build WHERE — tenant_id + project_id are always bound, agent_id +
    // status are optional. Matches the shape in `routes/sessions.rs::list_sessions`
    // but drops the user_* filters which are tenant-wide concerns.
    let mut conds: Vec<String> = vec!["tenant_id = $1".to_string(), "project_id = $2".to_string()];
    let mut param_idx: usize = 3;
    if agent_filter.is_some() {
        conds.push(format!("agent_id = ${param_idx}"));
        param_idx += 1;
    }
    if status_filter.is_some() {
        const VALID_STATUSES: &[&str] = &["active", "ended"];
        if let Some(s) = status_filter {
            if !VALID_STATUSES.contains(&s) {
                return Err(ApiError(AgentumError::Config(format!(
                    "status must be one of: {}",
                    VALID_STATUSES.join(", ")
                ))));
            }
        }
        conds.push(format!("status = ${param_idx}"));
        param_idx += 1;
    }
    let where_clause = format!("WHERE {}", conds.join(" AND "));

    let tenant_id = op.tenant_id.clone();

    // Count.
    let count_sql = format!("SELECT COUNT(*) FROM sessions {where_clause}");
    let mut count_q = sqlx::query_scalar::<_, i64>(&count_sql);
    count_q = count_q.bind(&tenant_id).bind(&project_id_str);
    if let Some(v) = agent_filter {
        count_q = count_q.bind(v);
    }
    if let Some(v) = status_filter {
        count_q = count_q.bind(v);
    }
    let total: usize = count_q
        .fetch_one(&state.pool)
        .await
        .map_err(AgentumError::Database)? as usize;

    #[derive(sqlx::FromRow)]
    struct SessionRow {
        session_id: String,
        agent_id: String,
        jwt_jti: String,
        source_ip: String,
        started_at: String,
        ended_at: String,
        status: String,
        heartbeat_at: String,
        active_request_host: String,
        request_count: i64,
        gateway_latency_ms: i64,
        launcher_pid: i64,
        user_id: String,
        user_email: String,
        user_trust: String,
        workspace_id: String,
        project_id: String,
    }

    let list_sql = format!(
        "SELECT COALESCE(session_id,'') AS session_id, agent_id, jwt_jti, \
         COALESCE(source_ip,'') AS source_ip, started_at, \
         COALESCE(ended_at,'') AS ended_at, status, \
         COALESCE(heartbeat_at,'') AS heartbeat_at, \
         COALESCE(active_request_host,'') AS active_request_host, \
         COALESCE(request_count,0) AS request_count, \
         COALESCE(gateway_latency_ms,0) AS gateway_latency_ms, \
         COALESCE(launcher_pid,0) AS launcher_pid, \
         COALESCE(user_id,'') AS user_id, \
         COALESCE(user_email,'') AS user_email, \
         COALESCE(user_trust,'') AS user_trust, \
         COALESCE(workspace_id,'') AS workspace_id, \
         COALESCE(project_id,'') AS project_id \
         FROM sessions {where_clause} ORDER BY started_at DESC LIMIT ${param_idx} OFFSET ${}",
        param_idx + 1,
    );
    let mut list_q = sqlx::query_as::<_, SessionRow>(&list_sql);
    list_q = list_q.bind(&tenant_id).bind(&project_id_str);
    if let Some(v) = agent_filter {
        list_q = list_q.bind(v);
    }
    if let Some(v) = status_filter {
        list_q = list_q.bind(v);
    }
    list_q = list_q.bind(limit).bind(offset);
    let rows = list_q
        .fetch_all(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

    // LOG-R3 Fix A: the Postgres `sessions` row store carries no governed
    // customer/tier — those live in the ClickHouse audit plane. Run ONE
    // batched aggregation over the page's `session_id`s and attach the
    // governed `customer`/`tier` to each session DTO. Sessions with no
    // governed proxy turns simply come back absent (null customer/tier).
    // Degrades to an empty map on any non-ClickHouse backend.
    let session_ids: Vec<String> = rows
        .iter()
        .filter(|r| !r.session_id.is_empty())
        .map(|r| r.session_id.clone())
        .collect();
    let governed = state
        .audit_store
        .session_governed_tiers(&tenant_id, &session_ids, None)
        .await
        .map_err(ApiError)?;

    let items: Vec<serde_json::Value> = rows
        .iter()
        .map(|r| {
            let null_if_empty = |s: &str| {
                if s.is_empty() {
                    serde_json::Value::Null
                } else {
                    serde_json::json!(s)
                }
            };
            let (customer, tier) = governed_session_fields(governed.get(&r.session_id));
            serde_json::json!({
                "session_id": r.session_id,
                "agent_id": r.agent_id,
                "jwt_jti": r.jwt_jti,
                "source_ip": null_if_empty(&r.source_ip),
                "started_at": r.started_at,
                "ended_at": null_if_empty(&r.ended_at),
                "status": r.status,
                "heartbeat_at": null_if_empty(&r.heartbeat_at),
                "active_request_host": null_if_empty(&r.active_request_host),
                "request_count": r.request_count,
                "gateway_latency_ms": r.gateway_latency_ms,
                "launcher_pid": r.launcher_pid,
                "user_id": null_if_empty(&r.user_id),
                "user_email": null_if_empty(&r.user_email),
                "user_trust": null_if_empty(&r.user_trust),
                "workspace_id": null_if_empty(&r.workspace_id),
                "project_id": null_if_empty(&r.project_id),
                "customer": customer,
                "tier": tier,
            })
        })
        .collect();

    // Sanity assertion: for endpoint-mode projects the envelope `kind`
    // tag must serialise to the same string `SESSION_KIND_ENDPOINT` re-
    // exports. Guards against drift between the project-kind enum and
    // the Scylla session `kind` column tag.
    debug_assert!(
        kind != ProjectKind::Endpoint
            || serde_json::to_value(kind)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                == Some(SESSION_KIND_ENDPOINT.to_string()),
        "envelope kind tag drifted from agentum_scylla::SESSION_KIND_ENDPOINT"
    );

    Ok(Json(serde_json::json!({
        "project_id": project_id_str,
        "kind": kind,
        "sessions": items,
        "total": total,
        "limit": limit,
        "offset": offset,
    })))
}

/// Mount the project-scoped sessions-read route. Same gating
/// pattern as `projects_audit::router`: `Action::ProjectSessionsRead`
/// re-uses the per-project sessions grant.
pub fn router(state: Arc<AppState>) -> axum::Router<Arc<AppState>> {
    use crate::middleware::scope_access::{require_action, Action};
    use axum::middleware as axum_middleware;
    use axum::routing::get;
    axum::Router::new().route(
        "/workspaces/:workspace_id/projects/:project_id/sessions",
        get(project_sessions).route_layer(axum_middleware::from_fn_with_state(
            state,
            require_action(Action::ProjectSessionsRead),
        )),
    )
}

#[cfg(test)]
mod ws_mc_08_sessions_tests {
    //! Pure-logic tests for envelope shape + the kind tag's drift-guard
    //! invariant. DB-level dispatch is exercised in the dispatch tests
    //! under `tests/ws_mc_08_dispatch.rs`.

    use super::*;

    #[test]
    fn ws_mc_08_endpoint_kind_serialises_to_session_kind_constant() {
        // Guards the `debug_assert!` invariant above: the wire-form of
        // `ProjectKind::Endpoint` must equal `SESSION_KIND_ENDPOINT`.
        let kind = ProjectKind::Endpoint;
        let v = serde_json::to_value(kind).expect("serialises");
        assert_eq!(v.as_str(), Some(SESSION_KIND_ENDPOINT));
    }

    #[test]
    fn ws_mc_08_agent_kind_serialises_to_lowercase() {
        // Agent-mode tag round-trips lowercase, matching the `ProjectKind`
        // serde rename rule.
        let kind = ProjectKind::Agent;
        let v = serde_json::to_value(kind).expect("serialises");
        assert_eq!(v.as_str(), Some("agent"));
    }

    // ── LOG-R3 Fix A: governed customer/tier projection into the DTO ────────

    #[test]
    fn log_r3_governed_fields_present_when_lookup_hits() {
        let g = agentum_audit::SessionGovernedTier {
            customer: "acme.com".into(),
            tier: "enterprise".into(),
        };
        let (customer, tier) = governed_session_fields(Some(&g));
        assert_eq!(customer.as_str(), Some("acme.com"));
        assert_eq!(tier.as_str(), Some("enterprise"));
    }

    #[test]
    fn log_r3_governed_fields_null_when_lookup_misses() {
        // A session with no governed proxy turns → both fields null.
        let (customer, tier) = governed_session_fields(None);
        assert!(customer.is_null());
        assert!(tier.is_null());
    }

    #[test]
    fn log_r3_governed_fields_empty_strings_become_null() {
        // argMax can return '' for tier when only the customer was governed;
        // empty strings project to null, never the empty string.
        let g = agentum_audit::SessionGovernedTier {
            customer: "globex.com".into(),
            tier: String::new(),
        };
        let (customer, tier) = governed_session_fields(Some(&g));
        assert_eq!(customer.as_str(), Some("globex.com"));
        assert!(tier.is_null());
    }

    #[test]
    fn log_r3_session_dto_serialises_customer_and_tier_keys() {
        // The Sessions DTO object must carry the two additive keys so the
        // console can consume them.
        let (customer, tier) = governed_session_fields(Some(&agentum_audit::SessionGovernedTier {
            customer: "acme.com".into(),
            tier: "pro".into(),
        }));
        let dto = serde_json::json!({
            "session_id": "s-1",
            "customer": customer,
            "tier": tier,
        });
        assert!(dto.get("customer").is_some());
        assert!(dto.get("tier").is_some());
        assert_eq!(dto["customer"].as_str(), Some("acme.com"));
        assert_eq!(dto["tier"].as_str(), Some("pro"));
    }
}
