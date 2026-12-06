//! Tiered retention routes.
//!
//! Surfaces the [`agentum_audit::RetentionEngine`] over HTTP so operators
//! and SDKs can observe tier sizes, trigger a manual transition, and
//! query the cold tier without SSH access to the filesystem.
//!
//! # Endpoints
//! * `GET  /retention/status?tenant_id=...` —
//!   Admin-own-tenant / SuperAdmin-any. Returns current tier sizes,
//!   effective retention window, and next scheduled run time.
//! * `POST /retention/run-now?tenant_id=...` —
//!   Admin (own tenant) / SuperAdmin. Synchronously performs a tick
//!   for the target tenant and returns the outcome.
//! * `GET  /audit/cold?tenant_id=...&from=...&to=...&limit=...` —
//!   Viewer (own tenant) / SuperAdmin. Decompresses cold files within
//!   the window and returns matching events.

use std::sync::Arc;

use axum::{
    extract::{Extension, Query, State},
    Json,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::{
    error::ApiError,
    middleware::{require_role, OperatorIdentity, OperatorRole},
    state::AppState,
};
use agentum_core::AgentumError;

#[derive(Debug, Deserialize)]
pub struct TenantQuery {
    pub tenant_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ColdQuery {
    pub tenant_id: Option<String>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    #[serde(default = "default_cold_limit")]
    pub limit: u64,
}

fn default_cold_limit() -> u64 {
    500
}

/// Resolve the target tenant for an Admin/Viewer call.
/// Platform operators (SuperAdmin/Support/Auditor) may target any tenant via
/// the `tenant_id` query param (RBAC-03b read widen); everyone else targets
/// their own tenant (query param rejected). The retention *run-now* write is
/// independently gated by `require_role(Admin)`, which Support/Auditor fail.
fn resolve_target_tenant(
    op: &OperatorIdentity,
    requested: Option<&str>,
) -> Result<String, ApiError> {
    let requested = requested
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(tid) = requested {
        if op.can_read_all_tenants() || tid == op.tenant_id {
            return Ok(tid);
        }
        return Err(ApiError(AgentumError::PermissionDenied(
            "cross-tenant retention access requires a platform role".into(),
        )));
    }
    Ok(op.tenant_id.clone())
}

/// `GET /retention/status` — snapshot the hot + cold tier sizes for a tenant.
pub async fn get_retention_status(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<TenantQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    let tenant = resolve_target_tenant(&op, q.tenant_id.as_deref())?;
    let status = state
        .retention
        .status_for(&tenant)
        .await
        .map_err(ApiError)?;
    Ok(Json(
        serde_json::to_value(&status).map_err(AgentumError::Serialization)?,
    ))
}

/// `POST /retention/run-now` — synchronous tick for a single tenant.
pub async fn run_retention_now(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<TenantQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    let tenant = resolve_target_tenant(&op, q.tenant_id.as_deref())?;
    let outcome = state
        .retention
        .run_for_tenant(&tenant)
        .await
        .map_err(ApiError)?;
    Ok(Json(
        serde_json::to_value(&outcome).map_err(AgentumError::Serialization)?,
    ))
}

/// `GET /audit/cold` — decompress cold files matching the window.
pub async fn scan_audit_cold(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<ColdQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    let tenant = resolve_target_tenant(&op, q.tenant_id.as_deref())?;
    let now = Utc::now();
    let to = q.to.unwrap_or(now);
    let from = q.from.unwrap_or(to - chrono::Duration::days(365));
    if from > to {
        return Err(ApiError(AgentumError::Config("from must be <= to".into())));
    }
    let limit = q.limit.min(10_000);
    let events = state
        .retention
        .scan_cold(&tenant, from, to, limit)
        .await
        .map_err(ApiError)?;

    // Shape matches `GET /audit` for parity.
    let items: Vec<serde_json::Value> = events
        .iter()
        .map(|e| {
            serde_json::json!({
                "event_id": e.event_id,
                "event_type": e.event_type.to_string(),
                "ts": e.ts.to_rfc3339(),
                "tenant_id": e.tenant_id,
                "agent_id": e.agent_id,
                "session_id": e.session_id,
                "actor": e.actor,
                "tool": e.tool,
                "resource": e.resource,
                "outcome": e.outcome,
                "rule_id": e.rule_id,
                "risk_score": e.risk_score,
                "detail": e.detail,
                "user_email": e.user_email,
                "user_id": e.user_id,
                "user_trust": e.user_trust,
                "resource_id": e.resource_id,
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "events": items,
        "tenant_id": tenant,
        "from": from.to_rfc3339(),
        "to": to.to_rfc3339(),
        "limit": limit,
        "count": items.len(),
    })))
}

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::{get, post};
    // `/audit/cold` moved to `routes::tenant_audit::router()` under the
    // shared `TenantAuditReadCrossWorkspace` gate. `scan_audit_cold` stays
    // here (still `pub`) so the tenant_audit router can mount it.
    axum::Router::new()
        .route("/retention/status", get(get_retention_status))
        .route("/retention/run-now", post(run_retention_now))
}
