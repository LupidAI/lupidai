//! Per-tenant audit key rotation.
//!
//! The audit pipeline masks sensitive fields using a per-tenant HMAC salt
//! (and, once they are turned on, a per-tenant DEK for
//! reversible encrypt / tokenize modes). This route lets a SuperAdmin
//! rotate both.
//!
//! # Endpoint
//! `POST /admin/tenant-audit-keys/:tenant_id/rotate`
//!
//! On success:
//! * generates a fresh 32-byte salt + 32-byte DEK,
//! * bumps `dek_version` by 1, stamps `rotated_at = now()`,
//! * invalidates the in-process cache so the next audit event picks up the
//!   new values immediately,
//! * emits `tenant_audit_keys_rotated` audit.
//!
//! Historical audit rows keep the HMAC values they were stored with —
//! rotation produces new HMACs for *new* events only. Operators who need
//! to correlate across the boundary must do so using the previous salt
//! (tracked by `dek_version` on a future audit row).
//!
//! # Access
//! SuperAdmin only. Rationale matches tenant_idp.rs: a tenant-A admin must
//! not be able to cycle tenant-B's keys as a correlation-breaking or
//! DoS-shaped lever.

use std::sync::Arc;

use axum::{
    extract::{Extension, Path, State},
    Json,
};
use chrono::Utc;
use serde_json::json;

use crate::{
    error::ApiError,
    middleware::{require_super_admin, OperatorIdentity},
    state::AppState,
};
use agentum_core::AgentumError;

/// `POST /admin/tenant-audit-keys/:tenant_id/rotate` — regenerate the
/// HMAC salt + DEK for a tenant.
pub async fn rotate_tenant_audit_keys(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_super_admin(&op)?;

    let tenant_id = tenant_id.trim().to_string();
    if tenant_id.is_empty() {
        return Err(ApiError(AgentumError::Config("tenant_id required".into())));
    }

    // Tenant must exist — returns 404 otherwise. Matches admin_keys.rs
    // existence-hiding precedent.
    let count: i64 =
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM tenants WHERE tenant_id = $1")
            .bind(&tenant_id)
            .fetch_one(&state.pool)
            .await
            .map_err(AgentumError::Database)?;
    if count == 0 {
        return Err(ApiError(AgentumError::NotFound(format!(
            "tenant not found: {tenant_id}"
        ))));
    }

    let provider = state.tenant_audit_keys.clone();
    let keys = provider.rotate(&tenant_id).await.map_err(ApiError)?;

    let rotated_at = Utc::now().to_rfc3339();

    state
        .recorder
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::TenantAuditKeysRotated,
            ts: Utc::now(),
            tenant_id: tenant_id.clone(),
            agent_id: String::new(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "rotate_tenant_audit_keys".to_string(),
            resource: format!("tenant_audit_keys://{tenant_id}"),
            outcome: "success".to_string(),
            rule_id: None,
            risk_score: 0.2,
            detail: json!({
                "tenant_id": tenant_id,
                "new_dek_version": keys.dek_version,
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(tenant_id.clone()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    Ok(Json(json!({
        "tenant_id": tenant_id,
        "dek_version": keys.dek_version,
        "rotated_at": rotated_at,
    })))
}

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::post;
    axum::Router::new().route(
        "/admin/tenant-audit-keys/:tenant_id/rotate",
        post(rotate_tenant_audit_keys),
    )
}
