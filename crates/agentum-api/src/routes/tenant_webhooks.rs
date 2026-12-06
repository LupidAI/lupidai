//! Per-tenant generic event webhook CRUD.
//!
//! Back-end for `frontend/app/(dashboard)/settings/webhooks`. The dashboard
//! calls this module via the `api.tenantWebhooks.*` methods. Internals live
//! in `crate::tenant_webhooks` (dispatcher + row types + SQL readers).
//!
//! # Endpoints
//!
//! | Method | Path                               | Role  | Purpose |
//! |--------|------------------------------------|-------|---------|
//! | GET    | `/admin/webhooks`                  | Admin | List tenant's webhooks |
//! | POST   | `/admin/webhooks`                  | Admin | Create a new webhook rule |
//! | PUT    | `/admin/webhooks/:id`              | Admin | Patch an existing rule |
//! | DELETE | `/admin/webhooks/:id`              | Admin | Hard-delete a rule |
//! | POST   | `/admin/webhooks/:id/test`         | Admin | Fire a synthetic delivery |
//!
//! All routes operate on the caller's own tenant (from `OperatorIdentity`).
//! There is no `/admin/webhooks?tenant_id=` query parameter — per-tenant
//! management is expressed through the authenticated tenant_id so an Admin
//! cannot accidentally touch another tenant's rules.
//!
//! # URL validation
//!
//! The same SSRF guard as `tenant_settings::validate_webhook_url` is reused
//! (http(s) only, block 169.254.169.254 + metadata.google.internal; block
//! loopback outside of `cfg(test)`).

use std::sync::Arc;

use axum::{
    extract::{Extension, Path, State},
    http::StatusCode,
    Json,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sqlx::Row as _;
use uuid::Uuid;

use crate::{
    error::ApiError,
    middleware::{
        reject_read_only_for_mutation, reject_scoped_key, require_role, OperatorIdentity,
        OperatorRole,
    },
    state::AppState,
    tenant_webhooks::{
        fetch_all_webhooks, fetch_webhook_by_id, validate_event_types, TenantWebhook,
        TenantWebhookPayload,
    },
};
use agentum_core::AgentumError;

/// See `tenant_settings::MAX_URL_LEN`. Kept in sync by convention.
const MAX_URL_LEN: usize = 2048;
const MAX_SECRET_LEN: usize = 256;

// ─── DTO types ───────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct CreateWebhookRequest {
    pub url: String,
    #[serde(default)]
    pub secret: Option<String>,
    /// snake_case [`AuditEventType`] names. Empty or missing = no-op rule.
    pub event_types: Vec<String>,
    /// Defaults to `true` when omitted so a freshly-created webhook fires.
    #[serde(default = "default_active")]
    pub active: bool,
}

fn default_active() -> bool {
    true
}

#[derive(Debug, Deserialize)]
pub struct UpdateWebhookRequest {
    /// Absent = keep, `Some` = replace.
    #[serde(default)]
    pub url: Option<String>,
    /// Present-but-null clears the secret; absent keeps current; present-set
    /// rotates to the new value. Matches the double-Option semantics used in
    /// `UpsertTenantSettingsRequest`.
    #[serde(
        default,
        deserialize_with = "crate::routes::tenant_webhooks::de_double_opt_string"
    )]
    pub secret: Option<Option<String>>,
    #[serde(default)]
    pub event_types: Option<Vec<String>>,
    #[serde(default)]
    pub active: Option<bool>,
}

/// Helper — present `null` ⇒ `Some(None)` (clear); present value ⇒
/// `Some(Some(v))` (set); absent ⇒ `None` (keep).
pub fn de_double_opt_string<'de, D>(d: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(d).map(Some)
}

#[derive(Debug, Serialize)]
pub struct WebhookRecord {
    pub webhook_id: String,
    pub tenant_id: String,
    pub url: String,
    pub event_types: Vec<String>,
    pub active: bool,
    /// `true` when a signing secret is configured. The secret itself is never
    /// returned.
    pub has_secret: bool,
    pub created_by: String,
    pub created_at: String,
    pub updated_at: String,
}

impl From<&TenantWebhook> for WebhookRecord {
    fn from(w: &TenantWebhook) -> Self {
        Self {
            webhook_id: w.webhook_id.clone(),
            tenant_id: w.tenant_id.clone(),
            url: w.url.clone(),
            event_types: w.event_types.clone(),
            active: w.active,
            has_secret: w.secret.as_deref().is_some_and(|s| !s.is_empty()),
            created_by: w.created_by.clone(),
            created_at: w.created_at.clone(),
            updated_at: w.updated_at.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct WebhookTestResponse {
    pub dispatched: bool,
    pub url: String,
    pub signed: bool,
}

// ─── Validation helpers ──────────────────────────────────────────────────────

fn validate_url(url: &str) -> Result<(), ApiError> {
    if url.len() > MAX_URL_LEN {
        return Err(ApiError(AgentumError::Config(format!(
            "url exceeds maximum length of {MAX_URL_LEN} chars"
        ))));
    }
    let lower = url.to_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return Err(ApiError(AgentumError::Config(
            "url must use http:// or https:// scheme".into(),
        )));
    }
    let mut banned_hosts: Vec<&str> = vec!["://169.254.169.254", "://metadata.google.internal"];
    if !cfg!(test) {
        banned_hosts.extend_from_slice(&["://localhost", "://127.0.0.1", "://0.0.0.0", "://[::1]"]);
    }
    for banned in banned_hosts {
        if lower.contains(banned) {
            return Err(ApiError(AgentumError::Config(format!(
                "url host is not allowed ({banned} blocked to prevent SSRF)"
            ))));
        }
    }
    Ok(())
}

fn validate_secret(secret: Option<&str>) -> Result<(), ApiError> {
    if let Some(s) = secret {
        if s.len() > MAX_SECRET_LEN {
            return Err(ApiError(AgentumError::Config(format!(
                "secret exceeds maximum length of {MAX_SECRET_LEN} chars"
            ))));
        }
    }
    Ok(())
}

fn validate_events(events: &[String]) -> Result<(), ApiError> {
    if events.is_empty() {
        return Err(ApiError(AgentumError::Config(
            "event_types must be non-empty — a webhook with no event_types would never fire".into(),
        )));
    }
    validate_event_types(events).map_err(|e| ApiError(AgentumError::Config(e)))
}

// ─── Handlers ────────────────────────────────────────────────────────────────

pub async fn list_webhooks(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Json<Vec<WebhookRecord>>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    reject_scoped_key(&op)?;
    let rows = fetch_all_webhooks(&state.pool, &op.tenant_id)
        .await
        .map_err(AgentumError::Database)?;
    Ok(Json(rows.iter().map(WebhookRecord::from).collect()))
}

pub async fn create_webhook(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(req): Json<CreateWebhookRequest>,
) -> Result<(StatusCode, Json<WebhookRecord>), ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    reject_scoped_key(&op)?;
    reject_read_only_for_mutation(&op)?;
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantSettingsWrite,
        OperatorRole::Admin,
    )
    .await
    .map_err(ApiError)?;

    validate_url(&req.url)?;
    validate_secret(req.secret.as_deref())?;
    validate_events(&req.event_types)?;

    let webhook_id = Uuid::new_v4().to_string();
    let active_int: i32 = if req.active { 1 } else { 0 };
    let events_json = serde_json::to_string(&req.event_types).unwrap_or_else(|_| "[]".into());
    let secret_val = req.secret.as_deref().unwrap_or("");

    // Omit created_at / updated_at so the column DEFAULT fires: test DDL uses
    // `CURRENT_TIMESTAMP`, production uses `now()`. Binding an RFC-3339 string
    // would work under SQLite (TEXT column in tests) but fails on Postgres
    // where the column is TIMESTAMPTZ (PG error 42804: "column is of type
    // timestamp with time zone but expression is of type text"). The test
    // suite missed it because the test DDL is permissive TEXT-everywhere.
    sqlx::query(
        "INSERT INTO tenant_webhooks \
         (webhook_id, tenant_id, url, secret, event_types, active, created_by) \
         VALUES ($1, $2, $3, NULLIF($4, ''), $5, $6, $7)",
    )
    .bind(&webhook_id)
    .bind(&op.tenant_id)
    .bind(&req.url)
    .bind(secret_val)
    .bind(&events_json)
    .bind(active_int)
    .bind(&op.email)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let rec = fetch_webhook_by_id(&state.pool, &webhook_id, &op.tenant_id)
        .await
        .map_err(AgentumError::Database)?
        .ok_or_else(|| ApiError(AgentumError::Http("webhook not found after insert".into())))?;

    Ok((StatusCode::CREATED, Json(WebhookRecord::from(&rec))))
}

pub async fn update_webhook(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(webhook_id): Path<String>,
    Json(req): Json<UpdateWebhookRequest>,
) -> Result<Json<WebhookRecord>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    reject_scoped_key(&op)?;
    reject_read_only_for_mutation(&op)?;
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantSettingsWrite,
        OperatorRole::Admin,
    )
    .await
    .map_err(ApiError)?;

    // Pre-load so we can 404 before doing any writes and so we can validate
    // only the fields the caller touched.
    let current = fetch_webhook_by_id(&state.pool, &webhook_id, &op.tenant_id)
        .await
        .map_err(AgentumError::Database)?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "webhook not found: {webhook_id}"
            )))
        })?;

    if let Some(ref url) = req.url {
        validate_url(url)?;
    }
    if let Some(Some(ref s)) = req.secret {
        validate_secret(Some(s.as_str()))?;
    }
    if let Some(ref e) = req.event_types {
        validate_events(e)?;
    }

    // Resolve new values (double-Option semantics for secret).
    let new_url = req.url.unwrap_or(current.url.clone());
    let new_secret: Option<String> = match req.secret {
        Some(None) => None,
        Some(Some(s)) => Some(s),
        None => current.secret.clone(),
    };
    let new_events = req
        .event_types
        .unwrap_or_else(|| current.event_types.clone());
    let new_events_json = serde_json::to_string(&new_events).unwrap_or_else(|_| "[]".into());
    let new_active = req.active.unwrap_or(current.active);
    let active_int: i32 = if new_active { 1 } else { 0 };
    let secret_val = new_secret.clone().unwrap_or_default();

    // `updated_at = CURRENT_TIMESTAMP` rather than binding a string — same PG
    // TIMESTAMPTZ vs TEXT reason as the INSERT site above.
    sqlx::query(
        "UPDATE tenant_webhooks \
         SET url = $1, secret = NULLIF($2, ''), event_types = $3, active = $4, updated_at = CURRENT_TIMESTAMP \
         WHERE webhook_id = $5 AND tenant_id = $6",
    )
    .bind(&new_url)
    .bind(&secret_val)
    .bind(&new_events_json)
    .bind(active_int)
    .bind(&webhook_id)
    .bind(&op.tenant_id)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let rec = fetch_webhook_by_id(&state.pool, &webhook_id, &op.tenant_id)
        .await
        .map_err(AgentumError::Database)?
        .ok_or_else(|| ApiError(AgentumError::Http("webhook not found after update".into())))?;
    Ok(Json(WebhookRecord::from(&rec)))
}

pub async fn delete_webhook(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(webhook_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    reject_scoped_key(&op)?;
    reject_read_only_for_mutation(&op)?;
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantSettingsWrite,
        OperatorRole::Admin,
    )
    .await
    .map_err(ApiError)?;
    let result =
        sqlx::query("DELETE FROM tenant_webhooks WHERE webhook_id = $1 AND tenant_id = $2")
            .bind(&webhook_id)
            .bind(&op.tenant_id)
            .execute(&state.pool)
            .await
            .map_err(AgentumError::Database)?;

    if result.rows_affected() == 0 {
        return Err(ApiError(AgentumError::NotFound(format!(
            "webhook not found: {webhook_id}"
        ))));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /admin/webhooks/:id/test` — fire a synthetic delivery. Payload's
/// `event_type` is the first of the webhook's configured event_types (or
/// `"policy_updated"` if the list is somehow empty). The dispatcher ignores
/// the rule's event_types filter for test-fire so admins can sanity-check
/// the receiver without temporarily editing the rule.
pub async fn test_webhook(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(webhook_id): Path<String>,
) -> Result<Json<WebhookTestResponse>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    reject_scoped_key(&op)?;
    reject_read_only_for_mutation(&op)?;
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantSettingsWrite,
        OperatorRole::Admin,
    )
    .await
    .map_err(ApiError)?;
    let w = fetch_webhook_by_id(&state.pool, &webhook_id, &op.tenant_id)
        .await
        .map_err(AgentumError::Database)?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "webhook not found: {webhook_id}"
            )))
        })?;

    let event_name = w
        .event_types
        .first()
        .cloned()
        .unwrap_or_else(|| "policy_updated".to_string());

    let url = w.url.clone();
    let signed = w.secret.is_some();

    let payload = TenantWebhookPayload {
        event_type: event_name,
        tenant_id: w.tenant_id.clone(),
        agent_id: String::new(),
        actor: format!("{}:{}", op.role.as_str(), op.email),
        resource: format!("webhook://{}", w.url),
        outcome: "test".into(),
        user_email: Some(op.email.clone()),
        resource_id: Some(w.webhook_id.clone()),
        detail: serde_json::json!({
            "note": "test_webhook: synthetic delivery from dashboard",
        }),
        ts: Utc::now().to_rfc3339(),
    };
    state.tenant_webhooks.fire_test(w, payload);

    Ok(Json(WebhookTestResponse {
        dispatched: true,
        url,
        signed,
    }))
}

/// `GET /admin/webhooks/dlq` — per-tenant DLQ snapshot.
pub async fn list_webhook_dlq(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    reject_scoped_key(&op)?;
    let entries = state.tenant_webhooks.dlq_snapshot(&op.tenant_id);
    Ok(Json(serde_json::json!({
        "tenant_id": op.tenant_id,
        "count": entries.len(),
        "entries": entries,
    })))
}

/// `DELETE /admin/webhooks/dlq` — drain the DLQ.
pub async fn clear_webhook_dlq(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Admin)?;
    reject_scoped_key(&op)?;
    reject_read_only_for_mutation(&op)?;
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantSettingsWrite,
        OperatorRole::Admin,
    )
    .await
    .map_err(ApiError)?;
    let drained = state.tenant_webhooks.drain_dlq(&op.tenant_id);
    Ok(Json(serde_json::json!({
        "tenant_id": op.tenant_id,
        "drained": drained.len(),
        "entries": drained,
    })))
}

// Touch unused imports so rustc doesn't warn about our helper module path.
#[allow(dead_code)]
fn _touch_row_import(r: &sqlx::any::AnyRow) -> Option<String> {
    r.try_get::<String, _>("webhook_id").ok()
}

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::{get, post, put};
    axum::Router::new()
        .route("/admin/webhooks", get(list_webhooks).post(create_webhook))
        .route(
            "/admin/webhooks/dlq",
            get(list_webhook_dlq).delete(clear_webhook_dlq),
        )
        .route(
            "/admin/webhooks/:webhook_id",
            put(update_webhook).delete(delete_webhook),
        )
        .route("/admin/webhooks/:webhook_id/test", post(test_webhook))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_validation_rejects_non_http() {
        assert!(validate_url("ftp://example.com").is_err());
        assert!(validate_url("javascript:alert(1)").is_err());
        assert!(validate_url("https://example.com").is_ok());
    }

    #[test]
    fn url_validation_blocks_cloud_metadata() {
        assert!(validate_url("http://169.254.169.254/latest").is_err());
        assert!(validate_url("http://metadata.google.internal/").is_err());
    }

    #[test]
    fn event_validation_requires_non_empty_and_valid_types() {
        assert!(validate_events(&[]).is_err());
        assert!(validate_events(&["nope".into()]).is_err());
        assert!(validate_events(&["policy_updated".into()]).is_ok());
    }
}
