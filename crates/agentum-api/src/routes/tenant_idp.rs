//! Tenant IdP configuration CRUD (SuperAdmin only).
//!
//! # Overview
//! SuperAdmins register each tenant's OIDC/IdP parameters via this route.
//! The session route (`routes/sessions.rs::load_tenant_idp_config`) reads
//! the row when an SDK caller mints a session with a user token
//! (verified mode).
//!
//! Absence of a row simply disables verified mode for that tenant —
//! trusted mode still works. The `DELETE` below is therefore a soft
//! "turn off verified mode for tenant X" operation.
//!
//! # Access
//! All endpoints require SuperAdmin. Rationale (same as admin_keys.rs):
//! an Admin in tenant A should not be able to rewrite tenant B's IdP
//! pointer to an IdP they control.
//!
//! # Endpoints
//! - `POST   /admin/tenant-idp`                         — upsert (create or replace).
//! - `GET    /admin/tenant-idp`                         — list all rows.
//! - `PUT    /admin/tenant-idp/:tenant_id`              — update an existing row.
//! - `DELETE /admin/tenant-idp/:tenant_id`              — delete a row.
//! - `POST   /admin/tenant-idp/:tenant_id/refresh-jwks` — force-evict the
//!   cached JWKS for the tenant's IdP so the next verified-mode session fetches
//!   fresh keys.

use std::sync::Arc;

use axum::{
    extract::{Extension, Path, State},
    http::StatusCode,
    Json,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::{
    error::ApiError,
    middleware::{require_super_admin, OperatorIdentity},
    state::AppState,
};
use agentum_core::{
    models::audit::{AuditEvent, AuditEventType},
    AgentumError,
};

// ─── Request / response types ────────────────────────────────────────────────

/// Algorithms accepted by the verifier. Mirrors the DB CHECK constraint in
/// `migrations/036_tenant_idp_config.sql`.
const ALLOWED_ALGORITHMS: &[&str] = &["RS256", "RS384", "RS512", "ES256", "ES384", "EdDSA"];

#[derive(Debug, Deserialize)]
pub struct UpsertTenantIdpRequest {
    pub tenant_id: String,
    pub issuer: String,
    pub jwks_uri: String,
    pub audience: String,
    /// Optional; defaults to `"RS256"` when omitted.
    #[serde(default)]
    pub algorithm: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateTenantIdpRequest {
    pub issuer: String,
    pub jwks_uri: String,
    pub audience: String,
    #[serde(default)]
    pub algorithm: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct TenantIdpRecord {
    pub tenant_id: String,
    pub issuer: String,
    pub jwks_uri: String,
    pub audience: String,
    pub algorithm: String,
    pub created_at: String,
    pub updated_at: String,
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

fn validate_non_empty(field: &str, value: &str) -> Result<String, ApiError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(ApiError(AgentumError::Config(format!(
            "{field} must not be empty"
        ))));
    }
    if trimmed.len() > 1024 {
        return Err(ApiError(AgentumError::Config(format!(
            "{field} must not exceed 1024 characters"
        ))));
    }
    Ok(trimmed.to_string())
}

fn validate_https_url(field: &str, value: &str) -> Result<String, ApiError> {
    let v = validate_non_empty(field, value)?;
    if !(v.starts_with("https://") || v.starts_with("http://")) {
        return Err(ApiError(AgentumError::Config(format!(
            "{field} must be an http(s) URL"
        ))));
    }
    Ok(v)
}

fn validate_algorithm(alg: Option<&str>) -> Result<&'static str, ApiError> {
    let a = alg.map(str::trim).unwrap_or("RS256");
    for allowed in ALLOWED_ALGORITHMS {
        if a == *allowed {
            return Ok(*allowed);
        }
    }
    Err(ApiError(AgentumError::Config(format!(
        "algorithm must be one of: {}",
        ALLOWED_ALGORITHMS.join(", ")
    ))))
}

fn validate_tenant_id(tenant_id: &str) -> Result<String, ApiError> {
    let t = tenant_id.trim();
    if t.is_empty() {
        return Err(ApiError(AgentumError::Config("tenant_id required".into())));
    }
    // Match admin_keys.rs: require the tenant row to exist.
    Ok(t.to_string())
}

async fn ensure_tenant_exists(state: &Arc<AppState>, tenant_id: &str) -> Result<(), ApiError> {
    let count: i64 =
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM tenants WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_one(&state.pool)
            .await
            .map_err(AgentumError::Database)?;
    if count == 0 {
        return Err(ApiError(AgentumError::NotFound(format!(
            "tenant not found: {tenant_id}"
        ))));
    }
    Ok(())
}

// ─── Handlers ────────────────────────────────────────────────────────────────

/// `POST /admin/tenant-idp` — upsert a tenant's IdP configuration.
///
/// Replaces any existing row for the tenant. On first insert, both
/// `created_at` and `updated_at` are set to now; on replace, `created_at`
/// is preserved and `updated_at` is refreshed.
pub async fn upsert_tenant_idp(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(req): Json<UpsertTenantIdpRequest>,
) -> Result<(StatusCode, Json<TenantIdpRecord>), ApiError> {
    require_super_admin(&op)?;

    let tenant_id = validate_tenant_id(&req.tenant_id)?;
    ensure_tenant_exists(&state, &tenant_id).await?;

    // ── Tier feature gate: allow_idp_integration ───────────────────────────
    // External IDP integration is a Pro+ feature by default. SuperAdmin is
    // already authenticated above; the gate is on the *target tenant's* tier
    // (a SuperAdmin acting on behalf of a free-tier tenant gets the free-tier
    // limit, preventing accidental over-provisioning during concierge setup).
    {
        let limits = crate::routes::tenant_settings::effective_limits(&state, &tenant_id).await?;
        let tier_label = crate::routes::quota::fetch_tenant_tier(&state, &tenant_id)
            .await
            .unwrap_or_else(|_| "unknown".to_string());
        let _ = crate::routes::quota::enforce_boolean_feature(
            &state,
            &tenant_id,
            &op.actor(),
            Some(&op.email),
            "allow_idp_integration",
            limits.allow_idp_integration,
            &tier_label,
        )
        .await?;
    }

    let issuer = validate_non_empty("issuer", &req.issuer)?;
    let jwks_uri = validate_https_url("jwks_uri", &req.jwks_uri)?;
    let audience = validate_non_empty("audience", &req.audience)?;
    let algorithm = validate_algorithm(req.algorithm.as_deref())?;

    // `created_at` / `updated_at` are `timestamptz` in Postgres (migration 036).
    // sqlx::Any can't bind a Rust `String` into a `timestamptz` parameter, so
    // we rely on the column default (`DEFAULT now()`) for INSERT and set
    // `updated_at = now()` in the ON CONFLICT branch — no cross-type bind.
    //
    // Previous implementation bound an RFC3339 string and worked on SQLite
    // (tests) but crashed on real PG with:
    //   "column created_at is of type timestamp with time zone but
    //    expression is of type text"
    sqlx::query(
        "INSERT INTO tenant_idp_config \
         (tenant_id, issuer, jwks_uri, audience, algorithm) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (tenant_id) DO UPDATE SET \
             issuer = EXCLUDED.issuer, \
             jwks_uri = EXCLUDED.jwks_uri, \
             audience = EXCLUDED.audience, \
             algorithm = EXCLUDED.algorithm, \
             updated_at = now()",
    )
    .bind(&tenant_id)
    .bind(&issuer)
    .bind(&jwks_uri)
    .bind(&audience)
    .bind(algorithm)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let record = fetch_one(&state, &tenant_id)
        .await?
        .ok_or_else(|| ApiError(AgentumError::Database(sqlx::Error::RowNotFound)))?;

    Ok((StatusCode::CREATED, Json(record)))
}

/// `GET /admin/tenant-idp` — list all configurations.
pub async fn list_tenant_idp(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_super_admin(&op)?;

    use sqlx::Row as _;
    // `created_at` / `updated_at` are `timestamptz` in PG and sqlx::Any can't
    // decode that to `String` natively — cast to TEXT on the way out. Same
    // fix pattern as admin_keys.rs. SQLite's `text` column type is a no-op
    // under this cast, so tests continue to pass.
    let rows = sqlx::query(
        "SELECT tenant_id, issuer, jwks_uri, audience, algorithm, \
                CAST(created_at AS TEXT) AS created_at, \
                CAST(updated_at AS TEXT) AS updated_at \
         FROM tenant_idp_config ORDER BY tenant_id ASC LIMIT 500",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let configs: Vec<TenantIdpRecord> = rows
        .iter()
        .map(|r| -> Result<TenantIdpRecord, sqlx::Error> {
            Ok(TenantIdpRecord {
                tenant_id: r.try_get::<String, _>("tenant_id")?,
                issuer: r.try_get::<String, _>("issuer")?,
                jwks_uri: r.try_get::<String, _>("jwks_uri")?,
                audience: r.try_get::<String, _>("audience")?,
                algorithm: r.try_get::<String, _>("algorithm")?,
                created_at: r.try_get::<String, _>("created_at")?,
                updated_at: r.try_get::<String, _>("updated_at")?,
            })
        })
        .collect::<Result<_, _>>()
        .map_err(AgentumError::Database)?;

    Ok(Json(serde_json::json!({
        "configs": configs,
        "total": configs.len(),
    })))
}

/// `PUT /admin/tenant-idp/:tenant_id` — update an existing configuration.
///
/// 404 if no row exists for the tenant (use POST to create).
pub async fn update_tenant_idp(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
    Json(req): Json<UpdateTenantIdpRequest>,
) -> Result<Json<TenantIdpRecord>, ApiError> {
    require_super_admin(&op)?;

    let tenant_id = validate_tenant_id(&tenant_id)?;
    let issuer = validate_non_empty("issuer", &req.issuer)?;
    let jwks_uri = validate_https_url("jwks_uri", &req.jwks_uri)?;
    let audience = validate_non_empty("audience", &req.audience)?;
    let algorithm = validate_algorithm(req.algorithm.as_deref())?;

    // `updated_at` is `timestamptz` in PG — use `now()` rather than binding a
    // string. See upsert_tenant_idp for the full rationale.
    let rows = sqlx::query(
        "UPDATE tenant_idp_config \
         SET issuer = $1, jwks_uri = $2, audience = $3, algorithm = $4, updated_at = now() \
         WHERE tenant_id = $5",
    )
    .bind(&issuer)
    .bind(&jwks_uri)
    .bind(&audience)
    .bind(algorithm)
    .bind(&tenant_id)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?
    .rows_affected();

    if rows == 0 {
        return Err(ApiError(AgentumError::NotFound(format!(
            "tenant_idp_config not found for tenant {tenant_id}"
        ))));
    }

    let record = fetch_one(&state, &tenant_id)
        .await?
        .ok_or_else(|| ApiError(AgentumError::Database(sqlx::Error::RowNotFound)))?;
    Ok(Json(record))
}

/// `DELETE /admin/tenant-idp/:tenant_id` — remove the configuration.
///
/// 404 if no row exists. Returns `{tenant_id, deleted: true}` on success.
pub async fn delete_tenant_idp(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_super_admin(&op)?;

    let tenant_id = validate_tenant_id(&tenant_id)?;

    // Fetch the issuer before deletion so we can include it in the
    // MfaDisabled audit event detail. Removing IdP config disables
    // verified/OIDC mode (= MFA) for this tenant.
    let prev_issuer: Option<String> = sqlx::query_scalar::<_, String>(
        "SELECT issuer FROM tenant_idp_config WHERE tenant_id = $1",
    )
    .bind(&tenant_id)
    .fetch_optional(&state.pool)
    .await
    .unwrap_or(None);

    let rows = sqlx::query("DELETE FROM tenant_idp_config WHERE tenant_id = $1")
        .bind(&tenant_id)
        .execute(&state.pool)
        .await
        .map_err(AgentumError::Database)?
        .rows_affected();

    if rows == 0 {
        return Err(ApiError(AgentumError::NotFound(format!(
            "tenant_idp_config not found for tenant {tenant_id}"
        ))));
    }

    // Emit MfaDisabled: deleting the IdP config removes the OIDC/verified-mode
    // authentication for this tenant, which is equivalent to disabling MFA
    // enforcement. PCI-DSS 8.3 / HIPAA §164.312(a)(2)(i).
    let mut ev = AuditEvent {
        event_type: AuditEventType::MfaDisabled,
        tenant_id: tenant_id.clone(),
        actor: op.actor(),
        tool: "tenant_idp.delete".into(),
        resource: "tenant_idp_config".into(),
        resource_id: Some(tenant_id.clone()),
        user_email: Some(op.email.clone()),
        user_trust: Some("verified".into()),
        outcome: "success".into(),
        risk_score: 0.85,
        detail: serde_json::json!({
            "tenant_id": tenant_id,
            "previous_issuer": prev_issuer,
            "disabled_by": op.email,
            "reason": "tenant IdP configuration deleted — OIDC/verified-mode authentication disabled",
        }),
        ..AuditEvent::default()
    };
    ev = ev.with_default_sensitivity();
    state.audit_emitter.emit(ev).await;

    Ok(Json(serde_json::json!({
        "tenant_id": tenant_id,
        "deleted": true,
    })))
}

/// `POST /admin/tenant-idp/:tenant_id/refresh-jwks` — force-evict the cached
/// JWKS for this tenant's IdP.
///
/// # When to use this
/// Operators call this after rotating an IdP signing key so Agentum
/// immediately stops accepting tokens signed by the old key.  Without this
/// endpoint, the in-process JWKS cache would serve the old key material until
/// [`AgentumConfig::jwks_cache_ttl_seconds`] elapses (default 1h).
///
/// # Access
/// Mirrors the rest of this module: **SuperAdmin only**.  Rationale: an
/// Admin in tenant A must not be able to cycle tenant B's JWKS cache as a
/// denial-of-service lever against tenant B's verified-mode sessions.
///
/// # Response
/// `{tenant_id, jwks_uri, invalidated_at}` with status `200 OK`.  Returns
/// `404` when the tenant has no IdP row (so there is nothing to evict).
///
/// [`AgentumConfig::jwks_cache_ttl_seconds`]: agentum_core::config::AgentumConfig::jwks_cache_ttl_seconds
pub async fn refresh_jwks(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(tenant_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_super_admin(&op)?;
    let tenant_id = validate_tenant_id(&tenant_id)?;

    // Look up the configured jwks_uri so we evict the right moka entry
    // (cache is keyed on `jwks_uri`, not tenant_id — several tenants could
    // share the same IdP URL).
    let record = fetch_one(&state, &tenant_id).await?.ok_or_else(|| {
        ApiError(AgentumError::NotFound(format!(
            "tenant_idp_config not found for tenant {tenant_id}"
        )))
    })?;

    state.user_token_verifier.evict_jwks(&record.jwks_uri).await;
    let invalidated_at = Utc::now().to_rfc3339();

    state
        .recorder
        .emit(agentum_core::models::audit::AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: agentum_core::models::audit::AuditEventType::JwksRefreshed,
            ts: Utc::now(),
            tenant_id: tenant_id.clone(),
            agent_id: String::new(),
            session_id: String::new(),
            actor: op.actor(),
            tool: "refresh_jwks".to_string(),
            resource: format!("tenant_idp://{tenant_id}"),
            outcome: "success".to_string(),
            rule_id: None,
            risk_score: 0.2,
            detail: serde_json::json!({
                "tenant_id": tenant_id,
                "jwks_uri": record.jwks_uri,
            }),
            user_id: Some(op.email.clone()),
            user_email: Some(op.email.clone()),
            resource_id: Some(tenant_id.clone()),
            ..agentum_core::models::audit::AuditEvent::default()
        })
        .await;

    Ok(Json(serde_json::json!({
        "tenant_id": tenant_id,
        "jwks_uri": record.jwks_uri,
        "invalidated_at": invalidated_at,
    })))
}

// ─── Internal helpers ────────────────────────────────────────────────────────

async fn fetch_one(
    state: &Arc<AppState>,
    tenant_id: &str,
) -> Result<Option<TenantIdpRecord>, ApiError> {
    use sqlx::Row as _;
    // Cast timestamptz → text for sqlx::Any compatibility; see list_tenant_idp.
    let row = sqlx::query(
        "SELECT tenant_id, issuer, jwks_uri, audience, algorithm, \
                CAST(created_at AS TEXT) AS created_at, \
                CAST(updated_at AS TEXT) AS updated_at \
         FROM tenant_idp_config WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let Some(r) = row else { return Ok(None) };
    Ok(Some(TenantIdpRecord {
        tenant_id: r
            .try_get::<String, _>("tenant_id")
            .map_err(AgentumError::Database)?,
        issuer: r
            .try_get::<String, _>("issuer")
            .map_err(AgentumError::Database)?,
        jwks_uri: r
            .try_get::<String, _>("jwks_uri")
            .map_err(AgentumError::Database)?,
        audience: r
            .try_get::<String, _>("audience")
            .map_err(AgentumError::Database)?,
        algorithm: r
            .try_get::<String, _>("algorithm")
            .map_err(AgentumError::Database)?,
        created_at: r
            .try_get::<String, _>("created_at")
            .map_err(AgentumError::Database)?,
        updated_at: r
            .try_get::<String, _>("updated_at")
            .map_err(AgentumError::Database)?,
    }))
}

// ─── Router ──────────────────────────────────────────────────────────────────

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::{post, put};
    axum::Router::new()
        .route(
            "/admin/tenant-idp",
            post(upsert_tenant_idp).get(list_tenant_idp),
        )
        .route(
            "/admin/tenant-idp/:tenant_id",
            put(update_tenant_idp).delete(delete_tenant_idp),
        )
        .route(
            "/admin/tenant-idp/:tenant_id/refresh-jwks",
            post(refresh_jwks),
        )
}

// ─── Unit tests (pure validation helpers) ───────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_algorithm_defaults_to_rs256_when_absent() {
        assert_eq!(validate_algorithm(None).ok(), Some("RS256"));
    }

    #[test]
    fn validate_algorithm_rejects_unknown() {
        assert!(validate_algorithm(Some("HS256")).is_err());
        assert!(validate_algorithm(Some("none")).is_err());
        assert!(validate_algorithm(Some("")).is_err());
    }

    #[test]
    fn validate_algorithm_accepts_all_supported() {
        for a in ALLOWED_ALGORITHMS {
            assert_eq!(validate_algorithm(Some(a)).ok(), Some(*a));
        }
    }

    #[test]
    fn validate_non_empty_trims_and_rejects_blank() {
        assert_eq!(
            validate_non_empty("f", "  hi  ").ok(),
            Some("hi".to_string())
        );
        assert!(validate_non_empty("f", "").is_err());
        assert!(validate_non_empty("f", "   ").is_err());
    }

    #[test]
    fn validate_https_url_requires_scheme() {
        assert!(validate_https_url("jwks_uri", "https://idp.example/jwks").is_ok());
        assert!(validate_https_url("jwks_uri", "http://local:9000/jwks").is_ok());
        assert!(validate_https_url("jwks_uri", "idp.example/jwks").is_err());
        assert!(validate_https_url("jwks_uri", "").is_err());
    }
}
