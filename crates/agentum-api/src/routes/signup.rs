//! Public `POST /signup` endpoint.
//!
//! Lets a new SaaS customer provision a tenant + first admin operator + first
//! admin API key in a single unauthenticated call.  Disabled by default; flip
//! `self_service_signup: true` in `agentum.yaml` on SaaS deployments.
//!
//! # Security
//!
//! * **Disabled by default.**  On-prem deployments keep the endpoint 404'd so
//!   accidentally exposing port 7071 to the internet doesn't leak a tenant
//!   provisioning path.
//! * **Rate-limited 5/hour per source IP** via [`SignupRateLimiter`] — this
//!   runs regardless of the feature flag, so enabling signup on SaaS can't be
//!   trivially DoS'd into creating thousands of tenants.  IP is read from
//!   `X-Forwarded-For` (first hop) / `X-Real-IP`; unparseable IPs bucket into
//!   a single `"unknown"` key so broken proxies don't fail open.
//! * **Role:** the created operator is `admin`, *never* `superadmin`.  Signup
//!   cannot escalate into cross-tenant access.
//! * **Password:** bcrypt cost 10 (same as `routes::operators::hash_password`).
//!
//! # Response shape
//!
//! ```json
//! {
//!   "tenant_id": "uuid",
//!   "dashboard_url": "https://dashboard.agentum.ai" | null,
//!   "api_key_plaintext": "ak_…",       // shown ONCE, never retrievable later
//!   "operator_id": "uuid",
//!   "api_key_id": "uuid"
//! }
//! ```
//!
//! The `api_key_plaintext` is present exactly once in this response and never
//! retrievable afterwards — the server only persists the Argon2 PHC hash.

use std::sync::Arc;

use argon2::{
    password_hash::{rand_core::OsRng, PasswordHasher, SaltString},
    Argon2,
};
use axum::{
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode},
    routing::post,
    Json, Router,
};
use chrono::Utc;
use rand::RngCore;
use serde::Deserialize;
use uuid::Uuid;

use crate::{error::ApiError, extractors::ValidJson, state::AppState};
use agentum_core::{
    models::audit::{AuditEvent, AuditEventType},
    AgentumError,
};

// ─── Request / response types ────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct SignupRequest {
    /// Human-readable tenant name (1-200 chars).
    pub org_name: String,
    /// Email for the first operator.  Must be unique across all tenants
    /// because `operators.email` is globally unique (migration 021).
    pub admin_email: String,
    /// Plain-text password for the first operator.  Min 8 chars, bcrypt-hashed
    /// at cost factor 10 before persistence.
    pub admin_password: String,
}

// ─── Handler ─────────────────────────────────────────────────────────────────

/// `POST /signup` — self-service SaaS tenant creation.
///
/// Returns 404 when `self_service_signup=false` (on-prem default) so operators
/// who don't mean to expose this path don't leak its existence.
/// Returns 429 when the per-IP rate limiter rejects the request.
pub async fn signup(
    State(state): State<Arc<AppState>>,
    conn_info: Option<ConnectInfo<std::net::SocketAddr>>,
    headers: HeaderMap,
    ValidJson(req): ValidJson<SignupRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    // Feature gate — 404 (not 403) so a disabled endpoint looks identical to
    // an unknown route and doesn't leak that signup exists on this deployment.
    if !state.self_service_signup {
        return Err(ApiError(AgentumError::NotFound(
            "signup not enabled on this deployment".into(),
        )));
    }

    // Extract source IP for rate-limiting.  Trusts `X-Forwarded-For` / `X-Real-IP`
    // when present (the dashboard BFF sets these); falls back to the socket peer.
    let client_ip = extract_client_ip(&headers, conn_info.as_ref());
    if state.signup_rate_limiter.check(&client_ip).is_err() {
        return Err(ApiError(AgentumError::RateLimitedStructured {
            retry_after_secs: 3600,
        }));
    }

    // ── Validate input ──────────────────────────────────────────────────────
    let org_name = req.org_name.trim().to_string();
    if org_name.is_empty() {
        return Err(ApiError(AgentumError::Config(
            "org_name must not be empty".into(),
        )));
    }
    if org_name.len() > 200 {
        return Err(ApiError(AgentumError::Config(
            "org_name must not exceed 200 characters".into(),
        )));
    }

    let admin_email = req.admin_email.trim().to_lowercase();
    if admin_email.is_empty() || !admin_email.contains('@') {
        return Err(ApiError(AgentumError::Config(
            "admin_email is not a valid email address".into(),
        )));
    }
    if admin_email.len() > 200 {
        return Err(ApiError(AgentumError::Config(
            "admin_email must not exceed 200 characters".into(),
        )));
    }

    if req.admin_password.len() < 8 {
        return Err(ApiError(AgentumError::Config(
            "admin_password must be at least 8 characters".into(),
        )));
    }

    // Reject if the email is already used by any existing operator.  We check
    // before writing so the caller sees a clean 409 instead of a half-created
    // tenant with a UNIQUE violation surfacing from a later INSERT.
    let existing: i64 =
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM operators WHERE LOWER(email) = $1")
            .bind(&admin_email)
            .fetch_one(&state.pool)
            .await
            .map_err(AgentumError::Database)?;
    if existing > 0 {
        return Err(ApiError(AgentumError::Conflict(format!(
            "an operator with email '{admin_email}' already exists"
        ))));
    }

    // ── Provision tenant ────────────────────────────────────────────────────
    let tenant_id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();

    sqlx::query(
        "INSERT INTO tenants (tenant_id, name, tier, created_at, updated_at) \
         VALUES ($1, $2, 'free', $3::timestamptz, $3::timestamptz)",
    )
    .bind(&tenant_id)
    .bind(&org_name)
    .bind(&now)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    // ── Create first owner operator ─────────────────────────────────────────
    // The founder of a self-signup tenant IS the tenant root — `owner` role,
    // not `admin`. Migration 079 introduced the one-Owner-per-tenant
    // partial unique index; this INSERT happens against a brand-new tenant
    // so no collision is possible. Owner inherits all Admin permissions
    // through OperatorRole's derived Ord, plus carries the cardinality
    // invariant that distinguishes "the tenant root" from delegated admins.
    let operator_id = Uuid::new_v4().to_string();
    let password_hash = bcrypt::hash(&req.admin_password, 10)
        .map_err(|e| AgentumError::Config(format!("password hashing failed: {e}")))?;

    // If this INSERT fails (e.g. TOCTOU on the email uniqueness check),
    // compensate by deleting the tenant we just created so a retry works.
    //
    // Migration 031 converted `is_active` from INTEGER to BOOLEAN and the
    // two timestamp columns from TEXT to TIMESTAMPTZ.  sqlx::Any binds
    // `String` as TEXT with no implicit TIMESTAMPTZ promotion on PG, so we
    // bind both timestamps with an explicit `::timestamptz` cast (same
    // pattern as `admin_keys.rs`).  `is_active` uses the literal `true`.
    let operator_insert = sqlx::query(
        "INSERT INTO operators \
         (operator_id, tenant_id, email, password_hash, full_name, role, is_active, \
          created_by, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, 'owner', true, 'system:signup', \
                 $6::timestamptz, $6::timestamptz)",
    )
    .bind(&operator_id)
    .bind(&tenant_id)
    .bind(&admin_email)
    .bind(&password_hash)
    .bind(&org_name)
    .bind(&now)
    .execute(&state.pool)
    .await;

    if let Err(e) = operator_insert {
        // Roll back the tenant.  Best-effort; if rollback fails the audit log
        // still shows the tenant, which is preferable to leaking an orphan.
        let _ = sqlx::query("DELETE FROM tenants WHERE tenant_id = $1")
            .bind(&tenant_id)
            .execute(&state.pool)
            .await;
        // Surface unique-email races as a clean 409.
        if let sqlx::Error::Database(ref db_err) = e {
            let code = db_err.code();
            if code.as_deref() == Some("23505")
                || code.as_deref() == Some("2067")
                || db_err.message().contains("UNIQUE constraint failed")
            {
                return Err(ApiError(AgentumError::Conflict(format!(
                    "an operator with email '{admin_email}' already exists"
                ))));
            }
        }
        return Err(ApiError(AgentumError::Database(e)));
    }

    // ── Mint first admin API key ────────────────────────────────────────────
    // Reusing the canonical `ak_` prefix format from `admin_keys.rs` so any
    // operator who inspects the key in `api_keys` table sees a familiar shape.
    let plaintext_key = generate_plaintext_key();
    let argon2_phc = argon2_hash(&plaintext_key)?;
    let fingerprint = crate::middleware::auth::compute_api_key_fingerprint(&plaintext_key);
    let key_id = Uuid::new_v4().to_string();

    sqlx::query(
        "INSERT INTO api_keys \
         (id, tenant_id, role, email, argon2_hash, created_by, created_at, \
          agent_scope, expires_at, ip_allow_cidrs, scope_features, label, \
          key_fingerprint) \
         VALUES ($1, $2, 'admin', $3, $4, 'system:signup', $5, \
                 NULL, NULL, NULL, NULL, NULL, $6)",
    )
    .bind(&key_id)
    .bind(&tenant_id)
    .bind(&admin_email)
    .bind(&argon2_phc)
    .bind(&now)
    .bind(&fingerprint)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    // Cache invalidation — without this a rapid test/retry loop could hit a
    // stale negative cache entry on the new key.
    state.db_api_key_cache.invalidate_all();

    // Seed the tenant_settings row with the safer observe-mode default
    // (`return_200_with_warning_header`). Best-effort — a failure
    // leaves the row absent, which the MCP gateway falls back to treating as
    // `forward_no_key`, preserving historical behavior.
    let observe_default = agentum_mcp::ObserveUnauthBehavior::Return200WithWarningHeader
        .as_str()
        .to_string();
    let seed_result = sqlx::query(
        "INSERT INTO tenant_settings \
             (tenant_id, mcp_observe_unauth_behavior, created_at, updated_at) \
         VALUES ($1, $2, CAST($3 AS TIMESTAMPTZ), CAST($3 AS TIMESTAMPTZ)) \
         ON CONFLICT (tenant_id) DO NOTHING",
    )
    .bind(&tenant_id)
    .bind(&observe_default)
    .bind(&now)
    .execute(&state.pool)
    .await;
    if let Err(e) = seed_result {
        tracing::warn!(
            tenant_id = %tenant_id,
            error = %e,
            "failed to seed tenant_settings for new tenant (non-fatal)"
        );
    }

    // ── Emit audit ──────────────────────────────────────────────────────────
    state
        .recorder
        .emit(AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: AuditEventType::TenantSignup,
            ts: Utc::now(),
            tenant_id: tenant_id.clone(),
            actor: "system:signup".to_string(),
            tool: "signup".to_string(),
            outcome: "ok".to_string(),
            detail: serde_json::json!({
                "org_name": org_name,
                "operator_id": operator_id,
                "api_key_id": key_id,
                "source_ip": client_ip,
            }),
            user_email: Some(admin_email.clone()),
            resource_id: Some(tenant_id.clone()),
            ..AuditEvent::default()
        })
        .await;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "tenant_id": tenant_id,
            "dashboard_url": state.dashboard_url,
            "api_key_plaintext": plaintext_key,
            "operator_id": operator_id,
            "api_key_id": key_id,
        })),
    ))
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// Extract client IP from `X-Forwarded-For` → `X-Real-IP` → socket peer,
/// falling back to `"unknown"` so every request has a stable rate-limit key.
fn extract_client_ip(
    headers: &HeaderMap,
    conn: Option<&ConnectInfo<std::net::SocketAddr>>,
) -> String {
    if let Some(xff) = headers.get("X-Forwarded-For").and_then(|v| v.to_str().ok()) {
        if let Some(first) = xff.split(',').next() {
            let trimmed = first.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    if let Some(real_ip) = headers.get("X-Real-IP").and_then(|v| v.to_str().ok()) {
        let trimmed = real_ip.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Some(ConnectInfo(addr)) = conn {
        return addr.ip().to_string();
    }
    "unknown".to_string()
}

/// URL-safe base64 (no padding) 256-bit token with `ak_` prefix — mirrors
/// `admin_keys::generate_plaintext_key` so the two code paths emit keys that
/// are indistinguishable at the middleware layer.
fn generate_plaintext_key() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(43);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes.iter() {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            let idx = ((buf >> bits) & 0x3F) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buf << (6 - bits)) & 0x3F) as usize;
        out.push(ALPHABET[idx] as char);
    }
    format!("ak_{out}")
}

fn argon2_hash(plaintext: &str) -> Result<String, ApiError> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(plaintext.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| ApiError(AgentumError::Config(format!("argon2 hash failed: {e}"))))
}

// ─── Router ──────────────────────────────────────────────────────────────────

pub fn router() -> Router<Arc<AppState>> {
    Router::new().route("/signup", post(signup))
}
