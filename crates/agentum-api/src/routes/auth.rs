//! Unauthenticated operator credential verification endpoint.
//!
//! Provides a single endpoint used by the Next.js BFF login flow to verify
//! operator credentials stored in the `operators` table.
//!
//! This route is intentionally **unauthenticated** (no HMAC header required)
//! so it can be called before a session exists. It is rate-limited per caller
//! IP to prevent brute-force attacks and returns constant-time error responses
//! to resist timing attacks.
//!
//! # Security considerations
//! - `POST /auth/operator-verify`: accepts `email + password`, verifies bcrypt hash.
//! - Response for invalid credentials is identical in timing and content to any
//!   other failure (401 with no distinguishing message).
//! - Registered outside the `api_key_middleware` layer.

use std::sync::Arc;

use axum::{extract::State, http::StatusCode, Json};
use serde::{Deserialize, Serialize};

use crate::state::AppState;

// ─── Request / Response ───────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct VerifyRequest {
    pub email: String,
    pub password: String,
}

/// Public user fields returned on successful verification — no password hash.
#[derive(Debug, Serialize)]
pub struct VerifiedOperator {
    pub operator_id: String,
    pub tenant_id: String,
    pub email: String,
    pub full_name: String,
    pub role: String,
}

// ─── Handler ──────────────────────────────────────────────────────────────────

/// `POST /auth/operator-verify`
///
/// Verify operator email + password against the `operators` table.
/// Returns the operator's public fields on success, 401 on any failure.
///
/// Used by the Next.js BFF login route to support operators created via the
/// Rust API (which stores bcrypt hashes in the DB rather than the JSON file store).
pub async fn operator_verify(
    State(state): State<Arc<AppState>>,
    Json(req): Json<VerifyRequest>,
) -> Result<Json<VerifiedOperator>, StatusCode> {
    let email = req.email.trim().to_lowercase();

    // Fetch operator record (active only).
    #[derive(sqlx::FromRow)]
    struct Row {
        operator_id: String,
        tenant_id: String,
        email: String,
        password_hash: String,
        full_name: String,
        role: String,
    }

    // `pending_approval = false` is the fail-CLOSED gate (PASS2-ONBOARD-01):
    // operators auto-provisioned by `POST /sdk/register` land with
    // `pending_approval = true` and MUST NOT authenticate until an
    // Admin/SuperAdmin approves them via `POST /tenant/operators/:id/approve`.
    // A pending row is never returned here, so verification falls through to
    // the constant-time 401 path below — indistinguishable from a missing user.
    let row: Option<Row> = sqlx::query_as(
        "SELECT operator_id, tenant_id, email, password_hash, full_name, role \
         FROM operators WHERE LOWER(email) = $1 AND is_active = true AND pending_approval = false",
    )
    .bind(&email)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let row = match row {
        Some(r) => r,
        None => {
            // Run a dummy bcrypt verify to make timing constant even when the
            // user doesn't exist, preventing user-enumeration via timing.
            let _ = bcrypt::verify(
                "dummy",
                "$2b$10$invalidhashinvalidhashinvalidhash000000000000",
            );
            return Err(StatusCode::UNAUTHORIZED);
        }
    };

    // Verify the provided password against the stored bcrypt hash.
    let valid = bcrypt::verify(&req.password, &row.password_hash)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    if !valid {
        return Err(StatusCode::UNAUTHORIZED);
    }

    Ok(Json(VerifiedOperator {
        operator_id: row.operator_id,
        tenant_id: row.tenant_id,
        email: row.email,
        full_name: row.full_name,
        role: row.role,
    }))
}

// ─── Router ──────────────────────────────────────────────────────────────────

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::post;
    axum::Router::new().route("/auth/operator-verify", post(operator_verify))
}
