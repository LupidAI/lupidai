//! Verifier middleware for the revision push token.
//!
//! Reads `Authorization: Bearer <jwt>`, verifies the JWT as an
//! [`agentum_authn::push_token::RevisionPushClaims`] using the
//! `AGENTUM_PUSH_TOKEN_SECRET` HS256 key, consults the
//! `push_token_revocations` blocklist (migration 135), and injects the
//! verified claims into request extensions.
//!
//! Wired only on `POST /api/v1/revisions` (see
//! `crate::routes::revisions::revision_create_router`). SDK-runtime routes
//! (`/sdk/evaluate-tool-call`, `/audit/ingest`, `/sdk/register`) are
//! protected by `api_key_middleware`, which reads `X-API-Key` /
//! `X-Agentum-Operator` and does not understand the `Authorization:
//! Bearer` header at all — so a push token sent to those endpoints
//! is implicitly rejected with 401 by the existing auth layer.

use std::sync::Arc;

use axum::{
    body::Body,
    extract::State,
    http::{Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use jsonwebtoken::DecodingKey;
use serde_json::json;

use agentum_authn::push_token;

use crate::routes::push_token::PUSH_TOKEN_SECRET_ENV;
use crate::state::AppState;

fn unauthorized(code: &'static str, msg: impl Into<String>) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "error": msg.into(),
            "code": code,
        })),
    )
        .into_response()
}

fn server_error(msg: impl Into<String>) -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({
            "error": msg.into(),
            "code": "PUSH_TOKEN_MISCONFIGURED",
        })),
    )
        .into_response()
}

/// Extract the bearer token from `Authorization: Bearer <token>`.
fn bearer_token(req: &Request<Body>) -> Option<&str> {
    let header = req.headers().get(axum::http::header::AUTHORIZATION)?;
    let raw = header.to_str().ok()?;
    let trimmed = raw.trim();
    let prefix = "Bearer ";
    if trimmed.len() < prefix.len() || !trimmed[..prefix.len()].eq_ignore_ascii_case(prefix) {
        return None;
    }
    Some(trimmed[prefix.len()..].trim())
}

/// Look up `jti` in `push_token_revocations`. Returns `Ok(true)` when
/// the token has been explicitly revoked.
async fn is_revoked(pool: &sqlx::AnyPool, jti: &str) -> Result<bool, sqlx::Error> {
    use sqlx::Row;
    let row = sqlx::query(
        "SELECT 1 AS hit FROM push_token_revocations \
         WHERE jti = $1 AND revoked_at IS NOT NULL LIMIT 1",
    )
    .bind(jti)
    .fetch_optional(pool)
    .await?;
    Ok(row
        .map(|r| r.try_get::<i32, _>("hit").is_ok())
        .unwrap_or(false))
}

/// Axum middleware: gate `POST /api/v1/revisions` on a verified,
/// non-revoked push token.
pub async fn push_token_middleware(
    State(state): State<Arc<AppState>>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    // 1. Bearer header.
    let token = match bearer_token(&req) {
        Some(t) if !t.is_empty() => t.to_string(),
        _ => {
            return unauthorized(
                "PUSH_TOKEN_REQUIRED",
                "missing or malformed Authorization: Bearer <push-token>",
            )
        }
    };

    // 2. Verifying key.
    let signing_secret = match std::env::var(PUSH_TOKEN_SECRET_ENV) {
        Ok(s) if !s.is_empty() => s,
        _ => {
            tracing::error!(
                "{} not set — push-token verification disabled",
                PUSH_TOKEN_SECRET_ENV
            );
            return server_error(format!(
                "{PUSH_TOKEN_SECRET_ENV} is not configured on this deployment"
            ));
        }
    };
    let key = DecodingKey::from_secret(signing_secret.as_bytes());

    // 3. Decode + structural validation. Any non-push-token JWT (e.g.
    //    an agent JWT signed with the same secret if an operator
    //    misconfigures the env) is rejected here because `verify`
    //    enforces `kind == "agentum-push"`.
    let claims = match push_token::verify(&token, &key) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "push token verify failed");
            return unauthorized(
                "PUSH_TOKEN_INVALID",
                format!("push token verification failed: {e}"),
            );
        }
    };

    // 4. Revocation lookup.
    match is_revoked(&state.pool, &claims.jti).await {
        Ok(true) => {
            return unauthorized(
                "PUSH_TOKEN_REVOKED",
                format!("push token {} has been revoked", claims.jti),
            )
        }
        Ok(false) => {}
        Err(e) => {
            tracing::error!(error = %e, jti = %claims.jti, "push_token_revocations lookup failed");
            return server_error("could not check push-token revocation state");
        }
    }

    // 5. Inject claims for the downstream handler.
    req.extensions_mut().insert(claims);
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn req_with_auth(value: &str) -> Request<Body> {
        let mut req = Request::new(Body::empty());
        req.headers_mut().insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_str(value).expect("valid header"),
        );
        req
    }

    #[test]
    fn bearer_token_parses_canonical_form() {
        let req = req_with_auth("Bearer abc.def.ghi");
        assert_eq!(bearer_token(&req), Some("abc.def.ghi"));
    }

    #[test]
    fn bearer_token_is_case_insensitive_on_scheme() {
        let req = req_with_auth("bearer abc.def.ghi");
        assert_eq!(bearer_token(&req), Some("abc.def.ghi"));
    }

    #[test]
    fn bearer_token_rejects_other_schemes() {
        let req = req_with_auth("Basic dXNlcjpwYXNz");
        assert_eq!(bearer_token(&req), None);
    }

    #[test]
    fn bearer_token_absent_returns_none() {
        let req = Request::new(Body::empty());
        assert_eq!(bearer_token(&req), None);
    }
}
