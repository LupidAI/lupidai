//! `POST /api/v1/auth/revision-push-token`.
//!
//! Mints a short-lived (default 1h, max 24h) revision push token bound
//! to `(tenant_id, agent_id, "revision:push")`. The token is the only
//! credential accepted on `POST /api/v1/revisions`.
//!
//! Two issuance paths are supported:
//!
//!   1. **Operator session (CLI)** — caller presents the same headers
//!      that drive `api_key_middleware` (`X-Agentum-Operator` HMAC or
//!      `X-API-Key`). The operator's RBAC at the agent's project must
//!      include `Action::ProjectRevisionPush`.
//!
//!   2. **OIDC bearer (CI)** — caller presents `Authorization: Bearer
//!      <oidc-jwt>` from a configured CI IdP. The issuer must be in
//!      `AGENTUM_OIDC_ALLOWED_ISSUERS`, and the `sub` claim must match
//!      an active row in `agent_revisions_push_principals` for the
//!      requested `agent_id`.
//!
//! Path dispatch reads the unverified `iss` claim of the bearer (if
//! present): `iss == "lupid"` is the operator session path, any other
//! issuer string routes to OIDC verification. When no bearer is present
//! we fall through to the operator HMAC / API-key path.
//!
//! Mounting: this router is **outside** `api_key_middleware` (the OIDC
//! path has no operator credential to consume). The operator HMAC /
//! API-key verification is performed inline by the handler via
//! `crate::middleware::auth::resolve_operator_identity`.
//!
//! Audit: every successful issuance emits a `PushTokenIssued` event. The
//! detail carries `oidc_iss`, `oidc_sub`, `oidc_iat`, and a
//! `claim_set_fingerprint` (sha256 hex of the canonical claim
//! serialisation) on the OIDC path; the operator path emits `oidc_sub:
//! null` as before. The actor identity is email-based.

use std::sync::Arc;

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use chrono::{DateTime, Utc};
use jsonwebtoken::EncodingKey;
use serde::{Deserialize, Serialize};
use sha2::Digest;
use uuid::Uuid;

use agentum_authn::push_token::{self, DEFAULT_PUSH_TOKEN_TTL_SECS, PUSH_TOKEN_ISSUER};
use agentum_authn::OidcClaims;
use agentum_core::models::audit::{AuditEvent, AuditEventType};
use agentum_core::AgentumError;

use crate::dao::push_principals;
use crate::error::ApiError;
use crate::middleware::auth::{resolve_operator_identity, OperatorIdentity};
use crate::middleware::scope_access::{
    effective_actions_for_op, Action, EffectiveActionsCache, ResourceRef,
};
use crate::state::AppState;

/// Environment variable holding the HS256 signing secret for revision
/// push tokens. MUST be distinct from `NEXTAUTH_SECRET` (NextAuth) and
/// `AGENTUM_OPERATOR_SECRET` (operator HMAC) so a leak of one doesn't
/// compromise the other. 32+ bytes recommended.
pub const PUSH_TOKEN_SECRET_ENV: &str = "AGENTUM_PUSH_TOKEN_SECRET";

#[derive(Debug, Deserialize)]
pub struct PushTokenRequest {
    pub agent_id: Uuid,
    /// Optional TTL request (seconds). Clamped to `MAX_PUSH_TOKEN_TTL_SECS`.
    /// `None` → `DEFAULT_PUSH_TOKEN_TTL_SECS`.
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct PushTokenResponse {
    pub token: String,
    pub expires_at: DateTime<Utc>,
    pub agent_id: Uuid,
    pub jti: String,
}

/// The auth path chosen for a given request.
#[derive(Debug)]
enum AuthPath {
    /// Operator session — `OperatorIdentity` is the source of truth for
    /// the actor.
    Operator(OperatorIdentity),
    /// OIDC bearer exchange — the parsed claim set drives the actor.
    Oidc(OidcClaims),
}

/// Extract the unverified `iss` claim from a JWT's middle segment
/// without validating the signature. Used to dispatch between the
/// operator-session and OIDC paths.
fn peek_jwt_issuer(token: &str) -> Option<String> {
    use base64::Engine as _;
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[1])
        .ok()?;
    let value: serde_json::Value = serde_json::from_slice(&payload).ok()?;
    value.get("iss").and_then(|v| v.as_str()).map(String::from)
}

/// Compute a deterministic fingerprint over the OIDC claim set for
/// audit forensics. Serialises to canonical JSON (sorted keys via
/// serde_json::Value's BTreeMap behaviour on `Object`) and hashes with
/// SHA-256.
fn claim_set_fingerprint(claims: &OidcClaims) -> String {
    let canonical = serde_json::json!({
        "iss": claims.iss,
        "sub": claims.sub,
        "exp": claims.exp,
        "iat": claims.iat,
    });
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    let mut hasher = sha2::Sha256::new();
    hasher.update(&bytes);
    hex::encode(hasher.finalize())
}

/// `POST /api/v1/auth/revision-push-token`
///
/// See module docs for the dispatch rules.
pub async fn issue_push_token(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<PushTokenRequest>,
) -> Result<(StatusCode, Json<PushTokenResponse>), ApiError> {
    let auth_path = dispatch_auth(&state, &headers).await?;

    // Resolve scope from agent_id (same for both paths).
    let scope = state
        .agent_resolver
        .resolve(&body.agent_id.to_string())
        .await
        .map_err(AgentumError::Database)?
        .ok_or_else(|| {
            ApiError(AgentumError::NotFound(format!(
                "agent {} is not attached to a project (push tokens require an onboarded agent)",
                body.agent_id
            )))
        })?;

    let tenant_uuid = Uuid::parse_str(&scope.tenant_id).map_err(|e| {
        ApiError(AgentumError::Config(format!(
            "agent_resolver returned malformed tenant_id `{}`: {e}",
            scope.tenant_id
        )))
    })?;

    let (actor_email, oidc_sub, oidc_iss, oidc_iat, oidc_jti, fingerprint, actor_label) =
        match &auth_path {
            AuthPath::Operator(op) => {
                if op.tenant_id != scope.tenant_id {
                    return Err(ApiError(AgentumError::PermissionDenied(format!(
                        "agent {} belongs to tenant {} but caller is in tenant {}",
                        body.agent_id, scope.tenant_id, op.tenant_id
                    ))));
                }
                let resource = ResourceRef::Project {
                    tenant_id: scope.tenant_id.clone(),
                    workspace_id: scope.workspace_id,
                    project_id: scope.project_id,
                    cascade_tenant_admins: false,
                };
                // Scope-aware (tenant equality checked above): an
                // agent-scoped key never inherits its creator's push grant.
                let actions = effective_actions_for_op(&state, op, &resource)
                    .await
                    .map_err(ApiError)?;
                if !actions.contains(&Action::ProjectRevisionPush) {
                    return Err(ApiError(AgentumError::PermissionDenied(format!(
                        "operator {} lacks revision:push on project {} (need ProjectAdmin / \
                         ProjectEditor / WorkspaceOwner / WorkspaceAdmin / WorkspaceEditor on a \
                         project they created)",
                        op.email, scope.project_id
                    ))));
                }
                let _: &EffectiveActionsCache = &state.effective_actions_cache;
                let label = format!("{}:{}", op.role.as_str(), op.email);
                (
                    op.email.clone(),
                    Option::<String>::None,
                    Option::<String>::None,
                    Option::<i64>::None,
                    Option::<String>::None,
                    Option::<String>::None,
                    label,
                )
            }
            AuthPath::Oidc(claims) => {
                // OIDC RBAC: the claim's `sub` must match an active
                // push-principal row for this agent + issuer. We do NOT
                // require operator-style RBAC because the CI principal
                // is not an operator; its access is explicitly granted
                // via the allowlist row.
                match push_principals::check_principal_allowed(
                    &state.pool,
                    body.agent_id,
                    &claims.iss,
                    &claims.sub,
                )
                .await
                {
                    Ok(()) => {}
                    Err(push_principals::PrincipalCheckError::NotAllowed) => {
                        return Err(ApiError(AgentumError::PermissionDenied(format!(
                            "principal_not_allowed: OIDC sub `{}` from issuer `{}` is not in the \
                             push-principal allowlist for agent {}",
                            claims.sub, claims.iss, body.agent_id
                        ))));
                    }
                    Err(push_principals::PrincipalCheckError::Db(e)) => {
                        return Err(ApiError(e));
                    }
                }

                // Derive the actor_email. Prefer the optional `email`
                // claim if the issuer carries it; otherwise synthesise
                // `<sub>@<iss-host>` for the audit row. The actor_email
                // is purely a forensic label here — the authoritative
                // identity is `(oidc_iss, oidc_sub)`.
                let actor = claims
                    .custom
                    .get("email")
                    .and_then(|v| v.as_str())
                    .map(String::from)
                    .unwrap_or_else(|| synthesise_actor_from_oidc(&claims.sub, &claims.iss));
                let fp = claim_set_fingerprint(claims);
                let label = format!("oidc:{}", claims.sub);
                (
                    actor,
                    Some(claims.sub.clone()),
                    Some(claims.iss.clone()),
                    Some(claims.iat),
                    claims.jti.clone(),
                    Some(fp),
                    label,
                )
            }
        };

    // Mint the token.
    let signing_secret = std::env::var(PUSH_TOKEN_SECRET_ENV).map_err(|_| {
        ApiError(AgentumError::Config(format!(
            "{PUSH_TOKEN_SECRET_ENV} is not set — revision push-token minting is disabled \
             (see PRE-S2-10)"
        )))
    })?;
    if signing_secret.len() < 32 {
        return Err(ApiError(AgentumError::Config(format!(
            "{PUSH_TOKEN_SECRET_ENV} is too short ({} bytes); 32+ recommended",
            signing_secret.len()
        ))));
    }
    let signing_key = EncodingKey::from_secret(signing_secret.as_bytes());

    let claims = push_token::RevisionPushClaims::new(
        tenant_uuid,
        body.agent_id,
        actor_email.clone(),
        oidc_sub.clone(),
        body.ttl_secs.unwrap_or(DEFAULT_PUSH_TOKEN_TTL_SECS),
    );
    let token = push_token::issue(&claims, &signing_key).map_err(ApiError)?;
    let expires_at = claims.expires_at().ok_or_else(|| {
        ApiError(AgentumError::Config(
            "push token exp claim overflowed DateTime conversion".into(),
        ))
    })?;

    // Audit.
    let ttl_secs = (claims.exp - claims.iat).max(0) as u64;
    let workspace_id_str = scope.workspace_id.to_string();
    let project_id_str = scope.project_id.to_string();
    let agent_id_str = body.agent_id.to_string();
    let event_detail = serde_json::json!({
        "agent_id": agent_id_str,
        "oidc_iss": oidc_iss,
        "oidc_sub": oidc_sub,
        "oidc_iat": oidc_iat,
        "oidc_jti": oidc_jti,
        "claim_set_fingerprint": fingerprint,
        "ttl_secs": ttl_secs,
        "jti": claims.jti,
    });
    state
        .recorder
        .emit(AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: AuditEventType::PushTokenIssued,
            ts: Utc::now(),
            tenant_id: scope.tenant_id.clone(),
            workspace_id: Some(workspace_id_str),
            project_id: Some(project_id_str),
            agent_id: agent_id_str,
            session_id: String::new(),
            actor: actor_label,
            tool: "issue_push_token".into(),
            resource: format!("push_token://{}", claims.jti),
            outcome: "success".into(),
            rule_id: None,
            risk_score: 0.2,
            detail: event_detail,
            user_id: Some(actor_email.clone()),
            user_email: Some(actor_email.clone()),
            operator_email: Some(actor_email),
            resource_id: Some(claims.jti.clone()),
            ..AuditEvent::default()
        })
        .await;

    Ok((
        StatusCode::CREATED,
        Json(PushTokenResponse {
            token,
            expires_at,
            agent_id: body.agent_id,
            jti: claims.jti,
        }),
    ))
}

/// Decide which auth path applies and produce the resolved identity.
///
/// Dispatch rules (in this order):
///
/// 1. `Authorization: Bearer <jwt>` present:
///    - Peek at the unverified `iss` claim. If `iss == "lupid"` and the
///      operator HMAC / API-key headers are also present, treat as
///      operator path. Otherwise OIDC.
/// 2. No bearer → operator HMAC / API-key path (back-compat with the
///    CLI session flow).
async fn dispatch_auth(state: &AppState, headers: &HeaderMap) -> Result<AuthPath, ApiError> {
    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
        })
        .map(str::to_owned);

    if let Some(token) = bearer.as_deref() {
        let issuer = peek_jwt_issuer(token);
        let is_lupid_session = issuer.as_deref() == Some(PUSH_TOKEN_ISSUER);
        if !is_lupid_session {
            // OIDC path: defer to the JWKS-fetching verifier.
            let claims = state.oidc_verifier.verify(token).await.map_err(ApiError)?;
            return Ok(AuthPath::Oidc(claims));
        }
        // Bearer with `iss == "lupid"` falls through to operator
        // identity resolution below — the operator HMAC / API-key
        // header provides the authoritative identity.
    }

    // Operator path — re-run the same checks `api_key_middleware`
    // performs. We do this inline because this route lives OUTSIDE
    // `api_key_middleware` (the OIDC path has no operator credentials
    // to consume); back-compat with the CLI flow requires we
    // accept the same operator HMAC / API-key headers here.
    let api_key = headers
        .get("X-API-Key")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let operator_header = headers
        .get("X-Agentum-Operator")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let identity = resolve_operator_identity(
        api_key.as_deref(),
        operator_header.as_deref(),
        &state.api_keys,
        &state.operator_secret,
        state.allow_system_tenant_operators,
    )
    .ok_or_else(|| {
        ApiError(AgentumError::Unauthorized {
            reason: "no operator session or recognised OIDC bearer presented",
        })
    })?;

    // Cross-tenant guard: a YAML/HMAC key with an empty tenant is
    // explicitly rejected on the DB path. The operator path on this
    // endpoint never tolerates that fallback.
    if identity.tenant_id.is_empty() {
        return Err(ApiError(AgentumError::EmptyTenantOnDbKey));
    }
    Ok(AuthPath::Operator(identity))
}

/// Synthesise an actor-email-shaped label from an OIDC subject when the
/// issuer does not provide an `email` claim. Strips the URL scheme
/// component and uses the host as a suffix.
fn synthesise_actor_from_oidc(sub: &str, iss: &str) -> String {
    let host = iss
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .split('/')
        .next()
        .unwrap_or(iss);
    format!("{sub}@{host}")
}

/// Mounted **outside** `api_key_middleware` — the OIDC bearer path has
/// no operator credentials for the middleware to consume. The handler
/// dispatches between operator HMAC / API-key (re-running the same
/// checks `api_key_middleware` performs) and OIDC verification based on
/// the `Authorization: Bearer` issuer.
pub fn issuance_router() -> axum::Router<Arc<AppState>> {
    use axum::routing::post;
    axum::Router::new().route("/auth/revision-push-token", post(issue_push_token))
}

// The `POST /revisions` handler + its router moved to
// `crate::routes::revisions::revision_create_router`. The
// push-token issuance endpoint above remains owned by this module —
// it has a distinct auth dispatch story (operator-or-OIDC).

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_paths_compile() {
        // Smoke: the routers build. Real integration coverage lives in
        // the workspace integration-test crate (auth + RBAC fixtures).
        let _r: axum::Router<Arc<AppState>> = issuance_router();
    }

    #[test]
    fn peek_iss_lupid_session() {
        use base64::Engine as _;
        let h = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let p = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"iss":"lupid","sub":"a@b.com","exp":9,"iat":1}"#);
        let s = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"sig");
        let token = format!("{h}.{p}.{s}");
        assert_eq!(peek_jwt_issuer(&token).as_deref(), Some("lupid"));
    }

    #[test]
    fn peek_iss_oidc_url() {
        use base64::Engine as _;
        let h = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"alg":"RS256","typ":"JWT","kid":"k"}"#);
        let p = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            br#"{"iss":"https://token.actions.githubusercontent.com","sub":"x","exp":9,"iat":1}"#,
        );
        let s = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"sig");
        let token = format!("{h}.{p}.{s}");
        assert_eq!(
            peek_jwt_issuer(&token).as_deref(),
            Some("https://token.actions.githubusercontent.com")
        );
    }

    #[test]
    fn peek_iss_malformed() {
        assert_eq!(peek_jwt_issuer("not.a.jwt"), None);
        assert_eq!(peek_jwt_issuer("only.two"), None);
    }

    #[test]
    fn synthesise_actor_strips_scheme() {
        assert_eq!(
            synthesise_actor_from_oidc(
                "repo:acme-inc/copilot:ref:refs/heads/main",
                "https://token.actions.githubusercontent.com"
            ),
            "repo:acme-inc/copilot:ref:refs/heads/main@token.actions.githubusercontent.com"
        );
        assert_eq!(
            synthesise_actor_from_oidc("sub", "http://example.com/path"),
            "sub@example.com"
        );
    }

    #[test]
    fn claim_set_fingerprint_deterministic() {
        let c = OidcClaims {
            iss: "https://issuer".into(),
            sub: "subject".into(),
            aud: None,
            exp: 100,
            iat: 50,
            nbf: None,
            jti: None,
            custom: serde_json::Value::Null,
        };
        let f1 = claim_set_fingerprint(&c);
        let f2 = claim_set_fingerprint(&c);
        assert_eq!(f1, f2);
        assert_eq!(f1.len(), 64); // hex sha256
    }
}
