//! Revision push token: short-lived, scoped, OIDC-backed.
//!
//! A distinct credential kind from agent-scoped API keys. The push token:
//!
//! - Is short-lived (default 1 hour TTL, max 24 hours — see
//!   [`DEFAULT_PUSH_TOKEN_TTL_SECS`] / [`MAX_PUSH_TOKEN_TTL_SECS`]).
//! - Carries scope `(tenant_id, agent_id, action: "revision:push")` plus the
//!   actor that issued it (email-based for MVP-1; Layer A will swap to
//!   `actor_pseudonym_id` FK).
//! - Is signed with HS256 using the dedicated `AGENTUM_PUSH_TOKEN_SECRET`
//!   env var (NOT `NEXTAUTH_SECRET` and NOT `AGENTUM_OPERATOR_SECRET`).
//! - Is intended for `POST /api/v1/revisions` only. SDK-runtime endpoints
//!   (`/sdk/evaluate-tool-call`, `/audit/ingest`, `/sdk/register`) are
//!   protected by `api_key_middleware` which only accepts the
//!   `X-API-Key` / `X-Agentum-Operator` header set; a `Bearer` push-token
//!   is implicitly rejected (401) by that middleware.
//!
//! Revocation: an issued JTI is stored only on explicit revoke in the
//! `push_token_revocations` table (migration 135). Verification reads
//! `WHERE jti = $1 AND revoked_at IS NOT NULL`. There is no automatic
//! insertion at issuance.

use chrono::{DateTime, Duration, Utc};
use jsonwebtoken::{DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use agentum_core::AgentumError;

/// Constant `kind` claim distinguishing push tokens from agent / operator
/// JWTs at verify time.
pub const PUSH_TOKEN_KIND: &str = "agentum-push";

/// Constant `action` claim. Present for forward compat — future related
/// actions (e.g. `revision:approve`) could share the kind with a
/// different action.
pub const PUSH_TOKEN_ACTION: &str = "revision:push";

/// Issuer string written into the `iss` claim. Kept short and stable;
/// verifiers do not validate against a list (the HS256 secret is the
/// authority).
pub const PUSH_TOKEN_ISSUER: &str = "lupid";

/// Default TTL — 1 hour.
pub const DEFAULT_PUSH_TOKEN_TTL_SECS: u64 = 3_600;

/// Maximum TTL — 24 hours. The issuer endpoint clamps any requested TTL
/// to this max via [`RevisionPushClaims::new`].
pub const MAX_PUSH_TOKEN_TTL_SECS: u64 = 86_400;

/// Claims encoded into the revision push token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevisionPushClaims {
    /// Constant: `"agentum-push"` — see [`PUSH_TOKEN_KIND`]. Used by
    /// [`verify`] to distinguish from other JWT shapes that share the
    /// same signing secret namespace.
    pub kind: String,
    pub iss: String,
    /// MVP-1: actor's email address (pseudonym FK is layered on by
    /// Layer A). Forward-compat: once Layer A ships, this becomes a
    /// pseudonym UUID.
    pub sub: String,
    pub tenant_id: Uuid,
    pub agent_id: Uuid,
    /// Always `"revision:push"` — see [`PUSH_TOKEN_ACTION`].
    pub action: String,
    /// Issuance audit reference. MVP-1 mirrors `sub` (email) verbatim;
    /// Layer A swaps it for the pseudonym row id.
    pub actor_email: String,
    /// OIDC subject of the issuer (for CI: the GitHub Actions / GitLab
    /// repo identity). `None` for CLI session exchanges where the actor
    /// is identified by their operator session.
    pub oidc_sub: Option<String>,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
}

impl RevisionPushClaims {
    /// Build claims for a freshly-minted push token. `ttl_secs` is
    /// clamped to [`MAX_PUSH_TOKEN_TTL_SECS`].
    pub fn new(
        tenant_id: Uuid,
        agent_id: Uuid,
        actor_email: String,
        oidc_sub: Option<String>,
        ttl_secs: u64,
    ) -> Self {
        let now = Utc::now();
        let clamped_ttl = ttl_secs.min(MAX_PUSH_TOKEN_TTL_SECS);
        let exp = now + Duration::seconds(clamped_ttl as i64);
        Self {
            kind: PUSH_TOKEN_KIND.to_string(),
            iss: PUSH_TOKEN_ISSUER.to_string(),
            sub: actor_email.clone(),
            tenant_id,
            agent_id,
            action: PUSH_TOKEN_ACTION.to_string(),
            actor_email,
            oidc_sub,
            iat: now.timestamp(),
            exp: exp.timestamp(),
            jti: Uuid::new_v4().to_string(),
        }
    }

    /// Convenience accessor — wall-clock `exp` as `DateTime<Utc>`.
    pub fn expires_at(&self) -> Option<DateTime<Utc>> {
        DateTime::<Utc>::from_timestamp(self.exp, 0)
    }
}

/// Encode the claims as a JWT signed with HS256 using `signing_key`.
pub fn issue(
    claims: &RevisionPushClaims,
    signing_key: &EncodingKey,
) -> Result<String, AgentumError> {
    jsonwebtoken::encode(
        &Header::new(jsonwebtoken::Algorithm::HS256),
        claims,
        signing_key,
    )
    .map_err(|e| AgentumError::TokenIssuance(format!("push token: {e}")))
}

/// Decode and validate a push-token JWT. Validates signature, `exp`, the
/// constant `kind` and `action` claims, and the `iss` claim.
///
/// The caller must additionally consult the
/// `push_token_revocations` table (migration 135) for the returned
/// `jti` — this function is signature-and-shape only; revocation lookup
/// is a per-request DB read at the route-handler boundary.
pub fn verify(
    token: &str,
    verifying_key: &DecodingKey,
) -> Result<RevisionPushClaims, AgentumError> {
    let mut validation = Validation::new(jsonwebtoken::Algorithm::HS256);
    validation.set_required_spec_claims(&["exp", "iat", "iss", "sub"]);
    validation.set_issuer(&[PUSH_TOKEN_ISSUER]);
    let data = jsonwebtoken::decode::<RevisionPushClaims>(token, verifying_key, &validation)
        .map_err(|e| AgentumError::InvalidToken(format!("push token verify: {e}")))?;
    if data.claims.kind != PUSH_TOKEN_KIND {
        return Err(AgentumError::InvalidToken(format!(
            "not a push token (kind={})",
            data.claims.kind
        )));
    }
    if data.claims.action != PUSH_TOKEN_ACTION {
        return Err(AgentumError::InvalidToken(format!(
            "unexpected push-token action: {}",
            data.claims.action
        )));
    }
    Ok(data.claims)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> (EncodingKey, DecodingKey) {
        let secret = b"unit-test-secret-do-not-use-in-prod-xxxx";
        (
            EncodingKey::from_secret(secret),
            DecodingKey::from_secret(secret),
        )
    }

    #[test]
    fn round_trip_default_ttl() {
        let (enc, dec) = key();
        let claims = RevisionPushClaims::new(
            Uuid::new_v4(),
            Uuid::new_v4(),
            "alice@example.com".into(),
            None,
            DEFAULT_PUSH_TOKEN_TTL_SECS,
        );
        let token = issue(&claims, &enc).expect("issue");
        let decoded = verify(&token, &dec).expect("verify");
        assert_eq!(decoded.kind, PUSH_TOKEN_KIND);
        assert_eq!(decoded.action, PUSH_TOKEN_ACTION);
        assert_eq!(decoded.actor_email, "alice@example.com");
        assert_eq!(decoded.jti, claims.jti);
    }

    #[test]
    fn ttl_is_clamped_to_max() {
        let claims = RevisionPushClaims::new(
            Uuid::new_v4(),
            Uuid::new_v4(),
            "ci@example.com".into(),
            Some("repo:org/agent:ref:refs/heads/main".into()),
            999_999, // >> MAX
        );
        let ttl = claims.exp - claims.iat;
        assert_eq!(
            ttl, MAX_PUSH_TOKEN_TTL_SECS as i64,
            "ttl should clamp to MAX"
        );
    }

    #[test]
    fn ttl_below_max_passes_through() {
        let claims = RevisionPushClaims::new(
            Uuid::new_v4(),
            Uuid::new_v4(),
            "alice@example.com".into(),
            None,
            120,
        );
        assert_eq!(claims.exp - claims.iat, 120);
    }

    #[test]
    fn wrong_kind_rejected() {
        // Hand-mint a JWT with the full claim shape but a non-push
        // `kind` value — verify must still reject after structural
        // decode succeeds.
        let (enc, dec) = key();
        let mut claims = RevisionPushClaims::new(
            Uuid::new_v4(),
            Uuid::new_v4(),
            "alice@example.com".into(),
            None,
            600,
        );
        claims.kind = "agentum-agent".into();
        let token = issue(&claims, &enc).expect("issue");
        let err = verify(&token, &dec).expect_err("must reject");
        match err {
            AgentumError::InvalidToken(msg) => assert!(msg.contains("not a push token"), "{msg}"),
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn expired_token_rejected() {
        let (enc, dec) = key();
        // Build a claim with a long-ago exp.
        let mut claims = RevisionPushClaims::new(
            Uuid::new_v4(),
            Uuid::new_v4(),
            "alice@example.com".into(),
            None,
            60,
        );
        claims.iat = Utc::now().timestamp() - 3_600;
        claims.exp = claims.iat + 60; // expired 59 minutes ago
        let token = issue(&claims, &enc).expect("issue");
        let err = verify(&token, &dec).expect_err("must reject expired");
        assert!(matches!(err, AgentumError::InvalidToken(_)));
    }

    #[test]
    fn wrong_signing_key_rejected() {
        let (enc, _dec_a) = key();
        let dec_b = DecodingKey::from_secret(b"different-secret-xxxxxxxxxxxxxxxxxxxxxxx");
        let claims = RevisionPushClaims::new(
            Uuid::new_v4(),
            Uuid::new_v4(),
            "alice@example.com".into(),
            None,
            60,
        );
        let token = issue(&claims, &enc).expect("issue");
        let err = verify(&token, &dec_b).expect_err("must reject wrong key");
        assert!(matches!(err, AgentumError::InvalidToken(_)));
    }
}
