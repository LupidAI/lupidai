use std::collections::BTreeMap;

use chrono::Utc;
use ed25519_dalek::{SigningKey, VerifyingKey};
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use agentum_core::{models::agent::Agent, AgentumError};

/// Default lifetime stamped onto a freshly-issued session JWT's `exp` claim.
///
/// Set well below `agentum_authn::blocklist::MAX_JWT_TTL_SECS` (7 days) so
/// JTIs in the blocklist always cover the maximum JWT lifetime. 24 h is
/// long enough that a session pool reuses the same row across a normal
/// workday but short enough that a stolen token has a hard upper bound
/// even if blocklist replication lags.
pub const DEFAULT_SESSION_JWT_TTL_SECS: i64 = 24 * 3600;

/// Trust level for a session-bound end user.
///
/// `Trusted` — the SDK caller asserted `{id, email}` via an API-key-authenticated
/// call; Agentum trusts the webapp's own auth layer. Appropriate for the common
/// pattern where the webapp already authenticated the user session.
///
/// `Verified` — the SDK forwarded an end-user JWT and Agentum cryptographically
/// verified the signature, `exp`, `aud`, and `iss` against the tenant's configured
/// IdP (`tenant_idp_config`). Use for regulated surfaces where Cedar policies
/// must not accept a forgeable user claim.
///
/// `Service` — the session is initiated by a non-human identity (GitHub webhook,
/// scheduled task, CI bot). The caller asserts a service name; Agentum does not
/// verify it beyond the API-key tenant boundary. Cedar policies gate these
/// sessions on `context.user.trust == "service"` + `context.user.id == "ci-bot"`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum UserTrust {
    Trusted,
    Verified,
    Service,
}

impl UserTrust {
    pub fn as_str(&self) -> &'static str {
        match self {
            UserTrust::Trusted => "trusted",
            UserTrust::Verified => "verified",
            UserTrust::Service => "service",
        }
    }
}

/// End-user identity bound to a session. Carried in `AgentClaims.user` and
/// projected into the Cedar `context.user` record at enforcement time.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionUser {
    pub id: String,
    pub email: String,
    pub trust: UserTrust,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentClaims {
    pub sub: String,
    pub agent_id: String,
    /// Tenant that owns this agent. Added in the multi-tenancy release.
    /// `#[serde(default)]` ensures tokens issued before this field existed
    /// still deserialize successfully — old tokens get an empty string,
    /// which the verifier treats as the system tenant.
    #[serde(default)]
    pub tenant_id: String,
    pub session_id: String,
    pub allowed_tools: Vec<String>,
    pub data_classes_cleared: Vec<String>,
    pub trust_level: String,
    pub delegated_from: Option<String>,
    /// End-user bound to this session, if any. `None` means the session was
    /// minted without user binding — Cedar policies referencing `context.user.*`
    /// will evaluate the attribute as absent (deny by default when using
    /// `context.user has email`-style guards).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<SessionUser>,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
}

pub struct AgentPassport {
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
}

impl AgentPassport {
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();
        Self {
            signing_key,
            verifying_key,
        }
    }

    pub fn public_key_pem(&self) -> String {
        use ed25519_dalek::pkcs8::spki::EncodePublicKey;
        self.verifying_key
            .to_public_key_pem(pkcs8::LineEnding::LF)
            .expect("valid key encoding")
    }

    pub fn private_key_bytes(&self) -> Vec<u8> {
        self.signing_key.to_bytes().to_vec()
    }

    /// Return the PKCS#8 PEM-encoded private key, suitable for use with
    /// `jsonwebtoken::EncodingKey::from_ed_pem`.
    pub fn private_key_pem(&self) -> Result<String, AgentumError> {
        use ed25519_dalek::pkcs8::EncodePrivateKey;
        let pkcs8_pem = self
            .signing_key
            .to_pkcs8_pem(pkcs8::LineEnding::LF)
            .map_err(|e| AgentumError::InvalidKey(e.to_string()))?;
        Ok(pkcs8_pem.to_string())
    }

    pub fn from_private_bytes(bytes: &[u8]) -> Result<Self, AgentumError> {
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| AgentumError::InvalidKey("expected 32 bytes".into()))?;
        let signing_key = SigningKey::from_bytes(&arr);
        let verifying_key = signing_key.verifying_key();
        Ok(Self {
            signing_key,
            verifying_key,
        })
    }

    /// Issue a session JWT.
    ///
    /// `exp` is set to `iat + DEFAULT_SESSION_JWT_TTL_SECS` (24 h). The
    /// authoritative invalidation channel remains the JWT blocklist —
    /// `verify_jwt()` keeps `validate_exp = false` and the verifier in
    /// `agentum-authn` does its own manual check (`exp > 0 && exp <= now`).
    ///
    /// Why a real `exp` matters: SDK-side session pools (the Express
    /// middleware in `@agentum-testing-soemthing/sdk`, Python equivalents,
    /// etc.) decode `exp` to decide whether to reuse a cached session. If
    /// the field is `0`, every client treats the session as already-expired
    /// at issuance and mints a brand-new session on every request, leaving
    /// thousands of orphan ACTIVE rows in the `sessions` table per user
    /// (observed: 1089 sessions for one user across one afternoon).
    /// Stamping a real expiry lets clients reuse the session for 24 h.
    /// The blocklist still wins on revocation, so security is unchanged.
    ///
    /// Returns `(jwt_string, jti, claims)` so callers have the JTI and the
    /// already-constructed claims without needing to re-parse the token.
    pub fn issue_session_jwt(
        &self,
        agent: &Agent,
        session_id: &str,
        allowed_tools: Vec<String>,
        user: Option<SessionUser>,
    ) -> Result<(String, String, AgentClaims), AgentumError> {
        // Most callers don't care which JTI is used. Generate a fresh one
        // and delegate. Callers that need to commit a JTI to storage
        // before issuing the JWT (e.g. the idempotent-session path in
        // `routes/sessions.rs::start_session`) use the `_with_jti`
        // variant below to make the JTI deterministic with their DB row.
        let jti = Uuid::new_v4().to_string();
        let (jwt, claims) =
            self.issue_session_jwt_with_jti(agent, session_id, &jti, allowed_tools, user)?;
        Ok((jwt, jti, claims))
    }

    /// Same as [`Self::issue_session_jwt`] but with a caller-supplied JTI.
    ///
    /// Used by the idempotent-session path: the route handler generates a
    /// JTI and a session UUID, atomically commits the JTI to the
    /// `sessions.jwt_jti` column via [`SessionManager::find_or_start`],
    /// and only then issues the JWT bearing that exact JTI. This keeps
    /// the row's JTI and the bearer JWT's JTI in lockstep through the
    /// idempotent-rotation case (where the row's session_id may differ
    /// from a tentative one the caller generated up-front).
    pub fn issue_session_jwt_with_jti(
        &self,
        agent: &Agent,
        session_id: &str,
        jti: &str,
        allowed_tools: Vec<String>,
        user: Option<SessionUser>,
    ) -> Result<(String, AgentClaims), AgentumError> {
        let now = Utc::now();

        let claims = AgentClaims {
            sub: format!("agent:{}:{}", agent.name, session_id),
            agent_id: agent.agent_id.to_string(),
            tenant_id: agent.tenant_id.clone(),
            session_id: session_id.to_string(),
            allowed_tools,
            data_classes_cleared: agent.data_classes.clone(),
            trust_level: agent.trust_level.to_string(),
            delegated_from: None,
            user,
            iat: now.timestamp(),
            exp: now.timestamp() + DEFAULT_SESSION_JWT_TTL_SECS,
            jti: jti.to_string(),
        };

        // jsonwebtoken EdDSA requires PKCS#8 PEM private key
        use ed25519_dalek::pkcs8::EncodePrivateKey;
        let pkcs8_pem = self
            .signing_key
            .to_pkcs8_pem(pkcs8::LineEnding::LF)
            .map_err(|e| AgentumError::InvalidKey(e.to_string()))?;
        let encoding_key = EncodingKey::from_ed_pem(pkcs8_pem.as_bytes())
            .map_err(|e| AgentumError::TokenIssuance(e.to_string()))?;
        let jwt = encode(&Header::new(Algorithm::EdDSA), &claims, &encoding_key)
            .map_err(|e| AgentumError::TokenIssuance(e.to_string()))?;
        Ok((jwt, claims))
    }

    pub fn verify_jwt(&self, token: &str) -> Result<AgentClaims, AgentumError> {
        // Use the PEM public key we already compute
        let pem = self.public_key_pem();
        let decoding_key = DecodingKey::from_ed_pem(pem.as_bytes())
            .map_err(|e| AgentumError::InvalidKey(e.to_string()))?;
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.validate_exp = false;
        validation.validate_nbf = false;
        decode::<AgentClaims>(token, &decoding_key, &validation)
            .map(|d| d.claims)
            .map_err(|e| AgentumError::InvalidToken(e.to_string()))
    }

    /// Verify a JWT using a raw PEM public key string (from the registry).
    pub fn verify_jwt_with_pem(
        token: &str,
        public_key_pem: &str,
    ) -> Result<AgentClaims, AgentumError> {
        let decoding_key = DecodingKey::from_ed_pem(public_key_pem.as_bytes())
            .map_err(|e| AgentumError::InvalidKey(e.to_string()))?;
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.validate_exp = false;
        validation.validate_nbf = false;
        decode::<AgentClaims>(token, &decoding_key, &validation)
            .map(|d| d.claims)
            .map_err(|e| AgentumError::InvalidToken(e.to_string()))
    }

    /// Verify a JWT using a pre-parsed [`DecodingKey`] (avoids PEM re-parsing).
    /// Intended for use with a cached key to eliminate ~50-200µs of PEM decode
    /// overhead on every request.
    pub fn verify_jwt_with_key(
        token: &str,
        key: &DecodingKey,
    ) -> Result<AgentClaims, AgentumError> {
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.validate_exp = false;
        validation.validate_nbf = false;
        decode::<AgentClaims>(token, key, &validation)
            .map(|d| d.claims)
            .map_err(|e| AgentumError::InvalidToken(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_core::models::agent::{AgentStatus, TrustLevel};

    fn make_agent(trust: TrustLevel) -> Agent {
        Agent {
            agent_id: Uuid::new_v4(),
            tenant_id: agentum_core::SYSTEM_TENANT_ID_STR.into(),
            name: "test-agent".into(),
            owner_email: "owner@example.com".into(),
            purpose: "testing".into(),
            framework: "custom".into(),
            declared_tools: vec!["tool.read".into()],
            data_classes: vec!["PII".into()],
            trust_level: trust,
            status: AgentStatus::Active,
            version: 1,
            public_key_pem: String::new(),
            shared_user_model: false,
            auth_mode: Default::default(),
            capabilities: Default::default(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            last_active: None,
            workspace_archived_at: None,
            governance_posture: None,
        }
    }

    #[test]
    fn generate_and_verify() {
        let passport = AgentPassport::generate();
        let agent = make_agent(TrustLevel::Medium);
        let session_id = Uuid::new_v4().to_string();
        let (jwt, _jti, _claims) = passport
            .issue_session_jwt(&agent, &session_id, vec!["tool.read".into()], None)
            .unwrap();
        let claims = passport.verify_jwt(&jwt).unwrap();
        assert_eq!(claims.agent_id, agent.agent_id.to_string());
        assert_eq!(claims.session_id, session_id);
        assert_eq!(claims.trust_level, "medium");
        assert!(claims.user.is_none());
    }

    #[test]
    fn roundtrip_from_bytes() {
        let passport = AgentPassport::generate();
        let bytes = passport.private_key_bytes();
        let restored = AgentPassport::from_private_bytes(&bytes).unwrap();
        let agent = make_agent(TrustLevel::High);
        let (jwt, _, _) = restored
            .issue_session_jwt(&agent, "sess-123", vec![], None)
            .unwrap();
        passport.verify_jwt(&jwt).unwrap();
    }

    #[test]
    fn tokens_carry_real_expiry() {
        let passport = AgentPassport::generate();
        let agent = make_agent(TrustLevel::Medium);
        let before = chrono::Utc::now().timestamp();
        let (jwt, _, _) = passport
            .issue_session_jwt(&agent, "s1", vec![], None)
            .unwrap();
        let after = chrono::Utc::now().timestamp();
        let claims = passport.verify_jwt(&jwt).unwrap();
        // exp is iat + DEFAULT_SESSION_JWT_TTL_SECS, where iat is captured
        // somewhere inside [before, after]. Bounds check rather than ==
        // because the test's clock readings straddle the call.
        assert!(
            claims.exp >= before + DEFAULT_SESSION_JWT_TTL_SECS
                && claims.exp <= after + DEFAULT_SESSION_JWT_TTL_SECS,
            "exp ({}) not in [{}, {}]",
            claims.exp,
            before + DEFAULT_SESSION_JWT_TTL_SECS,
            after + DEFAULT_SESSION_JWT_TTL_SECS,
        );
        // iat must come before exp by exactly the configured TTL.
        assert_eq!(claims.exp - claims.iat, DEFAULT_SESSION_JWT_TTL_SECS);
    }

    #[test]
    fn session_user_round_trips_through_jwt() {
        let passport = AgentPassport::generate();
        let agent = make_agent(TrustLevel::Medium);
        let mut attrs = BTreeMap::new();
        attrs.insert("role".into(), "admin".into());
        let user = SessionUser {
            id: "user_123".into(),
            email: "alice@corp.example".into(),
            trust: UserTrust::Verified,
            attributes: attrs.clone(),
        };
        let (jwt, _, _) = passport
            .issue_session_jwt(&agent, "sess-u", vec![], Some(user.clone()))
            .unwrap();
        let claims = passport.verify_jwt(&jwt).unwrap();
        let round = claims.user.expect("user claim present");
        assert_eq!(round.id, user.id);
        assert_eq!(round.email, user.email);
        assert_eq!(round.trust, UserTrust::Verified);
        assert_eq!(round.attributes, attrs);
    }

    #[test]
    fn trusted_mode_serializes_with_lowercase_trust_tag() {
        let passport = AgentPassport::generate();
        let agent = make_agent(TrustLevel::Low);
        let user = SessionUser {
            id: "u".into(),
            email: "e@example.com".into(),
            trust: UserTrust::Trusted,
            attributes: BTreeMap::new(),
        };
        let (jwt, _, _) = passport
            .issue_session_jwt(&agent, "s", vec![], Some(user))
            .unwrap();
        // Decode the middle segment to raw JSON to assert on-wire shape.
        let payload_b64 = jwt.split('.').nth(1).unwrap();
        use base64::Engine;
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload_b64)
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(v["user"]["trust"], "trusted");
    }
}
