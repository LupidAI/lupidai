use chrono::Utc;
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use agentum_core::AgentumError;

/// JWT claims embedded in a delegation token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelegationClaims {
    /// Subject: the delegate agent (acting on behalf of delegator)
    pub sub: String,
    /// Issuer: the delegating agent
    pub iss: String,
    /// JWT ID — unique per token
    pub jti: String,
    /// Issued-at (unix seconds)
    pub iat: i64,
    /// Expiry (unix seconds)
    pub exp: i64,
    /// The original principal (first link in the chain)
    pub delegator: String,
    /// How many hops deep this delegation is (starts at 1)
    pub depth: u32,
    /// Maximum allowed depth (enforced by verifier)
    pub max_depth: u32,
    /// Scopes granted by this delegation
    pub scopes: Vec<String>,
    /// Optional session context for traceability
    pub session_id: Option<String>,
}

pub struct DelegationIssuer {
    max_depth: u32,
}

impl DelegationIssuer {
    /// Create with a configurable max chain depth (default: 3).
    pub fn new(max_depth: u32) -> Self {
        Self { max_depth }
    }

    /// Issue a delegation token. The private key PEM belongs to the delegator agent.
    /// `ttl_seconds` defaults to 3600 (1 hour) if None.
    ///
    /// `current_depth` is 0 for a fresh delegation (producing a token with `depth = 1`).
    /// For re-delegation pass the `depth` from the incoming token as `current_depth`.
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        &self,
        delegator_id: &str,
        delegate_id: &str,
        private_key_pem: &str,
        scopes: Vec<String>,
        session_id: Option<String>,
        ttl_seconds: Option<u64>,
        current_depth: u32,
    ) -> Result<String, AgentumError> {
        let new_depth = current_depth + 1;
        if new_depth > self.max_depth {
            return Err(AgentumError::PolicyParse(
                "delegation depth exceeds maximum".into(),
            ));
        }

        let now = Utc::now();
        let ttl = ttl_seconds.unwrap_or(3600);
        // Clamp TTL to i64::MAX to prevent overflow on unbounded u64 values.
        // In practice delegation TTLs are at most a few hours; any value > 100 years
        // is a configuration error that we cap rather than let wrap silently.
        let ttl_i64 = i64::try_from(ttl).unwrap_or(i64::MAX);
        let exp = now.timestamp().saturating_add(ttl_i64);

        let claims = DelegationClaims {
            sub: delegate_id.to_string(),
            iss: delegator_id.to_string(),
            jti: Uuid::new_v4().to_string(),
            iat: now.timestamp(),
            exp,
            delegator: delegator_id.to_string(),
            depth: new_depth,
            max_depth: self.max_depth,
            scopes,
            session_id,
        };

        let key = EncodingKey::from_ed_pem(private_key_pem.as_bytes())
            .map_err(|e| AgentumError::InvalidKey(e.to_string()))?;
        let header = Header::new(Algorithm::EdDSA);
        let token = encode(&header, &claims, &key)
            .map_err(|e| AgentumError::TokenIssuance(e.to_string()))?;

        Ok(token)
    }

    /// Verify a delegation token with the delegator's public key PEM.
    pub fn verify(
        &self,
        token: &str,
        public_key_pem: &str,
    ) -> Result<DelegationClaims, AgentumError> {
        let key = DecodingKey::from_ed_pem(public_key_pem.as_bytes())
            .map_err(|e| AgentumError::InvalidKey(e.to_string()))?;
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.validate_exp = true;
        validation.validate_nbf = true;
        // Do not call set_issuer — leaving iss = None accepts any issuer.
        // In jsonwebtoken 9.x, set_issuer(&[]) creates an empty whitelist
        // that rejects every token, which is the opposite of the intent.

        let data = decode::<DelegationClaims>(token, &key, &validation)
            .map_err(|e| AgentumError::InvalidToken(e.to_string()))?;

        let claims = data.claims;

        // Enforce depth invariant even on tokens that were somehow issued above
        // the configured ceiling of this issuer instance.
        if claims.depth > claims.max_depth {
            return Err(AgentumError::InvalidToken(
                "delegation token depth exceeds its own max_depth".into(),
            ));
        }

        Ok(claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_identity::AgentPassport;

    #[test]
    fn delegation_issue_and_verify_roundtrip() {
        let passport = AgentPassport::generate();
        let private_key_pem = passport.private_key_pem().unwrap();
        let public_key_pem = passport.public_key_pem();

        let issuer = DelegationIssuer::new(3);
        let token = issuer
            .issue(
                "agent-a",
                "agent-b",
                &private_key_pem,
                vec!["tool.read".into()],
                None,
                Some(300),
                0,
            )
            .unwrap();

        let claims = issuer.verify(&token, &public_key_pem).unwrap();
        assert_eq!(claims.sub, "agent-b");
        assert_eq!(claims.depth, 1);
    }
}
