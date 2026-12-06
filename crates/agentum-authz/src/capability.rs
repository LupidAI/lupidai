use agentum_core::AgentumError;
use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityToken {
    pub sub: String, // agent_id
    pub session_id: String,
    pub allowed_tools: Vec<String>, // Cedar-evaluated; supports wildcards (e.g. "stripe.*")
    pub data_classes: Vec<String>,
    pub delegation_depth: u8,
    pub delegated_from: Option<String>,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
}

pub struct CapabilityTokenIssuer {
    encoding_key: EncodingKey,
    decoding_key: DecodingKey,
}

impl CapabilityTokenIssuer {
    /// Create from a raw HMAC secret (hex-encoded or raw bytes).
    pub fn from_secret(secret: &[u8]) -> Self {
        Self {
            encoding_key: EncodingKey::from_secret(secret),
            decoding_key: DecodingKey::from_secret(secret),
        }
    }

    pub fn from_hex(hex_str: &str) -> Result<Self, AgentumError> {
        let bytes = hex::decode(hex_str)
            .map_err(|e| AgentumError::EncryptionError(format!("invalid hex: {e}")))?;
        Ok(Self::from_secret(&bytes))
    }

    /// Issue a capability token signed by Agentum's own HMAC key (not the agent's Ed25519 key).
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        &self,
        agent_id: &str,
        session_id: &str,
        allowed_tools: Vec<String>,
        data_classes: Vec<String>,
        ttl_minutes: i64,
        delegated_from: Option<String>,
        delegation_depth: u8,
    ) -> Result<String, AgentumError> {
        let now = Utc::now();
        let claims = CapabilityToken {
            sub: agent_id.to_string(),
            session_id: session_id.to_string(),
            allowed_tools,
            data_classes,
            delegation_depth,
            delegated_from,
            iat: now.timestamp(),
            exp: (now + Duration::minutes(ttl_minutes)).timestamp(),
            jti: Uuid::new_v4().to_string(),
        };
        encode(&Header::new(Algorithm::HS256), &claims, &self.encoding_key)
            .map_err(|e| AgentumError::TokenIssuance(e.to_string()))
    }

    pub fn verify(&self, token: &str) -> Result<CapabilityToken, AgentumError> {
        let mut validation = Validation::new(Algorithm::HS256);
        validation.validate_exp = true;
        validation.validate_nbf = true;
        decode::<CapabilityToken>(token, &self.decoding_key, &validation)
            .map(|t| t.claims)
            .map_err(|e| AgentumError::InvalidToken(e.to_string()))
    }

    /// Check if a requested tool is within this token's allowed scope.
    /// Supports wildcard suffixes: "stripe.*" matches "stripe.charges.read".
    pub fn tool_allowed(token: &CapabilityToken, tool: &str) -> bool {
        token.allowed_tools.iter().any(|t| {
            if let Some(prefix) = t.strip_suffix(".*") {
                tool.starts_with(prefix)
            } else {
                t == tool
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn issuer() -> CapabilityTokenIssuer {
        CapabilityTokenIssuer::from_secret(b"super-secret-test-key-32-bytes!!")
    }

    #[test]
    fn issue_and_verify() {
        let issuer = issuer();
        let token = issuer
            .issue(
                "agent-123",
                "sess-456",
                vec!["stripe.charges.read".into(), "s3.*".into()],
                vec!["PII".into()],
                30,
                None,
                0,
            )
            .unwrap();

        let claims = issuer.verify(&token).unwrap();
        assert_eq!(claims.sub, "agent-123");
        assert_eq!(claims.session_id, "sess-456");
        assert_eq!(claims.delegation_depth, 0);
    }

    #[test]
    fn expired_token_is_rejected() {
        // Issue a token with ttl_minutes = 0 to get an already-expired token,
        // then verify the validator rejects it.
        let issuer = issuer();
        // Manually craft a token with exp in the past
        let now = chrono::Utc::now();
        let claims = CapabilityToken {
            sub: "agent-exp".into(),
            session_id: "sess-exp".into(),
            allowed_tools: vec![],
            data_classes: vec![],
            delegation_depth: 0,
            delegated_from: None,
            iat: (now - chrono::Duration::hours(2)).timestamp(),
            exp: (now - chrono::Duration::hours(1)).timestamp(),
            jti: "jti-exp".into(),
        };
        use jsonwebtoken::{encode, Algorithm, Header};
        let token = encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &issuer.encoding_key,
        )
        .unwrap();
        assert!(
            issuer.verify(&token).is_err(),
            "expired capability token must be rejected"
        );
    }

    #[test]
    fn tool_allowed_exact() {
        let token = CapabilityToken {
            sub: "a".into(),
            session_id: "s".into(),
            allowed_tools: vec!["stripe.charges.read".into()],
            data_classes: vec![],
            delegation_depth: 0,
            delegated_from: None,
            iat: 0,
            exp: i64::MAX,
            jti: "j".into(),
        };
        assert!(CapabilityTokenIssuer::tool_allowed(
            &token,
            "stripe.charges.read"
        ));
        assert!(!CapabilityTokenIssuer::tool_allowed(
            &token,
            "stripe.charges.write"
        ));
    }

    #[test]
    fn tool_allowed_wildcard() {
        let token = CapabilityToken {
            sub: "a".into(),
            session_id: "s".into(),
            allowed_tools: vec!["stripe.*".into()],
            data_classes: vec![],
            delegation_depth: 0,
            delegated_from: None,
            iat: 0,
            exp: i64::MAX,
            jti: "j".into(),
        };
        assert!(CapabilityTokenIssuer::tool_allowed(
            &token,
            "stripe.charges.read"
        ));
        assert!(CapabilityTokenIssuer::tool_allowed(
            &token,
            "stripe.payouts.list"
        ));
        assert!(!CapabilityTokenIssuer::tool_allowed(&token, "s3.GetObject"));
    }
}
