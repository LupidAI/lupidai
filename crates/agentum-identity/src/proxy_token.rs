use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Claims embedded in an encrypted proxy_token. Unlike the full JWT `AgentClaims`
/// (in passport.rs), this struct carries only the minimum fields needed for
/// gateway authentication — no tools, trust level, or delegation chains.
/// The gateway looks up the full agent record from the registry when it needs
/// those fields.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProxyTokenClaims {
    pub agent_id: Uuid,
    pub tenant_id: String,
    pub session_id: Uuid,
    pub issued_at: i64,
    pub expires_at: i64,
}

impl ProxyTokenClaims {
    pub fn is_expired(&self) -> bool {
        Utc::now().timestamp() > self.expires_at
    }
}
