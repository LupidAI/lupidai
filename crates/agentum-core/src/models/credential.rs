use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum CredentialType {
    ApiKey,
    OAuthToken,
    ServiceAccountKey,
    Custom,
}

impl std::fmt::Display for CredentialType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CredentialType::ApiKey => write!(f, "api_key"),
            CredentialType::OAuthToken => write!(f, "oauth_token"),
            CredentialType::ServiceAccountKey => write!(f, "service_account_key"),
            CredentialType::Custom => write!(f, "custom"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Credential {
    pub cred_id: Uuid,
    pub agent_id: Uuid,
    pub service_name: String,
    pub cred_type: CredentialType,
    pub encrypted_value: String,
    pub last_rotated: Option<DateTime<Utc>>,
    pub expiry: Option<DateTime<Utc>>,
    pub rotation_days: i32,
    pub status: String,
}
