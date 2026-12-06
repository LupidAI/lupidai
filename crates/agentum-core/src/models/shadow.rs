use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct ShadowAgent {
    pub shadow_id: String,
    pub source_ip: Option<String>,
    pub detected_framework: Option<String>,
    pub endpoint: Option<String>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub request_count: i64,
    pub promoted: bool,
}
