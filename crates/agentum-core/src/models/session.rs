use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    Active,
    Ended,
}

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct AgentSession {
    pub session_id: Uuid,
    pub agent_id: Uuid,
    pub jwt_jti: String,
    pub source_ip: Option<String>,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_trust: Option<String>,
    /// Link to the canonical user registry (`agent_users` table).
    /// `None` for sessions created before migration 096 and for unresolvable
    /// canonical-user lookups. Carried onto every tool-call audit event by
    /// `sdk_evaluate_tool_call` so behavioral metrics can group by user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_user_id: Option<Uuid>,
    /// Workspace scope resolved at session start via `AgentResolver`.
    /// `None` for historical sessions and sessions for agents not yet attached
    /// to a project. Mirrors `audit_events.workspace_id` semantics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Project scope resolved at session start via `AgentResolver`.
    /// `None` for historical sessions and sessions for agents not yet attached
    /// to a project. Mirrors `audit_events.project_id` semantics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
}
