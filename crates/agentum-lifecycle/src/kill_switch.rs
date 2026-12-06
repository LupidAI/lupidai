use std::sync::Arc;

use agentum_audit::FlightRecorder;
use agentum_authn::RevocationBlocklist;
use agentum_core::{
    models::{
        agent::AgentStatus,
        audit::{AuditEvent, AuditEventType},
    },
    AgentumError,
};
use agentum_identity::AgentRegistry;

use crate::state_machine::validate_transition;

pub struct KillSwitch {
    registry: Arc<AgentRegistry>,
    blocklist: Arc<RevocationBlocklist>,
    recorder: Arc<FlightRecorder>,
}

impl KillSwitch {
    pub fn new(
        registry: Arc<AgentRegistry>,
        blocklist: Arc<RevocationBlocklist>,
        recorder: Arc<FlightRecorder>,
        _pool: sqlx::AnyPool,
    ) -> Self {
        Self {
            registry,
            blocklist,
            recorder,
        }
    }

    /// Emergency kill: revoke all JWTs → decommission agent (terminal) → emit audit event.
    ///
    /// Kill transitions the agent to `Decommissioned` (not merely `Quarantined`).
    /// Decommissioned is a terminal state — no valid outgoing transitions exist, so a
    /// "killed" agent cannot be accidentally re-activated. This is distinct from quarantine
    /// which is a recoverable hold state.
    ///
    /// Target SLA: <3 seconds end-to-end.
    pub async fn kill(&self, agent_id: &str, reason: &str) -> Result<usize, AgentumError> {
        let uuid = uuid::Uuid::parse_str(agent_id)?;
        let agent = self.registry.lookup(&uuid).await?;

        // Validate the transition first — works from Active, Suspended, or Quarantined.
        validate_transition(&agent.status, &AgentStatus::Decommissioned)?;

        // Step 1: revoke all active session JWTs
        let revoked = self
            .blocklist
            .revoke_all_for_agent(agent_id, "emergency_kill_switch")
            .await?;

        // Step 2: decommission agent (terminal state — cannot be re-activated)
        self.registry
            .update_status(&uuid, AgentStatus::Decommissioned)
            .await?;

        // Step 3: emit audit event
        self.recorder
            .emit(AuditEvent {
                agent_id: agent_id.to_string(),
                event_type: AuditEventType::EmergencyRevocation,
                actor: reason.to_string(), // caller passes actor as reason in some flows
                outcome: "decommissioned".to_string(),
                detail: serde_json::json!({
                    "reason": reason,
                    "sessions_revoked": revoked,
                    "terminal": true,
                }),
                ..AuditEvent::default()
            })
            .await;

        tracing::warn!(agent_id, revoked, reason, "emergency kill switch activated");

        Ok(revoked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_audit::DbAuditStore;
    use agentum_core::models::agent::{AgentStatus, RegisterAgentRequest, TrustLevel};
    use agentum_identity::{AgentRegistry, CredentialEncryptor};

    async fn test_pool() -> sqlx::AnyPool {
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .unwrap();
        // Create an isolated schema for this test run
        let schema = format!("test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(&format!("SET search_path TO \"{schema}\""))
            .execute(&pool)
            .await
            .unwrap();
        for sql in [
            "CREATE TABLE IF NOT EXISTS agents (agent_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL DEFAULT \'00000000-0000-0000-0000-000000000001\', name TEXT NOT NULL, owner_email TEXT NOT NULL, purpose TEXT NOT NULL DEFAULT '', framework TEXT NOT NULL DEFAULT 'custom', declared_tools TEXT NOT NULL DEFAULT '[]', data_classes TEXT NOT NULL DEFAULT '[]', trust_level TEXT NOT NULL DEFAULT 'medium', status TEXT NOT NULL DEFAULT 'active', version INTEGER NOT NULL DEFAULT 1, public_key_pem TEXT NOT NULL, private_key_enc TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, last_active TEXT, shared_user_model BOOLEAN NOT NULL DEFAULT FALSE, capabilities TEXT NOT NULL DEFAULT '{}', auth_mode TEXT NOT NULL DEFAULT 'authenticated')",
            "CREATE TABLE IF NOT EXISTS revocation_blocklist (jti TEXT PRIMARY KEY, revoked_at TEXT, reason TEXT)",
            "CREATE TABLE IF NOT EXISTS sessions (session_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL DEFAULT \'00000000-0000-0000-0000-000000000001\', agent_id TEXT NOT NULL, jwt_jti TEXT NOT NULL, source_ip TEXT, started_at TEXT NOT NULL, ended_at TEXT, status TEXT NOT NULL DEFAULT 'active')",
            "CREATE TABLE IF NOT EXISTS audit_events (event_id TEXT PRIMARY KEY, event_type TEXT NOT NULL, ts TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, tenant_id TEXT NOT NULL DEFAULT \'00000000-0000-0000-0000-000000000001\', agent_id TEXT, session_id TEXT, actor TEXT, tool TEXT, resource TEXT, outcome TEXT, rule_id TEXT, risk_score REAL DEFAULT 0.0, detail TEXT DEFAULT '{}', user_id TEXT, user_email TEXT, user_trust TEXT, resource_id TEXT)",
            // AgentRegistry::agent_select LEFT JOINs projects.
            "ALTER TABLE agents ADD COLUMN IF NOT EXISTS project_id UUID",
            "CREATE TABLE IF NOT EXISTS projects (project_id UUID PRIMARY KEY, workspace_id UUID, tenant_id TEXT NOT NULL, name TEXT NOT NULL DEFAULT '', slug TEXT NOT NULL DEFAULT '', archetype TEXT NOT NULL DEFAULT '', agent_id TEXT, deleted_at TIMESTAMPTZ, delete_purge_after TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        pool
    }

    #[tokio::test]
    async fn kill_decommissions_active_agent() {
        let pool = test_pool().await;
        let (encryptor, _) = CredentialEncryptor::generate();
        let registry = Arc::new(AgentRegistry::new(pool.clone(), encryptor));

        let (agent, _jwt) = registry
            .register(
                RegisterAgentRequest {
                    name: "kill-test-agent".to_string(),
                    owner_email: "op@example.com".to_string(),
                    purpose: "testing".to_string(),
                    framework: "custom".to_string(),
                    declared_tools: vec![],
                    data_classes: vec![],
                    trust_level: Some(TrustLevel::Medium),
                    policy_profile: None,
                    shared_user_model: false,
                    auth_mode: Default::default(),
                    capabilities: Default::default(),
                    mint_scoped_key: None,
                    scoped_key_expires_at: None,
                },
                agentum_core::SYSTEM_TENANT_ID_STR,
            )
            .await
            .unwrap();

        // Activate agent first (Provisioning → Active)
        registry
            .update_status(&agent.agent_id, AgentStatus::Active)
            .await
            .unwrap();

        let blocklist = Arc::new(
            RevocationBlocklist::load_from_db(pool.clone())
                .await
                .unwrap(),
        );
        let audit_store = Arc::new(DbAuditStore::new(pool.clone()));
        let recorder = Arc::new(FlightRecorder::new(audit_store));
        let ks = KillSwitch::new(registry.clone(), blocklist, recorder, pool.clone());

        let agent_id_str = agent.agent_id.to_string();
        let revoked = ks.kill(&agent_id_str, "test kill").await.unwrap();
        // No active sessions, so 0 revoked
        assert_eq!(revoked, 0);

        // Agent should be decommissioned (terminal state — cannot be re-activated)
        let updated = registry.lookup(&agent.agent_id).await.unwrap();
        assert_eq!(updated.status, AgentStatus::Decommissioned);
    }

    #[tokio::test]
    async fn kill_decommissioned_agent_fails() {
        let pool = test_pool().await;
        let (encryptor, _) = CredentialEncryptor::generate();
        let registry = Arc::new(AgentRegistry::new(pool.clone(), encryptor));

        let (agent, _) = registry
            .register(
                RegisterAgentRequest {
                    name: "decom-agent".to_string(),
                    owner_email: "op@example.com".to_string(),
                    purpose: "testing".to_string(),
                    framework: "custom".to_string(),
                    declared_tools: vec![],
                    data_classes: vec![],
                    trust_level: None,
                    policy_profile: None,
                    shared_user_model: false,
                    auth_mode: Default::default(),
                    capabilities: Default::default(),
                    mint_scoped_key: None,
                    scoped_key_expires_at: None,
                },
                agentum_core::SYSTEM_TENANT_ID_STR,
            )
            .await
            .unwrap();

        // Decommission the agent (Active → Decommissioned is valid)
        registry
            .update_status(&agent.agent_id, AgentStatus::Decommissioned)
            .await
            .unwrap();

        let blocklist = Arc::new(
            RevocationBlocklist::load_from_db(pool.clone())
                .await
                .unwrap(),
        );
        let audit_store = Arc::new(DbAuditStore::new(pool.clone()));
        let recorder = Arc::new(FlightRecorder::new(audit_store));
        let ks = KillSwitch::new(registry, blocklist, recorder, pool.clone());

        // Decommissioned → Quarantined is not a valid transition
        let result = ks.kill(&agent.agent_id.to_string(), "test").await;
        assert!(result.is_err());
    }
}
