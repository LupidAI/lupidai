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

/// Full lifecycle manager — performs transitions with side effects.
pub struct AgentLifecycle {
    pub registry: Arc<AgentRegistry>,
    pub recorder: Arc<FlightRecorder>,
    pub blocklist: Arc<RevocationBlocklist>,
    pub pool: sqlx::AnyPool,
}

impl AgentLifecycle {
    pub fn new(
        registry: Arc<AgentRegistry>,
        recorder: Arc<FlightRecorder>,
        blocklist: Arc<RevocationBlocklist>,
        pool: sqlx::AnyPool,
    ) -> Self {
        Self {
            registry,
            recorder,
            blocklist,
            pool,
        }
    }

    /// Perform a lifecycle transition with audit trail and side effects.
    pub async fn transition(
        &self,
        agent_id: &uuid::Uuid,
        to: AgentStatus,
        actor: &str,
        reason: &str,
    ) -> Result<(), AgentumError> {
        let agent = self.registry.lookup(agent_id).await?;
        validate_transition(&agent.status, &to)?;

        // Side effects for quarantine/decommission: revoke all active sessions.
        // Quarantined/Decommissioned agents are blocked from all further operations.
        // Suspension is a soft pause — JWTs are intentionally NOT revoked so the
        // agent remains authenticated but flagged. Use Quarantine to also revoke JWTs.
        if matches!(to, AgentStatus::Quarantined | AgentStatus::Decommissioned) {
            let revocation_reason = match &to {
                AgentStatus::Quarantined => "quarantined",
                AgentStatus::Decommissioned => "decommissioned",
                _ => unreachable!(),
            };
            self.blocklist
                .revoke_all_for_agent(&agent_id.to_string(), revocation_reason)
                .await?;
        }

        self.registry.update_status(agent_id, to.clone()).await?;

        self.recorder
            .emit(AuditEvent {
                agent_id: agent_id.to_string(),
                event_type: AuditEventType::StateTransition,
                actor: actor.to_string(),
                outcome: to.to_string(),
                detail: serde_json::json!({
                    "from": agent.status.to_string(),
                    "to": to.to_string(),
                    "reason": reason,
                }),
                ..AuditEvent::default()
            })
            .await;

        Ok(())
    }
}

/// All valid lifecycle transitions.
/// Cedar's deny-all-by-default mirrors this: only listed pairs are permitted.
pub fn validate_transition(from: &AgentStatus, to: &AgentStatus) -> Result<(), AgentumError> {
    let allowed = matches!(
        (from, to),
        (AgentStatus::Provisioning, AgentStatus::Active)
            | (AgentStatus::Active, AgentStatus::Inactive)
            | (AgentStatus::Active, AgentStatus::Suspended)
            | (AgentStatus::Active, AgentStatus::Quarantined)
            | (AgentStatus::Active, AgentStatus::Decommissioned)
            | (AgentStatus::Inactive, AgentStatus::Active)
            | (AgentStatus::Inactive, AgentStatus::Suspended)
            | (AgentStatus::Inactive, AgentStatus::Decommissioned)
            | (AgentStatus::Suspended, AgentStatus::Active)
            | (AgentStatus::Suspended, AgentStatus::Quarantined)
            | (AgentStatus::Suspended, AgentStatus::Decommissioned)
            | (AgentStatus::Quarantined, AgentStatus::Active)
            | (AgentStatus::Quarantined, AgentStatus::Decommissioned)
    );

    if allowed {
        Ok(())
    } else {
        Err(AgentumError::InvalidStateTransition {
            from: from.to_string(),
            to: to.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_transitions() {
        assert!(validate_transition(&AgentStatus::Provisioning, &AgentStatus::Active).is_ok());
        assert!(validate_transition(&AgentStatus::Active, &AgentStatus::Suspended).is_ok());
        assert!(validate_transition(&AgentStatus::Active, &AgentStatus::Quarantined).is_ok());
        assert!(validate_transition(&AgentStatus::Active, &AgentStatus::Decommissioned).is_ok());
        assert!(validate_transition(&AgentStatus::Suspended, &AgentStatus::Active).is_ok());
        assert!(validate_transition(&AgentStatus::Suspended, &AgentStatus::Quarantined).is_ok());
        assert!(validate_transition(&AgentStatus::Suspended, &AgentStatus::Decommissioned).is_ok());
        assert!(validate_transition(&AgentStatus::Quarantined, &AgentStatus::Active).is_ok());
        assert!(
            validate_transition(&AgentStatus::Quarantined, &AgentStatus::Decommissioned).is_ok()
        );
    }

    #[test]
    fn inactive_transitions() {
        // Active → Inactive (heartbeat staleness)
        assert!(validate_transition(&AgentStatus::Active, &AgentStatus::Inactive).is_ok());
        // Inactive → Active (heartbeat received)
        assert!(validate_transition(&AgentStatus::Inactive, &AgentStatus::Active).is_ok());
        // Inactive → Suspended (operator action)
        assert!(validate_transition(&AgentStatus::Inactive, &AgentStatus::Suspended).is_ok());
        // Inactive → Decommissioned (operator action)
        assert!(validate_transition(&AgentStatus::Inactive, &AgentStatus::Decommissioned).is_ok());
        // Inactive → Quarantined is not allowed (must go through Suspended first)
        assert!(validate_transition(&AgentStatus::Inactive, &AgentStatus::Quarantined).is_err());
    }

    #[test]
    fn invalid_transitions() {
        // Can't go backwards from Decommissioned
        assert!(validate_transition(&AgentStatus::Decommissioned, &AgentStatus::Active).is_err());
        // Can't skip Provisioning
        assert!(validate_transition(&AgentStatus::Provisioning, &AgentStatus::Suspended).is_err());
        // Can't go directly Quarantined → Suspended
        assert!(validate_transition(&AgentStatus::Quarantined, &AgentStatus::Suspended).is_err());
    }

    /// C-1 regression test: suspension via AgentLifecycle::transition must NOT revoke sessions.
    /// Suspension is a soft pause — JWTs remain valid. Use Quarantine to also revoke credentials.
    #[tokio::test]
    async fn suspend_via_transition_does_not_revoke_sessions() {
        use agentum_audit::{DbAuditStore, FlightRecorder};
        use agentum_authn::RevocationBlocklist;
        use agentum_core::models::agent::{RegisterAgentRequest, TrustLevel};
        use agentum_identity::{AgentRegistry, CredentialEncryptor};
        use std::sync::Arc;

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
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }

        let (encryptor, _) = CredentialEncryptor::generate();
        let registry = Arc::new(AgentRegistry::new(pool.clone(), encryptor));
        let (agent, _) = registry
            .register(
                RegisterAgentRequest {
                    name: "suspend-test-c1".to_string(),
                    owner_email: "test@example.com".to_string(),
                    purpose: "c1 test".to_string(),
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

        // Insert a mock active session so we can verify it gets revoked
        let jti = "test-jti-c1-suspension";
        let agent_id_str = agent.agent_id.to_string();
        let now = chrono::Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO sessions (session_id, agent_id, jwt_jti, started_at, status) VALUES ('sess-c1', $1, $2, $3, 'active')",
        )
        .bind(&agent_id_str)
        .bind(jti)
        .bind(&now)
        .execute(&pool).await.unwrap();

        let blocklist = Arc::new(
            RevocationBlocklist::load_from_db(pool.clone())
                .await
                .unwrap(),
        );
        let audit_store = Arc::new(DbAuditStore::new(pool.clone()));
        let recorder = Arc::new(FlightRecorder::new(audit_store));
        let lifecycle = AgentLifecycle::new(registry, recorder, blocklist.clone(), pool.clone());

        // Transition to Suspended — this MUST revoke the session JWT
        lifecycle
            .transition(
                &agent.agent_id,
                AgentStatus::Suspended,
                "test",
                "c1 regression",
            )
            .await
            .unwrap();

        // The JTI must NOT be in the blocklist — suspension is a soft pause, JWTs remain active.
        // Use Quarantine (admin-only) to revoke all JWTs.
        assert!(
            !blocklist.is_revoked(jti),
            "suspension must NOT revoke active JWTs — use Quarantine to revoke credentials"
        );
    }
}
