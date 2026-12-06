use std::sync::Arc;

use agentum_audit::FlightRecorder;
use agentum_core::{
    models::audit::{AuditEvent, AuditEventType},
    AgentumError,
};
use agentum_identity::{shadow::ShadowDetector, AgentRegistry};

/// Inspects requests for unknown agents via User-Agent fingerprinting.
pub struct ShadowProbe {
    registry: Arc<AgentRegistry>,
    detector: Arc<ShadowDetector>,
    recorder: Arc<FlightRecorder>,
}

impl ShadowProbe {
    pub fn new(
        registry: Arc<AgentRegistry>,
        detector: Arc<ShadowDetector>,
        recorder: Arc<FlightRecorder>,
    ) -> Self {
        Self {
            registry,
            detector,
            recorder,
        }
    }

    /// Inspect a request's User-Agent header.
    /// If the agent isn't registered but looks like an AI framework, record it as shadow.
    pub async fn inspect(
        &self,
        user_agent: Option<&str>,
        source_ip: &str,
        endpoint: &str,
        agent_id: Option<&str>,
    ) -> Result<(), AgentumError> {
        let ua = match user_agent {
            Some(u) => u,
            None => return Ok(()),
        };

        // If agent_id is provided and registered, skip shadow detection
        if let Some(id) = agent_id {
            if let Ok(uuid) = uuid::Uuid::parse_str(id) {
                if self.registry.lookup(&uuid).await.is_ok() {
                    return Ok(());
                }
            }
        }

        // Check if User-Agent looks like a known AI framework
        if let Some(framework) =
            agentum_identity::shadow::ShadowDetector::fingerprint_from_user_agent(ua)
        {
            // Shadow probes fire before authentication — use system tenant since the
            // source agent has not yet been associated with any specific tenant.
            let shadow_id = self
                .detector
                .record(
                    source_ip,
                    endpoint,
                    Some(&framework),
                    agentum_core::SYSTEM_TENANT_ID_STR,
                )
                .await?;

            self.recorder
                .emit(AuditEvent {
                    event_type: AuditEventType::ShadowDetected,
                    actor: source_ip.to_string(),
                    resource: endpoint.to_string(),
                    outcome: "shadow_recorded".to_string(),
                    detail: serde_json::json!({
                        "shadow_id": shadow_id,
                        "framework": framework,
                        "user_agent": ua,
                        "source_ip": source_ip,
                    }),
                    ..AuditEvent::default()
                })
                .await;

            tracing::warn!(
                source_ip,
                endpoint,
                framework,
                shadow_id,
                "shadow agent detected"
            );
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_audit::DbAuditStore;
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
            "CREATE TABLE IF NOT EXISTS agents (agent_id TEXT PRIMARY KEY, name TEXT NOT NULL, owner_email TEXT NOT NULL, purpose TEXT NOT NULL DEFAULT '', framework TEXT NOT NULL DEFAULT 'custom', declared_tools TEXT NOT NULL DEFAULT '[]', data_classes TEXT NOT NULL DEFAULT '[]', trust_level TEXT NOT NULL DEFAULT 'medium', status TEXT NOT NULL DEFAULT 'active', version INTEGER NOT NULL DEFAULT 1, public_key_pem TEXT NOT NULL, private_key_enc TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, last_active TEXT, shared_user_model BOOLEAN NOT NULL DEFAULT FALSE, capabilities TEXT NOT NULL DEFAULT '{}')",
            "CREATE TABLE IF NOT EXISTS shadow_agents (shadow_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001', source_ip TEXT, detected_framework TEXT, endpoint TEXT, first_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, last_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, request_count INTEGER DEFAULT 1, promoted INTEGER DEFAULT 0, UNIQUE(tenant_id, source_ip, endpoint))",
            "CREATE TABLE IF NOT EXISTS audit_events (event_id TEXT PRIMARY KEY, event_type TEXT NOT NULL, ts TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, agent_id TEXT, session_id TEXT, actor TEXT, tool TEXT, resource TEXT, outcome TEXT, rule_id TEXT, risk_score REAL DEFAULT 0.0, detail TEXT DEFAULT '{}', user_id TEXT, user_email TEXT, user_trust TEXT, resource_id TEXT)",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        pool
    }

    #[tokio::test]
    async fn langchain_user_agent_detected() {
        let pool = test_pool().await;
        let (encryptor, _) = CredentialEncryptor::generate();
        let registry = Arc::new(AgentRegistry::new(pool.clone(), encryptor));
        let detector = Arc::new(ShadowDetector::new(pool.clone()));
        let audit_store = Arc::new(DbAuditStore::new(pool.clone()));
        let recorder = Arc::new(FlightRecorder::new(audit_store));
        let probe = ShadowProbe::new(registry, detector, recorder);

        probe
            .inspect(
                Some("python-httpx/0.23.0 LangChain/0.1.0"),
                "10.0.0.1",
                "/v1/agents",
                None,
            )
            .await
            .unwrap();

        // Check shadow was recorded
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM shadow_agents")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn unknown_user_agent_not_flagged() {
        let result = agentum_identity::shadow::ShadowDetector::fingerprint_from_user_agent(
            "Mozilla/5.0 Chrome/120",
        );
        assert!(result.is_none());
    }
}
