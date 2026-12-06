use std::sync::Arc;

use agentum_core::{models::agent::Agent, AgentumError};
use agentum_identity::AgentRegistry;
use chrono::{DateTime, Utc};

/// Periodic access review — flags agents inactive beyond a threshold.
pub struct AccessReviewer {
    registry: Arc<AgentRegistry>,
    inactivity_threshold_days: i64,
    tenant_id: String,
}

#[derive(Debug, Clone)]
pub struct AccessReviewReport {
    pub reviewed_at: DateTime<Utc>,
    pub total_agents: usize,
    pub inactive_agents: Vec<InactiveAgent>,
}

#[derive(Debug, Clone)]
pub struct InactiveAgent {
    pub agent: Agent,
    pub last_active: Option<DateTime<Utc>>,
    pub days_inactive: i64,
}

impl AccessReviewer {
    pub fn new(
        registry: Arc<AgentRegistry>,
        inactivity_threshold_days: i64,
        tenant_id: &str,
    ) -> Self {
        Self {
            registry,
            inactivity_threshold_days,
            tenant_id: tenant_id.to_string(),
        }
    }

    /// Run a full access review.
    /// Returns agents that have been inactive beyond the threshold.
    ///
    /// Uses DB-level filtering via `list_inactive()` instead of loading all agents
    /// into memory and filtering in Rust.  On a 100 K-agent installation this
    /// reduces memory pressure from ~50 MB to a few KB of inactive-only rows.
    pub async fn review(&self) -> Result<AccessReviewReport, AgentumError> {
        let now = Utc::now();

        // Count all active agents for the report header — separate cheap query.
        let total = self.registry.count_active(&self.tenant_id).await?;

        // Fetch only inactive agents — DB pushes the cutoff filter.
        let inactive_agents_raw = self
            .registry
            .list_inactive(&self.tenant_id, self.inactivity_threshold_days)
            .await?;

        let inactive = inactive_agents_raw
            .into_iter()
            .map(|agent| {
                let last_active = agent.last_active;
                let days = match last_active {
                    Some(la) => (now - la).num_days(),
                    None => i64::MAX,
                };
                InactiveAgent {
                    agent,
                    last_active,
                    days_inactive: days,
                }
            })
            .collect();

        Ok(AccessReviewReport {
            reviewed_at: now,
            total_agents: total,
            inactive_agents: inactive,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_core::models::agent::{RegisterAgentRequest, TrustLevel};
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
        sqlx::query(&format!(
            "CREATE TABLE IF NOT EXISTS agents (agent_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL DEFAULT '{}', name TEXT NOT NULL, owner_email TEXT NOT NULL, purpose TEXT NOT NULL DEFAULT '', framework TEXT NOT NULL DEFAULT 'custom', declared_tools TEXT NOT NULL DEFAULT '[]', data_classes TEXT NOT NULL DEFAULT '[]', trust_level TEXT NOT NULL DEFAULT 'medium', status TEXT NOT NULL DEFAULT 'active', version INTEGER NOT NULL DEFAULT 1, public_key_pem TEXT NOT NULL, private_key_enc TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, last_active TEXT, shared_user_model BOOLEAN NOT NULL DEFAULT FALSE, capabilities TEXT NOT NULL DEFAULT '{{}}', auth_mode TEXT NOT NULL DEFAULT 'authenticated', project_id UUID)",
            agentum_core::SYSTEM_TENANT_ID_STR,
        ))
        .execute(&pool)
        .await
        .unwrap();
        // AgentRegistry::agent_select LEFT JOINs projects.
        sqlx::query("CREATE TABLE IF NOT EXISTS projects (project_id UUID PRIMARY KEY, workspace_id UUID, tenant_id TEXT NOT NULL, name TEXT NOT NULL DEFAULT '', slug TEXT NOT NULL DEFAULT '', archetype TEXT NOT NULL DEFAULT '', agent_id TEXT, deleted_at TIMESTAMPTZ, delete_purge_after TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())")
            .execute(&pool)
            .await
            .unwrap();
        pool
    }

    #[tokio::test]
    async fn flags_never_active_agent() {
        let pool = test_pool().await;
        let (encryptor, _) = CredentialEncryptor::generate();
        let registry = Arc::new(AgentRegistry::new(pool.clone(), encryptor));

        registry
            .register(
                RegisterAgentRequest {
                    name: "never-active".to_string(),
                    owner_email: "test@example.com".to_string(),
                    purpose: "review test".to_string(),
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

        let reviewer = AccessReviewer::new(registry, 30, agentum_core::SYSTEM_TENANT_ID_STR);
        let report = reviewer.review().await.unwrap();

        assert_eq!(report.total_agents, 1);
        assert_eq!(report.inactive_agents.len(), 1);
    }

    #[tokio::test]
    async fn recently_active_agent_not_flagged() {
        let pool = test_pool().await;
        let (encryptor, _) = CredentialEncryptor::generate();
        let registry = Arc::new(AgentRegistry::new(pool.clone(), encryptor));

        let (agent, _) = registry
            .register(
                RegisterAgentRequest {
                    name: "active-agent".to_string(),
                    owner_email: "test@example.com".to_string(),
                    purpose: "review test".to_string(),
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

        // Set last_active to now
        registry.update_last_active(&agent.agent_id).await.unwrap();

        let reviewer = AccessReviewer::new(registry, 30, agentum_core::SYSTEM_TENANT_ID_STR);
        let report = reviewer.review().await.unwrap();

        assert_eq!(report.inactive_agents.len(), 0);
    }
}
