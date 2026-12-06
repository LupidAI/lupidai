use std::sync::Arc;

use agentum_authn::{JwtVerifier, RevocationBlocklist};
use agentum_core::AgentumError;
use agentum_identity::{aad_for_agent_private_key, AgentRegistry, CredentialEncryptor};

pub struct CredentialRotator {
    registry: Arc<AgentRegistry>,
    blocklist: Arc<RevocationBlocklist>,
    verifier: Arc<JwtVerifier>,
    /// Shared encryptor injected from AppState — must be the same instance the registry uses
    /// to decrypt private keys. Never re-read from env var independently.
    encryptor: Arc<CredentialEncryptor>,
}

impl CredentialRotator {
    pub fn new(
        registry: Arc<AgentRegistry>,
        encryptor: Arc<CredentialEncryptor>,
        blocklist: Arc<RevocationBlocklist>,
        verifier: Arc<JwtVerifier>,
    ) -> Self {
        Self {
            registry,
            blocklist,
            verifier,
            encryptor,
        }
    }

    /// Rotate the agent's Ed25519 keypair.
    /// Generates a new keypair, re-encrypts with the shared encryptor, updates DB.
    /// Returns the new public key PEM.
    pub async fn rotate(&self, agent_id: &str) -> Result<String, AgentumError> {
        let _uuid = uuid::Uuid::parse_str(agent_id)?;

        let new_passport = agentum_identity::AgentPassport::generate();
        let new_pub_pem = new_passport.public_key_pem();
        let new_priv_bytes = new_passport.private_key_bytes();

        // Use the same encryptor the registry uses — guaranteed to produce a decryptable blob.
        // Bind to the agent_id AAD so swapping this ciphertext
        // into another agent's row surfaces as a decryption failure.
        let aad = aad_for_agent_private_key(agent_id);
        let new_priv_enc = self
            .encryptor
            .encrypt_with_aad(&new_priv_bytes, aad.as_bytes())?;

        let pool = self.registry.pool().clone();
        let pub_pem = new_pub_pem.clone();
        let agent_id_str = agent_id.to_string();
        let updated_at = chrono::Utc::now().to_rfc3339();

        // Atomically update the keypair AND revoke all active sessions in one transaction.
        // Previously these were two separate DB calls — a crash between them left sessions
        // stuck as "active" with an invalid key. A single transaction guarantees either
        // both succeed or both roll back, keeping DB state consistent.
        #[derive(sqlx::FromRow)]
        struct JtiRow {
            jwt_jti: String,
        }
        let mut tx = pool.begin().await?;

        sqlx::query(
            "UPDATE agents SET public_key_pem = $1, private_key_enc = $2, updated_at = $3 WHERE agent_id = $4",
        )
        .bind(&pub_pem)
        .bind(&new_priv_enc)
        .bind(&updated_at)
        .bind(&agent_id_str)
        .execute(&mut *tx)
        .await?;

        // Inline the revocation CTE so key update + session end + blocklist insert
        // are all part of the same transaction and commit together.
        let jti_rows: Vec<JtiRow> = sqlx::query_as(
            "WITH active AS (
                 SELECT jwt_jti FROM sessions
                 WHERE agent_id = $1 AND status = 'active'
             ),
             _ins AS (
                 INSERT INTO revocation_blocklist (jti, revoked_at, reason)
                 SELECT jwt_jti, $2, 'credential_rotation' FROM active
                 ON CONFLICT DO NOTHING
             ),
             _upd AS (
                 UPDATE sessions SET status = 'ended', ended_at = $2
                 WHERE agent_id = $1 AND status = 'active'
             )
             SELECT COALESCE(jwt_jti, '') AS jwt_jti FROM active",
        )
        .bind(&agent_id_str)
        .bind(&updated_at)
        .fetch_all(&mut *tx)
        .await?;

        tx.commit().await?;

        let revoked_jtis: Vec<String> = jti_rows
            .into_iter()
            .filter(|r| !r.jwt_jti.is_empty())
            .map(|r| r.jwt_jti)
            .collect();

        // Update in-memory blocklist state after the DB transaction has committed.
        self.blocklist.mark_revoked_batch(&revoked_jtis);

        // Evict the cached DecodingKey for this agent — forces the verifier to load the new
        // public key from DB on the next verification attempt.
        self.verifier.invalidate_key(&_uuid);

        // Audit emission is owned by the API layer (routes/agents.rs::rotate_credentials).
        // The rotator is a pure cryptographic primitive; if a future background-rotation caller
        // is added it MUST add its own audit emit — do not rely on this primitive emitting.

        tracing::info!(agent_id, "credential rotation completed");
        Ok(new_pub_pem)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_authn::{JwtVerifier, RevocationBlocklist};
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
            "CREATE TABLE IF NOT EXISTS audit_events (event_id TEXT PRIMARY KEY, event_type TEXT NOT NULL, ts TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, tenant_id TEXT NOT NULL DEFAULT \'00000000-0000-0000-0000-000000000001\', agent_id TEXT, session_id TEXT, actor TEXT, tool TEXT, resource TEXT, outcome TEXT, rule_id TEXT, risk_score REAL DEFAULT 0.0, detail TEXT DEFAULT '{}', user_id TEXT, user_email TEXT, user_trust TEXT, resource_id TEXT)",
            "CREATE TABLE IF NOT EXISTS revocation_blocklist (jti TEXT PRIMARY KEY, revoked_at TEXT, reason TEXT)",
            "CREATE TABLE IF NOT EXISTS sessions (session_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL DEFAULT \'00000000-0000-0000-0000-000000000001\', agent_id TEXT NOT NULL, jwt_jti TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active', ended_at TEXT)",
            // AgentRegistry::agent_select LEFT JOINs projects.
            "ALTER TABLE agents ADD COLUMN IF NOT EXISTS project_id UUID",
            "CREATE TABLE IF NOT EXISTS projects (project_id UUID PRIMARY KEY, workspace_id UUID, tenant_id TEXT NOT NULL, name TEXT NOT NULL DEFAULT '', slug TEXT NOT NULL DEFAULT '', archetype TEXT NOT NULL DEFAULT '', agent_id TEXT, deleted_at TIMESTAMPTZ, delete_purge_after TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        pool
    }

    #[tokio::test]
    async fn rotation_changes_public_key() {
        let pool = test_pool().await;
        let (encryptor, _enc_hex) = CredentialEncryptor::generate();
        let encryptor = Arc::new(encryptor);

        let registry = Arc::new(AgentRegistry::new(pool.clone(), (*encryptor).clone()));

        let (agent, _) = registry
            .register(
                RegisterAgentRequest {
                    name: "rotate-test".to_string(),
                    owner_email: "dev@example.com".to_string(),
                    purpose: "test".to_string(),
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

        registry
            .update_status(&agent.agent_id, AgentStatus::Active)
            .await
            .unwrap();

        let original_pub_key = agent.public_key_pem.clone();

        let blocklist = Arc::new(
            RevocationBlocklist::load_from_db(pool.clone())
                .await
                .unwrap(),
        );
        let verifier = Arc::new(JwtVerifier::new(registry.clone(), blocklist.clone()));
        let rotator =
            CredentialRotator::new(registry.clone(), encryptor.clone(), blocklist, verifier);

        let new_pub_key = rotator.rotate(&agent.agent_id.to_string()).await.unwrap();
        assert_ne!(new_pub_key, original_pub_key);

        // Verify the DB was updated with a key decryptable by the same encryptor
        let updated = registry.lookup(&agent.agent_id).await.unwrap();
        assert_eq!(updated.public_key_pem, new_pub_key);
    }
}
