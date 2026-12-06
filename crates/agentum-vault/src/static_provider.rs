use std::sync::Arc;

use async_trait::async_trait;
use uuid::Uuid;

use agentum_core::AgentumError;
use agentum_identity::{AgentRegistry, CredentialEncryptor};

use crate::lease_tracker::LeaseTracker;
use crate::provider::{expires_at_for, CredentialProvider, EphemeralCredential, LeaseDuration};

/// Wraps the existing SQL credentials table.
///
/// "Secretless" in the sense that the agent never holds long-lived plaintext
/// credentials — it fetches a short-lived copy at call time. The actual
/// encrypted secret lives in `credentials.encrypted_value`.
pub struct StaticFallbackProvider {
    registry: Arc<AgentRegistry>,
    encryptor: Arc<CredentialEncryptor>,
    tracker: Arc<LeaseTracker>,
    ttl_seconds: i64,
}

impl StaticFallbackProvider {
    pub fn new(
        registry: Arc<AgentRegistry>,
        encryptor: Arc<CredentialEncryptor>,
        tracker: Arc<LeaseTracker>,
        ttl_seconds: i64,
    ) -> Self {
        Self {
            registry,
            encryptor,
            tracker,
            ttl_seconds,
        }
    }

    async fn fetch_encrypted_value(
        &self,
        agent_id: &str,
        service_name: &str,
        tenant_id: &str,
    ) -> Result<(String, String, String), AgentumError> {
        let pool = self.registry.pool();

        #[derive(sqlx::FromRow)]
        struct CredRow {
            encrypted_value: String,
            cred_type: String,
            header_name: String,
        }

        let row: CredRow = sqlx::query_as(
            r#"SELECT encrypted_value, cred_type,
                      CASE WHEN cred_type = 'bearer_token' THEN 'Authorization'
                           WHEN cred_type = 'api_key'      THEN 'X-Api-Key'
                           ELSE 'Authorization'
                      END AS header_name
               FROM credentials
               WHERE agent_id = $1 AND service_name = $2 AND tenant_id = $3 AND status = 'active'
               ORDER BY last_rotated DESC
               LIMIT 1"#,
        )
        .bind(agent_id)
        .bind(service_name)
        .bind(tenant_id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| {
            AgentumError::NotFound(format!(
                "no active credential for agent={agent_id} service={service_name}"
            ))
        })?;

        Ok((row.encrypted_value, row.cred_type, row.header_name))
    }
}

#[async_trait]
impl CredentialProvider for StaticFallbackProvider {
    async fn fetch(
        &self,
        agent_id: &str,
        service_name: &str,
        tenant_id: &str,
    ) -> Result<EphemeralCredential, AgentumError> {
        self.fetch_with_duration(agent_id, service_name, tenant_id, LeaseDuration::Default)
            .await
    }

    async fn fetch_with_duration(
        &self,
        agent_id: &str,
        service_name: &str,
        tenant_id: &str,
        duration: LeaseDuration,
    ) -> Result<EphemeralCredential, AgentumError> {
        let (encrypted, cred_type, header_name) = self
            .fetch_encrypted_value(agent_id, service_name, tenant_id)
            .await?;

        // v2 blobs carry AAD = "vault:{agent_id}:{service_name}".
        // v1 blobs fall through to the no-AAD path.
        let aad = format!("vault:{agent_id}:{service_name}");
        let plaintext = self
            .encryptor
            .decrypt_with_aad(&encrypted, aad.as_bytes())?;
        let value = String::from_utf8(plaintext)
            .map_err(|e| AgentumError::EncryptionError(format!("utf8 decode: {e}")))?;

        let lease_id = Uuid::new_v4().to_string();
        // Honour the requested lifetime: default TTL, a custom TTL, or the
        // non-expiring sentinel. `register` persists this `expires_at` to
        // `credential_leases`, so the cold-cache re-derive path and the eviction
        // sweep both see the same lifetime.
        let expires_at = expires_at_for(duration, self.ttl_seconds);

        let cred = EphemeralCredential {
            lease_id: lease_id.clone(),
            value,
            expires_at,
            credential_type: cred_type,
            header_name,
            backend: self.backend_name().to_string(),
        };

        self.tracker
            .register(&cred, agent_id, service_name, tenant_id)
            .await?;
        Ok(cred)
    }

    async fn revoke(&self, lease_id: &str) -> Result<(), AgentumError> {
        // Static provider cannot revoke the underlying key — we just mark the lease revoked.
        self.tracker.revoke(lease_id).await
    }

    /// Re-derive the leased secret straight from the durable, encrypted
    /// `credentials` row — the same source `fetch` reads — but WITHOUT minting a
    /// new lease. This is what lets a lease survive a process restart and be
    /// resolvable by a `VaultService` instance other than the issuer: the secret
    /// is recovered from `credentials.encrypted_value`, never from in-memory
    /// state.
    async fn resolve_secret_value(
        &self,
        agent_id: &str,
        service_name: &str,
        tenant_id: &str,
    ) -> Result<String, AgentumError> {
        let (encrypted, _cred_type, _header_name) = self
            .fetch_encrypted_value(agent_id, service_name, tenant_id)
            .await?;
        let aad = format!("vault:{agent_id}:{service_name}");
        let plaintext = self
            .encryptor
            .decrypt_with_aad(&encrypted, aad.as_bytes())?;
        String::from_utf8(plaintext)
            .map_err(|e| AgentumError::EncryptionError(format!("utf8 decode: {e}")))
    }

    fn backend_name(&self) -> &str {
        "static"
    }
}
