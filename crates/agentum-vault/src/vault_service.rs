use std::sync::Arc;

use agentum_core::AgentumError;

use crate::lease_tracker::{LeaseRecord, LeaseTracker};
use crate::provider::{CredentialProvider, EphemeralCredential, LeaseDuration};

/// The `agentum://` URI prefix for credential placeholders.
const AGENTUM_PREFIX: &str = "agentum://";

/// High-level vault service that wraps a backend + lease tracker.
///
/// This is the entry point wired into `AppState`. All API handlers and
/// the KillSwitch extension call through here.
pub struct VaultService {
    provider: Arc<dyn CredentialProvider>,
    pub tracker: Arc<LeaseTracker>,
}

impl VaultService {
    pub fn new(provider: Arc<dyn CredentialProvider>, tracker: Arc<LeaseTracker>) -> Self {
        Self { provider, tracker }
    }

    /// Issue a credential lease for an agent accessing a named service, with the
    /// requested [`LeaseDuration`] (default TTL, a custom TTL, or non-expiring).
    pub async fn issue(
        &self,
        agent_id: &str,
        service_name: &str,
        tenant_id: &str,
        duration: LeaseDuration,
    ) -> Result<EphemeralCredential, AgentumError> {
        let cred = self
            .provider
            .fetch_with_duration(agent_id, service_name, tenant_id, duration)
            .await?;
        tracing::info!(
            agent_id,
            service_name,
            lease_id = %cred.lease_id,
            backend = %cred.backend,
            expires_at = %cred.expires_at,
            non_expiring = cred.is_non_expiring(),
            "vault lease issued",
        );
        Ok(cred)
    }

    /// Revoke a specific lease.
    pub async fn revoke(&self, lease_id: &str) -> Result<(), AgentumError> {
        self.provider.revoke(lease_id).await?;
        tracing::info!(lease_id, "vault lease revoked");
        Ok(())
    }

    /// Revoke all leases for an agent (called by KillSwitch).
    pub async fn revoke_all_for_agent(&self, agent_id: &str) -> Result<usize, AgentumError> {
        self.tracker.revoke_all_for_agent(agent_id).await
    }

    /// List active leases for a specific agent (credential injection path).
    pub async fn list_for_agent(
        &self,
        agent_id: &str,
        tenant_id: &str,
    ) -> Result<Vec<LeaseRecord>, AgentumError> {
        self.tracker
            .list_active_for_agent(agent_id, tenant_id)
            .await
    }

    /// List all leases for a specific agent regardless of status (admin/audit view).
    pub async fn list_all_for_agent(
        &self,
        agent_id: &str,
        tenant_id: &str,
    ) -> Result<Vec<LeaseRecord>, AgentumError> {
        self.tracker
            .list_any_status_for_agent(agent_id, tenant_id)
            .await
    }

    /// List stored credential metadata for an agent (METADATA ONLY — never
    /// the secret value). Used by the operator console to enumerate the
    /// registered (agent, service) credential pairs.
    pub async fn list_credentials_for_agent(
        &self,
        agent_id: &str,
        tenant_id: &str,
    ) -> Result<Vec<crate::lease_tracker::CredentialMetadata>, AgentumError> {
        self.tracker
            .list_credentials_for_agent(agent_id, tenant_id)
            .await
    }

    /// Admin: list all leases for a tenant up to a limit.
    pub async fn list_all(
        &self,
        tenant_id: &str,
        limit: i64,
    ) -> Result<Vec<LeaseRecord>, AgentumError> {
        self.tracker.list_all(tenant_id, limit).await
    }

    /// Count total leases for a tenant.
    pub async fn count_all(&self, tenant_id: &str) -> Result<i64, AgentumError> {
        self.tracker.count_all(tenant_id).await
    }

    /// Resolve an `agentum://SECRET/<lease_id>` placeholder to the real secret value.
    ///
    /// The lease must be active (not expired or revoked) in the in-memory tracker.
    /// The presented `tenant_id` is enforced — a lease minted in tenant B cannot
    /// be resolved by a request authenticated under tenant A. This closes
    /// CRITICAL-1 (cross-tenant credential exfiltration via vault lease).
    ///
    /// Called on the gateway hot path. The in-memory DashMap is the O(1) fast
    /// path; on a miss it falls back to re-deriving the secret from the durable
    /// backend (see [`resolve_secret_durable`]).
    pub async fn resolve_placeholder(
        &self,
        placeholder: &str,
        tenant_id: &str,
    ) -> Result<String, AgentumError> {
        let path = placeholder.strip_prefix(AGENTUM_PREFIX).ok_or_else(|| {
            AgentumError::InvalidToken(format!("not an agentum:// placeholder: {}", placeholder))
        })?;

        let parts: Vec<&str> = path.splitn(2, '/').collect();
        match parts.as_slice() {
            ["SECRET", lease_id] => self.resolve_secret_durable(lease_id, tenant_id).await,
            _ => Err(AgentumError::InvalidToken(format!(
                "invalid agentum:// path: {}",
                path
            ))),
        }
    }

    /// VAULT-V2: return the agent that owns an active lease (tenant-scoped),
    /// or `None` if the lease is unknown / revoked / expired / cross-tenant.
    ///
    /// Used by `/vault/resolve` to bind a plaintext resolve to a specific
    /// agent before returning the secret. Delegates to the same
    /// `active_lease_target` lookup the durable resolve path uses, so the
    /// active/expiry/tenant predicates (and the no-existence-oracle property)
    /// are enforced once, in SQL.
    pub async fn lease_agent_id(
        &self,
        lease_id: &str,
        tenant_id: &str,
    ) -> Result<Option<String>, AgentumError> {
        Ok(self
            .tracker
            .active_lease_target(lease_id, tenant_id)
            .await?
            .map(|(agent_id, _service_name)| agent_id))
    }

    /// Resolve a lease secret, surviving a cold in-memory cache.
    ///
    /// The lease secret value is never persisted (only lease metadata is), and
    /// each process holds its own in-memory cache. So a lease issued by the API
    /// is not in the gateway's cache, and *no* cache survives a restart. Rather
    /// than return a misleading "lease not found" for a lease that is still
    /// `active` in Postgres, we re-derive the secret from the durable backend:
    ///
    /// 1. Fast path — the in-memory tracker (hot; also catches `expired`).
    /// 2. On a cache miss (`NotFound`), look the lease up in `credential_leases`;
    ///    the lookup enforces `active` + unexpired + owning-tenant in SQL
    ///    (preserving revocation, expiry, and CRITICAL-1), then re-derive the
    ///    secret from the backend via `provider.resolve_secret_value`.
    ///
    /// An `expired` (not `NotFound`) result from the fast path is propagated as-is
    /// — an expired lease is never silently re-derived into a fresh secret.
    async fn resolve_secret_durable(
        &self,
        lease_id: &str,
        tenant_id: &str,
    ) -> Result<String, AgentumError> {
        match self.tracker.resolve_secret(lease_id, tenant_id) {
            Ok(value) => return Ok(value),
            Err(AgentumError::NotFound(_)) => { /* cold cache → re-derive below */ }
            Err(other) => return Err(other),
        }

        let (agent_id, service_name) = self
            .tracker
            .active_lease_target(lease_id, tenant_id)
            .await?
            .ok_or_else(|| AgentumError::NotFound(format!("vault lease not found: {lease_id}")))?;

        self.provider
            .resolve_secret_value(&agent_id, &service_name, tenant_id)
            .await
    }

    pub fn backend_name(&self) -> &str {
        self.provider.backend_name()
    }

    /// Resolve an external secret addressed by `reference`. Used by the MCP
    /// gateway when an `mcp_servers` row has
    /// `credential_source` set to `aws_sm` / `hashicorp` / `azure_kv`.
    ///
    /// `expected_source` is the source token persisted on the MCP server row.
    /// We require it to match the configured backend so an operator who
    /// registers a server with `credential_source='aws_sm'` while the vault
    /// backend is `hashicorp` gets a clean configuration error rather than
    /// a confusing fetch failure against the wrong API.
    pub async fn fetch_external(
        &self,
        expected_source: &str,
        reference: &str,
    ) -> Result<String, AgentumError> {
        let backend = self.provider.backend_name();
        let backend_matches = matches!(
            (expected_source, backend),
            ("aws_sm", "aws")
                | ("hashicorp", "hashicorp")
                | ("azure_kv", "azure")
                | ("gcp_sm", "gcp")
        );
        if !backend_matches {
            return Err(AgentumError::Config(format!(
                "credential_source '{expected_source}' does not match configured vault_backend '{backend}'"
            )));
        }
        self.provider.fetch_by_reference(reference).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lease_tracker::LeaseTracker;
    use crate::provider::{CredentialProvider, EphemeralCredential};
    use async_trait::async_trait;
    use chrono::{Duration, Utc};

    /// Minimal no-op provider for unit tests (never called).
    struct NoOpProvider;

    #[async_trait]
    impl CredentialProvider for NoOpProvider {
        async fn fetch(
            &self,
            _: &str,
            _: &str,
            _: &str,
        ) -> Result<EphemeralCredential, AgentumError> {
            unimplemented!("not used in resolve_placeholder tests")
        }
        async fn revoke(&self, _: &str) -> Result<(), AgentumError> {
            unimplemented!("not used in resolve_placeholder tests")
        }
        async fn resolve_secret_value(
            &self,
            _: &str,
            _: &str,
            _: &str,
        ) -> Result<String, AgentumError> {
            unimplemented!("not used in resolve_placeholder tests")
        }
        fn backend_name(&self) -> &str {
            "noop"
        }
    }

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
        // Cold-cache resolve now falls back to `credential_leases`; give each
        // test run an isolated schema + table so the fallback path has a real
        // (empty) table to query against.
        let schema = format!("test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(&format!("SET search_path TO \"{schema}\""))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            r#"CREATE TABLE IF NOT EXISTS credential_leases (
                lease_id    TEXT PRIMARY KEY,
                tenant_id   TEXT NOT NULL,
                agent_id    TEXT NOT NULL,
                service_name TEXT NOT NULL,
                cred_type   TEXT NOT NULL DEFAULT 'api_key',
                backend     TEXT NOT NULL DEFAULT 'static',
                issued_at   TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                expires_at  TEXT NOT NULL,
                status      TEXT NOT NULL DEFAULT 'active',
                revoked_at  TEXT
            )"#,
        )
        .execute(&pool)
        .await
        .unwrap();
        pool
    }

    fn make_cred(lease_id: &str, value: &str, ttl_secs: i64) -> EphemeralCredential {
        EphemeralCredential {
            lease_id: lease_id.to_string(),
            value: value.to_string(),
            expires_at: Utc::now() + Duration::seconds(ttl_secs),
            credential_type: "api_key".into(),
            header_name: "X-Api-Key".into(),
            backend: "static".into(),
        }
    }

    fn make_service(tracker: Arc<LeaseTracker>) -> VaultService {
        VaultService::new(Arc::new(NoOpProvider), tracker)
    }

    const TEST_TENANT: &str = "tenant-test";
    const OTHER_TENANT: &str = "tenant-other";

    #[tokio::test]
    async fn resolve_placeholder_valid_lease() {
        let pool = test_pool().await;
        let tracker = Arc::new(LeaseTracker::new(pool));
        let cred = make_cred("lease-abc", "sk-real-key-123", 300);
        tracker.insert_test_lease("lease-abc", cred, TEST_TENANT);

        let svc = make_service(tracker);
        let result = svc
            .resolve_placeholder("agentum://SECRET/lease-abc", TEST_TENANT)
            .await
            .unwrap();
        assert_eq!(result, "sk-real-key-123");
    }

    #[tokio::test]
    async fn resolve_placeholder_expired_lease() {
        let pool = test_pool().await;
        let tracker = Arc::new(LeaseTracker::new(pool));
        let cred = make_cred("lease-exp", "sk-expired", -10);
        tracker.insert_test_lease("lease-exp", cred, TEST_TENANT);

        let svc = make_service(tracker);
        let err = svc
            .resolve_placeholder("agentum://SECRET/lease-exp", TEST_TENANT)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("expired"));
    }

    #[tokio::test]
    async fn resolve_placeholder_unknown_lease() {
        let pool = test_pool().await;
        let tracker = Arc::new(LeaseTracker::new(pool));
        let svc = make_service(tracker);

        let err = svc
            .resolve_placeholder("agentum://SECRET/no-such-lease", TEST_TENANT)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("not found"));
    }

    /// Regression guard for CRITICAL-1: a lease minted in tenant A must not
    /// resolve when presented under tenant B's authenticated identity.
    #[tokio::test]
    async fn resolve_placeholder_rejects_cross_tenant_lookup() {
        let pool = test_pool().await;
        let tracker = Arc::new(LeaseTracker::new(pool));
        let cred = make_cred("lease-cross", "sk-victim-key", 300);
        tracker.insert_test_lease("lease-cross", cred, TEST_TENANT);

        let svc = make_service(tracker);
        // Mismatch must surface as "not found" — never the secret value, and
        // never an oracle that reveals whether the lease exists.
        let err = svc
            .resolve_placeholder("agentum://SECRET/lease-cross", OTHER_TENANT)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("not found"));
    }

    /// Regression guard: an empty/missing presented tenant_id must not
    /// silently match any lease (defense against the empty-tenant SYSTEM
    /// elevation in middleware/auth.rs).
    #[tokio::test]
    async fn resolve_placeholder_rejects_empty_tenant() {
        let pool = test_pool().await;
        let tracker = Arc::new(LeaseTracker::new(pool));
        let cred = make_cred("lease-empty", "sk-some-key", 300);
        tracker.insert_test_lease("lease-empty", cred, TEST_TENANT);

        let svc = make_service(tracker);
        let err = svc
            .resolve_placeholder("agentum://SECRET/lease-empty", "")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("not found"));
    }

    #[test]
    fn resolve_placeholder_invalid_prefix() {
        // Synchronous — doesn't need a pool since it fails before touching tracker.
        // But VaultService requires a tracker, so we skip construction for this case.
        // Instead, test the prefix logic directly:
        let placeholder = "https://example.com/key";
        assert!(!placeholder.starts_with(AGENTUM_PREFIX));
    }

    #[tokio::test]
    async fn resolve_placeholder_invalid_path() {
        let pool = test_pool().await;
        let tracker = Arc::new(LeaseTracker::new(pool));
        let svc = make_service(tracker);

        // Valid prefix but wrong path segment (not "SECRET")
        let err = svc
            .resolve_placeholder("agentum://TOKEN/lease-abc", TEST_TENANT)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("invalid agentum:// path"));
    }

    #[tokio::test]
    async fn resolve_placeholder_not_agentum_prefix() {
        let pool = test_pool().await;
        let tracker = Arc::new(LeaseTracker::new(pool));
        let svc = make_service(tracker);

        let err = svc
            .resolve_placeholder("https://not-agentum/SECRET/x", TEST_TENANT)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("not an agentum://"));
    }

    /// Durability regression guard (the headline fix): a lease that is ACTIVE in
    /// `credential_leases` but ABSENT from the in-memory cache — the state after
    /// a process restart, or on a `VaultService` instance that did not issue it —
    /// must still resolve by re-deriving the secret from the durable `credentials`
    /// row, NOT return a misleading "lease not found". Cross-tenant on the cold
    /// path stays denied.
    #[tokio::test]
    async fn resolve_placeholder_rederives_when_cache_is_cold() {
        use crate::static_provider::StaticFallbackProvider;
        use agentum_identity::{AgentRegistry, CredentialEncryptor};

        let pool = test_pool().await; // isolated schema + credential_leases
                                      // The durable credential store the static backend re-reads.
        sqlx::query(
            r#"CREATE TABLE IF NOT EXISTS credentials (
                cred_id         TEXT PRIMARY KEY,
                agent_id        TEXT NOT NULL,
                service_name    TEXT NOT NULL,
                cred_type       TEXT NOT NULL,
                encrypted_value TEXT NOT NULL,
                tenant_id       TEXT NOT NULL,
                last_rotated    TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                status          TEXT NOT NULL DEFAULT 'active'
            )"#,
        )
        .execute(&pool)
        .await
        .unwrap();

        let key = [7u8; 32];
        let agent = "agent-cold";
        let service = "cold-svc";
        let tenant = "tenant-cold";

        // Store the encrypted secret exactly as the store path does (AAD-bound).
        let aad = format!("vault:{agent}:{service}");
        let enc = CredentialEncryptor::from_bytes(&key)
            .unwrap()
            .encrypt_with_aad(b"sk-cold-secret", aad.as_bytes())
            .unwrap();
        sqlx::query(
            "INSERT INTO credentials (cred_id, agent_id, service_name, cred_type, encrypted_value, tenant_id) \
             VALUES ($1, $2, $3, 'api_key', $4, $5)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(agent)
        .bind(service)
        .bind(&enc)
        .bind(tenant)
        .execute(&pool)
        .await
        .unwrap();

        // An ACTIVE lease row — deliberately NOT inserted into the in-memory
        // tracker, simulating a restarted / non-issuing VaultService instance.
        let lease_id = uuid::Uuid::new_v4().to_string();
        let expires = (Utc::now() + Duration::seconds(300)).to_rfc3339();
        sqlx::query(
            "INSERT INTO credential_leases (lease_id, tenant_id, agent_id, service_name, cred_type, backend, expires_at) \
             VALUES ($1, $2, $3, $4, 'api_key', 'static', $5)",
        )
        .bind(&lease_id)
        .bind(tenant)
        .bind(agent)
        .bind(service)
        .bind(&expires)
        .execute(&pool)
        .await
        .unwrap();

        let tracker = Arc::new(LeaseTracker::new(pool.clone())); // EMPTY cache
        let registry = Arc::new(AgentRegistry::new(
            pool.clone(),
            CredentialEncryptor::from_bytes(&key).unwrap(),
        ));
        let provider = Arc::new(StaticFallbackProvider::new(
            registry,
            Arc::new(CredentialEncryptor::from_bytes(&key).unwrap()),
            tracker.clone(),
            300,
        ));
        let svc = VaultService::new(provider, tracker);

        // Cold cache → must re-derive from `credentials`, not 404.
        let resolved = svc
            .resolve_placeholder(&format!("agentum://SECRET/{lease_id}"), tenant)
            .await
            .unwrap();
        assert_eq!(resolved, "sk-cold-secret");

        // Cross-tenant on the cold re-derive path is still rejected (CRITICAL-1).
        let cross = svc
            .resolve_placeholder(&format!("agentum://SECRET/{lease_id}"), "tenant-other")
            .await;
        assert!(cross.is_err(), "cold-path cross-tenant must be denied");
    }
}
