use std::sync::Arc;

use ahash::RandomState;
use chrono::Utc;
use dashmap::DashMap;
use tracing::debug;

use agentum_core::AgentumError;

use crate::provider::EphemeralCredential;

/// Owning entry stored in `LeaseTracker.leases`.
///
/// We carry the lease's owning `tenant_id` alongside the credential so the
/// hot-path resolver (`resolve_secret`) can reject lookups whose presented
/// `tenant_id` does not match the lease's owner. Without this, an agent in
/// tenant A who knows or guesses a lease_id minted in tenant B can present
/// `agentum://SECRET/<lease-B>` and have the gateway swap in tenant B's real
/// upstream secret with no audit trace on tenant B's side — closes CRITICAL-1
/// (cross-tenant credential exfiltration via vault lease).
#[derive(Clone)]
struct LeaseEntry {
    cred: EphemeralCredential,
    tenant_id: String,
}

/// In-memory lease registry with database persistence.
///
/// Leases are kept in a `DashMap` for O(1) lookup and also written to
/// `credential_leases` for durability and audit. A background Tokio task
/// sweeps expired leases every 60 seconds.
pub struct LeaseTracker {
    leases: Arc<DashMap<String, LeaseEntry, RandomState>>,
    pool: sqlx::AnyPool,
}

impl LeaseTracker {
    pub fn new(pool: sqlx::AnyPool) -> Self {
        Self {
            leases: Arc::new(DashMap::with_hasher(RandomState::new())),
            pool,
        }
    }

    /// Register a new lease in memory and persist to the database.
    pub async fn register(
        &self,
        cred: &EphemeralCredential,
        agent_id: &str,
        service_name: &str,
        tenant_id: &str,
    ) -> Result<(), AgentumError> {
        // Persist to Postgres FIRST. If the DB write fails, `?` returns the error
        // and we never insert into the in-memory map — so a crash or error can't
        // leave an orphaned in-memory lease that has no durable row (and that the
        // cold-cache re-derive path could never recover). Only after the row is
        // committed do we populate the hot cache.
        let expires_str = cred.expires_at.to_rfc3339();
        sqlx::query(
            r#"INSERT INTO credential_leases
                   (lease_id, tenant_id, agent_id, service_name, cred_type, backend, expires_at)
               VALUES ($1, $2, $3, $4, $5, $6, $7)"#,
        )
        .bind(&cred.lease_id)
        .bind(tenant_id)
        .bind(agent_id)
        .bind(service_name)
        .bind(&cred.credential_type)
        .bind(&cred.backend)
        .bind(&expires_str)
        .execute(&self.pool)
        .await?;

        self.leases.insert(
            cred.lease_id.clone(),
            LeaseEntry {
                cred: cred.clone(),
                tenant_id: tenant_id.to_string(),
            },
        );

        Ok(())
    }

    /// Mark a lease as revoked in memory and in the database.
    pub async fn revoke(&self, lease_id: &str) -> Result<(), AgentumError> {
        self.leases.remove(lease_id);

        let revoked_at = Utc::now().to_rfc3339();
        let result = sqlx::query(
            "UPDATE credential_leases SET status = 'revoked', revoked_at = $1 WHERE lease_id = $2",
        )
        .bind(&revoked_at)
        .bind(lease_id)
        .execute(&self.pool)
        .await?;

        if result.rows_affected() == 0 {
            return Err(AgentumError::NotFound(format!(
                "vault lease not found: {lease_id}"
            )));
        }

        debug!(lease_id, "vault lease revoked");
        Ok(())
    }

    /// Revoke all active leases for an agent (called by KillSwitch).
    ///
    /// Uses `UPDATE ... RETURNING lease_id` to collapse the previous SELECT + UPDATE
    /// two-round-trip pattern into a single atomic DB call.
    pub async fn revoke_all_for_agent(&self, agent_id: &str) -> Result<usize, AgentumError> {
        #[derive(sqlx::FromRow)]
        struct LeaseIdRow {
            lease_id: String,
        }

        let revoked_at = Utc::now().to_rfc3339();
        let rows: Vec<LeaseIdRow> = sqlx::query_as(
            "UPDATE credential_leases \
             SET status = 'revoked', revoked_at = $1 \
             WHERE agent_id = $2 AND status = 'active' \
             RETURNING COALESCE(lease_id::text, '') AS lease_id",
        )
        .bind(&revoked_at)
        .bind(agent_id)
        .fetch_all(&self.pool)
        .await?;

        let active_ids: Vec<String> = rows
            .into_iter()
            .filter(|r| !r.lease_id.is_empty())
            .map(|r| r.lease_id)
            .collect();

        // Evict from in-memory map so no hot-path code can serve a revoked credential.
        for id in &active_ids {
            self.leases.remove(id);
        }

        let db_count = active_ids.len();
        tracing::info!(
            agent_id,
            leases_revoked = db_count,
            "vault leases revoked for agent kill"
        );
        Ok(db_count)
    }

    /// List only active leases for an agent (used by credential injection paths).
    pub async fn list_active_for_agent(
        &self,
        agent_id: &str,
        tenant_id: &str,
    ) -> Result<Vec<LeaseRecord>, AgentumError> {
        #[derive(sqlx::FromRow)]
        struct LeaseRow {
            lease_id: String,
            agent_id: String,
            service_name: String,
            cred_type: String,
            backend: String,
            issued_at: String,
            expires_at: String,
            status: String,
        }

        let rows: Vec<LeaseRow> = sqlx::query_as(
            r#"SELECT COALESCE(lease_id,'') AS lease_id, agent_id, service_name, cred_type, backend, issued_at, expires_at, status
               FROM credential_leases
               WHERE agent_id = $1 AND tenant_id = $2 AND status = 'active'
               ORDER BY issued_at DESC
               LIMIT 200"#,
        )
        .bind(agent_id)
        .bind(tenant_id)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| LeaseRecord {
                lease_id: r.lease_id,
                agent_id: r.agent_id,
                service_name: r.service_name,
                cred_type: r.cred_type,
                backend: r.backend,
                issued_at: r.issued_at,
                expires_at: r.expires_at,
                status: r.status,
            })
            .collect())
    }

    /// List all leases for an agent regardless of status (admin/audit view).
    pub async fn list_any_status_for_agent(
        &self,
        agent_id: &str,
        tenant_id: &str,
    ) -> Result<Vec<LeaseRecord>, AgentumError> {
        #[derive(sqlx::FromRow)]
        struct LeaseRow {
            lease_id: String,
            agent_id: String,
            service_name: String,
            cred_type: String,
            backend: String,
            issued_at: String,
            expires_at: String,
            status: String,
        }

        let rows: Vec<LeaseRow> = sqlx::query_as(
            r#"SELECT COALESCE(lease_id,'') AS lease_id, agent_id, service_name, cred_type, backend, issued_at, expires_at, status
               FROM credential_leases
               WHERE agent_id = $1 AND tenant_id = $2
               ORDER BY issued_at DESC
               LIMIT 200"#,
        )
        .bind(agent_id)
        .bind(tenant_id)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| LeaseRecord {
                lease_id: r.lease_id,
                agent_id: r.agent_id,
                service_name: r.service_name,
                cred_type: r.cred_type,
                backend: r.backend,
                issued_at: r.issued_at,
                expires_at: r.expires_at,
                status: r.status,
            })
            .collect())
    }

    /// List stored credential rows for an agent — METADATA ONLY.
    ///
    /// Reads from the durable `credentials` table (the registered
    /// agent↔service secrets), NOT `credential_leases`. The
    /// `encrypted_value` column is deliberately never selected — callers
    /// get `(cred_id, service_name, cred_type, created_at, has_secret)`
    /// and never the secret material. `has_secret` is always true for a
    /// returned row (the row exists because a secret was stored).
    pub async fn list_credentials_for_agent(
        &self,
        agent_id: &str,
        tenant_id: &str,
    ) -> Result<Vec<CredentialMetadata>, AgentumError> {
        #[derive(sqlx::FromRow)]
        struct CredRow {
            cred_id: String,
            service_name: String,
            cred_type: String,
            created_at: String,
        }

        // NOTE: `encrypted_value` is intentionally excluded from the
        // projection. The `created_at` source is the `last_rotated`
        // column (the table has no separate created_at), surfaced under
        // a stable response name.
        let rows: Vec<CredRow> = sqlx::query_as(
            r#"SELECT cred_id, service_name, cred_type, COALESCE(last_rotated, '') AS created_at
               FROM credentials
               WHERE agent_id = $1 AND tenant_id = $2
               ORDER BY service_name ASC"#,
        )
        .bind(agent_id)
        .bind(tenant_id)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| CredentialMetadata {
                cred_id: r.cred_id,
                service_name: r.service_name,
                cred_type: r.cred_type,
                created_at: r.created_at,
                has_secret: true,
                agent_id: agent_id.to_string(),
            })
            .collect())
    }

    /// Count total leases for a tenant (for pagination metadata).
    pub async fn count_all(&self, tenant_id: &str) -> Result<i64, AgentumError> {
        let cnt: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM credential_leases WHERE tenant_id = $1")
                .bind(tenant_id)
                .fetch_one(&self.pool)
                .await?;
        Ok(cnt)
    }

    /// List all leases for a tenant (admin view).
    pub async fn list_all(
        &self,
        tenant_id: &str,
        limit: i64,
    ) -> Result<Vec<LeaseRecord>, AgentumError> {
        #[derive(sqlx::FromRow)]
        struct LeaseRow {
            lease_id: String,
            agent_id: String,
            service_name: String,
            cred_type: String,
            backend: String,
            issued_at: String,
            expires_at: String,
            status: String,
        }

        let rows: Vec<LeaseRow> = sqlx::query_as(
            r#"SELECT COALESCE(lease_id,'') AS lease_id, agent_id, service_name, cred_type, backend, issued_at, expires_at, status
               FROM credential_leases
               WHERE tenant_id = $1
               ORDER BY issued_at DESC
               LIMIT $2"#,
        )
        .bind(tenant_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| LeaseRecord {
                lease_id: r.lease_id,
                agent_id: r.agent_id,
                service_name: r.service_name,
                cred_type: r.cred_type,
                backend: r.backend,
                issued_at: r.issued_at,
                expires_at: r.expires_at,
                status: r.status,
            })
            .collect())
    }

    /// Look up the secret value for an active lease by lease_id.
    ///
    /// Returns the credential's value from the in-memory DashMap cache (O(1)).
    /// Returns error if the lease is not found or has expired.
    /// Resolve a lease's secret value, requiring the caller to present the
    /// owning `tenant_id`. A mismatch is treated as NotFound (no existence
    /// oracle) — this is the hot-path check that closes CRITICAL-1.
    ///
    /// Empty `tenant_id` is rejected regardless of whether a same-empty entry
    /// exists, to keep the system tenant from being a wildcard.
    pub fn resolve_secret(&self, lease_id: &str, tenant_id: &str) -> Result<String, AgentumError> {
        if tenant_id.is_empty() {
            return Err(AgentumError::NotFound(format!(
                "vault lease not found: {lease_id}"
            )));
        }

        let entry = self
            .leases
            .get(lease_id)
            .ok_or_else(|| AgentumError::NotFound(format!("vault lease not found: {lease_id}")))?;

        // Constant-time equality is unnecessary here: the tenant_id values
        // are non-secret identifiers from authenticated session state, and
        // mismatch returns a NotFound that does not leak which side mismatched.
        if entry.tenant_id != tenant_id {
            tracing::warn!(
                lease_id,
                presented_tenant = tenant_id,
                "cross-tenant vault lease lookup blocked"
            );
            return Err(AgentumError::NotFound(format!(
                "vault lease not found: {lease_id}"
            )));
        }

        if entry.cred.is_expired() {
            return Err(AgentumError::InvalidToken(format!(
                "vault lease expired: {lease_id}"
            )));
        }

        Ok(entry.cred.value.clone())
    }

    /// Resolve a lease_id to the `(agent_id, service_name)` it grants, but ONLY
    /// if the lease is currently `active`, unexpired, and owned by `tenant_id`.
    ///
    /// Backs the cold-cache re-derive path in
    /// `VaultService::resolve_placeholder`: when the in-memory secret cache is
    /// empty (after a restart, or on a `VaultService` instance that did not
    /// issue the lease), the secret value is recovered from the durable backend
    /// using this `(agent_id, service_name)`. The `status='active'`, `expires_at`
    /// and `tenant_id` predicates are enforced in SQL so a revoked, expired, or
    /// cross-tenant lease yields `None` — surfaced upstream as `NotFound`, with
    /// no existence oracle, preserving revocation, expiry, and CRITICAL-1.
    pub async fn active_lease_target(
        &self,
        lease_id: &str,
        tenant_id: &str,
    ) -> Result<Option<(String, String)>, AgentumError> {
        // Empty tenant is never a wildcard (mirrors `resolve_secret`).
        if tenant_id.is_empty() {
            return Ok(None);
        }

        #[derive(sqlx::FromRow)]
        struct TargetRow {
            agent_id: String,
            service_name: String,
        }

        let now = Utc::now().to_rfc3339();
        let row: Option<TargetRow> = sqlx::query_as(
            r#"SELECT agent_id, service_name
               FROM credential_leases
               WHERE lease_id = $1
                 AND tenant_id = $2
                 AND status = 'active'
                 AND expires_at > $3
               LIMIT 1"#,
        )
        .bind(lease_id)
        .bind(tenant_id)
        .bind(&now)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(|r| (r.agent_id, r.service_name)))
    }

    /// Insert a test lease directly into the in-memory cache (bypasses DB).
    /// The owning `tenant_id` is required so `resolve_secret`'s tenant check
    /// behaves identically in tests and production (CRITICAL-1).
    #[cfg(test)]
    pub fn insert_test_lease(&self, lease_id: &str, cred: EphemeralCredential, tenant_id: &str) {
        self.leases.insert(
            lease_id.to_string(),
            LeaseEntry {
                cred,
                tenant_id: tenant_id.to_string(),
            },
        );
    }

    /// Spawn a background Tokio task that marks expired leases every 60 s.
    pub fn spawn_eviction_task(self: Arc<Self>) {
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(60));
            loop {
                interval.tick().await;
                self.evict_expired().await;
            }
        });
    }

    async fn evict_expired(&self) {
        let now = Utc::now().to_rfc3339();
        match sqlx::query(
            "UPDATE credential_leases SET status = 'expired' WHERE status = 'active' AND expires_at <= $1",
        )
        .bind(&now)
        .execute(&self.pool)
        .await
        {
            Ok(r) => {
                if r.rows_affected() > 0 {
                    tracing::debug!(expired = r.rows_affected(), "vault lease eviction sweep");
                }
            }
            Err(e) => tracing::warn!(error = %e, "vault lease eviction failed"),
        }

        // Also sweep in-memory map
        self.leases.retain(|_, v| !v.cred.is_expired());
    }
}

/// Serialisable view of a lease row (does NOT include the secret value).
#[derive(Debug, Clone, serde::Serialize)]
pub struct LeaseRecord {
    pub lease_id: String,
    pub agent_id: String,
    pub service_name: String,
    pub cred_type: String,
    pub backend: String,
    pub issued_at: String,
    pub expires_at: String,
    pub status: String,
}

/// Metadata-only view of a stored credential row.
///
/// Deliberately omits `encrypted_value` / any secret material. `agent_scope`
/// (the owning agent_id) and `has_secret` let the operator console list
/// registered (agent, service) credential pairs without ever exposing the
/// secret. Serialized with `agent_id` as `agent_scope` for the API surface.
#[derive(Debug, Clone, serde::Serialize)]
pub struct CredentialMetadata {
    pub cred_id: String,
    pub service_name: String,
    pub cred_type: String,
    pub created_at: String,
    pub has_secret: bool,
    #[serde(rename = "agent_scope")]
    pub agent_id: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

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
            r#"CREATE TABLE IF NOT EXISTS credential_leases (
                lease_id    TEXT PRIMARY KEY,
                tenant_id   TEXT NOT NULL DEFAULT '{}',
                agent_id    TEXT NOT NULL,
                service_name TEXT NOT NULL,
                cred_type   TEXT NOT NULL DEFAULT 'api_key',
                backend     TEXT NOT NULL DEFAULT 'static',
                issued_at   TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                expires_at  TEXT NOT NULL,
                status      TEXT NOT NULL DEFAULT 'active',
                revoked_at  TEXT
            )"#,
            agentum_core::SYSTEM_TENANT_ID_STR,
        ))
        .execute(&pool)
        .await
        .unwrap();
        pool
    }

    fn make_cred(ttl_secs: i64) -> EphemeralCredential {
        EphemeralCredential {
            lease_id: uuid::Uuid::new_v4().to_string(),
            value: "secret-value".into(),
            expires_at: Utc::now() + Duration::seconds(ttl_secs),
            credential_type: "api_key".into(),
            header_name: "X-Api-Key".into(),
            backend: "static".into(),
        }
    }

    #[tokio::test]
    async fn register_and_list_active() {
        let pool = test_pool().await;
        let tracker = LeaseTracker::new(pool);
        let cred = make_cred(300);

        tracker
            .register(
                &cred,
                "agent-1",
                "my-service",
                agentum_core::SYSTEM_TENANT_ID_STR,
            )
            .await
            .unwrap();

        let leases = tracker
            .list_active_for_agent("agent-1", agentum_core::SYSTEM_TENANT_ID_STR)
            .await
            .unwrap();
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].lease_id, cred.lease_id);
        assert_eq!(leases[0].service_name, "my-service");
        assert_eq!(leases[0].status, "active");
    }

    #[tokio::test]
    async fn revoke_removes_from_active_list() {
        let pool = test_pool().await;
        let tracker = LeaseTracker::new(pool);
        let cred = make_cred(300);
        tracker
            .register(&cred, "agent-2", "svc", agentum_core::SYSTEM_TENANT_ID_STR)
            .await
            .unwrap();

        tracker.revoke(&cred.lease_id).await.unwrap();

        let leases = tracker
            .list_active_for_agent("agent-2", agentum_core::SYSTEM_TENANT_ID_STR)
            .await
            .unwrap();
        assert!(
            leases.is_empty(),
            "revoked lease should not appear in active list"
        );
    }

    #[tokio::test]
    async fn revoke_all_for_agent_counts_correctly() {
        let pool = test_pool().await;
        let tracker = LeaseTracker::new(pool);

        let c1 = make_cred(300);
        let c2 = make_cred(300);
        tracker
            .register(&c1, "agent-3", "svc-a", agentum_core::SYSTEM_TENANT_ID_STR)
            .await
            .unwrap();
        tracker
            .register(&c2, "agent-3", "svc-b", agentum_core::SYSTEM_TENANT_ID_STR)
            .await
            .unwrap();

        let count = tracker.revoke_all_for_agent("agent-3").await.unwrap();
        // DB revocation count should be 2
        assert_eq!(count, 2, "expected 2 leases revoked");

        let remaining = tracker
            .list_active_for_agent("agent-3", agentum_core::SYSTEM_TENANT_ID_STR)
            .await
            .unwrap();
        assert!(remaining.is_empty());
    }

    #[tokio::test]
    async fn resolve_secret_valid_lease() {
        let pool = test_pool().await;
        let tracker = LeaseTracker::new(pool);
        let cred = make_cred(300);
        let lease_id = cred.lease_id.clone();
        tracker.insert_test_lease(&lease_id, cred, agentum_core::SYSTEM_TENANT_ID_STR);

        let secret = tracker
            .resolve_secret(&lease_id, agentum_core::SYSTEM_TENANT_ID_STR)
            .unwrap();
        assert_eq!(secret, "secret-value");
    }

    #[tokio::test]
    async fn resolve_secret_expired_lease() {
        let pool = test_pool().await;
        let tracker = LeaseTracker::new(pool);
        // TTL of -10 seconds means already expired
        let cred = make_cred(-10);
        let lease_id = cred.lease_id.clone();
        tracker.insert_test_lease(&lease_id, cred, agentum_core::SYSTEM_TENANT_ID_STR);

        let err = tracker
            .resolve_secret(&lease_id, agentum_core::SYSTEM_TENANT_ID_STR)
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("expired"),
            "expected 'expired' in error: {msg}"
        );
    }

    #[tokio::test]
    async fn resolve_secret_unknown_lease() {
        let pool = test_pool().await;
        let tracker = LeaseTracker::new(pool);

        let err = tracker
            .resolve_secret("nonexistent-lease-id", agentum_core::SYSTEM_TENANT_ID_STR)
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("not found"),
            "expected 'not found' in error: {msg}"
        );
    }

    /// Regression guard for CRITICAL-1: cross-tenant lease lookup returns
    /// NotFound, never the secret value.
    #[tokio::test]
    async fn resolve_secret_rejects_cross_tenant() {
        let pool = test_pool().await;
        let tracker = LeaseTracker::new(pool);
        let cred = make_cred(300);
        let lease_id = cred.lease_id.clone();
        tracker.insert_test_lease(&lease_id, cred, "tenant-a");

        let err = tracker.resolve_secret(&lease_id, "tenant-b").unwrap_err();
        assert!(
            err.to_string().contains("not found"),
            "cross-tenant must surface as NotFound, got: {err}"
        );
    }

    #[tokio::test]
    async fn list_all_returns_across_agents() {
        let pool = test_pool().await;
        let tracker = LeaseTracker::new(pool);

        tracker
            .register(
                &make_cred(300),
                "a1",
                "s1",
                agentum_core::SYSTEM_TENANT_ID_STR,
            )
            .await
            .unwrap();
        tracker
            .register(
                &make_cred(300),
                "a2",
                "s2",
                agentum_core::SYSTEM_TENANT_ID_STR,
            )
            .await
            .unwrap();

        let all = tracker
            .list_all(agentum_core::SYSTEM_TENANT_ID_STR, 100)
            .await
            .unwrap();
        assert_eq!(all.len(), 2);
    }

    /// R32: `CredentialMetadata` must never carry secret material. This is a
    /// pure-serialization test (no DB) so it runs even without Postgres.
    #[test]
    fn credential_metadata_serializes_without_secret() {
        let meta = CredentialMetadata {
            cred_id: "cred-1".into(),
            service_name: "openai".into(),
            cred_type: "api_key".into(),
            created_at: "2026-06-10T00:00:00Z".into(),
            has_secret: true,
            agent_id: "agent-x".into(),
        };
        let v = serde_json::to_value(&meta).unwrap();
        // Metadata fields are present...
        assert_eq!(v["cred_id"], "cred-1");
        assert_eq!(v["service_name"], "openai");
        assert_eq!(v["has_secret"], true);
        // ...serialized under `agent_scope` (not `agent_id`)...
        assert_eq!(v["agent_scope"], "agent-x");
        assert!(v.get("agent_id").is_none());
        // ...and NO secret-bearing keys are present. (`has_secret` is a
        // metadata flag, not the secret — assert on the *keys*, not a
        // substring scan that would false-positive on "has_secret".)
        let obj = v.as_object().unwrap();
        for forbidden in ["secret_value", "encrypted_value", "value", "password"] {
            assert!(
                !obj.contains_key(forbidden),
                "CredentialMetadata leaked a secret-bearing key: {forbidden}"
            );
        }
    }

    /// R32: `list_credentials_for_agent` returns metadata-only rows from the
    /// `credentials` table, scoped by tenant, never the encrypted value.
    /// DB-gated: skips cleanly when Postgres is unreachable (per tests.md).
    #[tokio::test]
    async fn list_credentials_for_agent_metadata_only() {
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let pool = match sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
        {
            Ok(p) => p,
            Err(_) => {
                eprintln!("skipping list_credentials_for_agent_metadata_only: no Postgres");
                return;
            }
        };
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

        // Two creds for agent-r32 in tenant-a, one for a different tenant.
        for (cred_id, svc, tenant) in [
            ("c1", "openai", "tenant-a"),
            ("c2", "anthropic", "tenant-a"),
            ("c3", "leaked", "tenant-b"),
        ] {
            sqlx::query(
                "INSERT INTO credentials (cred_id, agent_id, service_name, cred_type, encrypted_value, tenant_id) \
                 VALUES ($1, 'agent-r32', $2, 'api_key', 'ENCRYPTED-SECRET-BLOB', $3)",
            )
            .bind(cred_id)
            .bind(svc)
            .bind(tenant)
            .execute(&pool)
            .await
            .unwrap();
        }

        let tracker = LeaseTracker::new(pool);
        let creds = tracker
            .list_credentials_for_agent("agent-r32", "tenant-a")
            .await
            .unwrap();

        // Tenant isolation: only tenant-a's two creds.
        assert_eq!(creds.len(), 2);
        let services: Vec<&str> = creds.iter().map(|c| c.service_name.as_str()).collect();
        assert!(services.contains(&"openai"));
        assert!(services.contains(&"anthropic"));
        for c in &creds {
            assert!(c.has_secret);
            assert_eq!(c.agent_id, "agent-r32");
            // No secret material in any field.
            let blob = serde_json::to_string(c).unwrap();
            assert!(!blob.contains("ENCRYPTED-SECRET-BLOB"));
        }
    }
}
