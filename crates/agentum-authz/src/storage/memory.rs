//! In-memory `PolicyStore` implementation.
//!
//! Used by tests + benchmarks that need a `PolicyStore` instance
//! without dragging in Postgres. Production code MUST use
//! `PgPolicyStore` — `MemoryPolicyStore` is deliberately minimal:
//!
//!   - No durability across process restarts (it's a `Mutex<HashMap>`).
//!   - No cross-replica propagation (so cross-replica reload tests need
//!     `PgPolicyStore`).
//!   - No `@advice` extraction (the trait contract says the store
//!     denormalises advice from the source bytes; we skip that work
//!     because tests assert on the source, not the advice column).
//!   - No `last_editor` audit (tests don't grep audit logs through
//!     this layer; the audit assertion lives at the API boundary).
//!
//! When a feature needs production-grade store semantics in a test,
//! point the test at `PgPolicyStore` against the `TEST_DATABASE_URL`
//! fixture rather than expanding this implementation.

use crate::storage::{
    is_valid_uuid, PolicyPutRequest, PolicyStore, PolicyStoreError, TenantPolicy,
};
use crate::PolicyHash;
use async_trait::async_trait;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;

/// In-memory store keyed by `(tenant_id, agent_id)`.
pub struct MemoryPolicyStore {
    rows: Mutex<HashMap<(String, String), TenantPolicy>>,
}

impl MemoryPolicyStore {
    pub fn new() -> Self {
        Self {
            rows: Mutex::new(HashMap::new()),
        }
    }
}

impl Default for MemoryPolicyStore {
    fn default() -> Self {
        Self::new()
    }
}

fn hash_source(source: &str) -> PolicyHash {
    let mut hasher = Sha256::new();
    hasher.update(source.as_bytes());
    hasher.finalize().into()
}

#[async_trait]
impl PolicyStore for MemoryPolicyStore {
    async fn list_tenant_policies(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<TenantPolicy>, PolicyStoreError> {
        if !is_valid_uuid(tenant_id) {
            return Err(PolicyStoreError::invalid(format!(
                "tenant_id must be a UUID, got {tenant_id:?}"
            )));
        }
        let rows = self.rows.lock().unwrap();
        let mut out: Vec<TenantPolicy> = rows
            .iter()
            .filter(|((t, _), _)| t == tenant_id)
            .map(|(_, v)| v.clone())
            .collect();
        // Stable order matches `PgPolicyStore::list_tenant_policies`
        // (`ORDER BY agent_id`) so engine reloads see the same
        // concatenation order regardless of backend.
        out.sort_by(|a, b| a.agent_id.cmp(&b.agent_id));
        Ok(out)
    }

    async fn get_policy(
        &self,
        tenant_id: &str,
        agent_id: &str,
    ) -> Result<Option<TenantPolicy>, PolicyStoreError> {
        if !is_valid_uuid(tenant_id) {
            return Err(PolicyStoreError::invalid(format!(
                "tenant_id must be a UUID, got {tenant_id:?}"
            )));
        }
        if !is_valid_uuid(agent_id) {
            return Err(PolicyStoreError::invalid(format!(
                "agent_id must be a UUID, got {agent_id:?}"
            )));
        }
        Ok(self
            .rows
            .lock()
            .unwrap()
            .get(&(tenant_id.to_string(), agent_id.to_string()))
            .cloned())
    }

    async fn put_policy(&self, req: PolicyPutRequest) -> Result<(), PolicyStoreError> {
        if !is_valid_uuid(&req.tenant_id) {
            return Err(PolicyStoreError::invalid(format!(
                "tenant_id must be a UUID, got {:?}",
                req.tenant_id
            )));
        }
        if !is_valid_uuid(&req.agent_id) {
            return Err(PolicyStoreError::invalid(format!(
                "agent_id must be a UUID, got {:?}",
                req.agent_id
            )));
        }
        let policy = TenantPolicy {
            agent_id: req.agent_id.clone(),
            policy_hash: hash_source(&req.cedar_source),
            cedar_source: req.cedar_source,
            author_mode: req.author_mode,
            source_version: req.source_version,
        };
        self.rows
            .lock()
            .unwrap()
            .insert((req.tenant_id, req.agent_id), policy);
        Ok(())
    }

    async fn delete_policy(
        &self,
        tenant_id: &str,
        agent_id: &str,
    ) -> Result<bool, PolicyStoreError> {
        if !is_valid_uuid(tenant_id) {
            return Err(PolicyStoreError::invalid(format!(
                "tenant_id must be a UUID, got {tenant_id:?}"
            )));
        }
        if !is_valid_uuid(agent_id) {
            return Err(PolicyStoreError::invalid(format!(
                "agent_id must be a UUID, got {agent_id:?}"
            )));
        }
        Ok(self
            .rows
            .lock()
            .unwrap()
            .remove(&(tenant_id.to_string(), agent_id.to_string()))
            .is_some())
    }

    async fn list_tenants(&self) -> Result<Vec<String>, PolicyStoreError> {
        let mut tenants: Vec<String> = self
            .rows
            .lock()
            .unwrap()
            .keys()
            .map(|(t, _)| t.clone())
            .collect();
        tenants.sort();
        tenants.dedup();
        Ok(tenants)
    }

    fn backend_kind(&self) -> &'static str {
        "memory"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_req(tenant: &str, agent: &str, source: &str) -> PolicyPutRequest {
        PolicyPutRequest {
            tenant_id: tenant.to_string(),
            agent_id: agent.to_string(),
            cedar_source: source.to_string(),
            author_mode: "manual".to_string(),
            source_version: None,
            last_editor: None,
        }
    }

    #[tokio::test]
    async fn put_then_get_roundtrip() {
        let store = MemoryPolicyStore::new();
        let tenant = "11111111-2222-3333-4444-555555555555";
        let agent = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        let body = "permit(principal, action, resource);";
        store
            .put_policy(make_req(tenant, agent, body))
            .await
            .unwrap();
        let got = store.get_policy(tenant, agent).await.unwrap().unwrap();
        assert_eq!(got.cedar_source, body);
        assert_eq!(got.policy_hash, hash_source(body));
        assert_eq!(got.author_mode, "manual");
    }

    #[tokio::test]
    async fn list_tenant_policies_sorted_by_agent_id() {
        let store = MemoryPolicyStore::new();
        let tenant = "11111111-2222-3333-4444-555555555555";
        let agent_b = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
        let agent_a = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
        store
            .put_policy(make_req(
                tenant,
                agent_b,
                "permit(principal, action, resource);",
            ))
            .await
            .unwrap();
        store
            .put_policy(make_req(
                tenant,
                agent_a,
                "permit(principal, action, resource);",
            ))
            .await
            .unwrap();
        let rows = store.list_tenant_policies(tenant).await.unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].agent_id, agent_a);
        assert_eq!(rows[1].agent_id, agent_b);
    }

    #[tokio::test]
    async fn delete_is_idempotent() {
        let store = MemoryPolicyStore::new();
        let tenant = "11111111-2222-3333-4444-555555555555";
        let agent = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        assert!(!store.delete_policy(tenant, agent).await.unwrap());
        store
            .put_policy(make_req(
                tenant,
                agent,
                "permit(principal, action, resource);",
            ))
            .await
            .unwrap();
        assert!(store.delete_policy(tenant, agent).await.unwrap());
        assert!(!store.delete_policy(tenant, agent).await.unwrap());
    }

    #[tokio::test]
    async fn put_rejects_non_uuid() {
        let store = MemoryPolicyStore::new();
        let err = store
            .put_policy(make_req(
                "not-a-uuid",
                "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                "x",
            ))
            .await
            .unwrap_err();
        assert!(matches!(err, PolicyStoreError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn list_tenants_deduplicates() {
        let store = MemoryPolicyStore::new();
        let tenant = "11111111-2222-3333-4444-555555555555";
        store
            .put_policy(make_req(
                tenant,
                "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                "permit(principal, action, resource);",
            ))
            .await
            .unwrap();
        store
            .put_policy(make_req(
                tenant,
                "bbbbbbbb-cccc-dddd-eeee-ffffffffffff",
                "permit(principal, action, resource);",
            ))
            .await
            .unwrap();
        let tenants = store.list_tenants().await.unwrap();
        assert_eq!(tenants, vec![tenant.to_string()]);
    }

    #[tokio::test]
    async fn backend_kind_is_memory() {
        assert_eq!(MemoryPolicyStore::new().backend_kind(), "memory");
    }
}
