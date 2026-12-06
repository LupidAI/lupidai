//! Pluggable storage backend for Cedar policies.
//!
//! # Why this module exists
//!
//! Previously, Cedar policies lived only on the local filesystem
//! under `policies_dir/`. In multi-replica deployments without a
//! shared volume (NFS / EFS / Persistent Volume) — and no such volume
//! is documented as required anywhere — replicas silently diverge
//! because each reads from its own local disk. The 30-second poll
//! backstop in `agentum-gateway::run_policy_sync` doesn't repair the
//! divergence; it too reads from local disk.
//!
//! This module introduces a `PolicyStore` trait so the engine can be
//! pointed at a database (`PgPolicyStore`) where all replicas read
//! from the same canonical state, while the existing filesystem
//! behaviour stays available via `FsPolicyStore` behind a feature
//! flag.
//!
//! # Trait semantics
//!
//! - `list_tenant_policies(tenant_id)` — bulk fetch on reload. Returns
//!   every policy for a tenant. Empty `Vec` if the tenant has no
//!   policies (a brand-new tenant or a tenant whose policies were all
//!   deleted).
//! - `get_policy(tenant_id, agent_id)` — single-row fetch for
//!   `GET /policies/:agent_id`. Returns `Ok(None)` for missing.
//! - `put_policy(req)` — upsert. The store recomputes `policy_hash`
//!   from `cedar_source` (callers cannot fake the hash) and extracts
//!   `@advice` at write time. ACID inside Postgres; tmp+rename inside
//!   filesystem.
//! - `delete_policy(tenant_id, agent_id)` — remove. Returns
//!   `Ok(false)` for a no-op delete (row didn't exist) rather than an
//!   error, so handlers can be idempotent.
//! - `list_tenants()` — enumerate tenants that have ≥1 policy.
//!   Used by `PolicyEngine::new` at startup to populate
//!   `tenant_policies`.
//!
//! # Invariants
//!
//! 1. **Hash is authoritative on read**. The store guarantees that
//!    `policy_hash` matches `SHA-256(cedar_source)` for every row it
//!    returns. Callers never need to recompute.
//! 2. **UUID validation at write**. `tenant_id` and `agent_id` MUST
//!    be valid UUIDs (matches the filesystem loader's UUID-only
//!    filename rule, `policy.rs:2039-2048`).
//! 3. **Empty `cedar_source` is allowed** — encodes "deny-all for
//!    this agent". This matches the filesystem behaviour where a
//!    tenant subdir with no `.cedar` files produces an empty
//!    `PolicySet`.
//! 4. **The `orphaned` tenant_id is skipped** by `list_tenants` in
//!    both backends. The filesystem loader skips `orphaned/` subdirs
//!    (`state.rs:746`); the DB backend rejects `"orphaned"` from
//!    INSERT entirely.
//!
//! # File layout
//!
//! - `types.rs` — `TenantPolicy`, `PolicyPutRequest`, `PolicyStoreError`.
//! - `fs.rs` — `FsPolicyStore` (existing behaviour).
//! - `pg.rs` — `PgPolicyStore` (new).

mod types;

// Backend implementations are kept private; only the trait + types
// are exported from the crate root.
//
// The filesystem backend has been removed entirely: Postgres is the
// only production backend. The in-memory backend stays because tests +
// benchmarks would otherwise need a live Postgres to run;
// `MemoryPolicyStore` is intentionally minimal
// (no atomicity, no concurrency stress, no persistence) — anything
// that needs full PG semantics goes through `PgPolicyStore` against
// a real test database.
mod memory;
// R23 §6.4 — the schema overlay and validation mode the engine validates
// stored rows with.
mod overlay;
mod pg;

use async_trait::async_trait;

pub use memory::MemoryPolicyStore;
pub use overlay::{
    agent_descriptors, agent_dimensions, descriptors_from_rows, dimensions_from_schema_definition,
    tenant_validation_mode, validation_mode_from_env, PgSchemaOverlayProvider,
    SchemaOverlayProvider, POLICY_VALIDATION_MODE_ENV,
};
pub use pg::{delete_policy_on, select_policy_source_for_update, upsert_policy_on, PgPolicyStore};
pub use types::{PolicyPutRequest, PolicyStoreError, TenantPolicy};

/// Pluggable storage backend for Cedar policies. See module-level
/// docs for trait semantics and invariants.
///
/// All methods are `async` because `PgPolicyStore` is async-by-nature
/// (sqlx) and uniform signatures keep the trait usable for both
/// backends. `FsPolicyStore` implements them by wrapping sync filesystem
/// calls in `tokio::task::spawn_blocking` only where the work is
/// genuinely blocking (large tree walks); cheap operations stay
/// synchronous-in-async.
#[async_trait]
pub trait PolicyStore: Send + Sync {
    /// Fetch every policy for a tenant. Returns an empty vector for a
    /// tenant with no policies. Order of returned rows is
    /// implementation-defined.
    async fn list_tenant_policies(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<TenantPolicy>, PolicyStoreError>;

    /// Fetch a single agent's policy. Returns `Ok(None)` if the row
    /// doesn't exist.
    async fn get_policy(
        &self,
        tenant_id: &str,
        agent_id: &str,
    ) -> Result<Option<TenantPolicy>, PolicyStoreError>;

    /// Upsert a policy. The store recomputes the hash and extracts
    /// `@advice` at write time. Idempotent — repeated calls with the
    /// same input leave the row unchanged (except for `updated_at`).
    ///
    /// Errors:
    /// - `InvalidInput` for non-UUID `tenant_id` / `agent_id`
    /// - `Parse` for unparseable Cedar
    /// - `Io` / `Database` for storage failures
    async fn put_policy(&self, req: PolicyPutRequest) -> Result<(), PolicyStoreError>;

    /// Delete an agent's policy. Returns `Ok(true)` if a row was
    /// deleted, `Ok(false)` if the row didn't exist (idempotent
    /// no-op).
    async fn delete_policy(
        &self,
        tenant_id: &str,
        agent_id: &str,
    ) -> Result<bool, PolicyStoreError>;

    /// Enumerate tenants that have at least one policy. Used by
    /// `PolicyEngine::new` at startup to populate `tenant_policies`.
    /// The reserved `"orphaned"` tenant is excluded by both backends.
    async fn list_tenants(&self) -> Result<Vec<String>, PolicyStoreError>;

    /// Stable backend identifier used by callers (notably `PolicyEngine`)
    /// to dispatch reload paths. Returns `"fs"` for the filesystem
    /// backend and `"postgres"` for the Postgres backend. Lowercase
    /// because the config flag (`policy_storage_backend`) and
    /// Prometheus labels are lowercase too — this method exists to
    /// keep that label authoritative on the store rather than
    /// duplicated at every call site.
    fn backend_kind(&self) -> &'static str;
}

/// UUID-shape check used by both backends. Accepts any string that
/// parses as a `uuid::Uuid` (covers v4, v5, etc.). Matches the
/// filesystem loader's UUID-only filename rule in policy.rs:2039-2048.
///
/// Pulled out as a free function so the validation surface is
/// identical across backends — divergent validation between FS and PG
/// would lead to writes succeeding on one and failing on the other.
pub fn is_valid_uuid(s: &str) -> bool {
    uuid::Uuid::parse_str(s).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_validation_accepts_v4() {
        assert!(is_valid_uuid("11111111-2222-3333-4444-555555555555"));
        assert!(is_valid_uuid("00000000-0000-0000-0000-000000000001")); // system tenant
    }

    #[test]
    fn uuid_validation_rejects_garbage() {
        assert!(!is_valid_uuid("not-a-uuid"));
        assert!(!is_valid_uuid(""));
        assert!(!is_valid_uuid("orphaned"));
        // Filenames the FS loader would have skipped:
        assert!(!is_valid_uuid("default"));
        assert!(!is_valid_uuid("README.md"));
    }
}
