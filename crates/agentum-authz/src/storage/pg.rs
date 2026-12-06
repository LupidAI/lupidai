//! Postgres-backed `PolicyStore` (migration 094).
//!
//! All policies for all tenants live in the `cedar_policies` table.
//! See migration 094 for the schema and the trigger that fires
//! `pg_notify('agentum_policy_reload', tenant_id)` after every row
//! mutation — which replaces the manual `emit_policy_reload_notify`
//! calls scattered in `routes/policies.rs` and the three "no PG NOTIFY"
//! holes that previously existed.
//!
//! # Pool sharing
//!
//! `PgPolicyStore` holds an `sqlx::AnyPool` clone — the same pool
//! `AppState` already shares with every other DB-touching subsystem
//! (audit_integrity, tenant_settings, agents, etc.). No new pool, no
//! new connection. Pool tuning is operator-controlled via the
//! existing `AGENTUM_DB_POOL_*` env vars (`pool_env.rs`).
//!
//! # Transactions
//!
//! `put_policy` is a single statement (UPSERT) — implicit transaction.
//! `delete_policy` is single-statement DELETE. `list_tenant_policies`
//! is a single SELECT.
//!
//! For multi-row atomic operations (e.g. bundle apply writing dozens
//! of policies in one transaction), callers will reach
//! for a separate `put_policies_atomic(Vec<PolicyPutRequest>)`
//! method which doesn't exist yet (will be added when the bundle
//! puller is migrated).

use crate::policy::compute_policy_hash_from_source;
use crate::storage::types::{PolicyPutRequest, PolicyStoreError, TenantPolicy};
use crate::storage::{is_valid_uuid, PolicyStore};
use async_trait::async_trait;
use sqlx::AnyPool;
use sqlx::Row;
use std::sync::Arc;

/// Postgres-backed Cedar policy store. Construct via [`Self::new`].
/// All methods are pool-borrowing; the store itself is cheap to clone.
pub struct PgPolicyStore {
    pool: AnyPool,
}

impl PgPolicyStore {
    /// Wrap an existing AnyPool. The store does not own the pool;
    /// passing the same pool to multiple subsystems is the intended
    /// usage pattern.
    pub fn new(pool: AnyPool) -> Arc<Self> {
        Arc::new(Self { pool })
    }
}

#[async_trait]
impl PolicyStore for PgPolicyStore {
    async fn list_tenant_policies(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<TenantPolicy>, PolicyStoreError> {
        if !is_valid_uuid(tenant_id) {
            return Err(PolicyStoreError::invalid(format!(
                "tenant_id must be a UUID, got {tenant_id:?}"
            )));
        }
        let rows = sqlx::query(
            r#"
            SELECT agent_id, cedar_source, policy_hash, author_mode, source_version
            FROM cedar_policies
            WHERE tenant_id = $1
            ORDER BY agent_id ASC
            "#,
        )
        .bind(tenant_id)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(row_to_tenant_policy(&row)?);
        }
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
        let row = sqlx::query(
            r#"
            SELECT agent_id, cedar_source, policy_hash, author_mode, source_version
            FROM cedar_policies
            WHERE tenant_id = $1 AND agent_id = $2
            "#,
        )
        .bind(tenant_id)
        .bind(agent_id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| row_to_tenant_policy(&r)).transpose()
    }

    async fn put_policy(&self, req: PolicyPutRequest) -> Result<(), PolicyStoreError> {
        upsert_policy_on(&self.pool, &req, false).await.map(|_| ())
    }

    async fn delete_policy(
        &self,
        tenant_id: &str,
        agent_id: &str,
    ) -> Result<bool, PolicyStoreError> {
        delete_policy_on(&self.pool, tenant_id, agent_id).await
    }

    async fn list_tenants(&self) -> Result<Vec<String>, PolicyStoreError> {
        let rows = sqlx::query("SELECT DISTINCT tenant_id FROM cedar_policies ORDER BY tenant_id")
            .fetch_all(&self.pool)
            .await?;
        let mut tenants = Vec::with_capacity(rows.len());
        for row in rows {
            let tenant_id: String = row
                .try_get("tenant_id")
                .map_err(PolicyStoreError::Database)?;
            // Defensive: filter out the reserved "orphaned" name even
            // though migration 094 doesn't enforce it at the DB level.
            // The check matches list_tenant_policies behaviour on the
            // FS backend.
            if tenant_id == "orphaned" {
                continue;
            }
            tenants.push(tenant_id);
        }
        Ok(tenants)
    }

    fn backend_kind(&self) -> &'static str {
        "postgres"
    }
}

fn validate_ids(tenant_id: &str, agent_id: &str) -> Result<(), PolicyStoreError> {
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
    Ok(())
}

// ─── Task M #4 — executor-scoped primitives for compare-and-swap writers ───
//
// `PgPolicyStore`'s trait methods each run on a pooled connection of their
// own. A compare-and-swap writer (an approved revision's replay) must instead
// run the base compare AND the write on ONE transaction that holds the live
// row (`SELECT … FOR UPDATE`), so a non-revision writer can't interleave
// between the two and the CAS never needs a second pooled connection while
// it holds a lock. These take any `Any` executor (`&mut *tx` or `&pool`).

/// `cedar_source` of the live row, row-locked (`FOR UPDATE`) until the
/// caller's transaction ends. `None` when there is no row (nothing locked —
/// pair with [`upsert_policy_on`]`(…, only_if_absent = true)`).
pub async fn select_policy_source_for_update<'c, E>(
    executor: E,
    tenant_id: &str,
    agent_id: &str,
) -> Result<Option<String>, PolicyStoreError>
where
    E: sqlx::Executor<'c, Database = sqlx::Any>,
{
    validate_ids(tenant_id, agent_id)?;
    let row = sqlx::query(
        "SELECT cedar_source FROM cedar_policies \
         WHERE tenant_id = $1 AND agent_id = $2 FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(agent_id)
    .fetch_optional(executor)
    .await?;
    row.map(|r| r.try_get::<String, _>("cedar_source"))
        .transpose()
        .map_err(PolicyStoreError::Database)
}

/// Upsert one policy row on `executor`. With `only_if_absent` the insert
/// never overwrites an existing row (`ON CONFLICT DO NOTHING`) — a CAS whose
/// baseline was "no row" uses it so a concurrently inserted row is detected
/// rather than clobbered. Returns `true` iff a row was written.
pub async fn upsert_policy_on<'c, E>(
    executor: E,
    req: &PolicyPutRequest,
    only_if_absent: bool,
) -> Result<bool, PolicyStoreError>
where
    E: sqlx::Executor<'c, Database = sqlx::Any>,
{
    validate_ids(&req.tenant_id, &req.agent_id)?;
    // The store recomputes the hash — callers can't fake it.
    let hash = compute_policy_hash_from_source(&req.cedar_source);
    // Pre-extracted advice as JSONB. We don't fully parse Cedar
    // here for advice — the engine does that on reload. But we
    // run a cheap textual extraction so the column is non-empty
    // when advice is present. If parsing fails, fall back to
    // empty array; the cedar_source is authoritative.
    let advice = extract_advice_best_effort(&req.cedar_source);
    let on_conflict = if only_if_absent {
        "ON CONFLICT (tenant_id, agent_id) DO NOTHING"
    } else {
        "ON CONFLICT (tenant_id, agent_id) DO UPDATE SET \
            cedar_source   = EXCLUDED.cedar_source, \
            policy_hash    = EXCLUDED.policy_hash, \
            author_mode    = EXCLUDED.author_mode, \
            source_version = EXCLUDED.source_version, \
            advice         = EXCLUDED.advice, \
            last_editor    = EXCLUDED.last_editor, \
            updated_at     = now()"
    };
    let sql = format!(
        "INSERT INTO cedar_policies \
            (tenant_id, agent_id, cedar_source, policy_hash, author_mode, \
             source_version, advice, last_editor, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, now(), now()) \
         {on_conflict}"
    );
    let result = sqlx::query(&sql)
        .bind(&req.tenant_id)
        .bind(&req.agent_id)
        .bind(&req.cedar_source)
        .bind(hash.as_slice())
        .bind(&req.author_mode)
        // sqlx::Any 0.7 mishandles `Option<String>` against Postgres
        // TEXT — it sends the metadata as binary, the server rejects it
        // with "incorrect binary data format". Every other binding in
        // this codebase that hits a nullable TEXT uses
        // `.as_deref().unwrap_or("")` (see agentum-mcp/server_store.rs).
        // Following the same convention: empty string stands in for
        // NULL in the source_version / last_editor columns.
        .bind(req.source_version.as_deref().unwrap_or(""))
        .bind(serde_json::to_string(&advice).unwrap_or_else(|_| "[]".to_string()))
        .bind(req.last_editor.as_deref().unwrap_or(""))
        .execute(executor)
        .await?;
    Ok(result.rows_affected() > 0)
}

/// Delete one policy row on `executor`. Returns `true` iff a row was deleted.
pub async fn delete_policy_on<'c, E>(
    executor: E,
    tenant_id: &str,
    agent_id: &str,
) -> Result<bool, PolicyStoreError>
where
    E: sqlx::Executor<'c, Database = sqlx::Any>,
{
    validate_ids(tenant_id, agent_id)?;
    let result = sqlx::query("DELETE FROM cedar_policies WHERE tenant_id = $1 AND agent_id = $2")
        .bind(tenant_id)
        .bind(agent_id)
        .execute(executor)
        .await?;
    Ok(result.rows_affected() > 0)
}

fn row_to_tenant_policy(row: &sqlx::any::AnyRow) -> Result<TenantPolicy, PolicyStoreError> {
    let agent_id: String = row
        .try_get("agent_id")
        .map_err(PolicyStoreError::Database)?;
    let cedar_source: String = row
        .try_get("cedar_source")
        .map_err(PolicyStoreError::Database)?;
    let hash_bytes: Vec<u8> = row
        .try_get("policy_hash")
        .map_err(PolicyStoreError::Database)?;
    if hash_bytes.len() != 32 {
        return Err(PolicyStoreError::invalid(format!(
            "policy_hash must be 32 bytes, got {}",
            hash_bytes.len()
        )));
    }
    let mut policy_hash = [0u8; 32];
    policy_hash.copy_from_slice(&hash_bytes);
    let author_mode: String = row
        .try_get("author_mode")
        .map_err(PolicyStoreError::Database)?;
    let source_version: Option<String> = row.try_get("source_version").ok();
    Ok(TenantPolicy {
        agent_id,
        cedar_source,
        policy_hash,
        author_mode,
        source_version,
    })
}

/// Best-effort extraction of `@advice("...")` annotations from a Cedar
/// source string. The authoritative extraction happens in the engine
/// via `collect_advice` (`policy.rs:1629`); this is a cheap text scan
/// for the JSONB column denormalisation.
///
/// Returns an empty vec on any failure — the cedar_source is
/// authoritative, so a parsing miss here only loses the denormalised
/// query speed for that row, not correctness.
fn extract_advice_best_effort(source: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in source.lines() {
        // Cedar @advice form: `@advice("require_hitl:approvals=2")`
        if let Some(start) = line.find("@advice(\"") {
            let after = &line[start + "@advice(\"".len()..];
            if let Some(end) = after.find("\")") {
                out.push(after[..end].to_string());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// These tests require a live Postgres reachable via DATABASE_URL.
    /// When run inside the dev docker-compose stack, the URL is
    /// `postgres://agentum:agentum_secret@localhost:5432/agentum` (the
    /// same one the API binary uses). To run:
    ///
    ///   DATABASE_URL=postgres://agentum:agentum_secret@localhost:5432/agentum \
    ///     cargo test -p agentum-authz pg_policy_store
    ///
    /// Skipped silently if the env var is unset — matches the existing
    /// `agentum-vault` / `agentum-mcp` test pattern for DB-dependent
    /// suites. CI explicitly provisions the DB before running tests.
    async fn maybe_pool() -> Option<AnyPool> {
        let url = std::env::var("DATABASE_URL").ok()?;
        sqlx::any::install_default_drivers();
        match AnyPool::connect(&url).await {
            Ok(pool) => Some(pool),
            Err(e) => {
                eprintln!("pg_policy_store tests: pool connect failed: {e}");
                None
            }
        }
    }

    fn make_req(tenant: &str, agent: &str, body: &str) -> PolicyPutRequest {
        PolicyPutRequest {
            tenant_id: tenant.to_string(),
            agent_id: agent.to_string(),
            cedar_source: body.to_string(),
            author_mode: "manual".to_string(),
            source_version: None,
            last_editor: Some("pg_policy_store_test@local".to_string()),
        }
    }

    #[tokio::test]
    async fn pg_policy_store_roundtrip_when_db_available() {
        let Some(pool) = maybe_pool().await else {
            eprintln!("DATABASE_URL not set; skipping pg_policy_store_roundtrip");
            return;
        };
        let store = PgPolicyStore::new(pool);
        let tenant = "11111111-2222-3333-4444-555555555555";
        let agent = uuid::Uuid::new_v4().to_string();
        let body = r#"permit(principal, action, resource);"#;
        store
            .put_policy(make_req(tenant, &agent, body))
            .await
            .unwrap();
        let got = store.get_policy(tenant, &agent).await.unwrap().unwrap();
        assert_eq!(got.cedar_source, body);
        assert_eq!(got.policy_hash, compute_policy_hash_from_source(body));
        assert_eq!(got.author_mode, "manual");
        // Clean up so the test is idempotent.
        store.delete_policy(tenant, &agent).await.unwrap();
    }

    #[tokio::test]
    async fn pg_policy_store_delete_is_idempotent_when_db_available() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let store = PgPolicyStore::new(pool);
        let tenant = "11111111-2222-3333-4444-555555555555";
        let agent = uuid::Uuid::new_v4().to_string();
        store
            .put_policy(make_req(
                tenant,
                &agent,
                "permit(principal, action, resource);",
            ))
            .await
            .unwrap();
        assert!(store.delete_policy(tenant, &agent).await.unwrap());
        assert!(!store.delete_policy(tenant, &agent).await.unwrap()); // already gone
    }

    #[tokio::test]
    async fn pg_policy_store_rejects_non_uuid() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let store = PgPolicyStore::new(pool);
        let err = store
            .put_policy(make_req(
                "bogus",
                "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                "permit(principal, action, resource);",
            ))
            .await
            .unwrap_err();
        assert!(matches!(err, PolicyStoreError::InvalidInput(_)));
    }

    #[test]
    fn extract_advice_finds_inline_annotation() {
        let src = r#"
            @advice("require_hitl:approvals=2,timeout=600")
            permit(principal, action, resource);
        "#;
        assert_eq!(
            extract_advice_best_effort(src),
            vec!["require_hitl:approvals=2,timeout=600".to_string()]
        );
    }

    #[test]
    fn extract_advice_returns_empty_when_none() {
        let src = "permit(principal, action, resource);";
        assert_eq!(extract_advice_best_effort(src), Vec::<String>::new());
    }
}
