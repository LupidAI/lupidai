//! Cached `tenant_id → tier` resolver. Mirrors [`crate::agent_resolver::AgentResolver`]:
//! moka LRU+TTL, `PgPool`-backed, `Arc`-wrapped, `invalidate()` for pg_notify use.
//!
//! Used by `ClickHouseAuditStore::write_batch` (TB1-followup) to stamp
//! `tenant_tier` on every `audit_events` row so the per-tier ClickHouse TTL
//! (free=30d / starter=90d / pro+enterprise=365d) fires correctly. The
//! endpoint plane already does this via `endpoint_logs.rs::fetch_tenant_tier_lenient`;
//! this resolver brings the SDK/web-plane write path to parity.
//!
//! Capacity default: 10_000 tenants (~2 MB at ~200 bytes/entry).
//! TTL default: 300 s (matches `AgentResolver`; tier rarely changes mid-session).

use std::sync::Arc;
use std::time::Duration;

use moka::sync::Cache;
use sqlx::PgPool;

/// Cached resolver from `tenant_id` to the tenant's tier string.
///
/// Construction goes through [`TenantTierResolver::new`]; the resolver is
/// designed to be wrapped in an `Arc` and owned by `ClickHouseAuditStore`.
pub struct TenantTierResolver {
    pool: PgPool,
    cache: Cache<String, String>,
}

impl TenantTierResolver {
    /// Build a resolver. Capacity is an LRU cap; TTL is per-entry.
    ///
    /// Defaults at the call site (`AppState::new`): capacity `10_000`
    /// and TTL `Duration::from_secs(300)`.
    pub fn new(pool: PgPool, capacity: u64, ttl: Duration) -> Arc<Self> {
        Arc::new(Self {
            pool,
            cache: Cache::builder()
                .max_capacity(capacity)
                .time_to_live(ttl)
                .build(),
        })
    }

    /// Resolve `tenant_id` → tier string.
    ///
    /// Returns `"unknown"` on miss, DB error, or empty `tenant_id`.
    /// `"unknown"` falls into the 365-day TTL arm (same safe-by-default
    /// stance as `endpoint_logs.rs::fetch_tenant_tier_lenient`).
    pub async fn resolve(&self, tenant_id: &str) -> String {
        if tenant_id.is_empty() {
            return "unknown".to_string();
        }
        if let Some(tier) = self.cache.get(tenant_id) {
            return tier;
        }
        use sqlx::Row as _;
        let tier = match sqlx::query("SELECT tier FROM tenants WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_optional(&self.pool)
            .await
        {
            Ok(Some(row)) => row
                .try_get::<String, _>("tier")
                .unwrap_or_else(|_| "unknown".to_string()),
            Ok(None) => "unknown".to_string(),
            Err(e) => {
                tracing::warn!(
                    tenant_id = %tenant_id,
                    error = %e,
                    "TenantTierResolver: DB lookup failed; defaulting to 'unknown'"
                );
                "unknown".to_string()
            }
        };
        self.cache.insert(tenant_id.to_string(), tier.clone());
        tier
    }

    /// Invalidate a single cache entry (call from a pg_notify listener when
    /// `tenants.tier` is updated, if a bridge is added later).
    pub fn invalidate(&self, tenant_id: &str) {
        self.cache.invalidate(tenant_id);
    }
}

#[cfg(test)]
mod tests {
    //! Inline tests. All tests gate on `TEST_DATABASE_URL`; when the env
    //! var is unset and Postgres is unreachable the tests skip cleanly so
    //! CI without docker still passes. Mirrors the `pg_or_skip` pattern in
    //! `agent_resolver.rs`.

    use super::*;
    use uuid::Uuid;

    fn default_db_url() -> String {
        std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        })
    }

    async fn pg_or_skip() -> Option<PgPool> {
        let db_url = default_db_url();
        let pool = match sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(Duration::from_secs(2))
            .connect(&db_url)
            .await
        {
            Ok(p) => p,
            Err(e) => {
                eprintln!("[tier] Postgres unreachable at {db_url}: {e} — skipping");
                return None;
            }
        };
        if sqlx::query("SELECT 1 FROM tenants LIMIT 1")
            .execute(&pool)
            .await
            .is_err()
        {
            eprintln!("[tier] tenants table missing — skipping");
            return None;
        }
        Some(pool)
    }

    async fn seed_tenant(pool: &PgPool, tier: &str) -> String {
        let tenant_id = Uuid::new_v4().to_string();
        sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, $3)")
            .bind(&tenant_id)
            .bind(format!("tier-test-{}", &tenant_id[..8]))
            .bind(tier)
            .execute(pool)
            .await
            .expect("insert tenant");
        tenant_id
    }

    async fn delete_tenant(pool: &PgPool, tenant_id: &str) {
        let _ = sqlx::query("DELETE FROM tenants WHERE tenant_id = $1")
            .bind(tenant_id)
            .execute(pool)
            .await;
    }

    #[tokio::test]
    async fn resolve_known_tenant_returns_tier() {
        let Some(pool) = pg_or_skip().await else {
            return;
        };
        let tenant_id = seed_tenant(&pool, "free").await;
        let resolver = TenantTierResolver::new(pool.clone(), 1024, Duration::from_secs(300));

        let tier = resolver.resolve(&tenant_id).await;
        delete_tenant(&pool, &tenant_id).await;

        assert_eq!(tier, "free");
    }

    #[tokio::test]
    async fn resolve_unknown_tenant_returns_unknown() {
        let Some(pool) = pg_or_skip().await else {
            return;
        };
        let resolver = TenantTierResolver::new(pool, 1024, Duration::from_secs(300));
        let tier = resolver
            .resolve("tier-test-missing-tenant-that-does-not-exist")
            .await;
        assert_eq!(tier, "unknown");
    }

    #[tokio::test]
    async fn resolve_empty_tenant_returns_unknown() {
        let Some(pool) = pg_or_skip().await else {
            return;
        };
        let resolver = TenantTierResolver::new(pool, 1024, Duration::from_secs(300));
        assert_eq!(resolver.resolve("").await, "unknown");
    }

    #[tokio::test]
    async fn second_resolve_within_ttl_hits_cache() {
        let Some(pool) = pg_or_skip().await else {
            return;
        };
        let tenant_id = seed_tenant(&pool, "starter").await;
        let resolver = TenantTierResolver::new(pool.clone(), 1024, Duration::from_secs(300));

        let first = resolver.resolve(&tenant_id).await;
        // Mutate the row out from under the cache; a DB re-hit would now
        // return "unknown". A cache hit returns the original "starter".
        delete_tenant(&pool, &tenant_id).await;
        let second = resolver.resolve(&tenant_id).await;

        assert_eq!(first, "starter");
        assert_eq!(
            second, "starter",
            "second resolve must be served from cache"
        );
    }

    #[tokio::test]
    async fn ttl_expiry_re_hits_db() {
        let Some(pool) = pg_or_skip().await else {
            return;
        };
        let tenant_id = seed_tenant(&pool, "pro").await;
        let resolver = TenantTierResolver::new(pool.clone(), 1024, Duration::from_millis(10));

        let first = resolver.resolve(&tenant_id).await;
        assert_eq!(first, "pro");

        delete_tenant(&pool, &tenant_id).await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        let second = resolver.resolve(&tenant_id).await;
        assert_eq!(
            second, "unknown",
            "after TTL expiry the resolver must re-hit the DB and observe the deleted row"
        );
    }

    #[tokio::test]
    async fn invalidate_forces_db_re_hit() {
        let Some(pool) = pg_or_skip().await else {
            return;
        };
        let tenant_id = seed_tenant(&pool, "enterprise").await;
        let resolver = TenantTierResolver::new(pool.clone(), 1024, Duration::from_secs(300));

        assert_eq!(resolver.resolve(&tenant_id).await, "enterprise");

        delete_tenant(&pool, &tenant_id).await;
        resolver.invalidate(&tenant_id);

        assert_eq!(
            resolver.resolve(&tenant_id).await,
            "unknown",
            "after invalidate() the resolver must re-hit the DB and observe the deleted row"
        );
    }
}
