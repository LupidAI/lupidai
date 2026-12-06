//! Integration tests for the S3-10 three-tier `EffectiveSetCache`.
//!
//! Exercises the full L1 → L2 → L3 round-trip against a live Postgres reachable
//! via `DATABASE_URL` with migrations through 165 applied. When `DATABASE_URL`
//! is unset or the server is unreachable, each test logs a `skipping` line and
//! returns — same contract as `tests/registry.rs` (S3-07) and `tests/closure.rs`
//! (S3-08), per `.claude/rules/tests.md`.
//!
//! Verification targets (mirrors the S3-10 spec § Verification):
//!   1. `put` → `get` round-trip through all three tiers; L1 backfills on the
//!      first L3 hit.
//!   2. `put` mutates L3 (`ON CONFLICT DO UPDATE` works on the migration-165
//!      PK shape).
//!   3. `invalidate` clears L1 + L2 but leaves L3 intact (next `get` re-reads
//!      L3 and re-backfills the upper tiers).
//!   4. The `l2 = None` mode degrades to L1 + L3 only and still round-trips.

use agentum_capabilities::cache::{
    CachedEffectiveSet, EffectiveSetCache, L2Cache, ScopeKey, DEFAULT_L2_TTL,
};
use agentum_capabilities::error::Result;
use async_trait::async_trait;
use dashmap::DashMap;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

// ─── Pool helper (mirrors tests/closure.rs) ─────────────────────────────────

async fn try_pool() -> Option<PgPool> {
    let url = std::env::var("DATABASE_URL").ok()?;
    PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(2))
        .connect(&url)
        .await
        .ok()
}

async fn cleanup(pool: &PgPool, tenant: Uuid, agent: &str) {
    let _ = sqlx::query(
        "DELETE FROM customer_effective_capabilities \
         WHERE tenant_id = $1 AND agent_name = $2",
    )
    .bind(tenant)
    .bind(agent)
    .execute(pool)
    .await;
}

fn fixture_key(tenant: Uuid, agent: &str) -> ScopeKey {
    ScopeKey {
        tenant_id: tenant,
        agent_name: agent.to_string(),
        scope_dimension: "tenant".to_string(),
        scope_value: "scope-a".to_string(),
    }
}

fn fixture_value(caps: &[&str]) -> CachedEffectiveSet {
    let set: BTreeSet<String> = caps.iter().map(|s| (*s).to_string()).collect();
    CachedEffectiveSet::from_set(set, Uuid::new_v4())
}

// ─── In-memory L2 mock with op counters ─────────────────────────────────────

struct MemoryL2 {
    store: DashMap<ScopeKey, CachedEffectiveSet>,
    gets: AtomicUsize,
    puts: AtomicUsize,
    invalidates: AtomicUsize,
}

impl MemoryL2 {
    fn new() -> Self {
        Self {
            store: DashMap::new(),
            gets: AtomicUsize::new(0),
            puts: AtomicUsize::new(0),
            invalidates: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl L2Cache for MemoryL2 {
    async fn get(&self, key: &ScopeKey) -> Result<Option<CachedEffectiveSet>> {
        self.gets.fetch_add(1, Ordering::SeqCst);
        Ok(self.store.get(key).map(|v| v.clone()))
    }

    async fn put(&self, key: &ScopeKey, value: &CachedEffectiveSet, _ttl: Duration) -> Result<()> {
        self.puts.fetch_add(1, Ordering::SeqCst);
        self.store.insert(key.clone(), value.clone());
        Ok(())
    }

    async fn invalidate(&self, key: &ScopeKey) -> Result<()> {
        self.invalidates.fetch_add(1, Ordering::SeqCst);
        self.store.remove(key);
        Ok(())
    }
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn put_then_get_round_trips_through_all_three_tiers() {
    let Some(pool) = try_pool().await else {
        eprintln!("skipping: DATABASE_URL unset or Postgres unreachable");
        return;
    };

    let tenant = Uuid::new_v4();
    let agent = format!("agent-{}", &Uuid::new_v4().to_string()[..8]);
    cleanup(&pool, tenant, &agent).await;

    let l2 = Arc::new(MemoryL2::new());
    let cache = EffectiveSetCache::with_l2_ttl(
        Some(l2.clone() as Arc<dyn L2Cache>),
        pool.clone(),
        DEFAULT_L2_TTL,
    );
    let key = fixture_key(tenant, &agent);
    let value = fixture_value(&["cap.read", "cap.write"]);

    // Write through all three tiers.
    cache.put(&key, &value).await.expect("put");
    assert_eq!(l2.puts.load(Ordering::SeqCst), 1, "L2 received the put");
    assert!(cache.l1_contains(&key), "L1 populated by put");

    // L1 hit must NOT touch L2 (counter unchanged from put-time).
    let hit = cache.get(&key).await.expect("get").expect("present");
    assert_eq!(hit, value);
    assert_eq!(
        l2.gets.load(Ordering::SeqCst),
        0,
        "L1 hit short-circuits L2"
    );

    cleanup(&pool, tenant, &agent).await;
}

#[tokio::test]
async fn get_falls_through_to_l3_and_backfills_upper_tiers() {
    let Some(pool) = try_pool().await else {
        eprintln!("skipping: DATABASE_URL unset or Postgres unreachable");
        return;
    };

    let tenant = Uuid::new_v4();
    let agent = format!("agent-{}", &Uuid::new_v4().to_string()[..8]);
    cleanup(&pool, tenant, &agent).await;

    // Seed L3 only via a "warm" cache (no L1/L2 in the writer process).
    let writer = EffectiveSetCache::new(None, pool.clone());
    let key = fixture_key(tenant, &agent);
    let value = fixture_value(&["cap.alpha"]);
    writer.put(&key, &value).await.expect("seed L3");

    // Fresh reader cache → cold L1 + cold L2 + warm L3.
    let l2 = Arc::new(MemoryL2::new());
    let reader = EffectiveSetCache::new(Some(l2.clone() as Arc<dyn L2Cache>), pool.clone());
    assert!(!reader.l1_contains(&key));

    let got = reader.get(&key).await.expect("get").expect("present");
    assert_eq!(got, value);

    // L3 hit must backfill L1 + L2.
    assert!(reader.l1_contains(&key), "L1 backfilled");
    assert_eq!(l2.puts.load(Ordering::SeqCst), 1, "L2 backfilled");
    assert_eq!(l2.gets.load(Ordering::SeqCst), 1, "L2 consulted on L1 miss");

    cleanup(&pool, tenant, &agent).await;
}

#[tokio::test]
async fn invalidate_clears_l1_and_l2_but_keeps_l3() {
    let Some(pool) = try_pool().await else {
        eprintln!("skipping: DATABASE_URL unset or Postgres unreachable");
        return;
    };

    let tenant = Uuid::new_v4();
    let agent = format!("agent-{}", &Uuid::new_v4().to_string()[..8]);
    cleanup(&pool, tenant, &agent).await;

    let l2 = Arc::new(MemoryL2::new());
    let cache = EffectiveSetCache::new(Some(l2.clone() as Arc<dyn L2Cache>), pool.clone());
    let key = fixture_key(tenant, &agent);
    let value = fixture_value(&["cap.one", "cap.two"]);

    cache.put(&key, &value).await.expect("put");
    assert!(cache.l1_contains(&key));
    assert!(l2.store.contains_key(&key));

    cache.invalidate(&key).await.expect("invalidate");
    assert!(!cache.l1_contains(&key), "L1 cleared");
    assert!(!l2.store.contains_key(&key), "L2 cleared");
    assert_eq!(l2.invalidates.load(Ordering::SeqCst), 1);

    // L3 still authoritative: a fresh get re-reads it.
    let got = cache
        .get(&key)
        .await
        .expect("get")
        .expect("L3 still has row");
    assert_eq!(got, value);
    assert!(
        cache.l1_contains(&key),
        "L1 re-backfilled after invalidate+get"
    );

    cleanup(&pool, tenant, &agent).await;
}

#[tokio::test]
async fn on_conflict_do_update_overwrites_existing_row() {
    let Some(pool) = try_pool().await else {
        eprintln!("skipping: DATABASE_URL unset or Postgres unreachable");
        return;
    };

    let tenant = Uuid::new_v4();
    let agent = format!("agent-{}", &Uuid::new_v4().to_string()[..8]);
    cleanup(&pool, tenant, &agent).await;

    let cache = EffectiveSetCache::new(None, pool.clone());
    let key = fixture_key(tenant, &agent);

    let first = fixture_value(&["cap.v1"]);
    cache.put(&key, &first).await.expect("first put");

    let second = fixture_value(&["cap.v2", "cap.v3"]);
    cache
        .put(&key, &second)
        .await
        .expect("second put (ON CONFLICT)");

    // Drop L1 to force an L3 re-read.
    cache.invalidate(&key).await.expect("invalidate");
    let got = cache.get(&key).await.expect("get").expect("present");
    assert_eq!(got, second, "second put overwrote first");

    cleanup(&pool, tenant, &agent).await;
}

#[tokio::test]
async fn l2_none_mode_degrades_to_l1_plus_l3() {
    let Some(pool) = try_pool().await else {
        eprintln!("skipping: DATABASE_URL unset or Postgres unreachable");
        return;
    };

    let tenant = Uuid::new_v4();
    let agent = format!("agent-{}", &Uuid::new_v4().to_string()[..8]);
    cleanup(&pool, tenant, &agent).await;

    let cache = EffectiveSetCache::new(None, pool.clone());
    let key = fixture_key(tenant, &agent);
    let value = fixture_value(&["cap.solo"]);

    cache.put(&key, &value).await.expect("put");
    let got = cache.get(&key).await.expect("get").expect("present");
    assert_eq!(got, value);

    cache.invalidate(&key).await.expect("invalidate");
    assert!(!cache.l1_contains(&key));
    let after = cache.get(&key).await.expect("get").expect("L3 hit");
    assert_eq!(after, value);

    cleanup(&pool, tenant, &agent).await;
}
