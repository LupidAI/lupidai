use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use moka::sync::Cache as MokaCache;
use serde_json::Value;

use crate::redis::RedisCache;

/// Route-level response cache: L1 (moka, in-process) + L2 (Redis, cross-process).
///
/// Keys are normalised query-parameter strings. Values are full JSON response bodies.
/// TTL: 5 seconds — balances dashboard freshness against DB load.
///
/// Without Redis: behaves identically to the previous moka-only cache.
/// With Redis:    L2 allows multiple API server instances to share cached responses,
///                eliminating "cold start" cache misses after a rolling deploy.
///
/// # L2 invalidation via generation counter
///
/// `invalidate_all()` increments an in-process `generation` AtomicU64.  All L2
/// Redis keys embed the generation: `route:{gen}:{key}`.  After a bump, previous
/// generation keys are unreachable (no code constructs the old prefix) and expire
/// naturally via L2_TTL_SECS.  This is O(1) — no SCAN+DEL needed.
///
/// Trade-off: within a single process the fix is exact.  Across instances the
/// generation counter is per-process, so a write on instance A would not by
/// itself invalidate instance B's L2 reads.  That gap is closed by OPEN-13:
/// every write path that calls `bump_tenant` also fires
/// `pg_notify('agentum_route_cache_bust', '<tenant_id>')`, and each replica
/// runs a LISTEN bridge (`policy_reload_bridge::run_route_cache_bust_bridge`)
/// that calls `bump_tenant` on receipt — so peers' L2 entries become
/// unreachable within the notify-fanout window (~ms) rather than after up to
/// `L2_TTL_SECS`.  The TTL remains the fail-safe backstop if the bridge is
/// down (best-effort, mirroring the five sibling reload bridges).
#[derive(Clone)]
pub struct RouteCache {
    l1: Arc<MokaCache<String, Arc<Value>>>,
    l2: Option<RedisCache>,
    /// Monotonically increasing counter embedded in every L2 key.
    /// Incrementing on invalidate_all() makes all previous L2 entries unreachable.
    generation: Arc<AtomicU64>,
    /// Per-tenant generation counters. Callers that hold a tenant_id build cache
    /// keys containing `tenant_generation(tenant_id)`; `bump_tenant(tenant_id)`
    /// then atomically invalidates every cached entry for that tenant in O(1)
    /// without relying on moka's best-effort `invalidate_entries_if` (which is
    /// scheduled, not synchronous, and can leave stale entries visible to the
    /// very next read — observed as the "listAgents miss after registerAgent"
    /// regression during pre-release SRE evaluation 2026-04-24).
    tenant_generations: Arc<dashmap::DashMap<String, Arc<AtomicU64>>>,
}

/// 30s L1: invalidate_all() is called on every write path, so TTL only matters
/// for reads during periods of no mutations. 30s gives 6× better cache hit rate
/// vs 5s for dashboards polling every 5s between writes.
const L1_TTL_SECS: u64 = 30;
const L1_MAX: u64 = 500;
/// 60s L2: cross-process Redis cache; invalidated by TTL only (no SCAN+DEL).
const L2_TTL_SECS: u64 = 60;
const REDIS_KEY_PREFIX: &str = "route:";

impl RouteCache {
    fn new_l1() -> Arc<MokaCache<String, Arc<Value>>> {
        Arc::new(
            MokaCache::builder()
                .max_capacity(L1_MAX)
                .time_to_live(Duration::from_secs(L1_TTL_SECS))
                .build(),
        )
    }

    /// Create with moka L1 only (Redis not configured).
    pub fn new_local() -> Self {
        Self {
            l1: Self::new_l1(),
            l2: None,
            generation: Arc::new(AtomicU64::new(0)),
            tenant_generations: Arc::new(dashmap::DashMap::new()),
        }
    }

    /// Create with moka L1 + Redis L2.
    pub fn new_with_redis(redis: RedisCache) -> Self {
        Self {
            l1: Self::new_l1(),
            l2: Some(redis),
            generation: Arc::new(AtomicU64::new(0)),
            tenant_generations: Arc::new(dashmap::DashMap::new()),
        }
    }

    /// Build the Redis key for the current generation.
    fn l2_key(&self, key: &str) -> String {
        let gen = self.generation.load(Ordering::Relaxed);
        format!("{REDIS_KEY_PREFIX}{gen}:{key}")
    }

    /// Read-through: L1 → L2 → None.
    pub async fn get(&self, key: &str) -> Option<Arc<Value>> {
        // L1 hit
        if let Some(v) = self.l1.get(key) {
            return Some(v);
        }
        // L2 hit — populate L1 (uses current generation; stale gen entries are invisible)
        if let Some(ref redis) = self.l2 {
            let redis_key = self.l2_key(key);
            if let Some(v) = redis.get::<Value>(&redis_key).await {
                let arc = Arc::new(v);
                self.l1.insert(key.to_string(), Arc::clone(&arc));
                return Some(arc);
            }
        }
        None
    }

    /// Write-through: L1 synchronous, L2 fire-and-forget.
    ///
    /// L1 (moka) is updated synchronously before returning so the calling request
    /// never waits for the Redis round-trip.  L2 is written in a background task —
    /// a missed write degrades gracefully (next request is a cross-process cache miss,
    /// not an error), so paying ~500 µs on every response path is not worth it.
    pub async fn insert(&self, key: String, value: Arc<Value>) {
        self.l1.insert(key.clone(), Arc::clone(&value));
        if let Some(redis) = self.l2.clone() {
            let redis_key = self.l2_key(&key);
            let val = Arc::clone(&value);
            tokio::spawn(async move {
                redis
                    .set(&redis_key, &*val, Some(Duration::from_secs(L2_TTL_SECS)))
                    .await;
            });
        }
    }

    /// Invalidate all cached routes in both layers.
    ///
    /// L1 is cleared synchronously.  L2 is invalidated by bumping the generation
    /// counter: all future keys use a new prefix, making every previous Redis entry
    /// unreachable without an O(N) SCAN+DEL.  Old entries expire via L2_TTL_SECS.
    pub async fn invalidate_all(&self) {
        self.generation.fetch_add(1, Ordering::Relaxed);
        self.l1.invalidate_all();
        // run_pending_tasks() flushes Moka's background maintenance queue so
        // the invalidation is visible to the very next get() call. Without this,
        // invalidate_all() is fire-and-forget and subsequent reads can still
        // return stale entries until the maintenance task runs on its own.
        self.l1.run_pending_tasks();
    }

    /// Invalidate only the L1 entries whose keys start with `prefix`.
    ///
    /// Kept for callers that don't track a tenant-scoped generation. For
    /// tenant-scoped route invalidation prefer `bump_tenant(tenant_id)` —
    /// `invalidate_entries_if` underneath this call is scheduled (not
    /// synchronous), so a read that races with an invalidate can still
    /// serve the stale entry.
    ///
    /// L2 (Redis): still bumps the generation counter — a slight over-invalidation
    /// that is O(1) and acceptable since L2 entries expire in L2_TTL_SECS anyway.
    pub async fn invalidate_prefix(&self, prefix: &str) {
        let pfx = prefix.to_string();
        // Schedule removal of matching L1 entries; flush immediately.
        let _ = self
            .l1
            .invalidate_entries_if(move |k, _v| k.starts_with(&pfx));
        self.l1.run_pending_tasks();
        if self.l2.is_some() {
            self.generation.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Return the current per-tenant generation, creating the slot if missing.
    ///
    /// Callers include the returned value in their cache keys so that a
    /// subsequent `bump_tenant(tenant_id)` makes every prior cached entry
    /// for that tenant unreachable atomically — no async maintenance, no
    /// best-effort eviction, no visible stale window.
    ///
    /// Cost: one DashMap shard lookup + one AtomicU64 load (~20 ns).
    pub fn tenant_generation(&self, tenant_id: &str) -> u64 {
        if let Some(g) = self.tenant_generations.get(tenant_id) {
            return g.load(Ordering::Acquire);
        }
        // First observation of this tenant — initialise at 0.
        self.tenant_generations
            .entry(tenant_id.to_string())
            .or_insert_with(|| Arc::new(AtomicU64::new(0)))
            .load(Ordering::Acquire)
    }

    /// Atomically invalidate every cache entry that is keyed with the current
    /// generation of the given tenant.
    ///
    /// This is O(1) and synchronous. It does NOT walk or mutate the moka L1
    /// store — entries simply become unreachable because no code will ever
    /// construct a key at the prior generation again. They age out via L1_TTL.
    ///
    /// In addition, the global L2 generation is bumped so cross-process Redis
    /// entries become unreachable in one call too. Cost: one DashMap shard
    /// lookup + two AtomicU64 increments.
    pub fn bump_tenant(&self, tenant_id: &str) {
        self.tenant_generations
            .entry(tenant_id.to_string())
            .or_insert_with(|| Arc::new(AtomicU64::new(0)))
            .fetch_add(1, Ordering::AcqRel);
        if self.l2.is_some() {
            self.generation.fetch_add(1, Ordering::Relaxed);
        }
    }
}
