//! Three-tier cache abstraction for effective capability sets (S3-10).
//!
//! - **L1** — in-process [`dashmap::DashMap`] keyed by [`ScopeKey`]. Concurrent,
//!   lock-free reads. The hot-path target consulted by the PDP on every Cedar
//!   evaluation.
//! - **L2** — pluggable [`L2Cache`] trait. Production wires a Scylla-backed
//!   implementation (TTL 5 min) for cross-process / in-region sharing. This
//!   crate intentionally does **not** import `scylla`; the consumer (PDP / API
//!   state) supplies the implementation. `None` disables L2 entirely.
//! - **L3** — Postgres `customer_effective_capabilities` (provisioned in
//!   migration 165, S3-04). The durable source of truth.
//!
//! ## Read flow
//!
//! L1 → L2 (on miss) → L3 (on miss). Hits backfill upper tiers. L2 failures on
//! read are logged and treated as misses (L2 is a cache, not authoritative).
//!
//! ## Write flow
//!
//! L3 commit first (so a crash leaves no orphan upper-tier rows), then L2,
//! then L1. L2 write failure is log-and-continue — L3 is authoritative and a
//! stale L2 row eventually expires via TTL or gets overwritten on next put
//! (see spec § Risk).
//!
//! ## Invalidation
//!
//! [`EffectiveSetCache::invalidate`] clears L1 + L2 (best-effort). L3 is the
//! source of truth and is never invalidated through this path; it lives until
//! the next [`EffectiveSetCache::put`]. Invalidation is called by the S3-17
//! PDP SSE consumer on `capability_effective_set_changed`.
//!
//! ## `set_hash` algorithm (canonical)
//!
//! [`compute_set_hash`] is SHA-256 over the sorted effective-ON capability ids
//! joined by `\n`. The sort comes for free from [`BTreeSet`]. The S3-17
//! consumer of `set_hash` for cache-warm no-op skip MUST use the same
//! algorithm to stay byte-identical with this crate.

use crate::error::{CapabilityError, Result};
use async_trait::async_trait;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

/// Default L2 TTL when none is supplied. Mirrors the 5-minute Scylla
/// `agent_cache` keyspace TTL declared in `.claude/plan/CAPABILITY_REGISTRY_AND_TOGGLES.md`.
pub const DEFAULT_L2_TTL: Duration = Duration::from_secs(300);

/// Composite cache key identifying a single materialized effective set.
///
/// Matches the primary key of `customer_effective_capabilities`
/// (`tenant_id, agent_name, scope_dimension, scope_value`) from migration 165.
#[derive(Debug, Clone, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct ScopeKey {
    pub tenant_id: Uuid,
    pub agent_name: String,
    pub scope_dimension: String,
    pub scope_value: String,
}

/// A cached materialized effective capability set.
///
/// `set_hash` is the SHA-256 from [`compute_set_hash`]; `revision_id` is the
/// `agent_revisions.revision_id` against which `effective_set` was computed
/// (the L2/L3 row carries it so consumers can detect a stale-revision miss
/// without re-running the resolver).
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct CachedEffectiveSet {
    pub effective_set: BTreeSet<String>,
    /// SHA-256 of the sorted `effective_set` members joined by `\n`.
    pub set_hash: Vec<u8>,
    pub revision_id: Uuid,
}

impl CachedEffectiveSet {
    /// Build a cache entry, computing `set_hash` from the supplied set.
    pub fn from_set(effective_set: BTreeSet<String>, revision_id: Uuid) -> Self {
        let set_hash = compute_set_hash(&effective_set);
        Self {
            effective_set,
            set_hash,
            revision_id,
        }
    }
}

/// Canonical `set_hash` algorithm — SHA-256 over the sorted members joined by
/// `\n`. Sort comes for free from [`BTreeSet`] iteration order.
///
/// The S3-17 SSE consumer that compares `new_set_hash` against the cached
/// entry to decide on a no-op skip MUST call this function (or reproduce its
/// bytes exactly) so producer and consumer agree.
pub fn compute_set_hash(set: &BTreeSet<String>) -> Vec<u8> {
    let mut hasher = Sha256::new();
    for cap in set {
        hasher.update(cap.as_bytes());
        hasher.update(b"\n");
    }
    hasher.finalize().to_vec()
}

/// Trait the consumer implements to plug an L2 cache.
///
/// Production wires a Scylla-backed impl (TTL 5 min); tests can drop in an
/// in-memory [`DashMap`] for fast roundtrips without external services.
///
/// All operations return [`Result`]: failures bubble up to the caller in the
/// cache layer ([`EffectiveSetCache`]) which treats them as log-and-continue
/// because L3 is authoritative.
#[async_trait]
pub trait L2Cache: Send + Sync {
    /// Read a cached entry. `Ok(None)` on miss; `Err` only on transport /
    /// driver failure.
    async fn get(&self, key: &ScopeKey) -> Result<Option<CachedEffectiveSet>>;

    /// Write an entry with the supplied TTL. Overwrites any prior value.
    async fn put(&self, key: &ScopeKey, value: &CachedEffectiveSet, ttl: Duration) -> Result<()>;

    /// Remove the entry if present. Idempotent.
    async fn invalidate(&self, key: &ScopeKey) -> Result<()>;
}

/// Three-tier cache for effective capability sets.
///
/// Construct via [`EffectiveSetCache::new`] (default 5-minute L2 TTL) or
/// [`EffectiveSetCache::with_l2_ttl`] for a custom TTL.
pub struct EffectiveSetCache {
    l1: DashMap<ScopeKey, CachedEffectiveSet>,
    l2: Option<Arc<dyn L2Cache>>,
    l3: PgPool,
    l2_ttl: Duration,
}

impl EffectiveSetCache {
    /// Build a cache with the default 5-minute L2 TTL.
    ///
    /// Pass `l2 = None` for single-process / dev setups; the cache degrades to
    /// L1 + L3 only.
    pub fn new(l2: Option<Arc<dyn L2Cache>>, l3: PgPool) -> Self {
        Self::with_l2_ttl(l2, l3, DEFAULT_L2_TTL)
    }

    /// Build a cache with a custom L2 TTL.
    pub fn with_l2_ttl(l2: Option<Arc<dyn L2Cache>>, l3: PgPool, l2_ttl: Duration) -> Self {
        Self {
            l1: DashMap::new(),
            l2,
            l3,
            l2_ttl,
        }
    }

    /// L1 → L2 → L3 read fallthrough.
    ///
    /// On L2 / L3 hit the upper tiers are backfilled (L2 backfill is
    /// best-effort and never blocks the return).
    pub async fn get(&self, key: &ScopeKey) -> Result<Option<CachedEffectiveSet>> {
        // L1
        if let Some(entry) = self.l1.get(key) {
            return Ok(Some(entry.clone()));
        }

        // L2 (treat read failure as miss — L2 is a cache, not authoritative)
        if let Some(l2) = &self.l2 {
            match l2.get(key).await {
                Ok(Some(value)) => {
                    self.l1.insert(key.clone(), value.clone());
                    return Ok(Some(value));
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(error = %err, "L2 cache read failed; falling through to L3");
                }
            }
        }

        // L3
        if let Some(value) = self.l3_read(key).await? {
            self.l1.insert(key.clone(), value.clone());
            if let Some(l2) = &self.l2 {
                if let Err(err) = l2.put(key, &value, self.l2_ttl).await {
                    tracing::warn!(
                        error = %err,
                        "L2 cache backfill failed (non-fatal; L3 hit returned to caller)",
                    );
                }
            }
            return Ok(Some(value));
        }

        Ok(None)
    }

    /// Write-through put: L3 → L2 → L1.
    ///
    /// L3 commit is awaited first so a crash between tiers leaves no orphan
    /// upper-tier rows. L2 failure is log-and-continue (L3 is authoritative;
    /// see spec § Risk).
    pub async fn put(&self, key: &ScopeKey, value: &CachedEffectiveSet) -> Result<()> {
        self.l3_write(key, value).await?;

        if let Some(l2) = &self.l2 {
            if let Err(err) = l2.put(key, value, self.l2_ttl).await {
                tracing::warn!(
                    error = %err,
                    "L2 cache write failed (non-fatal; L3 is authoritative)",
                );
            }
        }

        self.l1.insert(key.clone(), value.clone());
        Ok(())
    }

    /// Invalidate the cached entry across L1 + L2.
    ///
    /// L3 is **not** touched — it is the source of truth and only mutates via
    /// [`Self::put`]. Called by the S3-17 PDP SSE consumer when a
    /// `capability_effective_set_changed` event arrives.
    pub async fn invalidate(&self, key: &ScopeKey) -> Result<()> {
        self.l1.remove(key);

        if let Some(l2) = &self.l2 {
            if let Err(err) = l2.invalidate(key).await {
                tracing::warn!(
                    error = %err,
                    "L2 cache invalidate failed (non-fatal)",
                );
            }
        }

        Ok(())
    }

    /// Test-only accessor: returns `true` if an L1 entry exists for `key`.
    #[doc(hidden)]
    pub fn l1_contains(&self, key: &ScopeKey) -> bool {
        self.l1.contains_key(key)
    }

    async fn l3_read(&self, key: &ScopeKey) -> Result<Option<CachedEffectiveSet>> {
        // `effective_set` column is `TEXT[]` per migration 165 — sqlx maps
        // that to `Vec<String>`. We convert to `BTreeSet<String>` on the way
        // out so the cache surface is uniform with the resolver in S3-09.
        let row: Option<(Vec<String>, Vec<u8>, Uuid)> = sqlx::query_as(
            "SELECT effective_set, set_hash, revision_id \
             FROM customer_effective_capabilities \
             WHERE tenant_id = $1 AND agent_name = $2 \
               AND scope_dimension = $3 AND scope_value = $4",
        )
        .bind(key.tenant_id)
        .bind(&key.agent_name)
        .bind(&key.scope_dimension)
        .bind(&key.scope_value)
        .fetch_optional(&self.l3)
        .await
        .map_err(CapabilityError::Database)?;

        Ok(row.map(|(set, set_hash, revision_id)| CachedEffectiveSet {
            effective_set: set.into_iter().collect(),
            set_hash,
            revision_id,
        }))
    }

    async fn l3_write(&self, key: &ScopeKey, value: &CachedEffectiveSet) -> Result<()> {
        // `effective_set` is `TEXT[] NOT NULL`. sqlx binds `&[String]` →
        // `TEXT[]`. Build the slice from the BTreeSet's sorted iteration so
        // the on-disk array is also sorted (matches the canonical
        // `set_hash` algorithm and gives consumers a deterministic order).
        let set_vec: Vec<String> = value.effective_set.iter().cloned().collect();

        sqlx::query(
            "INSERT INTO customer_effective_capabilities \
               (tenant_id, agent_name, scope_dimension, scope_value, \
                revision_id, effective_set, set_hash, computed_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, NOW()) \
             ON CONFLICT (tenant_id, agent_name, scope_dimension, scope_value) \
             DO UPDATE SET \
               revision_id = EXCLUDED.revision_id, \
               effective_set = EXCLUDED.effective_set, \
               set_hash = EXCLUDED.set_hash, \
               computed_at = NOW()",
        )
        .bind(key.tenant_id)
        .bind(&key.agent_name)
        .bind(&key.scope_dimension)
        .bind(&key.scope_value)
        .bind(value.revision_id)
        .bind(&set_vec)
        .bind(&value.set_hash)
        .execute(&self.l3)
        .await
        .map_err(CapabilityError::Database)?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn scope_key() -> ScopeKey {
        ScopeKey {
            tenant_id: Uuid::nil(),
            agent_name: "agent".into(),
            scope_dimension: "tenant".into(),
            scope_value: "tenant-a".into(),
        }
    }

    // ─── compute_set_hash ────────────────────────────────────────────────

    #[test]
    fn compute_set_hash_is_deterministic() {
        let mut a = BTreeSet::new();
        a.insert("cap.a".to_string());
        a.insert("cap.b".to_string());

        let mut b = BTreeSet::new();
        b.insert("cap.a".to_string());
        b.insert("cap.b".to_string());

        assert_eq!(compute_set_hash(&a), compute_set_hash(&b));
        assert_eq!(compute_set_hash(&a).len(), 32, "SHA-256 = 32 bytes");
    }

    #[test]
    fn compute_set_hash_is_order_independent_via_btreeset() {
        // BTreeSet sorts on insert, so different insertion orders produce the
        // same hash. This is the property S3-17 relies on.
        let mut forward = BTreeSet::new();
        forward.insert("cap.a".to_string());
        forward.insert("cap.b".to_string());
        forward.insert("cap.c".to_string());

        let mut reverse = BTreeSet::new();
        reverse.insert("cap.c".to_string());
        reverse.insert("cap.b".to_string());
        reverse.insert("cap.a".to_string());

        assert_eq!(compute_set_hash(&forward), compute_set_hash(&reverse));
    }

    #[test]
    fn compute_set_hash_distinguishes_different_sets() {
        let mut a = BTreeSet::new();
        a.insert("cap.a".to_string());

        let mut b = BTreeSet::new();
        b.insert("cap.b".to_string());

        assert_ne!(compute_set_hash(&a), compute_set_hash(&b));
    }

    #[test]
    fn compute_set_hash_handles_empty_set() {
        let empty = BTreeSet::new();
        let hash = compute_set_hash(&empty);
        assert_eq!(hash.len(), 32);
        // Empty input → SHA-256 of the empty byte string.
        let expected = {
            let mut h = Sha256::new();
            h.update(b"");
            h.finalize().to_vec()
        };
        assert_eq!(hash, expected);
    }

    #[test]
    fn cached_effective_set_from_set_computes_hash() {
        let mut set = BTreeSet::new();
        set.insert("cap.read".to_string());
        let revision = Uuid::new_v4();

        let cached = CachedEffectiveSet::from_set(set.clone(), revision);

        assert_eq!(cached.effective_set, set);
        assert_eq!(cached.revision_id, revision);
        assert_eq!(cached.set_hash, compute_set_hash(&set));
    }

    // ─── ScopeKey ────────────────────────────────────────────────────────

    #[test]
    fn scope_key_eq_and_hash() {
        use std::collections::HashSet;
        let a = scope_key();
        let b = scope_key();
        assert_eq!(a, b);
        let mut set: HashSet<ScopeKey> = HashSet::new();
        set.insert(a);
        assert!(set.contains(&b));
    }

    // ─── L2Cache mock (in-memory) ────────────────────────────────────────

    /// In-memory `L2Cache` that counts ops so tests can assert tier behavior
    /// without a real Scylla.
    struct MockL2 {
        store: DashMap<ScopeKey, CachedEffectiveSet>,
        gets: AtomicUsize,
        puts: AtomicUsize,
        invalidates: AtomicUsize,
        fail_get: bool,
        fail_put: bool,
    }

    impl MockL2 {
        fn new() -> Self {
            Self {
                store: DashMap::new(),
                gets: AtomicUsize::new(0),
                puts: AtomicUsize::new(0),
                invalidates: AtomicUsize::new(0),
                fail_get: false,
                fail_put: false,
            }
        }

        fn failing_get() -> Self {
            Self {
                fail_get: true,
                ..Self::new()
            }
        }

        fn failing_put() -> Self {
            Self {
                fail_put: true,
                ..Self::new()
            }
        }
    }

    #[async_trait]
    impl L2Cache for MockL2 {
        async fn get(&self, key: &ScopeKey) -> Result<Option<CachedEffectiveSet>> {
            self.gets.fetch_add(1, Ordering::SeqCst);
            if self.fail_get {
                return Err(CapabilityError::NotFound(
                    "simulated L2 read failure".into(),
                ));
            }
            Ok(self.store.get(key).map(|v| v.clone()))
        }

        async fn put(
            &self,
            key: &ScopeKey,
            value: &CachedEffectiveSet,
            _ttl: Duration,
        ) -> Result<()> {
            self.puts.fetch_add(1, Ordering::SeqCst);
            if self.fail_put {
                return Err(CapabilityError::NotFound(
                    "simulated L2 write failure".into(),
                ));
            }
            self.store.insert(key.clone(), value.clone());
            Ok(())
        }

        async fn invalidate(&self, key: &ScopeKey) -> Result<()> {
            self.invalidates.fetch_add(1, Ordering::SeqCst);
            self.store.remove(key);
            Ok(())
        }
    }

    // L1-hit / L2-hit / invalidation flows that don't touch L3.
    //
    // L3 is a `PgPool` and constructing a real one in a unit test would
    // require a live Postgres. Instead, we exercise the L1 + L2 layers
    // directly via the trait surface; L3 fallthrough is covered by the
    // `tests/cache.rs` integration suite gated on `DATABASE_URL`.

    #[tokio::test]
    async fn l2_mock_roundtrips_via_trait() {
        let l2 = MockL2::new();
        let key = scope_key();
        let mut set = BTreeSet::new();
        set.insert("cap.x".to_string());
        let value = CachedEffectiveSet::from_set(set, Uuid::new_v4());

        assert!(l2.get(&key).await.expect("get").is_none());
        l2.put(&key, &value, Duration::from_secs(60))
            .await
            .expect("put");
        assert_eq!(l2.get(&key).await.expect("get"), Some(value.clone()));
        l2.invalidate(&key).await.expect("invalidate");
        assert!(l2.get(&key).await.expect("get").is_none());

        assert_eq!(l2.gets.load(Ordering::SeqCst), 3);
        assert_eq!(l2.puts.load(Ordering::SeqCst), 1);
        assert_eq!(l2.invalidates.load(Ordering::SeqCst), 1);
    }

    // Smoke tests for the L2 failure-tolerance contract: failing gets and
    // failing puts must surface `Err` at the L2 boundary (the `EffectiveSetCache`
    // is what converts these into log-and-continue).
    #[tokio::test]
    async fn l2_failing_get_returns_err() {
        let l2 = MockL2::failing_get();
        assert!(l2.get(&scope_key()).await.is_err());
    }

    #[tokio::test]
    async fn l2_failing_put_returns_err() {
        let l2 = MockL2::failing_put();
        let mut set = BTreeSet::new();
        set.insert("cap.x".to_string());
        let value = CachedEffectiveSet::from_set(set, Uuid::new_v4());
        assert!(l2
            .put(&scope_key(), &value, Duration::from_secs(60))
            .await
            .is_err());
    }
}
