use std::sync::atomic::{AtomicI64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ahash::RandomState;

use agentum_core::AgentumError;
use arc_swap::ArcSwap;
use chrono::Utc;
use dashmap::DashMap;
use xorf::{Filter, Xor8};

/// Retention window for revoked JTIs in the in-memory blocklist.
/// Tokens no longer expire (exp=0), so revocation entries are kept for
/// 7 days before pruning. The DB is authoritative — this is only the
/// in-memory hot-path window.
const MAX_JWT_TTL_SECS: i64 = 7 * 24 * 3_600; // 7 days

/// Background prune interval — safety-net run even without any revocation events.
const PRUNE_INTERVAL: Duration = Duration::from_secs(300); // 5 minutes

/// PG LISTEN/NOTIFY channel for cross-replica revocation fanout.
/// Payload is a single JTI string.
pub const REVOCATION_CHANNEL: &str = "agentum_revocations";

/// Redis pubsub channel for cross-replica revocation fanout.
/// Used when `redis_url` is configured — primarily for deployments whose
/// primary datastore is not Postgres (SQLite in dev, or external PG-proxy
/// setups where LISTEN/NOTIFY doesn't flow). Payload is a single JTI string.
pub const REDIS_REVOCATION_CHANNEL: &str = "agentum:revocations";

/// Cached database backend probe: 0 = unknown, 1 = Postgres, 2 = other.
/// A first call to `revoke*` runs `SELECT 1::int` to detect the backend and
/// caches the result, so subsequent calls skip the probe.
static DB_BACKEND: AtomicU8 = AtomicU8::new(0);

/// Maximum observed lag (in ms) between a revocation's `revoked_at` and the
/// moment the LISTEN listener applied it to the local blocklist.
/// Scraped by `/metrics` for the `agentum_revocation_lag_seconds` gauge.
/// A value of -1 indicates "no lag sample yet".
static MAX_REVOCATION_LAG_MS: AtomicI64 = AtomicI64::new(-1);

/// Return the max observed cross-replica revocation propagation lag in seconds
/// since process start. Returns None if no lag sample has been recorded yet.
pub fn max_revocation_lag_seconds() -> Option<f64> {
    let ms = MAX_REVOCATION_LAG_MS.load(Ordering::Relaxed);
    if ms < 0 {
        None
    } else {
        Some(ms as f64 / 1000.0)
    }
}

/// Record a cross-replica revocation propagation sample. `lag_ms` is the delta
/// between the row's `revoked_at` in the DB and the moment this node applied
/// the revocation in memory. Only updates the gauge if the sample exceeds the
/// current max.
fn record_revocation_lag_ms(lag_ms: i64) {
    if lag_ms < 0 {
        return;
    }
    let mut current = MAX_REVOCATION_LAG_MS.load(Ordering::Relaxed);
    loop {
        if lag_ms <= current && current >= 0 {
            return;
        }
        match MAX_REVOCATION_LAG_MS.compare_exchange_weak(
            current,
            lag_ms,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return,
            Err(actual) => current = actual,
        }
    }
}

/// One-shot probe to detect whether an AnyPool is connected to Postgres.
/// Cached in a static atomic — first call pays one round-trip, subsequent
/// calls are lock-free reads.
async fn is_postgres(pool: &sqlx::AnyPool) -> bool {
    match DB_BACKEND.load(Ordering::Relaxed) {
        1 => return true,
        2 => return false,
        _ => {}
    }
    let is_pg = sqlx::query("SELECT 1::int AS probe")
        .fetch_optional(pool)
        .await
        .is_ok_and(|r| r.is_some());
    DB_BACKEND.store(if is_pg { 1 } else { 2 }, Ordering::Relaxed);
    is_pg
}

/// In-memory JWT revocation blocklist. O(1) lock-free check on every request.
///
/// # Two-layer architecture
///
/// **Layer 1 — XOR8 filter (~3 lookups, lock-free):**
/// An `ArcSwap<Option<Xor8>>` answers "definitely not revoked" with zero false
/// negatives.  `ArcSwap::load()` is a single atomic pointer read — no mutex.
/// The XOR8 filter uses exactly 3 memory accesses regardless of set size
/// (vs. k accesses for a Bloom filter), consumes ~30% less space than a
/// Bloom filter configured to the same false-positive rate (~0.39% for XOR8),
/// and has no insert-time overhead — it is rebuilt from the DashMap on each
/// mutation (revocations are rare write-path events, not hot-path reads).
///
/// **Layer 2 — DashMap<String, i64> (~200 ns, authoritative):**
/// The DashMap stores `jti → revoked_at_unix` and gives the definitive answer
/// when the XOR8 filter fires.  It is also the canonical store for TTL-based
/// pruning and serialisation to the database.
///
/// # Security guarantee: immediate revocation visibility
///
/// The XOR8 filter is rebuilt **synchronously** inside every call to `revoke()`
/// and `revoke_all_for_agent()` — before those functions return.  There is
/// therefore zero window between a successful revocation and `is_revoked()`
/// returning `true` for the revoked JTI.
///
/// The `prune_notify` channel is used only to clean up **already-expired** JTIs
/// (entries whose underlying JWT would be rejected by `validate_exp` anyway).
/// Deferring pruning never affects the correctness of `is_revoked()`.
///
/// # Pruning without reader stall
///
/// `prune_expired()` rebuilds the XOR8 filter off the hot path and atomically
/// swaps it in with `ArcSwap::store()`.  Concurrent readers always complete
/// against the old snapshot with zero contention.
pub struct RevocationBlocklist {
    /// Authoritative store: JTI → unix timestamp when it was revoked.
    revoked: Arc<DashMap<String, i64, RandomState>>,
    /// XOR8 filter for fast negative path.  No false negatives; ~0.39% FP rate.
    /// `ArcSwap` allows lock-free reads and stall-free atomic swap on rebuild.
    /// `None` when the revocation set is empty (no filter needed).
    /// Built from pre-hashed u64 keys; infallible in xorf 0.8.
    filter: ArcSwap<Option<Xor8>>,
    pool: sqlx::AnyPool,
    /// Signalled after each revocation so the background prune task wakes
    /// promptly instead of waiting for the next 5-minute timer tick.
    /// This is a prune-scheduling optimisation only — revocation visibility is
    /// always immediate via the synchronous XOR8 rebuild in the revoke paths.
    prune_notify: Arc<tokio::sync::Notify>,
    /// Optional Redis publisher for cross-replica revocation fanout.
    /// Populated by `enable_redis_fanout()` when `redis_url` is configured.
    /// `None` on deployments without Redis — revocation paths short-circuit
    /// the publish attempt with a single atomic load, no overhead.
    redis_publisher: arc_swap::ArcSwapOption<fred::clients::RedisPool>,
}

/// Deterministic FNV-1a hash of a JTI string to a u64 key for the XOR8 filter.
///
/// FNV-1a is used rather than AHash to avoid process-randomised seeds — the
/// XOR8 filter must produce identical keys across build and lookup even after
/// a Tokio task switch or a filter rebuild.
#[inline]
fn jti_hash(jti: &str) -> u64 {
    const OFFSET: u64 = 14_695_981_039_346_656_037;
    const PRIME: u64 = 1_099_511_628_211;
    let mut h = OFFSET;
    for b in jti.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(PRIME);
    }
    h
}

#[derive(sqlx::FromRow)]
struct BlocklistRow {
    jti: String,
    revoked_at: String,
}

#[derive(sqlx::FromRow)]
struct SessionJtiRow {
    jwt_jti: String,
}

impl RevocationBlocklist {
    /// Load revoked JTIs from DB into memory, skipping entries that are
    /// certainly expired (revoked_at + MAX_JWT_TTL_SECS < now).  Expired JTIs
    /// are rejected by `validate_exp` independently of the blocklist, so
    /// loading them wastes memory.
    pub async fn load_from_db(pool: sqlx::AnyPool) -> Result<Self, AgentumError> {
        let cutoff = (Utc::now() - chrono::Duration::seconds(MAX_JWT_TTL_SECS)).to_rfc3339();
        let rows: Vec<BlocklistRow> = sqlx::query_as::<_, BlocklistRow>(
            "SELECT COALESCE(jti,'') AS jti, revoked_at FROM revocation_blocklist WHERE revoked_at > $1",
        )
        .bind(&cutoff)
        .fetch_all(&pool)
        .await?;

        let revoked: DashMap<String, i64, RandomState> = DashMap::with_hasher(RandomState::new());
        for r in &rows {
            if !r.jti.is_empty() {
                let ts = chrono::DateTime::parse_from_rfc3339(&r.revoked_at)
                    .map(|dt: chrono::DateTime<chrono::FixedOffset>| dt.timestamp())
                    .unwrap_or(0);
                revoked.insert(r.jti.clone(), ts);
            }
        }

        let initial_filter = build_xor8(&revoked);

        Ok(Self {
            revoked: Arc::new(revoked),
            filter: ArcSwap::new(Arc::new(initial_filter)),
            pool,
            prune_notify: Arc::new(tokio::sync::Notify::new()),
            redis_publisher: arc_swap::ArcSwapOption::empty(),
        })
    }

    /// Spawn the background prune task.
    ///
    /// The task wakes on **either** of two signals — whichever comes first:
    /// - The periodic `PRUNE_INTERVAL` timer (safety-net).
    /// - The `prune_notify` notifier, signalled after every `revoke*` call.
    ///   This ensures expired entries are cleaned up promptly after a mass-
    ///   revocation event rather than waiting up to 5 minutes.
    ///
    /// The task is a no-op when the blocklist is empty, so it adds no overhead
    /// to quiescent systems.
    pub fn spawn_pruning_task(self: Arc<Self>) {
        let notify = Arc::clone(&self.prune_notify);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(PRUNE_INTERVAL);
            interval.tick().await; // skip the immediate first tick
            loop {
                // Wake on whichever fires first: the periodic timer or an
                // explicit notification from a revocation call.
                tokio::select! {
                    _ = interval.tick() => {},
                    _ = notify.notified() => {},
                }
                // Skip all work when there is nothing to prune — avoids an
                // unnecessary O(n) DashMap scan on idle systems.
                if self.revoked.is_empty() {
                    continue;
                }
                self.prune_expired();
                tracing::debug!(
                    entries = self.revoked.len(),
                    "blocklist pruning pass complete"
                );
            }
        });
    }

    /// Two-layer is_revoked check.
    ///
    /// Layer 1 (~3 cache lookups, lock-free): XOR8 filter via `ArcSwap::load()`.
    /// A miss means "definitely not revoked" — return `false` immediately.
    /// Layer 2 (~200 ns): DashMap authoritative check, only reached on filter hit.
    ///
    /// Called on every proxied request: sync and allocation-free.
    pub fn is_revoked(&self, jti: &str) -> bool {
        let guard = self.filter.load();
        if let Some(xor8) = guard.as_ref() {
            if !xor8.contains(&jti_hash(jti)) {
                return false; // XOR8 miss → definitely not revoked
            }
        } else {
            // Empty filter: revocation set is empty.
            return false;
        }
        // XOR8 hit (may be a false positive) → authoritative DashMap check.
        self.revoked.contains_key(jti)
    }

    /// Revoke a JTI — write to DB, add to DashMap, then atomically rebuild and
    /// swap in the XOR8 filter.  Revocations are rare events; O(n) rebuild is
    /// acceptable.  Readers never stall.
    ///
    /// Security: `is_revoked(jti)` returns `true` immediately after this
    /// function returns — the XOR8 is rebuilt synchronously before returning.
    pub async fn revoke(&self, jti: &str, reason: &str) -> Result<(), AgentumError> {
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        sqlx::query(
            "INSERT INTO revocation_blocklist (jti, revoked_at, reason) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
        )
        .bind(jti)
        .bind(&now_str)
        .bind(reason)
        .execute(&self.pool)
        .await?;

        self.revoked.insert(jti.to_string(), now.timestamp());
        // Rebuild XOR8 synchronously — `is_revoked(jti)` must return true as
        // soon as this function returns (security requirement).
        self.rebuild_filter();
        // Notify the prune task: expired entries can be cleaned up promptly
        // after this revocation rather than at the next 5-minute timer tick.
        self.prune_notify.notify_one();
        // Fan out to peer replicas via PG LISTEN/NOTIFY (PG only; SQLite no-op).
        // Best-effort: the row is already in `revocation_blocklist`, so peers
        // will converge via `spawn_revocation_poller` even if NOTIFY fails.
        self.notify_peers(&[jti.to_string()]).await;
        Ok(())
    }

    /// Revoke all active session JWTs for a given agent — single CTE round-trip.
    ///
    /// Previously 3 sequential DB calls: SELECT → INSERT → UPDATE.
    /// Now a single CTE executes all three operations atomically in one network
    /// round-trip: the `active` CTE snapshot feeds both the INSERT into
    /// `revocation_blocklist` and the UPDATE of `sessions`, then the outer
    /// SELECT returns the affected JTIs for in-memory cache update.
    ///
    /// PostgreSQL always executes data-modifying CTEs even if not referenced in
    /// the outer query — no risk of the INSERT/UPDATE being skipped.
    ///
    /// Returns the number of sessions revoked.
    pub async fn revoke_all_for_agent(
        &self,
        agent_id: &str,
        reason: &str,
    ) -> Result<usize, AgentumError> {
        let now = Utc::now().to_rfc3339();

        // One CTE replaces SELECT + INSERT + UPDATE (3 round-trips → 1).
        let rows: Vec<SessionJtiRow> = sqlx::query_as(
            "WITH active AS (
                 SELECT jwt_jti FROM sessions
                 WHERE agent_id = $1 AND status = 'active'
             ),
             _ins AS (
                 INSERT INTO revocation_blocklist (jti, revoked_at, reason)
                 SELECT jwt_jti, $2, $3 FROM active
                 ON CONFLICT DO NOTHING
             ),
             _upd AS (
                 UPDATE sessions SET status = 'ended', ended_at = $2
                 WHERE agent_id = $1 AND status = 'active'
             )
             SELECT COALESCE(jwt_jti,'') AS jwt_jti FROM active",
        )
        .bind(agent_id)
        .bind(&now)
        .bind(reason)
        .fetch_all(&self.pool)
        .await
        .map_err(AgentumError::Database)?;

        let count = rows.len();

        // Update in-memory state after DB writes succeed.
        let now_ts = Utc::now().timestamp();
        for row in &rows {
            self.revoked.insert(row.jwt_jti.clone(), now_ts);
        }
        if count > 0 {
            self.rebuild_filter();
            // Wake the prune task so stale entries are cleaned up promptly.
            self.prune_notify.notify_one();
            // Fan out each JTI to peer replicas via PG LISTEN/NOTIFY.
            let jtis: Vec<String> = rows.iter().map(|r| r.jwt_jti.clone()).collect();
            self.notify_peers(&jtis).await;
        }

        tracing::info!(
            agent_id,
            revoked = count,
            "revoked all active sessions for agent"
        );

        Ok(count)
    }

    /// Returns the number of revoked JTIs currently held in memory.
    pub fn len(&self) -> usize {
        self.revoked.len()
    }

    pub fn is_empty(&self) -> bool {
        self.revoked.is_empty()
    }

    /// Update in-memory revocation state after a batch revocation committed outside
    /// this struct (e.g. inside a caller-managed transaction).  No DB write is
    /// performed — callers must have already persisted the revocations before calling
    /// this method.  Rebuilds the XOR8 filter synchronously so `is_revoked()` returns
    /// `true` immediately for every supplied JTI.
    pub fn mark_revoked_batch(&self, jtis: &[String]) {
        if jtis.is_empty() {
            return;
        }
        let now = Utc::now().timestamp();
        for jti in jtis {
            self.revoked.insert(jti.clone(), now);
        }
        self.rebuild_filter();
        self.prune_notify.notify_one();
        // Fan out to peer replicas. This is sync because callers (credential
        // rotator) hold a transaction and can't await here cleanly — spawn a
        // fire-and-forget task. Peer convergence is still guaranteed by the
        // poller if this task is dropped at shutdown.
        let pool = self.pool.clone();
        let jtis_clone: Vec<String> = jtis.to_vec();
        let redis = self.redis_publisher.load_full();
        tokio::spawn(async move {
            notify_peers_with_pool(&pool, &jtis_clone).await;
            if let Some(publisher) = redis {
                publish_to_redis(&publisher, &jtis_clone).await;
            }
        });
    }

    /// Start a background task that polls the database for new revocations
    /// inserted by other gateway replicas. This is the cross-replica propagation
    /// mechanism -- revocations within the same replica are already immediate.
    ///
    /// The poller runs every `poll_interval` (recommended: 100ms for sub-200ms
    /// propagation) and fetches revocations with `revoked_at > last_checked`.
    /// Each new revocation is added to the in-memory DashMap and the XOR8 filter
    /// is rebuilt to include it.
    ///
    /// The `invalidate_cached_jti` callback is invoked for each newly discovered
    /// JTI so the caller can evict stale claim-cache entries. This decouples the
    /// blocklist from any specific cache type.
    ///
    /// Returns the JoinHandle so the caller can abort it during graceful shutdown.
    pub fn spawn_revocation_poller(
        self: Arc<Self>,
        poll_interval: Duration,
        invalidate_cached_jti: Arc<dyn Fn(&str) + Send + Sync>,
    ) -> tokio::task::JoinHandle<()> {
        let mut last_checked = Utc::now().to_rfc3339();

        tokio::spawn(async move {
            let mut interval = tokio::time::interval(poll_interval);
            interval.tick().await; // skip immediate first tick

            loop {
                interval.tick().await;

                let result = sqlx::query_as::<_, BlocklistRow>(
                    "SELECT COALESCE(jti,'') AS jti, revoked_at FROM revocation_blocklist WHERE revoked_at > $1",
                )
                .bind(&last_checked)
                .fetch_all(&self.pool)
                .await;

                match result {
                    Ok(rows) => {
                        if rows.is_empty() {
                            continue;
                        }

                        let mut new_count = 0u32;
                        for row in &rows {
                            if row.jti.is_empty() {
                                continue;
                            }

                            // Only add if not already in our local map (avoid redundant rebuilds)
                            if !self.revoked.contains_key(&row.jti) {
                                let ts = chrono::DateTime::parse_from_rfc3339(&row.revoked_at)
                                    .map(|dt| dt.timestamp())
                                    .unwrap_or(0);
                                self.revoked.insert(row.jti.clone(), ts);

                                // Invalidate the claim cache entry so the verifier re-checks
                                invalidate_cached_jti(&row.jti);

                                new_count += 1;
                            }
                        }

                        if new_count > 0 {
                            // Rebuild XOR8 filter to include newly discovered revocations
                            self.rebuild_filter();
                            tracing::info!(
                                new_revocations = new_count,
                                "cross-replica revocation propagation: discovered new revocations"
                            );
                        }

                        last_checked = Utc::now().to_rfc3339();
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "revocation poller: DB query failed (will retry)");
                    }
                }
            }
        })
    }

    /// Spawn a Postgres `LISTEN agentum_revocations` task for immediate
    /// cross-replica revocation fanout.
    ///
    /// Each `NOTIFY agentum_revocations '<jti>'` from a peer replica causes
    /// this node to add the JTI to its local blocklist, rebuild the XOR8
    /// filter synchronously, and invoke `invalidate_cached_jti(jti)` so the
    /// caller's claim cache can evict the stale entry.
    ///
    /// This complements `spawn_revocation_poller` — the poller remains the
    /// correctness backstop (runs every ~100 ms, catches anything NOTIFY
    /// dropped due to connection churn), while this listener delivers
    /// sub-millisecond propagation in the common case.
    ///
    /// `database_url` must point at the same Postgres that the pool is
    /// connected to — `PgListener` opens its own dedicated connection (LISTEN
    /// is per-connection state and can't share the pool).
    ///
    /// Returns an Err if the initial connection or `LISTEN` fails; the caller
    /// should log-and-continue (the poller still converges). On backend types
    /// other than Postgres (e.g. SQLite in tests) this returns Ok with a
    /// no-op handle — the poller is sufficient for single-node scenarios.
    pub async fn spawn_notify_listener(
        self: Arc<Self>,
        database_url: &str,
        invalidate_cached_jti: Arc<dyn Fn(&str) + Send + Sync>,
    ) -> Result<tokio::task::JoinHandle<()>, AgentumError> {
        if !is_postgres(&self.pool).await {
            tracing::debug!("revocation NOTIFY listener: non-PG backend, relying on poller");
            return Ok(tokio::spawn(async {}));
        }

        use sqlx::postgres::PgListener;
        let mut listener = PgListener::connect(database_url)
            .await
            .map_err(AgentumError::Database)?;
        listener
            .listen(REVOCATION_CHANNEL)
            .await
            .map_err(AgentumError::Database)?;
        tracing::info!(
            channel = REVOCATION_CHANNEL,
            "revocation NOTIFY listener active"
        );

        Ok(tokio::spawn(async move {
            loop {
                match listener.recv().await {
                    Ok(notification) => {
                        let jti = notification.payload().trim();
                        if jti.is_empty() {
                            continue;
                        }
                        // De-dupe: self-notify (this node just called revoke())
                        // and poller/NOTIFY races are common. Skip rebuild if
                        // the JTI is already in the local map.
                        if self.revoked.contains_key(jti) {
                            continue;
                        }

                        // Look up the authoritative revoked_at from the DB so
                        // the in-memory timestamp matches what peers see.
                        let row: Option<BlocklistRow> = sqlx::query_as::<_, BlocklistRow>(
                            "SELECT COALESCE(jti,'') AS jti, revoked_at FROM revocation_blocklist WHERE jti = $1",
                        )
                        .bind(jti)
                        .fetch_optional(&self.pool)
                        .await
                        .unwrap_or(None);

                        let revoked_at_ts = row
                            .as_ref()
                            .and_then(|r| chrono::DateTime::parse_from_rfc3339(&r.revoked_at).ok())
                            .map(|dt| dt.timestamp())
                            .unwrap_or_else(|| Utc::now().timestamp());

                        self.revoked.insert(jti.to_string(), revoked_at_ts);
                        self.rebuild_filter();
                        invalidate_cached_jti(jti);

                        // Record lag for the Prometheus gauge.
                        let lag_ms = Utc::now().timestamp_millis() - (revoked_at_ts * 1000);
                        record_revocation_lag_ms(lag_ms);

                        tracing::debug!(jti, lag_ms, "applied peer revocation via LISTEN/NOTIFY");
                    }
                    Err(e) => {
                        tracing::warn!(
                            error = %e,
                            "revocation NOTIFY listener recv failed; reconnecting"
                        );
                        // PgListener.recv() auto-reconnects internally, but if
                        // the error bubbles up here back off briefly to avoid
                        // a tight reconnect loop on hard failures.
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            }
        }))
    }

    /// Emit `NOTIFY agentum_revocations '<jti>'` for each supplied JTI. PG-only;
    /// no-op on other backends. Errors are logged but never propagated — the
    /// row is already committed to `revocation_blocklist`, so peers converge
    /// via `spawn_revocation_poller` even if NOTIFY drops.
    ///
    /// Also publishes to Redis when `enable_redis_fanout()` has been called —
    /// the Redis path is the fallback for deployments whose primary DB isn't
    /// Postgres (SQLite in dev, or PG-proxy setups that strip LISTEN/NOTIFY).
    async fn notify_peers(&self, jtis: &[String]) {
        notify_peers_with_pool(&self.pool, jtis).await;
        let pub_opt = self.redis_publisher.load_full();
        tracing::info!(
            jti_count = jtis.len(),
            redis_publisher_is_some = pub_opt.is_some(),
            "notify_peers fired"
        );
        if let Some(publisher) = pub_opt {
            publish_to_redis(&publisher, jtis).await;
        }
    }

    /// Enable Redis pubsub fanout as a fallback cross-replica propagation path.
    ///
    /// Intended for deployments that either:
    ///   1. Don't use Postgres as the primary DB (so LISTEN/NOTIFY is unavailable).
    ///   2. Run behind a PG proxy / pooler that strips asynchronous notifications.
    ///   3. Want a belt-and-braces second channel alongside PG NOTIFY.
    ///
    /// This spins up:
    ///   - A small `fred::clients::RedisPool` (size 4) for publish.
    ///   - A `fred::clients::SubscriberClient` that calls the provided
    ///     `invalidate_cached_jti` callback for each received JTI and keeps
    ///     its subscription alive across reconnects via `manage_subscriptions`.
    ///
    /// Both connections live for the lifetime of the returned `JoinHandle`.
    /// Errors from the initial connect surface via `AgentumError::Config`;
    /// post-init transient failures are logged but never propagated (peers
    /// still converge via the poller).
    ///
    /// Returns the subscriber task handle so callers can abort it on shutdown.
    pub async fn enable_redis_fanout(
        self: &Arc<Self>,
        redis_url: &str,
        invalidate_cached_jti: Arc<dyn Fn(&str) + Send + Sync>,
    ) -> Result<tokio::task::JoinHandle<()>, AgentumError> {
        use fred::prelude::{Builder, ClientLike, PubsubInterface, RedisConfig};

        let config = RedisConfig::from_url(redis_url).map_err(|e| {
            AgentumError::Config(format!("invalid redis_url for revocation fanout: {e}"))
        })?;

        let publisher = Builder::from_config(config.clone())
            .build_pool(4)
            .map_err(|e| AgentumError::Config(format!("redis publisher pool build failed: {e}")))?;
        publisher.connect();
        publisher
            .wait_for_connect()
            .await
            .map_err(|e| AgentumError::Config(format!("redis publisher connect failed: {e}")))?;
        self.redis_publisher
            .store(Some(Arc::new(publisher.clone())));

        let subscriber = Builder::from_config(config)
            .build_subscriber_client()
            .map_err(|e| AgentumError::Config(format!("redis subscriber build failed: {e}")))?;
        subscriber.connect();
        subscriber
            .wait_for_connect()
            .await
            .map_err(|e| AgentumError::Config(format!("redis subscriber connect failed: {e}")))?;
        let _manage = subscriber.manage_subscriptions();
        subscriber
            .subscribe(REDIS_REVOCATION_CHANNEL)
            .await
            .map_err(|e| {
                AgentumError::Config(format!("redis subscribe to revocation channel failed: {e}"))
            })?;

        tracing::info!(
            channel = REDIS_REVOCATION_CHANNEL,
            "revocation Redis pubsub listener active"
        );

        let bl = Arc::clone(self);
        let mut message_rx = fred::prelude::EventInterface::message_rx(&subscriber);
        let handle = tokio::spawn(async move {
            // Keep the subscriber alive for the life of the task — dropping
            // it would tear down the underlying connection and stop the
            // message pump.
            let _subscriber_keep_alive = subscriber;
            loop {
                match message_rx.recv().await {
                    Ok(msg) => {
                        let jti = match &msg.value {
                            fred::prelude::RedisValue::String(s) => s.to_string(),
                            fred::prelude::RedisValue::Bytes(b) => {
                                match std::str::from_utf8(b.as_ref()) {
                                    Ok(s) => s.to_string(),
                                    Err(_) => continue,
                                }
                            }
                            _ => continue,
                        };
                        let jti = jti.trim();
                        if jti.is_empty() {
                            continue;
                        }
                        // De-dupe against self-publish and LISTEN/NOTIFY races.
                        if bl.revoked.contains_key(jti) {
                            continue;
                        }

                        // Authoritative revoked_at from DB so the in-memory
                        // timestamp matches what peers see (falls back to
                        // now() if the row hasn't committed yet on this node).
                        let row: Option<BlocklistRow> = sqlx::query_as::<_, BlocklistRow>(
                            "SELECT COALESCE(jti,'') AS jti, revoked_at FROM revocation_blocklist WHERE jti = $1",
                        )
                        .bind(jti)
                        .fetch_optional(&bl.pool)
                        .await
                        .unwrap_or(None);

                        let revoked_at_ts = row
                            .as_ref()
                            .and_then(|r| chrono::DateTime::parse_from_rfc3339(&r.revoked_at).ok())
                            .map(|dt| dt.timestamp())
                            .unwrap_or_else(|| Utc::now().timestamp());

                        bl.revoked.insert(jti.to_string(), revoked_at_ts);
                        bl.rebuild_filter();
                        invalidate_cached_jti(jti);

                        let lag_ms = Utc::now().timestamp_millis() - (revoked_at_ts * 1000);
                        record_revocation_lag_ms(lag_ms);

                        tracing::debug!(jti, lag_ms, "applied peer revocation via Redis pubsub");
                    }
                    Err(e) => {
                        // BroadcastReceiver::recv() returns Err on Lagged or
                        // Closed. Lagged means the task fell behind: accept the
                        // drop (the poller is still the correctness backstop).
                        // Closed means the subscriber was dropped — exit.
                        if matches!(e, tokio::sync::broadcast::error::RecvError::Closed) {
                            tracing::warn!(
                                "revocation Redis pubsub channel closed; exiting listener"
                            );
                            return;
                        }
                        tracing::warn!(
                            error = %e,
                            "revocation Redis pubsub recv lagged; continuing"
                        );
                    }
                }
            }
        });

        Ok(handle)
    }

    /// Prune in-memory entries for JTIs whose underlying JWT has certainly expired,
    /// then rebuild the XOR8 filter and atomically swap it in.  No reader stall.
    pub fn prune_expired(&self) {
        let cutoff = Utc::now().timestamp() - MAX_JWT_TTL_SECS;
        self.revoked.retain(|_, revoked_at| *revoked_at > cutoff);
        self.rebuild_filter();
    }

    /// Build a fresh XOR8 filter from the current DashMap contents and atomically
    /// swap it in.  Readers see either the old or new snapshot — never a partial state.
    fn rebuild_filter(&self) {
        let new_filter = build_xor8(&self.revoked);
        self.filter.store(Arc::new(new_filter));
    }
}

// ── private helpers ───────────────────────────────────────────────────────────

/// Shared implementation for NOTIFY emission — callable from both `&self` and
/// spawned-task contexts (e.g. `mark_revoked_batch` which is sync).
async fn notify_peers_with_pool(pool: &sqlx::AnyPool, jtis: &[String]) {
    if jtis.is_empty() {
        return;
    }
    if !is_postgres(pool).await {
        return;
    }
    // `pg_notify(channel, payload)` accepts parameter binding for both args;
    // the bare `NOTIFY <channel>, '<payload>'` statement does not support
    // parameters so we use the function form.
    for jti in jtis {
        if jti.is_empty() {
            continue;
        }
        if let Err(e) = sqlx::query("SELECT pg_notify($1, $2)")
            .bind(REVOCATION_CHANNEL)
            .bind(jti)
            .execute(pool)
            .await
        {
            tracing::warn!(
                error = %e,
                jti,
                "pg_notify failed; peers will converge via poller"
            );
        }
    }
}

/// Publish each JTI on the Redis revocation channel. Best-effort: every failure
/// is logged at warn level but never propagated, since the authoritative row is
/// already in `revocation_blocklist` and peers converge via the poller.
async fn publish_to_redis(publisher: &fred::clients::RedisPool, jtis: &[String]) {
    use fred::prelude::PubsubInterface;
    for jti in jtis {
        if jti.is_empty() {
            continue;
        }
        match publisher
            .next()
            .publish::<i64, _, _>(REDIS_REVOCATION_CHANNEL, jti.as_str())
            .await
        {
            Ok(n) => {
                tracing::info!(jti, subscribers = n, "redis pubsub revocation published");
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    jti,
                    "redis pubsub publish failed; peers will converge via poller"
                );
            }
        }
    }
}

/// Build an XOR8 filter from a DashMap of revoked JTIs.
/// Returns `None` if the set is empty (no filter needed — `is_revoked` short-circuits).
fn build_xor8(revoked: &DashMap<String, i64, RandomState>) -> Option<Xor8> {
    if revoked.is_empty() {
        return None;
    }
    let keys: Vec<u64> = revoked.iter().map(|kv| jti_hash(kv.key())).collect();
    Some(Xor8::from(keys.as_slice()))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS revocation_blocklist (jti TEXT PRIMARY KEY, revoked_at TEXT, reason TEXT)",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS sessions (session_id TEXT, agent_id TEXT, jwt_jti TEXT, status TEXT, ended_at TEXT)",
        )
        .execute(&pool)
        .await
        .unwrap();
        pool
    }

    #[tokio::test]
    async fn revoke_and_check() {
        let pool = test_pool().await;
        let bl = RevocationBlocklist::load_from_db(pool).await.unwrap();
        assert!(!bl.is_revoked("jti-123"));
        bl.revoke("jti-123", "test").await.unwrap();
        assert!(bl.is_revoked("jti-123"));
    }

    #[tokio::test]
    async fn load_persisted_revocations() {
        let pool = test_pool().await;
        let now = Utc::now().to_rfc3339();
        sqlx::query("INSERT INTO revocation_blocklist (jti, revoked_at) VALUES ($1, $2)")
            .bind("pre-existing-jti")
            .bind(&now)
            .execute(&pool)
            .await
            .unwrap();

        let bl = RevocationBlocklist::load_from_db(pool).await.unwrap();
        assert!(bl.is_revoked("pre-existing-jti"));
    }

    #[tokio::test]
    async fn revoke_all_for_agent_with_begin_immediate() {
        let pool = test_pool().await;
        sqlx::query(
            "INSERT INTO sessions (session_id, agent_id, jwt_jti, status) VALUES ('s1', 'agent-a', 'jti-1', 'active')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO sessions (session_id, agent_id, jwt_jti, status) VALUES ('s2', 'agent-a', 'jti-2', 'ended')",
        )
        .execute(&pool)
        .await
        .unwrap();

        let bl = RevocationBlocklist::load_from_db(pool.clone())
            .await
            .unwrap();
        let count = bl.revoke_all_for_agent("agent-a", "test").await.unwrap();
        assert_eq!(count, 1); // only the active session
        assert!(bl.is_revoked("jti-1"));
        assert!(!bl.is_revoked("jti-2")); // ended sessions are not revoked

        #[derive(sqlx::FromRow)]
        struct StatusRow {
            status: String,
        }
        let row: StatusRow = sqlx::query_as("SELECT status FROM sessions WHERE session_id = 's1'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(row.status.as_str(), "ended");
    }

    /// Security invariant: `is_revoked()` returns `true` immediately after
    /// `revoke()` returns — zero propagation delay.
    #[tokio::test]
    async fn revocation_is_immediately_visible() {
        let pool = test_pool().await;
        let bl = RevocationBlocklist::load_from_db(pool).await.unwrap();
        let jti = "jti-immediate-visibility";
        assert!(!bl.is_revoked(jti), "must not be revoked before revoke()");
        bl.revoke(jti, "test").await.unwrap();
        assert!(
            bl.is_revoked(jti),
            "must be revoked immediately after revoke()"
        );
    }

    /// Security invariant: `is_revoked()` returns `true` for all JTIs
    /// immediately after `revoke_all_for_agent()` returns.
    #[tokio::test]
    async fn revoke_all_visibility_is_immediate() {
        let pool = test_pool().await;
        for i in 0..5u32 {
            let sess_id = format!("sess-{i}");
            let jti_id = format!("jti-bulk-{i}");
            sqlx::query(
                "INSERT INTO sessions (session_id, agent_id, jwt_jti, status) VALUES ($1, 'agent-b', $2, 'active')",
            )
            .bind(&sess_id)
            .bind(&jti_id)
            .execute(&pool)
            .await
            .unwrap();
        }
        let bl = RevocationBlocklist::load_from_db(pool).await.unwrap();
        let count = bl
            .revoke_all_for_agent("agent-b", "bulk-test")
            .await
            .unwrap();
        assert_eq!(count, 5);
        for i in 0..5u32 {
            let jti = format!("jti-bulk-{i}");
            assert!(
                bl.is_revoked(&jti),
                "jti-bulk-{i} must be immediately revoked"
            );
        }
    }

    #[tokio::test]
    async fn xor8_gives_no_false_negatives() {
        let pool = test_pool().await;
        let bl = RevocationBlocklist::load_from_db(pool).await.unwrap();

        for i in 0..100 {
            let jti = format!("jti-xor8-test-{i}");
            bl.revoke(&jti, "test").await.unwrap();
        }
        for i in 0..100 {
            let jti = format!("jti-xor8-test-{i}");
            assert!(bl.is_revoked(&jti), "false negative on {jti}");
        }
    }

    #[tokio::test]
    async fn prune_expired_rebuilds_filter() {
        let pool = test_pool().await;
        let bl = RevocationBlocklist::load_from_db(pool).await.unwrap();

        bl.revoke("jti-prune-me", "test").await.unwrap();
        assert!(bl.is_revoked("jti-prune-me"));

        // Force the entry to appear expired by backdating its revoked_at timestamp.
        bl.revoked.insert("jti-prune-me".to_string(), 0);

        bl.prune_expired();

        assert!(!bl.revoked.contains_key("jti-prune-me"));
        assert!(!bl.is_revoked("jti-prune-me"));
    }

    #[tokio::test]
    async fn empty_blocklist_returns_false_immediately() {
        let pool = test_pool().await;
        let bl = RevocationBlocklist::load_from_db(pool).await.unwrap();
        assert!(!bl.is_revoked("any-jti"));
        assert!(bl.filter.load().is_none());
    }

    /// The prune task must be a no-op when the blocklist is empty — no rebuild.
    #[tokio::test]
    async fn pruning_task_skips_empty_blocklist() {
        let pool = test_pool().await;
        let bl = Arc::new(RevocationBlocklist::load_from_db(pool).await.unwrap());
        Arc::clone(&bl).spawn_pruning_task();
        // Trigger the notify path with an empty blocklist; must not panic.
        bl.prune_notify.notify_one();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!bl.is_revoked("any-jti"));
    }

    #[test]
    fn jti_hash_is_deterministic() {
        let h1 = jti_hash("jti-test-abc");
        let h2 = jti_hash("jti-test-abc");
        assert_eq!(h1, h2);
        let h3 = jti_hash("jti-test-xyz");
        assert_ne!(h1, h3);
    }

    /// Cross-replica propagation: the poller discovers revocations inserted
    /// directly into the DB (simulating another replica) and updates the
    /// in-memory blocklist + fires the invalidation callback.
    #[tokio::test]
    async fn revocation_poller_discovers_external_revocations() {
        let pool = test_pool().await;
        let bl = Arc::new(
            RevocationBlocklist::load_from_db(pool.clone())
                .await
                .unwrap(),
        );

        // Start poller with a callback that records invalidated JTIs
        let invalidated = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let inv_clone = Arc::clone(&invalidated);
        let _handle = Arc::clone(&bl).spawn_revocation_poller(
            Duration::from_millis(50),
            Arc::new(move |jti: &str| {
                inv_clone.lock().unwrap().push(jti.to_string());
            }),
        );

        // Simulate an external replica inserting a revocation directly into the DB
        let now = Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO revocation_blocklist (jti, revoked_at, reason) VALUES ($1, $2, $3)",
        )
        .bind("external-jti-1")
        .bind(&now)
        .bind("external-revocation")
        .execute(&pool)
        .await
        .unwrap();

        // Wait for the poller to pick it up
        tokio::time::sleep(Duration::from_millis(200)).await;

        // The blocklist should now know about the external revocation
        assert!(
            bl.is_revoked("external-jti-1"),
            "poller should have discovered external revocation"
        );

        // The callback should have been called
        let inv = invalidated.lock().unwrap();
        assert!(
            inv.contains(&"external-jti-1".to_string()),
            "cache invalidation callback should have fired"
        );

        _handle.abort();
    }

    /// The poller must not re-add JTIs that are already in the local DashMap
    /// (e.g. revoked locally then seen again from DB). This avoids redundant
    /// XOR8 rebuilds and duplicate invalidation callbacks.
    #[tokio::test]
    async fn revocation_poller_skips_already_known_jtis() {
        let pool = test_pool().await;
        let bl = Arc::new(
            RevocationBlocklist::load_from_db(pool.clone())
                .await
                .unwrap(),
        );

        // Revoke locally first
        bl.revoke("local-jti-1", "local").await.unwrap();
        assert!(bl.is_revoked("local-jti-1"));

        let invalidated = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let inv_clone = Arc::clone(&invalidated);
        let _handle = Arc::clone(&bl).spawn_revocation_poller(
            Duration::from_millis(50),
            Arc::new(move |jti: &str| {
                inv_clone.lock().unwrap().push(jti.to_string());
            }),
        );

        // Wait for poller to run a couple of cycles
        tokio::time::sleep(Duration::from_millis(200)).await;

        // The callback should NOT have been called for the already-known JTI
        let inv = invalidated.lock().unwrap();
        assert!(
            !inv.contains(&"local-jti-1".to_string()),
            "poller should not re-invalidate already-known JTI"
        );

        _handle.abort();
    }

    fn test_database_url() -> String {
        std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        })
    }

    /// Two-node LISTEN/NOTIFY test:
    /// revoke on node A, immediately try to use the JWT against node B → blocked.
    ///
    /// Both `RevocationBlocklist` instances share the same Postgres database
    /// (the production deployment model). Node A calls `revoke()`, which emits
    /// `NOTIFY agentum_revocations` after the INSERT; node B's
    /// `spawn_notify_listener` task receives the notification and adds the JTI
    /// to its local XOR8 filter.
    ///
    /// Propagation must be fast (<500 ms) and must happen via LISTEN/NOTIFY —
    /// the poller would also eventually propagate, but only on its 1s interval
    /// in this test (deliberately configured longer than the timeout so a
    /// passing test proves the NOTIFY path, not the poll fallback).
    #[tokio::test]
    async fn two_node_revocation_propagates_via_listen_notify() {
        // Reset the cached backend probe so this test exercises the probe path
        // even if an earlier test primed it. Safe because both nodes here point
        // at the same Postgres URL.
        DB_BACKEND.store(0, Ordering::Relaxed);

        // Node A: standard pool, isolated schema.
        let pool_a = test_pool().await;
        // Node B: a separate pool pointing at the same DB. Use the `public`
        // schema so the listener's raw-URL connection (which has no SET
        // search_path) can still resolve `revocation_blocklist` for the
        // revoked_at lookup.  To avoid colliding with parallel tests, scope
        // this test's JTI by a UUID so rows can't collide.
        sqlx::any::install_default_drivers();
        let pool_b = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&test_database_url())
            .await
            .unwrap();
        // Ensure the table exists in `public` for node B and the listener.
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS public.revocation_blocklist \
             (jti TEXT PRIMARY KEY, revoked_at TEXT, reason TEXT)",
        )
        .execute(&pool_b)
        .await
        .unwrap();

        // Point node A at public too so NOTIFY + the INSERT hit the same row
        // the listener will look up.  We override the earlier `SET search_path`
        // so the rest of the session uses public.
        sqlx::query("SET search_path TO public")
            .execute(&pool_a)
            .await
            .unwrap();

        let bl_a = Arc::new(RevocationBlocklist::load_from_db(pool_a).await.unwrap());
        let bl_b = Arc::new(RevocationBlocklist::load_from_db(pool_b).await.unwrap());

        // Spawn the NOTIFY listener on node B with a callback that records
        // invalidations so we can assert the claim-cache hook fires.
        let invalidated = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let inv_clone = Arc::clone(&invalidated);
        let listener_handle = Arc::clone(&bl_b)
            .spawn_notify_listener(
                &test_database_url(),
                Arc::new(move |jti: &str| {
                    inv_clone.lock().unwrap().push(jti.to_string());
                }),
            )
            .await
            .expect("listener should start against a live Postgres");

        // Also start node B's poller — but with a deliberately long interval
        // so any observed propagation within 500 ms must be via NOTIFY, not
        // the poller's 1 s tick.
        let bl_b_for_poller = Arc::clone(&bl_b);
        let _poller_handle = bl_b_for_poller
            .spawn_revocation_poller(Duration::from_secs(1), Arc::new(|_jti: &str| {}));

        let jti = format!("two-node-jti-{}", uuid::Uuid::new_v4().simple());
        assert!(
            !bl_b.is_revoked(&jti),
            "node B must not know about {jti} before the revoke"
        );

        // Node A revokes. This commits to `public.revocation_blocklist` AND
        // emits `NOTIFY agentum_revocations '<jti>'`.
        bl_a.revoke(&jti, "two-node-test").await.unwrap();
        assert!(
            bl_a.is_revoked(&jti),
            "node A must see its own revocation immediately"
        );

        // Poll up to 500 ms for node B to see it. This must succeed via
        // NOTIFY — the poller's 1 s interval ensures it can't win the race.
        let deadline = std::time::Instant::now() + Duration::from_millis(500);
        while std::time::Instant::now() < deadline {
            if bl_b.is_revoked(&jti) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            bl_b.is_revoked(&jti),
            "node B must see {jti} via LISTEN/NOTIFY within 500ms"
        );

        // The cache-invalidation callback must have fired for the JTI.
        {
            let inv = invalidated.lock().unwrap();
            assert!(
                inv.iter().any(|s| s == &jti),
                "invalidation callback must have fired for {jti}; saw {:?}",
                *inv
            );
        }

        // Cleanup the public row so parallel runs stay isolated.
        sqlx::query("DELETE FROM public.revocation_blocklist WHERE jti = $1")
            .bind(&jti)
            .execute(&bl_a.pool)
            .await
            .ok();

        listener_handle.abort();
    }

    /// `max_revocation_lag_seconds()` returns Some(...) once a NOTIFY has been
    /// applied via the listener.  The gauge is monotonic — this exercises the
    /// Prometheus metric surface.
    #[tokio::test]
    async fn notify_listener_records_revocation_lag_sample() {
        // Reset probe + lag gauge so the test exercises fresh measurement
        // paths independent of prior parallel tests.
        DB_BACKEND.store(0, Ordering::Relaxed);
        MAX_REVOCATION_LAG_MS.store(-1, Ordering::Relaxed);

        let pool_a = test_pool().await;
        sqlx::any::install_default_drivers();
        let pool_b = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&test_database_url())
            .await
            .unwrap();
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS public.revocation_blocklist \
             (jti TEXT PRIMARY KEY, revoked_at TEXT, reason TEXT)",
        )
        .execute(&pool_b)
        .await
        .unwrap();
        sqlx::query("SET search_path TO public")
            .execute(&pool_a)
            .await
            .unwrap();

        let bl_a = Arc::new(RevocationBlocklist::load_from_db(pool_a).await.unwrap());
        let bl_b = Arc::new(RevocationBlocklist::load_from_db(pool_b).await.unwrap());
        let handle = Arc::clone(&bl_b)
            .spawn_notify_listener(&test_database_url(), Arc::new(|_| {}))
            .await
            .unwrap();

        let jti = format!("lag-jti-{}", uuid::Uuid::new_v4().simple());
        bl_a.revoke(&jti, "lag-test").await.unwrap();

        // Wait for propagation.
        let deadline = std::time::Instant::now() + Duration::from_millis(500);
        while std::time::Instant::now() < deadline {
            if bl_b.is_revoked(&jti) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(bl_b.is_revoked(&jti));

        assert!(
            max_revocation_lag_seconds().is_some(),
            "lag gauge should have a sample after a NOTIFY round-trip"
        );

        sqlx::query("DELETE FROM public.revocation_blocklist WHERE jti = $1")
            .bind(&jti)
            .execute(&bl_a.pool)
            .await
            .ok();
        handle.abort();
    }

    /// Redis fanout is strictly opt-in — the publisher slot must remain `None`
    /// until `enable_redis_fanout` succeeds.  This pins the zero-overhead
    /// guarantee for deployments without `redis_url`.
    #[tokio::test]
    async fn redis_publisher_slot_is_none_by_default() {
        let pool = test_pool().await;
        let bl = RevocationBlocklist::load_from_db(pool).await.unwrap();
        assert!(
            bl.redis_publisher.load_full().is_none(),
            "redis_publisher must be None before enable_redis_fanout is called"
        );
        // Round-trip a revoke — must not panic or try to reach Redis.
        bl.revoke("no-redis-jti", "test").await.unwrap();
        assert!(bl.is_revoked("no-redis-jti"));
    }

    fn redis_test_url() -> Option<String> {
        std::env::var("TEST_REDIS_URL")
            .ok()
            .or_else(|| Some("redis://127.0.0.1:6379".into()))
    }

    async fn redis_is_reachable(url: &str) -> bool {
        use fred::prelude::{Builder, ClientLike, RedisConfig};
        let Ok(cfg) = RedisConfig::from_url(url) else {
            return false;
        };
        let Ok(client) = Builder::from_config(cfg).build() else {
            return false;
        };
        client.connect();
        tokio::time::timeout(Duration::from_millis(500), client.wait_for_connect())
            .await
            .is_ok_and(|r| r.is_ok())
    }

    /// Two-node Redis pubsub test:
    /// revoke on node A, node B sees the JTI via SUBSCRIBE within 500ms.
    ///
    /// The poller is deliberately configured at 1s so a passing test proves
    /// the Redis pubsub path (not the poller fallback).
    #[tokio::test]
    async fn two_node_revocation_propagates_via_redis_pubsub() {
        DB_BACKEND.store(0, Ordering::Relaxed);

        let Some(redis_url) = redis_test_url() else {
            eprintln!("skipping: TEST_REDIS_URL not set");
            return;
        };
        if !redis_is_reachable(&redis_url).await {
            eprintln!("skipping: no Redis reachable at {redis_url}");
            return;
        }

        let pool_a = test_pool().await;
        sqlx::any::install_default_drivers();
        let pool_b = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&test_database_url())
            .await
            .unwrap();
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS public.revocation_blocklist \
             (jti TEXT PRIMARY KEY, revoked_at TEXT, reason TEXT)",
        )
        .execute(&pool_b)
        .await
        .unwrap();
        sqlx::query("SET search_path TO public")
            .execute(&pool_a)
            .await
            .unwrap();

        let bl_a = Arc::new(RevocationBlocklist::load_from_db(pool_a).await.unwrap());
        let bl_b = Arc::new(RevocationBlocklist::load_from_db(pool_b).await.unwrap());

        // Enable Redis fanout on both nodes. Node A publishes on revoke; node
        // B consumes via SUBSCRIBE and applies locally.
        let invalidated = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let inv_clone = Arc::clone(&invalidated);
        let redis_handle_b = bl_b
            .enable_redis_fanout(
                &redis_url,
                Arc::new(move |jti: &str| {
                    inv_clone.lock().unwrap().push(jti.to_string());
                }),
            )
            .await
            .expect("node B: redis fanout should start against local redis");
        let _redis_handle_a = bl_a
            .enable_redis_fanout(&redis_url, Arc::new(|_| {}))
            .await
            .expect("node A: redis fanout should start against local redis");

        // Long-interval poller on node B so any propagation <500ms must come
        // via Redis, not the poller.
        let bl_b_for_poller = Arc::clone(&bl_b);
        let _poller_handle =
            bl_b_for_poller.spawn_revocation_poller(Duration::from_secs(1), Arc::new(|_: &str| {}));

        let jti = format!("redis-jti-{}", uuid::Uuid::new_v4().simple());
        assert!(
            !bl_b.is_revoked(&jti),
            "node B must not know about {jti} yet"
        );

        bl_a.revoke(&jti, "redis-pubsub-test").await.unwrap();
        assert!(bl_a.is_revoked(&jti));

        let deadline = std::time::Instant::now() + Duration::from_millis(500);
        while std::time::Instant::now() < deadline {
            if bl_b.is_revoked(&jti) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            bl_b.is_revoked(&jti),
            "node B must see {jti} via Redis pubsub within 500ms"
        );

        {
            let inv = invalidated.lock().unwrap();
            assert!(
                inv.iter().any(|s| s == &jti),
                "invalidation callback must fire for {jti}; saw {:?}",
                *inv
            );
        }

        sqlx::query("DELETE FROM public.revocation_blocklist WHERE jti = $1")
            .bind(&jti)
            .execute(&bl_a.pool)
            .await
            .ok();
        redis_handle_b.abort();
    }

    #[tokio::test]
    async fn concurrent_revoke_and_read() {
        use std::sync::Arc as StdArc;
        let pool = test_pool().await;
        let bl = StdArc::new(RevocationBlocklist::load_from_db(pool).await.unwrap());

        let bl2 = StdArc::clone(&bl);
        let writer = tokio::spawn(async move {
            for i in 0..50 {
                bl2.revoke(&format!("concurrent-jti-{i}"), "test")
                    .await
                    .unwrap();
            }
        });

        let bl3 = StdArc::clone(&bl);
        let reader = tokio::spawn(async move {
            for i in 0..50 {
                let _ = bl3.is_revoked(&format!("concurrent-jti-{i}"));
            }
        });

        let _ = tokio::join!(writer, reader);

        for i in 0..50 {
            assert!(bl.is_revoked(&format!("concurrent-jti-{i}")));
        }
    }
}
