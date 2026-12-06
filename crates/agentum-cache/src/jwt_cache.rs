use std::time::Duration;

use crate::redis::RedisCache;

/// Redis-backed JWT revocation cache.
///
/// Complements the in-process XOR8 + DashMap blocklist with a cross-process
/// L2 layer. On a cache hit (key exists in Redis) the JWT is revoked without
/// any DB round-trip, even across multiple API/gateway processes.
///
/// Write path (JWT revocation):
///   1. Write to PostgreSQL/SQLite revocation_blocklist table (authoritative)
///   2. Update in-process XOR8 + DashMap
///   3. Set Redis key with TTL matching JWT remaining lifetime
///
/// Read path (JWT verification):
///   1. Check XOR8 (in-process, ~5ns) — if clear, allow
///   2. If XOR8 says revoked, confirm with DashMap (~50ns)
///   3. Fallback: check Redis (`jwt_revoked:{jti}`)
///   4. Last resort: DB query
///
/// Redis key format: `jwt_revoked:{jti}` → value `"1"`, TTL = JWT remaining lifetime
#[derive(Clone)]
pub struct JwtRevocationCache {
    redis: RedisCache,
}

const KEY_PREFIX: &str = "jwt_revoked:";
/// Default TTL for revocation entries in Redis. Tokens don't expire, so
/// revocation entries are kept for 7 days (DB is authoritative after that).
const DEFAULT_TTL_SECS: u64 = 7 * 24 * 3600;

impl JwtRevocationCache {
    pub fn new(redis: RedisCache) -> Self {
        Self { redis }
    }

    /// Mark a JTI as revoked in Redis with the given TTL.
    pub async fn revoke(&self, jti: &str, ttl_secs: Option<u64>) {
        let key = format!("{KEY_PREFIX}{jti}");
        let ttl = Duration::from_secs(ttl_secs.unwrap_or(DEFAULT_TTL_SECS));
        self.redis.set_nx(&key, "1", ttl).await;
    }

    /// Check if a JTI is revoked. Returns `false` on any Redis error (fail-open).
    pub async fn is_revoked(&self, jti: &str) -> bool {
        let key = format!("{KEY_PREFIX}{jti}");
        self.redis.exists(&key).await
    }

    /// Remove a revocation entry (used when TTL cleanup is needed immediately).
    pub async fn clear(&self, jti: &str) {
        let key = format!("{KEY_PREFIX}{jti}");
        self.redis.del(&key).await;
    }
}
