use fred::prelude::*;
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Thin async wrapper around a Fred Redis client pool.
///
/// Provides typed get/set/del/exists with serde_json serialisation.
/// All errors are treated as cache misses — Redis failures never propagate
/// to callers; the system falls back gracefully to the DB.
#[derive(Clone)]
pub struct RedisCache {
    client: RedisPool,
}

impl RedisCache {
    /// Connect to Redis and return a cache handle.
    /// `url` — e.g. `redis://127.0.0.1:6379` or `rediss://user:pass@host:6380`
    pub async fn connect(
        url: &str,
        _password: Option<&str>,
    ) -> Result<Self, fred::error::RedisError> {
        let config = RedisConfig::from_url(url)?;
        // 16 connections: each fire-and-forget L2 write (tokio::spawn) checks out one
        // connection. Under burst (50 concurrent requests each spawning a Redis write),
        // pool=8 forces 42 tasks to queue; pool=16 halves median wait time for bursts
        // up to 16 concurrent writes — the realistic P99 concurrency on a single node.
        let pool = Builder::from_config(config).build_pool(16)?;
        pool.connect();
        pool.wait_for_connect().await?;
        Ok(Self { client: pool })
    }

    /// Get a deserializable value. Returns `None` on miss or any error.
    pub async fn get<T: for<'de> Deserialize<'de>>(&self, key: &str) -> Option<T> {
        match self.client.get::<Option<String>, _>(key).await {
            Ok(Some(json)) => serde_json::from_str(&json).ok(),
            Ok(None) => None,
            Err(e) => {
                tracing::debug!(key, "redis get error (cache miss): {e}");
                None
            }
        }
    }

    /// Set a serializable value with an optional TTL.
    pub async fn set<T: Serialize>(&self, key: &str, value: &T, ttl: Option<Duration>) {
        let Ok(json) = serde_json::to_string(value) else {
            return;
        };
        let expiry = ttl.map(|d| Expiration::EX(d.as_secs() as i64));
        if let Err(e) = self
            .client
            .set::<(), _, _>(key, json, expiry, None, false)
            .await
        {
            tracing::debug!(key, "redis set error: {e}");
        }
    }

    /// Delete a key.
    pub async fn del(&self, key: &str) {
        if let Err(e) = self.client.del::<i64, _>(key).await {
            tracing::debug!(key, "redis del error: {e}");
        }
    }

    /// Check if a key exists (used for JWT revocation fast path).
    pub async fn exists(&self, key: &str) -> bool {
        match self.client.exists::<bool, _>(key).await {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!(key, "redis exists error: {e}");
                false
            }
        }
    }

    /// Atomic SETEX: set key=value with TTL only if it does not already exist.
    pub async fn set_nx(&self, key: &str, value: &str, ttl: Duration) {
        if let Err(e) = self
            .client
            .set::<(), _, _>(
                key,
                value,
                Some(Expiration::EX(ttl.as_secs() as i64)),
                Some(SetOptions::NX),
                false,
            )
            .await
        {
            tracing::debug!(key, "redis set_nx error: {e}");
        }
    }

    /// Delete multiple keys by their exact names (used for route cache invalidation).
    pub async fn del_many(&self, keys: &[String]) {
        if keys.is_empty() {
            return;
        }
        let key_refs: Vec<&str> = keys.iter().map(String::as_str).collect();
        if let Err(e) = self.client.del::<i64, _>(key_refs).await {
            tracing::debug!("redis del_many error: {e}");
        }
    }

    /// Add a member to a sorted set with the given score (unix timestamp).
    /// Used by the SimHash dedup worker to persist the rolling 10-minute window.
    pub async fn zadd(&self, key: &str, score: f64, member: &str) {
        if let Err(e) = self
            .client
            .zadd::<i64, _, _>(key, None, None, false, false, (score, member))
            .await
        {
            tracing::debug!(key, "redis zadd error: {e}");
        }
    }

    /// Remove members with scores in `[min_score, max_score]`.
    /// Used to evict SimHash entries older than the 10-minute window.
    pub async fn zremrangebyscore(&self, key: &str, min: f64, max: f64) {
        use fred::types::{ZRange, ZRangeBound, ZRangeKind};
        let range_min = ZRange {
            kind: ZRangeKind::Inclusive,
            range: ZRangeBound::Score(min),
        };
        let range_max = ZRange {
            kind: ZRangeKind::Inclusive,
            range: ZRangeBound::Score(max),
        };
        if let Err(e) = self
            .client
            .zremrangebyscore::<i64, _, _, _>(key, range_min, range_max)
            .await
        {
            tracing::debug!(key, "redis zremrangebyscore error: {e}");
        }
    }

    /// Return all members in the sorted set with scores in `[min, max]`.
    /// Returns `(member, score)` pairs sorted by score ascending.
    pub async fn zrangebyscore(&self, key: &str, min: f64, max: f64) -> Vec<(String, f64)> {
        use fred::types::{ZRange, ZRangeBound, ZRangeKind};
        let range_min = ZRange {
            kind: ZRangeKind::Inclusive,
            range: ZRangeBound::Score(min),
        };
        let range_max = ZRange {
            kind: ZRangeKind::Inclusive,
            range: ZRangeBound::Score(max),
        };
        match self
            .client
            .zrangebyscore::<Vec<(String, f64)>, _, _, _>(key, range_min, range_max, true, None)
            .await
        {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!(key, "redis zrangebyscore error: {e}");
                vec![]
            }
        }
    }
}
