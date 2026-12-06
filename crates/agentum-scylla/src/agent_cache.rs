use chrono::Utc;
use scylla::frame::value::CqlTimestamp;
use scylla::FromRow;

use crate::connection::ScyllaPool;

/// Agent record stored in ScyllaDB for gateway hot-path authentication.
/// 30-minute TTL hot copy of key agent fields — avoids PostgreSQL round-trips on
/// every proxied request. On cache miss the gateway falls back to PostgreSQL and
/// backfills ScyllaDB for the next request.
#[derive(Debug, Clone, FromRow)]
pub struct ScyllaAgentCache {
    pub agent_id: String,
    pub status: String,
    pub public_key_pem: String,
    pub trust_level: String,
    pub updated_at: Option<i64>, // milliseconds since epoch
    /// OPEN-02: owning tenant, stamped at write time from the
    /// Postgres-authoritative agent lookup. `None` for historical rows.
    pub tenant_id: Option<String>,
}

/// ScyllaDB-backed agent cache store for gateway hot-path auth.
pub struct ScyllaAgentCacheStore<'a> {
    pool: &'a ScyllaPool,
}

impl<'a> ScyllaAgentCacheStore<'a> {
    pub fn new(pool: &'a ScyllaPool) -> Self {
        Self { pool }
    }

    /// Upsert an agent entry (called on agent registration and status change).
    /// TTL = 1800s (30 minutes) — set in the prepared statement.
    pub async fn upsert(
        &self,
        agent_id: &str,
        status: &str,
        public_key_pem: &str,
        trust_level: &str,
        tenant_id: &str,
    ) -> anyhow::Result<()> {
        // scylla 0.14 strictly type-checks binds: CQL Timestamp requires
        // `CqlTimestamp(i64)`, not a bare `i64` (which serializes as BigInt
        // and is rejected at the driver type-check step).
        let now = CqlTimestamp(Utc::now().timestamp_millis());
        self.pool
            .session
            .execute_unpaged(
                &self.pool.prepared.agent_cache_upsert,
                (
                    agent_id,
                    status,
                    public_key_pem,
                    trust_level,
                    now,
                    tenant_id,
                ),
            )
            .await?;
        Ok(())
    }

    /// Look up an agent by agent_id. Returns None on cache miss.
    pub async fn get(&self, agent_id: &str) -> anyhow::Result<Option<ScyllaAgentCache>> {
        let result = self
            .pool
            .session
            .execute_unpaged(&self.pool.prepared.agent_cache_get, (agent_id,))
            .await?;

        let entry = result
            .rows_typed_or_empty::<ScyllaAgentCache>()
            .filter_map(|r| r.ok())
            .next();
        Ok(entry)
    }

    /// Invalidate (delete) an agent entry — called on kill/decommission so
    /// the gateway sees the status change immediately without waiting for TTL.
    pub async fn invalidate(&self, agent_id: &str) -> anyhow::Result<()> {
        self.pool
            .session
            .execute_unpaged(&self.pool.prepared.agent_cache_invalidate, (agent_id,))
            .await?;
        Ok(())
    }
}
