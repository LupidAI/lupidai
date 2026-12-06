use chrono::{DateTime, Utc};
use futures::future::try_join_all;
use scylla::frame::value::CqlTimestamp;
use scylla::FromRow;
use uuid::Uuid;

use crate::connection::ScyllaPool;

/// A credential lease record stored in ScyllaDB.
#[derive(Debug, Clone, FromRow)]
pub struct ScyllaLease {
    pub agent_id: String,
    pub lease_id: Uuid,
    pub service_name: String,
    pub cred_type: String,
    pub backend: String,
    pub issued_at: Option<i64>, // milliseconds since epoch (ScyllaDB timestamp)
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub status: String,
    /// OPEN-02: owning tenant, stamped at write time from the
    /// Postgres-authoritative agent lookup. `None` for historical rows.
    pub tenant_id: Option<String>,
}

impl ScyllaLease {
    pub fn expires_at_dt(&self) -> Option<DateTime<Utc>> {
        self.expires_at
            .and_then(|ms| DateTime::from_timestamp(ms / 1000, ((ms % 1000) * 1_000_000) as u32))
    }
}

/// ScyllaDB-backed credential lease store.
pub struct ScyllaLeaseStore<'a> {
    pool: &'a ScyllaPool,
}

impl<'a> ScyllaLeaseStore<'a> {
    pub fn new(pool: &'a ScyllaPool) -> Self {
        Self { pool }
    }

    /// Insert a new lease.
    #[allow(clippy::too_many_arguments)]
    pub async fn insert(
        &self,
        agent_id: &str,
        lease_id: Uuid,
        service_name: &str,
        cred_type: &str,
        backend: &str,
        expires_at: DateTime<Utc>,
        tenant_id: &str,
    ) -> anyhow::Result<()> {
        // scylla 0.14 requires CqlTimestamp(i64) for CQL Timestamp columns;
        // bare i64 is rejected at the driver type-check step.
        let now = CqlTimestamp(Utc::now().timestamp_millis());
        let exp = CqlTimestamp(expires_at.timestamp_millis());

        self.pool
            .session
            .execute_unpaged(
                &self.pool.prepared.lease_insert,
                (
                    agent_id,
                    lease_id,
                    service_name,
                    cred_type,
                    backend,
                    now,
                    exp,
                    tenant_id,
                ),
            )
            .await?;
        Ok(())
    }

    /// Mark a lease as revoked.
    pub async fn revoke(&self, agent_id: &str, lease_id: Uuid) -> anyhow::Result<()> {
        let now = CqlTimestamp(Utc::now().timestamp_millis());
        self.pool
            .session
            .execute_unpaged(&self.pool.prepared.lease_revoke, (now, agent_id, lease_id))
            .await?;
        Ok(())
    }

    /// List active leases for an agent.
    ///
    /// Fetches all leases for the agent partition and filters to `status = "active"`
    /// in Rust. This is cheaper than `ALLOW FILTERING` in CQL because the partition
    /// is bounded by a 24-hour TTL — a full-partition read avoids forcing the
    /// ScyllaDB server to scan and discard rows using a predicate it cannot index.
    pub async fn list_active(&self, agent_id: &str) -> anyhow::Result<Vec<ScyllaLease>> {
        let result = self
            .pool
            .session
            .execute_unpaged(&self.pool.prepared.lease_list_active, (agent_id,))
            .await?;

        let leases: Vec<ScyllaLease> = result
            .rows_typed_or_empty::<ScyllaLease>()
            .filter_map(|r| r.ok())
            .filter(|l| l.status == "active")
            .collect();
        Ok(leases)
    }

    /// Revoke all leases for an agent (called on agent quarantine/kill).
    ///
    /// Issues all `lease_revoke` mutations concurrently with `try_join_all`.
    /// Each lease_id is a different clustering key and may live on a different shard;
    /// concurrent dispatch lets all shards work in parallel instead of serialising
    /// one round-trip per lease.
    pub async fn revoke_all_for_agent(&self, agent_id: &str) -> anyhow::Result<u64> {
        let active = self.list_active(agent_id).await?;
        let count = active.len() as u64;
        try_join_all(active.iter().map(|l| self.revoke(agent_id, l.lease_id))).await?;
        Ok(count)
    }
}
