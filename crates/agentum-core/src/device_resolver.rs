//! Server-side `device_id → (workspace_id, project_id, tenant_id)`
//! resolver with an LRU + TTL cache backed by `moka::sync::Cache`.
//!
//! Mirror of `AgentResolver` but keyed on the endpoint plane's
//! `devices.device_id` (the canonical FK on `endpoint_audit_events` and on
//! Scylla `endpoint_sessions`). Both resolvers live side-by-side on
//! `AppState`; cloud writers use `AgentResolver`, endpoint writers
//! (ClickHouse, Scylla) use this one.
//!
//! The device→project hop is two-step: a device row binds to an `agent`
//! (per `migrations/119_agents_device_id.sql:7` — the FK side is
//! `agents.device_id → devices.device_id`, so the JOIN below pivots on
//! `agents.device_id`), and the agent in turn binds to a project. A device
//! whose bound agent is unattached (legacy enrolment) resolves
//! to `Ok(None)`. Downstream writers must thread NULL scope rather than
//! drop the event — frozen-during-grace mandates this.
//!
//! A separate resolver (not a unified `AgentResolver` variant) is used
//! because the two tables sit on different shards and have different
//! cache + invalidation triggers.
//!
//! Cache invalidation is driven by the bridge at
//! `crates/agentum-api/src/device_resolver_bridge.rs`, which listens on
//! the `agentum_device_project_change` channel installed by
//! `migrations/135_device_resolver_notify.sql`.

use std::sync::Arc;
use std::time::Duration;

use moka::sync::Cache;
use sqlx::PgPool;
use uuid::Uuid;

use crate::models::project::ProjectScope;

/// Cached resolver from endpoint-plane `device_id` to the project scope
/// tuple. Construction goes through [`DeviceResolver::new`]; the resolver
/// is designed to be wrapped in an `Arc` and stored on `AppState` next to
/// the SDK-flat `AgentResolver`.
pub struct DeviceResolver {
    pool: PgPool,
    cache: Cache<String, ProjectScope>,
}

impl DeviceResolver {
    /// Build a resolver. Capacity is an LRU cap; TTL is per-entry.
    ///
    /// Defaults at the call site (`AppState::new`): capacity `25_000`
    /// (endpoint deployments are typically smaller than SDK deployments
    /// today — half the `AgentResolver` cap) and TTL `Duration::from_secs(300)`.
    pub fn new(pool: PgPool, capacity: u64, ttl: Duration) -> Arc<Self> {
        Arc::new(Self {
            pool,
            cache: Cache::builder()
                .max_capacity(capacity)
                .time_to_live(ttl)
                .build(),
        })
    }

    /// Resolve `device_id` to a [`ProjectScope`].
    ///
    /// Returns `Ok(None)` in three indistinguishable cases:
    ///   1. **Unknown `device_id`** — no `agents` row references it.
    ///   2. **Bound agent is unattached** — `agents.device_id` matches but
    ///      `agents.project_id IS NULL`. This is the legacy
    ///      endpoint-enrol steady state.
    ///   3. **Projects row missing** — agent references a project that
    ///      no longer exists. Frozen-during-grace ensures
    ///      soft-deleted (but not yet purged) projects DO resolve.
    ///
    /// Downstream callers (the ClickHouse writer and the Scylla
    /// writer) **must** handle `None` by writing the event with NULL
    /// `workspace_id` / `project_id` columns — never by dropping the
    /// event. Per frozen-during-grace, devices under
    /// soft-deleted (but not yet purged) projects must still emit audit
    /// / session events.
    ///
    /// # Many-agents-per-device caveat
    ///
    /// A single device can host multiple agents. The
    /// `LIMIT 1` below returns *one* agent's project — which is wrong if
    /// a device-event needs disambiguation. Mitigation: the ClickHouse
    /// writer prefers `AgentResolver` (agent-keyed) when the event
    /// carries `agent_id`, and falls back to `DeviceResolver` only when
    /// `agent_id` is absent.
    pub async fn resolve(&self, device_id: &str) -> Result<Option<ProjectScope>, sqlx::Error> {
        if let Some(scope) = self.cache.get(device_id) {
            return Ok(Some(scope));
        }

        // Frozen-during-grace: deliberately NO
        // `p.deleted_at IS NULL` filter. Devices whose project is
        // soft-deleted (but not yet hard-purged) must still resolve to
        // their scope so endpoint audit / session writers retain the
        // grace-window event contract. Do not "fix" this by re-adding
        // the filter — mirrors `agent_resolver.rs`.
        let row: Option<(Option<Uuid>, Option<Uuid>, String)> = sqlx::query_as(
            // A device can have several `agents` rows: the project-bound
            // primary plus per-process R42 identity agents (which can never
            // carry `project_id` — `uq_agents_project` is 1:1). Prefer the
            // project-attached row so scoping resolves regardless of which
            // per-process agent an event was attributed to.
            "SELECT a.project_id, p.workspace_id, a.tenant_id
             FROM agents a LEFT JOIN projects p ON p.project_id = a.project_id
             WHERE a.device_id = $1
             ORDER BY (a.project_id IS NOT NULL) DESC
             LIMIT 1",
        )
        .bind(device_id)
        .fetch_optional(&self.pool)
        .await?;

        // EP-ATTRIBUTION fault 2 — make the miss observable. The native
        // `PgPool` decode here is type-correct (UUID columns decode
        // directly, unlike the `sqlx::Any` `::text`-cast path in the
        // central enrol-token resolver), so a `None` here is a genuine
        // unbound/unattached/unknown device rather than a decode swallow.
        // Surface which column was absent on target
        // `agentum::central::audit_ingest` so an event landing unattributed
        // because the device fallback also missed is diagnosable from logs.
        let Some((maybe_pid, maybe_wsid, _tid)) = &row else {
            tracing::debug!(
                target: "agentum::central::audit_ingest",
                device_id = %device_id,
                "device_resolver: miss (no agents row references this device_id)"
            );
            return Ok(None);
        };
        if maybe_pid.is_none() || maybe_wsid.is_none() {
            tracing::warn!(
                target: "agentum::central::audit_ingest",
                device_id = %device_id,
                project_id_present = maybe_pid.is_some(),
                workspace_id_present = maybe_wsid.is_some(),
                "device_resolver: device-bound agent is unattached (project_id or workspace_id \
                 NULL); event will land unattributed unless the enrol-token JOIN resolved it"
            );
        }
        let Some((Some(pid), Some(wsid), tid)) = row else {
            return Ok(None);
        };

        let scope = ProjectScope {
            tenant_id: tid,
            workspace_id: wsid,
            project_id: pid,
        };
        self.cache.insert(device_id.to_string(), scope.clone());
        Ok(Some(scope))
    }

    /// Invalidate a single cache entry.
    ///
    /// Called by the `agentum_device_project_change` pg_notify listener
    /// (see `crates/agentum-api/src/device_resolver_bridge.rs`) on every
    /// `agents.device_id` INSERT / UPDATE and on cascading
    /// `projects.deleted_at` updates that touch any device-bound agent.
    /// The trigger payload carries `device_id`; the bridge calls this
    /// method with that string.
    pub fn invalidate(&self, device_id: &str) {
        self.cache.invalidate(device_id);
    }

    /// Resolves `device_id → Option<fleet_id>` for a batch of devices.
    ///
    /// Returns an empty map if `device_ids` is empty. On any Postgres error,
    /// returns an empty map (fail-soft) — caller treats missing entries as
    /// unfleeted. `devices.device_id` is `TEXT`; we bind UUIDs via `to_string`.
    ///
    /// Unlike [`DeviceResolver::resolve`] this is uncached: fleet membership
    /// is read once per ingest batch and the rollup tolerates a stale read
    /// (unfleeted is a legitimate state, not corruption — see the endpoint-
    /// plane risk-rollup design §4.1).
    pub async fn resolve_fleet_ids_for_devices(
        &self,
        device_ids: &[Uuid],
    ) -> std::collections::HashMap<Uuid, Option<Uuid>> {
        use sqlx::Row;
        if device_ids.is_empty() {
            return std::collections::HashMap::new();
        }
        let ids_text: Vec<String> = device_ids.iter().map(|u| u.to_string()).collect();
        let rows = match sqlx::query(
            "SELECT device_id, fleet_id FROM devices WHERE device_id = ANY($1::text[])",
        )
        .bind(&ids_text)
        .fetch_all(&self.pool)
        .await
        {
            Ok(rs) => rs,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "fleet_id resolver failed; treating all devices as unfleeted"
                );
                return std::collections::HashMap::new();
            }
        };
        rows.into_iter()
            .filter_map(|r| {
                let did_text: String = r.try_get::<String, _>("device_id").ok()?;
                let did: Uuid = Uuid::parse_str(&did_text).ok()?;
                let fid: Option<Uuid> = r.try_get::<Option<Uuid>, _>("fleet_id").ok()?;
                Some((did, fid))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    //! Inline tests. Mirror layout of
    //! `crates/agentum-core/src/agent_resolver.rs::tests`. The pg_notify
    //! integration test lives at the
    //! `crates/agentum-integration-tests/` crate per the in-tree
    //! precedent — the inline suite here covers cache hit/miss/TTL/
    //! invalidation semantics only.
    //!
    //! All tests gate on `TEST_DATABASE_URL`; when the env var is unset
    //! and Postgres is unreachable the tests skip cleanly so CI without
    //! docker still passes the suite. Skip-on-unreachable pattern
    //! mirrors `agent_resolver.rs::pg_or_skip`.

    use super::*;
    use std::time::Duration;

    fn default_db_url() -> String {
        std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        })
    }

    /// Connect to the test Postgres or return `None`. Mirrors the
    /// `pg_or_skip` helper at `agent_resolver.rs::pg_or_skip`.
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
                eprintln!("[ws-mc-04] Postgres unreachable at {db_url}: {e} — skipping");
                return None;
            }
        };
        // Confirm the agents + projects tables are migrated. If not, the
        // docker stack isn't migrated and we skip cleanly.
        if sqlx::query("SELECT 1 FROM agents LIMIT 1")
            .execute(&pool)
            .await
            .is_err()
        {
            eprintln!("[ws-mc-04] agents table missing — skipping");
            return None;
        }
        Some(pool)
    }

    struct Seeded {
        tenant_id: String,
        workspace_id: Uuid,
        project_id: Uuid,
        agent_id: String,
        device_id: String,
    }

    /// Seed a tenant + workspace + project + agent row with a bound
    /// `device_id`. Returns the generated IDs so tests can drive
    /// `resolve()` against the device side.
    async fn seed_attached_device(pool: &PgPool) -> Seeded {
        let tenant_id = Uuid::new_v4().to_string();
        let workspace_id = Uuid::new_v4();
        let project_id = Uuid::new_v4();
        let agent_id = format!("wsmc04-{}", Uuid::new_v4().simple());
        let device_id = format!("dev-{}", Uuid::new_v4().simple());

        sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
            .bind(&tenant_id)
            .bind(format!("wsmc04-{}", &tenant_id[..8]))
            .execute(pool)
            .await
            .expect("insert tenant");

        sqlx::query(
            "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
             VALUES ($1::uuid, $2, $3, $4, 'wsmc04@example.com')",
        )
        .bind(workspace_id.to_string())
        .bind(&tenant_id)
        .bind(format!("ws-{}", &tenant_id[..8]))
        .bind(format!("ws-{}", &tenant_id[..8]))
        .execute(pool)
        .await
        .expect("insert workspace");

        // Insert order matters: `projects.agent_id` is
        // NOT NULL (migration 132), so we must seed the agent first
        // (without `project_id`), then create the project pointing at
        // that agent, then back-fill `agents.project_id`.
        sqlx::query(
            "INSERT INTO agents \
               (agent_id, tenant_id, name, owner_email, public_key_pem, private_key_enc, \
                device_id) \
             VALUES ($1, $2, $3, $4, '-----BEGIN PUBLIC KEY-----\nwsmc04-test\n-----END PUBLIC KEY-----', '', $5)",
        )
        .bind(&agent_id)
        .bind(&tenant_id)
        .bind(format!("agent-{}", &agent_id[..12]))
        .bind("wsmc04@example.com")
        .bind(&device_id)
        .execute(pool)
        .await
        .expect("insert agent (pre-attach, device-bound)");

        sqlx::query(
            "INSERT INTO projects (project_id, workspace_id, tenant_id, name, slug, archetype, \
                                   agent_id, created_by_email) \
             VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'custom', $6, 'wsmc04@example.com')",
        )
        .bind(project_id.to_string())
        .bind(workspace_id.to_string())
        .bind(&tenant_id)
        .bind(format!("proj-{}", &tenant_id[..8]))
        .bind(format!("proj-{}", &tenant_id[..8]))
        .bind(&agent_id)
        .execute(pool)
        .await
        .expect("insert project (with agent_id, post-WS-V2-01)");

        sqlx::query("UPDATE agents SET project_id = $1::uuid WHERE agent_id = $2")
            .bind(project_id.to_string())
            .bind(&agent_id)
            .execute(pool)
            .await
            .expect("attach agent.project_id");

        Seeded {
            tenant_id,
            workspace_id,
            project_id,
            agent_id,
            device_id,
        }
    }

    /// Seed a tenant + agent row with `device_id` set but
    /// `project_id IS NULL` (the "device bound, agent unattached"
    /// legacy enrolment state). Returns the generated `device_id`
    /// + tenant_id for cleanup.
    async fn seed_unattached_device(pool: &PgPool) -> (String, String, String) {
        let tenant_id = Uuid::new_v4().to_string();
        let agent_id = format!("wsmc04u-{}", Uuid::new_v4().simple());
        let device_id = format!("dev-u-{}", Uuid::new_v4().simple());

        sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
            .bind(&tenant_id)
            .bind(format!("wsmc04u-{}", &tenant_id[..8]))
            .execute(pool)
            .await
            .expect("insert tenant (unattached)");

        sqlx::query(
            "INSERT INTO agents \
               (agent_id, tenant_id, name, owner_email, public_key_pem, private_key_enc, \
                device_id) \
             VALUES ($1, $2, $3, $4, '-----BEGIN PUBLIC KEY-----\nwsmc04-test\n-----END PUBLIC KEY-----', '', $5)",
        )
        .bind(&agent_id)
        .bind(&tenant_id)
        .bind(format!("agent-{}", &agent_id[..12]))
        .bind("wsmc04@example.com")
        .bind(&device_id)
        .execute(pool)
        .await
        .expect("insert agent (unattached, device-bound)");

        (tenant_id, agent_id, device_id)
    }

    async fn cleanup_seeded(pool: &PgPool, seeded: &Seeded) {
        let _ = sqlx::query("DELETE FROM agents WHERE agent_id = $1")
            .bind(&seeded.agent_id)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM projects WHERE project_id = $1::uuid")
            .bind(seeded.project_id.to_string())
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM workspaces WHERE workspace_id = $1::uuid")
            .bind(seeded.workspace_id.to_string())
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM tenants WHERE tenant_id = $1")
            .bind(&seeded.tenant_id)
            .execute(pool)
            .await;
    }

    async fn cleanup_unattached(pool: &PgPool, tenant_id: &str, agent_id: &str) {
        let _ = sqlx::query("DELETE FROM agents WHERE agent_id = $1")
            .bind(agent_id)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM tenants WHERE tenant_id = $1")
            .bind(tenant_id)
            .execute(pool)
            .await;
    }

    /// Test #1 — resolve happy path. Attached device returns
    /// `Some(ProjectScope)` with the seeded triple.
    #[tokio::test]
    async fn resolve_attached_device_returns_scope() {
        let Some(pool) = pg_or_skip().await else {
            return;
        };
        let seeded = seed_attached_device(&pool).await;
        let resolver = DeviceResolver::new(pool.clone(), 1024, Duration::from_secs(300));

        let scope = resolver
            .resolve(&seeded.device_id)
            .await
            .expect("resolve must not error");

        cleanup_seeded(&pool, &seeded).await;

        let scope = scope.expect("scope must be Some for attached device");
        assert_eq!(scope.tenant_id, seeded.tenant_id);
        assert_eq!(scope.workspace_id, seeded.workspace_id);
        assert_eq!(scope.project_id, seeded.project_id);
    }

    /// Test #2 — resolve unknown device. Unknown `device_id` returns
    /// `Ok(None)`. Indistinguishable at the API level from the
    /// unattached case by design.
    #[tokio::test]
    async fn resolve_missing_device_returns_none() {
        let Some(pool) = pg_or_skip().await else {
            return;
        };
        let resolver = DeviceResolver::new(pool, 1024, Duration::from_secs(300));

        let scope = resolver
            .resolve("wsmc04-missing-device-id-that-does-not-exist")
            .await
            .expect("resolve must not error");

        assert!(scope.is_none(), "missing device must resolve to None");
    }

    /// Test #3 — device with no project (legacy enrol). Agent exists
    /// with `device_id` set but `project_id IS NULL` → `Ok(None)`.
    #[tokio::test]
    async fn resolve_device_with_unattached_agent_returns_none() {
        let Some(pool) = pg_or_skip().await else {
            return;
        };
        let (tenant_id, agent_id, device_id) = seed_unattached_device(&pool).await;
        let resolver = DeviceResolver::new(pool.clone(), 1024, Duration::from_secs(300));

        let scope = resolver
            .resolve(&device_id)
            .await
            .expect("resolve must not error");

        cleanup_unattached(&pool, &tenant_id, &agent_id).await;

        assert!(
            scope.is_none(),
            "device bound to an unattached agent must resolve to None"
        );
    }

    /// Test #4 — cache hit on second call within TTL. Strategy: after
    /// the first resolve populates the cache, drop the underlying agent
    /// row; the second resolve must still return the cached scope (the
    /// only way to observe the deletion is to invalidate or wait for
    /// TTL). Mirrors `agent_resolver::tests::second_resolve_within_ttl_hits_cache`.
    #[tokio::test]
    async fn second_resolve_within_ttl_hits_cache() {
        let Some(pool) = pg_or_skip().await else {
            return;
        };
        let seeded = seed_attached_device(&pool).await;
        let resolver = DeviceResolver::new(pool.clone(), 1024, Duration::from_secs(300));

        let first = resolver
            .resolve(&seeded.device_id)
            .await
            .expect("first resolve")
            .expect("first scope");

        // Drop the agent row entirely. If the second resolve hit the
        // DB, it would return None. If it hits the cache, it returns
        // the original scope.
        sqlx::query("DELETE FROM agents WHERE agent_id = $1")
            .bind(&seeded.agent_id)
            .execute(&pool)
            .await
            .expect("delete agent row mid-test");

        let second = resolver
            .resolve(&seeded.device_id)
            .await
            .expect("second resolve");

        cleanup_seeded(&pool, &seeded).await;

        let second = second.expect("second scope must be cached, not None");
        assert_eq!(first.project_id, second.project_id);
        assert_eq!(first.workspace_id, second.workspace_id);
        assert_eq!(first.tenant_id, second.tenant_id);
    }

    /// Test #5 — TTL expiry. Short-TTL resolver: first call populates
    /// the cache; after sleeping past the TTL, the second call must
    /// re-hit the DB (which now returns None because we deleted the
    /// row in the meantime). Mirrors
    /// `agent_resolver::tests::ttl_expiry_re_hits_db`.
    #[tokio::test]
    async fn ttl_expiry_re_hits_db() {
        let Some(pool) = pg_or_skip().await else {
            return;
        };
        let seeded = seed_attached_device(&pool).await;
        let resolver = DeviceResolver::new(pool.clone(), 1024, Duration::from_millis(10));

        let first = resolver
            .resolve(&seeded.device_id)
            .await
            .expect("first resolve");
        assert!(first.is_some(), "first resolve must populate cache");

        // Delete the row so a real DB re-hit returns None.
        sqlx::query("DELETE FROM agents WHERE agent_id = $1")
            .bind(&seeded.agent_id)
            .execute(&pool)
            .await
            .expect("delete agent row to prove DB re-hit");

        // Sleep well past the 10 ms TTL so moka evicts on next get.
        tokio::time::sleep(Duration::from_millis(50)).await;

        let second = resolver
            .resolve(&seeded.device_id)
            .await
            .expect("second resolve after TTL");

        cleanup_seeded(&pool, &seeded).await;

        assert!(
            second.is_none(),
            "after TTL expiry the resolver must re-hit the DB and observe the deleted row"
        );
    }

    /// Test #6 — explicit invalidation. After `invalidate(device_id)`,
    /// the next resolve must hit the DB again.
    #[tokio::test]
    async fn invalidate_forces_db_re_hit() {
        let Some(pool) = pg_or_skip().await else {
            return;
        };
        let seeded = seed_attached_device(&pool).await;
        let resolver = DeviceResolver::new(pool.clone(), 1024, Duration::from_secs(300));

        let first = resolver
            .resolve(&seeded.device_id)
            .await
            .expect("first resolve");
        assert!(first.is_some(), "first resolve must populate cache");

        // Delete the row so a real DB re-hit returns None.
        sqlx::query("DELETE FROM agents WHERE agent_id = $1")
            .bind(&seeded.agent_id)
            .execute(&pool)
            .await
            .expect("delete agent row mid-test");

        resolver.invalidate(&seeded.device_id);

        let second = resolver
            .resolve(&seeded.device_id)
            .await
            .expect("second resolve after invalidate");

        cleanup_seeded(&pool, &seeded).await;

        assert!(
            second.is_none(),
            "after invalidate() the resolver must re-hit the DB and observe the deleted row"
        );
    }

    /// Test #7 — frozen-during-grace. A device whose
    /// project is soft-deleted (deleted_at IS NOT NULL, delete_purge_after
    /// in the future) must STILL resolve to its scope. The resolver
    /// SQL deliberately omits the `p.deleted_at IS NULL` filter so
    /// endpoint audit / session writers retain the grace-window event
    /// contract.
    #[tokio::test]
    async fn resolve_during_grace_window_returns_scope() {
        let Some(pool) = pg_or_skip().await else {
            return;
        };
        let seeded = seed_attached_device(&pool).await;
        let resolver = DeviceResolver::new(pool.clone(), 1024, Duration::from_secs(300));

        // Soft-delete the project (deleted_at = now, purge_after = +30d).
        sqlx::query(
            "UPDATE projects \
                SET deleted_at = $1::timestamptz, \
                    delete_purge_after = $2::timestamptz \
              WHERE project_id = $3::uuid",
        )
        .bind(chrono::Utc::now().to_rfc3339())
        .bind((chrono::Utc::now() + chrono::Duration::days(30)).to_rfc3339())
        .bind(seeded.project_id.to_string())
        .execute(&pool)
        .await
        .expect("soft-delete project");

        let scope = resolver
            .resolve(&seeded.device_id)
            .await
            .expect("resolve must not error during grace window");

        cleanup_seeded(&pool, &seeded).await;

        let scope = scope.expect(
            "device under soft-deleted project must still resolve (ADR-0018 frozen-during-grace)",
        );
        assert_eq!(scope.project_id, seeded.project_id);
        assert_eq!(scope.workspace_id, seeded.workspace_id);
        assert_eq!(scope.tenant_id, seeded.tenant_id);
    }
}
