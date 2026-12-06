//! Server-side `agent_id → (project_id, workspace_id, tenant_id)` resolver
//! with an LRU + TTL cache backed by `moka::sync::Cache`.
//!
//! The SDK plane is intentionally flat — clients identify themselves by
//! `agent_id` only — but the audit / session / usage writers must attach
//! `workspace_id` + `project_id` to every event. Doing a synchronous Postgres
//! lookup on every event would be a non-starter, so this module exposes a
//! single cached lookup helper.
//!
//! The 5-minute TTL and invalidation via the
//! `agentum_agent_project_change` pg_notify channel are the canonical
//! configuration.
//!
//! Cache invalidation is driven by the bridge at
//! `crates/agentum-api/src/agent_resolver_bridge.rs`, which listens on the
//! `agentum_agent_project_change` channel installed by
//! `migrations/125_agent_resolver_notify.sql`.

use std::sync::Arc;
use std::time::Duration;

use moka::sync::Cache;
use sqlx::PgPool;
use uuid::Uuid;

use crate::models::project::ProjectScope;

/// Cached resolver from SDK-flat `agent_id` to the project scope tuple.
///
/// Construction goes through [`AgentResolver::new`]; the resolver is
/// designed to be wrapped in an `Arc` and stored on `AppState`.
pub struct AgentResolver {
    pool: PgPool,
    cache: Cache<String, ProjectScope>,
}

impl AgentResolver {
    /// Build a resolver. Capacity is an LRU cap; TTL is per-entry.
    ///
    /// Defaults at the call site (`AppState::new`): capacity `50_000`
    /// (≈10 MB at ~200 bytes/entry) and TTL `Duration::from_secs(300)`.
    pub fn new(pool: PgPool, capacity: u64, ttl: Duration) -> Arc<Self> {
        Arc::new(Self {
            pool,
            cache: Cache::builder()
                .max_capacity(capacity)
                .time_to_live(ttl)
                .build(),
        })
    }

    /// Resolve `agent_id` to a [`ProjectScope`].
    ///
    /// Returns `Ok(None)` in two indistinguishable cases:
    ///   1. **Common (post-feature):** the agent is registered but has
    ///      not yet been attached to a project. `/sdk/register` does
    ///      NOT auto-create a project assignment — that requires an
    ///      explicit `POST /api/v1/workspaces/{ws}/projects/{p}/onboard-agent`
    ///      operator call. So `None` is the expected steady-state
    ///      return for freshly-registered agents.
    ///   2. **Legacy / unknown:** the agent existed before project
    ///      assignment and was never backfilled, or the `agent_id` is
    ///      unknown entirely.
    ///
    /// Downstream callers **must** handle `None` by writing the event with
    /// NULL `workspace_id` / `project_id` columns — never by dropping the
    /// event. Under frozen-during-grace, agents under soft-deleted (but not
    /// yet purged) projects must still emit audit / usage events.
    pub async fn resolve(&self, agent_id: &str) -> Result<Option<ProjectScope>, sqlx::Error> {
        if let Some(scope) = self.cache.get(agent_id) {
            return Ok(Some(scope));
        }

        // Frozen-during-grace: deliberately NO `p.deleted_at IS NULL`
        // filter. Agents under soft-deleted (but not yet purged) projects
        // must still resolve to their scope so audit / session writers
        // retain the grace-window event contract. Do not "fix" this by
        // re-adding the filter.
        let row: Option<(Option<Uuid>, Option<Uuid>, String)> = sqlx::query_as(
            "SELECT a.project_id, p.workspace_id, a.tenant_id
             FROM agents a LEFT JOIN projects p ON p.project_id = a.project_id
             WHERE a.agent_id = $1
             LIMIT 1",
        )
        .bind(agent_id)
        .fetch_optional(&self.pool)
        .await?;

        let Some((Some(pid), Some(wsid), tid)) = row else {
            tracing::debug!(
                agent_id = %agent_id,
                "agent_resolver: miss (unattached or unknown)"
            );
            return Ok(None);
        };

        let scope = ProjectScope {
            tenant_id: tid,
            workspace_id: wsid,
            project_id: pid,
        };
        self.cache.insert(agent_id.to_string(), scope.clone());
        Ok(Some(scope))
    }

    /// Invalidate a single cache entry.
    ///
    /// Called by the `agentum_agent_project_change` pg_notify listener
    /// (see `crates/agentum-api/src/agent_resolver_bridge.rs`) on every
    /// `agents` insert / `agents.project_id` update / cascading
    /// `projects.deleted_at` update. The trigger payload carries
    /// `agent_id`; the bridge calls this method with that string.
    pub fn invalidate(&self, agent_id: &str) {
        self.cache.invalidate(agent_id);
    }
}

#[cfg(test)]
mod tests {
    //! Inline tests. The pg_notify integration test lives at
    //! `crates/agentum-integration-tests/tests/ws21_agent_resolver.rs`
    //! per the in-tree precedent.
    //!
    //! All tests gate on `TEST_DATABASE_URL`; when the env var is unset
    //! and Postgres is unreachable the tests skip cleanly so CI without
    //! docker still passes the suite. The skip-on-unreachable pattern
    //! mirrors `crates/agentum-authz/tests/policy_notify.rs:64`
    //! (`pg_or_skip`).

    use super::*;
    use std::time::Duration;

    fn default_db_url() -> String {
        std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        })
    }

    /// Connect to the test Postgres or return `None`. Mirrors the
    /// `pg_or_skip` helper at `crates/agentum-authz/tests/policy_notify.rs:64`.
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
                eprintln!("[ws21] Postgres unreachable at {db_url}: {e} — skipping");
                return None;
            }
        };
        // Confirm the agents + projects tables are migrated. If not,
        // the docker stack isn't migrated and we skip cleanly.
        if sqlx::query("SELECT 1 FROM agents LIMIT 1")
            .execute(&pool)
            .await
            .is_err()
        {
            eprintln!("[ws21] agents table missing — skipping");
            return None;
        }
        Some(pool)
    }

    struct Seeded {
        tenant_id: String,
        workspace_id: Uuid,
        project_id: Uuid,
        agent_id: String,
    }

    /// Seed a tenant + workspace + project + agent row. Returns the
    /// generated IDs so tests can drive resolve() against them. Best-
    /// effort cleanup happens in `cleanup()`; a failed cleanup only
    /// leaks rows under unique IDs and never collides with production
    /// data.
    async fn seed_attached_agent(pool: &PgPool) -> Seeded {
        let tenant_id = Uuid::new_v4().to_string();
        let workspace_id = Uuid::new_v4();
        let project_id = Uuid::new_v4();
        let agent_id = format!("ws21-{}", Uuid::new_v4().simple());

        sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
            .bind(&tenant_id)
            .bind(format!("ws21-{}", &tenant_id[..8]))
            .execute(pool)
            .await
            .expect("insert tenant");

        sqlx::query(
            "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
             VALUES ($1::uuid, $2, $3, $4, 'ws21@example.com')",
        )
        .bind(workspace_id.to_string())
        .bind(&tenant_id)
        .bind(format!("ws-{}", &tenant_id[..8]))
        .bind(format!("ws-{}", &tenant_id[..8]))
        .execute(pool)
        .await
        .expect("insert workspace");

        // Migration 132 made projects.agent_id NOT NULL.
        // The fixture used to insert project before agent without supplying
        // agent_id, which started failing after 132 shipped. agent_id is
        // TEXT (no FK), so we can populate it up-front from the same value
        // the agent insert below uses.
        sqlx::query(
            "INSERT INTO projects (project_id, workspace_id, tenant_id, name, slug, archetype, \
                                   agent_id, created_by_email) \
             VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'custom', $6, 'ws21@example.com')",
        )
        .bind(project_id.to_string())
        .bind(workspace_id.to_string())
        .bind(&tenant_id)
        .bind(format!("proj-{}", &tenant_id[..8]))
        .bind(format!("proj-{}", &tenant_id[..8]))
        .bind(&agent_id)
        .execute(pool)
        .await
        .expect("insert project");

        sqlx::query(
            "INSERT INTO agents \
               (agent_id, tenant_id, name, owner_email, public_key_pem, private_key_enc, project_id) \
             VALUES ($1, $2, $3, $4, '-----BEGIN PUBLIC KEY-----\nws21-test\n-----END PUBLIC KEY-----', '', $5::uuid)",
        )
        .bind(&agent_id)
        .bind(&tenant_id)
        .bind(format!("agent-{}", &agent_id[..12]))
        .bind("ws21@example.com")
        .bind(project_id.to_string())
        .execute(pool)
        .await
        .expect("insert agent (attached)");

        Seeded {
            tenant_id,
            workspace_id,
            project_id,
            agent_id,
        }
    }

    /// Seed a tenant + agent row with `project_id IS NULL` (the
    /// "registered but not yet onboarded" steady state). Returns the
    /// generated `agent_id`.
    async fn seed_unattached_agent(pool: &PgPool) -> String {
        let tenant_id = Uuid::new_v4().to_string();
        let agent_id = format!("ws21u-{}", Uuid::new_v4().simple());

        sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
            .bind(&tenant_id)
            .bind(format!("ws21u-{}", &tenant_id[..8]))
            .execute(pool)
            .await
            .expect("insert tenant (unattached)");

        sqlx::query(
            "INSERT INTO agents \
               (agent_id, tenant_id, name, owner_email, public_key_pem, private_key_enc) \
             VALUES ($1, $2, $3, $4, '-----BEGIN PUBLIC KEY-----\nws21-test\n-----END PUBLIC KEY-----', '')",
        )
        .bind(&agent_id)
        .bind(&tenant_id)
        .bind(format!("agent-{}", &agent_id[..12]))
        .bind("ws21@example.com")
        .execute(pool)
        .await
        .expect("insert agent (unattached)");

        agent_id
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

    /// Test #1 — resolve happy path. Attached agent returns
    /// `Some(ProjectScope)` with the seeded triple.
    #[tokio::test]
    async fn resolve_attached_agent_returns_scope() {
        let Some(pool) = pg_or_skip().await else {
            return;
        };
        let seeded = seed_attached_agent(&pool).await;
        let resolver = AgentResolver::new(pool.clone(), 1024, Duration::from_secs(300));

        let scope = resolver
            .resolve(&seeded.agent_id)
            .await
            .expect("resolve must not error");

        cleanup_seeded(&pool, &seeded).await;

        let scope = scope.expect("scope must be Some for attached agent");
        assert_eq!(scope.tenant_id, seeded.tenant_id);
        assert_eq!(scope.workspace_id, seeded.workspace_id);
        assert_eq!(scope.project_id, seeded.project_id);
    }

    /// Test #2 — resolve unattached agent. Agent registered but
    /// `project_id IS NULL` must return `Ok(None)` (post-feature steady
    /// state).
    #[tokio::test]
    async fn resolve_unattached_agent_returns_none() {
        let Some(pool) = pg_or_skip().await else {
            return;
        };
        let agent_id = seed_unattached_agent(&pool).await;
        let resolver = AgentResolver::new(pool.clone(), 1024, Duration::from_secs(300));

        let scope = resolver
            .resolve(&agent_id)
            .await
            .expect("resolve must not error");

        let _ = sqlx::query("DELETE FROM agents WHERE agent_id = $1")
            .bind(&agent_id)
            .execute(&pool)
            .await;

        assert!(scope.is_none(), "unattached agent must resolve to None");
    }

    /// Test #3 — resolve missing agent. Unknown `agent_id` returns
    /// `Ok(None)`. Indistinguishable at the API level from the
    /// unattached case by design.
    #[tokio::test]
    async fn resolve_missing_agent_returns_none() {
        let Some(pool) = pg_or_skip().await else {
            return;
        };
        let resolver = AgentResolver::new(pool, 1024, Duration::from_secs(300));

        let scope = resolver
            .resolve("ws21-missing-agent-id-that-does-not-exist")
            .await
            .expect("resolve must not error");

        assert!(scope.is_none(), "missing agent must resolve to None");
    }

    /// Test #4 — cache hit on second call within TTL. Strategy: after
    /// the first resolve populates the cache, mutate the underlying
    /// row to a different scope, then assert the second resolve still
    /// returns the original (cached) scope. The only way to observe
    /// the new value is to invalidate or wait for TTL.
    #[tokio::test]
    async fn second_resolve_within_ttl_hits_cache() {
        let Some(pool) = pg_or_skip().await else {
            return;
        };
        let seeded = seed_attached_agent(&pool).await;
        let resolver = AgentResolver::new(pool.clone(), 1024, Duration::from_secs(300));

        let first = resolver
            .resolve(&seeded.agent_id)
            .await
            .expect("first resolve")
            .expect("first scope");

        // Drop the agent's row entirely. If the second resolve hit the
        // DB, it would return None. If it hits the cache, it returns
        // the original scope.
        sqlx::query("DELETE FROM agents WHERE agent_id = $1")
            .bind(&seeded.agent_id)
            .execute(&pool)
            .await
            .expect("delete agent row mid-test");

        let second = resolver
            .resolve(&seeded.agent_id)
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
    /// row in the meantime). Mirrors the
    /// `crates/agentum-authz/tests/policy_notify.rs:166` pattern. Do
    /// NOT attempt `Instant` injection — moka's clock is real.
    #[tokio::test]
    async fn ttl_expiry_re_hits_db() {
        let Some(pool) = pg_or_skip().await else {
            return;
        };
        let seeded = seed_attached_agent(&pool).await;
        let resolver = AgentResolver::new(pool.clone(), 1024, Duration::from_millis(10));

        let first = resolver
            .resolve(&seeded.agent_id)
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
            .resolve(&seeded.agent_id)
            .await
            .expect("second resolve after TTL");

        cleanup_seeded(&pool, &seeded).await;

        assert!(
            second.is_none(),
            "after TTL expiry the resolver must re-hit the DB and observe the deleted row"
        );
    }

    /// Test #6 — explicit invalidation. After `invalidate(agent_id)`,
    /// the next resolve must hit the DB again.
    #[tokio::test]
    async fn invalidate_forces_db_re_hit() {
        let Some(pool) = pg_or_skip().await else {
            return;
        };
        let seeded = seed_attached_agent(&pool).await;
        let resolver = AgentResolver::new(pool.clone(), 1024, Duration::from_secs(300));

        let first = resolver
            .resolve(&seeded.agent_id)
            .await
            .expect("first resolve");
        assert!(first.is_some(), "first resolve must populate cache");

        // Delete the row so a real DB re-hit returns None.
        sqlx::query("DELETE FROM agents WHERE agent_id = $1")
            .bind(&seeded.agent_id)
            .execute(&pool)
            .await
            .expect("delete agent row mid-test");

        resolver.invalidate(&seeded.agent_id);

        let second = resolver
            .resolve(&seeded.agent_id)
            .await
            .expect("second resolve after invalidate");

        cleanup_seeded(&pool, &seeded).await;

        assert!(
            second.is_none(),
            "after invalidate() the resolver must re-hit the DB and observe the deleted row"
        );
    }
}
