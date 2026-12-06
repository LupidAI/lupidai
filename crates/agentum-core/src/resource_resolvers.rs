//! Resource → `ProjectScope` resolvers used by project-scoped operator routes.
//!
//! The unified-ACL hardening migrates flat operator routes (vault,
//! alerts, sessions, …) under the canonical
//! `/workspaces/{ws}/projects/{p}/...` path family. The
//! `require_action(...)` middleware enforces `Action::Project*` on the URL
//! scope, but several routes carry resource identifiers (lease IDs, session
//! IDs, …) in the path *below* the project scope or in the request body.
//! For those, handlers need a cheap server-side check that the addressed
//! resource actually belongs to the URL's `(workspace_id, project_id)`
//! pair — otherwise a tenant-correct operator could mint or revoke against
//! resources in a different project they don't own.
//!
//! This module owns those resolvers. Each one chains a backend lookup
//! (`lease_id → agent_id`, `session_id → agent_id`, …) into the existing
//! `AgentResolver`, which knows how to project an `agent_id` onto its
//! `ProjectScope`. The resolvers are intentionally minimal: they return
//! `Option<ProjectScope>` and let callers compare against the URL captures.
//!
//! Sibling resolvers (`AlertResolver`, `SessionResolver`,
//! `McpServerResolver`, etc.) live in this file. Add them as siblings to
//! `VaultLeaseResolver`; do not break it into per-resolver files.

use std::sync::Arc;
use std::time::Duration;

use moka::sync::Cache;
use sqlx::PgPool;

use crate::agent_resolver::AgentResolver;
use crate::models::project::ProjectScope;

/// Resolver from a vault `lease_id` to its owning `ProjectScope`.
///
/// Two-stage chain:
///   1. Look up `agent_id` for the lease in Postgres `credential_leases`
///      (the durable record; ScyllaDB carries a TTL-bounded hot copy but
///      Postgres is authoritative per `agentum-scylla` module briefing).
///   2. Delegate to the shared [`AgentResolver`] for the agent's
///      `(tenant_id, workspace_id, project_id)` tuple.
///
/// The per-lease step is wrapped in a small `moka::sync::Cache` keyed by
/// `lease_id` so a hot kill-switch flow (which revokes many leases for one
/// agent) doesn't re-query Postgres on every call. The cached value is
/// `ProjectScope` and not `agent_id`, because invalidating on
/// `agents.project_id` change is already handled by `AgentResolver` —
/// caching the agent string would leave a stale scope behind a fresh
/// `AgentResolver` lookup.
pub struct VaultLeaseResolver {
    pool: PgPool,
    agent_resolver: Arc<AgentResolver>,
    cache: Cache<String, ProjectScope>,
}

impl VaultLeaseResolver {
    /// Build a resolver. Capacity is an LRU cap; TTL is per-entry.
    ///
    /// Defaults at the call site (`AppState::new`): capacity `10_000`
    /// (≈2 MB at ~200 bytes/entry) and TTL `Duration::from_secs(300)`,
    /// mirroring `AgentResolver`.
    pub fn new(
        pool: PgPool,
        agent_resolver: Arc<AgentResolver>,
        capacity: u64,
        ttl: Duration,
    ) -> Arc<Self> {
        Arc::new(Self {
            pool,
            agent_resolver,
            cache: Cache::builder()
                .max_capacity(capacity)
                .time_to_live(ttl)
                .build(),
        })
    }

    /// Resolve a `lease_id` to its `ProjectScope`.
    ///
    /// Returns `Ok(None)` for:
    ///   - Lease rows that don't exist (404 territory at the caller).
    ///   - Leases whose `agent_id` resolves to `None` via
    ///     [`AgentResolver::resolve`] (unattached agent — see
    ///     `agent_resolver.rs` for why `None` is the steady state for
    ///     freshly-registered agents).
    pub async fn resolve(&self, lease_id: &str) -> Result<Option<ProjectScope>, sqlx::Error> {
        if let Some(scope) = self.cache.get(lease_id) {
            return Ok(Some(scope));
        }

        let row: Option<(String,)> =
            sqlx::query_as("SELECT agent_id FROM credential_leases WHERE lease_id = $1 LIMIT 1")
                .bind(lease_id)
                .fetch_optional(&self.pool)
                .await?;

        let Some((agent_id,)) = row else {
            return Ok(None);
        };

        let Some(scope) = self.agent_resolver.resolve(&agent_id).await? else {
            return Ok(None);
        };

        self.cache.insert(lease_id.to_string(), scope.clone());
        Ok(Some(scope))
    }

    /// Invalidate a single cache entry. Called from the lease-revoke
    /// handler so a subsequent resolve hits the DB and observes the new
    /// row state.
    pub fn invalidate(&self, lease_id: &str) {
        self.cache.invalidate(lease_id);
    }
}

// ───── SessionResolver ─────────────────────────────────────────────────────

/// Resolver from a `session_id` to its owning [`ProjectScope`].
///
/// Backs the project-scoped operator session routes:
/// `GET / DELETE /workspaces/{ws}/projects/{p}/sessions/{id}` and
/// `GET .../sessions/{id}/replay`. These handlers must
/// reject when the URL `(workspace_id, project_id)` doesn't match the
/// session row's own scope columns, otherwise a tenant-correct operator
/// could read/end sessions in a project they don't own.
///
/// Unlike [`VaultLeaseResolver`] this resolver does **not** chain through
/// `AgentResolver`: the `sessions` table itself carries `tenant_id`,
/// `workspace_id`, and `project_id` columns
/// (`migrations/129_sessions_workspace_project.sql`), so we can answer the
/// scope question in a single SELECT.
///
/// The SDK-flat ABI paths (`/sessions/:id/{heartbeat,cost,end}`) keep their
/// existing handler-level role gates and do not consult this resolver — the
/// SDK identifies itself with an API key, not a workspace/project URL.
pub struct SessionResolver {
    pool: PgPool,
    cache: Cache<String, ProjectScope>,
}

impl SessionResolver {
    /// Build a resolver. Capacity is an LRU cap; TTL is per-entry.
    ///
    /// Defaults at the call site (`AppState::from_config`): capacity
    /// `50_000` and TTL `Duration::from_secs(300)` — mirrors
    /// [`AgentResolver`].
    pub fn new(pool: PgPool, capacity: u64, ttl: Duration) -> Arc<Self> {
        Arc::new(Self {
            pool,
            cache: Cache::builder()
                .max_capacity(capacity)
                .time_to_live(ttl)
                .build(),
        })
    }

    /// Resolve `session_id` → [`ProjectScope`].
    ///
    /// Returns `Ok(None)` when:
    ///   - the row doesn't exist (404 territory at the caller), OR
    ///   - the row is historical and has NULL `workspace_id` / `project_id`
    ///     (the new project-scoped paths cannot represent unscoped rows so
    ///     they uniformly 404), OR
    ///   - the stored `workspace_id` / `project_id` are not parseable as
    ///     UUIDs (treated as malformed → 404, with a warn log so the
    ///     condition is investigable).
    pub async fn resolve(&self, session_id: &str) -> Result<Option<ProjectScope>, sqlx::Error> {
        if let Some(scope) = self.cache.get(session_id) {
            return Ok(Some(scope));
        }

        // `sessions.workspace_id` / `project_id` are TEXT columns
        // (migration 129); decode as `Option<String>` and parse to Uuid
        // for the typed `ProjectScope`.
        let row: Option<(String, Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT tenant_id, workspace_id, project_id \
             FROM sessions WHERE session_id = $1 LIMIT 1",
        )
        .bind(session_id)
        .fetch_optional(&self.pool)
        .await?;

        let Some((tid, Some(ws_str), Some(pid_str))) = row else {
            tracing::debug!(
                session_id = %session_id,
                "session_resolver: miss (unscoped or unknown)"
            );
            return Ok(None);
        };

        let Ok(workspace_id) = uuid::Uuid::parse_str(&ws_str) else {
            tracing::warn!(
                session_id = %session_id,
                ws = %ws_str,
                "session_resolver: workspace_id is not a valid UUID — treating as unscoped"
            );
            return Ok(None);
        };
        let Ok(project_id) = uuid::Uuid::parse_str(&pid_str) else {
            tracing::warn!(
                session_id = %session_id,
                pid = %pid_str,
                "session_resolver: project_id is not a valid UUID — treating as unscoped"
            );
            return Ok(None);
        };

        let scope = ProjectScope {
            tenant_id: tid,
            workspace_id,
            project_id,
        };
        self.cache.insert(session_id.to_string(), scope.clone());
        Ok(Some(scope))
    }

    /// Invalidate a single cache entry.
    ///
    /// `sessions.workspace_id` / `project_id` are set once at
    /// `start_session` time and never mutated afterwards, so there is no
    /// pg_notify bridge today. Callers that delete or end a session may
    /// invalidate defensively to keep the cache tidy.
    pub fn invalidate(&self, session_id: &str) {
        self.cache.invalidate(session_id);
    }
}

// ───── AlertResolver ───────────────────────────────────────────────────────

/// Resolver from an `alert_id` to its owning [`ProjectScope`].
///
/// Backs the project-scoped operator alerts routes:
/// `GET / PATCH / POST .../alerts/:id` and
/// `POST .../alerts/:id/ack`. These handlers must reject when the URL
/// `(workspace_id, project_id)` doesn't match the alert row's own
/// scope, otherwise a tenant-correct operator could ack / mutate
/// alerts in a project they don't own.
///
/// `alerts` carries only `tenant_id` + `agent_id` (no
/// `workspace_id` / `project_id` columns of its own), so we join
/// `agents` for the 1:1 project binding (mig 113 partial unique index)
/// and `projects` for the workspace binding. The compound JOIN is fine
/// here — alerts are operator-rate, not SDK-rate — and the 5-min cache
/// soaks the hot dashboard polling cadence.
pub struct AlertResolver {
    pool: PgPool,
    cache: Cache<String, ProjectScope>,
}

impl AlertResolver {
    /// Build a resolver. The capacity is an LRU cap; the TTL is per-entry.
    ///
    /// Defaults at the call site (`AppState::from_config`): capacity
    /// `1024`, TTL `Duration::from_secs(300)` (5 minutes). The bound is
    /// tighter than [`AgentResolver`]'s `50_000` because alerts are
    /// touched at operator cadence, not SDK cadence — a 1k working set
    /// covers a busy SOC dashboard for many minutes.
    pub fn new(pool: PgPool, capacity: u64, ttl: Duration) -> Arc<Self> {
        Arc::new(Self {
            pool,
            cache: Cache::builder()
                .max_capacity(capacity)
                .time_to_live(ttl)
                .build(),
        })
    }

    /// Resolve `alert_id` → [`ProjectScope`].
    ///
    /// Returns `Ok(None)` when:
    ///   - the alert row doesn't exist (404 territory at the caller), OR
    ///   - the alert has a NULL `agent_id` (manual / system alerts not
    ///     attached to any agent), OR
    ///   - the agent has not yet been onboarded to a project (the
    ///     steady state where `agents.project_id IS NULL`).
    ///
    /// All three cases collapse to 404 at the handler — never to 200 or
    /// 403, since the alert is unreachable from any project-scoped path.
    pub async fn resolve(&self, alert_id: &str) -> Result<Option<ProjectScope>, sqlx::Error> {
        if let Some(scope) = self.cache.get(alert_id) {
            return Ok(Some(scope));
        }

        // The `alerts.agent_id` column is `TEXT NULL` (it can be NULL
        // for system-injected alerts), so we filter to non-NULL via the
        // JOIN — a NULL `a.agent_id` would never satisfy
        // `ag.agent_id = a.agent_id`. mig 113's partial unique index
        // `uq_agents_project (project_id) WHERE project_id IS NOT NULL`
        // guarantees the JOIN to `projects` produces at most one row.
        let row: Option<(String, Option<uuid::Uuid>, Option<uuid::Uuid>)> = sqlx::query_as(
            "SELECT ag.tenant_id, ag.project_id, p.workspace_id \
             FROM alerts a \
             JOIN agents ag ON ag.agent_id = a.agent_id \
             LEFT JOIN projects p ON p.project_id = ag.project_id \
             WHERE a.alert_id = $1 \
             LIMIT 1",
        )
        .bind(alert_id)
        .fetch_optional(&self.pool)
        .await?;

        let Some((tid, Some(pid), Some(wsid))) = row else {
            tracing::debug!(
                alert_id = %alert_id,
                "alert_resolver: miss (unknown, unattached agent, or pre-onboarding agent)"
            );
            return Ok(None);
        };

        let scope = ProjectScope {
            tenant_id: tid,
            workspace_id: wsid,
            project_id: pid,
        };
        self.cache.insert(alert_id.to_string(), scope.clone());
        Ok(Some(scope))
    }

    /// Invalidate a single cache entry. Currently unused (TTL covers
    /// the alert lifecycle), provided for symmetry with the other
    /// resolvers in this module.
    pub fn invalidate(&self, alert_id: &str) {
        self.cache.invalidate(alert_id);
    }
}

// ───── PolicyProposalResolver ──────────────────────────────────────────────

/// Resolver from a `policy_proposals.proposal_id` to its owning
/// [`ProjectScope`].
///
/// Backs the project-scoped policy-proposal routes:
/// `GET / POST .../policies/proposals/:id*`.
/// Handlers must reject when the URL `(workspace_id, project_id)` doesn't
/// match the proposal row's owning project, otherwise a tenant-correct
/// operator could approve/reject/withdraw proposals in a project they
/// don't own.
///
/// Two-stage chain mirroring [`VaultLeaseResolver`]:
///   1. SELECT `agent_id` from `policy_proposals` keyed by `proposal_id`
///      (column verified at
///      `crates/agentum-api/src/routes/policy_proposals.rs:191`).
///   2. Delegate to the shared [`AgentResolver`] for the agent's
///      `(tenant_id, workspace_id, project_id)` tuple.
///
/// The cached value is `ProjectScope` (not `agent_id`) for the same
/// reason `VaultLeaseResolver` caches scope: invalidating on
/// `agents.project_id` change is already handled by `AgentResolver`;
/// caching the agent string would leave a stale scope behind a fresh
/// `AgentResolver` lookup.
pub struct PolicyProposalResolver {
    pool: PgPool,
    agent_resolver: Arc<AgentResolver>,
    cache: Cache<String, ProjectScope>,
}

impl PolicyProposalResolver {
    /// Build a resolver. Capacity / TTL defaults at the call site
    /// (`AppState::from_config`): capacity `10_000`, TTL
    /// `Duration::from_secs(300)`, mirroring [`VaultLeaseResolver`].
    pub fn new(
        pool: PgPool,
        agent_resolver: Arc<AgentResolver>,
        capacity: u64,
        ttl: Duration,
    ) -> Arc<Self> {
        Arc::new(Self {
            pool,
            agent_resolver,
            cache: Cache::builder()
                .max_capacity(capacity)
                .time_to_live(ttl)
                .build(),
        })
    }

    /// Resolve a `proposal_id` to its [`ProjectScope`].
    ///
    /// Returns `Ok(None)` when:
    ///   - the proposal row doesn't exist (404 territory at the caller), OR
    ///   - the proposal's `agent_id` resolves to `None` via
    ///     [`AgentResolver::resolve`] (unattached agent — see
    ///     `agent_resolver.rs` for why `None` is the steady state for
    ///     freshly-registered agents).
    pub async fn resolve(&self, proposal_id: &str) -> Result<Option<ProjectScope>, sqlx::Error> {
        if let Some(scope) = self.cache.get(proposal_id) {
            return Ok(Some(scope));
        }

        let row: Option<(String,)> =
            sqlx::query_as("SELECT agent_id FROM policy_proposals WHERE proposal_id = $1 LIMIT 1")
                .bind(proposal_id)
                .fetch_optional(&self.pool)
                .await?;

        let Some((agent_id,)) = row else {
            return Ok(None);
        };

        let Some(scope) = self.agent_resolver.resolve(&agent_id).await? else {
            return Ok(None);
        };

        self.cache.insert(proposal_id.to_string(), scope.clone());
        Ok(Some(scope))
    }

    /// Invalidate a single cache entry. Called from the
    /// approve/reject/withdraw handlers so a subsequent resolve hits the
    /// DB and observes the new row state.
    pub fn invalidate(&self, proposal_id: &str) {
        self.cache.invalidate(proposal_id);
    }
}

#[cfg(test)]
mod tests {
    //! Inline unit tests covering cache-only behaviour. DB-backed paths
    //! (resolve happy path / row missing / historical unscoped) ride on the
    //! integration suite at
    //! `crates/agentum-integration-tests/tests/ws_route_reorg_sessions.rs`.

    use super::*;
    use uuid::Uuid;

    fn sample_scope() -> ProjectScope {
        ProjectScope {
            tenant_id: "tenant-a".to_string(),
            workspace_id: Uuid::nil(),
            project_id: Uuid::nil(),
        }
    }

    #[test]
    fn session_cache_insert_and_get_roundtrip() {
        let cache: Cache<String, ProjectScope> = Cache::builder()
            .max_capacity(16)
            .time_to_live(Duration::from_secs(60))
            .build();
        let key = "sess-123".to_string();
        cache.insert(key.clone(), sample_scope());
        let got = cache.get(&key).expect("cached scope must be present");
        assert_eq!(got.tenant_id, "tenant-a");
        assert_eq!(got.workspace_id, Uuid::nil());
        assert_eq!(got.project_id, Uuid::nil());
    }

    #[test]
    fn session_cache_invalidate_clears_entry() {
        let cache: Cache<String, ProjectScope> = Cache::builder()
            .max_capacity(16)
            .time_to_live(Duration::from_secs(60))
            .build();
        let key = "sess-456".to_string();
        cache.insert(key.clone(), sample_scope());
        cache.invalidate(&key);
        assert!(
            cache.get(&key).is_none(),
            "invalidate() must drop the cached entry"
        );
    }

    #[test]
    fn alert_cache_insert_and_invalidate_roundtrip() {
        // Mirror the session-resolver cache-only tests — DB-backed paths
        // ride on `ws_route_reorg_alerts.rs`.
        let cache: Cache<String, ProjectScope> = Cache::builder()
            .max_capacity(16)
            .time_to_live(Duration::from_secs(60))
            .build();
        let key = "alert-789".to_string();
        cache.insert(key.clone(), sample_scope());
        let got = cache.get(&key).expect("cached alert scope must be present");
        assert_eq!(got.tenant_id, "tenant-a");
        cache.invalidate(&key);
        assert!(
            cache.get(&key).is_none(),
            "invalidate() must drop the cached alert entry"
        );
    }
}
