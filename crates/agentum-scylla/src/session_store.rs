use chrono::Utc;
use futures::future::try_join_all;
use scylla::frame::value::CqlTimestamp;
use scylla::FromRow;
use uuid::Uuid;

use crate::connection::ScyllaPool;

/// Canonical `kind` tag for SDK-plane (agent-mode) sessions.
///
/// Centralised so call sites (`ScyllaSessionStore::start` invocations
/// from `agentum-api`) cannot drift via a typo'd string literal. The
/// compiler cannot enforce membership of "agent" / "endpoint" in a CQL
/// TEXT column, but constraining the surface to two `const &str`
/// declarations reduces the typo footprint to zero in practice.
pub const SESSION_KIND_AGENT: &str = "agent";

/// Canonical `kind` tag for endpoint-plane sessions.
///
/// Set by `ScyllaSessionStore::start_endpoint` and the (future)
/// endpoint-session-start route. See `SESSION_KIND_AGENT` for the typo
/// rationale.
pub const SESSION_KIND_ENDPOINT: &str = "endpoint";

/// A session record stored in ScyllaDB (hot-path copy of the sessions table).
#[derive(Debug, Clone, FromRow)]
pub struct ScyllaSession {
    pub agent_id: String,
    pub session_id: Uuid,
    pub jwt_jti: String,
    pub source_ip: Option<String>,
    pub started_at: Option<i64>, // milliseconds since epoch
    pub ended_at: Option<i64>,
    pub status: String,
    /// Workspace scope resolved at write time via `AgentResolver`.
    /// `None` for historical rows and for sessions whose agent has no
    /// project assignment.
    pub workspace_id: Option<String>,
    /// Project scope resolved at write time via `AgentResolver`.
    /// `None` for historical rows and for sessions whose agent has no
    /// project assignment.
    pub project_id: Option<String>,
    /// Device that owns this session. `Some` on endpoint-plane sessions
    /// (`project.kind = "endpoint"`); `None` on SDK-plane sessions (no
    /// device) and on historical rows.
    pub device_id: Option<String>,
    /// Explicit plane tag: `"endpoint"` for endpoint-mode sessions,
    /// `"agent"` for SDK-mode, `None` for historical backfill rows.
    /// Readers should treat `None` as `"agent"` for back-compat — the
    /// endpoint plane had no session writer before this, so every
    /// pre-existing row was necessarily SDK-plane.
    pub kind: Option<String>,
    /// OPEN-02: owning tenant, stamped at write time from the
    /// Postgres-authoritative agent lookup. `None` for historical rows
    /// written before this column existed. Exists for cross-tenant
    /// isolation / direct-CQL auditability; the read path filters by the
    /// `agent_id` partition key (already tenant-verified in Postgres),
    /// not by this column.
    pub tenant_id: Option<String>,
}

/// ScyllaDB-backed session hot-path store.
///
/// Used for writes (session start/end) and hot reads (session lookup by agent).
/// The authoritative relational record is kept in PostgreSQL; ScyllaDB holds
/// the TTL-bounded hot copy for the gateway's fast-path session check.
pub struct ScyllaSessionStore<'a> {
    pool: &'a ScyllaPool,
}

impl<'a> ScyllaSessionStore<'a> {
    pub fn new(pool: &'a ScyllaPool) -> Self {
        Self { pool }
    }

    /// Insert a new session entry.
    ///
    /// `workspace_id` / `project_id` are scope tags resolved by the
    /// caller via the `AgentResolver`. Pass `None` when the agent is not
    /// yet attached to a project; the row will be invisible to
    /// project-scoped operators (strict-NULL policy).
    ///
    /// `device_id` is `Some` only on endpoint-plane sessions (resolved by
    /// the caller via [`agentum_core::device_resolver`]); `kind` is one of
    /// [`SESSION_KIND_AGENT`] / [`SESSION_KIND_ENDPOINT`] (or `None` only
    /// from internal back-compat paths — every production call site MUST
    /// set one of the two constants so the mode-switched read route can
    /// dispatch on `kind` without a Postgres join).
    #[allow(clippy::too_many_arguments)]
    pub async fn start(
        &self,
        agent_id: &str,
        session_id: Uuid,
        jwt_jti: &str,
        source_ip: Option<&str>,
        workspace_id: Option<&str>,
        project_id: Option<&str>,
        device_id: Option<&str>,
        kind: Option<&str>,
        tenant_id: &str,
    ) -> anyhow::Result<()> {
        // scylla 0.14 strictly type-checks binds — CQL Timestamp columns
        // require `CqlTimestamp(i64)`, not a bare `i64`.
        let now = CqlTimestamp(Utc::now().timestamp_millis());
        self.pool
            .session
            .execute_unpaged(
                &self.pool.prepared.session_start,
                (
                    agent_id,
                    session_id,
                    jwt_jti,
                    source_ip,
                    now,
                    workspace_id,
                    project_id,
                    device_id,
                    kind,
                    tenant_id,
                ),
            )
            .await?;
        Ok(())
    }

    /// Start a session row for an endpoint-plane agent process. Differs
    /// from [`ScyllaSessionStore::start`] only in the mandatory
    /// `device_id` and the constant `kind = "endpoint"` tag.
    ///
    /// Same prepared statement; same partition key (`agent_id`). The
    /// convenience wrapper avoids 9-arg call-sites at every endpoint
    /// session-start path and makes the `kind` tag impossible to
    /// forget. Today no v1 route calls this — the shield daemon
    /// enrolment lifecycle is heartbeat-driven, not session-driven —
    /// but the writer-side surface is reserved so the endpoint
    /// session-start path has a clean API.
    #[allow(clippy::too_many_arguments)]
    pub async fn start_endpoint(
        &self,
        agent_id: &str,
        session_id: Uuid,
        jwt_jti: &str,
        source_ip: Option<&str>,
        workspace_id: Option<&str>,
        project_id: Option<&str>,
        device_id: &str,
        tenant_id: &str,
    ) -> anyhow::Result<()> {
        self.start(
            agent_id,
            session_id,
            jwt_jti,
            source_ip,
            workspace_id,
            project_id,
            Some(device_id),
            Some(SESSION_KIND_ENDPOINT),
            tenant_id,
        )
        .await
    }

    /// Mark a session as ended.
    pub async fn end(&self, agent_id: &str, session_id: Uuid) -> anyhow::Result<()> {
        let now = CqlTimestamp(Utc::now().timestamp_millis());
        self.pool
            .session
            .execute_unpaged(&self.pool.prepared.session_end, (now, agent_id, session_id))
            .await?;
        Ok(())
    }

    /// List active sessions for an agent.
    ///
    /// Fetches all sessions for the agent partition and filters to `status = "active"`
    /// in Rust. Removing `ALLOW FILTERING` from CQL lets the query planner use only
    /// the partition key; the predicate is cheap at Rust speed on the small result set.
    pub async fn list_active(&self, agent_id: &str) -> anyhow::Result<Vec<ScyllaSession>> {
        let result = self
            .pool
            .session
            .execute_unpaged(&self.pool.prepared.session_list_active, (agent_id,))
            .await?;

        let sessions: Vec<ScyllaSession> = result
            .rows_typed_or_empty::<ScyllaSession>()
            .filter_map(|r| r.ok())
            .filter(|s| s.status == "active")
            .collect();
        Ok(sessions)
    }

    /// List active sessions on the given agent partition whose `kind`
    /// matches `kind_filter` after applying the back-compat rule
    /// (`kind IS NULL` → treated as [`SESSION_KIND_AGENT`]; every
    /// historical row was necessarily SDK-plane).
    ///
    /// `kind_filter` should be one of [`SESSION_KIND_AGENT`] /
    /// [`SESSION_KIND_ENDPOINT`].
    ///
    /// **Why no cross-partition CQL predicate.** Scylla CQL with
    /// `WHERE kind = ? ALLOW FILTERING` fans out to every shard and is
    /// the anti-pattern called out in `agentum-scylla/CLAUDE.md`. The
    /// per-agent partition is bounded (TTL 7d), so the Rust post-fetch
    /// filter is cheap. Project- or kind-wide aggregation goes through
    /// Postgres, not Scylla.
    pub async fn list_active_for_kind(
        &self,
        agent_id: &str,
        kind_filter: &str,
    ) -> anyhow::Result<Vec<ScyllaSession>> {
        let sessions = self.list_active(agent_id).await?;
        Ok(sessions
            .into_iter()
            .filter(|s| {
                // Back-compat: historical rows have NULL `kind` and
                // are necessarily SDK-plane (the endpoint plane had no
                // session writer before this).
                let inferred = s.kind.as_deref().unwrap_or(SESSION_KIND_AGENT);
                inferred == kind_filter
            })
            .collect())
    }

    /// End all active sessions for an agent (called on quarantine/kill).
    ///
    /// Issues all `session_end` mutations concurrently with `try_join_all` instead of
    /// sequentially. ScyllaDB's shard-per-core model routes each mutation to the shard
    /// that owns that clustering key, so concurrent requests saturate multiple shards
    /// simultaneously — far better than waiting for each round-trip before sending the next.
    pub async fn end_all_for_agent(&self, agent_id: &str) -> anyhow::Result<u64> {
        let active = self.list_active(agent_id).await?;
        let count = active.len() as u64;
        try_join_all(active.iter().map(|s| self.end(agent_id, s.session_id))).await?;
        Ok(count)
    }
}

#[cfg(test)]
mod ws_mc_07_tests {
    //! Pure-Rust unit tests for the kind/device_id shape.
    //! Live-Scylla round-trip tests live in `agentum-integration-tests`
    //! once a live-Scylla harness for the `sessions` table is added
    //! (none exists today).

    use super::*;

    fn make(kind: Option<&str>, device_id: Option<&str>) -> ScyllaSession {
        ScyllaSession {
            agent_id: "agent-1".to_string(),
            session_id: Uuid::nil(),
            jwt_jti: "jti-1".to_string(),
            source_ip: None,
            started_at: Some(0),
            ended_at: None,
            status: "active".to_string(),
            workspace_id: None,
            project_id: None,
            device_id: device_id.map(str::to_string),
            kind: kind.map(str::to_string),
            tenant_id: None,
        }
    }

    #[test]
    fn kind_constants_are_stable_and_distinct() {
        assert_eq!(SESSION_KIND_AGENT, "agent");
        assert_eq!(SESSION_KIND_ENDPOINT, "endpoint");
        assert_ne!(SESSION_KIND_AGENT, SESSION_KIND_ENDPOINT);
    }

    #[test]
    fn list_active_for_kind_filter_matches_explicit_kind() {
        // Mirrors the post-fetch filter inside `list_active_for_kind`
        // (which we can't call directly without a live ScyllaPool).
        let rows = [
            make(Some(SESSION_KIND_AGENT), None),
            make(Some(SESSION_KIND_ENDPOINT), Some("dev-1")),
        ];
        let only_agent: Vec<_> = rows
            .iter()
            .filter(|s| s.kind.as_deref().unwrap_or(SESSION_KIND_AGENT) == SESSION_KIND_AGENT)
            .collect();
        assert_eq!(only_agent.len(), 1);
        assert_eq!(only_agent[0].kind.as_deref(), Some(SESSION_KIND_AGENT));

        let only_endpoint: Vec<_> = rows
            .iter()
            .filter(|s| s.kind.as_deref().unwrap_or(SESSION_KIND_AGENT) == SESSION_KIND_ENDPOINT)
            .collect();
        assert_eq!(only_endpoint.len(), 1);
        assert_eq!(only_endpoint[0].device_id.as_deref(), Some("dev-1"));
    }

    #[test]
    fn null_kind_is_treated_as_agent_for_back_compat() {
        // Historical row carries `kind = NULL`. The read-side helper
        // treats it as the SDK plane because the endpoint plane had no
        // session writer before this.
        let row = make(None, None);
        let inferred = row.kind.as_deref().unwrap_or(SESSION_KIND_AGENT);
        assert_eq!(inferred, SESSION_KIND_AGENT);

        // And it MUST NOT match an `endpoint` kind filter.
        let only_endpoint = std::iter::once(row)
            .filter(|s| s.kind.as_deref().unwrap_or(SESSION_KIND_AGENT) == SESSION_KIND_ENDPOINT)
            .count();
        assert_eq!(only_endpoint, 0);
    }

    #[test]
    fn endpoint_row_carries_device_id() {
        let row = make(Some(SESSION_KIND_ENDPOINT), Some("dev-abc"));
        assert_eq!(row.device_id.as_deref(), Some("dev-abc"));
        assert_eq!(row.kind.as_deref(), Some(SESSION_KIND_ENDPOINT));
    }

    #[test]
    fn sdk_row_has_no_device_id() {
        let row = make(Some(SESSION_KIND_AGENT), None);
        assert!(row.device_id.is_none());
        assert_eq!(row.kind.as_deref(), Some(SESSION_KIND_AGENT));
    }
}
