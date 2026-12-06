use agentum_core::AgentumError;
use chrono::Utc;

#[derive(Debug, Clone, serde::Serialize)]
pub struct McpSession {
    pub session_id: String,
    pub agent_id: String,
    pub transport: String,
    pub mcp_server_url: String,
    pub connected_at: String,
    pub tools_called: i64,
    pub status: String,
}

/// A session counts as "active" only when its most recent tool call
/// (`last_seen_at`) falls within this window. Older `status='active'` rows are
/// stale — a crashed/disconnected agent that never sent a terminate — and are
/// hidden by the list read filter. A NULL `last_seen_at` (pre-migration rows, or
/// discovery-only sessions that never called a tool) is kept visible.
pub const STALE_SESSION_TTL_MINUTES: i64 = 15;

/// Database-backed store for MCP session records.
pub struct McpSessionStore {
    pool: sqlx::AnyPool,
}

impl McpSessionStore {
    pub fn new(pool: sqlx::AnyPool) -> Self {
        Self { pool }
    }

    /// Upsert an MCP session row and atomically increment `tools_called`.
    /// On first call for a session_id, a new row is inserted (status=active).
    /// On subsequent calls, only `tools_called` is incremented.
    ///
    /// BUG-5 (S5): a `status='terminated'` row is never resurrected — the
    /// `ON CONFLICT DO UPDATE` is guarded by `WHERE status <> 'terminated'`, so a
    /// `call` reusing a terminated `session_id` neither increments the count nor
    /// flips the status back to active. Atomic + universal across every writer
    /// (S5-A report `call` branch, the audit→session materialiser, the gateway).
    pub async fn upsert_and_increment(
        &self,
        session_id: &str,
        agent_id: &str,
        mcp_server_url: &str,
        tenant_id: &str,
    ) -> Result<(), AgentumError> {
        let now = Utc::now().to_rfc3339();
        // `last_seen_at` is stamped to `now` on both insert and increment so the
        // session's liveness reflects the latest tool call (migration 195). The
        // Sessions list ages out sessions whose `last_seen_at` is past the TTL.
        sqlx::query(
            r#"INSERT INTO mcp_sessions
                   (session_id, tenant_id, agent_id, transport, mcp_server_url, connected_at, last_seen_at, tools_called, status)
               VALUES ($1, $2, $3, 'http', $4, $5, $5, 1, 'active')
               ON CONFLICT(session_id) DO UPDATE SET tools_called = mcp_sessions.tools_called + 1, last_seen_at = $5
               WHERE mcp_sessions.status <> 'terminated'"#,
        )
        .bind(session_id)
        .bind(tenant_id)
        .bind(agent_id)
        .bind(mcp_server_url)
        .bind(&now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Back-fill the canonical `mcp_server_id` on a materialised session row,
    /// scoped by session + tenant. Fill-if-null (`COALESCE`) so a later
    /// resolved id never clobbers one already set; an unresolved (None) caller
    /// simply doesn't call this. Best-effort companion to the audit-time
    /// session materialiser — keeps the runtime session joinable to the
    /// registered server by the canonical key, across any agent or framework.
    /// MCP-REDESIGN Phase 1 (canonical identity).
    pub async fn set_session_server_id(
        &self,
        session_id: &str,
        tenant_id: &str,
        mcp_server_id: &str,
    ) -> Result<(), AgentumError> {
        sqlx::query(
            "UPDATE mcp_sessions SET mcp_server_id = COALESCE(mcp_server_id, $1) \
             WHERE session_id = $2 AND tenant_id = $3",
        )
        .bind(mcp_server_id)
        .bind(session_id)
        .bind(tenant_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Ensure a session row exists WITHOUT bumping `tools_called`.
    ///
    /// Discovery methods (`tools/list`, `resources/list`) don't call
    /// `upsert_and_increment`, so a session that only ever lists never gets a
    /// row — and an operator `terminate` (a plain `UPDATE ... WHERE session_id`)
    /// would then match zero rows, leaving the gateway's terminated-check blind
    /// (a missing row reads as "active"). Creating the row on discovery makes
    /// every session terminable. `ON CONFLICT DO NOTHING` so it never resurrects
    /// a terminated session or perturbs the call count.
    pub async fn ensure_session(
        &self,
        session_id: &str,
        agent_id: &str,
        mcp_server_url: &str,
        tenant_id: &str,
    ) -> Result<(), AgentumError> {
        let now = Utc::now().to_rfc3339();
        sqlx::query(
            r#"INSERT INTO mcp_sessions
                   (session_id, tenant_id, agent_id, transport, mcp_server_url, connected_at, tools_called, status)
               VALUES ($1, $2, $3, 'http', $4, $5, 0, 'active')
               ON CONFLICT(session_id) DO NOTHING"#,
        )
        .bind(session_id)
        .bind(tenant_id)
        .bind(agent_id)
        .bind(mcp_server_url)
        .bind(&now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Terminate an active MCP session.
    /// Returns `NotFound` if the session does not exist so callers can distinguish
    /// a successful termination from a no-op UPDATE (0 rows affected).
    pub async fn terminate(&self, session_id: &str) -> Result<(), AgentumError> {
        let now = Utc::now().to_rfc3339();
        let result = sqlx::query(
            "UPDATE mcp_sessions SET status = 'terminated', disconnected_at = $1 WHERE session_id = $2",
        )
        .bind(&now)
        .bind(session_id)
        .execute(&self.pool)
        .await?;
        if result.rows_affected() == 0 {
            return Err(AgentumError::NotFound(format!(
                "mcp session not found: {session_id}"
            )));
        }
        Ok(())
    }

    /// Count the total number of active MCP sessions for a tenant.
    pub async fn count_active(&self, tenant_id: &str) -> Result<i64, AgentumError> {
        let cnt: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM mcp_sessions WHERE status = 'active' AND tenant_id = $1",
        )
        .bind(tenant_id)
        .fetch_one(&self.pool)
        .await?;
        Ok(cnt)
    }

    /// List active MCP sessions with pagination (most recent first).
    /// `limit` is capped at 200; `offset` must be ≥ 0.
    pub async fn list_active(
        &self,
        tenant_id: &str,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<McpSession>, AgentumError> {
        let limit = limit.clamp(1, 200);
        let offset = offset.max(0);
        // Liveness TTL (migration 195): hide stale 'active' rows whose last tool
        // call is older than the window. NULL last_seen_at stays visible.
        let cutoff =
            (Utc::now() - chrono::Duration::minutes(STALE_SESSION_TTL_MINUTES)).to_rfc3339();

        #[derive(sqlx::FromRow)]
        struct SessionRow {
            session_id: String,
            agent_id: String,
            transport: String,
            mcp_server_url: String,
            connected_at: String,
            tools_called: i64,
            status: String,
        }

        let rows: Vec<SessionRow> = sqlx::query_as(
            r#"SELECT COALESCE(session_id,'') AS session_id, agent_id, transport, mcp_server_url,
                      connected_at, tools_called, status
               FROM mcp_sessions
               WHERE status = 'active' AND tenant_id = $1
                 AND (last_seen_at IS NULL OR last_seen_at >= $4)
               ORDER BY connected_at DESC
               LIMIT $2 OFFSET $3"#,
        )
        .bind(tenant_id)
        .bind(limit)
        .bind(offset)
        .bind(&cutoff)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| McpSession {
                session_id: r.session_id,
                agent_id: r.agent_id,
                transport: r.transport,
                mcp_server_url: r.mcp_server_url,
                connected_at: r.connected_at,
                tools_called: r.tools_called,
                status: r.status,
            })
            .collect())
    }

    /// Get a single MCP session by ID.
    pub async fn get(&self, session_id: &str) -> Result<McpSession, AgentumError> {
        #[derive(sqlx::FromRow)]
        struct SessionRow {
            session_id: String,
            agent_id: String,
            transport: String,
            mcp_server_url: String,
            connected_at: String,
            tools_called: i64,
            status: String,
        }

        let r: SessionRow = sqlx::query_as(
            r#"SELECT COALESCE(session_id,'') AS session_id, agent_id, transport, mcp_server_url,
                      connected_at, tools_called, status
               FROM mcp_sessions WHERE session_id = $1"#,
        )
        .bind(session_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| AgentumError::NotFound(format!("mcp session not found: {session_id}")))?;

        Ok(McpSession {
            session_id: r.session_id,
            agent_id: r.agent_id,
            transport: r.transport,
            mcp_server_url: r.mcp_server_url,
            connected_at: r.connected_at,
            tools_called: r.tools_called,
            status: r.status,
        })
    }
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
        sqlx::query(&format!(
            r#"CREATE TABLE IF NOT EXISTS mcp_sessions (
                session_id      TEXT PRIMARY KEY,
                tenant_id       TEXT NOT NULL DEFAULT '{}',
                agent_id        TEXT NOT NULL,
                transport       TEXT NOT NULL DEFAULT 'http',
                mcp_server_url  TEXT NOT NULL,
                mcp_server_id   TEXT,
                connected_at    TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                last_seen_at    TEXT,
                disconnected_at TEXT,
                tools_called    INTEGER NOT NULL DEFAULT 0,
                status          TEXT NOT NULL DEFAULT 'active'
            )"#,
            agentum_core::SYSTEM_TENANT_ID_STR,
        ))
        .execute(&pool)
        .await
        .unwrap();
        pool
    }

    #[tokio::test]
    async fn upsert_creates_and_increments() {
        let pool = test_pool().await;
        let store = McpSessionStore::new(pool);

        store
            .upsert_and_increment(
                "sess-1",
                "agent-1",
                "http://mcp-server",
                agentum_core::SYSTEM_TENANT_ID_STR,
            )
            .await
            .unwrap();
        store
            .upsert_and_increment(
                "sess-1",
                "agent-1",
                "http://mcp-server",
                agentum_core::SYSTEM_TENANT_ID_STR,
            )
            .await
            .unwrap();
        store
            .upsert_and_increment(
                "sess-1",
                "agent-1",
                "http://mcp-server",
                agentum_core::SYSTEM_TENANT_ID_STR,
            )
            .await
            .unwrap();

        let session = store.get("sess-1").await.unwrap();
        assert_eq!(session.tools_called, 3);
        assert_eq!(session.status, "active");
        assert_eq!(session.agent_id, "agent-1");
    }

    #[tokio::test]
    async fn set_session_server_id_back_fills_then_keeps_first() {
        let pool = test_pool().await;
        let store = McpSessionStore::new(pool.clone());

        store
            .upsert_and_increment(
                "sess-srv",
                "agent-s",
                "http://mcp-server",
                agentum_core::SYSTEM_TENANT_ID_STR,
            )
            .await
            .unwrap();

        // First resolution back-fills the (initially NULL) canonical id.
        store
            .set_session_server_id(
                "sess-srv",
                agentum_core::SYSTEM_TENANT_ID_STR,
                "srv-canonical",
            )
            .await
            .unwrap();
        // A later (different) resolution must NOT clobber the established id.
        store
            .set_session_server_id("sess-srv", agentum_core::SYSTEM_TENANT_ID_STR, "srv-other")
            .await
            .unwrap();

        let after: Option<String> =
            sqlx::query_scalar("SELECT mcp_server_id FROM mcp_sessions WHERE session_id = $1")
                .bind("sess-srv")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(after.as_deref(), Some("srv-canonical"));
    }

    #[tokio::test]
    async fn terminate_changes_status() {
        let pool = test_pool().await;
        let store = McpSessionStore::new(pool);

        store
            .upsert_and_increment(
                "sess-2",
                "agent-2",
                "http://mcp",
                agentum_core::SYSTEM_TENANT_ID_STR,
            )
            .await
            .unwrap();
        store.terminate("sess-2").await.unwrap();

        let session = store.get("sess-2").await.unwrap();
        assert_eq!(session.status, "terminated");
    }

    /// BUG-5 (S5): a `call` reusing a terminated session_id must NOT resurrect
    /// or increment it. initialize → terminate → call → the row stays
    /// `terminated` and `tools_called` does not move.
    #[tokio::test]
    async fn upsert_does_not_resurrect_terminated_session() {
        let pool = test_pool().await;
        let store = McpSessionStore::new(pool);

        // initialize (row created, active) → one call → terminate.
        store
            .ensure_session(
                "sess-term",
                "agent-t",
                "http://mcp",
                agentum_core::SYSTEM_TENANT_ID_STR,
            )
            .await
            .unwrap();
        store
            .upsert_and_increment(
                "sess-term",
                "agent-t",
                "http://mcp",
                agentum_core::SYSTEM_TENANT_ID_STR,
            )
            .await
            .unwrap();
        store.terminate("sess-term").await.unwrap();

        let before = store.get("sess-term").await.unwrap();
        assert_eq!(before.status, "terminated");
        assert_eq!(before.tools_called, 1);

        // A post-terminate `call` must be a no-op on the terminated row.
        store
            .upsert_and_increment(
                "sess-term",
                "agent-t",
                "http://mcp",
                agentum_core::SYSTEM_TENANT_ID_STR,
            )
            .await
            .unwrap();

        let after = store.get("sess-term").await.unwrap();
        assert_eq!(
            after.status, "terminated",
            "a terminated session must stay terminated"
        );
        assert_eq!(
            after.tools_called, 1,
            "tools_called must not increment on a terminated session"
        );
    }

    #[tokio::test]
    async fn list_active_excludes_terminated() {
        let pool = test_pool().await;
        let store = McpSessionStore::new(pool);

        store
            .upsert_and_increment(
                "sess-a",
                "agent-3",
                "http://mcp",
                agentum_core::SYSTEM_TENANT_ID_STR,
            )
            .await
            .unwrap();
        store
            .upsert_and_increment(
                "sess-b",
                "agent-3",
                "http://mcp",
                agentum_core::SYSTEM_TENANT_ID_STR,
            )
            .await
            .unwrap();
        store.terminate("sess-a").await.unwrap();

        let active = store
            .list_active(agentum_core::SYSTEM_TENANT_ID_STR, 50, 0)
            .await
            .unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].session_id, "sess-b");
    }

    #[tokio::test]
    async fn get_nonexistent_returns_error() {
        let pool = test_pool().await;
        let store = McpSessionStore::new(pool);
        assert!(store.get("does-not-exist").await.is_err());
    }

    #[tokio::test]
    async fn terminate_nonexistent_returns_not_found() {
        let pool = test_pool().await;
        let store = McpSessionStore::new(pool);
        let err = store.terminate("ghost-session").await.unwrap_err();
        assert!(matches!(err, agentum_core::AgentumError::NotFound(_)));
    }
}
