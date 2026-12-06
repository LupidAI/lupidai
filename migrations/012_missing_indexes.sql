-- Migration 012: Add missing indexes for query performance
--
-- Identified gaps from query pattern analysis:
--   1. credentials(agent_id)       – vault lease lookups by agent are unindexed
--   2. approval_requests(timeout_at) – timeout sweep query does a full table scan
--   3. audit_events(session_id, ts) – session replay ordered fetch is unindexed

CREATE INDEX IF NOT EXISTS idx_credentials_agent_id
    ON credentials(agent_id);

CREATE INDEX IF NOT EXISTS idx_approval_timeout
    ON approval_requests(timeout_at);

-- Compound index: session_id first so lookups by session are fast,
-- ts ASC so ORDER BY ts comes for free (no extra sort step).
CREATE INDEX IF NOT EXISTS idx_audit_session_ts
    ON audit_events(session_id, ts ASC);
