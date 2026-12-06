-- Migration 019: Composite indexes for session and alert hot-path queries
--
-- Sessions: the access-review and lifecycle APIs filter by (agent_id, status)
-- and sort by started_at DESC.  The existing idx_sessions_agent_status covers
-- (agent_id, status) but forces a filesort for the ORDER BY.  Adding started_at
-- as the third key eliminates that sort on the critical agent-session-list path.
--
-- Alerts: the dashboard list and notification endpoints filter by (severity, agent_id)
-- and sort by ts DESC.  A composite covering index avoids a two-phase lookup
-- (idx_alerts_severity_ts only covers severity+ts; agent_id requires a heap fetch).

CREATE INDEX IF NOT EXISTS idx_sessions_agent_status_ts
    ON sessions (agent_id, status, started_at DESC);

CREATE INDEX IF NOT EXISTS idx_alerts_severity_agent_ts
    ON alerts (severity, agent_id, ts DESC);
