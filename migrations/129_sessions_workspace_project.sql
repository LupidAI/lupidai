-- Migration 129 (WS-15): Postgres sessions.workspace_id + project_id
--
-- WS-14a/F-fix added these columns to audit_events; WS-15 mirrors that
-- pattern to the sessions table. The columns are populated at write
-- time by the WS-21 AgentResolver via SessionManager::start /
-- SessionManager::find_or_start / the SDK-direct heartbeat upsert.
-- Pre-WS-15 rows retain NULL; the per-row scope filter (mirroring
-- WS-14a/A's strict-NULL policy in apply_scope_filter) drops NULL-scope
-- rows for project-scoped operators.
--
-- No backfill: master design §18 strict-NULL semantics, plus the 90-day
-- sessions retention will age out pre-WS-15 rows naturally.

ALTER TABLE sessions ADD COLUMN IF NOT EXISTS workspace_id TEXT;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS project_id   TEXT;

-- Partial indexes — restricted operators always filter to non-NULL
-- project_id values, so the partial-index payload stays small. Mirrors
-- migration 128 (audit_events) exactly.
CREATE INDEX IF NOT EXISTS ix_sessions_project ON sessions(project_id)
    WHERE project_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS ix_sessions_workspace ON sessions(workspace_id)
    WHERE workspace_id IS NOT NULL;
