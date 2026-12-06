-- 195_mcp_sessions_last_seen_at.sql
--
-- MCP session liveness. `mcp_sessions.status` was set to 'active' on insert and
-- only cleared by an explicit terminate, so a crashed/disconnected agent showed
-- "active" forever (no TTL/heartbeat). Add a last-activity timestamp, stamped on
-- every tool-call upsert; the list endpoint then treats a session as active only
-- when status='active' AND last_seen_at is within the TTL window.
--
-- NULL last_seen_at (pre-migration rows, or discovery-only sessions that never
-- called a tool) is kept visible by the read filter so this is non-destructive.
-- Forward-only, additive.
ALTER TABLE mcp_sessions ADD COLUMN IF NOT EXISTS last_seen_at TEXT NULL;

CREATE INDEX IF NOT EXISTS idx_mcp_sessions_last_seen
    ON mcp_sessions (status, last_seen_at) WHERE status = 'active';
