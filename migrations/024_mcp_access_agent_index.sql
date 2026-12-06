-- Migration 024: Verify mcp_server_access(agent_id) index (no-op if already present)
--
-- Analysis during multi-tenant scalability audit revealed that list_agent_servers()
-- and check_access() both JOIN mcp_server_access filtering by agent_id alone.
-- Audit originally flagged a missing index, but migration 015 already created
-- idx_mcp_access_agent ON mcp_server_access(agent_id).
--
-- This migration is intentionally a no-op: it documents the finding and confirms
-- the index is present.  The IF NOT EXISTS guard prevents any duplicate.

CREATE INDEX IF NOT EXISTS idx_mcp_access_agent
    ON mcp_server_access (agent_id);
