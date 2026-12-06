-- MCP-REDESIGN Phase 1 — canonical server_id identity + project-scoped registry.
-- Spec: .claude/plan/issues/MCP-REDESIGN-2026-06-17.md
--
-- Goal of this migration: stop identity drift. One registered MCP server has
-- one `server_id` (the existing mcp_servers PK); every other table that refers
-- to a server gains a `mcp_server_id` so sessions / declared inventory / audit
-- all resolve to the SAME registered server across any agent or framework —
-- no more URL-string or self-reported-name matching. No behaviour change here;
-- the columns are nullable and populated by the resolver + materialisers in the
-- following Phase-1 code change.

-- 1) Project-scope the MCP server registry (owner decision: configure MCPs
--    project-wise, not workspace/tenant-wide). Nullable for back-compat —
--    existing/legacy rows have NULL (= tenant-wide); new project-scoped
--    registrations set it. The project MCP page filters by (tenant_id, project_id).
ALTER TABLE mcp_servers ADD COLUMN IF NOT EXISTS project_id TEXT;
CREATE INDEX IF NOT EXISTS idx_mcp_servers_tenant_project
    ON mcp_servers (tenant_id, project_id);

-- 2) Canonical server_id link on the runtime + declared tables. Soft TEXT
--    column (not a hard FK) so writes never fail on a stale/absent id; NULL =
--    "not resolved to a registered server" (observed-ungoverned). Joins use
--    `... = mcp_servers.server_id`.
ALTER TABLE mcp_sessions ADD COLUMN IF NOT EXISTS mcp_server_id TEXT;
ALTER TABLE agent_mcp_servers ADD COLUMN IF NOT EXISTS mcp_server_id TEXT;
CREATE INDEX IF NOT EXISTS idx_mcp_sessions_server_id ON mcp_sessions (mcp_server_id);
CREATE INDEX IF NOT EXISTS idx_agent_mcp_servers_server_id ON agent_mcp_servers (mcp_server_id);

-- 3) Server aliases: the MCP self-reported serverInfo.name + any framework
--    plugin ids that map to ONE registered server_id. The SDK/resolver turns a
--    self-reported name (or upstream URL match) into the canonical server_id so
--    "authorize this server" (a grant on server_id) governs the exact same
--    server the agent connects to — zero drift.
CREATE TABLE IF NOT EXISTS mcp_server_aliases (
    alias_id   TEXT PRIMARY KEY,
    tenant_id  TEXT NOT NULL,
    server_id  TEXT NOT NULL REFERENCES mcp_servers(server_id) ON DELETE CASCADE,
    alias      TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS u_mcp_server_aliases_tenant_alias
    ON mcp_server_aliases (tenant_id, alias);
