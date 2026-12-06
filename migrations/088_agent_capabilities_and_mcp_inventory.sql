-- Sprint 1.0 — first-class capabilities + per-agent MCP-server inventory.
--
-- Closes two substrate gaps the flat `agents.declared_tools` column left
-- open:
--
--   A. Capabilities-v2 — higher-level agent powers that are NOT named
--      LLM tools but ARE policy-relevant: built-in web_search, RAG
--      file_search, code execution, image generation, OCR, artifact
--      generation, MoA chain. Stored as a JSON-typed `capabilities`
--      column so we can grow the schema (add new bool fields) without
--      a fresh migration each time. Cedar policies can target these
--      via `agent.capabilities.web_search`.
--
--   B. MCP server hierarchy — `declared_tools` flattens "firecrawl-mcp:
--      16 tools" + "context7-docs: 2 tools" into 18 strings, so the UI
--      shows 18 chips and operators write per-tool policies despite
--      the agent really only reaching 2 upstream surfaces. The new
--      `agent_mcp_servers` table preserves the tree: one row per
--      (agent, MCP server) with the server's transport, upstream
--      host, and the tools it exposes.
--
-- Distinct from the existing global `mcp_servers` table (admin-managed
-- *upstream registry* introduced in 015) — that one carries encrypted
-- API keys and acts as a tenant-wide allowlist; this new table is the
-- *per-agent declared inventory* a webapp announces via /sdk/register
-- on every startup. They can be reconciled later (FK / cross-ref) but
-- intentionally don't overlap on day one: stdio MCPs (firecrawl-mcp =
-- `npx -y firecrawl-mcp@3.11.0`, no URL) don't fit the global table's
-- `url UNIQUE NOT NULL` shape.

-- ── Capabilities-v2 (Gap A) ─────────────────────────────────────────────────
-- TEXT for Postgres+SQLite cross-backend compatibility (sqlx::Any). The
-- column carries a JSON object whose keys are capability names and whose
-- values are booleans. `'{}'` (default) means no capabilities asserted —
-- equivalent to all-false from the policy engine's perspective.
ALTER TABLE agents
  ADD COLUMN capabilities TEXT NOT NULL DEFAULT '{}';

-- ── MCP server hierarchy (Gap B) ────────────────────────────────────────────
-- One row per (agent, MCP server) the agent has declared. The `tools`
-- column carries the LLM wire-format names (e.g.
-- 'firecrawl_scrape_mcp_firecrawl-mcp') so the policy engine can match
-- them to the same names that arrive in tool_call events without a
-- transformation step.
CREATE TABLE IF NOT EXISTS agent_mcp_servers (
    agent_mcp_id  TEXT PRIMARY KEY,
    agent_id      TEXT NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
    server_name   TEXT NOT NULL,
    transport     TEXT NOT NULL DEFAULT 'unknown',
    upstream      TEXT NOT NULL DEFAULT '',
    tools         TEXT NOT NULL DEFAULT '[]',
    discovered_at TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
    UNIQUE(agent_id, server_name)
);

CREATE INDEX IF NOT EXISTS idx_agent_mcp_servers_agent ON agent_mcp_servers(agent_id);
CREATE INDEX IF NOT EXISTS idx_agent_mcp_servers_name  ON agent_mcp_servers(server_name);
