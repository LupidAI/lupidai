-- MCP server registration and per-agent access control.
-- Allows admins to register upstream MCP servers (URL, encrypted API key)
-- and control which agents can access which servers and tools.

CREATE TABLE IF NOT EXISTS mcp_servers (
    server_id        TEXT PRIMARY KEY,
    name             TEXT NOT NULL UNIQUE,
    description      TEXT NOT NULL DEFAULT '',
    url              TEXT NOT NULL UNIQUE,
    auth_type        TEXT NOT NULL DEFAULT 'none',           -- 'bearer', 'header', 'none'
    auth_header_name TEXT NOT NULL DEFAULT 'Authorization',  -- e.g. 'X-Api-Key'
    api_key_enc      TEXT NOT NULL DEFAULT '',                -- AES-256-GCM encrypted
    status           TEXT NOT NULL DEFAULT 'active',          -- 'active', 'disabled'
    created_at       TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
    updated_at       TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP)
);

CREATE INDEX IF NOT EXISTS idx_mcp_servers_url    ON mcp_servers(url);
CREATE INDEX IF NOT EXISTS idx_mcp_servers_status ON mcp_servers(status);

CREATE TABLE IF NOT EXISTS mcp_server_access (
    access_id     TEXT PRIMARY KEY,
    server_id     TEXT NOT NULL REFERENCES mcp_servers(server_id) ON DELETE CASCADE,
    agent_id      TEXT NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
    allowed_tools TEXT NOT NULL DEFAULT '["*"]',  -- JSON array; ["*"] = all tools
    created_at    TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
    UNIQUE(server_id, agent_id)
);

CREATE INDEX IF NOT EXISTS idx_mcp_access_agent  ON mcp_server_access(agent_id);
CREATE INDEX IF NOT EXISTS idx_mcp_access_server ON mcp_server_access(server_id);
