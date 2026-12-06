-- MCP Identity Gateway: session tracking table.
-- Each row represents an agent's connection context to a specific MCP server.
-- tool_called is incremented on every allowed tools/call request.
CREATE TABLE IF NOT EXISTS mcp_sessions (
    session_id      TEXT PRIMARY KEY,
    agent_id        TEXT NOT NULL,
    transport       TEXT NOT NULL DEFAULT 'http',
    mcp_server_url  TEXT NOT NULL,
    connected_at    TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
    disconnected_at TEXT,
    tools_called    INTEGER NOT NULL DEFAULT 0,
    status          TEXT NOT NULL DEFAULT 'active'
);

CREATE INDEX IF NOT EXISTS idx_mcp_sessions_agent  ON mcp_sessions(agent_id);
CREATE INDEX IF NOT EXISTS idx_mcp_sessions_status ON mcp_sessions(status, connected_at DESC);
