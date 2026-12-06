-- US-7a (R5) — custom-MCP-server proposal queue (FOUNDATION, inert).
--
-- The observe→operator-approve landing table for custom MCP servers. An
-- observe-driven proposal lands here with `source = 'observed'` (US-7b emits
-- it); an operator reviews it (US-7c). Behavior-neutral at THIS slice: the
-- table exists but nothing writes/reads it yet.
--
-- `scope_dimension` / `scope_value` are the SAME scope-generic pair as
-- `mcp_scope_access` (customer / tier / user grain) — nullable here because an
-- observed proposal may not yet be scope-attributed. `requested_tools` is
-- JSON-in-TEXT.
--
-- AnyPool-safe: TEXT ids, JSON-in-TEXT, no arrays. No FK on `server_id` — a
-- proposal names a NOT-yet-registered server (`server_name` / `server_url`),
-- so there is no `mcp_servers` row to reference at proposal time.

CREATE TABLE IF NOT EXISTS mcp_server_proposals (
    proposal_id     TEXT PRIMARY KEY,
    tenant_id       TEXT NOT NULL,
    agent_id        TEXT NOT NULL,
    scope_dimension TEXT,
    scope_value     TEXT,
    server_name     TEXT,
    server_url      TEXT,
    requested_tools TEXT NOT NULL DEFAULT '[]',
    source          TEXT NOT NULL DEFAULT 'observed', -- observed | operator
    status          TEXT NOT NULL DEFAULT 'pending',  -- pending | approved | denied
    proposer        TEXT,
    reviewed_by     TEXT,
    reason          TEXT,
    created_at      TEXT NOT NULL,
    reviewed_at     TEXT
);

CREATE INDEX IF NOT EXISTS idx_mcp_server_proposals_agent_status
    ON mcp_server_proposals(tenant_id, agent_id, status);
