-- US-7a (R5) — scope-generic MCP sub-control access table (FOUNDATION, inert).
--
-- The SAME table serves the customer / tier / individual-user grains of the
-- 4-level control hierarchy (global → customer → tier → user): `scope_dimension`
-- is GENERIC — one of {`customer_id`, `user_tier`, the schema `identity_key`
-- dimension}. `scope_value` is the resolved value for that dimension (e.g. a
-- `customer_id` string, a tier name, or a canonical user id).
--
-- Behavior-neutral at this slice: central projects these rows into the
-- EnforcementBundle (US-7a §2) but the maps are INERT — US-7b adds the
-- additive-narrowing / strict-fence enforcement. The existing agent-grant MCP
-- fence (`mcp_server_access`) is UNCHANGED.
--
-- AnyPool-safe: TEXT ids, JSON-in-TEXT (`allowed_tools`, no arrays). `source`
-- tags provenance (`operator` | `observed` | `user_self_select`). The UNIQUE
-- constraint carries `tenant_id` per the cross-tenant-uniqueness invariant.

CREATE TABLE IF NOT EXISTS mcp_scope_access (
    access_id       TEXT PRIMARY KEY,
    tenant_id       TEXT NOT NULL,
    server_id       TEXT NOT NULL REFERENCES mcp_servers(server_id) ON DELETE CASCADE,
    agent_id        TEXT NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
    scope_dimension TEXT NOT NULL,
    scope_value     TEXT NOT NULL,
    allowed_tools   TEXT NOT NULL DEFAULT '["*"]',
    source          TEXT NOT NULL DEFAULT 'operator', -- operator | observed | user_self_select
    created_at      TEXT NOT NULL,

    UNIQUE(tenant_id, agent_id, scope_dimension, scope_value, server_id)
);

CREATE INDEX IF NOT EXISTS idx_mcp_scope_access_agent
    ON mcp_scope_access(tenant_id, agent_id);
