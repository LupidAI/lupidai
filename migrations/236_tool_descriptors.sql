-- R23 §4.4 / §6.3 — tool descriptors and the per-tenant policy validation mode.
--
-- tool_descriptors: operator-written and MCP-imported descriptors of what a
-- tool's arguments mean (which one is a shell command, a path, a URL, a
-- secret, …). `body` is the JSON wire format of
-- `agentum_policy_model::descriptor::ToolDescriptor`; the other columns are
-- denormalised from it for lookups and the uniqueness of one descriptor per
-- (scope, tool). Built-in descriptors are compiled into the binaries and are
-- never stored here. Precedence at read time: agent > project > tenant >
-- builtin. `roles_confirmed` / `enabled` are 0/1 INTEGERs like the sibling
-- device-governance tables (portable across Postgres and SQLite through
-- sqlx::Any). Timestamps are TEXT like `device_tool_policies` (mig 034).
--
-- tenant_settings.policy_validation_mode: `off` | `warn` | `enforce`; NULL =
-- `warn` (every tenant that exists when this migration runs keeps `warn`).
-- Overridable for a single-tenant install with AGENTUM_POLICY_VALIDATION_MODE.
--
-- Forward-only; no down.
CREATE TABLE IF NOT EXISTS tool_descriptors (
    descriptor_id   TEXT PRIMARY KEY,
    tenant_id       TEXT NOT NULL,
    scope_kind      TEXT NOT NULL DEFAULT 'tenant',
    scope_id        TEXT NOT NULL DEFAULT '',
    match_name      TEXT,
    mcp_server      TEXT,
    mcp_tool        TEXT,
    kind            TEXT NOT NULL,
    body            TEXT NOT NULL,
    source          TEXT NOT NULL,
    roles_confirmed INTEGER NOT NULL DEFAULT 0,
    enabled         INTEGER NOT NULL DEFAULT 1,
    created_by      TEXT NOT NULL DEFAULT '',
    created_at      TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
    updated_at      TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
    CHECK (scope_kind IN ('tenant', 'project', 'agent'))
);

CREATE UNIQUE INDEX IF NOT EXISTS tool_descriptors_match
    ON tool_descriptors (tenant_id, scope_kind, scope_id,
                         COALESCE(match_name, ''), COALESCE(mcp_server, ''), COALESCE(mcp_tool, ''));

CREATE INDEX IF NOT EXISTS idx_tool_descriptors_tenant
    ON tool_descriptors (tenant_id, scope_kind, scope_id);

ALTER TABLE tenant_settings
    ADD COLUMN IF NOT EXISTS policy_validation_mode TEXT
        CHECK (policy_validation_mode IS NULL OR policy_validation_mode IN ('off', 'warn', 'enforce'));
