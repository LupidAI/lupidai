-- MCP-REDESIGN Phase 2a — per-tenant MCP authorization fence toggle.
-- Spec: .claude/plan/issues/MCP-REDESIGN-2026-06-17.md
--
-- When ON, an MCP tool call whose server is not registered+granted for the
-- agent is DENIED (fail-closed = "only authorized MCPs work"). When OFF, the
-- fence is inactive and MCP tool calls fall through to ordinary Cedar
-- evaluation (legacy posture).
--
-- DEFAULT OFF (NULL = app default = OFF) — opt-in. The mapping (wf_24e18335)
-- flagged that flipping the fence ON for tenants with zero grants would
-- deny ALL their MCP tools at once (the empty-grants short-circuit currently
-- means "fence inactive"). Defaulting OFF keeps existing tenants/agents
-- unaffected; an operator enables it per-tenant once grants are populated.
-- Product intent ("ON by default") is a later default-flip once grant
-- coverage is reliable. SMALLINT (not BOOLEAN) because BOOL is not decodable
-- through sqlx `AnyPool` — same gotcha that drove the `audit_pg_pool` sidecar.
-- Resolution: row absent OR column NULL OR 0 -> OFF; 1 -> ON.

ALTER TABLE tenant_settings
    ADD COLUMN IF NOT EXISTS mcp_fence_enabled SMALLINT NULL;

COMMENT ON COLUMN tenant_settings.mcp_fence_enabled IS
    'MCP-REDESIGN Phase 2a: per-tenant MCP fence. NULL/0 = OFF (legacy, MCP tool calls fall through to Cedar); 1 = ON (unregistered/ungranted MCP server -> deny). Shipped to the PDP in the EnforcementBundle as mcp_fence_enabled.';
