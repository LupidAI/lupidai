-- MCP-REDESIGN Phase 2b — flip the MCP fence to ON by default for NEW tenants.
-- Spec: .claude/plan/issues/MCP-REDESIGN-2026-06-17.md
--
-- Phase 2a (migration 192) added `mcp_fence_enabled SMALLINT NULL` defaulting
-- OFF/opt-in so flipping it on couldn't deny-all the MCP tools of existing
-- tenants that have zero grants. The fence + canonical vocabulary are now
-- proven live, so the SECURE product default ("only authorized MCPs work")
-- is ON. This sets the column DEFAULT to 1 so freshly-created tenant_settings
-- rows are fenced from the start (fail-closed: an MCP tool call whose server
-- isn't registered+granted is denied).
--
-- IMPORTANT: this changes the DEFAULT for NEW rows only. EXISTING rows keep
-- their stored value (NULL = OFF), so already-onboarded tenants are NOT
-- silently flipped — they opt in explicitly via PUT /admin/tenant-settings
-- (mcp_fence_enabled=true) once their grants are populated. No data backfill
-- here (that would be the breaking deny-all the 192 comment warned about).

ALTER TABLE tenant_settings
    ALTER COLUMN mcp_fence_enabled SET DEFAULT 1;
