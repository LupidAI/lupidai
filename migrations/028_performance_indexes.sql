-- Migration 028: Add missing performance indexes identified in QA review
--
-- These indexes cover common filter patterns that would otherwise trigger full
-- table scans.  Each is created with IF NOT EXISTS so the migration is idempotent.
--
-- operators(tenant_id, role, is_active)
--   Covers: list_operators WHERE tenant_id = $1 AND role != 'superadmin' AND is_active = 1
--   Without this, every call to list_operators does a seq-scan of the full operators table.
--
-- mcp_sessions(tenant_id, status)
--   Covers: list_tenant_sessions WHERE tenant_id = $1 (and status = 'active' filter)
--   Also covers: superadmin overview COUNT WHERE tenant_id = $1 AND status = 'active'

CREATE INDEX IF NOT EXISTS idx_operators_tenant_role_active
    ON operators (tenant_id, role, is_active);

CREATE INDEX IF NOT EXISTS idx_mcp_sessions_tenant_status
    ON mcp_sessions (tenant_id, status);
