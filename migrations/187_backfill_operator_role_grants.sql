-- Migration 187 — backfill tenant-scope RBAC grants for console-created
-- operators (B4 Gaps 1+2).
--
-- Bug (console-operator lockout): `POST /tenant/operators` (create_operator)
-- inserted an `operators` row but NEVER wrote a matching `role_grants` row.
-- The console RBAC plane
-- (`crates/agentum-api/src/middleware/scope_access.rs::effective_actions`)
-- resolves an operator's allowed actions PURELY from `role_grants`
-- (`grantee_kind='operator' AND grantee_id=<email>`); `operators.role` is a
-- denormalized cache that grants nothing on its own. So every operator created
-- via the console authenticated but was denied every scoped `require_action`.
--
-- Migration 156 fixed this for system-bootstrap operators only
-- (`created_by = 'system'`). This migration covers the rest: every active,
-- non-pending operator that still has no tenant-scope grant — regardless of
-- `created_by`. Pending operators (`pending_approval = true`, the SDK
-- auto-provision flow) are intentionally EXCLUDED: they must not hold a live
-- grant until an Admin approves them.
--
-- The role mapping mirrors migration 156 + `operators.rs::tenant_grant_role`:
--   superadmin -> TenantSuperAdmin
--   owner/admin -> TenantOwner
--   operator    -> TenantOperator
--   viewer      -> TenantViewer
--
-- Idempotent via NOT EXISTS, so re-runs and installs that already have grants
-- (including those covered by migration 156) are no-ops. Postgres only — no
-- ClickHouse syntax (the audit store evolves via
-- `ClickHouseAuditStore::ensure_schema()`, never here).

INSERT INTO role_grants
    (tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id, granted_by_email)
SELECT
    o.tenant_id,
    'operator'::grantee_kind_t,
    o.email,
    CASE o.role
        WHEN 'superadmin' THEN 'TenantSuperAdmin'
        WHEN 'owner'      THEN 'TenantOwner'
        WHEN 'admin'      THEN 'TenantOwner'
        WHEN 'operator'   THEN 'TenantOperator'
        WHEN 'viewer'     THEN 'TenantViewer'
    END,
    'tenant'::scope_kind_t,
    o.tenant_id,
    'system-backfill-187'
FROM operators o
WHERE o.role IN ('superadmin', 'owner', 'admin', 'operator', 'viewer')
  AND COALESCE(o.is_active, TRUE) = TRUE
  AND COALESCE(o.pending_approval, FALSE) = FALSE
  AND NOT EXISTS (
      SELECT 1
      FROM role_grants rg
      WHERE rg.tenant_id    = o.tenant_id
        AND rg.grantee_kind = 'operator'::grantee_kind_t
        AND rg.grantee_id   = o.email
        AND rg.scope_kind   = 'tenant'::scope_kind_t
        AND rg.scope_id     = o.tenant_id
  );
