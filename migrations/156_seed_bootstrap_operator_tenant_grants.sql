-- Migration 156 — seed tenant-scope RBAC grants for system-bootstrap operators.
--
-- Bug (fresh-install lockout): operators are seeded by migrations 021/023
-- (admin/operator/viewer/superadmin @agentum.local) but NO matching
-- `role_grants` row was ever created. The console RBAC plane
-- (`crates/agentum-api/src/middleware/scope_access.rs::require_action`)
-- resolves an operator's allowed actions PURELY from `role_grants`
-- (`grantee_kind='operator' AND grantee_id=<email>`); the operator's legacy
-- `operators.role` and the signed HMAC role grant nothing on their own. So on
-- a fresh install every operator — including admin@agentum.local — was denied
-- every action ("permission denied" on /workspaces/new and everywhere else).
--
-- Migration 122 only repaired the DEFAULT WORKSPACE owner grant (workspace
-- scope) for the single highest-role operator, never a tenant-scope grant, so
-- `TenantWorkspaceCreate` and all other tenant-plane actions stayed denied for
-- everyone.
--
-- Fix: grant each system-seeded operator one tenant-scope role matching its
-- legacy role. Only operators created by the bootstrap (`created_by='system'`)
-- are touched — console-created operators receive grants through the console
-- RBAC flow, not here. Idempotent via NOT EXISTS, so re-runs and existing
-- installs that already have a tenant grant are no-ops.

INSERT INTO role_grants
    (tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id, granted_by_email)
SELECT
    o.tenant_id,
    'operator'::grantee_kind_t,
    o.email,
    CASE o.role
        WHEN 'superadmin' THEN 'TenantSuperAdmin'
        WHEN 'admin'      THEN 'TenantOwner'
        WHEN 'operator'   THEN 'TenantOperator'
        WHEN 'viewer'     THEN 'TenantViewer'
    END,
    'tenant'::scope_kind_t,
    o.tenant_id,
    'system'
FROM operators o
WHERE o.created_by = 'system'
  AND o.role IN ('superadmin', 'admin', 'operator', 'viewer')
  AND COALESCE(o.is_active, TRUE) = TRUE
  AND NOT EXISTS (
      SELECT 1
      FROM role_grants rg
      WHERE rg.tenant_id    = o.tenant_id
        AND rg.grantee_kind = 'operator'::grantee_kind_t
        AND rg.grantee_id   = o.email
        AND rg.scope_kind   = 'tenant'::scope_kind_t
        AND rg.scope_id     = o.tenant_id
  );
