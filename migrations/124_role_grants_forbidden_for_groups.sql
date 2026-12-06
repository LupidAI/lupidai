-- Defense in depth for master design §5.6: TenantSuperAdmin and
-- TenantAuditor must not be granted to group grantees. Application
-- layer already enforces this at routes/groups.rs:1435 (returns 422
-- forbidden_role_for_group); this CHECK closes the raw-SQL bypass
-- path. Compliance audit requires a named human grantee for both.

-- Pre-flight: refuse to migrate if a violating row already exists.
-- Such a row would only appear via a deliberate raw-SQL bypass and
-- is an audit-relevant security event — do NOT auto-delete; abort
-- and surface to the operator for incident review.
DO $$
DECLARE
    violation_count INTEGER;
BEGIN
    SELECT COUNT(*) INTO violation_count
    FROM role_grants
    WHERE grantee_kind = 'group'
      AND role IN ('TenantSuperAdmin', 'TenantAuditor');
    IF violation_count > 0 THEN
        RAISE EXCEPTION
            'migration 124 aborted: % role_grants row(s) violate §5.6 (group grantee with TenantSuperAdmin/TenantAuditor). This indicates a raw-SQL bypass of routes/groups.rs:1435. Review these rows before re-running.', violation_count;
    END IF;
END $$;

ALTER TABLE role_grants
    ADD CONSTRAINT role_grants_no_forbidden_group_roles
    CHECK (
        NOT (grantee_kind = 'group'
             AND role IN ('TenantSuperAdmin', 'TenantAuditor'))
    );
