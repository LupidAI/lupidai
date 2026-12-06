-- WS-04 follow-up (migration 122) — repair synthetic admin@lupid.local owner grants.
-- Numbered 122 (not 116) because master design §17 reserves 116 for WS-13's
-- alerts_workspace_project retrofit.
--
-- Migration 115's fallback fires when no operator has role='owner' in the
-- tenant (true for the v1 seed where roles are admin/operator/superadmin/viewer
-- only). The fallback sets workspaces.created_by_email = 'admin@lupid.local'
-- and inserts a WorkspaceOwner role_grant whose grantee_id is that synthetic
-- email — leaving the workspace effectively unowned by any real operator.
--
-- This migration walks every workspace whose creator is the synthetic email
-- and rewrites it to the best real operator using the fallback chain:
--   owner > superadmin > admin > operator
-- (viewer is excluded — never auto-promote a read-only role to WorkspaceOwner).
--
-- Idempotent: ON CONFLICT DO NOTHING on the new grant; the synthetic DELETE
-- is conditional on the created_by_email rewrite, so a second run finds
-- nothing to repair.

DO $$
DECLARE
    w_row RECORD;
    real_owner_email TEXT;
BEGIN
    FOR w_row IN
        SELECT workspace_id, tenant_id, created_by_email
        FROM workspaces
        WHERE deleted_at IS NULL
          AND created_by_email = 'admin@lupid.local'
    LOOP
        SELECT email INTO real_owner_email
        FROM operators
        WHERE tenant_id = w_row.tenant_id
          AND role IN ('owner', 'superadmin', 'admin', 'operator')
          AND COALESCE(is_active, TRUE) = TRUE
        ORDER BY
            CASE role
                WHEN 'owner'      THEN 1
                WHEN 'superadmin' THEN 2
                WHEN 'admin'      THEN 3
                WHEN 'operator'   THEN 4
            END,
            created_at ASC NULLS LAST
        LIMIT 1;

        IF real_owner_email IS NOT NULL THEN
            -- Rewrite the workspace creator to the real operator.
            UPDATE workspaces
            SET created_by_email = real_owner_email,
                updated_at       = NOW()
            WHERE workspace_id = w_row.workspace_id;

            -- Grant the real operator WorkspaceOwner (idempotent on
            -- uq_role_grants_unique from migration 110).
            INSERT INTO role_grants (
                tenant_id, grantee_kind, grantee_id, role,
                scope_kind, scope_id, granted_by_email
            ) VALUES (
                w_row.tenant_id, 'operator', real_owner_email, 'WorkspaceOwner',
                'workspace', w_row.workspace_id::text, 'system'
            )
            ON CONFLICT (tenant_id, grantee_kind, grantee_id, role,
                         scope_kind, scope_id)
            DO NOTHING;

            -- Remove the synthetic grant for this workspace, now that a real
            -- WorkspaceOwner grant exists.
            DELETE FROM role_grants
            WHERE scope_kind = 'workspace'
              AND scope_id   = w_row.workspace_id::text
              AND role       = 'WorkspaceOwner'
              AND grantee_id = 'admin@lupid.local';
        END IF;
        -- If real_owner_email IS NULL (tenant has zero operators at all), the
        -- synthetic grant stays. The PR description notes this remaining gap.
    END LOOP;
END$$;
