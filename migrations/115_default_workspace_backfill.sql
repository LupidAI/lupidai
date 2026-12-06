-- WS-04 — Default Workspace + Project backfill (master design §8.4, §15.3).
-- Test-data-grade backfill; Q14 confirmed DB is wipeable test data.
-- For every existing tenant:
--   1) Create a Default Workspace with cascade_tenant_admins = TRUE
--      (so the tenant's existing operators retain access — sovereignty model §6).
--   2) Grant the tenant's Owner operator(s) WorkspaceOwner on that workspace.
--   3) For every existing agent in the tenant, create a Project with that agent
--      attached. Project name = agent name; slug = lowercased agent name.
--   4) Wire agents.project_id to the new Project.

DO $$
DECLARE
    t_row RECORD;
    a_row RECORD;
    new_ws_id  UUID;
    new_proj_id UUID;
    owner_email TEXT;
BEGIN
    FOR t_row IN SELECT tenant_id, name FROM tenants LOOP
        -- Pick an Owner to seed as WorkspaceOwner (fall back to a system email).
        -- operators.role is CHECK-constrained to lowercase set
        -- ('viewer','operator','admin','owner','superadmin') per migration 021.
        SELECT email INTO owner_email
        FROM operators
        WHERE tenant_id = t_row.tenant_id
          AND role = 'owner'
          AND COALESCE(is_active, TRUE) = TRUE
        ORDER BY created_at ASC NULLS LAST
        LIMIT 1;

        IF owner_email IS NULL THEN
            owner_email := 'admin@lupid.local';
        END IF;

        -- 1) Default Workspace.
        INSERT INTO workspaces (
            tenant_id, name, slug, description, cascade_tenant_admins, created_by_email
        ) VALUES (
            t_row.tenant_id,
            t_row.name || ' Workspace',
            'default',
            'Auto-provisioned Default Workspace (WS-04 backfill).',
            TRUE,
            owner_email
        )
        ON CONFLICT DO NOTHING
        RETURNING workspace_id INTO new_ws_id;

        -- If a previous migration attempt already inserted the row, fetch it.
        IF new_ws_id IS NULL THEN
            SELECT workspace_id INTO new_ws_id
            FROM workspaces
            WHERE tenant_id = t_row.tenant_id AND slug = 'default'
              AND deleted_at IS NULL;
        END IF;

        -- 2) Grant the Owner operator WorkspaceOwner role.
        INSERT INTO role_grants (
            tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id,
            granted_by_email
        ) VALUES (
            t_row.tenant_id, 'operator', owner_email, 'WorkspaceOwner',
            'workspace', new_ws_id::text, 'system'
        )
        ON CONFLICT (tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id)
        DO NOTHING;

        -- 3+4) One Project per existing agent.
        FOR a_row IN
            SELECT agent_id, name FROM agents WHERE tenant_id = t_row.tenant_id
              AND COALESCE(project_id::text, '') = ''
        LOOP
            -- Slug always carries the agent_id prefix suffix to avoid
            -- collisions when two agents in the same workspace share a name.
            INSERT INTO projects (
                workspace_id, tenant_id, name, slug, archetype, agent_id,
                created_by_email
            ) VALUES (
                new_ws_id,
                t_row.tenant_id,
                a_row.name,
                lower(regexp_replace(a_row.name, '[^a-zA-Z0-9]+', '-', 'g'))
                    || '-' || substr(a_row.agent_id, 1, 8),
                'Custom',
                a_row.agent_id,
                'system'
            )
            RETURNING project_id INTO new_proj_id;

            UPDATE agents
            SET project_id = new_proj_id
            WHERE agent_id = a_row.agent_id;
        END LOOP;
    END LOOP;
END$$;
