-- WS-01 — Project primitive (master design §4.1).
-- A project belongs to exactly one workspace and holds exactly one agent (1:1).
-- agent_id is nullable until onboarding (per master design §8.2).

CREATE TABLE IF NOT EXISTS projects (
    project_id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id            UUID NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
    tenant_id               TEXT NOT NULL,
    name                    TEXT NOT NULL,
    slug                    TEXT NOT NULL,
    archetype               TEXT NOT NULL,
    agent_id                TEXT,
    created_by_email        TEXT NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at              TIMESTAMPTZ,
    delete_purge_after      TIMESTAMPTZ
);

-- 1:1 agent⇄project (enforced by unique index, not FK because the FK is added in WS-03).
CREATE UNIQUE INDEX IF NOT EXISTS uq_projects_agent
    ON projects (agent_id) WHERE agent_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uq_projects_workspace_slug_active
    ON projects (workspace_id, slug) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_projects_workspace
    ON projects (workspace_id) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_projects_tenant
    ON projects (tenant_id) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_projects_purge
    ON projects (delete_purge_after) WHERE deleted_at IS NOT NULL;
