-- WS-01 — Workspace primitive (master design §4.1).
-- A workspace is owned by a Lupid tenant and contains projects.
-- Sovereignty model (Q23): workspace creator becomes WorkspaceOwner;
-- tenant admins do NOT auto-cascade unless cascade_tenant_admins = TRUE.

CREATE TABLE IF NOT EXISTS workspaces (
    workspace_id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    name                    TEXT NOT NULL,
    slug                    TEXT NOT NULL,
    description             TEXT,
    cascade_tenant_admins   BOOLEAN NOT NULL DEFAULT FALSE,
    template_id             TEXT,
    created_by_email        TEXT NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at              TIMESTAMPTZ,
    delete_purge_after      TIMESTAMPTZ
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_workspaces_tenant_slug_active
    ON workspaces (tenant_id, slug) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_workspaces_tenant
    ON workspaces (tenant_id) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_workspaces_purge
    ON workspaces (delete_purge_after) WHERE deleted_at IS NOT NULL;
