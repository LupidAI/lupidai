-- WS-02 — Add-on state tables (master design §4.1, §7).
-- Three siblings: tenant / workspace / project. Each row is OPTIONAL — absence
-- means "inherit from the next scope up." Catalog defaults fill in when all
-- three are missing. Effective resolution: project ∪ workspace ∪ tenant ∪ catalog.

CREATE TABLE IF NOT EXISTS tenant_addon_state (
    tenant_id               TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    addon_id                TEXT NOT NULL,
    addon_version           INTEGER NOT NULL DEFAULT 1,
    enabled                 BOOLEAN NOT NULL DEFAULT FALSE,
    config                  JSONB NOT NULL DEFAULT '{}'::jsonb,
    enabled_at              TIMESTAMPTZ,
    enabled_by_email        TEXT,
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, addon_id)
);

CREATE TABLE IF NOT EXISTS workspace_addon_state (
    workspace_id            UUID NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
    addon_id                TEXT NOT NULL,
    addon_version           INTEGER NOT NULL DEFAULT 1,
    -- NULL `enabled` means "inherit from tenant"; explicit TRUE/FALSE overrides.
    enabled                 BOOLEAN,
    config                  JSONB NOT NULL DEFAULT '{}'::jsonb,
    enabled_at              TIMESTAMPTZ,
    enabled_by_email        TEXT,
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (workspace_id, addon_id)
);

CREATE TABLE IF NOT EXISTS project_addon_state (
    project_id              UUID NOT NULL REFERENCES projects(project_id) ON DELETE CASCADE,
    addon_id                TEXT NOT NULL,
    addon_version           INTEGER NOT NULL DEFAULT 1,
    -- NULL `enabled` means "inherit from workspace"; explicit TRUE/FALSE overrides.
    enabled                 BOOLEAN,
    config                  JSONB NOT NULL DEFAULT '{}'::jsonb,
    enabled_at              TIMESTAMPTZ,
    enabled_by_email        TEXT,
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (project_id, addon_id)
);

-- Query indexes for the effective resolver (master design §7.3) and the
-- per-addon "show me everywhere this is enabled" admin query.
CREATE INDEX IF NOT EXISTS idx_tenant_addon_state_addon    ON tenant_addon_state    (addon_id) WHERE enabled = TRUE;
CREATE INDEX IF NOT EXISTS idx_workspace_addon_state_addon ON workspace_addon_state (addon_id) WHERE enabled IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_project_addon_state_addon   ON project_addon_state   (addon_id) WHERE enabled IS NOT NULL;
