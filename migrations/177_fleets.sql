-- migrations/144_fleets.sql
CREATE TABLE fleets (
    id          UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   TEXT         NOT NULL,
    project_id  UUID         NOT NULL REFERENCES projects(project_id) ON DELETE CASCADE,
    name        VARCHAR(128) NOT NULL,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    UNIQUE (project_id, name)
);
CREATE INDEX idx_fleets_tenant_project ON fleets (tenant_id, project_id);

ALTER TABLE devices ADD COLUMN fleet_id UUID NULL REFERENCES fleets(id) ON DELETE SET NULL;
CREATE INDEX idx_devices_tenant_fleet ON devices (tenant_id, fleet_id) WHERE fleet_id IS NOT NULL;
