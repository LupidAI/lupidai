-- WS-01 — Group primitive (master design §4.1, §5.6).
-- Groups are tenant-scoped, non-hierarchical (AWS IAM Group / Google Groups model).
-- A group cannot be a workspace member; grants flow through role_grants.

CREATE TABLE IF NOT EXISTS groups (
    group_id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    name                    TEXT NOT NULL,
    slug                    TEXT NOT NULL,
    description             TEXT,
    created_by_email        TEXT NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_groups_tenant_slug ON groups (tenant_id, slug);
CREATE INDEX IF NOT EXISTS idx_groups_tenant ON groups (tenant_id);

CREATE TABLE IF NOT EXISTS group_memberships (
    group_id                UUID NOT NULL REFERENCES groups(group_id) ON DELETE CASCADE,
    operator_email          TEXT NOT NULL,
    added_at                TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    added_by_email          TEXT NOT NULL,
    PRIMARY KEY (group_id, operator_email)
);

CREATE INDEX IF NOT EXISTS idx_group_memberships_operator
    ON group_memberships (operator_email);
