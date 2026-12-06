-- WS-01 — Unified role-grant table (master design §5).
-- A single grant row covers both operators and groups; UNION resolution per §5.5.

CREATE TYPE grantee_kind_t AS ENUM ('operator', 'group');
CREATE TYPE scope_kind_t   AS ENUM ('tenant', 'workspace', 'project');

CREATE TABLE IF NOT EXISTS role_grants (
    grant_id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               TEXT NOT NULL,
    grantee_kind            grantee_kind_t NOT NULL,
    grantee_id              TEXT NOT NULL,
    role                    TEXT NOT NULL,
    scope_kind              scope_kind_t NOT NULL,
    scope_id                TEXT NOT NULL,
    granted_by_email        TEXT NOT NULL,
    granted_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at              TIMESTAMPTZ
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_role_grants_unique
    ON role_grants (tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id);
CREATE INDEX IF NOT EXISTS idx_role_grants_grantee
    ON role_grants (tenant_id, grantee_kind, grantee_id);
CREATE INDEX IF NOT EXISTS idx_role_grants_scope
    ON role_grants (scope_kind, scope_id);
CREATE INDEX IF NOT EXISTS idx_role_grants_expiry
    ON role_grants (expires_at) WHERE expires_at IS NOT NULL;
