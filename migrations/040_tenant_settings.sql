-- Migration 040: Per-tenant settings overlay (Sprint 1.2, Task 1.2.5).
--
-- Holds tenant-level toggles that override the deployment-wide defaults set
-- in agentum.yaml.  Today the only field is `allow_scoped_admin`, which gates
-- the ability for SuperAdmins/Admins to mint API keys with `agent_scope` set.
--
-- Resolution order at the mint endpoint:
--   1. tenant_settings.allow_scoped_admin = TRUE  -> allow
--   2. tenant_settings.allow_scoped_admin = FALSE -> deny (403)
--   3. row absent OR column NULL                  -> inherit
--      AgentumConfig.scoped_admin_keys_enabled (deployment default).
--
-- The split lets a multi-tenant SaaS deployment ship with `false` and let
-- individual tenants opt-in, while on-prem deployments default to `true`
-- and let security-conscious operators turn it off per tenant.

-- `allow_scoped_admin` uses SMALLINT (0/1/NULL) rather than BOOLEAN because
-- the API binds nullable values through sqlx::Any, which does not have a
-- reliable Option<bool> codec across PostgreSQL.  SMALLINT keeps the same
-- three-state semantics (NULL = inherit) without requiring driver-specific
-- workarounds; the route layer maps 0/1 ↔ false/true at the boundary.
CREATE TABLE IF NOT EXISTS tenant_settings (
    tenant_id           TEXT        PRIMARY KEY REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    allow_scoped_admin  SMALLINT    CHECK (allow_scoped_admin IN (0, 1)),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
