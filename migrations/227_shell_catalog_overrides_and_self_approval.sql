-- Migration 227 (Task D, endpoint observe/allow policy UX, 2026-10-07).
--
-- 1. `tenant_settings.allow_self_approve_low_risk_shell` — single-operator
--    self-approval switch. When ON, an Owner/TenantSuperAdmin may approve
--    their OWN Cedar revision ONLY IF the server-recomputed diff (live vs
--    proposed) consists solely of ADDED plain `permit` statements whose
--    actions are all effective-Low shell sub-actions
--    (`tool:<shell>:<bin>[:<verb>]`). Everything else keeps the normal
--    two-person flow. SMALLINT (AnyPool-safe, same as require_two_person):
--    NULL / 0 = OFF (default), 1 = ON. Enabled for the Yellow on-prem chart
--    via the AGENTUM_BOOTSTRAP_ALLOW_SELF_APPROVE_LOW_RISK_SHELL env var
--    (Helm `governance.allowSelfApproveLowRiskShell`).
--
-- 2. `tenant_shell_catalog_overrides` — per-tenant approval-tier overrides of
--    the versioned in-code shell command catalog
--    (`agentum_llm_filter::shell_catalog`). An override changes ONLY the
--    approval tier of a shell sub-action; it never changes parser safety
--    rules, and catalog HARD-FLOOR entries can never be overridden (the API
--    rejects them with 422). Raising risk is written immediately; lowering
--    risk / classifying an uncatalogued command goes through the revision
--    approval flow (diff class `shell_catalog_override`).
--
--    `action` is the full concrete sub-action id (`tool:bash:journalctl`,
--    `tool:bash:kubectl:get`). `tier` is the overriding tier; `catalog_tier`
--    + `catalog_version` snapshot what the catalog said when written (the
--    "customized" marker). `revision_id` is set when the override landed via
--    an approved revision (lower / classify), NULL for an immediate raise.

ALTER TABLE tenant_settings
    ADD COLUMN IF NOT EXISTS allow_self_approve_low_risk_shell SMALLINT NULL DEFAULT 0;

COMMENT ON COLUMN tenant_settings.allow_self_approve_low_risk_shell IS
    'Task D 2026-10-07: NULL/0 = OFF (default); 1 = ON — Owner/TenantSuperAdmin may self-approve a Cedar revision whose server-recomputed diff is solely added permits of effective-Low shell sub-actions.';

CREATE TABLE IF NOT EXISTS tenant_shell_catalog_overrides (
    tenant_id       TEXT        NOT NULL,
    action          TEXT        NOT NULL,
    tier            TEXT        NOT NULL CHECK (tier IN ('low', 'medium', 'high')),
    catalog_tier    TEXT        NOT NULL,
    catalog_version TEXT        NOT NULL,
    reason          TEXT,
    created_by      TEXT        NOT NULL,
    revision_id     UUID,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, action)
);
