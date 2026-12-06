-- Migration 229 (Task H2, endpoint observe/allow policy UX, 2026-10-08).
--
-- `tenant_settings.allow_self_approve_low_risk_shell_source` records WHO last
-- wrote `allow_self_approve_low_risk_shell` so the console can show whether
-- the switch was seeded at install time by deployment config or changed by an
-- operator:
--
--   'deployment_seed' — written by the seed-only boot hook
--                       (AGENTUM_BOOTSTRAP_ALLOW_SELF_APPROVE_LOW_RISK_SHELL,
--                       `governance_bootstrap::seed_switch`)
--   'operator'        — written through the tenant-settings API (direct on an
--                       agentless tenant, or an approved two-person revision)
--   NULL              — unknown / never written (the API reports `default`
--                       when the switch itself is NULL)
--
-- Display-only provenance: it never influences enforcement or the
-- self-approval gate. Forward-only; no back-fill (rows written before this
-- migration keep NULL; the boot hook adopts a pre-229 seeded value — see
-- `governance_bootstrap::seed_switch`).

ALTER TABLE tenant_settings
    ADD COLUMN IF NOT EXISTS allow_self_approve_low_risk_shell_source TEXT NULL;

ALTER TABLE tenant_settings
    DROP CONSTRAINT IF EXISTS tenant_settings_self_approve_source_check;
ALTER TABLE tenant_settings
    ADD CONSTRAINT tenant_settings_self_approve_source_check
    CHECK (allow_self_approve_low_risk_shell_source IS NULL
           OR allow_self_approve_low_risk_shell_source IN ('deployment_seed', 'operator'));

COMMENT ON COLUMN tenant_settings.allow_self_approve_low_risk_shell_source IS
    'Task H2: provenance of allow_self_approve_low_risk_shell — deployment_seed (boot seed) | operator (tenant-settings API) | NULL (unknown/never written). Display-only.';
