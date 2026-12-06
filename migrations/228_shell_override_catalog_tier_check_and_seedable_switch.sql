-- Migration 228 (Task D fix round 1, 2026-10-07).
--
-- 1. `tenant_shell_catalog_overrides.catalog_tier` gets a CHECK constraint
--    (it snapshots the catalog's tier when the override is written, which can
--    be `unknown` for an uncatalogued command).
--
-- 2. `tenant_settings.allow_self_approve_low_risk_shell`: migration 227
--    declared `DEFAULT 0`, which back-filled every existing row with an
--    explicit 0 and made "never set" indistinguishable from "explicitly OFF".
--    The deploy-time bootstrap (AGENTUM_BOOTSTRAP_ALLOW_SELF_APPROVE_LOW_RISK_SHELL)
--    is SEED-ONLY: it may set the switch only while it is unset (NULL) and
--    must never override an explicit OFF. Drop the default (NULL = unset =
--    OFF at resolution time) and reset the back-filled zeros to NULL.
--    Migration 227 was never released ahead of this one, so every 0 present
--    here is the 227 back-fill, not an operator's explicit choice.

ALTER TABLE tenant_shell_catalog_overrides
    DROP CONSTRAINT IF EXISTS tenant_shell_catalog_overrides_catalog_tier_check;
ALTER TABLE tenant_shell_catalog_overrides
    ADD CONSTRAINT tenant_shell_catalog_overrides_catalog_tier_check
    CHECK (catalog_tier IN ('low', 'medium', 'high', 'unknown'));

ALTER TABLE tenant_settings
    ALTER COLUMN allow_self_approve_low_risk_shell DROP DEFAULT;
UPDATE tenant_settings
   SET allow_self_approve_low_risk_shell = NULL
 WHERE allow_self_approve_low_risk_shell = 0;

COMMENT ON COLUMN tenant_settings.allow_self_approve_low_risk_shell IS
    'Task D: NULL = unset (OFF; the deploy bootstrap may seed it); 0 = explicitly OFF; 1 = ON — Owner/TenantSuperAdmin may self-approve a Cedar revision whose server-recomputed diff is solely added agent-pinned permits of effective-Low shell sub-actions, or a Medium→Low catalog override.';
