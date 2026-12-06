-- Migration 044: Per-tenant proposal-required flag (Sprint 2.1, Task 2.1.3).
--
-- Extends the `tenant_settings` overlay (migration 040) with a second
-- three-state toggle that, when enabled, forces all policy writes for a
-- tenant through the proposal/approval workflow added in Sprint 2.1.
--
-- Resolution order at the policy-write endpoints:
--   1. tenant_settings.require_policy_proposal = TRUE  -> direct write returns 423.
--   2. tenant_settings.require_policy_proposal = FALSE -> direct write allowed.
--   3. row absent OR column NULL                       -> direct write allowed
--      (there is no deployment-wide default for this flag — opt-in per tenant).
--
-- The SMALLINT encoding (0/1/NULL) mirrors `allow_scoped_admin` for the same
-- reason: sqlx::Any does not have a reliable Option<bool> codec across
-- PostgreSQL, so the route layer maps 0/1 ↔ false/true at the boundary.
ALTER TABLE tenant_settings
    ADD COLUMN IF NOT EXISTS require_policy_proposal SMALLINT
        CHECK (require_policy_proposal IN (0, 1));
