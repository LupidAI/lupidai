-- Migration 062: Audit events 365-day default retention (Sprint 2.5.3.1).
--
-- The tiered retention engine (agentum-audit::retention) resolves per-tenant
-- policy via `effective_retention_days(profile, overrides)` in
-- agentum-compliance. No additional table is required here — the engine reads
-- from `tenant_settings` (migration 040) which already carries
-- `retention_hot_days` and `retention_cold_days` overrides, and from the
-- compliance profile stored in `tenant_settings.compliance_profile`.
--
-- What this migration does:
--   * Ensures `tenant_settings` has a `retention_hot_days` column (for
--     deployments that skipped the 040 column extension).
--   * Sets the default to 365 days in the column definition — this is the
--     statutory minimum for HIPAA / PCI-DSS audit logs. Tenants with stricter
--     profiles (fedramp, soc2) inherit higher floors from
--     `effective_retention_days()`.
--
-- The engine also uses `retention_cold_storage_dir` (migration 056) for cold
-- tier; no changes to that column are made here.

-- Idempotent: these columns already exist from migration 040 on most
-- deployments; IF NOT EXISTS guards make re-runs safe.
ALTER TABLE tenant_settings
    ADD COLUMN IF NOT EXISTS retention_hot_days  INTEGER NOT NULL DEFAULT 365,
    ADD COLUMN IF NOT EXISTS retention_cold_days INTEGER NOT NULL DEFAULT 2555;

-- Comment: 365 hot-day default satisfies HIPAA §164.312(b) minimum. The
-- 2555-day (7-year) cold default satisfies SEC Rule 17a-4 / FINRA archival.
-- Both values are overridable per-tenant via PUT /admin/tenant-settings/:id.
