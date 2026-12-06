-- migrations/139_alert_rules_is_system.sql
-- EV-BE-SYNTHETIC-RULES (audit + alert + endpoint observability plan §2 A.1)
--
-- `is_system = TRUE` tags a tenant-default alert rule seeded at tenant-create
-- time by `agentum_lifecycle::system_rules::seed_system_alert_rules`. The
-- operator can flip `enabled` off but the DELETE handler refuses to remove
-- the row (`crates/agentum-api/src/routes/alert_rules.rs::delete_rule`
-- returns 422 when `is_system = TRUE`).
--
-- Idempotent (mig 121/138 precedent). Postgres / SQLite-compatible BOOL.
ALTER TABLE alert_rules
    ADD COLUMN IF NOT EXISTS is_system BOOLEAN NOT NULL DEFAULT FALSE;

-- Partial index: only system rows are scanned for the per-tenant seed lookup;
-- the vast majority of alert_rules rows are operator-authored (is_system = FALSE)
-- and would be wasted index pages otherwise. Matches the precedent set by
-- mig 133 / 138 for sparse columns.
CREATE INDEX IF NOT EXISTS ix_alert_rules_tenant_system
    ON alert_rules (tenant_id) WHERE is_system = TRUE;
