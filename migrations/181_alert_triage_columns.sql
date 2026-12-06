-- Triage state for the alerts page (spec §6, plan Task E.1).
-- Extends the existing alerts table with explicit resolved actor/time
-- columns (the `Resolved` status alone doesn't carry these) and a
-- `suppressed_until` deadline that the alert engine consults before
-- creating a new firing.

ALTER TABLE alerts ADD COLUMN IF NOT EXISTS resolved_at  TIMESTAMPTZ;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS resolved_by  TEXT;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS suppressed_until TIMESTAMPTZ;

-- Index so the alert-engine "is this rule suppressed?" lookup is cheap.
CREATE INDEX IF NOT EXISTS idx_alerts_suppressed_active
    ON alerts (tenant_id, alert_type, suppressed_until)
    WHERE suppressed_until IS NOT NULL;
