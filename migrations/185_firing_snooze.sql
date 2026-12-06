-- Adds snooze support to alert firings. Snoozed firings remain in DB but are
-- excluded from the active incidents list until snoozed_until is in the past.
-- Note: firing records live in the `alerts` table (the route prefix /firings
-- is a UI alias; the storage table has always been `alerts`).

ALTER TABLE alerts
    ADD COLUMN IF NOT EXISTS snoozed_until TIMESTAMPTZ NULL;

CREATE INDEX IF NOT EXISTS idx_alerts_snoozed_until ON alerts (snoozed_until)
    WHERE snoozed_until IS NOT NULL;
