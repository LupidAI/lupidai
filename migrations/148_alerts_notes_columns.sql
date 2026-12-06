-- migrations/140_alerts_notes_columns.sql
-- EV-BE-FIRING-NOTES (A.3): postmortem notes on alerts.
--
-- Per spec §11.4 notes live as columns on `alerts` (not a separate table)
-- so the firing-detail read path (A.2) can surface `notes_md` from the
-- same row with no extra SELECT. Body cap is enforced at the API layer
-- (16 KiB); the column itself is a plain TEXT.
--
-- All three columns are nullable so pre-existing rows roll forward
-- cleanly — an alert with no notes simply has `notes_md IS NULL`.
-- `notes_updated_at` / `notes_updated_by` are stamped by the PUT handler
-- on every write (including clearing to empty string).

ALTER TABLE alerts
    ADD COLUMN IF NOT EXISTS notes_md         TEXT        NULL,
    ADD COLUMN IF NOT EXISTS notes_updated_at TIMESTAMPTZ NULL,
    ADD COLUMN IF NOT EXISTS notes_updated_by TEXT        NULL;
