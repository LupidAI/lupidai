-- Migration 073: expires_at index for audit_capture_triggers (Sprint 2.8.3.1).
--
-- The background expiry sweeper (runs every minute) marks triggers as released
-- when expires_at <= now(). Without this index the sweep is a full table scan.
--
-- The partial index covers only unreleased rows (released_at IS NULL) so it
-- stays small as the trigger history grows — expired rows dropped from the
-- index automatically once released_at is set.
--
-- Query served by this index:
--   UPDATE audit_capture_triggers
--   SET released_at = now(), active = false
--   WHERE released_at IS NULL AND expires_at <= now();

CREATE INDEX IF NOT EXISTS idx_audit_capture_triggers_expires
    ON audit_capture_triggers (expires_at)
    WHERE released_at IS NULL;
