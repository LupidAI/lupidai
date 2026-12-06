-- Per docs/superpowers/specs/2026-06-05-audit-and-alert-page-iteration.md §2.1:
-- shield-health composite signal needs self-reported program-attached flag and
-- last-shipped segment timestamp from the daemon heartbeat. Heartbeat timestamp
-- (last_heartbeat_at) already lives on `devices` (mig 034).
ALTER TABLE devices
    ADD COLUMN IF NOT EXISTS programs_attached BOOLEAN NULL;

ALTER TABLE devices
    ADD COLUMN IF NOT EXISTS last_self_reported_segment_at TIMESTAMPTZ NULL;
