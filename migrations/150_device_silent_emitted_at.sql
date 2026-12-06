-- Migration 142: device-state transition idempotency marker + sweep index.
--
-- EV-BE-DEVICE-STATE-SWEEP — adds the one-column gate the 5-minute device-
-- state sweep task uses to enforce "at most one DeviceSilent event per
-- device per state crossing". Without this column the sweep would emit
-- a duplicate `DeviceSilent` audit row every tick a device's
-- `last_heartbeat_at` remains older than 30 minutes (steady-state silent
-- devices would page on every cadence).
--
-- Column type:
--   `silent_emitted_at TEXT NULL` — every other timestamp column on
--   `devices` is stored as TEXT (mig 034 :8-16 — `enrolled_at TEXT NOT
--   NULL`, `updated_at TEXT NOT NULL`; mig 141 :41-42 — `policy_applied_at
--   TEXT`). Following the table's existing convention so the read-side
--   helpers in `routes/projects_devices_timeline.rs::parse_dt_str` can
--   decode the value unchanged.
--
-- Sweep-side semantics (documented for future maintainers, not enforced
-- by SQL — the application-level INSERT path is the contract):
--   * NULL  → device is in the `fresh` state (or has never crossed into
--             `silent`); the next sweep tick that sees
--             `last_heartbeat_at < now - 30m` emits one `DeviceSilent`
--             audit event AND sets this column to `now()`.
--   * <ts>  → a `DeviceSilent` event has already been emitted; sweep
--             skips this row until the device heartbeats again. The
--             heartbeat handler in `routes/launcher.rs` clears the
--             column back to NULL AND emits `DeviceRecovered`.
--
-- Index:
--   `idx_devices_last_heartbeat_at` — required by the sweep query so a
--   tenant with 50k devices does not full-scan `devices` every 5 min.
--   Partial-index over the whole column (not just non-NULL) because the
--   sweep's WHERE clause is `(last_heartbeat_at IS NULL OR
--   last_heartbeat_at::timestamptz < now - 30m)` — Postgres uses the
--   index for the inequality branch and the IS NULL branch separately,
--   and a partial index would skip the NULL case.

ALTER TABLE devices
    ADD COLUMN IF NOT EXISTS silent_emitted_at TEXT;

CREATE INDEX IF NOT EXISTS idx_devices_last_heartbeat_at
    ON devices (last_heartbeat_at);
