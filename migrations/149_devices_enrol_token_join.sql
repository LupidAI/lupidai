-- Migration 141: devices↔api_keys FK + policy_applied_at column.
--
-- EV-BE-DEVICE-ENROL-TOKEN-JOIN — deferred follow-up from A.6 (EV-BE-DEVICE-
-- TIMELINE, commit cd05e183) and A.7 (EV-FE-DEVICES-SECTIONED, commit
-- 466eb5db). The A.6 device-detail/timeline endpoint and the A.7 frontend
-- device list could not show which `launcher_enrol` token a device was
-- minted from because:
--   1. `devices` had no `enrol_token_id` column.
--   2. `devices.policy_applied_at` did not exist (A.6 fell back to
--      `devices.updated_at` as a proxy — see the comment at
--      `crates/agentum-api/src/routes/workspace_posture.rs:99-107`).
--   3. There was no FK from `devices` to the launcher-enrol token row in
--      `api_keys` (mig 136 puts enrol tokens in `api_keys` discriminated
--      by `purpose='launcher_enrol'`).
--
-- Types:
--   * `enrol_token_id TEXT NULL` — `api_keys.id` is `TEXT` (mig 033 :19),
--     storing the UUID rendered as a string. The FK requires matching
--     types; using TEXT here keeps the constraint enforceable. New rows
--     will carry a UUID-shaped string; pre-mig-141 rows stay NULL.
--   * `policy_applied_at TEXT NULL` — the existing `devices` table renders
--     every timestamp column as TEXT (mig 034 :8-16: `enrolled_at TEXT
--     NOT NULL`, `updated_at TEXT NOT NULL`). Following the table's own
--     convention so the read-side helpers in
--     `projects_devices_timeline.rs::parse_dt_str` can decode the value
--     unchanged.
--
-- Back-compat:
--   * Both columns nullable, no default. Existing rows read as `NULL`.
--   * `ON DELETE SET NULL` on the FK so revoking / deleting a token does
--     not cascade-delete the devices it minted (the device still exists
--     and continues to heartbeat; the enrol-token attribution is just
--     lost). This mirrors the cardinal soft-delete posture for tokens.
--
-- The frontend (A.7 banner) and the A.6 timeline header read these
-- additively — missing values render as "—" / `Option::None` cleanly.

ALTER TABLE devices
    ADD COLUMN IF NOT EXISTS enrol_token_id TEXT;

ALTER TABLE devices
    ADD COLUMN IF NOT EXISTS policy_applied_at TEXT;

-- Postgres has no `ADD CONSTRAINT IF NOT EXISTS`; wrap in DO $$ so the
-- migration is idempotent under sqlx's forward-only contract (a partial
-- re-run after a prior failure must not error on the second pass).
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.table_constraints
        WHERE table_name = 'devices'
          AND constraint_name = 'devices_enrol_token_id_fkey'
    ) THEN
        ALTER TABLE devices
            ADD CONSTRAINT devices_enrol_token_id_fkey
            FOREIGN KEY (enrol_token_id)
            REFERENCES api_keys(id)
            ON DELETE SET NULL;
    END IF;
END$$;

-- Sparse partial index — most pre-mig-141 rows have NULL `enrol_token_id`
-- and shouldn't bloat the index. The lookup pattern is "given an enrol
-- token, list the devices it minted" (operator-facing project-detail
-- view in WS-MC-FE-03) plus "given a device, JOIN to its token's scope"
-- (the new field surfaced by A.7 / A.6 headers).
CREATE INDEX IF NOT EXISTS idx_devices_enrol_token_id
    ON devices (enrol_token_id)
    WHERE enrol_token_id IS NOT NULL;
