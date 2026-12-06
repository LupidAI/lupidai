-- R09 (issue #9 / WS4) — endpoint engine versions + upgrade policy.
--
-- devices.engine_*: what each device's engine reports in every heartbeat
-- (version, build id = git commit, platform `linux-<arch>`), so central and the
-- console know what every device runs. TEXT timestamps match the sibling
-- `devices.last_heartbeat_at` (mig 034).
--
-- projects / fleets engine policy: the version a project (or a fleet inside
-- it, which overrides) should run, the minimum it must run, and whether
-- devices upgrade themselves. NULL = not set / inherit. Versions are engine
-- version strings (`agentum_core::engine_version`), validated by the API.
-- Forward-only; no down.
ALTER TABLE devices
    ADD COLUMN IF NOT EXISTS engine_version     TEXT,
    ADD COLUMN IF NOT EXISTS engine_build_id    TEXT,
    ADD COLUMN IF NOT EXISTS engine_platform    TEXT,
    ADD COLUMN IF NOT EXISTS engine_reported_at TEXT;

ALTER TABLE projects
    ADD COLUMN IF NOT EXISTS engine_target_version TEXT,
    ADD COLUMN IF NOT EXISTS engine_min_version    TEXT,
    ADD COLUMN IF NOT EXISTS engine_auto_upgrade   BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE fleets
    ADD COLUMN IF NOT EXISTS engine_target_version TEXT,
    ADD COLUMN IF NOT EXISTS engine_min_version    TEXT,
    ADD COLUMN IF NOT EXISTS engine_auto_upgrade   BOOLEAN;
