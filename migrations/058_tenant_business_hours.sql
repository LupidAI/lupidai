-- Migration 058: Per-tenant business-hours config (Sprint 2.5.3, Task 2.5.3.5).
--
-- The anomaly-detection engine's `off_hours` rule needs a per-tenant window
-- defining what "off hours" means.  The plan specifies "tenant's configured
-- business hours" so this migration adds three columns to `tenant_settings`:
--
--   * business_hours_start     — hour of the day (0..23) at which the window
--                                 opens. Default 9 (09:00).
--   * business_hours_end       — hour of the day (1..24) at which the window
--                                 closes. Default 17 (17:00).
--   * business_hours_days      — JSON-encoded TEXT array of ISO weekday names
--                                 that are considered business days. Default
--                                 Mon–Fri.
--   * business_hours_timezone  — IANA zone for the window. Default "UTC" so
--                                 a tenant that doesn't override is still
--                                 interpretable on any host.
--
-- All four columns are nullable with explicit defaults so pre-existing tenant
-- rows (migration 040) continue to work unchanged.  The off_hours rule reads
-- these at evaluation time and falls back to the defaults when a tenant has
-- not been explicitly configured.
--
-- Storage notes:
--   * business_hours_days is TEXT (not TEXT[]) for the same sqlx::Any
--     portability reason as migrations 033/038/050/055/057.  Application
--     layer validates the JSON shape.
--   * Hour fields are SMALLINT (16-bit) rather than INTEGER to match the
--     `active` SMALLINT precedent on `tenant_webhooks` and `tenant_settings`.
--     Range is enforced at the application layer, not via CHECK, because
--     CHECK adds migration friction when the layer evolves.

ALTER TABLE tenant_settings
    ADD COLUMN IF NOT EXISTS business_hours_start     SMALLINT NOT NULL DEFAULT 9,
    ADD COLUMN IF NOT EXISTS business_hours_end       SMALLINT NOT NULL DEFAULT 17,
    ADD COLUMN IF NOT EXISTS business_hours_days      TEXT     NOT NULL DEFAULT '["mon","tue","wed","thu","fri"]',
    ADD COLUMN IF NOT EXISTS business_hours_timezone  TEXT     NOT NULL DEFAULT 'UTC';
