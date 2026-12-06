-- 143_project_endpoint_dimensions.sql
-- WS-MC-16 — endpoint-mode dimensions for the flipped wizard.
--
-- Why:
--   * Archetype is SDK-flavored vocabulary; endpoint projects don't have one.
--     Relax NOT NULL so endpoint rows can leave it null. API layer enforces
--     "agent kind => archetype required" (kind-conditional invariant).
--   * Endpoint projects pick target platforms + (when Linux ∈ targets) a tier
--     preference (auto / ebpf / iptables). CHECKs encode allowed values;
--     cross-field invariants stay in the handler to keep the migration thin.
--   * Devices grow an `os_mismatch` boolean for the enrol soft-check: an
--     out-of-target-platform device enrols (200 OK) but is flagged on the
--     row for the devices-table chip. Lets operators recover from a bad
--     install script without locking a fleet out.

ALTER TABLE projects ALTER COLUMN archetype DROP NOT NULL;

ALTER TABLE projects ADD COLUMN target_platforms TEXT[] NULL;
ALTER TABLE projects ADD COLUMN linux_tier_preference TEXT NULL;

ALTER TABLE projects ADD CONSTRAINT projects_target_platforms_values
  CHECK (
    target_platforms IS NULL
    OR target_platforms <@ ARRAY['linux', 'macos', 'windows']::TEXT[]
  ) NOT VALID;
ALTER TABLE projects VALIDATE CONSTRAINT projects_target_platforms_values;

ALTER TABLE projects ADD CONSTRAINT projects_linux_tier_preference_values
  CHECK (
    linux_tier_preference IS NULL
    OR linux_tier_preference IN ('auto', 'ebpf', 'iptables')
  ) NOT VALID;
ALTER TABLE projects VALIDATE CONSTRAINT projects_linux_tier_preference_values;

ALTER TABLE devices ADD COLUMN os_mismatch BOOLEAN NOT NULL DEFAULT FALSE;
