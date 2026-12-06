-- R23 §8.1 / §8.3 — Gate-3 retirement.
--
-- `device_tool_policies.migrated_to_cedar_at`: set by
-- `lupid policy migrate-gate3 --finalize` (POST /api/v1/admin/policy/migrate-gate3
-- with `finalize: true`) once the row's argument_blocklist / allowed_tools /
-- blocked_tools have been converted to Cedar (or reported as not
-- expressible) and every engine of the tenant understands the converted
-- rules. Central then ships `argument_blocklist: []` for the device. NULL =
-- not finalized; the row is still shipped to pre-R23 engines.
--
-- TEXT timestamp like the other columns of this table (mig 034). The
-- retired columns themselves stay (forward-only).
ALTER TABLE device_tool_policies
    ADD COLUMN IF NOT EXISTS migrated_to_cedar_at TEXT;
