-- Migration 039: API key hot rotation — grace window columns for
-- zero-downtime key rotation (Sprint 1.2, Task 1.2.4).
--
-- When a key is rotated, the old key receives:
--   rotated_to_id: points to the replacement key
--   grace_until:   RFC 3339 timestamp after which the old key stops authenticating
-- During the grace window both old and new keys are valid.

ALTER TABLE api_keys ADD COLUMN rotated_to_id TEXT;
ALTER TABLE api_keys ADD COLUMN grace_until   TEXT;
