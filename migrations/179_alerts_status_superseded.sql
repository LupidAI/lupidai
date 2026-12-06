-- R40: rule-edit closes stale open firings via status='superseded'.
--
-- When an operator PUTs an alert rule (changing dedup_key_template,
-- group_by, threshold, etc.) the prior open alert rows in `alerts`
-- belong to a now-defunct semantic; the next tick under the new
-- compiled template opens a fresh row under a different dedup_key, but
-- the old row stays `status='open'` forever (silent product surprise
-- observed 2026-06-03). The fix is to transition such rows to a new
-- terminal state `superseded` post-commit in `put_rule`. This migration
-- adds that variant to the CHECK constraint.
--
-- Risk note (per R40 spec): history is preserved (no hard delete); the
-- partial unique index `u_alerts_open_dedup` only covers
-- `('open','investigating')` so superseded rows release the dedup slot
-- and a fresh fire can claim it under any dedup_key.

ALTER TABLE alerts DROP CONSTRAINT IF EXISTS alerts_status_check;
ALTER TABLE alerts ADD CONSTRAINT alerts_status_check
    CHECK (status IN ('open', 'investigating', 'resolved', 'false_positive', 'suppressed', 'superseded'));
