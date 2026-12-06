-- WS-03 — Drop legacy teams concept (master design Q58, §15.2 step 7a).
-- PREREQUISITES: every code-side `owner_team` reference in `crates/` MUST be
-- removed in the same PR. The verification gate is `! grep -rE "owner_team" crates/`
-- and the implementer should not commit this migration until `cargo check`
-- passes with the column gone.

DROP TABLE IF EXISTS teams CASCADE;
ALTER TABLE agents DROP COLUMN IF EXISTS owner_team;
