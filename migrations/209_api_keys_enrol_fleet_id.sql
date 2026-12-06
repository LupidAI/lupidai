-- Migration 209: enrol-token fleet placement (VG-16).
--
-- Carries an optional `fleet_id` on launcher enrol tokens so a device
-- enrolled via a `fleet`-scope token lands directly in the operator's
-- chosen fleet at enrol time (no follow-up PATCH needed).
--
-- The column is nullable and has NO foreign key on purpose:
--   * enrol tokens are ephemeral (minted → redeemed → revoked/expired);
--     an FK would either block a `fleets` DELETE or keep a dead fleet row
--     pinned alive via a lingering token reference.
--   * `mint_enrol_token` (`routes/launcher.rs`) validates the fleet
--     belongs to the token's `(tenant_id, project_id)` at mint time, so
--     the referential check lives in application code where the tenant +
--     project scope is already resolved.
--
-- Consumers: `resolve_enrol_token_id` reads it back;
-- `enroll_device` (`routes/device.rs`) writes it onto `devices.fleet_id`
-- on FIRST create only — a re-enrol of the same machine_id never
-- null-clobbers a previously-set fleet.
--
-- Forward-only, idempotent (`ADD COLUMN IF NOT EXISTS`). No down migration.

ALTER TABLE api_keys
    ADD COLUMN IF NOT EXISTS fleet_id UUID;
