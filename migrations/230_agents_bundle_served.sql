-- Task I — "live on device" signal for policy revisions.
--
-- The endpoint shield-proxy pulls its EnforcementBundle from
-- `GET /service/{policies/:agent_id|devices/:device_id}/bundle` but does not
-- report back which Cedar policy it enforces. Central records what it SERVED
-- on every service bundle pull: when, and the bundle's `policy_hash`
-- (SHA-256 of the agent's operator-authored Cedar text). The revision detail
-- compares that hash with the applied revision's policy to show whether the
-- device has picked the change up.
--
-- Additive + nullable; TEXT timestamps (rfc3339) like 214_engine_heartbeat.
-- Forward-only; no down.
ALTER TABLE agents ADD COLUMN IF NOT EXISTS bundle_served_at TEXT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS bundle_served_policy_hash TEXT;
