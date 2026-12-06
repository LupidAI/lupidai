-- R04 fix: add agents.device_id so heartbeat handler can mirror
-- last_heartbeat_at + heartbeat_seq from sessions onto devices.
-- Without this column, the dashboard listing in /api/v1/devices always
-- shows last_heartbeat_at=null even while Shield is actively heartbeating.
-- Forward-only, additive, nullable; no backfill required.

ALTER TABLE agents ADD COLUMN IF NOT EXISTS device_id TEXT;
CREATE INDEX IF NOT EXISTS idx_agents_device_id ON agents (device_id) WHERE device_id IS NOT NULL;
