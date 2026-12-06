-- Machine identity fields on agents (for launcher-enrolled agents).
ALTER TABLE agents ADD COLUMN IF NOT EXISTS machine_id TEXT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS machine_hostname TEXT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS platform TEXT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS launcher_version TEXT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS deployment_mode TEXT;

-- Session lifecycle fields for heartbeat tracking.
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS heartbeat_at TEXT;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS heartbeat_seq INTEGER DEFAULT 0;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS active_request_host TEXT;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS request_count INTEGER DEFAULT 0;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS gateway_latency_ms INTEGER;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS launcher_pid INTEGER;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS directive TEXT;

-- Index for heartbeat staleness queries (dashboard polling).
CREATE INDEX IF NOT EXISTS idx_sessions_heartbeat_at ON sessions (heartbeat_at)
    WHERE ended_at IS NULL;

-- Index for machine identity lookups.
CREATE INDEX IF NOT EXISTS idx_agents_machine_id ON agents (machine_id)
    WHERE machine_id IS NOT NULL;
