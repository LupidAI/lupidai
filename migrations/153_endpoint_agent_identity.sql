-- 153_endpoint_agent_identity.sql
-- R42: endpoint agent identity columns + partial unique index.
-- (Renumbered from 150_* on merge into chore/claude-config to resolve a
-- collision with the pre-existing 150_device_silent_emitted_at.sql; the
-- highest-existing was 152 at merge time so this lands as 153.)

ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS exec_path TEXT,
    ADD COLUMN IF NOT EXISTS exec_hash TEXT,
    ADD COLUMN IF NOT EXISTS parent_launcher TEXT,
    ADD COLUMN IF NOT EXISTS quarantine_status TEXT
        CHECK (quarantine_status IN ('active', 'quarantined', 'approved'))
        DEFAULT 'active';

CREATE UNIQUE INDEX IF NOT EXISTS u_agents_endpoint_identity
    ON agents (tenant_id, device_id, exec_path, exec_hash, parent_launcher)
    WHERE device_id IS NOT NULL
      AND exec_path IS NOT NULL
      AND exec_hash IS NOT NULL;

CREATE INDEX IF NOT EXISTS i_agents_endpoint_resolve
    ON agents (tenant_id, device_id, exec_hash)
    WHERE device_id IS NOT NULL AND exec_hash IS NOT NULL;
