-- Migration 025: Add ON DELETE CASCADE to foreign keys on operational tables.
--
-- Design decision: audit_events and alerts are intentionally excluded — they are
-- immutable historical records and must survive agent deletion for compliance
-- and forensic purposes (agent_id is nullable in both tables for this reason).
--
-- For all other operational tables, deleting an agent should clean up its
-- dependent rows to prevent orphaned data and stale leases.

-- sessions: drop the implicit FK (named sessions_agent_id_fkey by PostgreSQL)
-- and re-add with ON DELETE CASCADE.
ALTER TABLE sessions
    DROP CONSTRAINT IF EXISTS sessions_agent_id_fkey;

ALTER TABLE sessions
    ADD CONSTRAINT sessions_agent_id_fkey
    FOREIGN KEY (agent_id) REFERENCES agents(agent_id) ON DELETE CASCADE;

-- credentials: same pattern.
ALTER TABLE credentials
    DROP CONSTRAINT IF EXISTS credentials_agent_id_fkey;

ALTER TABLE credentials
    ADD CONSTRAINT credentials_agent_id_fkey
    FOREIGN KEY (agent_id) REFERENCES agents(agent_id) ON DELETE CASCADE;

-- approval_requests: was missing a FK entirely.
ALTER TABLE approval_requests
    ADD CONSTRAINT approval_requests_agent_id_fkey
    FOREIGN KEY (agent_id) REFERENCES agents(agent_id) ON DELETE CASCADE
    NOT VALID;  -- Validate async to avoid long lock on large tables.

ALTER TABLE approval_requests
    VALIDATE CONSTRAINT approval_requests_agent_id_fkey;

-- mcp_sessions: was missing a FK entirely.
ALTER TABLE mcp_sessions
    ADD CONSTRAINT mcp_sessions_agent_id_fkey
    FOREIGN KEY (agent_id) REFERENCES agents(agent_id) ON DELETE CASCADE
    NOT VALID;

ALTER TABLE mcp_sessions
    VALIDATE CONSTRAINT mcp_sessions_agent_id_fkey;

-- credential_leases: was missing a FK entirely.
ALTER TABLE credential_leases
    ADD CONSTRAINT credential_leases_agent_id_fkey
    FOREIGN KEY (agent_id) REFERENCES agents(agent_id) ON DELETE CASCADE
    NOT VALID;

ALTER TABLE credential_leases
    VALIDATE CONSTRAINT credential_leases_agent_id_fkey;
