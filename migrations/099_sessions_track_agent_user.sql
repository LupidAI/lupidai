-- U01a — link each session to its canonical user. Backfilled from
-- existing rows by the `agentum backfill agent-users` CLI command.
-- `NULL` is the legitimate value for pre-U01a rows and for sessions
-- created before the canonical user existed (e.g. failed lookups).

ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS agent_user_id UUID NULL REFERENCES agent_users(agent_user_id);

CREATE INDEX IF NOT EXISTS idx_sessions_agent_user
    ON sessions(agent_user_id, started_at DESC);
