CREATE TABLE IF NOT EXISTS sessions (
    session_id  TEXT PRIMARY KEY,
    agent_id    TEXT NOT NULL REFERENCES agents(agent_id),
    jwt_jti     TEXT NOT NULL,
    source_ip   TEXT,
    started_at  TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
    ended_at    TEXT,
    status      TEXT NOT NULL DEFAULT 'active'
);
CREATE INDEX IF NOT EXISTS idx_sessions_agent ON sessions(agent_id, status);
