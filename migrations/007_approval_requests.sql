CREATE TABLE IF NOT EXISTS approval_requests (
    request_id   TEXT PRIMARY KEY,
    agent_id     TEXT NOT NULL,
    session_id   TEXT,
    tool         TEXT NOT NULL,
    resource     TEXT,
    reason       TEXT,
    requested_at TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
    timeout_at   TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending',
    decided_by   TEXT,
    decided_at   TEXT,
    comment      TEXT
);
