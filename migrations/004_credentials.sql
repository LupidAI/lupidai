CREATE TABLE IF NOT EXISTS credentials (
    cred_id         TEXT PRIMARY KEY,
    agent_id        TEXT NOT NULL REFERENCES agents(agent_id),
    service_name    TEXT NOT NULL,
    cred_type       TEXT NOT NULL,
    encrypted_value TEXT NOT NULL,
    last_rotated    TEXT,
    expiry          TEXT,
    rotation_days   INTEGER DEFAULT 30,
    status          TEXT NOT NULL DEFAULT 'active'
);
