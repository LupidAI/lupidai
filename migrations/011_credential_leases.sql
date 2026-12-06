-- Ephemeral credential leases issued by agentum-vault
CREATE TABLE IF NOT EXISTS credential_leases (
    lease_id      TEXT PRIMARY KEY,
    agent_id      TEXT NOT NULL,
    service_name  TEXT NOT NULL,
    cred_type     TEXT NOT NULL DEFAULT 'api_key',
    backend       TEXT NOT NULL DEFAULT 'static',
    issued_at     TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
    expires_at    TEXT NOT NULL,
    revoked_at    TEXT,
    status        TEXT NOT NULL DEFAULT 'active'  -- active | expired | revoked
);

CREATE INDEX IF NOT EXISTS idx_leases_agent   ON credential_leases(agent_id);
CREATE INDEX IF NOT EXISTS idx_leases_status  ON credential_leases(status, expires_at);
