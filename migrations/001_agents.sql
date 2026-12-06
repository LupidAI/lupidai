CREATE TABLE IF NOT EXISTS agents (
    agent_id        TEXT PRIMARY KEY,
    name            TEXT NOT NULL UNIQUE,
    owner_email     TEXT NOT NULL,
    owner_team      TEXT,
    purpose         TEXT NOT NULL DEFAULT '',
    framework       TEXT NOT NULL DEFAULT 'custom',
    declared_tools  TEXT NOT NULL DEFAULT '[]',
    data_classes    TEXT NOT NULL DEFAULT '[]',
    trust_level     TEXT NOT NULL DEFAULT 'medium',
    status          TEXT NOT NULL DEFAULT 'provisioning',
    version         INTEGER NOT NULL DEFAULT 1,
    public_key_pem  TEXT NOT NULL,
    private_key_enc TEXT NOT NULL,
    created_at      TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
    updated_at      TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
    last_active     TEXT
);
