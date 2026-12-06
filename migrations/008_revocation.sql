CREATE TABLE IF NOT EXISTS revocation_blocklist (
    jti         TEXT PRIMARY KEY,
    revoked_at  TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
    reason      TEXT
);
