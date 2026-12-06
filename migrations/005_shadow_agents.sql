CREATE TABLE IF NOT EXISTS shadow_agents (
    shadow_id           TEXT PRIMARY KEY,
    source_ip           TEXT,
    detected_framework  TEXT,
    endpoint            TEXT,
    first_seen          TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
    last_seen           TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
    request_count       INTEGER DEFAULT 1,
    promoted            INTEGER DEFAULT 0
);
