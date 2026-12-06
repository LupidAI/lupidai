CREATE TABLE IF NOT EXISTS alerts (
    alert_id    TEXT PRIMARY KEY,
    ts          TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
    agent_id    TEXT,
    alert_type  TEXT NOT NULL,
    severity    TEXT NOT NULL,
    title       TEXT NOT NULL,
    detail      TEXT DEFAULT '{}',
    acked       INTEGER DEFAULT 0,
    acked_by    TEXT,
    acked_at    TEXT
);
