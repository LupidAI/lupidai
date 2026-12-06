CREATE TABLE IF NOT EXISTS audit_events (
    event_id    TEXT PRIMARY KEY,
    event_type  TEXT NOT NULL,
    ts          TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
    agent_id    TEXT,
    session_id  TEXT,
    actor       TEXT,
    tool        TEXT,
    resource    TEXT,
    outcome     TEXT,
    rule_id     TEXT,
    risk_score  REAL DEFAULT 0.0,
    detail      TEXT DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_audit_agent_ts ON audit_events(agent_id, ts);
CREATE INDEX IF NOT EXISTS idx_audit_type ON audit_events(event_type, ts);
CREATE INDEX IF NOT EXISTS idx_audit_outcome ON audit_events(outcome, ts);
