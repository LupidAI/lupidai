-- U01a — canonical user registry. PK derived in Rust via
-- `Uuid::new_v5(NAMESPACE_OID, "{tenant}:{agent}:{canonical_user_id}")` so
-- the row is deterministic and idempotent across SDK retries / process
-- restarts. Survives session expiration — `user_activity_snapshots` and
-- the heatmap UI key off this row, not off the (transient) `sessions`
-- table. Anonymous rows are reaped by the session reaper after
-- `tenant_settings.anon_retention_days`.

CREATE TABLE IF NOT EXISTS agent_users (
    agent_user_id      UUID PRIMARY KEY,
    tenant_id          TEXT NOT NULL,
    agent_id           TEXT NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
    canonical_user_id  TEXT NOT NULL,
    display_name       TEXT,
    user_trust         TEXT CHECK (user_trust IN ('trusted','verified','service','anonymous')),
    is_anonymous       BOOLEAN NOT NULL DEFAULT FALSE,

    first_seen_at      TIMESTAMPTZ NOT NULL,
    last_seen_at       TIMESTAMPTZ NOT NULL,
    total_sessions     INTEGER NOT NULL DEFAULT 0,
    total_requests     INTEGER NOT NULL DEFAULT 0,
    total_tool_calls   INTEGER NOT NULL DEFAULT 0,
    current_ip         TEXT,
    previous_ip        TEXT,
    ip_change_count    INTEGER NOT NULL DEFAULT 0,

    merged_from        JSONB,

    UNIQUE(tenant_id, agent_id, canonical_user_id)
);

CREATE INDEX IF NOT EXISTS idx_agent_users_agent_last_seen
    ON agent_users(agent_id, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_users_tenant_last_seen
    ON agent_users(tenant_id, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_users_trust
    ON agent_users(agent_id, user_trust, last_seen_at)
    WHERE is_anonymous = FALSE;
CREATE INDEX IF NOT EXISTS idx_agent_users_anon_gc
    ON agent_users(last_seen_at)
    WHERE is_anonymous = TRUE;
