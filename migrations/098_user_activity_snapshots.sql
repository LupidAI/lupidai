-- U01a — sparse daily aggregates per user × agent. The hourly
-- materialiser fills these from sessions; the heatmap UI queries these
-- directly so it never scans the raw `sessions` table.
--
-- `ON DELETE SET NULL` (not CASCADE) is intentional: when the reaper
-- deletes an expired anonymous `agent_users` row, the historical
-- snapshots stay. Agent-level aggregates remain correct (count non-null
-- ids); per-user drill-down for deleted anons surfaces as "Unknown
-- (expired)" in the UI.
--
-- `snapshot_id` is generated in Rust via
--   Uuid::new_v5(NAMESPACE_OID, format!("{agent_user_id}:{bucket_date}"))
-- so the materialiser is idempotent across re-runs.

CREATE TABLE IF NOT EXISTS user_activity_snapshots (
    snapshot_id      UUID PRIMARY KEY,
    agent_user_id    UUID REFERENCES agent_users(agent_user_id) ON DELETE SET NULL,
    tenant_id        TEXT NOT NULL,
    agent_id         TEXT NOT NULL,
    bucket_date      DATE NOT NULL,

    session_count    INTEGER NOT NULL DEFAULT 0,
    request_count    INTEGER NOT NULL DEFAULT 0,
    tool_call_count  INTEGER NOT NULL DEFAULT 0,
    unique_ips       INTEGER NOT NULL DEFAULT 0,
    peak_latency_ms  INTEGER,

    UNIQUE(agent_user_id, bucket_date)
);

CREATE INDEX IF NOT EXISTS idx_uas_agent_date
    ON user_activity_snapshots(agent_id, bucket_date DESC);
CREATE INDEX IF NOT EXISTS idx_uas_tenant_date
    ON user_activity_snapshots(tenant_id, bucket_date DESC);
