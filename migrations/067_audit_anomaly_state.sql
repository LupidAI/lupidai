-- Migration 067: Anomaly engine state persistence (Sprint 2.7.3.2).
--
-- Adds the `audit_anomaly_state` table for persisting the in-memory sliding-
-- window state of the AnomalyEngine across process restarts. Without this
-- table, every restart resets the sliding windows and the engine cannot detect
-- multi-minute spike patterns that span a deployment boundary.
--
-- The `AnomalyEngine::save_state()` method writes all active window entries
-- every 60 seconds. `AnomalyEngine::restore_state()` loads rows where
-- `updated_at > now() - 30 days` on startup (GEO_WINDOW = 30 days is the
-- longest look-back window).
--
-- Schema:
--   (tenant_id, rule_id, principal) — natural primary key.
--     rule_id values: 'auth_spike', 'bulk_access', 'audit_dump',
--     'policy_change_storm', 'privilege_escalation', 'new_geo',
--     'dedup:<rule_name>'
--   window_start / window_end — time span covered by state_blob
--   state_blob — JSON-serialised Rust struct (AuthFailedState, EventWindow, etc.)
--   updated_at — used by restore_state() to prune stale rows
--
-- `AnomalyEngine::vacuum_old_state()` deletes rows older than 30 days on
-- a periodic interval so this table does not grow unbounded.

CREATE TABLE IF NOT EXISTS audit_anomaly_state (
    tenant_id    TEXT        NOT NULL,
    rule_id      TEXT        NOT NULL,
    principal    TEXT        NOT NULL DEFAULT '',
    window_start TIMESTAMPTZ NOT NULL,
    window_end   TIMESTAMPTZ NOT NULL,
    -- JSON-encoded sliding-window state blob. Schema varies by rule_id.
    state_blob   TEXT        NOT NULL DEFAULT '{}',
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, rule_id, principal)
);

-- Pruning query: DELETE WHERE updated_at < cutoff.
CREATE INDEX IF NOT EXISTS idx_audit_anomaly_state_updated
    ON audit_anomaly_state (updated_at);
