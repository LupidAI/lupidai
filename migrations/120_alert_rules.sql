-- Migration 103: R25 Phase 0 — user-defined alert rules + streaming-state snapshot.
--
-- `alert_rules` is the per-tenant rule store (D12 columns + the R25 engine
-- columns: metric/metric_arg/group_by/plane/schedule_secs).
-- `alert_rule_state` is the streaming-plane slice-ring snapshot table, replayed
-- on process boot (sibling of migration 067_audit_anomaly_state; that file is
-- left untouched per the forward-only migration rule).
--
-- NOTE: `tenants` PK is `tenant_id TEXT` (see migration that creates `tenants`),
-- NOT `id UUID`. D12's spec assumed `tenants(id)` — corrected here before first
-- application. tenant_id is TEXT to match the FK target and `AuditEvent.tenant_id`.
CREATE TABLE IF NOT EXISTS alert_rules (
    rule_id         TEXT PRIMARY KEY,
    tenant_id       TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    enabled         BOOLEAN NOT NULL DEFAULT true,
    match_predicate JSONB NOT NULL,
    window_secs     INT NOT NULL CHECK (window_secs BETWEEN 60 AND 86400),
    threshold       INT NOT NULL CHECK (threshold > 0),
    action          JSONB NOT NULL,
    metric          TEXT NOT NULL DEFAULT 'count'
                      CHECK (metric IN ('count','distinct_count','avg_risk','deny_rate','p_risk')),
    metric_arg      TEXT,
    group_by        TEXT,
    plane           TEXT NOT NULL DEFAULT 'auto'
                      CHECK (plane IN ('auto','streaming','scheduled')),
    schedule_secs   INT CHECK (schedule_secs BETWEEN 30 AND 86400),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by      TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_alert_rules_tenant_name
    ON alert_rules(tenant_id, name);
CREATE INDEX IF NOT EXISTS idx_alert_rules_tenant_enabled
    ON alert_rules(tenant_id) WHERE enabled = true;

CREATE TABLE IF NOT EXISTS alert_rule_state (
    rule_id      TEXT        NOT NULL,
    tenant_id    TEXT        NOT NULL,
    group_key    TEXT        NOT NULL,
    bucket_epoch BIGINT      NOT NULL,
    agg_blob     BYTEA       NOT NULL,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (rule_id, group_key, bucket_epoch)
);
CREATE INDEX IF NOT EXISTS idx_alert_rule_state_tenant
    ON alert_rule_state(tenant_id);
