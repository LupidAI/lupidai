-- WS-37 — Bootstrap shim for `make migrate` on a fresh database.
--
-- Problem: migration 116 (alerts_workspace_project) tries to
-- `ALTER TABLE alert_rules ADD COLUMN workspace_id UUID` (and three
-- sibling ALTERs on alert_rules / alert_rule_state). Those tables are
-- first created at migration 120, AFTER 116 in numeric ordering — so
-- on a fresh Postgres, sqlx aborts the chain at 116 with
-- "relation 'alert_rules' does not exist", and migrations 117-131
-- never apply.
--
-- Cardinal-rule constraint: we cannot edit migration 116 or 120
-- (forward-only sqlx). The fix is to pre-create the two tables WITH
-- THEIR FULL mig-120 SCHEMA between Phase 1 (sqlx 0→115) and Phase 2
-- (sqlx 116→131). The Makefile `migrate` target wires this together.
--
-- This file's body is a verbatim copy of `migrations/120_alert_rules.sql`
-- (excluding the leading "-- Migration 103: R25 Phase 0 …" header).
-- The `CREATE TABLE IF NOT EXISTS` + `CREATE INDEX IF NOT EXISTS`
-- make it idempotent: a hot-bootstrap (existing DB at version ≥ 120)
-- is a sub-second no-op.
--
-- DRIFT RISK: if migration 120 ever changes (cardinal rule says it
-- cannot), this shim diverges. A future CI gate should diff this file
-- against migration 120 body-equality (ignoring the comment header).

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
