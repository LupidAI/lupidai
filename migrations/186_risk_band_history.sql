-- migrations/154_risk_band_history.sql
-- Rolling history of risk bands per scope, written by the risk_band_snapshot
-- background job every 5 minutes. Sparkline reads the last 24 rows; retention
-- prune drops rows older than 7 days.

CREATE TABLE risk_band_history (
    tenant_id     UUID         NOT NULL,
    scope         TEXT         NOT NULL,
    entity_id     UUID         NOT NULL,
    snapshot_at   TIMESTAMPTZ  NOT NULL,
    band          TEXT         NOT NULL,
    shield_band   TEXT         NOT NULL,
    alerts_band   TEXT         NOT NULL,
    anomaly_band  TEXT         NOT NULL,
    hitl_band     TEXT         NOT NULL,
    CONSTRAINT risk_band_history_band_chk
        CHECK (band IN ('critical','high','medium','ok')),
    CONSTRAINT risk_band_history_scope_chk
        CHECK (scope IN ('tenant','workspace','project','fleet')),
    PRIMARY KEY (tenant_id, scope, entity_id, snapshot_at)
);

CREATE INDEX risk_band_history_lookup
    ON risk_band_history (tenant_id, scope, entity_id, snapshot_at DESC);

CREATE INDEX risk_band_history_prune
    ON risk_band_history (snapshot_at);
