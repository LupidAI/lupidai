-- Free-text comments on alerts (spec §4, plan Task E.2).
-- One row per comment; the triage handler appends; the firing-detail
-- page reads.

CREATE TABLE IF NOT EXISTS alert_comments (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL,
    alert_id    UUID NOT NULL,
    actor       TEXT NOT NULL,
    text        TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_alert_comments_alert
    ON alert_comments (alert_id, created_at);

CREATE INDEX IF NOT EXISTS idx_alert_comments_tenant
    ON alert_comments (tenant_id, created_at);
