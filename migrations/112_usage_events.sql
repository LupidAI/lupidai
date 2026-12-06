-- WS-02 — Usage events (master design §12, Q52).
-- Emit-only foundation. No aggregation/billing UI in v1 (Stripe Sigma pattern).
-- All three scope columns are nullable so tenant-only and workspace-only
-- events (e.g., `workspace.created`) are not artificially attached to a project.

CREATE TABLE IF NOT EXISTS usage_events (
    event_id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               TEXT NOT NULL,
    workspace_id            UUID,
    project_id              UUID,
    event_type              TEXT NOT NULL,
    quantity                BIGINT NOT NULL DEFAULT 1,
    metadata                JSONB NOT NULL DEFAULT '{}'::jsonb,
    ts                      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Range scans for billing aggregation (v1.5).
CREATE INDEX IF NOT EXISTS idx_usage_events_tenant_ts
    ON usage_events (tenant_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_usage_events_workspace_ts
    ON usage_events (workspace_id, ts DESC) WHERE workspace_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_usage_events_project_ts
    ON usage_events (project_id, ts DESC) WHERE project_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_usage_events_type_ts
    ON usage_events (event_type, ts DESC);
