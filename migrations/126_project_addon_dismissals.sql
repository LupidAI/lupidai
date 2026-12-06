-- WS-FE-BACKEND-PREREQS Section E — project_addon_dismissals.
--
-- Backs the cheap recommender (Q4): when an operator dismisses a per-project
-- addon recommendation, the row records the dismissal so the frontend banner
-- can filter it out on subsequent renders. The resolver continues to surface
-- the addon's `recommended` flag (so it's still queryable for audit purposes);
-- only the frontend banner filters on (recommended && !dismissed).
--
-- PK = (project_id, addon_id) per Open Q5 (recommended-accepted) — natural
-- uniqueness; an addon can be dismissed at most once per project. The
-- separate tenant_id index supports cascading cleanup queries (e.g. tenant
-- hard-delete; nightly orphan sweep).

CREATE TABLE IF NOT EXISTS project_addon_dismissals (
    tenant_id    TEXT        NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    project_id   UUID        NOT NULL REFERENCES projects(project_id) ON DELETE CASCADE,
    addon_id     TEXT        NOT NULL,
    dismissed_by TEXT        NOT NULL,
    dismissed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    reason       TEXT,
    PRIMARY KEY (project_id, addon_id)
);

CREATE INDEX IF NOT EXISTS idx_project_addon_dismissals_tenant
    ON project_addon_dismissals(tenant_id);
