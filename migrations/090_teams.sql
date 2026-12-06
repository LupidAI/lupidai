-- RZ15 Phase 0 — admin-managed Teams catalog.
--
-- Replaces the free-text `agents.owner_team` workflow with a curated
-- catalog managed by tenant Admins.  The route layer
-- (routes/agents.rs::register_agent + update_agent) validates that any
-- non-empty slug references a row here.  `agents.owner_team` itself
-- stays TEXT — see migration 091 for the backfill that auto-creates a
-- team for every distinct existing owner_team value so existing agents
-- pass validation post-rollout.

CREATE TABLE IF NOT EXISTS teams (
    id               TEXT PRIMARY KEY,
    tenant_id        TEXT NOT NULL,
    name             TEXT NOT NULL,
    -- URL/identifier-safe form.  Stored verbatim into agents.owner_team
    -- so existing UI / queries that group by owner_team keep working.
    slug             TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    -- Email of the operator who created the team.  Plaintext mirrors
    -- the existing operators.email shape; this is non-PII operator
    -- metadata, not subject data.
    created_by_email TEXT NOT NULL
);

-- Unique slug per tenant — the slug is what lands in `agents.owner_team`,
-- so two teams with the same slug in one tenant would create exactly
-- the collision this feature is meant to eliminate.
CREATE UNIQUE INDEX IF NOT EXISTS teams_tenant_slug_uk
    ON teams (tenant_id, slug);

-- Keep list-by-tenant cheap once the table grows past trivial size.
CREATE INDEX IF NOT EXISTS teams_tenant_idx
    ON teams (tenant_id);
