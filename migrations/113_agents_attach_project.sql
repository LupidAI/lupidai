-- WS-03 — Link agents to projects (1:1, master design §3.3).
-- agents.project_id is nullable for now; rows are populated by:
--   a) The backfill migration 115 (existing test data — fresh DB per Q14).
--   b) New onboarding flow in WS-08 (sets project_id at agent creation).
-- The 1:1 invariant is enforced by the unique index on projects.agent_id
-- from WS-01 (migrations/108_projects.sql:21-22).

ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS project_id UUID REFERENCES projects(project_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_agents_project
    ON agents (project_id) WHERE project_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_agents_project
    ON agents (project_id) WHERE project_id IS NOT NULL;
