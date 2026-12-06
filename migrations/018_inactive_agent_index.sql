-- Migration 018: composite index for inactive-agent queries
--
-- The access_reviewer and orphan_detector both query:
--   SELECT ... FROM agents WHERE status = 'active'
--     AND (last_active IS NULL OR last_active < $cutoff)
--
-- The existing idx_agents_status covers the status predicate, but PostgreSQL must
-- then filter all active agents by last_active — O(active_agents) work.
-- A composite index on (status, last_active) lets the planner jump directly to
-- the subset of active agents whose last_active is before the cutoff, making the
-- access review O(inactive_agents) instead of O(active_agents).
--
-- NULLS FIRST in the index definition matches the ORDER BY in list_inactive():
--   ORDER BY last_active ASC NULLS FIRST
-- so never-active agents (last_active IS NULL) sort before stale-but-seen agents.

CREATE INDEX IF NOT EXISTS idx_agents_status_last_active
    ON agents (status, last_active ASC NULLS FIRST);
