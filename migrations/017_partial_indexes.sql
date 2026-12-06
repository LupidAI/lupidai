-- Migration 017: partial indexes for hot-path filtered queries
--
-- Only active agents and active/pending sessions appear in the hot paths:
--   - JWT verification: lookup by agent_id WHERE status = 'active'
--   - Session management: lookup by session_id WHERE status IN ('active','pending')
--
-- A partial index covers only the rows matching its WHERE predicate, making it
-- proportionally smaller than a full index. On a typical deployment (10K agents
-- total, ~5% active), the partial index is ~20× smaller — fits in L3 cache and
-- gives sub-microsecond B-tree traversal instead of a full-index scan.
--
-- PostgreSQL supports CREATE INDEX ... WHERE.

CREATE INDEX IF NOT EXISTS idx_agents_active
    ON agents (agent_id)
    WHERE status = 'active';

CREATE INDEX IF NOT EXISTS idx_sessions_active
    ON sessions (session_id)
    WHERE status IN ('active', 'pending');
