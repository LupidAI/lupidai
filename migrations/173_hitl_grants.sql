-- HITL-3: durable HITL grant persistence.
--
-- An operator approving a `tool:`-action HITL request derives a PDP grant. Until
-- now that grant lived only in the process-local `HITL_ACTIVE_GRANTS` DashMap (L1)
-- and the SSE plane — a central restart between approve and delivery lost it
-- (zombie-approved TOCTOU gap). This table is the durable record: the row is
-- written BEFORE the SSE emit, and the `?bundle=true` PDP fetch reconciles live
-- grants from here so no approved grant is lost across an SSE reconnect or a PDP
-- cold start.
--
-- Postgres/sqlx only (forward-only, append-only). The FK targets
-- `approval_requests.request_id` (its PRIMARY KEY, migration 007). `expires_at`
-- carries the TTL-from-advice window (`require_hitl:timeout=NNN`, clamped 10..3600).
CREATE TABLE IF NOT EXISTS hitl_grants (
    grant_id    TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL,
    agent_id    TEXT NOT NULL,
    tool        TEXT NOT NULL,
    args_hash   TEXT NOT NULL,
    request_id  TEXT NOT NULL REFERENCES approval_requests(request_id),
    granted_by  TEXT NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Bundle catch-up lookup: active grants for one agent by (tool, args_hash).
-- The bundle query filters `agent_id = $1 AND expires_at > NOW()`; a partial
-- index `WHERE expires_at > NOW()` is impossible in Postgres (index predicates
-- must be IMMUTABLE and `NOW()` is STABLE — "functions in index predicate must
-- be marked IMMUTABLE"). Instead `expires_at` is the trailing index column so
-- the planner range-filters live grants on the same index.
CREATE INDEX IF NOT EXISTS hitl_grants_lookup_idx
    ON hitl_grants (agent_id, tool, args_hash, expires_at);

-- Purge sweep: expired grants per tenant.
CREATE INDEX IF NOT EXISTS hitl_grants_purge_idx
    ON hitl_grants (tenant_id, expires_at);
