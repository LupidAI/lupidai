-- Migration 016: performance indexes for shadow_agents and revocation_blocklist
--
-- 1. Upgrade the existing non-unique index on shadow_agents(source_ip, endpoint) to a
--    UNIQUE constraint so the upsert in ShadowDetector::record() can use
--    ON CONFLICT (source_ip, endpoint) DO UPDATE atomically (eliminates TOCTOU race).
--
-- 2. Add an index on revocation_blocklist(revoked_at) to accelerate the periodic
--    cleanup query that prunes expired entries.
--
-- De-duplicate any existing duplicate (source_ip, endpoint) rows before adding
-- the unique constraint — keep the row with the highest request_count.

-- Step 1: remove duplicates keeping the highest-traffic shadow entry per pair.
DELETE FROM shadow_agents
WHERE shadow_id NOT IN (
    SELECT shadow_id
    FROM (
        SELECT shadow_id,
               ROW_NUMBER() OVER (
                   PARTITION BY source_ip, endpoint
                   ORDER BY request_count DESC, first_seen ASC
               ) AS rn
        FROM shadow_agents
    ) ranked
    WHERE rn = 1
);

-- Step 2: drop the old non-unique index added in migration 009.
DROP INDEX IF EXISTS idx_shadow_source_endpoint;

-- Step 3: recreate as a UNIQUE index (used as the conflict target in upsert).
CREATE UNIQUE INDEX idx_shadow_source_endpoint
    ON shadow_agents (source_ip, endpoint);

-- Step 4: index on revoked_at for efficient TTL-based cleanup queries.
CREATE INDEX IF NOT EXISTS idx_revocation_revoked_at
    ON revocation_blocklist (revoked_at);
