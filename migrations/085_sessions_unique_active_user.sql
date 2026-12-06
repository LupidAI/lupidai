-- One ACTIVE session per (agent_id, tenant_id, user_id) — prevents the
-- row-explosion observed when SDK pools (Express, Python, etc.) mint a
-- fresh session on every JWT-perceived refresh. Without this constraint,
-- a single user accumulated 1089 sessions in one afternoon (1: SDK
-- pool's `isExpired()` saw `exp:0` as expired-at-issuance and recreated
-- on every request; 2: every LibreChat restart dropped the in-memory
-- pool and the next request created another row, leaving the previous
-- generation stuck ACTIVE forever).
--
-- Fix A in `agentum-identity` stamps a real `exp`. This migration enforces
-- the invariant in Postgres so the route-level idempotency in
-- `start_session()` cannot be bypassed by buggy callers, and so cold-start
-- (post-restart) reuses the existing active row instead of creating new.
--
-- Backfill order matters: Postgres rejects creating a UNIQUE INDEX while
-- duplicates exist, so we end all-but-the-most-recent active row per
-- (agent, tenant, user) BEFORE the index is built. The cleanup is
-- idempotent — a no-op on a fresh database.

-- 1) End every superseded active session: keep only the newest row per
--    (agent_id, tenant_id, user_id). Rows without user_id are excluded
--    (anonymous / service sessions are allowed to coexist).
WITH ranked AS (
    SELECT
        session_id,
        ROW_NUMBER() OVER (
            PARTITION BY agent_id, tenant_id, user_id
            ORDER BY started_at DESC, session_id DESC
        ) AS rn
    FROM sessions
    WHERE status = 'active' AND user_id IS NOT NULL
)
UPDATE sessions
SET status = 'ended',
    ended_at = NOW()::text
WHERE session_id IN (SELECT session_id FROM ranked WHERE rn > 1);

-- 2) The invariant. `WHERE status='active' AND user_id IS NOT NULL` makes
--    the index cheap (most rows are 'ended' over time) and skips the
--    legitimate multi-row case for service / anonymous identities.
CREATE UNIQUE INDEX IF NOT EXISTS u_sessions_active_per_user
    ON sessions (agent_id, tenant_id, user_id)
    WHERE status = 'active' AND user_id IS NOT NULL;
