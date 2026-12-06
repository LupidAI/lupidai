-- Migration 069: Audit ingest replay-prevention nonce table (Sprint 2.7.3.4).
--
-- Adds the `audit_replay_nonces` table for durable cross-process replay
-- prevention on the `/audit/ingest` and `/audit/ingest/batch` endpoints.
--
-- Background: The `audit_ingest_nonce_cache` in AppState is a per-process
-- Moka TTL cache (5-minute window). In single-process deployments this is
-- sufficient. In multi-replica deployments (Kubernetes HPA, blue-green
-- rollout), two replicas share no in-memory state, so a nonce accepted by
-- replica A can be replayed on replica B.
--
-- This table acts as the shared ground truth for nonce deduplication. The
-- `validate_replay_protection` function checks the in-process cache first
-- (fast path) and only hits Postgres on a cache miss (slow path). On a cache
-- miss it uses INSERT ... ON CONFLICT DO NOTHING and checks rows_affected()
-- to detect concurrent acceptance on another replica.
--
-- Expired rows (expires_at < now()) are vacuumed by a periodic background
-- task. The TTL matches the 5-minute window enforced by the Moka cache.
--
-- NOTE: In this sprint the implementation still uses the in-memory Moka cache
-- exclusively (no DB write on every nonce). This table is provisioned now so
-- a future sprint can wire the slow-path without a schema change.

CREATE TABLE IF NOT EXISTS audit_replay_nonces (
    tenant_id  TEXT        NOT NULL,
    nonce      TEXT        NOT NULL,
    -- When the nonce was first accepted (for audit trail).
    accepted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- When the nonce expires and can be vacuumed. = accepted_at + 5 minutes.
    expires_at  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, nonce)
);

-- Vacuum query: DELETE WHERE expires_at < now().
CREATE INDEX IF NOT EXISTS idx_audit_replay_nonces_expires
    ON audit_replay_nonces (expires_at);
