-- migrations/207_engine_refresh_tokens.sql
--
-- P0-S4: rotating refresh tokens for the agentum-engine. When the engine's
-- short-lived credentials (session_jwt / proxy_token / audit key) drift after a
-- central `--force-recreate` and it gets a 401, it exchanges this DURABLE
-- refresh token at `POST /engine/enroll/refresh` for a fresh credential set —
-- no operator restart, no manual key handling (closes gap G2's manual-restart
-- tail).
--
-- Dedicated table (NOT `api_keys`) so a refresh token can ONLY be exchanged
-- here and never used as a bearer api_key on any other endpoint (privilege
-- isolation). Rotation: each successful refresh marks the presented token
-- `revoked = true` and mints a fresh row, so a stolen-then-already-rotated
-- token fails on re-use (refresh-token theft detection). `token_fingerprint`
-- is SHA-256(plaintext) for O(1) lookup; the secret itself is only stored as an
-- Argon2 hash.
CREATE TABLE IF NOT EXISTS engine_refresh_tokens (
    id                TEXT NOT NULL,
    tenant_id         TEXT NOT NULL,
    agent_id          TEXT NOT NULL,
    token_fingerprint TEXT NOT NULL,
    argon2_hash       TEXT NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at      TIMESTAMPTZ,
    revoked           BOOLEAN NOT NULL DEFAULT false,
    PRIMARY KEY (id)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_engine_refresh_tokens_fingerprint
    ON engine_refresh_tokens (token_fingerprint);

CREATE INDEX IF NOT EXISTS idx_engine_refresh_tokens_agent
    ON engine_refresh_tokens (tenant_id, agent_id);
