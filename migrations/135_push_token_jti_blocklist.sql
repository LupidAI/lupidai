-- PRE-S2-10 — Revision push-token revocations.
--
-- The push token (see `crates/agentum-authn/src/push_token.rs`) is a
-- short-lived HS256 JWT. Its JTI lands here ONLY when explicitly
-- revoked (e.g. via a future `/api/v1/auth/revoke` admin endpoint).
-- Verification on `POST /api/v1/revisions` reads
--   `WHERE jti = $1 AND revoked_at IS NOT NULL`
-- to reject revoked tokens. There is no insertion at issuance.
--
-- A future Layer-A migration will add an `actor_pseudonym_id` FK
-- (`ALTER TABLE … ADD COLUMN actor_pseudonym_id UUID REFERENCES
-- actor_pseudonyms(pseudonym_id)`); MVP-1 keeps the table identifier-free
-- beyond the JTI to avoid coupling.

CREATE TABLE IF NOT EXISTS push_token_revocations (
    jti TEXT PRIMARY KEY,
    revoked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    reason TEXT
);

CREATE INDEX IF NOT EXISTS push_token_revocations_revoked_at_idx
    ON push_token_revocations (revoked_at);
