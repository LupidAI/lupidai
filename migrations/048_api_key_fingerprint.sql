-- Migration 048: API key fingerprint index for O(1) verification
-- (production blocker — prevents PG pool exhaustion under auth bursts).
--
-- Background. `verify_db_api_key` (`crates/agentum-api/src/middleware/auth.rs`)
-- must iterate every active `api_keys` row on cache miss, running an Argon2
-- verify against each one. The iteration is deliberate: short-circuiting on a
-- match would leak match-position via response-time timing. At ~25–30 ms per
-- Argon2 verify the cost grows linearly with the number of active keys; once
-- a tenant accumulates >40–50 active keys, a cold-cache burst can hold pool
-- connections long enough to exhaust the 20-slot pool (3 s acquire timeout)
-- and cause the API process to panic-exit with "pool timed out while waiting
-- for an open connection".
--
-- Fix. Add a deterministic fingerprint derived from the plaintext key and
-- index it. Callers compute the same fingerprint from the plaintext they
-- present, which narrows the candidate set to ~1 row before the Argon2 pass.
--
-- Timing safety. The fingerprint is a SHA-256 function of the plaintext the
-- caller sent us — it is NOT derived from the stored Argon2 hash. An attacker
-- already knows the plaintext they are probing, so narrowing by fingerprint
-- reveals nothing new; position within the (typically single-row) candidate
-- set still cannot be inferred via timing because we still iterate every
-- matched row to completion.
--
-- Back-compat. Legacy rows with NULL `key_fingerprint` (inserted before this
-- migration) continue to work via a fallback O(N) scan over the NULL subset.
-- Once legacy keys are rotated (Sprint 1.2.4) their replacements land with a
-- populated fingerprint and move to the fast path automatically. Operators
-- who want the fast path immediately can rotate all in-use keys.

ALTER TABLE api_keys
    ADD COLUMN IF NOT EXISTS key_fingerprint TEXT;

-- Partial index: we only ever look up active (non-revoked) rows. Postgres
-- ignores NULL fingerprints in equality searches, so the index stays compact
-- and lookups by a populated fingerprint are effectively O(log N).
CREATE INDEX IF NOT EXISTS idx_api_keys_fingerprint_active
    ON api_keys (key_fingerprint)
    WHERE revoked_at IS NULL;
