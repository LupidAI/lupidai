-- S2-A05 — `approval_keys` table: per-tenant Ed25519 keypairs for signed
-- approval decisions.
--
-- Lives in a separate table from `approval_decisions` so key rotation is
-- independent of decision storage:
--   * `rotated_at IS NULL AND revoked_at IS NULL` = active. At most one
--     such row per tenant (enforced by the partial unique index below).
--   * `rotated_at IS NOT NULL` = retired. The key still verifies historical
--     signatures it produced, but new signing operations choose the active
--     key.
--   * `revoked_at IS NOT NULL` = compromised. Verification of signatures
--     produced by this key fails (S2-F13).
--
-- The private key is KMS-wrapped via the same `LocalKmsProvider` / future
-- per-tenant KMS surface used by `actor_pseudonyms` (S2-A03). The
-- `kms_key_id` column records which key generation produced the wrapping
-- so a future M10 rotation pass can unwrap and re-wrap deterministically.
-- No FK on `kms_key_id` by design: it is a free-text reference into the
-- customer KMS (or the sentinel `"local-aes-gcm"` at MVP-1).
--
-- The `public_key` octet-length check pins Ed25519's 32-byte public-key
-- shape at the DB layer so a malformed insert is rejected loudly rather
-- than silently storing a key that can never verify a signature.
--
-- See `.claude/plan/issues/S2-A05-approval-keys.md` for the spec.

CREATE TABLE IF NOT EXISTS approval_keys (
    key_id                  UUID PRIMARY KEY,
    tenant_id               UUID NOT NULL,
    -- Ed25519 public key, always exactly 32 bytes.
    public_key              BYTEA NOT NULL,
    -- AES-256-GCM ciphertext of the 32-byte private key:
    -- 12-byte nonce || ciphertext || 16-byte tag.
    encrypted_private_key   BYTEA NOT NULL,
    -- Reference into the customer KMS. Sentinel `"local-aes-gcm"` at
    -- MVP-1 (LocalKmsProvider); real key ARN / resource name at M10.
    kms_key_id              TEXT NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- Non-NULL = retired. Retired keys still verify the signatures they
    -- previously produced.
    rotated_at              TIMESTAMPTZ,
    -- Non-NULL = compromised. Signatures from this key fail verification.
    revoked_at              TIMESTAMPTZ,

    CONSTRAINT approval_keys_public_key_len_chk
        CHECK (octet_length(public_key) = 32),
    -- A key can be retired before it is revoked (rotated_at <= revoked_at).
    -- Allow either or neither set independently; only disallow a row whose
    -- revoked timestamp pre-dates its retired timestamp.
    CONSTRAINT approval_keys_rotation_order_chk
        CHECK (rotated_at IS NULL OR revoked_at IS NULL OR rotated_at <= revoked_at)
);

-- At most one active key per tenant. The partial predicate is the truth
-- value of "still usable for new signing operations". `create()` relies on
-- this constraint to surface the second-insert race as a unique violation
-- (SQLSTATE 23505) which the DAO maps to `AgentumError::Conflict`.
CREATE UNIQUE INDEX IF NOT EXISTS approval_keys_active_idx
    ON approval_keys (tenant_id)
    WHERE rotated_at IS NULL AND revoked_at IS NULL;

-- Lookup helper for `list_for_tenant_with_status`: newest first.
CREATE INDEX IF NOT EXISTS approval_keys_tenant_idx
    ON approval_keys (tenant_id, created_at DESC);
