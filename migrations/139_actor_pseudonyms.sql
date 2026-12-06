-- S2-A03 — `actor_pseudonyms` table: KMS-encrypted PII side-mapping.
--
-- Resolves the GDPR Article 17 vs hash-chain immutability contradiction.
-- The `revision_events` chain references opaque pseudonym IDs (formatted
-- `actor:p_<uuid>` via `agentum-revisions::pseudonym`). The mapping from
-- pseudonym → encrypted PII (OIDC subject, email, display name) lives
-- only here.
--
-- Article 17 erasure = NULL out the `encrypted_*` columns + set
-- `erased_at`. The chain's `row_hash` never referenced the encrypted
-- bytes, so erasure preserves chain validity. After erasure the row
-- still exists (so the chain's actor pointer resolves to a tombstone
-- shape rather than dangling) but the link from pseudonym → human is
-- broken: there is no surviving ciphertext to decrypt.
--
-- KMS:
--   * MVP-1 backing: `LocalKmsProvider` (process-wide root key from
--     `AGENTUM_ENCRYPTION_KEY_HEX`). Stored `kms_key_id = "local-aes-gcm"`.
--   * M10 ships true per-tenant DEKs; the column is the swap point.
--
-- No FK from `revision_events.actor` to this table by design: the chain
-- stays valid even when a row here is erased.
--
-- See `.claude/plan/issues/S2-A03-actor-pseudonyms.md` for the spec.

CREATE TABLE IF NOT EXISTS actor_pseudonyms (
    pseudonym_id            UUID PRIMARY KEY,
    tenant_id               UUID NOT NULL,
    -- AES-256-GCM ciphertext: 12-byte nonce || ciphertext || 16-byte tag.
    -- Never NULL while the row is active; NULL only after erasure.
    encrypted_oidc_subject  BYTEA,
    encrypted_email         BYTEA,
    encrypted_display_name  BYTEA,
    -- Sentinel identifying which KMS key was used to encrypt the
    -- columns above. `"local-aes-gcm"` for the MVP-1 LocalKmsProvider;
    -- later real per-tenant KMS keys (M10) carry their own identifiers
    -- so an envelope-rotation pass knows which rows to re-wrap.
    kms_key_id              TEXT NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- Tombstone marker. NULL = active row; non-NULL = Article 17 erased.
    erased_at               TIMESTAMPTZ
);

-- Per-tenant lookup.
CREATE INDEX IF NOT EXISTS actor_pseudonyms_tenant_idx
    ON actor_pseudonyms (tenant_id);

-- Partial index over active rows only. Used by `list_for_tenant` and by
-- the `create_or_get` idempotency lookup (which must skip tombstones).
CREATE INDEX IF NOT EXISTS actor_pseudonyms_active_idx
    ON actor_pseudonyms (tenant_id)
    WHERE erased_at IS NULL;
