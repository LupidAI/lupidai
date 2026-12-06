-- Migration 061: Audit integrity signing (Sprint 2.6.2.2).
--
-- Adds Ed25519 signing infrastructure to the audit integrity chain:
--
-- 1. `audit_integrity_keys` — public-key registry. The `DbIntegritySigner`
--    mints one Ed25519 key pair per tenant per process lifetime and writes
--    the public key here so external auditors can verify offline. Private keys
--    live in process memory only (never persisted to Postgres).
--
-- 2. Signature columns on `audit_integrity` — every row written after this
--    migration carries an Ed25519 signature over the row's canonical bytes
--    (tenant_id, merkle_root, previous_root, event_count, first_ts, last_ts,
--    event_ids — NUL-separated, "row-v1" version prefix). Rows written before
--    this migration have NULL in these columns and fall back to merkle-only
--    verification.
--
-- Compliance: SOC 2 CC7.2 (detection of unauthorized changes), HIPAA
-- §164.312(b) (audit controls with cryptographic integrity evidence).

-- Public-key registry for the audit integrity signing service.
-- One row per (tenant, key_id). Keys are rotated by minting a new pair
-- on process restart; old rows are retained so old signatures remain
-- verifiable even after rotation.
CREATE TABLE IF NOT EXISTS audit_integrity_keys (
    key_id          TEXT        PRIMARY KEY,
    tenant_id       TEXT        NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    -- PEM-encoded Ed25519 public key. Format:
    -- -----BEGIN ED25519 PUBLIC KEY-----
    -- <base64(raw 32-byte key)>
    -- -----END ED25519 PUBLIC KEY-----
    public_key_pem  TEXT        NOT NULL,
    -- When this key was minted (not when it was last used — keys are
    -- process-lifetime and do not track usage).
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Lookup: "which keys does tenant T have available for verification?"
CREATE INDEX IF NOT EXISTS idx_audit_integrity_keys_tenant
    ON audit_integrity_keys (tenant_id, created_at DESC);

-- Add Ed25519 signature columns to audit_integrity rows.
-- NULL means the row predates this migration (merkle-only batch).
ALTER TABLE audit_integrity
    ADD COLUMN IF NOT EXISTS signature       TEXT,
    ADD COLUMN IF NOT EXISTS signing_key_id  TEXT,
    ADD COLUMN IF NOT EXISTS signed_at       TIMESTAMPTZ;

-- Foreign-key hint for integrity_keys lookup (advisory — not enforced because
-- key rows may be pruned independently of batch rows in some deployments).
CREATE INDEX IF NOT EXISTS idx_audit_integrity_signing_key
    ON audit_integrity (signing_key_id)
    WHERE signing_key_id IS NOT NULL;
