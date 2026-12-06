-- Migration 052: Per-tenant audit HMAC salt and key hierarchy
-- (Sprint 2.5.1, Task 2.5.1.2).
--
-- The 2.5.1.1 masking pipeline (`crates/agentum-audit/src/pipeline.rs`) ships
-- with a single global HMAC salt that every tenant shares. That means tenant
-- A's `hmac-sha256(alice@corp.com)` equals tenant B's — correlation across
-- tenant boundaries becomes trivial by anyone with query access to both
-- audit streams. Per-tenant salts break that correlation.
--
-- This table also stores each tenant's Data Encryption Key (DEK) used for
-- the reversible `encrypt` / `tokenize` masking modes (stubbed in 2.5.1.1;
-- the DEK plumbing lands here so 2.5.1.3 and the GDPR crypto-shred work
-- (2.5.3.3) can switch them on without another migration).
--
-- Envelope encryption. The DEK is stored ciphertext-at-rest, wrapped by
-- the root `AGENTUM_ENCRYPTION_KEY_HEX` via AES-256-GCM
-- (`CredentialEncryptor::encrypt`). To use a DEK: fetch row → unwrap DEK
-- with root key → apply DEK to field. Rotating the root key still requires
-- re-encrypting each row's `dek_enc`; rotating the per-tenant DEK only
-- re-encrypts that one row.
--
-- Storage. `hmac_salt` and `dek_enc` are TEXT (hex-encoded and
-- base64(nonce||ciphertext) respectively) rather than BYTEA because sqlx::Any
-- has no reliable Option<Vec<u8>> codec across PostgreSQL and SQLite (matches
-- the precedent from migrations 033, 038, 040).
--
-- Rotation. `POST /admin/tenant-audit-keys/:tenant_id/rotate` generates a
-- fresh salt + DEK, bumps `dek_version`, and stamps `rotated_at`. Old audit
-- rows written before rotation keep the HMAC values they were stored with
-- (we never re-mask historical data) — operators who need to correlate
-- pre-rotation records against post-rotation inputs must do so against the
-- previous salt, kept available via a `dek_version` column on each audit
-- row (future work; out of 2.5.1.2 scope).
--
-- Auto-provision. Tenants get a row lazily the first time one of their
-- events flows through the pipeline; no one has to mint keys up-front.
-- The `ON CONFLICT DO NOTHING` insert race is handled by a follow-up
-- SELECT in the provider.

CREATE TABLE IF NOT EXISTS tenant_audit_keys (
    tenant_id    TEXT        PRIMARY KEY REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    -- Hex-encoded 32-byte random salt. Treated as a shared secret of the
    -- deployment tenant pair (API process + DB); leaking it lets an attacker
    -- with a guessed plaintext verify HMAC equality.
    hmac_salt    TEXT        NOT NULL,
    -- base64(nonce||ciphertext) of the 32-byte DEK, wrapped by the root
    -- encryption key. Never returned to any API response; only used to
    -- unwrap the DEK in the pipeline.
    dek_enc      TEXT        NOT NULL,
    -- Monotonic counter incremented on each rotation. Stays at 1 for the
    -- lifetime of an unrotated tenant.
    dek_version  INTEGER     NOT NULL DEFAULT 1,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    rotated_at   TIMESTAMPTZ
);
