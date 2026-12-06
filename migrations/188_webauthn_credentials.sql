-- CAPSTONE-WEBAUTHN — `webauthn_credentials` table: enrolled passkey /
-- hardware authenticators bound to an operator+tenant.
--
-- Backs the `client_attested` revision-approval attestation class. An
-- operator enrolls an authenticator once (registration ceremony), then
-- proves possession of it at every `client_attested` approval (assertion
-- ceremony). Each row is the durable record of one enrolled credential.
--
-- Scoping & SoD:
--   * A credential is bound to `(tenant_id, operator_subject)`. At approve
--     time the verifier requires the resolved credential's `operator_subject`
--     to equal the session operator's subject, so operator X can never
--     approve by replaying operator Y's authenticator output.
--   * `operator_subject` is the operator's stable subject. MVP-1 uses the
--     operator email (matching the synthetic-OIDC-subject seam already used
--     by `actor_pseudonyms` at the revisions approve handler). When a real
--     OIDC subject lands on the operator session, migrate this column in
--     lockstep.
--
-- The `credential_json` column is the source of truth the `webauthn-rs`
-- library round-trips (it serialises the COSE key + counter + flags inside
-- a `Passkey`). The broken-out columns (`credential_id`, `cose_public_key`,
-- `sign_count`, `aaguid`, `transports`) exist for indexing and human /
-- audit inspection; the library always re-reads `credential_json`.
--
-- See `.claude/plan/issues/CAPSTONE-WEBAUTHN-CLIENT-ATTESTED.md` for the spec.

CREATE TABLE IF NOT EXISTS webauthn_credentials (
    -- Our surrogate primary key (the authenticator-issued `credential_id`
    -- is variable-length BYTEA and not a convenient PK).
    credential_pk     UUID PRIMARY KEY,
    tenant_id         UUID NOT NULL,
    -- Stable operator subject. MVP-1 = operator email.
    operator_subject  TEXT NOT NULL,
    -- Raw WebAuthn credential id (authenticator-issued); variable length.
    credential_id     BYTEA NOT NULL,
    -- COSE public key bytes (serialised). Stored verbatim so verification /
    -- inspection replays without re-deriving from `credential_json`.
    cose_public_key   BYTEA NOT NULL,
    -- Monotonic anti-clone counter. Bumped on every successful assertion.
    sign_count        BIGINT NOT NULL DEFAULT 0,
    aaguid            BYTEA,
    transports        TEXT[],
    -- Full serialised `Passkey` (COSE key + counter + flags). The
    -- library's round-trip source of truth.
    credential_json   JSONB NOT NULL,
    label             TEXT,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at      TIMESTAMPTZ,
    -- Non-NULL = revoked / disabled. Revoked credentials never satisfy an
    -- approval assertion.
    revoked_at        TIMESTAMPTZ,

    CONSTRAINT webauthn_credentials_signcount_nonneg CHECK (sign_count >= 0)
);

-- Cross-tenant uniqueness (migrations.md rule 8): a credential id is unique
-- within a tenant. Including `tenant_id` lets the same physical authenticator
-- (in principle) be enrolled in two tenants without collision.
CREATE UNIQUE INDEX IF NOT EXISTS webauthn_credentials_tenant_cred_idx
    ON webauthn_credentials (tenant_id, credential_id);

-- Owner lookup for the settings list + the per-operator assertion
-- `allowCredentials` build. Only non-revoked credentials participate.
CREATE INDEX IF NOT EXISTS webauthn_credentials_owner_idx
    ON webauthn_credentials (tenant_id, operator_subject)
    WHERE revoked_at IS NULL;
