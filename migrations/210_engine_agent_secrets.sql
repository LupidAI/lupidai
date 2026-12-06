-- VG-15-S2 (Full P2 — one-token engine): per-agent minted secrets store.
--
-- Full P2 removes the engine's dependence on the shared AGENTUM_OPERATOR_SECRET.
-- At enroll the server mints a per-agent operator-HMAC + service-HMAC secret and
-- returns them inside an Ed25519-signed EngineConfig; the engine then signs its
-- own sync/SSE traffic with these per-agent secrets, so central's shared HMAC
-- never leaves central.
--
-- The audit ingest key is NOT duplicated here — it continues to live in the
-- existing `api_keys` table under the `engine-audit:<agent_id>` label minted by
-- `launcher.rs::mint_engine_audit_key` (P0-S2/P1b). This table holds only the two
-- HMAC secrets that had no home before.
--
-- Encrypt-at-rest: the two secret columns store the AES-256-GCM ciphertext
-- produced by `agentum-identity CredentialEncryptor::encrypt` (the same root-DEK
-- pattern used for proxy tokens / MCP credentials). Plaintext is returned to the
-- engine exactly once (inside the signed EngineConfig) and never read back in
-- plaintext from this table.
--
-- Idempotency / rotation: keyed one-row-per-agent (PRIMARY KEY agent_id). A
-- re-enroll UPSERTs (ON CONFLICT DO UPDATE) rotating the ciphertext + bumping
-- `rotated_at` — mirroring the P0-S2/S4 rotate-not-collide discipline so a legit
-- re-install is not a collision and not treated as an attack.
-- Additive, forward-only, idempotent.

CREATE TABLE IF NOT EXISTS engine_agent_secrets (
    agent_id            TEXT PRIMARY KEY,
    tenant_id           TEXT NOT NULL,
    -- AES-256-GCM ciphertext (CredentialEncryptor::encrypt output; base64).
    operator_secret_enc TEXT NOT NULL,
    service_secret_enc  TEXT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    rotated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Tenant-scoped lookups (and the multi-tenant invariant: never look a row up by
-- agent_id alone across tenants).
CREATE INDEX IF NOT EXISTS engine_agent_secrets_tenant_idx
    ON engine_agent_secrets (tenant_id, agent_id);
