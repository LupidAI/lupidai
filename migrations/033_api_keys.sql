-- Migration 033: Runtime-managed management API keys.
--
-- Provisioning model for SDK/service callers:
--   * YAML-configured keys (agentum.yaml `api_keys:` list) remain the BOOTSTRAP
--     path — they cover the very first operator login and the initial DB seed.
--   * This table is the AUTHORITATIVE runtime store. SuperAdmins mint, list,
--     and revoke keys via `POST/GET/DELETE /api/v1/admin/api-keys`, returning
--     the plaintext key EXACTLY ONCE on creation. Only the Argon2 PHC hash is
--     ever persisted.
--   * The API auth middleware checks YAML keys first (fast constant hash-list)
--     then falls through to this table. A small in-process LRU caches
--     `plaintext -> identity` for 60s to keep the hot path ≤ a µs-level lookup
--     (Argon2 verification is ~25 ms uncached).
--
-- Revocation is by setting `revoked_at`; rows are never deleted so a revoked
-- key remains auditable after the fact.

CREATE TABLE IF NOT EXISTS api_keys (
    id            TEXT NOT NULL PRIMARY KEY,
    tenant_id     TEXT NOT NULL,
    role          TEXT NOT NULL,
    email         TEXT NOT NULL,
    -- Argon2 PHC string (contains salt + params + hash). Never stores plaintext.
    argon2_hash   TEXT NOT NULL,
    created_by    TEXT,
    created_at    TEXT NOT NULL,
    -- Soft-delete / revocation timestamp. NULL = active.
    revoked_at    TEXT,
    -- Last time this key successfully authenticated. Updated best-effort on hit.
    last_used_at  TEXT,
    -- Role must match the operator role grammar.
    CHECK (role IN ('viewer', 'operator', 'admin', 'superadmin'))
);

-- Tenant-scoped listing & active-key lookup (primary admin UI query).
CREATE INDEX IF NOT EXISTS idx_api_keys_tenant_revoked
    ON api_keys (tenant_id, revoked_at);

-- Auth hot path iterates only active keys. A partial index would be ideal on
-- Postgres, but the test fixture runs on a SQLite-flavoured schema driver, so
-- we keep the plain composite index. Row counts are expected to be small
-- (10s–100s) so a scan of active-only rows is ~sub-ms.
CREATE INDEX IF NOT EXISTS idx_api_keys_revoked
    ON api_keys (revoked_at);
