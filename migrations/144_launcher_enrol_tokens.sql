-- Migration 136: project-scoped launcher enrol tokens (WS-MC-10).
--
-- WS-MC-10 mints one-time plaintext enrol tokens bound to a (tenant,
-- workspace, project) tuple. The launcher then runs
-- `agentum-cli launcher start --enrol-token=...` and joins that exact
-- project. We extend the existing `api_keys` table rather than spinning
-- up a sibling `device_enrol_tokens` table because:
--   * Argon2 verification, fingerprint, label, expiry, revoke, rotate,
--     ip_allow_cidrs already exist there — duplicating them would force
--     us to fork the auth middleware to recognise both shapes.
--   * The cache (`db_api_key_cache`) is keyed on `api_keys.id`; adding a
--     second source-of-truth doubles the invalidation surface.
--   * `purpose` discriminates: `'agent'` (existing, default) for the
--     classic operator/admin/SDK keys; `'launcher_enrol'` for the new
--     one-time tokens. Callers that want only launcher tokens filter
--     `WHERE purpose = 'launcher_enrol'`.
--
-- New columns are nullable + defaulted so existing rows continue to
-- read as `purpose='agent'`, `enrol_scope=NULL`, `workspace_id=NULL`,
-- `project_id=NULL`.

ALTER TABLE api_keys
    ADD COLUMN IF NOT EXISTS purpose      TEXT NOT NULL DEFAULT 'agent';

ALTER TABLE api_keys
    ADD COLUMN IF NOT EXISTS enrol_scope  TEXT;

ALTER TABLE api_keys
    ADD COLUMN IF NOT EXISTS workspace_id UUID;

ALTER TABLE api_keys
    ADD COLUMN IF NOT EXISTS project_id   UUID;

-- Lookup index for the launcher's `agentum-cli launcher start
-- --enrol-token=...` path: given a plaintext key, the fingerprint
-- lookup is already covered by the existing `idx_api_keys_fingerprint`
-- (migration 048). The new index here accelerates the operator-facing
-- "list enrol tokens for this project" view used by WS-MC-FE-03.
CREATE INDEX IF NOT EXISTS idx_api_keys_project_enrol
    ON api_keys (tenant_id, project_id, purpose)
    WHERE purpose = 'launcher_enrol' AND revoked_at IS NULL;
