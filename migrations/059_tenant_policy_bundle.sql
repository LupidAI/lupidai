-- Migration 059: GitOps policy bundle mode (Sprint 3.1, Task 3.1).
--
-- Opt-in per-tenant flag that switches the source-of-truth for policies
-- (and MCP server metadata) from direct API writes to a pulled bundle.
-- When `policy_source = 'bundle'`, the `PUT /policies/:agent_id`,
-- `POST /policies/declarative/:agent_id`, `POST /admin/bootstrap`,
-- `POST|PUT|DELETE /mcp/servers/*`, and `POST /policies/proposals`
-- endpoints all return 423 Locked.  The tenant's agentum deployment
-- periodically pulls the configured `policy_bundle_url`, verifies its
-- manifest (and optional SHA-256), and applies it atomically.
--
-- Columns:
--   * policy_source                TEXT        CHECK IN ('api', 'bundle').
--       NULL = inherit deployment default ("api" in practice — there is
--       no config-level default; bundle mode is always opt-in).
--   * policy_bundle_url            TEXT        HTTPS URL of the bundle
--       tarball.  Fetched via `reqwest::Client` with SSRF guard.
--   * policy_bundle_ref            TEXT        Optional git-style ref
--       (branch / tag).  Reserved for a future git-backed puller; the
--       first cut ships with HTTPS tarball pulling only.
--   * policy_bundle_auth_token     TEXT        Optional bearer token for
--       signed-URL pulls (e.g. GitHub release assets, S3 presigned).
--       Encrypted at rest via application layer (root CredentialEncryptor).
--   * policy_bundle_last_commit    TEXT        Commit SHA of the last
--       successfully-applied bundle.  Used to short-circuit idempotent
--       sync ticks.
--   * policy_bundle_last_applied_at TIMESTAMPTZ  Wall-clock time of the
--       last successful apply.  Surfaced in status endpoints.
--   * policy_bundle_last_error     TEXT        Most recent apply error
--       (empty/NULL when the last apply succeeded).  Surfaced in status
--       endpoints so operators can see why sync has stalled without
--       tailing logs.

ALTER TABLE tenant_settings
    ADD COLUMN IF NOT EXISTS policy_source                 TEXT,
    ADD COLUMN IF NOT EXISTS policy_bundle_url             TEXT,
    ADD COLUMN IF NOT EXISTS policy_bundle_ref             TEXT,
    ADD COLUMN IF NOT EXISTS policy_bundle_auth_token      TEXT,
    ADD COLUMN IF NOT EXISTS policy_bundle_last_commit     TEXT,
    ADD COLUMN IF NOT EXISTS policy_bundle_last_applied_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS policy_bundle_last_error      TEXT;

-- CHECK constraint added separately so re-running the migration after a
-- partial apply doesn't fail on a missing column reference.  No named
-- constraint — keeps migration friction low if the valid-value set grows.
ALTER TABLE tenant_settings
    ADD CONSTRAINT tenant_settings_policy_source_chk
        CHECK (policy_source IS NULL OR policy_source IN ('api', 'bundle'));
