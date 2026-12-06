-- [Q4] Flip `tenant_settings.audit_ingest_require_freshness` default to ON.
--
-- The replay-attack prevention gate at
-- `crates/agentum-api/src/routes/audit_ingest.rs::check_freshness_headers`
-- reads this column to decide whether `/audit/ingest{,/batch}` callers must
-- carry `X-Agentum-Nonce` + `X-Agentum-Timestamp` headers. Prior to this
-- migration the column shipped DEFAULT FALSE (opt-in), introduced as
-- nullable + NOT NULL by `077_tenant_settings_anchor_and_ingest.sql`.
--
-- Decision (product owner, 2026-06-08, Q4): flip both SDK and central in one
-- release while there are no live customers. New tenants get replay
-- protection by default; on-prem operators inherit it on upgrade; per-tenant
-- opt-out remains available for backward-compat with custom integrations.
--
-- Operators wanting the legacy opt-in behaviour must explicitly set
--   UPDATE tenant_settings SET audit_ingest_require_freshness = FALSE
--   WHERE tenant_id = '<their-tenant-uuid>';
-- AFTER this migration runs (the UPDATE below intentionally flips OFF rows
-- forward to ON; pair the operator opt-out with an SDK that does NOT send
-- the freshness headers).
--
-- Forward-only per `.claude/rules/migrations.md`. The UPDATE clause is
-- idempotent: it targets NULL / FALSE rows only, so re-applying the
-- migration (or running it on a partially-flipped DB) is a no-op for rows
-- already TRUE.

ALTER TABLE tenant_settings
    ALTER COLUMN audit_ingest_require_freshness SET DEFAULT TRUE;

UPDATE tenant_settings
SET audit_ingest_require_freshness = TRUE
WHERE audit_ingest_require_freshness IS NULL
   OR audit_ingest_require_freshness = FALSE;

COMMENT ON COLUMN tenant_settings.audit_ingest_require_freshness IS
    'When true (default as of Q4 / migration 162), `/audit/ingest{,/batch}` requires X-Agentum-Nonce + X-Agentum-Timestamp headers and rejects replays within the 5-minute window. Set FALSE per-tenant for custom audit shippers that cannot supply the headers.';
