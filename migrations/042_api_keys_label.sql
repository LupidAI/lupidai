-- Migration 042: API key label for bulk-bootstrap idempotency (Sprint 1.6.1).
--
-- `admin.bootstrap()` dedupes minted keys by label so Terraform / IaC callers
-- can re-run the same bootstrap spec without creating duplicate keys per
-- apply. Labels are optional (NULL when unused) and unique per-tenant.

ALTER TABLE api_keys ADD COLUMN label TEXT;

-- Partial unique index: enforces at most one non-revoked key per
-- (tenant_id, label). Revoked keys keep their label so audit trails remain
-- intact; the partial predicate lets re-bootstrap after revocation mint a
-- fresh key with the same label.
CREATE UNIQUE INDEX IF NOT EXISTS idx_api_keys_tenant_label_active
    ON api_keys (tenant_id, label)
    WHERE label IS NOT NULL AND revoked_at IS NULL;
