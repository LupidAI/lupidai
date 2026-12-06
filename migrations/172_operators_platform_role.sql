-- Migration 172: orthogonal platform-role marker on operators (RBAC-03d / GR-45).
--
-- RBAC-03a derives the platform authority (None/Support/Auditor/SuperAdmin) at
-- request time from the verified HMAC/OIDC role string — that live value is the
-- ONLY thing the auth hot path trusts (mirrors how `operators.role` is bypassed
-- at request time). This column is the persisted projection of that authority,
-- used by the operator-management UI, audit, and the RBAC-03d open-window WARN
-- probe (`warn_if_platform_operators_unverified`). DO NOT read it on the auth
-- hot path.
--
-- Postgres only — no ClickHouse syntax (the audit store evolves via
-- `ClickHouseAuditStore::ensure_schema()`, never here).

ALTER TABLE operators
    ADD COLUMN IF NOT EXISTS platform_role TEXT NOT NULL DEFAULT 'none'
    CHECK (platform_role IN ('none','support','auditor','superadmin'));

-- Backfill: existing superadmin rows get the platform marker. Nothing else
-- changes — support/auditor were not previously expressible as a separate
-- column, so they default to 'none' until the operator-management UI sets them.
UPDATE operators SET platform_role = 'superadmin' WHERE role = 'superadmin';
