-- Migration 225 — neutralise the seeded default console operator accounts.
--
-- WHY
-- ---
-- Migrations 021 (`021_operators.sql`) and 023 (`023_seed_superadmin.sql`)
-- INSERT four bootstrap console operators into `operators` with `is_active`
-- true, and both files document the corresponding PLAINTEXT passwords in the
-- migration text itself:
--
--     admin@agentum.local       role=admin        (password in 021's comment)
--     operator@agentum.local    role=operator     (password in 021's comment)
--     viewer@agentum.local      role=viewer       (password in 021's comment)
--     superadmin@agentum.local  role=superadmin   (password in 023's comment)
--
-- Migration 156 (`156_seed_bootstrap_operator_tenant_grants.sql`) then grants
-- each of them a TENANT-SCOPE `role_grants` row (superadmin -> TenantSuperAdmin,
-- admin -> TenantOwner, …), and migration 187 backfills any that 156 missed.
-- The console RBAC plane resolves permissions purely from `role_grants`, so
-- those four identities are fully privileged, and the superadmin one is
-- tenant-crossing.
--
-- Net effect before this migration: any fresh install shipped a publicly
-- documented, fully privileged, tenant-crossing superadmin login. No guard
-- existed anywhere. That is unacceptable for a public source release.
--
-- Migrations here are FORWARD-ONLY and APPEND-ONLY — 021, 023, 156 and 187 are
-- NOT edited. This migration is the compensating forward step.
--
-- WHAT THIS DOES
-- --------------
-- 1. For each of the four seeded identities whose `password_hash` is STILL the
--    published default bcrypt hash from 021/023:
--      - `is_active = false`  -> the login chokepoint
--        (`POST /auth/operator-verify`, `crates/agentum-api/src/routes/auth.rs`)
--        selects `... WHERE LOWER(email) = $1 AND is_active = true AND
--        pending_approval = false`, so the row is never fetched and the request
--        falls through to the constant-time 401 path.
--      - `password_hash = '!'` -> the same intentionally-invalid-bcrypt sentinel
--        already used by `provision_pending_operator_inner` in
--        `crates/agentum-api/src/routes/sdk.rs`. Defence in depth: even if the
--        `is_active` filter were ever bypassed, or an admin re-activated the
--        row, bcrypt verification against `'!'` can never succeed, so the
--        published plaintext password is permanently dead.
--
--    The rows are DEACTIVATED, not DELETED, deliberately: `role_grants`,
--    `audit`-side records and console history reference operators by email, and
--    a soft-disable keeps that history resolvable while removing every path to
--    authentication. `operators` has no inbound FOREIGN KEY, so deletion would
--    also have been safe — soft-disable is chosen for traceability, not because
--    deletion was blocked.
--
-- 2. Removes every `role_grants` row (any scope: tenant, workspace, project)
--    held by those four identities once no ACTIVE operator row remains for the
--    address. This is what actually strips the privilege, since RBAC is
--    resolved from `role_grants` alone and a lingering
--    `TenantSuperAdmin`/`TenantOwner` grant would otherwise be inherited by any
--    future account re-created under the same email.
--
-- DELIBERATELY NOT TOUCHED
-- ------------------------
-- * An operator row whose `password_hash` has ALREADY been rotated away from
--   the published default is left completely alone (both statements are
--   predicated on the published hash / on the absence of an active row). A
--   deployment that legitimately repurposed `admin@agentum.local` with its own
--   password is therefore NOT locked out.
-- * `pending_approval` is left as-is. Setting it would surface these rows in the
--   console "operators awaiting approval" banner, and approval is a single
--   `pending_approval = false` flip that would then look like it had restored a
--   working account. `is_active = false` + the `'!'` hash are the two locks.
-- * The synthetic `admin@lupid.local` workspace-owner placeholder from
--   migrations 115/122 is NOT touched: it has no `operators` row and therefore
--   no credential. It remains the fresh-install default-workspace ownership
--   fallback.
--
-- OPERATIONAL CONSEQUENCE — READ THIS
-- -----------------------------------
-- After this migration a FRESH install has NO usable console login out of the
-- box. That is the intended security posture, but it means first-run access
-- must be provisioned explicitly. `lupid operator create` goes through the
-- authenticated API and so cannot bootstrap the first account by itself. Until
-- a first-run bootstrap path exists (an operator-supplied password via env at
-- first start, or a direct-to-database `lupid operator bootstrap`), the first
-- account must be inserted out-of-band with a locally generated bcrypt hash,
-- plus a matching tenant-scope `role_grants` row. See SECURITY.md / the install
-- docs.
--
-- PORTABILITY
-- -----------
-- Plain ANSI SQL: no `DO $$` block, no `::type` casts, no Postgres-only
-- functions. `grantee_kind = 'operator'` compares the `grantee_kind_t` enum
-- against an untyped literal, which Postgres resolves without an explicit cast.
-- Note that this directory as a whole is Postgres-only from migration 110
-- onward (`CREATE TYPE ... AS ENUM`, `gen_random_uuid()`), so no SQLite target
-- is regressed here. Not ClickHouse — the audit store evolves via
-- `ClickHouseAuditStore::ensure_schema()`, never through `migrations/`.
--
-- IDEMPOTENCE
-- -----------
-- Both statements are set-based UPDATE/DELETE with fully-qualifying predicates.
-- Re-running affects zero rows, and running against a database where these
-- accounts were never present affects zero rows.

-- 1. Disable the seeded accounts and burn the published password hashes.
UPDATE operators
SET password_hash = '!',
    is_active     = false,
    updated_at    = CURRENT_TIMESTAMP
WHERE LOWER(email) IN (
        'admin@agentum.local',
        'operator@agentum.local',
        'viewer@agentum.local',
        'superadmin@agentum.local'
      )
  -- Only rows still carrying the default hash published in 021/023. Rotated
  -- passwords are left untouched so a real deployment is not locked out.
  AND password_hash IN (
        '$2b$10$yv4UZblLxbD5oYF9rLObFulycEFTL5eS6x4YznxHQeCJeCsp/PxJa',
        '$2b$10$m6KvqSELeAwq3o.fQx8TZ.Fs9z1jtDitPNFY6cjuNOa7vxl76MVym',
        '$2b$10$V.F8QLnZFURHWHkqctXrA.5WEKoHmYETfUjeJjxAqlyww/7i.PT0C',
        '$2b$10$knl4Lyh07ubBwdyTB3XYI.kA1ZnEYuSTEKPalGuGJn1kuGzjxHuj2'
      );

-- 2. Strip the RBAC grants seeded by migrations 156/187 (and any workspace or
--    project grant from 115/122) for those identities, but ONLY where no active
--    operator row remains for the address — i.e. exactly the rows disabled
--    above, plus any orphaned grant left behind by a manual deletion.
DELETE FROM role_grants
WHERE grantee_kind = 'operator'
  AND LOWER(grantee_id) IN (
        'admin@agentum.local',
        'operator@agentum.local',
        'viewer@agentum.local',
        'superadmin@agentum.local'
      )
  AND NOT EXISTS (
        SELECT 1
        FROM operators o
        WHERE LOWER(o.email) = LOWER(role_grants.grantee_id)
          -- Tenant-scoped: migration 027 dropped the global UNIQUE(email) in
          -- favour of UNIQUE(tenant_id, email), so the same address can exist in
          -- several tenants. Without this predicate one tenant that had rotated
          -- its password would preserve the seeded grants in EVERY other tenant.
          AND o.tenant_id = role_grants.tenant_id
          AND o.is_active = true
      );
