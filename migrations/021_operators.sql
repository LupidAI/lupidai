-- Migration 021: Persistent operator store for multi-tenant user management.
--
-- Stores dashboard operator accounts with per-tenant scoping.
-- SuperAdmin operators (role = 'superadmin') are scoped to the system tenant
-- and can access all tenants. Regular operators are scoped to their own tenant.
--
-- This table is the authoritative store for all operator accounts from this
-- migration onwards. The file-backed dashboard-users.json in the Next.js layer
-- is kept for backward-compat login and is seeded here.

CREATE TABLE IF NOT EXISTS operators (
    operator_id   TEXT NOT NULL PRIMARY KEY,
    tenant_id     TEXT NOT NULL,
    email         TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    full_name     TEXT NOT NULL DEFAULT '',
    role          TEXT NOT NULL DEFAULT 'viewer',
    -- 1 = active, 0 = deactivated (soft delete)
    is_active     INTEGER NOT NULL DEFAULT 1,
    created_by    TEXT,        -- email of the operator who created this account
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    UNIQUE(email)
);

-- Index for tenant-scoped queries (most common access pattern)
CREATE INDEX IF NOT EXISTS idx_operators_tenant        ON operators(tenant_id);
-- Index for login lookup by email
CREATE INDEX IF NOT EXISTS idx_operators_email         ON operators(email);
-- Covering index for tenant + active status (list-active-operators-in-tenant)
CREATE INDEX IF NOT EXISTS idx_operators_tenant_active ON operators(tenant_id, is_active);
-- Index for role-based queries (e.g. find all superadmins)
CREATE INDEX IF NOT EXISTS idx_operators_role          ON operators(role);

-- Seed the three default bootstrap operators from dashboard-users.json.
-- Password hashes match the bcrypt hashes hardcoded in the Next.js bootstrap:
--   admin123    → $2b$10$yv4UZblLxbD5oYF9rLObFulycEFTL5eS6x4YznxHQeCJeCsp/PxJa
--   operator123 → $2b$10$m6KvqSELeAwq3o.fQx8TZ.Fs9z1jtDitPNFY6cjuNOa7vxl76MVym
--   viewer123   → $2b$10$V.F8QLnZFURHWHkqctXrA.5WEKoHmYETfUjeJjxAqlyww/7i.PT0C
INSERT INTO operators
    (operator_id, tenant_id, email, password_hash, full_name, role, is_active, created_by, created_at, updated_at)
VALUES
    ('usr_admin',
     '00000000-0000-0000-0000-000000000001',
     'admin@agentum.local',
     '$2b$10$yv4UZblLxbD5oYF9rLObFulycEFTL5eS6x4YznxHQeCJeCsp/PxJa',
     'Default Admin',
     'admin',
     1,
     'system',
     '2024-01-01T00:00:00.000Z',
     '2024-01-01T00:00:00.000Z'),
    ('usr_operator',
     '00000000-0000-0000-0000-000000000001',
     'operator@agentum.local',
     '$2b$10$m6KvqSELeAwq3o.fQx8TZ.Fs9z1jtDitPNFY6cjuNOa7vxl76MVym',
     'Test Operator',
     'operator',
     1,
     'system',
     '2024-01-01T00:00:00.000Z',
     '2024-01-01T00:00:00.000Z'),
    ('usr_viewer',
     '00000000-0000-0000-0000-000000000001',
     'viewer@agentum.local',
     '$2b$10$V.F8QLnZFURHWHkqctXrA.5WEKoHmYETfUjeJjxAqlyww/7i.PT0C',
     'Test Viewer',
     'viewer',
     1,
     'system',
     '2024-01-01T00:00:00.000Z',
     '2024-01-01T00:00:00.000Z')
ON CONFLICT(operator_id) DO NOTHING;
