-- Migration 023: Seed the default superadmin bootstrap operator.
--
-- SuperAdmin role was introduced in migration 021 but the seed account was
-- not included there. This migration adds it idempotently so existing
-- deployments gain the superadmin account on next startup.
--
-- Credentials: superadmin@agentum.local / superadmin123
-- Hash:        bcrypt cost=10
--   superadmin123 → $2b$10$knl4Lyh07ubBwdyTB3XYI.kA1ZnEYuSTEKPalGuGJn1kuGzjxHuj2

INSERT INTO operators
    (operator_id, tenant_id, email, password_hash, full_name, role, is_active, created_by, created_at, updated_at)
VALUES
    ('usr_superadmin',
     '00000000-0000-0000-0000-000000000001',
     'superadmin@agentum.local',
     '$2b$10$knl4Lyh07ubBwdyTB3XYI.kA1ZnEYuSTEKPalGuGJn1kuGzjxHuj2',
     'Super Admin',
     'superadmin',
     1,
     'system',
     '2024-01-01T00:00:00.000Z',
     '2024-01-01T00:00:00.000Z')
ON CONFLICT(operator_id) DO NOTHING;
