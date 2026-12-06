-- Sessions: persist end-user binding so dashboards/queries can answer
-- "which sessions belong to user X" without joining audit_events.
--
-- The user binding (id, email, trust) is already stamped on every audit
-- row by 037_audit_user_resource_binding.sql; the sessions table missed
-- it, so the live /sessions view degrades at scale (one agent + N users
-- shows N rows with no user attribution).
--
-- Columns are nullable: pre-existing sessions and service-account flows
-- have no end user. user_trust mirrors the audit_events check.

ALTER TABLE sessions ADD COLUMN IF NOT EXISTS user_id    TEXT;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS user_email TEXT;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS user_trust TEXT
    CHECK (user_trust IS NULL OR user_trust IN ('trusted', 'verified', 'service'));

-- Partial indexes — most rows never carry a user, so a partial index keeps
-- the index small and cheap. tenant_id is the leading column to match the
-- /sessions list query's tenant scope (sessions.rs:805).
CREATE INDEX IF NOT EXISTS idx_sessions_user_email
    ON sessions (tenant_id, user_email)
    WHERE user_email IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_sessions_user_id
    ON sessions (tenant_id, user_id)
    WHERE user_id IS NOT NULL;
