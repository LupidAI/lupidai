-- Sprint 1.1 Task 1.1.1: Add user identity and resource binding columns
-- to audit_events for per-user and per-resource compliance queries (G1, G40).

ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS user_id    TEXT;
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS user_email TEXT;
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS user_trust TEXT CHECK (user_trust IN ('trusted', 'verified', 'service'));
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS resource_id TEXT;

CREATE INDEX IF NOT EXISTS idx_audit_user_email ON audit_events(user_email) WHERE user_email IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_audit_resource_id ON audit_events(resource_id) WHERE resource_id IS NOT NULL;
