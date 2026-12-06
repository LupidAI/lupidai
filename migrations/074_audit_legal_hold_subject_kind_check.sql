-- Migration 074: Add CHECK constraint on audit_legal_holds.subject_kind.
--
-- Migration 066 added the `subject_kind` column with a comment documenting
-- the allowed values ('tenant' | 'agent' | 'user' | 'session' | 'trace')
-- but did not enforce them at the DB level. Without a CHECK constraint, a
-- bug in the API layer (or a direct SQL injection) could insert an arbitrary
-- subject_kind, causing legal-hold evaluations in the erasure and retention
-- engines to silently never match (since they compare subject_kind exactly).
--
-- This migration adds the constraint retroactively. Any existing rows with
-- invalid subject_kind values will cause the ADD CONSTRAINT to fail — which
-- is intentional: it surfaces data corruption that should be investigated
-- before the constraint is applied (use NOT VALID + VALIDATE CONSTRAINT if
-- you need a non-blocking backfill).

ALTER TABLE audit_legal_holds
    ADD CONSTRAINT chk_audit_legal_holds_subject_kind
    CHECK (subject_kind IN ('tenant', 'agent', 'user', 'session', 'trace'));
