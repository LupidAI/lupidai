-- WS-19: break-glass support.
--
-- Adds the two indexes that the `POST /workspaces/:id/break-glass` and
-- `GET /tenant/break-glass/active` handlers depend on. Both are partial,
-- both key on the `granted_by_email = 'system_break_glass'` marker that
-- distinguishes break-glass-issued role_grants rows from normal grants.
-- That marker string is also declared as `BREAK_GLASS_MARKER` in
-- `crates/agentum-api/src/routes/workspaces.rs` so the literal cannot
-- drift across the four sites (this migration, the re-extension upsert,
-- the list-active query, and the future WS-18 sweeper).
--
-- ── (1) Partial UNIQUE index for the re-extension ON CONFLICT clause ──
-- REQUIRED — without this index, Postgres rejects the upsert in the
-- break_glass handler with "no unique or exclusion constraint matching
-- the ON CONFLICT specification" at runtime. The handler issues:
--
--   INSERT INTO role_grants (...)
--   VALUES (...)
--   ON CONFLICT (tenant_id, grantee_id, scope_kind, scope_id)
--       WHERE granted_by_email = 'system_break_glass'
--       DO UPDATE SET expires_at = EXCLUDED.expires_at
--
-- The conflict-target columns AND the WHERE predicate must match this
-- index EXACTLY. Existing `uq_role_grants_unique` (migration 110:20)
-- covers the wider 6-column key and has no WHERE clause; reusing it
-- would clobber any pre-existing non-break-glass WorkspaceOwner grant
-- the SuperAdmin already had on the same workspace. The partial
-- predicate scopes the conflict to break-glass-issued rows only.
CREATE UNIQUE INDEX IF NOT EXISTS uq_role_grants_break_glass
    ON role_grants (tenant_id, grantee_id, scope_kind, scope_id)
    WHERE granted_by_email = 'system_break_glass';

-- ── (2) Partial regular index for the list-active query fast path ──
-- `GET /tenant/break-glass/active` filters on
-- `granted_by_email = 'system_break_glass'` plus a non-expired check; a
-- partial index limits the read to break-glass-issued rows and keeps the
-- live-grant list fast even as expired rows accumulate (WS-18 will
-- eventually hard-delete those rows, but until then they sit here).
-- Pattern mirrors migrations/128_audit_events_workspace_project.sql.
CREATE INDEX IF NOT EXISTS ix_role_grants_break_glass_active
    ON role_grants (tenant_id, scope_kind, scope_id, expires_at)
    WHERE granted_by_email = 'system_break_glass';
