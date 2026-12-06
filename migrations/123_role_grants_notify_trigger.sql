-- WS-06a: Move `agentum_role_grants_reload` pg_notify emission from app code
-- into Postgres triggers so every writer (route handler, CLI, backfill,
-- future SSO sync, ops queries) is covered regardless of code path.
--
-- Channel constant: `crates/agentum-authz/src/policy.rs:341::ROLE_GRANTS_RELOAD_CHANNEL`
-- Bridge:           `crates/agentum-api/src/policy_reload_bridge.rs:296::run_role_grants_reload_bridge`
--                   (calls `EffectiveActionsCache::invalidate_all()` on every notify).
--
-- Precedent: this follows `migrations/094_cedar_policies.sql:113-126`
-- (`cedar_policies_notify_aiud`) where pg_notify was moved from app code
-- into a trigger for the same correctness reason — eliminate writer-side
-- drift.
--
-- DIVERGENCE from migration 094: we use `FOR EACH STATEMENT` (not ROW)
-- because our payload is empty — the bridge calls `invalidate_all()`
-- regardless of payload, so per-row notifications would only multiply
-- notify traffic with no semantic gain. The `cedar_policies` trigger uses
-- ROW because its payload carries `tenant_id` from NEW/OLD. Empty payload
-- here is intentional; any future per-key invalidation would need to (a)
-- switch the bridge to parse the payload and (b) switch these triggers
-- to FOR EACH ROW. A side effect of STATEMENT-level: a zero-row
-- `UPDATE ... WHERE false` fires one spurious invalidate. Acceptable for
-- these low-write tables.
--
-- THREE TABLES — verified against `effective_actions` resolver in
-- `crates/agentum-api/src/middleware/scope_access.rs`:
--   1. role_grants                            — grants directly
--   2. group_memberships                      — group-mediated grants
--   3. workspaces.cascade_tenant_admins flip  — tenant→workspace cascade
--                                               toggle changes who sees what
--
-- Not triggered: `projects.created_by_email` is write-once by convention
-- (see Risk section of WS-06a spec); any future route that mutates it must
-- emit the notify itself. `groups.name`/`slug` do not affect effective
-- permissions (the resolver never JOINs `groups`).
-- `operators.role` (legacy tenant role) is NOT read by the new resolver
-- at all — confirmed via grep of scope_access.rs — so no trigger needed.

CREATE OR REPLACE FUNCTION notify_role_grants_reload() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('agentum_role_grants_reload', '');
    RETURN NULL;  -- STATEMENT triggers ignore the return value
END;
$$;

DROP TRIGGER IF EXISTS role_grants_reload_notify ON role_grants;
CREATE TRIGGER role_grants_reload_notify
AFTER INSERT OR UPDATE OR DELETE ON role_grants
FOR EACH STATEMENT EXECUTE FUNCTION notify_role_grants_reload();

DROP TRIGGER IF EXISTS group_memberships_reload_notify ON group_memberships;
CREATE TRIGGER group_memberships_reload_notify
AFTER INSERT OR UPDATE OR DELETE ON group_memberships
FOR EACH STATEMENT EXECUTE FUNCTION notify_role_grants_reload();

-- Workspaces trigger: only fire when `cascade_tenant_admins` actually
-- changes value. Any other column mutation (name, description, slug,
-- template_id, soft-delete timestamps) does NOT affect cached effective
-- actions — gating on column change avoids spurious cache flushes on
-- workspace rename / metadata edits. INSERT and DELETE also fire because
-- a new workspace's flag state is immediately load-bearing for cascade
-- decisions, and DELETE removes a possible cascade target.
DROP TRIGGER IF EXISTS workspaces_cascade_flag_reload_notify ON workspaces;
CREATE TRIGGER workspaces_cascade_flag_reload_notify
AFTER INSERT OR DELETE ON workspaces
FOR EACH STATEMENT EXECUTE FUNCTION notify_role_grants_reload();

DROP TRIGGER IF EXISTS workspaces_cascade_flag_update_reload_notify ON workspaces;
CREATE TRIGGER workspaces_cascade_flag_update_reload_notify
AFTER UPDATE OF cascade_tenant_admins ON workspaces
FOR EACH STATEMENT EXECUTE FUNCTION notify_role_grants_reload();
