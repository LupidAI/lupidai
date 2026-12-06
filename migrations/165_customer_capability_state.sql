-- migrations/165_customer_capability_state.sql
--
-- S3-04: Per-scope capability toggle state.
--
-- Three tables, all per-tenant and per-scope:
--   * customer_capability_state         — sparse explicit overrides (write authority)
--   * customer_effective_capabilities   — materialized resolved set (hot-path read)
--   * capability_toggle_history         — append-only audit trail per scope
--
-- scope_dimension is tenant-configured (per Spec 1's agent_schemas.scoping_dimension)
-- and is NOT hardcoded to any specific value (Z1 vendor-neutrality contract).
-- Handlers MUST 400 with `scope_dimension_mismatch` if the path's dim does not
-- equal the agent's declared dim (enforced in S3-12/S3-13).
--
-- See .claude/plan/CAPABILITY_REGISTRY_AND_TOGGLES.md §Per-scope toggle state
-- lines 269–327 for the canonical schema this migration realises verbatim.

-- 1. Sparse explicit overrides. Empty row = customer did not override; inherit default.
CREATE TABLE customer_capability_state (
  tenant_id          UUID NOT NULL,
  project_id         UUID NOT NULL REFERENCES projects(project_id) ON DELETE CASCADE,
  agent_name         TEXT NOT NULL,
  scope_dimension    TEXT NOT NULL,
  scope_value        TEXT NOT NULL,
  capability_id      TEXT NOT NULL,
  enabled            BOOLEAN NOT NULL,
  set_by_actor_id    TEXT NOT NULL,
  set_by_actor_role  TEXT NOT NULL,
  set_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  set_via            TEXT NOT NULL CHECK (set_via IN ('embed','console','api','bulk')),
  reason             TEXT,
  PRIMARY KEY (tenant_id, project_id, scope_dimension, scope_value, capability_id)
);

CREATE INDEX customer_capability_state_by_scope
  ON customer_capability_state (tenant_id, project_id, scope_dimension, scope_value);


-- 2. Materialized effective set per scope. One row per active scope.
--    NOT keyed by project_id: WS-13 enforces 1:1 project↔agent so agent_name
--    is unique per tenant; effective_set is computed against the CURRENT
--    revision_id (column, not PK part) so a scope has exactly one live row.
--
--    Sizing note (per S3-00 risk): at ~200 caps/agent the effective_set array
--    stays <100 entries (~3KB/row). At 10k+ caps and millions of scopes, total
--    table size can hit ~10GB — bytea compression is a v1.1 follow-up per
--    Spec 3 §Risks.
CREATE TABLE customer_effective_capabilities (
  tenant_id       UUID NOT NULL,
  agent_name      TEXT NOT NULL,
  scope_dimension TEXT NOT NULL,
  scope_value     TEXT NOT NULL,
  revision_id     UUID NOT NULL,
  effective_set   TEXT[] NOT NULL,
  set_hash        BYTEA NOT NULL,
  computed_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, agent_name, scope_dimension, scope_value)
);

CREATE INDEX customer_effective_capabilities_by_revision
  ON customer_effective_capabilities (tenant_id, agent_name, revision_id);


-- 3. Append-only audit trail for paginated history queries.
--    Mirrored to ClickHouse audit_events by S3-11, but THIS table is the
--    UI-facing source for the toggle-history panel (`GET /capabilities/{id}/history`).
CREATE TABLE capability_toggle_history (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       UUID NOT NULL,
  agent_name      TEXT NOT NULL,
  scope_dimension TEXT NOT NULL,
  scope_value     TEXT NOT NULL,
  capability_id   TEXT NOT NULL,
  from_state      TEXT NOT NULL CHECK (from_state IN ('default_enabled','default_disabled','explicit_enabled','explicit_disabled')),
  to_state        TEXT NOT NULL CHECK (to_state   IN ('default_enabled','default_disabled','explicit_enabled','explicit_disabled')),
  actor_id        TEXT NOT NULL,
  actor_role      TEXT NOT NULL,
  via             TEXT NOT NULL CHECK (via IN ('embed','console','api','bulk')),
  reason          TEXT,
  occurred_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX capability_toggle_history_by_scope
  ON capability_toggle_history (tenant_id, agent_name, scope_dimension, scope_value, occurred_at DESC);
