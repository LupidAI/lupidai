-- Migration 094: Cedar policies canonical store (ADR-0009 / Phase 1).
--
-- Establishes the Postgres-backed Cedar policy store alongside the
-- existing filesystem store. Through Phases 3-5 of the migration plan
-- writes go to both (dual-write); after Phase 4 cutover, reads come
-- exclusively from this table; after Phase 7, the filesystem store is
-- deleted entirely.
--
-- The schema mirrors the on-disk shape conceptually:
--   filesystem:  <policies_dir>/<tenant_uuid>/<agent_uuid>.cedar
--                 + sidecar <agent_uuid>.meta.json (author_mode, updated_at)
--   postgres:    one row per (tenant_id, agent_id)
--
-- The system tenant ("00000000-0000-0000-0000-000000000001") is treated
-- as just another tenant_id here — no "flat dir" vs "subdir" distinction
-- inside the DB. The migration to Postgres is the natural moment to drop
-- that filesystem-layout quirk.
--
-- See ADR-0009 (docs/decisions/ADR-0009-cedar-policy-postgres-store.md)
-- for the full design rationale and the phased rollout plan in
-- .claude/plan/CEDAR_POLICY_MIGRATION.md.

CREATE TABLE cedar_policies (
    -- Tenant UUID. Matches every other tenant-scoped table — UUID
    -- stringified to TEXT for sqlx::Any portability (migrations 001-092).
    tenant_id      TEXT NOT NULL,

    -- Agent UUID. Cedar policies are per-agent; one row = one agent's
    -- policy bundle. Matches the filesystem layout where each agent
    -- has its own .cedar file.
    agent_id       TEXT NOT NULL,

    -- Cedar source text. The authoritative payload. Parsing happens at
    -- read time via PolicySet::from_str — fast (~10 µs per agent), and
    -- the PolicyEngine caches the compiled form in its in-memory
    -- DashMap<tenant_id, Arc<ArcSwap<LoadedPolicy>>>.
    cedar_source   TEXT NOT NULL,

    -- SHA-256 of cedar_source bytes (32 bytes binary). Computed at write
    -- time via compute_policy_hash_from_source
    -- (crates/agentum-authz/src/policy.rs:90). Auditors and the reload
    -- path use this for change detection — if the hash on a decision
    -- matches the hash in this column, the decision was made against a
    -- known policy version.
    policy_hash    BYTEA NOT NULL CHECK (octet_length(policy_hash) = 32),

    -- Origin of the write:
    --   'manual'        — hand-written via PUT /policies/:agent_id
    --   'declarative'   — POST /policies/declarative/:agent_id
    --   'bundle'        — pulled from a GitOps bundle
    --   'default_permit'— ADR-0003 default policy on first register
    -- Stored as TEXT (not ENUM) for sqlx::Any portability + to match
    -- the existing tenant_settings convention.
    author_mode    TEXT NOT NULL DEFAULT 'manual',

    -- Free-text version label. For bundle pulls: upstream commit SHA
    -- (mirroring tenant_settings.policy_bundle_last_commit). For
    -- proposals: proposal_id. NULL for ad-hoc manual edits.
    source_version TEXT,

    -- Pre-extracted @advice list. JSONB array of strings; the
    -- cedar_source is still authoritative — this is a denormalisation
    -- for read speed so reload_tenant doesn't need to re-parse Cedar
    -- to extract advice.
    advice         JSONB NOT NULL DEFAULT '[]'::jsonb,

    -- Lifecycle.
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),

    -- Operator email or system actor. Examples:
    --   'akash@juspay.in'        — manual edit via dashboard
    --   'system:bundle_puller'   — automated bundle pull
    --   'system:sdk_register'    — default-permit on first register
    --   'system:proposal_approver:akash@juspay.in' — proposal approval
    -- NULL only for legacy rows migrated from filesystem before the
    -- last_editor field was populated (backfill in Phase 4).
    last_editor    TEXT,

    PRIMARY KEY (tenant_id, agent_id)
);

-- Cross-tenant agent lookup (rare; mostly diagnostic) + cross-tenant
-- audit endpoints. Most reads are (tenant_id, agent_id) → one row,
-- hit by the PK.
CREATE INDEX cedar_policies_agent_idx ON cedar_policies (agent_id);

-- Bulk tenant reload (engine boot, reload_tenant). The PK provides this
-- via its leftmost column, but an explicit index makes the query
-- planner choice deterministic across PG versions.
CREATE INDEX cedar_policies_tenant_idx ON cedar_policies (tenant_id);

-- ─── Change notification trigger ───────────────────────────────────
--
-- Every INSERT / UPDATE / DELETE fires
-- pg_notify('agentum_policy_reload', tenant_id). The gateway and any
-- other replicas LISTEN on this channel and call reload_tenant on
-- their local engine.
--
-- This trigger REPLACES the manual emit_policy_reload_notify calls
-- scattered across routes/policies.rs. Centralising in the DB trigger
-- closes the three "no PG NOTIFY" holes documented in ADR-0009
-- Flaw 3 (POST /policies/load, POST /sdk/register default-permit,
-- bundle apply) at once.
--
-- Payload format mirrors emit_policy_reload_notify
-- (routes/policies.rs:40-53):
--   - Per-tenant notification: tenant_id as plain text
--   - The global "*" payload remains the responsibility of explicit
--     POST /policies/reload route handlers; this trigger only emits
--     per-tenant.

CREATE OR REPLACE FUNCTION notify_cedar_policy_change() RETURNS trigger AS $$
BEGIN
    -- COALESCE handles DELETE (NEW is NULL) and INSERT (OLD may be NULL).
    PERFORM pg_notify(
        'agentum_policy_reload',
        COALESCE(NEW.tenant_id, OLD.tenant_id)
    );
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER cedar_policies_notify_aiud
AFTER INSERT OR UPDATE OR DELETE ON cedar_policies
FOR EACH ROW EXECUTE FUNCTION notify_cedar_policy_change();
