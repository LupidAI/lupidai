-- S2-A01 — `agent_revisions` table: durable store for revision metadata.
--
-- Every manifest push creates a row; the lifecycle state machine (S2-D04)
-- flips its `state` column; the `live` projection per `(tenant_id, agent_id)`
-- is the source of truth for what PDPs serve.
--
-- This migration lands the bare table + indexes only. Follow-ups (see the
-- `Blocks:` field on the S2-A01 spec):
--   * S2-A02 — `revision_events` hash chain, with FK on `revision_id`.
--   * S2-A07 — `audit_events.governing_revision_id` FK.
--   * S2-A08 — tighten `agent_schemas.manifest_revision_id` (the column
--     previously named `tenant_schemas.manifest_revision_id`, renamed in
--     migration 134) to NOT NULL + FK against this table.
--   * S2-D04 — state-machine code-side enum kept in sync with the CHECK
--     constraint enumerated below.
--   * S2-D07 / S2-D08 — apply step populates `cedar_text` and flips
--     `is_live = TRUE`.
--
-- DDL is verbatim per docs/architecture/MANIFEST_AND_REVISIONS.md:315-380.
--
-- ── Cross-archetype neutrality ────────────────────────────────────────────
-- `binding_mode` is a typed string accepting all 5 v2 archetypes
-- from day one (orchestrator | per_subagent | acl_edge |
-- actor_per_instance | framework_hook). The `manifest_yaml` blob holds
-- archetype-specific content but the schema does not interpret it.

CREATE TABLE IF NOT EXISTS agent_revisions (
    revision_id           UUID PRIMARY KEY,
    parent_revision_id    UUID REFERENCES agent_revisions(revision_id),
    tenant_id             UUID NOT NULL,
    agent_id              UUID NOT NULL,
    state                 TEXT NOT NULL,
    manifest_yaml         TEXT NOT NULL,
    -- 32 bytes — SHA-256 of canonical Cedar text.
    manifest_hash         BYTEA NOT NULL,
    -- ADR-0016 — canonical printer version stamped at submission.
    printer_version       INTEGER NOT NULL,
    -- orchestrator | per_subagent | acl_edge | actor_per_instance | framework_hook
    binding_mode          TEXT NOT NULL,
    -- actor_id (signed identity) of the submitter.
    submitted_by          UUID NOT NULL,
    submitted_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    state_changed_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- actor_id; NULL for system transitions.
    state_changed_by      UUID,
    -- Compiled Cedar output; populated by the S2-D07 apply step.
    cedar_text            TEXT,
    -- Exactly-one-live constraint enforced via the partial unique index below.
    is_live               BOOLEAN NOT NULL DEFAULT FALSE,
    -- Self-reference: the revision that was live when this one was submitted.
    governing_revision_id UUID,
    -- github | gitlab | bitbucket | jenkins | manual
    source_system         TEXT,
    source_commit_sha     TEXT,
    -- 'cli' | 'api' | 'console' | 'webhook' — distinct from
    -- `audit_events.decision_source` (ADR-0014).
    proposed_via          TEXT NOT NULL,
    CONSTRAINT agent_revisions_state_check CHECK (state IN (
        'draft',
        'validating',
        'simulating',
        'awaiting_approval',
        'approved',
        'applied',
        'live',
        'rolling_out',
        'invalid',
        'rejected',
        'superseded',
        'expired',
        'rolled_back',
        'emergency_rolled_back'
    ))
);

-- Exactly-one live revision per (tenant_id, agent_id). Partial unique index
-- so non-live rows are unconstrained — concurrent drafts/superseded rows
-- co-exist freely, but flipping a second one to `is_live = TRUE` raises a
-- unique-violation that S2-D07 must handle.
CREATE UNIQUE INDEX IF NOT EXISTS agent_revisions_live_unique
    ON agent_revisions (tenant_id, agent_id) WHERE is_live;

-- History scans for a single agent — newest first.
CREATE INDEX IF NOT EXISTS agent_revisions_tenant_agent_idx
    ON agent_revisions (tenant_id, agent_id, state_changed_at DESC);

-- "In-flight" projection for the state-machine workers. Excludes terminal
-- states so the scheduler doesn't repeatedly sweep historical rows.
CREATE INDEX IF NOT EXISTS agent_revisions_state_idx
    ON agent_revisions (state)
    WHERE state NOT IN (
        'live',
        'rejected',
        'invalid',
        'superseded',
        'expired',
        'rolled_back',
        'emergency_rolled_back'
    );
