-- S2-A02 — `revision_events` table: per-tenant tamper-evident hash chain
-- for revision lifecycle events.
--
-- The state machine (S2-D04), apply step (S2-D08), approval decisions
-- (S2-F11), and transparency-log anchoring (S2-F12) each emit one row
-- per side-effect. Rows are linked by `prev_hash` into a per-tenant
-- SHA-256 chain so any tampering with historical events is detectable.
--
-- Append-only enforcement lives at the DB layer (REVOKE + trigger). The
-- trigger fires on row-level UPDATE/DELETE only — future schema
-- migrations that need to `ALTER TABLE revision_events ADD COLUMN ...`
-- are unaffected.
--
-- `<app_role>` REVOKE is deferred: the app currently runs as the same
-- role that owns the table, so a role-based REVOKE would lock it out.
-- The trigger is the binding enforcement at MVP-1; a future hardening
-- migration adds the role-based REVOKE once a dedicated app role exists.
--
-- DDL is verbatim per docs/architecture/MANIFEST_AND_REVISIONS.md:380-410.

CREATE TABLE IF NOT EXISTS revision_events (
    event_id          UUID PRIMARY KEY,
    tenant_id         UUID NOT NULL,
    revision_id       UUID NOT NULL REFERENCES agent_revisions(revision_id),
    -- Free-form event-type discriminator (e.g. `RevisionSubmitted`,
    -- `RevisionApplied`, `ApprovalGranted`). The state-machine code in
    -- S2-D04 owns the vocabulary; this column does not constrain it.
    event_type        TEXT NOT NULL,
    -- Per-tenant monotonic sequence number. Combined with
    -- `tenant_id` it uniquely identifies a row in the chain.
    seq               BIGINT NOT NULL,
    -- 32 bytes — SHA-256 of the prior row's `row_hash`. Genesis is
    -- 32 zero bytes (see GENESIS_HASH in agentum-revisions::hash_chain).
    prev_hash         BYTEA NOT NULL,
    -- 32 bytes — SHA-256(prev_hash || canonical_event_bytes).
    row_hash          BYTEA NOT NULL,
    occurred_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- actor_id (signed identity) of the agent / human / service that
    -- caused this event. NULL for system transitions (e.g. the
    -- reconciliation sweeper inserting a follow-up row).
    actor             UUID,
    -- Event-type-specific payload. The hash chain covers the canonical
    -- form of (event_type, revision_id, seq, occurred_at, actor, detail)
    -- so changes to this column after-the-fact invalidate the chain.
    detail            JSONB NOT NULL DEFAULT '{}'::jsonb,
    -- 64 bytes when present — Ed25519 signature of `row_hash` by the
    -- tenant's current signing key. Optional at MVP-1 (signing wiring
    -- lands with S2-F11).
    signature         BYTEA,
    signing_key_id    TEXT,
    -- FK to a future `revision_commit_intents` table (the §3.1
    -- commit-intent / transparency-log pre-commit protocol). Nullable
    -- now; S2-D08 tightens this to NOT NULL for state-changing event
    -- types once the M08 / Rekor wiring lands.
    commit_intent_id  UUID,
    UNIQUE (tenant_id, seq),
    CHECK (octet_length(prev_hash) = 32),
    CHECK (octet_length(row_hash) = 32),
    CHECK (signature IS NULL OR octet_length(signature) = 64)
);

-- Most reads are "show me the history of revision X" — index for that.
CREATE INDEX IF NOT EXISTS revision_events_revision_idx
    ON revision_events (revision_id, occurred_at);

-- Chain walk + "what's the latest event for tenant T" both use
-- (tenant_id, seq DESC). Pairs with the UNIQUE constraint above.
CREATE INDEX IF NOT EXISTS revision_events_tenant_seq_idx
    ON revision_events (tenant_id, seq DESC);

-- ── Append-only enforcement ──────────────────────────────────────────
-- Two layers:
--   1. REVOKE UPDATE, DELETE from PUBLIC so non-owner roles can't
--      mutate rows. Deferred role-based REVOKE noted in the header.
--   2. A BEFORE trigger that raises P0001 on any row-level UPDATE or
--      DELETE — fires regardless of role, including the table owner
--      and superusers (unless the trigger is explicitly disabled,
--      which is auditable in pg_event_trigger logs).
--
-- ALTER TABLE is unaffected: this trigger is row-level, not DDL-level.

REVOKE UPDATE, DELETE ON revision_events FROM PUBLIC;

CREATE OR REPLACE FUNCTION revision_events_no_mutate() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'revision_events is append-only (Spec 2 compliance evidence chain)'
        USING ERRCODE = 'P0001';
END $$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS revision_events_no_mutate_trg ON revision_events;
CREATE TRIGGER revision_events_no_mutate_trg
    BEFORE UPDATE OR DELETE ON revision_events
    FOR EACH ROW EXECUTE FUNCTION revision_events_no_mutate();
