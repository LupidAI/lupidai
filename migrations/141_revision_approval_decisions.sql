-- S2-D06 — `revision_approval_decisions` table: one row per signed approval
-- decision on an `agent_revisions` row.
--
-- Sits next to `approval_keys` (migration 140). The evaluator in
-- `agentum-revisions::approval` writes a row each time an authorised
-- approver signs the revision's canonical bytes; the all-rules-union
-- evaluator (S2-29) reads the set of rows for a revision and decides
-- whether the manifest's `approval.rules` quorum is `Met`, still
-- `Pending`, or has been `Vetoed`.
--
-- Schema notes:
--
--   * `approver_pseudonym_id` is a conceptual reference into
--     `actor_pseudonyms` (S2-A03). It is intentionally NOT enforced as a
--     foreign key — once the underlying PII is erased the pseudonym row
--     may be retracted, but the chain of approvals must stay valid.
--     Verification falls back to the recorded `key_id`'s public key.
--   * `signed_canonical_bytes` is the exact byte string the signer
--     hashed. Stored verbatim so verification can be replayed deterministically
--     without re-canonicalising the manifest (which could shift if the
--     printer version bumps between sign + verify).
--   * `signature` is a raw 64-byte Ed25519 signature. The CHECK pins
--     the length so a malformed insert is rejected at the DB layer.
--   * `attestation_class` mirrors the `AttestationClass` enum in
--     `crate::approval`. The CHECK pins the three valid wire strings;
--     S2-F10 fleshes out the WebAuthn `client_attested` variant.
--   * The UNIQUE (revision_id, approver_pseudonym_id, attestation_class)
--     constraint enforces "one decision per approver-class per revision":
--     re-submitting the same vote is a noisy 409, not silent double-count.
--   * No `workspace_id` / `project_id` columns — per PRE-S2-11 they are
--     resolved server-side at audit-emit time.
--
-- See `.claude/plan/issues/S2-LAYER-F1-approval-workflow.md` §S2-29..S2-34
-- and `.claude/plan/AGENT_MANIFEST_AND_REVISIONS.md` §6.

CREATE TABLE IF NOT EXISTS revision_approval_decisions (
    decision_id              UUID PRIMARY KEY,
    revision_id              UUID NOT NULL REFERENCES agent_revisions(revision_id),
    tenant_id                UUID NOT NULL,
    -- Conceptual reference into actor_pseudonyms; not enforced as FK so
    -- the chain remains valid after a GDPR-style erasure retracts the
    -- pseudonym row.
    approver_pseudonym_id    UUID NOT NULL,
    attestation_class        TEXT NOT NULL,
    key_id                   UUID NOT NULL REFERENCES approval_keys(key_id),
    signed_canonical_bytes   BYTEA NOT NULL,
    -- Detached Ed25519 signature — always exactly 64 bytes.
    signature                BYTEA NOT NULL,
    signed_at                TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    detail                   JSONB NOT NULL DEFAULT '{}'::JSONB,

    CONSTRAINT revision_approval_decisions_signature_len_chk
        CHECK (octet_length(signature) = 64),
    CONSTRAINT revision_approval_decisions_class_chk
        CHECK (attestation_class IN ('client_attested', 'server_attested', 'break_glass')),
    -- One decision per (revision, approver, class). A re-submit by the
    -- same approver under the same attestation class surfaces as a
    -- unique-violation (SQLSTATE 23505) which the DAO maps to a typed
    -- error.
    CONSTRAINT revision_approval_decisions_uniq
        UNIQUE (revision_id, approver_pseudonym_id, attestation_class)
);

CREATE INDEX IF NOT EXISTS revision_approval_decisions_revision_idx
    ON revision_approval_decisions (revision_id);

CREATE INDEX IF NOT EXISTS revision_approval_decisions_tenant_idx
    ON revision_approval_decisions (tenant_id);
