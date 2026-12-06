-- C3-FIX-3 (F-50): durable, encrypted apply-draft store for queued revisions.
--
-- Several console-edit diff_classes (AlertRule, McpInventory register/update,
-- VaultCredential, AddonState, ManifestMetadata) deliberately OMIT the
-- secret-bearing body (webhook URLs, API keys, oauth client secrets, ciphertext,
-- add-on config) from the on-chain `(diff_class, diff_payload)` revision
-- envelope so the approver UI never renders a secret. On the two-person
-- (queued) path the proposing handler's in-memory `ApplyStep` closure is gone
-- by the time an approver signs off, so the queued-apply replay had nothing to
-- re-execute and the apply 500'd → auto-rollback → nothing created.
--
-- This table persists the FULL replay context (including secrets) as an
-- AES-GCM ciphertext keyed by `revision_id`, written at propose time on the
-- queued path only. At apply time `replay_console_edit` reads it back, decrypts
-- with AAD = revision_id, reconstructs the SAME fast-path `ApplyStep`, and runs
-- its `.apply()` — guaranteeing zero SQL drift between the fast path and the
-- replay. The row is INSERT-once (idempotent re-propose is ON CONFLICT DO
-- NOTHING) and survives until the owning revision is deleted (FK cascade).
--
-- Forward-only, no down migration (per repo convention).
CREATE TABLE IF NOT EXISTS revision_apply_drafts (
    revision_id          UUID PRIMARY KEY REFERENCES agent_revisions(revision_id) ON DELETE CASCADE,
    tenant_id            UUID NOT NULL,
    diff_class           TEXT NOT NULL,
    payload_ciphertext   TEXT NOT NULL,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS revision_apply_drafts_tenant_idx
    ON revision_apply_drafts (tenant_id);
