-- Prompt blocklist: store SHA-256 hashes of known-bad prompts.
-- SDKs download the hash list and check locally (O(1) Set.has()) before
-- calling the LLM — zero gateway hot-path latency impact.

CREATE TABLE IF NOT EXISTS prompt_blocklist (
    hash      TEXT PRIMARY KEY,        -- SHA-256 hex (64 chars)
    tenant_id TEXT NOT NULL,
    reason    TEXT NOT NULL DEFAULT '',
    added_by  TEXT NOT NULL DEFAULT '',
    added_at  TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_prompt_blocklist_tenant
    ON prompt_blocklist (tenant_id);
