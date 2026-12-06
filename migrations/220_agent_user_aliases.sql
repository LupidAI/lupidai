-- US-3a (R4b) — late-binding user identity aliases.
--
-- Records a deterministic edge from an EARLIER-seen canonical string
-- (`alias_user_id`, an opaque id) to the LATER-resolved canonical string
-- (`canonical_user_id`, e.g. an email surfaced by a schema `identity_key`
-- dimension). Written at ingest ONLY when the same human is observed under a
-- new canonical string that differs from a prior one (opaque-id-then-email
-- stitching). Deterministic-only (D7): no probabilistic / IP / device merge,
-- and anonymous users are never stitched.
--
-- The stored values are the canonical STRINGS that feed the existing
-- `uuid5(NAMESPACE_OID, "{tenant}:{agent}:{canonical}")` PK recipe — NOT the
-- uuid5 ids themselves. Read-time resolution (users.rs) recomputes the uuid5
-- for both ends, so history stamped under the alias stays attributable to the
-- canonical `agent_users` row without rewriting immutable ClickHouse rows.
--
-- AnyPool-safe: TEXT ids, no arrays. `source` is a free short tag
-- (`identity_key`, `ingest`, ...) for provenance.

CREATE TABLE IF NOT EXISTS agent_user_aliases (
    alias_id          TEXT PRIMARY KEY,
    tenant_id         TEXT NOT NULL,
    agent_id          TEXT NOT NULL,
    alias_user_id     TEXT NOT NULL,
    canonical_user_id TEXT NOT NULL,
    first_seen_at     TEXT NOT NULL,
    source            TEXT NOT NULL DEFAULT 'ingest',

    UNIQUE(tenant_id, agent_id, alias_user_id)
);

CREATE INDEX IF NOT EXISTS idx_agent_user_aliases_canonical
    ON agent_user_aliases(tenant_id, agent_id, canonical_user_id);
