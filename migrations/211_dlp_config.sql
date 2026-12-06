-- migrations/211_dlp_config.sql
--
-- VG-09b-P2-S1a: operator-declared per-customer / agent-level DLP config. The
-- parallel to `customer_segment_posture` (migration 205) and `customer_tier_map`
-- (migration 206). `scope_value` is the agent's identity_model.primary_key
-- dimension value (e.g. a customer_id "acme"); the sentinel `scope_value = '*'`
-- is the AGENT-LEVEL default row (a real customer_id in later rows = per-customer,
-- follow-on slice S1b).
--
-- Because `DlpBundleConfig` is a 3-part shape (`per_kind` map + `min_severity`
-- scalar + `custom_regex` list), the value is stored as a single `config JSONB`
-- column rather than a scalar TEXT. The JSON shape is:
--   { "per_kind": { "<kind>": "<action>", ... },
--     "min_severity": "<severity>" | null,
--     "custom_regex": [ { "name": "..", "pattern": "..", "kind": ".." }, ... ] }
--
-- Central pre-resolves the `scope_value = '*'` row into the EnforcementBundle's
-- `dlp: Option<DlpBundleConfig>` field at bundle-assembly time (S1a); the R22
-- scan (S3a) enforces it. Custom regex patterns are validated at write time
-- (ReDoS/length guard) — they run on the R22 hot path. Forward-only, idempotent.
CREATE TABLE IF NOT EXISTS dlp_config (
    tenant_id        TEXT NOT NULL,
    agent_id         TEXT NOT NULL,
    scope_value      TEXT NOT NULL,            -- '*' = agent-level default; else the identity primary_key value
    config           JSONB NOT NULL,           -- DlpBundleConfig shape (per_kind / min_severity / custom_regex)
    updated_by_email TEXT NOT NULL,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, agent_id, scope_value)
);
