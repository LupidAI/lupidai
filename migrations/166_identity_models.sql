-- Identity model — per-agent labelling/resolution/threading config on top
-- of the raw tenant_schema dimensions. Mirrors the design's
-- `data-customers.jsx::identityModel` shape (label + labelPlural +
-- resolution + sliceDims + rules + threads).
--
-- Why a separate table from `agent_schemas`:
--   * `agent_schemas` is revision-versioned (every schema bump creates a
--     new row). The identity model evolves on a DIFFERENT cadence — an
--     operator may relabel "Merchant" → "Workspace" without bumping the
--     schema version. Coupling them would force a schema revision for
--     pure-labelling edits.
--   * `identity_models` is keyed (tenant_id, agent_id) and replaced in-
--     place; we keep the latest only (no version chain). The audit row
--     captures who changed what + when, which is enough.
--
-- The catalog of supported dimensions still lives in agent_schemas;
-- identity_models REFERENCES dimension names by string so a schema bump
-- that removes a dim leaves the identity_model in a "broken-ref" state
-- the validator surfaces — explicit operator follow-up rather than a
-- silent cascade delete.
CREATE TABLE IF NOT EXISTS identity_models (
    tenant_id       UUID         NOT NULL,
    agent_id        UUID         NOT NULL,
    -- Primary-key dimension. NULL means "no per-customer slicing
    -- configured" — equivalent to the design's "off" state for all the
    -- threading toggles.
    primary_key     TEXT         NULL,
    label           TEXT         NOT NULL DEFAULT 'Customer',
    label_plural    TEXT         NOT NULL DEFAULT 'Customers',
    -- Resolution config: where the human-readable name comes from when
    -- we surface a customer_id. JSONB so we can carry source-specific
    -- fields without a migration per source.
    --   { "source": "billing.customers", "on": "customer_id",
    --     "display": "company_name", "cache_ttl_seconds": 300,
    --     "fallback": "raw_id" }
    resolution      JSONB        NOT NULL DEFAULT '{}'::jsonb,
    -- Slicing dimensions — additional dims the dashboard pivots by
    -- (region, environment, plan, payment_method, …). Stored as a
    -- string array because order is operator-meaningful (first slot =
    -- default pivot in the UI).
    slice_dims      TEXT[]       NOT NULL DEFAULT ARRAY[]::TEXT[],
    -- Noise classification rules. Free-text predicate strings the API
    -- evaluates client-side over scope rows. Two predefined buckets
    -- per design:
    --   { "free": "customer_tier == \"free\"",
    --     "unattributed": "customer_id == null || not resolved" }
    rules           JSONB        NOT NULL DEFAULT '{}'::jsonb,
    -- "Where it threads" toggles. Per design: audit / cedar / alerts /
    -- dashboards. Each is { "on": bool, "desc": "..." }.
    threads         JSONB        NOT NULL DEFAULT
        '{"audit":{"on":true},"cedar":{"on":false},"alerts":{"on":true},"dashboards":{"on":true}}'::jsonb,
    updated_by_email TEXT        NOT NULL DEFAULT 'system',
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, agent_id)
);

COMMENT ON TABLE identity_models IS
    'Per-(tenant, agent) labelling/resolution/threading config sitting on top of agent_schemas. Updated in-place; audit log carries the change history. Mirrors design data-customers.jsx::identityModel.';

COMMENT ON COLUMN identity_models.threads IS
    'Per-destination toggle bag. audit: write customer_id to dim_overflow + materialised dim_<pk>. cedar: inject context.<pk> into Cedar evaluation. alerts: allow alert rules to scope by primary-key value. dashboards: surface Customers tab + per-customer drill-in.';
