-- Z10 — Alert suppression rules (A04 minimal implementation).
--
-- A small per-tenant table of "criteria → suppress" rows. The alert-sink
-- consults this table on every fire; a matching row causes the new
-- alert row to be written with `status = 'suppressed'` directly instead
-- of `open`, so the dashboard surfaces it under the existing
-- Suppressed filter but never pages the operator.
--
-- Scope vocabulary mirrors the workspace hierarchy (tenant > workspace >
-- project) so a single tenant-wide rule still applies to every project,
-- while a narrower rule only fires for its declared scope. Scope kind +
-- id are stored separately (instead of three nullable columns) so the
-- CHECK contract — "scope_id IS NULL iff scope_kind = 'tenant'" — is
-- explicit and the index can be a single (tenant_id, scope_kind,
-- scope_id) tuple.
--
-- `criteria` is a JSONB predicate evaluated host-side by the suppression
-- evaluator (the engine never lets the DB run policy logic). The shape
-- intentionally mirrors the AlertSink::fire envelope's well-known fields
-- (alert_type, severity, agent_id, tool, rule_id) so a rule can target
-- any one of them with an exact-string match. Empty / missing keys =
-- "don't care" — only declared keys must match.
--
-- `is_active` is a soft-off toggle so operators can pause a rule without
-- losing its definition. `expires_at` is a server-side TTL; expired
-- rules are treated as inactive by the evaluator (no sweeper needed).

CREATE TABLE IF NOT EXISTS suppression_rules (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    scope_kind  TEXT NOT NULL DEFAULT 'tenant'
                  CHECK (scope_kind IN ('tenant', 'workspace', 'project')),
    scope_id    UUID NULL,
    criteria    JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_by  TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NULL,
    is_active   BOOLEAN NOT NULL DEFAULT true,
    CONSTRAINT suppression_rules_scope_id_matches_kind CHECK (
        (scope_kind = 'tenant'    AND scope_id IS NULL) OR
        (scope_kind = 'workspace' AND scope_id IS NOT NULL) OR
        (scope_kind = 'project'   AND scope_id IS NOT NULL)
    )
);

-- Hot path: every alert fire scans the tenant's active rules. The partial
-- predicate keeps the index small even for tenants that retain a long
-- history of disabled / expired rules.
CREATE INDEX IF NOT EXISTS ix_suppression_rules_tenant_active
    ON suppression_rules (tenant_id)
    WHERE is_active = true;

-- Scope-narrowed lookups (project / workspace inboxes) want the index to
-- arbitrate on scope without a second sort.
CREATE INDEX IF NOT EXISTS ix_suppression_rules_tenant_scope
    ON suppression_rules (tenant_id, scope_kind, scope_id);
