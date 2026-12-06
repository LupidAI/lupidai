-- Migration 055: Custom field classification rules (Sprint 2.5.2, Task 2.5.2.2).
--
-- Adds a per-tenant table of custom PII/PHI/PCI classification rules that flow
-- into the Stage-1 annotation step of the audit masking pipeline (see
-- `agentum-audit::pipeline::AuditPipeline::annotate`). Built-in structural
-- fields (user_email, user_id, …) and built-in regexes (email, SSN, CC, phone)
-- still apply; this table is purely additive so tenants can declare domain-
-- specific patterns (e.g. healthcare MRN, legal privileged memo, finance
-- routing number) without shipping product code.
--
-- Rule shapes:
--   * pattern + no field_paths → regex match anywhere inside detail
--   * pattern + field_paths    → regex match only at the given detail paths
--   * NULL pattern + field_paths → path-only match, always flags those fields
--   * NULL pattern + no field_paths is rejected at write time (no-op rule)
--
-- Masking for detected custom labels is configured via the tenant's masking
-- policy (`MaskingPolicy.by_label`, serialised in `compliance_overrides.by_label`
-- so it is covered by the same tightening-only validation at activation time).
--
-- Storage notes:
--   * `id` is a UUID TEXT primary key — callers refer to it on PUT/DELETE, and
--     it lets us update a rule without carrying the label through (rules can
--     be renamed). Application layer generates via `uuid::Uuid::new_v4`.
--   * `field_paths` is a JSON array in TEXT — sqlx::Any cannot bind PG TEXT[]
--     portably across the Postgres + SQLite test harness. Same pattern used by
--     migrations 033 / 038 / 050 for list-shaped columns.
--   * `sensitivity` is the wire-name of `FieldSensitivity` (`public` / `internal`
--     / `pii` / `phi` / `pci` / `secret`). Validated at the API layer.
--   * `(tenant_id, label)` is unique — a single tenant cannot define two rules
--     with the same label. Rules CAN coexist with built-in labels (e.g. a
--     tenant declaring `PII:EMAIL` just tightens / overrides the built-in);
--     masker picks the strongest mode across all labels attached to a field.

CREATE TABLE IF NOT EXISTS tenant_classifications (
    id            TEXT NOT NULL PRIMARY KEY,
    tenant_id     TEXT NOT NULL,
    label         TEXT NOT NULL,
    pattern       TEXT,
    field_paths   TEXT NOT NULL DEFAULT '[]',
    sensitivity   TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS tenant_classifications_tenant_idx
    ON tenant_classifications (tenant_id);

CREATE UNIQUE INDEX IF NOT EXISTS tenant_classifications_tenant_label_uk
    ON tenant_classifications (tenant_id, label);
