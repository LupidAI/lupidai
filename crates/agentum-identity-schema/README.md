# agentum-identity-schema

Declarative tenant identity-schema **types**, parser, and validator for
Spec 1 (`IDENTITY_SCHEMA_PRIMITIVE.md`).

This crate intentionally has zero in-repo dependencies. It owns the parsed
representation of a tenant's identity manifest (dimensions, sources, Cedar
bindings, ClickHouse hints, enrichment definitions) so every downstream
component can speak the same shape without coupling to `agentum-core`,
`agentum-api`, or `agentum-identity`.

## What lives here

| Symbol | Module | Purpose |
| --- | --- | --- |
| `TenantSchema` | `schema` | Top-level parsed manifest (version, scoping dimension, dimensions, enrichments) |
| `Dimension` | `schema` | Per-dimension config (name, source, scoping, required, Cedar/ClickHouse hints, PII mode, when-missing policy) |
| `Source` | `source` | Tagged enum: `context` / `request_header` / `derived` / `enrichment` |
| `CedarBinding`, `CedarType` | `schema` | How a dimension surfaces inside Cedar policies (`PascalCase` type names match Cedar's own grammar) |
| `ClickhouseHint` | `schema` | Audit-store column hint (column name, codec, materialised flag) |
| `PiiMode`, `WhenMissing`, `FailureMode` | `schema` | Behavioural enums (snake_case wire format) |
| `EnrichmentDef` | `schema` | Webhook-style enrichment stub — fields the resolver needs in S1-14 |
| `TenantSchema::parse` / `parse_value` / `validate` / `diff_against` | `parse` | YAML and JSON entry points, 10 validation rules, and the install-time diff |
| `DerivedTemplate`, `DerivedOp`, `Segment`, `Placeholder` | `derive` | AST + parser for `derived` source templates |
| `SchemaDiff` | `parse` | Result of `diff_against`; consumed by S1-08 for install-time rule 7 / rule 8 enforcement |
| `SchemaError` | `error` | `thiserror` variants the validator emits; standalone (no `AgentumError` bridge yet) |

## What does NOT live here

- **Storage.** The `PgTenantSchemaStore` DAO and the `tenant_schemas` Postgres
  table live in `crates/agentum-identity/src/tenant_schema/` (landed in S1-01).
- **Resolver / runtime dimension threading.** Not part of this crate.
- **Enrichment HTTP client + circuit breaker.** Not part of this crate.
- **Derived-template evaluator.** The resolver owns evaluation; this crate only
  parses the AST.

## Validation rules

`TenantSchema::validate` runs rules 1–6 and 9–10. Rules 7 and 8 are
install-time, two-schema diffs — they live on `diff_against` and are enforced
by the install endpoint (S1-08).

| # | Rule | Error variant |
| --- | --- | --- |
| 1 | Zero or one dimension marked `scoping: true`; if one, it must match top-level `scoping_dimension` | `MultipleScopingDimensions`, `UnknownScopingDimension` |
| 2 | Dimension names match `^[a-z][a-z0-9_]{0,31}$` | `InvalidDimensionName` |
| 3 | `cedar.attribute` is unique across dimensions | `DuplicateCedarAttribute` |
| 4 | ClickHouse columns are unique and prefixed `dim_` | `DuplicateClickhouseColumn`, `InvalidClickhouseColumnPrefix` |
| 5 | `derived` templates may only reference dimensions declared earlier (rejects cycles + self-references) | `DerivedReferenceMissing`, `DerivedTemplate` |
| 6 | `enrichment_ref` resolves to an enrichment block | `UnknownEnrichmentRef` |
| 7 | (install-time) Removing a dimension emitted in the last 30 days requires `--allow-data-loss` | — (S1-08 enforces; this crate emits `SchemaDiff::removed_dimensions`) |
| 8 | (install-time) Changing `scoping_dimension` requires an explicit migration plan | — (S1-08 enforces via `SchemaDiff::scoping_changed`) |
| 9 | `pii: hash | tokenize` must declare `cedar.attribute` AND `cedar_type == String` | `PiiRequiresCedarAttribute`, `PiiCedarTypeMismatch` |
| 10 | At most 24 dimensions with materialized ClickHouse columns | `TooManyMaterialized` |

A dimension with no `clickhouse` block does NOT count toward the rule-10
budget — it allocates no ClickHouse column at all.

## Derived template grammar (normative)

The grammar below is the **cross-language parity contract**. S1-13 ships a
TypeScript implementation in `sdk/typescript/src/manifest/derived-template.ts`
(not a WASM bridge) — both implementations must accept the same set of
strings and produce the same AST. If either side diverges, the shared
fixtures shipped with S1-13 will catch it.

```
template       := ( literal | placeholder )*
placeholder    := "${" sp? name (sp? "|" sp? op)* sp? "}"
op             := "regex_extract" sp string_literal
                | "lowercase"
                | "default" sp string_literal
string_literal := '"' [^"]* '"'
name           := [a-z][a-z0-9_]*
sp             := one or more space or tab characters
```

### Operators

- **variable** — the placeholder `${name}` with no operators substitutes the
  current value of dimension `name`.
- **`regex_extract "pattern"`** — extract capture group 1 of the regex
  against the upstream value. If the regex does not match, the pipeline
  produces an empty string (downstream `default` can fill in). Patterns are
  validated by `regex::Regex::new` at parse time.
- **`lowercase`** — lower-case the current string.
- **`default "value"`** — substitute the literal `value` when the upstream
  is empty.

Operators are intentionally hardcoded per arch-spec line 761 (Open
Question 5 — resolved to "no expression language; the operator list is the
contract"). To add a new operator, both Rust and TS implementations land in
the same PR alongside a parity-test fixture.

### Pipe-arg quoting and whitespace

- String literals must be double-quoted; single quotes are not accepted.
- The `"` characters around a string literal are NOT part of the value.
- Whitespace around `|`, `${`, and `}` is optional. Whitespace inside a
  string literal is preserved verbatim.
- Backslash escapes inside string literals are not interpreted (v1 keeps it
  simple; raw regex strings already need backslashes and the SDK side will
  agree on YAML quoting at the surface).

