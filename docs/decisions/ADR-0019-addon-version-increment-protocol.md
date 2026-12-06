# ADR-0019: `addon_version` increment protocol (deferred until first breaking change)

**Status:** Accepted (2026-05-21)
**Deciders:** Backend (Rust), Workspaces/Projects/Groups working group
**Supersedes:** none
**Related:** WS-10 (add-on catalog + resolver, commit `c99bf493`), WS-10a (resolver hardening), WS-11 (per-scope PATCH handler — future)
**Blocks:** WS-11 PATCH handler must implement step 2 below the day the first version bump lands.

---

## Context

`migrations/111_addon_state.sql` gives every state row an
`addon_version INTEGER NOT NULL DEFAULT 1` column on all three sibling
tables (`tenant_addon_state`, `workspace_addon_state`,
`project_addon_state`). The column was added for forward compatibility
with future `config_schema` evolution (master design Q22), but no code
reads or increments it today:

- `crates/agentum-core/src/addons/catalog.rs` has no `version` field on
  the `AddOn` struct — every catalog entry is implicitly version 1.
- `crates/agentum-core/src/addons/resolver.rs` does not read
  `addon_version` and applies no threshold check.
- `crates/agentum-api/src/routes/projects.rs::create_project` writes
  `addon_version = 1` literally on every seed INSERT.

A WS-10 policy reviewer flagged this as a soft drift: the column exists,
the schema costs nothing, but the contract for "what does a version
mismatch mean and who is responsible for migrating?" is undocumented.
The next engineer who needs to make a breaking `config_schema` change
should not have to reinvent the protocol from first principles.

This ADR documents the protocol so the cost of the first bump is bounded
and predictable. No code or migration changes ship with this ADR.

---

## Decision

`addon_version` increments when the catalog entry's `config_schema`
changes in a **breaking** way. A breaking change is one of:

- A new required field added to `config`.
- An existing field removed (or its type changed incompatibly — e.g.
  `string → integer`).
- A field's accepted-value range narrowed (e.g. removing an enum
  variant the existing rows may already carry).

Non-breaking changes (additive optional fields, expanded enum variants,
loosened constraints) do **not** require a bump.

When a bump is required:

1. **Catalog entry gains a `version: u32` field.** The first bump
   converts `AddOn::version` from "implicit 1" to "explicit 2"; the
   field is added to `AddOn` in the same spec that performs the bump.
   Until the first bump, the field does not exist and all rows are
   treated as version 1 by convention.

2. **WS-11's PATCH handler refuses to overwrite state rows whose
   `addon_version` is HIGHER than the catalog's known version.** This
   is the forward-compatibility lock: a control-plane that has not yet
   been redeployed with the new catalog must not silently downgrade a
   row that a newer control-plane already migrated. Returns 409
   Conflict with a body indicating "addon catalog out of date — upgrade
   to apply this change."

3. **The resolver reads stale `addon_version` rows as-is but logs a
   `addon_config_migration_needed` structured event** at INFO level
   (target `agentum_core::addons::resolver`, fields `tenant_id`,
   `workspace_id`, `project_id`, `addon_id`, `row_version`,
   `catalog_version`). The event is observability-only; the resolver
   does not refuse the read. A separate migration spec
   (e.g. WS-11b, scoped to one specific bump) performs the per-row
   rewrite from old config shape to new.

The migration spec (step 3's "separate spec") is intentionally not part
of this ADR. Each future bump gets its own ticket so the data shape can
be reviewed in context.

---

## Consequences

**Positive**

- Zero code or migration cost today. The 89th-migration drift is
  bounded by a contract the next engineer can read in one sitting.
- Forward-compat lock prevents a multi-region rolling deploy from
  silently downgrading state rows.
- Observability path is explicit: the resolver's log event makes
  "we have N rows still on the old version" a Grafana query, not a
  guessing exercise.

**Negative**

- `addon_version` remains a "dead" column in WS-10a. Reviewers reading
  the schema cold will see it and wonder; this ADR is the link they
  follow.
- The first bump pays a one-time cost: adding `version` to `AddOn`,
  implementing the PATCH gate, and wiring the resolver log event.
  Estimated half-day of work plus the migration-spec cost.

**Neutral**

- The "soft" drift (column exists but no code reads it) is preserved
  intentionally — eager-implementing the protocol before any catalog
  entry needs it would be over-engineering.

---

## Alternatives considered

- **Drop the column entirely until the first bump is needed.** Rejected:
  the column is already in production migrations everywhere; removing
  it would itself be a breaking migration.
- **Implement step 2 (the PATCH gate) eagerly in WS-11.** Rejected: the
  gate has nothing to gate against until a `version` field exists on
  `AddOn`. Eager code would be untested and a maintenance liability.
- **Bump `addon_version` to 2 on every catalog change, breaking or not.**
  Rejected: would force a per-row rewrite for every additive change,
  inverting the cost/benefit ratio.

---

## How to apply

Until the first bump:

- `addon_version = 1` everywhere. No code reads or compares it.
- New catalog entries inherit `1` implicitly via the column default.
- This ADR is referenced from the module-level doc comment of
  `crates/agentum-core/src/addons/resolver.rs`.

When the first bump happens:

1. Open a new spec that owns the bump (e.g. `WS-11b-pii-config-bump`).
2. Add `version: u32` to `AddOn`; mark the bumped catalog entry
   `version: 2`.
3. Implement WS-11 PATCH refusal for `row_version > catalog_version`.
4. Implement resolver log event for `row_version < catalog_version`.
5. Author the per-row rewrite migration as a separate
   `NNN_migrate_<addon>_config_v1_to_v2.sql` (per the migrations rule:
   schema migration adds nothing; a data-only follow-up performs the
   rewrite).
