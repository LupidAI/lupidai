# ADR-0015: Cedar capability check syntax — `principal.capabilities.contains("cap.X")` is canonical

**Status:** Accepted (2026-05-19) — facts verified against codebase HEAD on the same date
**Deciders:** Backend (Rust), Authz, Cedar
**Supersedes:** none
**Related:** ADR-0009 (Cedar policy Postgres store)
**Blocks:** the manifest→Cedar emitter (canonical printer), which cannot be authored until this ADR is merged.

---

## Context — verified codebase state

### Cedar version

- `Cargo.toml:78` (workspace): `cedar-policy = "4.10"`
- `crates/agentum-authz/Cargo.toml:9`: `cedar-policy = { workspace = true }`
- `Cargo.lock` resolved: `cedar-policy 4.10.0`. `cedar-policy-core` 4.10.0 transitively.

### `contains` is a valid Cedar 4.x builtin

Confirmed by reading the Cedar source at the pinned version:
- `cedar-policy-core-4.10.0/src/parser/cst_to_ast.rs:2135` lists the recognized set-method names: `"contains" | "containsAll" | "containsAny" | "isEmpty" | "getTag" | "hasTag"`.
- `cedar-policy-core-4.10.0/src/ast/ops.rs:125` declares `BinaryOp::Contains`.
- `cst_to_ast.rs:740` handles `"contains"` as a recognized builtin binary method.

`principal.capabilities.contains("cap.X")` is valid syntax **if and only if** the Cedar schema declares `capabilities` as a set-typed attribute on the principal entity type.

### `has_capability` is NOT a Cedar builtin

Grep of the entire `cedar-policy-core-4.10.0/` source tree for `has_capability` returns zero results. It is not a method name, not an extension function, not a builtin operator. A policy containing `principal.has_capability("X")` fails `PolicySet::from_str` at parse time as an unrecognized method.

### Current Cedar text in the codebase

Verified via exhaustive grep across `.cedar` files and Rust string literals:

**Occurrences of `principal.has_capability(...)`: zero in code.** Appears only in spec/plan markdown files.

**Occurrences of `principal.capabilities.contains(...)`: zero in any .cedar file or production Rust code.** Appears only in spec docs.

**Occurrences of `principal.capabilities.<identifier>` boolean/record-attribute access: ≥28 in code:**
- `crates/agentum-pdp/benches/fixtures/realistic_policy.cedar` — **25 rules** using `principal.capabilities.web_read == true`, `principal.capabilities.web_destructive == false`, etc.
- `crates/agentum-authz/src/entities.rs:290` (test) — `principal.capabilities.web_search`
- `crates/agentum-pdp/src/engine.rs:1306, 1339, 1629` (tests) — `principal.capabilities.web_search == true`
- `crates/agentum-api/src/lib.rs:7222, 7313, 7396` (tests) — `principal.capabilities.web_search`

Every production capability gate today uses the pre-Spec-3 boolean/record-access form. Switching to `Set<String>` (Spec 3 + this ADR) breaks all 28+ occurrences at evaluation time — `principal.capabilities.web_read == true` is not a valid expression when `capabilities` is a set; `.contains(...)` is required.

### Current entity attribute shape

`crates/agentum-authz/src/entities.rs:187-203` (`build_entities`) projects the agent's capabilities as a `serde_json::Value::Object` (record), not as an array. Cedar reads this as a record with boolean/arbitrary-value fields. **The Cedar schema does not declare `capabilities` anywhere today.**

### `validate_policy_syntax` — verified

`crates/agentum-authz/src/policy.rs:1379-1383`:

```rust
pub fn validate_policy_syntax(&self, policy_str: &str) -> Result<(), AgentumError> {
    PolicySet::from_str(policy_str)
        .map(|_| ())
        .map_err(|e| AgentumError::PolicyParse(format!("invalid Cedar syntax: {e}")))
}
```

A thin wrapper around Cedar's parser. **Does not reject any semantic pattern.** `has_capability` is rejected only because Cedar's parser doesn't recognize it as a method name — not because Lupid validates against it. The pre-Spec-3 boolean form (`principal.capabilities.web_search`) passes validation and currently runs in production.

### `compute_policy_hash_from_source` — verified

`crates/agentum-authz/src/policy.rs:91-97`:

```rust
pub fn compute_policy_hash_from_source(source: &str) -> PolicyHash {
    let mut hasher = Sha256::new();
    hasher.update(source.as_bytes());
    hasher.finalize().into()
}
```

`PolicyHash` is `[u8; 32]`. Hashes raw source bytes (no canonicalization). Six production call sites; doc comment explicitly states it's INVARIANT to Cedar formatter changes but SENSITIVE to source-level edits. **This is the existing primitive Spec 2 will reuse.**

### Cedar schema

**No `.cedarschema` file exists anywhere in the codebase.** The only Cedar schema is dynamically generated at runtime in `crates/agentum-authz/src/policy_validator.rs:112` (`build_synthetic_schema`) and declares `"Agent": {}` and `"Resource": {}` with no attributes. This means `validate_policy_with_schema` cannot type-check `principal.capabilities.*` against a declared schema — the schema-aware validator is blind to principal attribute accesses.


### Current Action namespace — verified

All existing policies use `Agentum::Action::"tool:<server>.<tool>"`, `Agentum::Action::"http.<method>"`, etc. The `tool_result:` Action verb referenced by F05 **does not exist** in any current Cedar policy or Rust source.

## Decision

1. **Canonical syntax for capability checks:**
   - Single capability: `principal.capabilities.contains("cap.X")`
   - Multi-capability: `principal.capabilities.containsAny(["cap.A", "cap.B"])` (sorted lexicographically by the printer)
   - Required-parent guard (Spec 3 `capabilities.requires`): `unless { principal.capabilities.contains("parent") }`

2. **The `capabilities` attribute on every principal entity type is typed `Set<String>`** in the Cedar schema. The schema must declare it explicitly on each entity type — including custom `Subagent`/`Channel`/`AclSource` types added via Spec 2's `identity_schema.entity_types`. Missing declaration → silent deny (Cedar treats the absent attribute as not-present, not as a type error).

3. **`has_capability(...)` is forbidden** in any Lupid-authored, Lupid-emitted, or customer-authored Cedar text. The current `validate_policy_syntax` at `policy.rs:1379-1383` already catches it as a parse error; this ADR formalizes that the rejection is intentional, not incidental.

4. **The Spec 2 `compile.rs` printer (S2-10) is the first new emitter** to emit `.contains()` form. The printer is the authoritative source of all generated Cedar text under Spec 2.

5. **Entity attribute migration.** Switching from record `{ "web_search": true }` to set `["web_search"]` requires atomically updating:
   - The entity builder at `crates/agentum-authz/src/entities.rs:187-203`.
   - The corresponding PDP entity builder in `crates/agentum-pdp/` (search confirms the equivalent shape).
   - **The benchmark fixture at `crates/agentum-pdp/benches/fixtures/realistic_policy.cedar`** — all 25 capability-gated rules rewritten from `principal.capabilities.web_read == true` to `principal.capabilities.contains("web_read")`. This is the largest single block of pre-Spec-3 Cedar in the codebase; rewriting it is a hard prerequisite of Spec 3 + Spec 2.
   - The 3 PDP tests + 3 API tests + 1 entities test using the boolean form.

6. **Bootstrap migration of tenant policies** (covered by S2-22 in Layer D2 — the migration tool reads pre-Spec-2 `cedar_policies` rows and emits the new shape):
   - Rewrite is mechanical (regex over Cedar text + targeted parser-guided transform; the simple form `principal.capabilities.<X>` → `principal.capabilities.contains("X")` is regex-safe).
   - Gated behind explicit `--apply` flag.
   - Pre-rewrite backup to `cedar_policies_pre_bootstrap`.

7. **Extend `validate_policy_syntax` to additionally reject the legacy boolean-attribute form** on all WRITE paths (`put_policy`, `apply_default_policy*`) once Spec 3 ships. The reject is gated by a tenant flag during the rollout window so partially-migrated tenants don't fail-CLOSED.

## Consequences

**Positive**
- Spec 2's `compile.rs` has an unambiguous target syntax (`.contains()`).
- Spec 3's contradictory prose corrected in lockstep via PRE-S2-04.
- `validate_policy_syntax` already rejects `has_capability` (parse error from Cedar); this ADR upgrades the rejection from "incidental" to "guaranteed by spec".
- Custom Subagent/Channel/AclSource entity types from Spec 2 all use the same syntax — no per-entity special cases.

**Negative**
- Atomic migration touches the entity builder, the bench fixture (25 rules), all production tenant `cedar_policies` rows, and 7 Rust test sites. Mitigated by gating each behind an explicit `--apply` and emitting a backup. **No partial-migration window** — Cedar evaluation breaks if the entity shape changes without the policy text changing in lockstep.
- The 50-rule benchmark fixture's measured latency numbers (per L09) will need re-baselining after rewrite (set-membership has different cost characteristics than record access — though Cedar 4.10's set ops are O(log N) and the benchmarked policies have <20 capabilities each, so the delta is likely negligible).
- Cedar schema declarations become more verbose (every entity declares `capabilities: Set<String>`).

**Neutral**
- Performance: Cedar 4.x `Set<String>::contains` against a sorted set is O(log N); equivalent to record-attribute access at the cardinalities Lupid emits (typically <100 capabilities per agent).

## Alternatives considered

- **Cedar 5.x with a hypothetical builtin `has_capability`.** Not released; rejected.
- **Custom Cedar extension function.** Cedar extensions are not stable for runtime registration in 4.x; rejected.
- **Keep the boolean-record shape (`principal.capabilities.web_search`).** Rejected — Spec 3 capability registry is `Set<String>`; sticking with records forces Spec 3 to redesign and breaks Spec 3's containsAny set-membership operators.

## Rollout

1. ADR merged before Spec 2 `S2-10` (printer core) starts.
2. Spec 3 prose corrections (PRE-S2-04) and Spec 1 prose correction (PRE-S2-05 scope) land same-day.
3. Entity builder + bench fixture + Rust tests rewritten in one PR per layer (atomicity required).
4. Bootstrap migration tool (S2-22) for tenant `cedar_policies` rows ships with MVP-1.
5. `validate_policy_syntax` boolean-form rejection lands behind a per-tenant flag in MVP-1; flips to unconditional reject when all tenants are migrated.
