# ADR-0014: `decision_source` vocabulary — canonicalize to ADR-0010's seven plane IDs

**Status:** Accepted (2026-05-19) — facts verified against codebase HEAD on the same date
**Deciders:** Backend (Rust), SDK (TS), Platform
**Supersedes:** none
**Superseded by:** none
**Related:** ADR-0010 (enforcement plane taxonomy — supplies the seven canonical IDs), L06 (shipped — introduced the column), L06a (shipped — fixed the ingest-wire drop), L15 (open — proposes a different normalization shape; this ADR's resolution should fold L15 into itself or supersede L15)
**Blocks:** Spec 2 MVP-1 GA cross-plane dashboards and compliance reports.

---

## Context — verified codebase state

The `audit_events.decision_source` column was added by L06 (shipped, commits `3e1fa6b1`, `5b8ed336`, `7023a7c1`). Three incompatible vocabularies actively coexist in production rows today; a fourth is proposed by ADR-0010 and emitted by nothing.

### Vocabulary 1 — Rust central + gateway path (long form)

`crates/agentum-authz/src/policy.rs:215-238` defines:

```rust
pub enum DecisionSource {
    CentralEvaluated,      // → "central_evaluated"
    CentralCacheHit,       // → "central_cache_hit"
    LocalPdpEvaluated,     // → "local_pdp_evaluated"  (declared but never assigned)
    LocalPdpCacheHit,      // → "local_pdp_cache_hit"  (declared but never assigned)
}
```

Every emit site in `policy.rs` (`evaluate`, `run_cedar`, `check_cached` at lines 1035, 1487, 1507, 1537, 1563, 1588, 1747, 2000, 2020, 2038, 2058, 2078, 2114, 2146, 2169) writes only `CentralEvaluated` or `CentralCacheHit`. The `LocalPdp*` variants are **dead** — no production code path assigns them. The MCP enforcer (`crates/agentum-mcp/src/enforcer.rs:230,244,306,320`) and gateway enforcer (`crates/agentum-gateway/src/enforcer.rs:635,647,708,720`) propagate `.decision_source.as_str()` into `AuditEvent.decision_source`.

### Vocabulary 2 — TS SDK wire (short form)

`sdk/typescript/src/frameworks/_pdp-observability.ts:61-107` (`mapDecisionSourceToAudit`) emits to `/audit/ingest`:

- `"local_pdp"` — for PDP-served decisions
- `"central"` — for central API decisions
- `"cache"` — declared in `sdk/typescript/src/types.ts:296-304` but no current code path emits it

The hardcoded `"local_pdp"` literal also appears at `sdk/typescript/src/evaluation/cedar-client.ts:725` (emitLocalPdpStaleAudit).

### Vocabulary 3 — Cross-plane long form on the wire

`sdk/typescript/src/types.ts:296-304` declares `AuditIngestRequest.decision_source` accepts the union of both forms above plus `"approval_grant"` (the latter declared but not emitted — would need L02b to ship).

### Vocabulary 4 — ADR-0010 seven canonical plane IDs (proposed, emitted by nothing)

`docs/decisions/ADR-0010-enforcement-plane-taxonomy.md:29-37,44` defines seven planes — `inproc`, `proxy`, `mcp_gateway`, `framework_hook`, `provider_webhook`, `ebpf_obs`, `result_inspect`. Zero call sites emit any of these values today.

### Column type — verified

- `crates/agentum-audit/clickhouse_schema.sql:45`: `decision_source LowCardinality(String) DEFAULT ''`
- `crates/agentum-audit/src/store.rs:2293` (CREATE) + `:2338` (ALTER `ADD COLUMN IF NOT EXISTS`): same.
- `crates/agentum-core/src/models/audit.rs:1340-1345`: struct field is `pub decision_source: String` (plain `String`, not enum, not `Option`). Default via `#[serde(default)]` = `String::new()`. No struct-level validation.

### What is NOT in the codebase

- **`evidence.cache_hit` and `evidence.hitl_grant_id` columns do not exist.** My earlier ADR draft cited them as "added separately" — they're spec-only. Migration discipline allows adding them, but they're not landed.
- **Frontend has zero handling.** `frontend/` has no occurrence of `decision_source` or `decisionSource`. The earlier "buckets unknown sources into Other" claim was incorrect.
- **`collect_advice` does NOT set `decision_source`.** `policy.rs:2181-2191` returns `Vec<String>` of `@advice(...)` bodies. `decision_source` is set independently on `AuthzDecision` at `run_cedar` return time (`policy.rs:1557-1565`), parallel to `advice`, never by the advice parser.

### Spec status — verified

- **L06** shipped (commits above).
- **L06a** shipped (commit `1b3b1f43`) — fixed the gap where the ingest wire dropped `policy_hash`/`decision_source`/`span_id`.

## Decision

1. **Adopt the seven-value canonical vocabulary identical to ADR-0010's plane IDs** for `audit_events.decision_source`: `inproc`, `proxy`, `mcp_gateway`, `framework_hook`, `provider_webhook`, `ebpf_obs`, `result_inspect`.
2. **Introduce a typed enum** in `agentum-core::audit::decision_source` (NEW module) with `#[derive(strum::EnumString, strum::Display)]` so the string ↔ enum round-trip is lossless. Re-exported to all crates that emit `AuditEvent`s.
3. **Replace the existing `DecisionSource` enum** at `crates/agentum-authz/src/policy.rs:215-238` with the new seven-variant enum. Remove the dead `LocalPdp*` variants. Remap the live variants:
   - `CentralEvaluated` → `inproc` (until F01 trusted-forward-proxy ships, every "central" call is in-process by routing topology)
   - `CentralCacheHit` → `inproc` (cache hit semantics belong in a separate column, not in the source-of-decision vocabulary)
4. **Migration on existing rows** (ClickHouse `ALTER TABLE … UPDATE`, via `ensure_schema()` extension):
   - `'central_evaluated'` / `'central_cache_hit'` / `'central'` → `'inproc'`
   - `'local_pdp_evaluated'` / `'local_pdp_cache_hit'` / `'local_pdp'` → `'inproc'`
   - `'cache'` → `'inproc'`
   - Empty string → leave (means "not a decision event")
5. **Separately track the cache/HITL semantics that the current vocabulary smears into `decision_source`** by adding new ClickHouse columns: `cache_hit Bool DEFAULT false` and `hitl_grant_id Nullable(UUID)`. **These columns do not exist yet** — adding them is in scope of this ADR's migration; it is NOT a future "added separately" deferral. The L06a shape carrying `policy_hash` is the wire precedent.
6. **TS SDK update**: `_pdp-observability.ts::mapDecisionSourceToAudit` is replaced. The SDK emits `inproc` everywhere it currently emits `local_pdp`/`central`/`cache`. Cache-hit signal moves to `cache_hit: true` on the wire.
7. **`@advice` parser unchanged** — `collect_advice` does not interact with `decision_source` today and won't post-ADR. When F05 ships, F05's emit site sets `decision_source = result_inspect`.
8. **L15 partial-supersession**: L15's "two-field split" proposal is rejected in favor of this ADR's "single-field canonical + side columns for cache/HITL". L15's "ingest-time normalization" phase is reused as the migration mechanism for in-flight TS SDK payloads during the rollout window.

## Consequences

**Positive**
- One vocabulary, lossless enum round-trip, mechanical migration.
- Compliance reports and cross-plane dashboards become unambiguous on "which plane decided this call".
- Future planes (none currently planned beyond ADR-0010's seven) extend the enum, not the parser.
- The historical `central` vs `local_pdp` distinction (which today incorrectly conflates *where the engine ran* with *which plane intercepted*) is fixed: both are now `inproc` because both intercept in the SDK's process.

**Negative**
- One-shot ClickHouse `ALTER TABLE … UPDATE` over the full `audit_events` table. At pilot data sizes this is sub-minute; at production scale it requires an off-hours window.
- TS SDK semver-minor (the wire field's accepted value set changes).
- Existing dashboards filtering on `decision_source = 'central_evaluated'` need migration.

**Neutral**
- Cache-hit and HITL-grant semantics become more queryable (typed columns), at the cost of two new columns. Per the AUDIT-COLUMN-FIX (PRE-S2-01), these adds must coordinate with the `AuditEventParity` macro to prevent silent drops.

## Alternatives considered

- **Keep four vocabularies, write translators.** Rejected — every translator is a parallel source of truth; auditors cannot reason about "what does this row mean" without knowing which translator wrote it.
- **L15's two-field split (`decision_source` short + `decision_layer`).** Rejected — duplicate information; the seven plane IDs already encode both "where" and "via which mechanism".
- **Wait until F01-F05 actually ship before normalizing.** Rejected — the four-way vocabulary collision is causing query ambiguity today; waiting compounds the migration cost.

## Rollout

1. Land the enum + new columns (`cache_hit`, `hitl_grant_id`) + migration in one Rust PR coordinated with PRE-S2-01 (parity macro).
2. Update Rust emit sites in the same PR.
3. TS SDK PR in lockstep — version-bumped, customers must upgrade SDK alongside server.
4. ClickHouse `ALTER TABLE … UPDATE` runs in the deployment window after both PRs merge.
5. Frontend filter UI (currently empty per the codebase probe) lands with the new seven values when the dashboard is built (separate Spec-4 / observability ticket).
6. Spec 2 MVP-1 GA gates on this ADR being merged and the migration complete.
