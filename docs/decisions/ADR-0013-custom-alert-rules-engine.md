# ADR-0013: Custom alert rules — a compiled two-plane engine on ClickHouse, no ELK

**Status:** accepted
**Date:** 2026-05-17
**Deciders:** Agentum core team
**Tags:** `alerting`, `lifecycle`, `clickhouse`, `dsl`, `performance`

## Context

Before R25, Agentum had **no user-defined alert rules**. The only alerting
was 12 fixed-threshold built-in anomaly rules (`agentum-audit/src/anomaly.rs`)
plus a hardcoded audit→alert bridge (`crates/agentum-api/src/lib.rs`
`spawn_audit_alert_bridge`) that turns specific high-risk audit event types
into dashboard alerts. D12 designed a per-tenant alert-rule DSL but its
sketched engine (linear `Vec<AlertRule>` scan, per-event `regex` compile,
unbounded per-`(tenant|rule)` `VecDeque` sliding window, 10k-row restart
backfill) does not scale to the documented load (~1000 ev/s/tenant, ≤50
rules/tenant, multi-tenant).

R25 keeps D12's **DSL shape, `alert_rules` table, dedup contract,
compliance-profile coupling, and parallel-cutover strategy verbatim** and
replaces only the *evaluation core*. Two questions had to be settled at the
architecture level and are recorded here:

1. **How is the rule engine made fast** without a JIT?
2. **Why is body/rule search done on the existing ClickHouse stack and not
   on Elasticsearch/ELK?**

### Research basis (condensed; full citations in the R25 spec §12)

- A constrained typed DSL → AST → pluggable backends is the proven
  detection-as-code architecture (Sigma/pySigma, YARA-L 2.0, Falco). The
  parse is cheap; the cost is in the eval plan. **Raw SQL is never exposed
  to rule authors.**
- LLVM/Cranelift JIT for runtime rule compilation is the wrong tool
  (Engelke & Schwarz, CGO 2024: Cranelift ≈ LLVM compile speed; a
  single-pass/template backend is ~16× faster at equal runtime).
  Copy-and-patch (Xu & Kjolstad, OOPSLA 2021) is noted and explicitly
  deferred. For an in-process Rust scalar-per-event detector, "fast
  compilation" = **compile the DSL AST once at rule-load into a flat
  instruction program + precompiled regex + a shared Aho-Corasick
  automaton; parse/compile nothing per event.**
- Predicate indexing (NiagaraCQ / CMU MQO) routes each event to a
  *candidate* rule subset keyed on `event_type`, so the Nth rule does not
  add an Nth scan.
- General stream slicing (Scotty, EDBT 2019) + per-slice mergeable
  aggregates: a fixed-granularity time-sliced ring replaces D12's unbounded
  `VecDeque` — O(1) amortized, bounded memory regardless of event rate.
- Mergeable sketches for non-count thresholds: HyperLogLog for
  `distinct_count`, DDSketch for percentile thresholds. Exact
  (`uniqExact`/`count`) only on the scheduled ClickHouse plane.
- `audit_hourly_mv` (AggregatingMergeTree) already exists; the scheduled
  plane reads it instead of re-scanning raw events.

## Decision

1. **One DSL, one compiler, two backends.** `rule_compiler::compile()`
   lowers a validated `AlertRule`'s predicate AST **once** into a flat
   `Vec<PredOp>` stack-machine program plus precompiled `regex::Regex`
   slots and folded string literals. From the same AST it emits a
   `StreamingPlan` (in-proc engine) and an injection-safe `ClickHousePlan`
   (scheduled plane + backtest). Compilation runs only on upsert / registry
   reload — never on the event hot path.

2. **Predicate-indexed, slice-windowed streaming plane.**
   `rule_engine.rs` subscribes the same `FlightRecorder` channels as
   `AnomalyEngine` (best-effort). Per event: an `event_type → [rule_idx]`
   index yields candidates, one shared Aho-Corasick + `RegexSet` pass
   covers all of a tenant's literals/regexes, the flat program runs for
   survivors, and a fixed-length sliced ring of per-`(rule_id, group_key)`
   partial aggregates (count / HLL / DDSketch / deny-rate) is updated in
   O(1) amortized, bounded memory.

3. **Scheduled ClickHouse plane for the rest.** Long windows, exact
   distinct, high-cardinality `group_by`, and operator-pinned rules run the
   compiled `ClickHousePlan` on `schedule_secs` via a Postgres
   advisory-lock singleton (M14's first consumer; a guarded interval loop
   until M14 lands), preferring `audit_hourly_mv` over raw scans. Backtest
   uses the same plan over a historical range.

4. **DSL-not-raw-SQL safety model.** Every predicate field and string
   value is validated against the **same whitelists** `AuditStore::query`
   already uses (`VALID_EVENT_TYPES`, the column set, `ch_string_safe()`
   which rejects `'` and `\`). `risk_score` operands must parse as finite
   numbers. `regex` operands are capped at `MAX_REGEX_PATTERN_BYTES`
   (4 KB) and compiled with the `regex` crate (RE2 — linear, no
   catastrophic backtracking) at upsert. No raw user text ever reaches a
   SQL string; injection is impossible by construction, identical posture
   to the existing audit query path.

5. **No ELK, in any role.** Body/rule search and threshold evaluation stay
   on the existing ClickHouse + in-process-Rust stack. ELK is rejected as
   the ledger (an additive SIEM mirror fed by D13's dispatcher remains a
   *future, non-ledger* option, out of scope here) for four load-bearing
   reasons:
   - **GDPR erasure.** `erasure.rs` uses ClickHouse async
     `ALTER TABLE … UPDATE/DELETE` mutations; Elasticsearch
     `update_by_query`/`delete_by_query` is a synchronous Lucene rewrite —
     worse at audit scale, and a second system-of-record doubles erasure
     surface.
   - **Integrity hash chain.** `integrity.rs` hashes `ts.timestamp()` at
     **second** precision because ClickHouse `DateTime` is second-granular,
     and re-fetches batches by `event_id`. A second store doubles
     round-trip-fidelity risk and there is no second-precision contract on
     ES.
   - **Exact counts.** Compliance counts use exact ClickHouse `uniqExact`;
     Elasticsearch `cardinality` is approximate (HLL) — unacceptable for
     audit-grade compliance numbers.
   - **No text-search workload.** The actual workload is
     `tenant_id`+time-scoped token/substring prune over
     `body_redacted` (ClickHouse `tokenbf_v1` / `ngrambf_v1` skip
     indexes), not Lucene-grade relevance ranking. A second datastore
     buys nothing the existing stack cannot do.

6. **Supersedes the D12 engine.** D12's DSL shape, `alert_rules` table,
   dedup contract (`u_alerts_open_dedup` partial unique index from
   migration 087), compliance-profile coupling and parallel-cutover
   strategy are kept **verbatim**; only the evaluation core is replaced.
   D12 may be closed as "absorbed into R25" or kept as the Phase-1 MVP.

7. **Parallel cutover via `suppress_system`.** The hardcoded audit→alert
   bridge and the R25 engine both subscribe the same `FlightRecorder`
   stream and run in parallel; the shared `u_alerts_open_dedup` index
   folds any duplicate into one open row. A tenant that has authored a
   rule covering a hardcoded arm sets `action.suppress_system = true` with
   `action.alert_type` equal to that arm's type; the bridge consults
   `RuleRegistry::suppresses_system(tenant, alert_type)` (wait-free) and
   skips its own emission for that tenant only, emitting the
   `agentum_audit_alert_bridge_suppressed_total` metric. The default
   (no such rule) preserves the existing parallel behaviour exactly.
   Full retirement of the bridge is a later, per-deployment decision —
   `suppress_system` is the safe, per-tenant, per-arm cutover lever.

## Alternatives considered

- **LLVM / Cranelift / copy-and-patch JIT for rule compilation.**
  Rejected for v1. CGO 2024 shows the JIT frameworks are too slow to
  compile and a single-pass/template interpreter is ~16× faster at equal
  runtime. Copy-and-patch is the only modern cheap-and-fast technique and
  is explicitly deferred (R-series follow-up if a profile ever demands it).
- **D12's linear scan + per-event regex compile + unbounded `VecDeque`.**
  Functionally correct, does not scale. Replaced by predicate indexing +
  shared AC/RegexSet + sliced rings + mergeable sketches.
- **Elasticsearch/ELK as the audit + search store.** Rejected — see
  Decision §5. GDPR erasure, second-precision integrity chain, exact
  `uniqExact`, and the absence of a real text-search workload all make a
  second datastore a net negative. An additive, non-ledger SIEM mirror via
  D13 remains a future option.
- **Cedar as the alert DSL.** Rejected (also a D12 rejected-alternative).
  Cedar is the authorization engine; alert rules are threshold/aggregate
  detections over a stream, a different shape (Sigma/YARA-L model).
- **Retire the hardcoded bridge immediately on R25 ship.** Rejected.
  Parallel cutover with a per-tenant `suppress_system` opt-in is
  reversible and avoids an all-tenants alerting regression if a customer
  rule is mis-authored. Bridge retirement is deferred.

## Consequences

- Rule compilation is O(rule size), microseconds, off the hot path; the
  event hot path never parses or compiles a regex (D12's per-event compile
  is eliminated). Memory is bounded to `Σ rules × (window/granularity)`
  slices plus ≤16 KB/HLL and ≤8 KB/DDSketch — no unbounded `VecDeque`.
- Streaming distinct/percentile are *approximate* (mergeable sketches);
  rules needing audit-grade exactness tag `metric_arg` with `exact:` and
  auto-route to the scheduled `uniqExact`/`quantile` plane. The UI labels
  streaming sketch metrics as "approx".
- The streaming engine is a best-effort `FlightRecorder` subscriber: under
  overload it evicts itself (alert latency degrades) but **audit
  durability is never affected** — identical contract to `AnomalyEngine`.
  R25 Phase 6 adds a per-tenant per-window candidate-eval fairness budget
  (`agentum_rule_engine_tenant_budget_exhausted_total`) so one tenant's
  ≤50 hot rules cannot starve another tenant's evaluation; shedding is
  transient (resets every fairness window) and never wholly silences a
  tenant.
- ReDoS is bounded by construction: RE2 (no backtracking) + the 4 KB
  pattern cap + compile-at-upsert. A deterministic fixed-seed
  proptest-style fuzz harness (cargo-fuzz/nightly are not available in CI)
  drives ~20k adversarial inputs through `validate()` + `compile()`
  asserting totality (Result, never panic/hang).
- Template injection is closed: `AlertSink` only substitutes the four
  allow-listed `{{...}}` placeholders and HTML/JSON-escapes substituted
  values, so neither a hostile template nor a hostile event-supplied value
  can break out of JSON or inject `<script>`.
- No new datastore, no new delivery infrastructure: fired alerts ride the
  existing `alerts` table, `GET /alerts/events` SSE, and the D13 SIEM
  dispatcher. Body search rides R27's `/logs/events` surface on ClickHouse
  skip indexes.
- The hardcoded audit→alert bridge stays until per-tenant `suppress_system`
  cutover completes; operators get a safe, reversible, per-arm migration
  path rather than a flag-day.
