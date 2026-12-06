//! RuleCompiler — the "fast compilation" core.
//!
//! Lowers a validated [`AlertRule`]'s [`MatchPredicate`] AST **once** into a
//! flat stack-machine instruction vector ([`PredOp`]) plus a side table of
//! folded string literals and **pre-compiled regexes**. This is the
//! single-pass/template realization of "fast compilation":
//! never parse, never compile a regex, on the per-event hot path.

use agentum_core::models::alert_rule::{
    is_dim_field, AlertRule, DataPlane, MatchOp, MatchPredicate, Metric, Plane, VALID_EVENT_TYPES,
};
use aho_corasick::{AhoCorasick, MatchKind};
use regex::RegexSet;

/// Whitelisted cloud-plane `audit_events` columns a predicate field maps
/// to in the ClickHouse plane. Mirrors the column set in
/// `crates/agentum-audit/src/store.rs` (the `audit_events` DDL).
/// A field not in this map (other than the `detail.` prefix) is rejected
/// at compile so no unknown identifier ever reaches the SQL string.
const CLOUD_COLUMN_FIELDS: &[&str] = &[
    "event_type",
    "severity",
    "agent_id",
    "tenant_id",
    "outcome",
    "tool",
    "resource",
    "user_id",
    "risk_score",
];

/// R38: Whitelisted endpoint-plane `endpoint_audit_events` columns. The
/// endpoint table has a different shape:
/// - `kind` is the event-type column (aliased to `event_type` in the SQL
///   builders), so the predicate field name `event_type` is still used.
/// - It carries `device_id` (the cloud table does not).
/// - It does NOT carry `tool`, `risk_score`, `user_id`, `outcome`,
///   `resource`. Those fields are rejected at `AlertRule::validate` time
///   when `data_plane = Endpoint`, but we also gate at compile time as a
///   defense-in-depth.
///
/// Mirrors the `endpoint_audit_events` DDL in
/// `crates/agentum-audit/src/store.rs` (R25 endpoint-audit pipeline).
const ENDPOINT_COLUMN_FIELDS: &[&str] = &[
    "event_type",
    "severity",
    "agent_id",
    "tenant_id",
    "device_id",
];

/// R38: returns the column whitelist for the given data plane. `Any`
/// allows the union (the SQL builders project NULL for the side that
/// doesn't carry a column, so a leaf on a missing column simply evaluates
/// to false against that side — never a panic).
fn columns_for_plane(plane: DataPlane) -> &'static [&'static str] {
    match plane {
        DataPlane::Cloud => CLOUD_COLUMN_FIELDS,
        DataPlane::Endpoint => ENDPOINT_COLUMN_FIELDS,
        // Union of both, deduplicated. Built once at module init time
        // would be ideal; the cardinality is tiny so we accept the
        // static slice + linear contains lookup.
        DataPlane::Any => UNION_COLUMN_FIELDS,
    }
}

/// R38: union of cloud + endpoint whitelisted columns (for
/// `data_plane = Any` rules). Static-known at compile time so we avoid a
/// `OnceLock`.
const UNION_COLUMN_FIELDS: &[&str] = &[
    "event_type",
    "severity",
    "agent_id",
    "tenant_id",
    "outcome",
    "tool",
    "resource",
    "user_id",
    "risk_score",
    "device_id",
];

/// `true` iff `s` is safe to inline into a ClickHouse single-quoted
/// string literal. **Identical posture** to `ch_string_safe()` in
/// `crates/agentum-audit/src/store.rs` — rejects `'` (string breakout)
/// and `\` (breakout when `allow_backslash_escapes=1`).
fn ch_string_safe(s: &str) -> bool {
    !s.contains('\'') && !s.contains('\\')
}

/// Map a whitelisted predicate field to its SQL expression for the given
/// data plane. Bare columns map 1:1 (subject to the per-plane whitelist);
/// `detail.<path>` lowers to `JSONExtractString(detail, '<seg>', ...)`
/// (the JSON-as-string `detail` column the cloud audit store writes —
/// **cloud-plane only**). For the endpoint plane there is no `detail`
/// column; structured fields live in the `payload` JSON. Until R38
/// extends endpoint-side `detail.*` lowering, a `detail.*` field on an
/// endpoint rule returns `None` (the compile fails — the operator must
/// stick to whitelisted top-level columns).
///
/// Returns `None` for an unknown field so the caller fails the compile
/// (no unknown identifier reaches the SQL).
fn field_to_sql_expr(field: &str, plane: DataPlane) -> Option<String> {
    if let Some(path) = field.strip_prefix("detail.") {
        if path.is_empty() {
            return None;
        }
        // R38: `detail.*` lowering is cloud-only for now. `Any` permits
        // it (the UNION ALL projects the cloud side's `detail`; the
        // endpoint side projects an empty string sentinel — see the
        // SQL builders in `scheduled_rules.rs`).
        if matches!(plane, DataPlane::Endpoint) {
            return None;
        }
        let mut args = String::from("detail");
        for seg in path.split('.') {
            if seg.is_empty() || !ch_string_safe(seg) {
                return None;
            }
            args.push_str(", '");
            args.push_str(seg);
            args.push('\'');
        }
        return Some(format!("JSONExtractString({args})"));
    }
    if columns_for_plane(plane).contains(&field) {
        return Some(field.to_string());
    }
    // R39: Dimension columns (`dim_<name>`) are materialized directly on
    // the cloud `audit_events` table by `ClickHouseAuditStore::ensure_schema`
    // / `apply_tenant_schema`, so the column name is safe to inline once
    // the shape passes the same `^[a-z_][a-z0-9_]*$` suffix check the
    // predicate validator enforces. Existence-against-the-live-schema is
    // checked at rule install (see
    // `routes/alert_rules.rs::validate_dim_fields`); a typo'd `dim_*`
    // that slips through into a compiled rule simply hits a missing
    // column at query time (ClickHouse returns an error, the runner logs
    // and moves on).
    //
    // R38/R39: dims live only on the cloud table — the endpoint
    // `endpoint_audit_events` table carries no `dim_*` columns. Gate the
    // dim arm to non-endpoint planes (mirrors the `detail.*` cloud-only
    // restriction above). On `Any` the UNION ALL projects the cloud
    // side's dim column; the endpoint side projects the empty-string
    // sentinel — so a dim leaf simply evaluates false against the
    // endpoint rows.
    if !matches!(plane, DataPlane::Endpoint) && is_dim_field(field) {
        return Some(field.to_string());
    }
    None
}

/// Index into [`CompiledRule::literals`] (an `eq`/`contains` operand).
pub type LitId = u32;

/// Index into [`CompiledRule::regexes`] (a precompiled `regex::Regex`).
pub type RegexId = u32;

/// Index into the per-rule set tables (an `in`/`not_in` operand list).
pub type SetId = u32;

/// Stable identifier for a whitelisted predicate field.
pub type FieldId = u32;

/// Flat stack-machine instruction. The interpreter walks this
/// vector left-to-right over an evaluation stack of booleans; no per-node
/// vtable, cache-friendly, trivially fuzzable.
/// Numeric comparison kind for [`PredOp::NumCmp`]. Separate from
/// [`MatchOp`] so the engine-side op set is closed and the hot path
/// never re-reads the rule's serde shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NumOp {
    Gt,
    Gte,
    Lt,
    Lte,
}

// `PredOp` carries an `f64` operand (`NumCmp`) so it is `PartialEq` but
// not `Eq`; the only consumers (the interpreter + the golden tests'
// `.contains`) need `PartialEq` alone.
#[derive(Debug, Clone, PartialEq)]
pub enum PredOp {
    /// Push the named field's value onto the field register.
    LoadField(FieldId),
    /// Compare the loaded field against `literals[LitId]` for equality.
    EqLit(LitId),
    /// Test membership of the loaded field in set `SetId`.
    InSet(SetId),
    /// Test whether the loaded field contains `literals[LitId]` as a substring.
    Contains(LitId),
    /// Test the loaded field against precompiled `regexes[RegexId]`.
    RegexSlot(RegexId),
    /// Numeric comparison: parse the loaded field as `f64` and
    /// compare against the inlined finite operand. A non-numeric field
    /// value ⇒ the predicate is false (never a panic). Bypasses the AC
    /// literal fast-path entirely (the operand is a number, not a
    /// folded string literal).
    NumCmp(NumOp, f64),
    /// Pop the top `n` booleans, push their conjunction.
    AndN(u16),
    /// Pop the top `n` booleans, push their disjunction.
    OrN(u16),
    /// Negate the top boolean in place.
    Not,
}

/// Slice granularity for the streaming-plane sliced ring.
/// The window is divided into `window_secs / SLICE_GRANULARITY_SECS`
/// fixed-width buckets; insert/evict/query are O(1) amortized and memory
/// is bounded to that bucket count regardless of event rate (replaces an
/// unbounded `VecDeque`).
pub const SLICE_GRANULARITY_SECS: i64 = 1;

/// Which aggregate the streaming plane maintains per `(rule_id,
/// group_key)`. Mirrors [`Metric`] but is the engine-side kind so the
/// hot path never re-reads the rule's serde shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AggKind {
    /// Sum of per-slice event counts in the window.
    Count,
    /// Ratio `denies / total` over two parallel slice rings.
    DenyRate,
    /// Per-slice HyperLogLog, merged across in-window slices.
    DistinctCount,
    /// Per-slice DDSketch percentile over `risk_score`, merged across
    /// in-window slices (`metric_arg` carries the quantile, default p95).
    PRisk,
    /// Mean `risk_score` over the window (streamable as sum/count).
    AvgRisk,
}

impl AggKind {
    fn from_metric(m: Metric) -> Self {
        match m {
            Metric::Count => AggKind::Count,
            Metric::DenyRate => AggKind::DenyRate,
            Metric::DistinctCount => AggKind::DistinctCount,
            Metric::PRisk => AggKind::PRisk,
            Metric::AvgRisk => AggKind::AvgRisk,
        }
    }
}

/// Streaming plan: the agg kind plus the window/slice geometry
/// the engine uses to size its sliced ring. Built once at compile; the
/// flat `program` lives on [`CompiledRule`] and is shared between planes.
#[derive(Debug, Clone)]
pub struct StreamingPlan {
    pub agg: AggKind,
    /// Sliding-window length in seconds (validated 60..=86400).
    pub window_secs: i64,
    /// Number of ring buckets = `window_secs / SLICE_GRANULARITY_SECS`.
    pub ring_len: usize,
    /// Threshold the windowed aggregate must cross to fire.
    pub threshold: f64,
    /// `metric_arg`-derived percentile for [`AggKind::PRisk`] (0.0..1.0);
    /// defaults to 0.95 when absent or unparseable.
    pub quantile: f64,
    /// Whitelisted group-by field (engine partitions rings by its value);
    /// `None` ⇒ a single global ring per rule.
    pub group_by: Option<String>,
    /// `metric_arg`-derived field whose distinct values the streaming
    /// HyperLogLog counts for [`AggKind::DistinctCount`] (any leading
    /// `exact:` marker is stripped and the field is whitelist-checked).
    /// `None` ⇒ count distinct `agent_id`.
    pub distinct_field: Option<String>,
}

/// Streaming-plane eligibility bound. A rule whose `window_secs` exceeds
/// this is routed to the scheduled plane even when its metric is
/// otherwise stream-able (the sliced ring would have to hold
/// `window_secs / SLICE_GRANULARITY_SECS` buckets — at the 86 400 s max
/// that is far past a reasonable in-memory ring). Default 3600 s (1 h);
/// a const, not yet operator-tunable in v1.
pub const STREAM_WINDOW_MAX_SECS: i64 = 3600;

/// Per-tenant distinct `group_by` key cap for the streaming plane. A
/// `group_by` rule that would fan out past this many distinct
/// keys is demoted to the scheduled plane (where ClickHouse `GROUP BY`
/// is bounded by the query, not by an in-process ring map). The engine
/// also emits `agentum_rule_group_key_overflow_total` on a live overflow.
pub const STREAM_GROUP_KEY_MAX: usize = 10_000;

/// `true` iff the rule's semantics require an exact answer the streaming
/// sketches cannot guarantee. Only the sketch-backed metrics
/// (`distinct_count` via HLL, `p_risk` via DDSketch) can be
/// "exactness-required"; `count` / `deny_rate` / `avg_risk` are already
/// exact in the streaming plane. The signal is the first-class
/// [`AlertRule::exact`] flag (migration 104), replacing the former
/// `exact:` `metric_arg` prefix hack — so `metric_arg` carries only the
/// distinct field / percentile. Pure — safe to unit-test and to call
/// from the pure [`resolve_plane`].
pub fn requires_exactness(rule: &AlertRule) -> bool {
    matches!(rule.metric(), Metric::DistinctCount | Metric::PRisk) && rule.exact
}

/// Parameterized (never string-interpolated) ClickHouse query
/// plan. Built once at compile from the rule's
/// metric + window + optional `group_by` + threshold; the predicate is
/// lowered to a SQL `WHERE` fragment using the **exact** safety posture
/// of `crates/agentum-audit/src/store.rs` — every interpolated string
/// passes `ch_string_safe` (rejects `'` and `\`) and every `event_type`
/// literal is checked against the mirrored `VALID_EVENT_TYPES` whitelist.
/// `risk_score` operands are numeric-validated. `metric_arg` percentiles
/// are clamped. No raw user text ever reaches the SQL string.
#[derive(Debug, Clone)]
pub struct ClickHousePlan {
    /// Engine-side metric (same enum the streaming plane uses).
    pub agg: AggKind,
    /// Sliding-window length in seconds (validated 60..=86400). The
    /// scheduled runner queries `ts >= now() - window_secs`.
    pub window_secs: i64,
    /// The rule's operator-set evaluation cadence in seconds
    /// (migration-103 `schedule_secs`, validated 30..=86400). `None` ⇒ no
    /// explicit cadence; the scheduled runner then falls back to
    /// `window_secs`. Carried on the plan so the runner does not have to
    /// re-read the source rule (the compiled form is the only thing the
    /// registry hands it).
    pub schedule_secs: Option<i64>,
    /// Threshold the windowed aggregate must reach/exceed to fire.
    pub threshold: f64,
    /// `metric_arg`-derived percentile for [`AggKind::PRisk`] (0..1);
    /// defaults to 0.95.
    pub quantile: f64,
    /// Whitelisted `group_by` column (validated against the same field
    /// whitelist `AlertRule::validate` enforces). `None` ⇒ a single
    /// global aggregate, no `GROUP BY`.
    pub group_by: Option<String>,
    /// Field whose distinct values `distinct_count` counts; defaults to
    /// `agent_id`. Whitelisted column name only.
    pub distinct_field: String,
    /// Pre-rendered, injection-safe SQL `WHERE` fragment for the rule's
    /// predicate (already `tenant_id`-anchored by the runner; this is the
    /// predicate-only tail, AND-combined). Empty ⇒ no extra predicate.
    pub predicate_sql: String,
    /// `true` when the metric can be served from the `audit_hourly_mv`
    /// AggregatingMergeTree (count / avg_risk / deny_rate with no
    /// predicate beyond what the MV's key supports). When `false` the
    /// runner reads raw `audit_events` (exact distinct, percentile, or a
    /// rule whose predicate the MV cannot satisfy).
    pub prefer_hourly_mv: bool,
    /// R38: data source for the SQL build. `Cloud` reads `audit_events`
    /// (`ts` column); `Endpoint` reads `endpoint_audit_events`
    /// (`occurred_at` aliased to `ts`, `kind` aliased to `event_type`);
    /// `Any` runs a `UNION ALL` over both, with a `data_plane`
    /// discriminator literal projected on each side.
    pub data_plane: DataPlane,
    /// Endpoint-plane project scope (stringified UUID), carried from the
    /// source rule's `project_id`. When `Some` and non-empty on an
    /// `Endpoint`-plane plan, [`build_query`] AND-combines a
    /// `project_id = '<uuid>'` filter so a project-scoped rule fires only on
    /// its own project's events. `None` ⇒ tenant-wide (historical
    /// behaviour). Validated UUID-only at compile so it is injection-safe to
    /// inline.
    pub project_id: Option<String>,
    /// Endpoint-plane workspace scope (stringified UUID), carried from the
    /// source rule's `workspace_id`. Not used as a query filter (project_id is
    /// the discriminator) but threaded onto the firing's `alerts.workspace_id`
    /// column so the firing surfaces on the workspace alerts page.
    pub workspace_id: Option<String>,
}

/// The output of [`compile`]: a flat program plus its side tables. Built once
/// per rule at upsert / registry reload — never on the event hot path.
#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub rule_id: String,
    pub tenant_id: String,
    /// Predicate-index key: the `event_type` literals this rule gates on, so
    /// the registry routes only candidate rules to an incoming event.
    /// Empty ⇒ the rule does not gate on `event_type`.
    pub gate_event_types: Vec<String>,
    /// Flat instruction program (the lowered AST).
    pub program: Vec<PredOp>,
    /// Folded string literals referenced by `EqLit` / `Contains` and the
    /// flattened `in`/`not_in` set members (set membership is resolved by the
    /// interpreter via the `sets` table below).
    pub literals: Vec<String>,
    /// `in`/`not_in` operand lists, addressed by [`SetId`].
    pub sets: Vec<Vec<String>>,
    /// Regexes compiled exactly once, here. Per-event regex compile is
    /// eliminated.
    pub regexes: Vec<regex::Regex>,
    /// Streaming plan (placeholder).
    pub streaming: Option<StreamingPlan>,
    /// ClickHouse plan (placeholder).
    pub clickhouse: Option<ClickHousePlan>,
    /// Endpoint-plane device target (mirrors `AlertRule::device_id`,
    /// `alert_rules.device_id`, migration 138). `Some(id)` ⇒ the
    /// evaluator structurally pre-filters out every event whose
    /// device identity is not exactly `id`; `None` keeps the
    /// historical "any device" behaviour.
    pub device_id: Option<String>,
    /// R38: data source the rule consumes events from. Mirrors
    /// [`AlertRule::data_plane`] (`alert_rules.data_plane`, migration
    /// `145_alert_rules_data_plane.sql`).
    pub data_plane: DataPlane,
}

/// Compilation failure. Distinct from [`agentum_core::error::AgentumError`]
/// so the registry can map it precisely; wrapped at the API boundary.
#[derive(Debug, thiserror::Error)]
pub enum CompileError {
    #[error("regex pattern failed to compile: {0}")]
    Regex(#[from] regex::Error),
    #[error("predicate operand for op {op:?} on field '{field}' must be {expected}")]
    OperandShape {
        field: String,
        op: MatchOp,
        expected: &'static str,
    },
    #[error("too many child predicates ({0}) for a single AndN/OrN")]
    TooManyChildren(usize),
    #[error("predicate cannot be lowered to a safe ClickHouse expression: {0}")]
    ClickHouseLowering(String),
}

/// Lower a validated rule's predicate AST into a [`CompiledRule`].
///
/// Assumes the rule already passed [`AlertRule::validate`] (whitelists,
/// ranges, regex size cap). This function still re-checks operand *shape*
/// (the validator checks value safety, not op/JSON-type agreement) and
/// compiles each `regex` operand exactly once.
pub fn compile(rule: &AlertRule) -> Result<CompiledRule, CompileError> {
    let mut builder = Builder::default();
    builder.lower(&rule.match_predicate)?;
    let gate_event_types = collect_gate_event_types(&rule.match_predicate);

    // Plane selection. `auto` derives the plane from the rule
    // shape; `streaming`/`scheduled` pin it. Every rule still gets a
    // compiled `ClickHousePlan` so a scheduled-selected rule (or a
    // backtest of any rule) has a ready, injection-safe query.
    let clickhouse = compile_clickhouse_plan(rule)?;
    let plane = resolve_plane(rule);

    let streaming = if matches!(plane, Plane::Scheduled) {
        None
    } else {
        let window_secs = rule.window_secs as i64;
        let ring_len = (window_secs / SLICE_GRANULARITY_SECS).max(1) as usize;
        // The streaming HLL counts distinct values of the same field the
        // scheduled `uniqExact` would. For a `distinct_count` rule
        // `metric_arg` names that field directly (the former `exact:`
        // prefix is gone — exactness is the first-class `rule.exact`
        // flag, whitelisted by `compile_clickhouse_plan`); `None` ⇒
        // default `agent_id`.
        let distinct_field = if matches!(rule.metric(), Metric::DistinctCount) {
            rule.metric_arg
                .as_deref()
                .filter(|f| !f.is_empty())
                .map(str::to_string)
        } else {
            None
        };
        Some(StreamingPlan {
            agg: AggKind::from_metric(rule.metric()),
            window_secs,
            ring_len,
            threshold: rule.threshold as f64,
            quantile: clickhouse.quantile,
            group_by: rule.group_by.clone(),
            distinct_field,
        })
    };

    Ok(CompiledRule {
        rule_id: rule.rule_id.clone(),
        tenant_id: rule.tenant_id.clone(),
        gate_event_types,
        program: builder.program,
        literals: builder.literals,
        sets: builder.sets,
        regexes: builder.regexes,
        streaming,
        clickhouse: Some(clickhouse),
        device_id: rule.device_id.clone(),
        data_plane: rule.data_plane(),
    })
}

/// Plane selection. Returns the *effective* plane for a rule:
/// - operator pin (`streaming` / `scheduled`) is honoured verbatim;
/// - `auto` ⇒ **streaming** iff the metric is stream-able
///   (`count`/`deny_rate`, or `distinct_count`/`p_risk`/`avg_risk` which
///   the engine serves via mergeable sketches / sums) AND
///   `window_secs ≤ STREAM_WINDOW_MAX_SECS` AND there is no `group_by`
///   (an unbounded-cardinality `group_by` would fan the in-process ring
///   map out without bound — those go scheduled, where ClickHouse
///   `GROUP BY` is query-bounded). Otherwise **scheduled**.
///
/// A live group-key cardinality *overflow* (a `group_by` rule that was
/// admitted to streaming but blows past `STREAM_GROUP_KEY_MAX` distinct
/// keys at runtime) is demoted by the engine, not here — that is a
/// runtime signal, surfaced via `agentum_rule_group_key_overflow_total`.
pub fn resolve_plane(rule: &AlertRule) -> Plane {
    match rule.plane() {
        Plane::Streaming => Plane::Streaming,
        Plane::Scheduled => Plane::Scheduled,
        Plane::Auto => {
            // An exactness-required rule (operator set the first-class
            // `exact` flag) cannot be served by the streaming sketch;
            // auto-route it to the scheduled plane,
            // which computes exact `uniqExact` / `quantile`. Pins are
            // still honoured verbatim above (operator override wins).
            if requires_exactness(rule) {
                return Plane::Scheduled;
            }
            let metric_streamable = matches!(
                rule.metric(),
                Metric::Count
                    | Metric::DenyRate
                    | Metric::DistinctCount
                    | Metric::PRisk
                    | Metric::AvgRisk
            );
            let window_ok = (rule.window_secs as i64) <= STREAM_WINDOW_MAX_SECS;
            // A `group_by` over an unbounded-cardinality field cannot be
            // safely bounded in-process; route to the scheduled plane.
            let no_group_by = rule.group_by.is_none();
            if metric_streamable && window_ok && no_group_by {
                Plane::Streaming
            } else {
                Plane::Scheduled
            }
        }
    }
}

/// Per-tenant shared evaluation structures built **once** at registry
/// load from all of a tenant's [`CompiledRule`]s. Folding
/// every literal `eq`/`in`/`contains` operand into one Aho-Corasick
/// automaton and every `regex` operand into one `RegexSet` removes the
/// per-rule N-scan: one AC pass + one RegexSet pass per event covers all
/// of a tenant's rules. Never rebuilt on the event hot path.
pub struct TenantShared {
    /// Double-array-ish AC over the deduplicated literal set. `None` when
    /// the tenant has no literal operands at all.
    pub ac: Option<AhoCorasick>,
    /// AC pattern-id → literal string. Lets a hit set be mapped back to
    /// the concrete strings present in the event without recompiling.
    pub ac_patterns: Vec<String>,
    /// Compiled `RegexSet` over every rule regex (one pass, all rules).
    pub regex_set: RegexSet,
    /// `regex_set` pattern index → owning `(rule_idx)` so a RegexSet hit
    /// can be attributed without recompiling.
    pub regex_owner: Vec<usize>,
}

impl TenantShared {
    /// Map a set of AC pattern-ids (from one event's single AC pass)
    /// back to the concrete literal strings that matched. O(hits).
    pub fn matched_literals(
        &self,
        hits: &std::collections::HashSet<usize>,
    ) -> std::collections::HashSet<&str> {
        hits.iter()
            .filter_map(|&id| self.ac_patterns.get(id).map(String::as_str))
            .collect()
    }
}

/// Build the tenant-shared AC + RegexSet from compiled rules. O(Σ rule
/// size); called only from the registry on load / reload.
pub fn build_tenant_shared(rules: &[CompiledRule]) -> TenantShared {
    // Deduplicate literals across rules so the automaton is minimal.
    let mut seen = std::collections::HashSet::new();
    let mut patterns: Vec<String> = Vec::new();
    for r in rules {
        for lit in &r.literals {
            if seen.insert(lit.clone()) {
                patterns.push(lit.clone());
            }
        }
        for set in &r.sets {
            for m in set {
                if seen.insert(m.clone()) {
                    patterns.push(m.clone());
                }
            }
        }
    }
    let ac = if patterns.is_empty() {
        None
    } else {
        AhoCorasick::builder()
            .match_kind(MatchKind::Standard)
            .ascii_case_insensitive(false)
            .build(&patterns)
            .ok()
    };

    let mut regex_strs: Vec<String> = Vec::new();
    let mut regex_owner: Vec<usize> = Vec::new();
    for (idx, r) in rules.iter().enumerate() {
        for re in &r.regexes {
            regex_strs.push(re.as_str().to_string());
            regex_owner.push(idx);
        }
    }
    // Every pattern already compiled individually in `compile()`, so the
    // set build cannot fail in practice; fall back to an empty set.
    let empty: [&str; 0] = [];
    let regex_set = RegexSet::new(&regex_strs)
        .unwrap_or_else(|_| RegexSet::new(empty).expect("empty RegexSet is infallible"));

    TenantShared {
        ac,
        ac_patterns: patterns,
        regex_set,
        regex_owner,
    }
}

#[derive(Default)]
struct Builder {
    program: Vec<PredOp>,
    literals: Vec<String>,
    sets: Vec<Vec<String>>,
    regexes: Vec<regex::Regex>,
}

impl Builder {
    fn push_literal(&mut self, s: String) -> LitId {
        let id = self.literals.len() as LitId;
        self.literals.push(s);
        id
    }

    fn push_set(&mut self, members: Vec<String>) -> SetId {
        let id = self.sets.len() as SetId;
        self.sets.push(members);
        id
    }

    fn push_regex(&mut self, pattern: &str) -> Result<RegexId, CompileError> {
        let re = regex::Regex::new(pattern)?;
        let id = self.regexes.len() as RegexId;
        self.regexes.push(re);
        Ok(id)
    }

    /// Post-order lowering: emit children, then the combining op, so the
    /// stack interpreter consumes operands top-down.
    fn lower(&mut self, pred: &MatchPredicate) -> Result<(), CompileError> {
        match pred {
            MatchPredicate::AllOf(children) => {
                let n = u16::try_from(children.len())
                    .map_err(|_| CompileError::TooManyChildren(children.len()))?;
                for c in children {
                    self.lower(c)?;
                }
                self.program.push(PredOp::AndN(n));
            }
            MatchPredicate::AnyOf(children) => {
                let n = u16::try_from(children.len())
                    .map_err(|_| CompileError::TooManyChildren(children.len()))?;
                for c in children {
                    self.lower(c)?;
                }
                self.program.push(PredOp::OrN(n));
            }
            MatchPredicate::Not(inner) => {
                self.lower(inner)?;
                self.program.push(PredOp::Not);
            }
            MatchPredicate::Leaf { field, op, value } => {
                self.lower_leaf(field, *op, value)?;
            }
        }
        Ok(())
    }

    fn lower_leaf(
        &mut self,
        field: &str,
        op: MatchOp,
        value: &serde_json::Value,
    ) -> Result<(), CompileError> {
        // Field id is the index of the field name into the literals table —
        // a stable per-rule interning. The interpreter resolves it
        // against the event; the compiler only needs the slot to be stable.
        let field_id = self.push_literal(field.to_string());
        self.program.push(PredOp::LoadField(field_id));

        match op {
            MatchOp::Eq | MatchOp::Neq | MatchOp::Contains => {
                let s = value.as_str().ok_or_else(|| CompileError::OperandShape {
                    field: field.to_string(),
                    op,
                    expected: "a JSON string",
                })?;
                let lit = self.push_literal(s.to_string());
                let instr = if matches!(op, MatchOp::Contains) {
                    PredOp::Contains(lit)
                } else {
                    PredOp::EqLit(lit)
                };
                self.program.push(instr);
                if matches!(op, MatchOp::Neq) {
                    self.program.push(PredOp::Not);
                }
            }
            MatchOp::In | MatchOp::NotIn => {
                let arr = value.as_array().ok_or_else(|| CompileError::OperandShape {
                    field: field.to_string(),
                    op,
                    expected: "a JSON array",
                })?;
                let members: Vec<String> = arr
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect();
                let set = self.push_set(members);
                self.program.push(PredOp::InSet(set));
                if matches!(op, MatchOp::NotIn) {
                    self.program.push(PredOp::Not);
                }
            }
            MatchOp::Regex => {
                let s = value.as_str().ok_or_else(|| CompileError::OperandShape {
                    field: field.to_string(),
                    op,
                    expected: "a JSON string",
                })?;
                let rid = self.push_regex(s)?;
                self.program.push(PredOp::RegexSlot(rid));
            }
            MatchOp::Gt | MatchOp::Gte | MatchOp::Lt | MatchOp::Lte => {
                // Numeric op — bypass the AC literal fast-path
                // entirely; the interpreter parses the loaded field as
                // f64 and compares against this inlined operand. The
                // operand was finite-validated by `AlertRule::validate`
                // (numeric JSON or numeric string).
                let n: f64 = match value {
                    serde_json::Value::Number(num) => {
                        num.as_f64().ok_or_else(|| CompileError::OperandShape {
                            field: field.to_string(),
                            op,
                            expected: "a finite number",
                        })?
                    }
                    serde_json::Value::String(s) => {
                        s.parse().map_err(|_| CompileError::OperandShape {
                            field: field.to_string(),
                            op,
                            expected: "a finite numeric string",
                        })?
                    }
                    _ => {
                        return Err(CompileError::OperandShape {
                            field: field.to_string(),
                            op,
                            expected: "a finite number",
                        })
                    }
                };
                if !n.is_finite() {
                    return Err(CompileError::OperandShape {
                        field: field.to_string(),
                        op,
                        expected: "a finite number",
                    });
                }
                let num_op = match op {
                    MatchOp::Gt => NumOp::Gt,
                    MatchOp::Gte => NumOp::Gte,
                    MatchOp::Lt => NumOp::Lt,
                    _ => NumOp::Lte,
                };
                self.program.push(PredOp::NumCmp(num_op, n));
            }
        }
        Ok(())
    }
}

/// Lower a predicate subtree to an injection-safe ClickHouse boolean
/// expression. **Same safety posture as `count_governance_events` in
/// `crates/agentum-audit/src/store.rs`**: every string operand passes
/// `ch_string_safe` (rejects `'`/`\`), every `event_type` literal is
/// checked against `VALID_EVENT_TYPES`, `risk_score` operands must parse
/// as a finite number, and only whitelisted column / `detail.<path>`
/// fields are referenced. Any violation returns `CompileError` so the
/// rule never reaches the scheduled runner with raw user text in SQL.
fn predicate_to_sql(pred: &MatchPredicate, plane: DataPlane) -> Result<String, CompileError> {
    fn safe_lit(field: &str, s: &str) -> Result<(), CompileError> {
        if !ch_string_safe(s) {
            return Err(CompileError::ClickHouseLowering(format!(
                "value '{s}' contains a forbidden character (' or \\)"
            )));
        }
        if field == "event_type" && !VALID_EVENT_TYPES.contains(&s) {
            return Err(CompileError::ClickHouseLowering(format!(
                "event_type '{s}' is not a known type"
            )));
        }
        Ok(())
    }

    match pred {
        MatchPredicate::AllOf(children) => {
            if children.is_empty() {
                return Ok("1".to_string());
            }
            let parts: Result<Vec<_>, _> = children
                .iter()
                .map(|c| predicate_to_sql(c, plane))
                .collect();
            Ok(format!("({})", parts?.join(" AND ")))
        }
        MatchPredicate::AnyOf(children) => {
            if children.is_empty() {
                return Ok("0".to_string());
            }
            let parts: Result<Vec<_>, _> = children
                .iter()
                .map(|c| predicate_to_sql(c, plane))
                .collect();
            Ok(format!("({})", parts?.join(" OR ")))
        }
        MatchPredicate::Not(inner) => Ok(format!("(NOT {})", predicate_to_sql(inner, plane)?)),
        MatchPredicate::Leaf { field, op, value } => {
            let col = field_to_sql_expr(field, plane).ok_or_else(|| {
                CompileError::ClickHouseLowering(format!(
                    "field '{field}' is not whitelisted on data_plane='{}'",
                    plane.as_str()
                ))
            })?;
            let is_risk = field == "risk_score";
            match op {
                MatchOp::Eq | MatchOp::Neq => {
                    let s = value.as_str().ok_or_else(|| CompileError::OperandShape {
                        field: field.to_string(),
                        op: *op,
                        expected: "a JSON string",
                    })?;
                    if is_risk {
                        let n: f64 = s.parse().map_err(|_| {
                            CompileError::ClickHouseLowering(format!(
                                "risk_score operand '{s}' is not numeric"
                            ))
                        })?;
                        if !n.is_finite() {
                            return Err(CompileError::ClickHouseLowering(
                                "risk_score operand is not finite".into(),
                            ));
                        }
                        let cmp = if matches!(op, MatchOp::Eq) { "=" } else { "!=" };
                        Ok(format!("{col} {cmp} {n}"))
                    } else {
                        safe_lit(field, s)?;
                        let cmp = if matches!(op, MatchOp::Eq) { "=" } else { "!=" };
                        Ok(format!("{col} {cmp} '{s}'"))
                    }
                }
                MatchOp::In | MatchOp::NotIn => {
                    let arr = value.as_array().ok_or_else(|| CompileError::OperandShape {
                        field: field.to_string(),
                        op: *op,
                        expected: "a JSON array",
                    })?;
                    let mut members = Vec::with_capacity(arr.len());
                    for v in arr {
                        let s = v.as_str().ok_or_else(|| CompileError::OperandShape {
                            field: field.to_string(),
                            op: *op,
                            expected: "an array of JSON strings",
                        })?;
                        if is_risk {
                            let n: f64 = s.parse().map_err(|_| {
                                CompileError::ClickHouseLowering(format!(
                                    "risk_score operand '{s}' is not numeric"
                                ))
                            })?;
                            members.push(n.to_string());
                        } else {
                            safe_lit(field, s)?;
                            members.push(format!("'{s}'"));
                        }
                    }
                    let in_list = members.join(", ");
                    let neg = if matches!(op, MatchOp::NotIn) {
                        "NOT "
                    } else {
                        ""
                    };
                    if in_list.is_empty() {
                        // Empty IN () is a ClickHouse syntax error; an
                        // empty `in` matches nothing, `not_in` everything.
                        Ok(if matches!(op, MatchOp::NotIn) {
                            "1"
                        } else {
                            "0"
                        }
                        .to_string())
                    } else {
                        Ok(format!("{col} {neg}IN ({in_list})"))
                    }
                }
                MatchOp::Contains => {
                    let s = value.as_str().ok_or_else(|| CompileError::OperandShape {
                        field: field.to_string(),
                        op: *op,
                        expected: "a JSON string",
                    })?;
                    safe_lit(field, s)?;
                    // `position(haystack, needle) > 0` — substring match,
                    // parameterless and injection-safe via ch_string_safe.
                    Ok(format!("position({col}, '{s}') > 0"))
                }
                MatchOp::Regex => {
                    let s = value.as_str().ok_or_else(|| CompileError::OperandShape {
                        field: field.to_string(),
                        op: *op,
                        expected: "a JSON string",
                    })?;
                    safe_lit(field, s)?;
                    // ClickHouse `match()` uses RE2 (same engine family as
                    // the `regex` crate); the pattern already passed the
                    // crate's compile check + 4 KB cap at validate().
                    Ok(format!("match({col}, '{s}')"))
                }
                MatchOp::Gt | MatchOp::Gte | MatchOp::Lt | MatchOp::Lte => {
                    // Numeric comparison. The operand was already
                    // validated as a finite f64 by `AlertRule::validate`
                    // (numeric JSON or numeric string); re-derive and
                    // inline it UNQUOTED exactly like the `risk_score`
                    // numeric path. The column/`detail.*` expression is
                    // wrapped in `toFloat64OrNull(...)` so a non-numeric
                    // stored value yields NULL (the comparison is then
                    // false in ClickHouse — never an error).
                    let n: f64 = match value {
                        serde_json::Value::Number(num) => num.as_f64().ok_or_else(|| {
                            CompileError::ClickHouseLowering(format!(
                                "numeric operand '{num}' is not representable as f64"
                            ))
                        })?,
                        serde_json::Value::String(s) => s.parse().map_err(|_| {
                            CompileError::ClickHouseLowering(format!(
                                "numeric operand '{s}' is not numeric"
                            ))
                        })?,
                        other => {
                            return Err(CompileError::ClickHouseLowering(format!(
                                "numeric operand {other} is not numeric"
                            )))
                        }
                    };
                    if !n.is_finite() {
                        return Err(CompileError::ClickHouseLowering(
                            "numeric operand is not finite".into(),
                        ));
                    }
                    let cmp = match op {
                        MatchOp::Gt => ">",
                        MatchOp::Gte => ">=",
                        MatchOp::Lt => "<",
                        _ => "<=",
                    };
                    Ok(format!("toFloat64OrNull(toString({col})) {cmp} {n}"))
                }
            }
        }
    }
}

/// Compile the rule's metric + window + predicate into a
/// [`ClickHousePlan`]. Pure; no I/O. The
/// returned plan's `predicate_sql` is the safe predicate-only tail —
/// the scheduled runner anchors `tenant_id = '<uuid>'` + the time bound
/// itself (same as `count_governance_events`).
fn compile_clickhouse_plan(rule: &AlertRule) -> Result<ClickHousePlan, CompileError> {
    let agg = AggKind::from_metric(rule.metric());
    let window_secs = rule.window_secs as i64;
    let schedule_secs = rule.schedule_secs.map(i64::from);
    let data_plane = rule.data_plane();
    // R25 §5.4 Phase-3: `metric_arg` carries only the argument now
    // (the `exact:` prefix hack is gone — exactness is `rule.exact`).
    // For `p_risk` it is the percentile.
    let quantile = rule
        .metric_arg
        .as_deref()
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|q| *q > 0.0 && *q < 1.0)
        .unwrap_or(0.95);

    // `distinct_count` counts distinct values of `metric_arg`'s field
    // (default agent_id). Reuse the column whitelist so an injected
    // identifier can't reach `uniqExact(<col>)`. For non-distinct
    // metrics `metric_arg` is NOT a field (e.g. `p_risk` uses it as the
    // percentile) — only validate it as a column for `DistinctCount`.
    let distinct_field = if matches!(rule.metric(), Metric::DistinctCount) {
        match rule.metric_arg.as_deref() {
            Some(f) if !f.is_empty() => field_to_sql_expr(f, data_plane).ok_or_else(|| {
                CompileError::ClickHouseLowering(format!(
                    "distinct_count metric_arg field '{f}' is not whitelisted on \
                     data_plane='{}'",
                    data_plane.as_str()
                ))
            })?,
            _ => "agent_id".to_string(),
        }
    } else {
        "agent_id".to_string()
    };

    let group_by = match rule.group_by.as_deref() {
        Some(g) => Some(field_to_sql_expr(g, data_plane).ok_or_else(|| {
            CompileError::ClickHouseLowering(format!(
                "group_by field '{g}' is not whitelisted on data_plane='{}'",
                data_plane.as_str()
            ))
        })?),
        None => None,
    };

    let predicate_sql = predicate_to_sql(&rule.match_predicate, data_plane)?;

    // The `audit_hourly_mv` AggregatingMergeTree only carries
    // count/avg_risk/denies keyed by (tenant_id, hour, agent_id,
    // event_type). It can serve count / avg_risk / deny_rate ONLY when
    // the rule has no predicate beyond an event_type gate and no
    // group_by other than agent_id/event_type. Anything else (a tool /
    // resource / detail predicate, distinct, percentile) must read raw
    // `audit_events`. Conservative: prefer the MV only for the simplest
    // shapes (prefer audit_hourly_mv; raw only when the rule shape
    // requires it).
    let predicate_is_event_type_only = predicate_is_event_type_gate_only(&rule.match_predicate);
    // The MV read path produces a single scalar (no per-group rows); a
    // `group_by` rule must read raw `audit_events` so the runner gets
    // grouped output. Only the no-group-by simple shapes use the MV.
    // R38: the `audit_hourly_mv` materialised view only exists for the
    // cloud `audit_events` table. Endpoint and union rules must always
    // read raw rows, regardless of how simple the shape is.
    let prefer_hourly_mv = matches!(data_plane, DataPlane::Cloud)
        && matches!(agg, AggKind::Count | AggKind::AvgRisk | AggKind::DenyRate)
        && predicate_is_event_type_only
        && rule.group_by.is_none();

    // Project scope is inlined into SQL by `build_query`, so it MUST be a
    // bare UUID — reject anything else (quotes / backslashes / arbitrary
    // text) by parsing it. A malformed value drops the filter rather than
    // failing the whole compile (the rule still works, just tenant-wide).
    let project_id = rule.project_id.as_deref().and_then(|s| {
        if s.is_empty() {
            None
        } else if uuid::Uuid::parse_str(s).is_ok() {
            Some(s.to_string())
        } else {
            tracing::warn!(
                rule_id = %rule.rule_id,
                project_id = %s,
                "scheduled rule project_id is not a valid UUID; ignoring scope filter"
            );
            None
        }
    });

    // workspace_id is threaded onto the firing's scope column only (not a
    // query filter); validate as UUID so a malformed value becomes None
    // rather than poisoning the alert row.
    let workspace_id = rule.workspace_id.as_deref().and_then(|s| {
        if s.is_empty() || uuid::Uuid::parse_str(s).is_err() {
            None
        } else {
            Some(s.to_string())
        }
    });

    Ok(ClickHousePlan {
        agg,
        window_secs,
        schedule_secs,
        threshold: rule.threshold as f64,
        quantile,
        group_by,
        distinct_field,
        predicate_sql,
        prefer_hourly_mv,
        data_plane,
        project_id,
        workspace_id,
    })
}

/// `true` iff the predicate is solely `event_type` equality/`in`
/// constraints (optionally AND-combined) — the only predicate shape the
/// `audit_hourly_mv` key can satisfy. Anything referencing another
/// field, or an OR/NOT, forces a raw-table read.
fn predicate_is_event_type_gate_only(pred: &MatchPredicate) -> bool {
    match pred {
        MatchPredicate::AllOf(children) => children.iter().all(predicate_is_event_type_gate_only),
        MatchPredicate::AnyOf(_) | MatchPredicate::Not(_) => false,
        MatchPredicate::Leaf { field, op, .. } => {
            field == "event_type" && matches!(op, MatchOp::Eq | MatchOp::In)
        }
    }
}

/// Collect the `event_type` equality/`in` literals at the top of the tree so
/// the registry can build its predicate index. Only direct
/// `eq`/`in` leaves contribute a gate; anything under a `not` or a deeper
/// `any_of` is conservatively ignored (no gate ⇒ rule is always a candidate).
fn collect_gate_event_types(pred: &MatchPredicate) -> Vec<String> {
    fn walk(pred: &MatchPredicate, out: &mut Vec<String>, negated: bool) {
        match pred {
            MatchPredicate::AllOf(children) => {
                for c in children {
                    walk(c, out, negated);
                }
            }
            MatchPredicate::AnyOf(_) | MatchPredicate::Not(_) => {
                // Disjunction / negation cannot produce a safe single-field
                // gate — leave the rule un-gated (always a candidate).
            }
            MatchPredicate::Leaf { field, op, value } if field == "event_type" && !negated => {
                match op {
                    MatchOp::Eq => {
                        if let Some(s) = value.as_str() {
                            out.push(s.to_string());
                        }
                    }
                    MatchOp::In => {
                        if let Some(arr) = value.as_array() {
                            out.extend(arr.iter().filter_map(|v| v.as_str().map(String::from)));
                        }
                    }
                    _ => {}
                }
            }
            MatchPredicate::Leaf { .. } => {}
        }
    }
    let mut out = Vec::new();
    walk(pred, &mut out, false);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_core::models::alert_rule::{
        Action, AlertRule, DataPlaneField, MetricField, PlaneField,
    };
    use serde_json::json;

    fn rule_with(predicate: MatchPredicate) -> AlertRule {
        AlertRule {
            rule_id: "r1".into(),
            tenant_id: "t1".into(),
            workspace_id: None,
            project_id: None,
            name: "rule".into(),
            enabled: true,
            match_predicate: predicate,
            window_secs: 300,
            threshold: 3,
            action: Action {
                alert_type: "operational_alert".into(),
                severity: "HIGH".into(),
                title_template: "t".into(),
                dedup_key_template: "d".into(),
                suppress_system: false,
                sinks: vec![],
            },
            metric: MetricField::default(),
            metric_arg: None,
            group_by: None,
            plane: PlaneField::default(),
            schedule_secs: None,
            exact: false,
            created_by: "op".into(),
            updated_at: None,
            device_id: None,
            data_plane: DataPlaneField::default(),
        }
    }

    fn leaf(field: &str, op: MatchOp, value: serde_json::Value) -> MatchPredicate {
        MatchPredicate::Leaf {
            field: field.into(),
            op,
            value,
        }
    }

    #[test]
    fn golden_nested_program() {
        // all_of[ eq(event_type, "tool_call"),
        //         any_of[ in(tool, [...]), not(regex(resource, "^/etc")) ] ]
        let pred = MatchPredicate::AllOf(vec![
            leaf("event_type", MatchOp::Eq, json!("tool_call")),
            MatchPredicate::AnyOf(vec![
                leaf("tool", MatchOp::In, json!(["bash", "python_exec"])),
                MatchPredicate::Not(Box::new(leaf("resource", MatchOp::Regex, json!("^/etc")))),
            ]),
        ]);
        let compiled = compile(&rule_with(pred)).expect("compiles");

        // Field slots interleave with the operand literals, so assert by the
        // instruction *kinds* the lowering must emit, in post-order.
        let kinds: Vec<&'static str> = compiled
            .program
            .iter()
            .map(|op| match op {
                PredOp::LoadField(_) => "LoadField",
                PredOp::EqLit(_) => "EqLit",
                PredOp::InSet(_) => "InSet",
                PredOp::Contains(_) => "Contains",
                PredOp::RegexSlot(_) => "RegexSlot",
                PredOp::NumCmp(_, _) => "NumCmp",
                PredOp::AndN(_) => "AndN",
                PredOp::OrN(_) => "OrN",
                PredOp::Not => "Not",
            })
            .collect();

        assert_eq!(
            kinds,
            vec![
                "LoadField",
                "EqLit", // eq(event_type, ...)
                "LoadField",
                "InSet", // in(tool, [...])
                "LoadField",
                "RegexSlot",
                "Not",  // not(regex(resource, ...))
                "OrN",  // any_of of the two above
                "AndN", // all_of root
            ]
        );

        // Combiners carry the correct arity.
        assert!(compiled.program.contains(&PredOp::OrN(2)));
        assert!(compiled.program.contains(&PredOp::AndN(2)));

        // Exactly one regex precompiled (the one `regex` operand), once.
        assert_eq!(compiled.regexes.len(), 1);
        // One `in` operand list captured.
        assert_eq!(compiled.sets.len(), 1);
        assert_eq!(
            compiled.sets[0],
            vec!["bash".to_string(), "python_exec".to_string()]
        );
        // `event_type=tool_call` is a usable predicate-index gate.
        assert_eq!(compiled.gate_event_types, vec!["tool_call".to_string()]);
    }

    #[test]
    fn neq_lowers_to_eq_then_not() {
        let compiled =
            compile(&rule_with(leaf("outcome", MatchOp::Neq, json!("allow")))).expect("compiles");
        assert_eq!(
            compiled.program,
            vec![PredOp::LoadField(0), PredOp::EqLit(1), PredOp::Not]
        );
    }

    #[test]
    fn not_in_lowers_to_inset_then_not() {
        let compiled = compile(&rule_with(leaf(
            "tool",
            MatchOp::NotIn,
            json!(["rm", "curl"]),
        )))
        .expect("compiles");
        assert_eq!(
            compiled.program,
            vec![PredOp::LoadField(0), PredOp::InSet(0), PredOp::Not]
        );
        assert_eq!(compiled.regexes.len(), 0);
    }

    #[test]
    fn bad_regex_returns_compile_error() {
        // `validate()` would normally reject this first, but `compile` must
        // also fail closed if handed a bad pattern.
        let err = compile(&rule_with(leaf(
            "resource",
            MatchOp::Regex,
            json!("(unclosed"),
        )))
        .unwrap_err();
        assert!(matches!(err, CompileError::Regex(_)), "got {err:?}");
    }

    #[test]
    fn wrong_operand_shape_is_rejected() {
        // `in` with a scalar (should be an array).
        let err = compile(&rule_with(leaf("tool", MatchOp::In, json!("bash")))).unwrap_err();
        assert!(
            matches!(err, CompileError::OperandShape { .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn any_of_event_type_does_not_produce_gate() {
        let pred = MatchPredicate::AnyOf(vec![
            leaf("event_type", MatchOp::Eq, json!("tool_call")),
            leaf("event_type", MatchOp::Eq, json!("llm_call")),
        ]);
        let compiled = compile(&rule_with(pred)).expect("compiles");
        assert!(compiled.gate_event_types.is_empty());
    }

    // ---- ClickHousePlan SQL generation (golden) ----

    fn metric_arg_rule(
        predicate: MatchPredicate,
        metric: Metric,
        metric_arg: Option<&str>,
        group_by: Option<&str>,
    ) -> AlertRule {
        let mut r = rule_with(predicate);
        r.metric = MetricField(metric);
        r.metric_arg = metric_arg.map(str::to_string);
        r.group_by = group_by.map(str::to_string);
        r
    }

    #[test]
    fn ch_plan_predicate_sql_is_parameterized_and_safe() {
        // all_of[ eq(event_type, tool_call), in(tool, [bash, python_exec]),
        //         not(contains(resource, "/etc")) ]
        let pred = MatchPredicate::AllOf(vec![
            leaf("event_type", MatchOp::Eq, json!("tool_call")),
            leaf("tool", MatchOp::In, json!(["bash", "python_exec"])),
            MatchPredicate::Not(Box::new(leaf("resource", MatchOp::Contains, json!("/etc")))),
        ]);
        let plan = compile(&rule_with(pred))
            .expect("compiles")
            .clickhouse
            .expect("clickhouse plan present");
        assert_eq!(
            plan.predicate_sql,
            "(event_type = 'tool_call' AND tool IN ('bash', 'python_exec') \
             AND (NOT position(resource, '/etc') > 0))"
        );
        // Not MV-eligible: tool/resource predicate ⇒ raw audit_events.
        assert!(!plan.prefer_hourly_mv);
    }

    // `dim_<name>` lowers to a bare column reference (the dim is
    // materialized by `apply_tenant_schema` on `audit_events`).
    // Existence is checked separately at install (see
    // `routes/alert_rules.rs`), so the compiler trusts the field once it
    // parses.
    #[test]
    fn ch_plan_dim_field_lowers_to_bare_column() {
        let pred = MatchPredicate::AllOf(vec![
            leaf("event_type", MatchOp::Eq, json!("tool_call")),
            leaf("dim_account_id", MatchOp::Eq, json!("acme")),
        ]);
        let plan = compile(&rule_with(pred))
            .expect("compiles")
            .clickhouse
            .expect("plan");
        assert!(
            plan.predicate_sql.contains("dim_account_id = 'acme'"),
            "expected `dim_account_id = 'acme'` in predicate_sql, got: {}",
            plan.predicate_sql
        );
        // A dim_* predicate is not event_type-only ⇒ raw audit_events.
        assert!(!plan.prefer_hourly_mv);
    }

    #[test]
    fn ch_plan_count_event_type_only_prefers_hourly_mv() {
        let pred = leaf("event_type", MatchOp::Eq, json!("auth_failed"));
        let plan = compile(&rule_with(pred))
            .expect("compiles")
            .clickhouse
            .expect("plan");
        assert!(matches!(plan.agg, AggKind::Count));
        assert_eq!(plan.predicate_sql, "event_type = 'auth_failed'");
        assert!(
            plan.prefer_hourly_mv,
            "count + event_type-only ⇒ audit_hourly_mv"
        );
    }

    #[test]
    fn ch_plan_distinct_count_uses_metric_arg_field() {
        let pred = leaf("event_type", MatchOp::Eq, json!("tool_call"));
        let plan = compile(&metric_arg_rule(
            pred,
            Metric::DistinctCount,
            Some("user_id"),
            None,
        ))
        .expect("compiles")
        .clickhouse
        .expect("plan");
        assert!(matches!(plan.agg, AggKind::DistinctCount));
        assert_eq!(plan.distinct_field, "user_id");
        // Exact distinct never served from the MV.
        assert!(!plan.prefer_hourly_mv);
    }

    #[test]
    fn ch_plan_p_risk_quantile_from_metric_arg() {
        let pred = leaf("event_type", MatchOp::Eq, json!("tool_call"));
        let plan = compile(&metric_arg_rule(pred, Metric::PRisk, Some("0.99"), None))
            .expect("compiles")
            .clickhouse
            .expect("plan");
        assert!(matches!(plan.agg, AggKind::PRisk));
        assert!((plan.quantile - 0.99).abs() < 1e-9);
    }

    #[test]
    fn ch_plan_detail_path_lowers_to_json_extract() {
        let pred = leaf("detail.http.method", MatchOp::Eq, json!("POST"));
        let plan = compile(&rule_with(pred))
            .expect("compiles")
            .clickhouse
            .expect("plan");
        assert_eq!(
            plan.predicate_sql,
            "JSONExtractString(detail, 'http', 'method') = 'POST'"
        );
    }

    #[test]
    fn ch_plan_risk_score_operand_must_be_numeric() {
        let pred = leaf("risk_score", MatchOp::Eq, json!("not-a-number"));
        let err = compile(&rule_with(pred)).unwrap_err();
        assert!(
            matches!(err, CompileError::ClickHouseLowering(_)),
            "got {err:?}"
        );
        // Numeric is accepted and inlined without quotes.
        let ok = compile(&rule_with(leaf("risk_score", MatchOp::Eq, json!("0.75"))))
            .expect("compiles")
            .clickhouse
            .expect("plan");
        assert_eq!(ok.predicate_sql, "risk_score = 0.75");
    }

    #[test]
    fn ch_plan_numeric_ops_lower_to_tofloat64ornull_comparison() {
        // risk_score column gt 0.8 → toFloat64OrNull(toString(...)) > 0.8
        let plan = compile(&rule_with(leaf("risk_score", MatchOp::Gt, json!(0.8))))
            .expect("compiles")
            .clickhouse
            .expect("plan");
        assert_eq!(
            plan.predicate_sql,
            "toFloat64OrNull(toString(risk_score)) > 0.8"
        );

        // detail.<path> numeric string operand, all four ops.
        for (op, sym) in [
            (MatchOp::Gt, ">"),
            (MatchOp::Gte, ">="),
            (MatchOp::Lt, "<"),
            (MatchOp::Lte, "<="),
        ] {
            let plan = compile(&rule_with(leaf("detail.total_tokens", op, json!("1000"))))
                .expect("compiles")
                .clickhouse
                .expect("plan");
            assert_eq!(
                plan.predicate_sql,
                format!(
                    "toFloat64OrNull(toString(JSONExtractString(detail, 'total_tokens'))) {sym} 1000"
                )
            );
        }
    }

    #[test]
    fn numeric_op_lowers_to_numcmp_bypassing_ac_literals() {
        let compiled =
            compile(&rule_with(leaf("risk_score", MatchOp::Gte, json!(0.5)))).expect("compiles");
        assert!(
            compiled
                .program
                .iter()
                .any(|op| matches!(op, PredOp::NumCmp(NumOp::Gte, _))),
            "numeric op must lower to a NumCmp instruction, got {:?}",
            compiled.program
        );
        // No string literal contributed for the numeric operand (only
        // the LoadField name slot).
        assert_eq!(compiled.literals, vec!["risk_score".to_string()]);
        assert!(compiled.sets.is_empty());
        assert!(compiled.regexes.is_empty());
    }

    #[test]
    fn ch_plan_rejects_quote_breakout_in_predicate() {
        let pred = leaf("tool", MatchOp::Eq, json!("ba'sh"));
        let err = compile(&rule_with(pred)).unwrap_err();
        assert!(
            matches!(err, CompileError::ClickHouseLowering(_)),
            "got {err:?}"
        );
    }

    #[test]
    fn ch_plan_rejects_unknown_event_type_literal() {
        let pred = leaf("event_type", MatchOp::Eq, json!("totally_made_up"));
        let err = compile(&rule_with(pred)).unwrap_err();
        assert!(
            matches!(err, CompileError::ClickHouseLowering(_)),
            "got {err:?}"
        );
    }

    // ---- plane-selection matrix ----

    fn plane_rule(
        metric: Metric,
        window_secs: i32,
        group_by: Option<&str>,
        pin: agentum_core::models::alert_rule::Plane,
    ) -> AlertRule {
        let mut r = rule_with(leaf("event_type", MatchOp::Eq, json!("tool_call")));
        r.metric = MetricField(metric);
        r.window_secs = window_secs;
        r.group_by = group_by.map(str::to_string);
        r.plane = PlaneField(pin);
        r
    }

    #[test]
    fn plane_matrix_auto_routes_by_shape() {
        use agentum_core::models::alert_rule::Plane;
        // count, short window, no group_by ⇒ streaming
        assert_eq!(
            resolve_plane(&plane_rule(Metric::Count, 300, None, Plane::Auto)),
            Plane::Streaming
        );
        // window beyond STREAM_WINDOW_MAX_SECS ⇒ scheduled
        assert_eq!(
            resolve_plane(&plane_rule(Metric::Count, 7200, None, Plane::Auto)),
            Plane::Scheduled
        );
        // any group_by under auto ⇒ scheduled (unbounded cardinality)
        assert_eq!(
            resolve_plane(&plane_rule(
                Metric::Count,
                300,
                Some("agent_id"),
                Plane::Auto
            )),
            Plane::Scheduled
        );
        // deny_rate short window ⇒ streaming
        assert_eq!(
            resolve_plane(&plane_rule(Metric::DenyRate, 600, None, Plane::Auto)),
            Plane::Streaming
        );
    }

    #[test]
    fn plane_matrix_operator_pin_is_honoured() {
        use agentum_core::models::alert_rule::Plane;
        // Pinned streaming even though window is long.
        assert_eq!(
            resolve_plane(&plane_rule(Metric::Count, 7200, None, Plane::Streaming)),
            Plane::Streaming
        );
        // Pinned scheduled even though shape is streamable.
        assert_eq!(
            resolve_plane(&plane_rule(Metric::Count, 300, None, Plane::Scheduled)),
            Plane::Scheduled
        );
    }

    #[test]
    fn ch_plan_carries_explicit_schedule_secs_independent_of_window() {
        // A rule with schedule_secs=60, window_secs=7200 must compile a
        // plan whose schedule_secs is 60 (NOT the window). Absent ⇒ None.
        let mut r = rule_with(leaf("event_type", MatchOp::Eq, json!("tool_call")));
        r.window_secs = 7200;
        r.schedule_secs = Some(60);
        let plan = compile(&r).expect("compiles").clickhouse.expect("plan");
        assert_eq!(plan.schedule_secs, Some(60));
        assert_eq!(plan.window_secs, 7200);

        let mut none = rule_with(leaf("event_type", MatchOp::Eq, json!("tool_call")));
        none.schedule_secs = None;
        let plan2 = compile(&none).expect("compiles").clickhouse.expect("plan");
        assert_eq!(plan2.schedule_secs, None);
    }

    #[test]
    fn scheduled_pinned_rule_has_no_streaming_plan_but_has_ch_plan() {
        use agentum_core::models::alert_rule::Plane;
        let compiled =
            compile(&plane_rule(Metric::Count, 300, None, Plane::Scheduled)).expect("compiles");
        assert!(compiled.streaming.is_none());
        assert!(compiled.clickhouse.is_some());
    }

    // ---- ReDoS / DSL-parser fuzz ----
    //
    // `cargo-fuzz` + a nightly toolchain are NOT available in this
    // environment, so the load-bearing gate is this deterministic,
    // fixed-seed, proptest-style harness: it drives many thousands of
    // seeded pseudo-random inputs (including oversized, adversarial, and
    // catastrophic-backtracking-shaped regex patterns) through
    // `AlertRule::validate()` and `rule_compiler::compile()` and asserts
    // neither **ever panics** and that malformed input is rejected
    // cleanly (`Result::Err`, never a panic / hang). The `regex` crate is
    // RE2 (linear, no backtracking) and patterns are size-capped at
    // validate(), so a ReDoS pattern cannot blow up compile time; this
    // harness proves the *bounding* holds across a wide input space. No
    // new dependency: a hand-rolled fixed-seed xorshift64* PRNG, so the
    // run is reproducible.

    /// Reproducible xorshift64* PRNG (no external dep).
    struct FuzzRng(u64);

    impl FuzzRng {
        fn new(seed: u64) -> Self {
            Self(seed | 1)
        }
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
            &xs[(self.next_u64() as usize) % xs.len()]
        }
        fn range(&mut self, lo: u64, hi: u64) -> u64 {
            lo + self.next_u64() % (hi - lo + 1)
        }
    }

    /// Adversarial / malformed string operands: catastrophic-backtracking
    /// regex shapes (inert under RE2 but the classic ReDoS forms),
    /// oversized patterns (past `MAX_REGEX_PATTERN_BYTES`), SQL/JSON
    /// breakout attempts, unbalanced groups, huge repetitions.
    fn adversarial_strings() -> Vec<String> {
        vec![
            "(a+)+$".to_string(),
            "(a|aa)+$".to_string(),
            "(.*a){25}".to_string(),
            "(x+x+)+y".to_string(),
            "(([a-z])+.)+[A-Z]([a-z])+".to_string(),
            "a".repeat(8192), // > 4 KB cap
            "(".to_string() + &")".repeat(5000),
            "[".repeat(4097),         // > cap, unbalanced
            "a{1000000}".to_string(), // huge bounded repetition
            "(?P<n>".to_string() + &"a".repeat(5000) + ")",
            "'; DROP TABLE alert_rules; --".to_string(),
            "x' OR '1'='1".to_string(),
            "back\\slash".to_string(),
            "\u{0}\u{1}\u{1f}".to_string(),
            "{{tenant_id}}<script>".to_string(),
            "тест".repeat(2000),
            "".to_string(),
            "*".to_string(),
            "(?i)(a|b|c|d|e|f)*$".to_string(),
            "^(\\w+\\s?)*$".to_string(),
        ]
    }

    fn random_value(rng: &mut FuzzRng, adversarial: &[String]) -> serde_json::Value {
        match rng.next_u64() % 5 {
            0 => json!(rng.pick(adversarial)),
            1 => json!([rng.pick(adversarial), rng.pick(adversarial)]),
            2 => json!(rng.next_u64()), // wrong type (number)
            3 => json!(rng.next_u64().is_multiple_of(2)), // wrong type (bool)
            _ => serde_json::Value::Null, // wrong type (null)
        }
    }

    fn random_predicate(rng: &mut FuzzRng, depth: u8, adversarial: &[String]) -> MatchPredicate {
        const FIELDS: &[&str] = &[
            "event_type",
            "tool",
            "resource",
            "risk_score",
            "detail.a.b",
            "detail.",     // invalid (empty path)
            "not_a_field", // not whitelisted
            "agent_id",
            "user_id",
            "detail.x'y", // unsafe detail seg
        ];
        const OPS: &[MatchOp] = &[
            MatchOp::Eq,
            MatchOp::Neq,
            MatchOp::In,
            MatchOp::NotIn,
            MatchOp::Contains,
            MatchOp::Regex,
        ];
        if depth == 0 || rng.next_u64().is_multiple_of(3) {
            return MatchPredicate::Leaf {
                field: rng.pick(FIELDS).to_string(),
                op: *rng.pick(OPS),
                value: random_value(rng, adversarial),
            };
        }
        let n = rng.range(0, 4) as usize; // include 0 (empty combinators)
        let kids: Vec<MatchPredicate> = (0..n)
            .map(|_| random_predicate(rng, depth - 1, adversarial))
            .collect();
        match rng.next_u64() % 3 {
            0 => MatchPredicate::AllOf(kids),
            1 => MatchPredicate::AnyOf(kids),
            _ => MatchPredicate::Not(Box::new(random_predicate(
                rng,
                depth.saturating_sub(1),
                adversarial,
            ))),
        }
    }

    /// The gate: validate() + compile() are total functions over
    /// a wide adversarial input space — they return `Result`, never
    /// panic, never hang. RE2's linearity + the 4 KB cap mean even the
    /// classic ReDoS shapes compile (or are rejected) in bounded time.
    #[test]
    fn fuzz_validate_and_compile_never_panic_on_adversarial_input() {
        let adversarial = adversarial_strings();
        // Fixed seed → reproducible. Many iterations to cover the space.
        let mut rng = FuzzRng::new(0x5235_5F50_3036_5F46); // fixed seed
        for i in 0..20_000u64 {
            let pred = random_predicate(&mut rng, 4, &adversarial);
            // Also fuzz the numeric ranges / metric_arg the validator
            // and compiler both touch.
            let window = rng.range(0, 200_000) as i32 - 1_000; // incl. out-of-range / negative
            let threshold = rng.range(0, 100) as i32 - 5; // incl. <= 0
            let metric = *rng.pick(&[
                Metric::Count,
                Metric::DistinctCount,
                Metric::AvgRisk,
                Metric::DenyRate,
                Metric::PRisk,
            ]);
            let mut rule = rule_with(pred);
            rule.window_secs = window;
            rule.threshold = threshold;
            rule.metric = MetricField(metric);
            rule.metric_arg = if i % 4 == 0 {
                Some(rng.pick(&adversarial).clone())
            } else {
                None
            };
            rule.group_by = if i % 5 == 0 {
                Some(rng.pick(&adversarial).clone())
            } else {
                None
            };

            // 1. validate() is total — returns Ok or Err, never a
            //    panic/hang, over the whole adversarial space (the test
            //    harness aborts the process on any panic, so simply
            //    reaching the next line proves totality).
            let validated = rule.validate();
            let _ = validated;

            // 2. compile() is total too. NOTE: `validate()` checks value
            //    safety + field whitelist + regex; it deliberately does
            //    NOT check op-vs-JSON-type agreement (see `compile`'s doc
            //    comment) — that operand-shape re-check is `compile()`'s
            //    job and is *expected* to fail closed with
            //    `CompileError::OperandShape` for e.g. `in` + a scalar.
            //    So a validated rule may still be a clean `Err` here; the
            //    property is **totality / fail-closed**, never a
            //    panic or hang (the ReDoS gate), not validate ⟹ compile.
            let compiled = compile(&rule);
            match compiled {
                Ok(_) | Err(_) => { /* both are clean, non-panicking outcomes */ }
            }
        }
    }

    /// Targeted: an oversized regex (past `MAX_REGEX_PATTERN_BYTES`) is
    /// rejected by validate() *before* it ever reaches the regex engine,
    /// and a ReDoS-classic pattern within the cap compiles in bounded
    /// time under RE2 (no catastrophic backtracking).
    #[test]
    fn oversized_regex_rejected_at_validate_redos_shape_is_linear() {
        use agentum_core::models::alert_rule::MAX_REGEX_PATTERN_BYTES;

        let huge = "a".repeat(MAX_REGEX_PATTERN_BYTES + 1);
        let r = rule_with(leaf("resource", MatchOp::Regex, json!(huge)));
        assert!(
            r.validate().is_err(),
            "regex past the {MAX_REGEX_PATTERN_BYTES}B cap must be rejected at validate()"
        );

        // The textbook catastrophic-backtracking pattern, within the cap:
        // RE2 compiles it and matching a long non-match is linear, not
        // exponential. We only assert compile() succeeds quickly here
        // (the engine never matches user input in this test).
        let redos = "(a+)+$";
        let ok = rule_with(leaf("resource", MatchOp::Regex, json!(redos)));
        assert!(
            ok.validate().is_ok(),
            "an in-cap RE2 pattern is accepted (no backtracking risk)"
        );
        let started = std::time::Instant::now();
        let compiled = compile(&ok).expect("RE2 compiles the ReDoS shape");
        assert_eq!(compiled.regexes.len(), 1);
        // Generous bound: RE2 compile of a tiny pattern is microseconds;
        // anything near a second would signal a regression.
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "RE2 compile of a ReDoS-shaped pattern must be bounded"
        );
    }
}
