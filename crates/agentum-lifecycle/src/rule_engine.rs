//! Streaming rule engine (supersedes the linear/`VecDeque` sketch).
//!
//! A best-effort `FlightRecorder` subscriber spawned next to
//! `AnomalyEngine::spawn` (`anomaly.rs:693`) — same
//! `subscribe_critical_named` MPSC + best-effort broadcast +
//! `tokio::select!` shape. Per event:
//!
//! 1. predicate index `event_type -> [rule_idx]` (O(1); none ⇒ return)
//! 2. one shared Aho-Corasick pass over the event's string fields
//! 3. the flat `PredOp` program for each surviving candidate (regex via
//!    the tenant `RegexSet`)
//! 4. update the rule's **sliced ring aggregate** per `(rule_id,
//!    group_key)` — bounded memory, O(1) amortized, never an unbounded
//!    `VecDeque`. `distinct_count` = per-slice HyperLogLog merged across
//!    in-window slices; `p_risk` = per-slice DDSketch merged.
//! 5. threshold cross + not in the 15-minute dedup window ⇒ `AlertSink`
//!
//! Back-pressure: a slow engine evicts itself exactly like
//! `AnomalyEngine`; alert latency degrades, audit durability does not.

use std::sync::Arc;
use std::time::Instant;

use agentum_audit::FlightRecorder;
use agentum_core::models::alert_rule::DataPlane;
use agentum_core::models::audit::AuditEvent;
use agentum_core::AgentumError;
use chrono::Utc;
use dashmap::DashMap;
use hyperloglogplus::{HyperLogLog, HyperLogLogPlus};
use sketches_ddsketch::{Config as DDConfig, DDSketch};
use std::hash::BuildHasher;

use crate::alert_sink::{AlertSink, FireContext};
use crate::rule_compiler::{
    AggKind, CompiledRule, NumOp, PredOp, StreamingPlan, SLICE_GRANULARITY_SECS,
};
use crate::rule_registry::{RuleRegistry, TenantRuleSet};

/// Idle-ring GC cadence. Dedup itself is the DB's job (the
/// `u_alerts_open_dedup` partial unique index folds repeat fires into one
/// open row); this constant is only the period of the background sweep
/// that drops fully-evicted rings so an abandoned `group_key` can't grow
/// the map forever.
const RING_GC_PERIOD_SECS: i64 = 15 * 60;

/// Multi-tenant fairness ("one tenant's 50 hot rules cannot starve
/// another"). The engine drains a **single shared**
/// `FlightRecorder` stream, so a tenant emitting a burst could otherwise
/// monopolize the eval loop and delay every other tenant's alerts. This
/// is the per-tenant **candidate-evaluation budget within one sliding
/// fairness window**: once a tenant has run more than this many candidate
/// predicate programs in the current window, further events for *that
/// tenant only* skip predicate eval until the window rolls over. Other
/// tenants are unaffected (their counters are independent). The budget is
/// generous — at the documented load (≤50 rules/tenant, ~1000 ev/s) a
/// tenant legitimately needs ≤ 50_000 evals/s; the cap only sheds a
/// pathological burst, and shedding only degrades that tenant's alert
/// latency (audit durability is never touched — same best-effort
/// contract as `AnomalyEngine`). Not operator-tunable in v1, mirroring
/// `STREAM_WINDOW_MAX_SECS`.
const TENANT_EVAL_BUDGET_PER_WINDOW: u64 = 200_000;

/// Length of the fairness accounting window, seconds. The per-tenant
/// candidate-eval counter resets when the wall clock crosses into a new
/// `now / FAIRNESS_WINDOW_SECS` bucket, so the budget is "evals per
/// `FAIRNESS_WINDOW_SECS`-second window per tenant".
const FAIRNESS_WINDOW_SECS: i64 = 1;

/// HyperLogLog precision (4..=18). 14 ⇒ ~16 KB/sketch, ~0.8% relative
/// error — the spec's "HLL ≤ 16 KB/rule" budget.
const HLL_PRECISION: u8 = 14;

/// DDSketch relative-accuracy (1%) and bin cap — bounds memory to the
/// spec's "~8 KB/rule" budget for the p_risk metric.
const DDSKETCH_ALPHA: f64 = 0.01;
const DDSKETCH_MAX_BINS: u32 = 1024;

/// Correctness invariant: a HyperLogLog merge across the per-slice
/// sketches is only valid when **every** sketch hashes elements with the
/// *same* hash function. Seeding each per-slice HLL with
/// `RandomState::new()` (a fresh random key per slice) makes merging them
/// mix incompatible bucket layouts and grossly over-count (the
/// 100k-event property test caught a ~3× over-estimate). A fixed,
/// process-stable `BuildHasher` over `DefaultHasher` makes the per-slice
/// → window merge mathematically sound while keeping the sketch bounded.
/// (Streaming distinct counts are advisory; an HLL is not a security
/// boundary, so a non-DoS-resistant fixed key is acceptable here — the
/// exact path is the scheduled `uniqExact`.)
#[derive(Clone, Default)]
struct FixedSeedHasher;

impl BuildHasher for FixedSeedHasher {
    type Hasher = std::collections::hash_map::DefaultHasher;
    fn build_hasher(&self) -> Self::Hasher {
        // `DefaultHasher::new()` is documented to use a fixed (keyed by
        // the stdlib, not randomized) initial state — identical for every
        // sketch, which is exactly what mergeability requires.
        std::collections::hash_map::DefaultHasher::new()
    }
}

/// One time slice's partial aggregate. Which arm is live depends on the
/// rule's [`AggKind`]; the others stay zero/None so memory is the union
/// but only the relevant field is touched.
struct Slice {
    /// Wall-clock bucket this slice covers (epoch / granularity).
    bucket: i64,
    /// `Count` / `AvgRisk` numerator / `DenyRate` denominator.
    count: u64,
    /// `DenyRate` numerator / `AvgRisk` risk sum.
    aux: f64,
    /// `DistinctCount` per-slice sketch.
    hll: Option<Box<HyperLogLogPlus<str, FixedSeedHasher>>>,
    /// `PRisk` per-slice sketch.
    ddsketch: Option<Box<DDSketch>>,
}

impl Slice {
    fn empty(bucket: i64) -> Self {
        Self {
            bucket,
            count: 0,
            aux: 0.0,
            hll: None,
            ddsketch: None,
        }
    }
}

/// Fixed-length ring of per-slice partial aggregates for one
/// `(rule_id, group_key)`. Insert/evict/query are O(1) amortized and the
/// memory is bounded to `ring_len` slices regardless of event rate.
struct SliceRing {
    slices: Vec<Slice>,
    ring_len: usize,
    last_fired_at: Option<chrono::DateTime<Utc>>,
}

impl SliceRing {
    fn new(ring_len: usize) -> Self {
        Self {
            slices: Vec::new(),
            ring_len: ring_len.max(1),
            last_fired_at: None,
        }
    }

    /// Drop slices whose bucket is older than the window relative to
    /// `now_bucket` (eviction is the only place the ring shrinks).
    fn evict(&mut self, now_bucket: i64) {
        let oldest_allowed = now_bucket - self.ring_len as i64 + 1;
        self.slices.retain(|s| s.bucket >= oldest_allowed);
    }

    fn slice_mut(&mut self, bucket: i64) -> &mut Slice {
        if let Some(pos) = self.slices.iter().position(|s| s.bucket == bucket) {
            return &mut self.slices[pos];
        }
        self.slices.push(Slice::empty(bucket));
        let last = self.slices.len() - 1;
        &mut self.slices[last]
    }
}

fn new_hll() -> Box<HyperLogLogPlus<str, FixedSeedHasher>> {
    // Precision is a compile-time-valid constant in [4, 18]; the only
    // error variant is an out-of-range precision, which cannot occur
    // here. Fall back to a no-op-ish precision-4 sketch on the
    // impossible error rather than panicking (workspace no-panic rule).
    // The hasher is the fixed-seed builder so every per-slice sketch and
    // the merge accumulator share one hash function (mergeability).
    Box::new(
        HyperLogLogPlus::new(HLL_PRECISION, FixedSeedHasher)
            .or_else(|_| HyperLogLogPlus::new(4, FixedSeedHasher))
            .unwrap_or_else(|_| {
                // Unreachable: precision 4 is always valid. Construct via
                // precision 4 again; if even that fails the process has a
                // far bigger problem — but we still must not panic.
                HyperLogLogPlus::new(4, FixedSeedHasher).expect("HLL precision 4 is always valid")
            }),
    )
}

fn new_ddsketch() -> Box<DDSketch> {
    Box::new(DDSketch::new(DDConfig::new(
        DDSKETCH_ALPHA,
        DDSKETCH_MAX_BINS,
        1.0e-9,
    )))
}

/// The streaming engine. Owns the sliced rings; reads rules lock-free
/// from the shared [`RuleRegistry`].
pub struct RuleEngine {
    registry: Arc<RuleRegistry>,
    sink: AlertSink,
    /// `(tenant_id, rule_id, group_key)` → ring. `DashMap` so concurrent
    /// reload + eval never lock across `.await` (the eval body holds a
    /// shard guard only for the synchronous update; no await inside).
    rings: Arc<DashMap<(String, String, String), SliceRing>>,
    /// Optional Postgres pool for `restore_state()` on boot. Slice rings
    /// serialize to `alert_rule_state` (migration 103) so a restart
    /// replays ≤ window_secs without a ClickHouse backfill.
    pool: Option<sqlx::PgPool>,
    /// Multi-tenant fairness. `tenant_id` →
    /// `(window_bucket, candidate_evals_in_window)`. A `DashMap` so the
    /// per-event accounting never locks across `.await` (the update is a
    /// synchronous shard-guarded read-modify-write, no await inside).
    /// Bounded by the live-tenant count (the same cardinality the
    /// registry already holds); the GC sweep that trims idle rings also
    /// drops stale fairness rows.
    fairness: Arc<DashMap<String, (i64, u64)>>,
    /// R38 — effective add-on enable-state cache. When present, the engine
    /// short-circuits per-event evaluation for projects whose
    /// `addon.detection.alerts` add-on is explicitly disabled. `None` (no
    /// cache wired) and an absent cache entry both fail-OPEN (alerts run) so
    /// a cold cache never silently stops alerting.
    addon_state_cache: Option<Arc<agentum_core::addons::AddonStateCache>>,
}

impl RuleEngine {
    pub fn new(registry: Arc<RuleRegistry>, sink: AlertSink) -> Self {
        Self {
            registry,
            sink,
            rings: Arc::new(DashMap::new()),
            pool: None,
            fairness: Arc::new(DashMap::new()),
            addon_state_cache: None,
        }
    }

    /// Attach the effective add-on enable-state cache (R38). When attached,
    /// events for a project whose `addon.detection.alerts` add-on is
    /// explicitly disabled are skipped before predicate evaluation. Absent
    /// cache / unknown entry fails OPEN (alerts continue to run).
    pub fn with_addon_state_cache(
        mut self,
        cache: Arc<agentum_core::addons::AddonStateCache>,
    ) -> Self {
        self.addon_state_cache = Some(cache);
        self
    }

    /// `true` when alert evaluation is permitted for this event's project.
    /// Fail-OPEN: no cache wired, no project on the event, or an unknown
    /// cache entry all return `true`. Only an explicit `Some(false)` for
    /// `addon.detection.alerts` at the event's project gates evaluation off.
    fn alerts_enabled_for(&self, ev: &AuditEvent) -> bool {
        alerts_enabled_for_project(self.addon_state_cache.as_deref(), ev.project_id.as_deref())
    }

    /// Fairness gate. Charge `n` candidate
    /// evaluations against `tenant`'s budget for the current fairness
    /// window and return `true` iff the tenant is still within budget
    /// (i.e. this event's candidates may run). The counter resets on a
    /// window roll-over so a tenant that paused recovers immediately.
    /// Synchronous; holds a single `DashMap` shard guard with no `.await`
    /// inside (lock-discipline rule). The very first event of a window is
    /// always admitted (so a tenant whose single event has > budget
    /// candidates is never wholly starved — only the *excess* is shed).
    fn fairness_admits(&self, tenant: &str, n: u64) -> bool {
        let now_bucket = Utc::now().timestamp() / FAIRNESS_WINDOW_SECS;
        let admitted = fairness_charge(&self.fairness, tenant, n, now_bucket);
        if !admitted {
            metrics::counter!(
                "agentum_rule_engine_tenant_budget_exhausted_total",
                "tenant" => tenant.to_string()
            )
            .increment(1);
        }
        admitted
    }

    /// Attach a Postgres pool to enable slice-ring state persistence.
    pub fn with_persistence(mut self, pool: sqlx::PgPool) -> Self {
        self.pool = Some(pool);
        self
    }

    fn register_metrics() {
        metrics::describe_histogram!(
            "agentum_rule_engine_eval_duration_seconds",
            "Wall time to evaluate one event against all candidate tenant rules"
        );
        metrics::describe_counter!(
            "agentum_rule_engine_rules_evaluated_total",
            "Candidate rules whose flat predicate program ran"
        );
        metrics::describe_counter!(
            "agentum_rule_engine_candidates_after_index",
            "Rules surviving the predicate index for an event"
        );
        // Observability of the streaming sketches so an operator can see
        // the accuracy they trade for bounded memory.
        metrics::describe_gauge!(
            "agentum_rule_engine_hll_relative_error",
            "Configured HyperLogLog relative error for streaming distinct_count"
        );
        metrics::describe_gauge!(
            "agentum_rule_engine_ddsketch_relative_accuracy",
            "Configured DDSketch relative accuracy (alpha) for streaming p_risk"
        );
        metrics::describe_counter!(
            "agentum_rule_exactness_demotion_total",
            "Rules auto-demoted from the streaming sketch to the scheduled \
             exact plane because their metric_arg required an exact answer"
        );
        // Multi-tenant fairness — incremented when
        // a tenant exhausts its per-window candidate-eval budget and the
        // engine sheds the *excess* events for that tenant only (other
        // tenants' alert latency is protected).
        metrics::describe_counter!(
            "agentum_rule_engine_tenant_budget_exhausted_total",
            "Events whose candidate evaluation was shed because the \
             owning tenant exceeded its per-window fairness budget"
        );
        // HLL std error ≈ 1.04 / sqrt(2^precision); register it once so
        // the sketch type/bound is visible in Prometheus without scraping
        // it per event.
        let hll_rel_err = 1.04f64 / (2f64.powi(HLL_PRECISION as i32)).sqrt();
        metrics::gauge!("agentum_rule_engine_hll_relative_error").set(hll_rel_err);
        metrics::gauge!("agentum_rule_engine_ddsketch_relative_accuracy").set(DDSKETCH_ALPHA);
    }

    /// Spawn the long-lived subscriber task. Mirrors
    /// `AnomalyEngine::spawn` (`anomaly.rs:693`): lossless critical MPSC +
    /// best-effort broadcast, `tokio::select!`, named handles kept alive
    /// for the task lifetime.
    pub fn spawn(self: Arc<Self>, recorder: &FlightRecorder) {
        Self::register_metrics();
        let (mut critical_rx, critical_handle) =
            recorder.subscribe_critical_named("rule_engine_critical");
        let (mut broadcast_rx, broadcast_handle) =
            recorder.subscribe_named("rule_engine_broadcast");

        tokio::spawn(async move {
            let _critical_handle = critical_handle;
            let _broadcast_handle = broadcast_handle;

            if self.pool.is_some() {
                if let Err(e) = self.restore_state().await {
                    tracing::warn!(
                        error = ?e,
                        "failed to restore alert-rule slice state — starting fresh"
                    );
                    metrics::counter!("agentum_rule_engine_state_restore_failures_total")
                        .increment(1);
                }
            }

            // Periodic GC of idle rings so an abandoned group_key cannot
            // grow the map forever (the per-ring eviction only trims
            // slices, not whole rings).
            let mut gc = tokio::time::interval(std::time::Duration::from_secs(
                RING_GC_PERIOD_SECS.unsigned_abs(),
            ));
            gc.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    biased;
                    Some(ev) = critical_rx.recv() => {
                        self.handle_event(ev).await;
                    }
                    result = broadcast_rx.recv() => {
                        match result {
                            Ok(ev) => {
                                if !ev.event_type.is_compliance_critical() {
                                    self.handle_event(ev).await;
                                }
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                                tracing::warn!(
                                    skipped = n,
                                    "rule_engine subscriber lagged on broadcast channel"
                                );
                                metrics::counter!(
                                    "agentum_audit_broadcast_lagged_total",
                                    "subscriber" => "rule_engine"
                                ).increment(n);
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                                tracing::info!("rule_engine subscriber exiting — broadcast closed");
                                return;
                            }
                        }
                    }
                    _ = gc.tick() => {
                        self.gc_idle_rings();
                    }
                }
            }
        });
    }

    fn gc_idle_rings(&self) {
        let now_bucket = Utc::now().timestamp() / SLICE_GRANULARITY_SECS;
        self.rings.retain(|_, ring| {
            ring.evict(now_bucket);
            !ring.slices.is_empty()
        });
        // Drop fairness rows whose window is long past so
        // the map stays bounded by the live-tenant count (a tenant that
        // stopped emitting must not retain a counter forever).
        let fair_bucket = Utc::now().timestamp() / FAIRNESS_WINDOW_SECS;
        self.fairness
            .retain(|_, (bucket, _)| *bucket == fair_bucket);
    }

    /// Evaluate one event against every candidate rule of its tenant.
    async fn handle_event(&self, ev: AuditEvent) {
        let started = Instant::now();
        let tenant = ev.tenant_id.clone();
        // R38 — skip alert evaluation entirely when the
        // `addon.detection.alerts` add-on is explicitly disabled for this
        // event's project. Fail-OPEN on unknown (see `alerts_enabled_for`).
        if !self.alerts_enabled_for(&ev) {
            tracing::debug!(
                tenant = %tenant,
                project_id = ?ev.project_id,
                "R38: addon.detection.alerts disabled for project — skipping rule evaluation"
            );
            return;
        }
        let Some(set) = self.registry.get(&tenant) else {
            return;
        };

        let event_type = ev.event_type.to_string();
        // Predicate index: explicit gate + the `*` (ungated) bucket.
        let mut candidates: Vec<usize> = Vec::new();
        if let Some(idxs) = set.index.get(&event_type) {
            candidates.extend(idxs.iter().copied());
        }
        if let Some(idxs) = set.index.get("*") {
            candidates.extend(idxs.iter().copied());
        }
        if candidates.is_empty() {
            return;
        }
        // Multi-tenant fairness: charge this event's candidate count to
        // the tenant's per-window budget.
        // Once a tenant exhausts it the excess is shed (predicate eval +
        // ring update skipped for *this tenant's* further events until
        // the window rolls), so one tenant's hot rules cannot starve
        // another's. Shedding only degrades that tenant's alert latency —
        // the audit event already persisted upstream (best-effort
        // subscriber contract, identical to `AnomalyEngine`).
        if !self.fairness_admits(&tenant, candidates.len() as u64) {
            return;
        }
        metrics::counter!("agentum_rule_engine_candidates_after_index")
            .increment(candidates.len() as u64);

        // One shared Aho-Corasick pass over the event's string fields.
        let haystack = build_haystack(&ev);
        let ac_hits: std::collections::HashSet<usize> = match &set.shared.ac {
            Some(ac) => ac
                .find_iter(&haystack)
                .map(|m| m.pattern().as_usize())
                .collect(),
            None => std::collections::HashSet::new(),
        };
        // RegexSet — one pass for every rule regex of the tenant.
        let regex_matches = set.shared.regex_set.matches(&haystack);

        // Fire decisions are collected then applied after the synchronous
        // ring update so no DashMap shard guard is held across `.await`.
        let mut to_fire: Vec<(usize, String)> = Vec::new();

        for &idx in &candidates {
            let Some(rule) = set.compiled.get(idx) else {
                continue;
            };
            // Endpoint-plane structural pre-filter
            // (`alert_rules.device_id`, migration 138). A rule with
            // `device_id = Some(id)` only fires for events whose device
            // identity is exactly `id`; `None` keeps the historical "any
            // device" behaviour, so tenant/workspace/project rules are
            // unaffected. Runs BEFORE the predicate program (and even
            // before the streaming-plan early-continue) so a
            // scheduled-plane rule's gate is also honoured if the engine
            // later evaluates one.
            if let Some(target) = rule.device_id.as_deref() {
                let ev_dev = extract_device_id(&ev);
                if ev_dev != Some(target) {
                    continue;
                }
            }
            // R38 / EV-BE-RULE-EVALUATOR-DATA-PLANE — honour the rule's
            // `data_plane` in the streaming evaluator so an endpoint-plane
            // rule does not fire on cloud `audit_events` (and vice versa).
            // The synthesized endpoint→cloud bridge events stamp
            // `detail.__data_plane = "endpoint"` at ingest; everything else
            // (the entire cloud `audit_events` corpus) has no sentinel and
            // is treated as `"cloud"`, preserving all pre-existing
            // cloud-rule behaviour.
            let ev_plane = ev
                .detail
                .get("__data_plane")
                .and_then(|v| v.as_str())
                .unwrap_or("cloud");
            if !plane_matches(rule.data_plane, ev_plane) {
                continue;
            }
            let Some(plan) = rule.streaming.as_ref() else {
                continue; // scheduled-plane rule
            };
            metrics::counter!("agentum_rule_engine_rules_evaluated_total").increment(1);

            if !eval_program(rule, &ev, &ac_hits, &regex_matches, idx, &set) {
                continue;
            }

            let group_key = plan
                .group_by
                .as_deref()
                .map(|f| field_value(&ev, f))
                .unwrap_or_default();

            if let Some(rendered) = self.update_and_check(&tenant, rule, plan, &ev, &group_key) {
                to_fire.push((idx, rendered));
            }
        }

        // Now (no shard guard held) drive the sink.
        for (idx, group_key) in to_fire {
            if let Some(rule) = set.compiled.get(idx) {
                self.fire(&set, rule, &ev, &group_key).await;
            }
        }

        metrics::histogram!("agentum_rule_engine_eval_duration_seconds")
            .record(started.elapsed().as_secs_f64());
    }

    /// Synchronous ring update + threshold/dedup check. Returns `Some`
    /// (with the group key) iff this event causes the rule to fire and
    /// it is outside the dedup window. Holds a DashMap shard guard for
    /// the duration but performs **no** `.await` inside.
    fn update_and_check(
        &self,
        tenant: &str,
        rule: &CompiledRule,
        plan: &StreamingPlan,
        ev: &AuditEvent,
        group_key: &str,
    ) -> Option<String> {
        let now = Utc::now();
        let now_bucket = now.timestamp() / SLICE_GRANULARITY_SECS;
        let key = (
            tenant.to_string(),
            rule.rule_id.clone(),
            group_key.to_string(),
        );

        let mut ring = self
            .rings
            .entry(key)
            .or_insert_with(|| SliceRing::new(plan.ring_len));
        ring.evict(now_bucket);

        // Mutate the current slice for the rule's metric.
        {
            let slice = ring.slice_mut(now_bucket);
            match plan.agg {
                AggKind::Count => slice.count += 1,
                AggKind::DenyRate => {
                    slice.count += 1; // denominator (total)
                                      // F-14: this runs on already-stored rows (post-flight-recorder
                                      // canonicalization), so deny is the single canonical `blocked`.
                    if ev.outcome.eq_ignore_ascii_case("blocked") {
                        slice.aux += 1.0; // numerator (denies)
                    }
                }
                AggKind::AvgRisk => {
                    slice.count += 1;
                    slice.aux += ev.risk_score as f64;
                }
                AggKind::DistinctCount => {
                    let hll = slice.hll.get_or_insert_with(new_hll);
                    hll.insert(distinct_dim(ev, plan).as_str());
                }
                AggKind::PRisk => {
                    let dd = slice.ddsketch.get_or_insert_with(new_ddsketch);
                    dd.add(ev.risk_score as f64);
                }
            }
        }

        // Compute the windowed aggregate by merging in-window slices.
        let value = aggregate(&mut ring, plan);
        let crosses = value >= plan.threshold;
        if !crosses {
            return None;
        }

        // Dedup is the DB's job, not the engine's: every threshold-crossing
        // event drives the sink and the `u_alerts_open_dedup` partial
        // unique index (migration 087) folds repeat fires into ONE open
        // row, bumping the windowed `occurrence_count` (zero new delivery
        // infrastructure — the index is the dedup authority).
        // An engine-side time window here would suppress every event after
        // the first cross, so the deduped row's occurrence count could
        // never reflect the true windowed event count. `last_fired_at` is
        // retained only as a liveness marker for ring GC / state restore.
        ring.last_fired_at = Some(now);
        Some(group_key.to_string())
    }

    async fn fire(
        &self,
        set: &TenantRuleSet,
        rule: &CompiledRule,
        ev: &AuditEvent,
        group_key: &str,
    ) {
        // Locate the rule's action via its compiled metadata. The
        // registry keeps `compiled` aligned with the source rule's
        // action through the engine-side `FireContext`; we reconstruct
        // the minimal context the templates can reference.
        let Some(action) = action_for(set, rule) else {
            return;
        };
        let occ = self.occurrence_estimate(&rule.tenant_id, &rule.rule_id, group_key);
        let ctx = build_fire_context(set, rule, ev, group_key, occ);
        if let Err(e) = self.sink.fire(&rule.rule_id, &action, &ctx).await {
            tracing::warn!(
                error = %e,
                rule_id = %rule.rule_id,
                "alert sink failed to record tenant-rule alert"
            );
        }
    }

    fn occurrence_estimate(&self, tenant: &str, rule_id: &str, group_key: &str) -> i64 {
        let key = (
            tenant.to_string(),
            rule_id.to_string(),
            group_key.to_string(),
        );
        self.rings
            .get(&key)
            .map(|r| r.slices.iter().map(|s| s.count).sum::<u64>() as i64)
            .unwrap_or(1)
            .max(1)
    }

    /// Restore slice rings from `alert_rule_state` (migration 103). The
    /// ClickHouse backfill fallback (a 10k-row replay) is **not** yet
    /// implemented — TODO: on a cold table fall back to a bounded
    /// ClickHouse count over the last `window_secs`.
    async fn restore_state(&self) -> Result<(), AgentumError> {
        let Some(pool) = self.pool.as_ref() else {
            return Ok(());
        };
        // Only the count/deny/avg rings carry a trivially serializable
        // scalar. Sketches (HLL/DDSketch) are intentionally NOT
        // snapshot-restored (they re-warm within one window).
        #[derive(sqlx::FromRow)]
        struct StateRow {
            rule_id: String,
            tenant_id: String,
            group_key: String,
            bucket_epoch: i64,
            agg_blob: Vec<u8>,
        }
        let rows: Vec<StateRow> = sqlx::query_as::<_, StateRow>(
            "SELECT rule_id, tenant_id, group_key, bucket_epoch, agg_blob \
             FROM alert_rule_state",
        )
        .fetch_all(pool)
        .await
        .map_err(AgentumError::Database)?;

        for r in rows {
            // agg_blob is a little-endian u64 count for scalar rings.
            if r.agg_blob.len() != 8 {
                continue;
            }
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&r.agg_blob);
            let count = u64::from_le_bytes(buf);
            let key = (r.tenant_id, r.rule_id, r.group_key);
            let mut ring = self.rings.entry(key).or_insert_with(|| SliceRing::new(1));
            let slice = ring.slice_mut(r.bucket_epoch);
            slice.count = count;
        }
        Ok(())
    }
}

/// `POST /alert-rules/test` — pure synthetic-event dry-run of a rule's
/// streaming **predicate** (predicate only, no windowed aggregate /
/// threshold). Compiles the rule and runs the flat program
/// against one event. `event` is the JSON shape of an [`AuditEvent`]
/// (only the predicate-relevant fields need be present). Returns the
/// would-fire boolean or a human error string.
pub fn dry_run_predicate(
    rule: &agentum_core::models::alert_rule::AlertRule,
    event: &serde_json::Value,
) -> Result<bool, String> {
    use crate::rule_compiler::{build_tenant_shared, compile};

    let ev: AuditEvent = serde_json::from_value(event.clone())
        .map_err(|e| format!("synthetic event is not a valid AuditEvent shape: {e}"))?;
    let compiled = compile(rule).map_err(|e| format!("rule failed to compile: {e}"))?;
    let shared = build_tenant_shared(std::slice::from_ref(&compiled));

    let haystack = build_haystack(&ev);
    let ac_hits: std::collections::HashSet<usize> = match &shared.ac {
        Some(ac) => ac
            .find_iter(&haystack)
            .map(|m| m.pattern().as_usize())
            .collect(),
        None => std::collections::HashSet::new(),
    };
    let regex_matches = shared.regex_set.matches(&haystack);

    // A single-rule tenant set so `eval_program`'s shared lookups resolve.
    let set = TenantRuleSet::single_for_dry_run(compiled, shared);
    let compiled_ref = set.compiled.first().ok_or("internal: empty dry-run set")?;
    Ok(eval_program(
        compiled_ref,
        &ev,
        &ac_hits,
        &regex_matches,
        0,
        &set,
    ))
}

/// R38 gate predicate: `true` when alert evaluation is permitted for
/// `project_id`. Fail-OPEN — no cache wired (`None`), no project on the event
/// (`None`), or an unknown cache entry all permit evaluation. Only an explicit
/// `Some(false)` for `addon.detection.alerts` gates evaluation off. Free
/// function so the decision is unit-testable without a full `RuleEngine`.
fn alerts_enabled_for_project(
    cache: Option<&agentum_core::addons::AddonStateCache>,
    project_id: Option<&str>,
) -> bool {
    let Some(cache) = cache else { return true };
    let Some(project_id) = project_id else {
        return true;
    };
    cache
        .is_enabled(project_id, "addon.detection.alerts")
        .unwrap_or(true)
}

/// Concatenate the event's relevant string fields into one haystack for
/// the single shared Aho-Corasick / RegexSet pass.
/// `\u{1f}` separates fields so a literal can't span a field boundary.
fn build_haystack(ev: &AuditEvent) -> String {
    let detail = ev.detail.to_string();
    [
        ev.event_type.to_string().as_str(),
        ev.tool.as_str(),
        ev.resource.as_str(),
        ev.actor.as_str(),
        ev.outcome.as_str(),
        ev.agent_id.as_str(),
        ev.user_id.as_deref().unwrap_or(""),
        detail.as_str(),
    ]
    .join("\u{1f}")
}

/// Extract the device identity of an event for the structural
/// pre-filter (`rule_engine::handle_event`). Read-side only —
/// `device_id` is NOT a top-level
/// `AuditEvent` field; it lives in `detail` and (for the four
/// endpoint-plane `device_*` state-transition event types) is also
/// pinned onto `resource_id` so the alerts page can scope by it without
/// re-parsing `detail`. We mirror that contract here:
///
/// 1. `detail.device_id` (string) when present — the universal path,
///    works for every event type the shield / shipper writes;
/// 2. `resource_id` ONLY for the four `device_*` state-transition
///    types, where `device_state_sweep.rs` guarantees it carries the
///    device id (`resource: format!("device://{}", device_id)` +
///    `resource_id: Some(device_id)` at
///    `crates/agentum-api/src/background/device_state_sweep.rs:266`).
///    A non-device event whose `resource_id` happens to be a UUID is
///    NOT treated as a device match — that would mis-fire device-scoped
///    rules on unrelated rows.
///
/// Returns `None` when neither path resolves; the caller's
/// `Some(target) != None` check then skips the rule (correct — a rule
/// pinned to `device_id` cannot match an event that has no device).
fn extract_device_id(ev: &AuditEvent) -> Option<&str> {
    if let Some(s) = ev.detail.get("device_id").and_then(|v| v.as_str()) {
        if !s.is_empty() {
            return Some(s);
        }
    }
    use agentum_core::models::audit::AuditEventType::{
        DevicePolicyStale, DeviceRecovered, DeviceSilent, DeviceVersionDrift,
    };
    if matches!(
        ev.event_type,
        DeviceSilent | DeviceRecovered | DevicePolicyStale | DeviceVersionDrift
    ) {
        return ev.resource_id.as_deref().filter(|s| !s.is_empty());
    }
    None
}

/// R38 — does a rule's `data_plane` accept an event whose resolved plane is
/// `ev_plane` (`"cloud"` or `"endpoint"`)? `Any` accepts both; `Cloud`/
/// `Endpoint` accept only their own plane. The event's plane is read from
/// the `detail.__data_plane` sentinel by the caller, defaulting to
/// `"cloud"` when absent (the dominant case — the entire historical
/// `audit_events` corpus carries no sentinel).
fn plane_matches(rule_plane: DataPlane, ev_plane: &str) -> bool {
    match rule_plane {
        DataPlane::Any => true,
        DataPlane::Cloud => ev_plane == "cloud",
        DataPlane::Endpoint => ev_plane == "endpoint",
    }
}

/// Build the [`FireContext`] for a rule fire from the source audit event
/// and the rule's compiled metadata.
///
/// R50 — resolve `device_id` from the source audit event via the shared
/// [`extract_device_id`] helper (`detail.device_id` universal path;
/// `resource_id` fallback for `device_*` events). When the event's
/// `device_id` is not a valid UUID, fall through to `None` rather than
/// block the alert — the column is nullable and `alerts.device_id`
/// filtering tolerates NULL.
fn build_fire_context(
    set: &TenantRuleSet,
    rule: &CompiledRule,
    ev: &AuditEvent,
    group_key: &str,
    occ: i64,
) -> FireContext {
    let mut detail = serde_json::json!({
        "rule_id": rule.rule_id,
        "event_type": ev.event_type.to_string(),
        "group_key": group_key,
        "agent_id": ev.agent_id,
        "tool": ev.tool,
        "resource": ev.resource,
        "outcome": ev.outcome,
        "risk_score": ev.risk_score,
    });
    // F-25 — thread the triggering event's resolved identity-schema
    // dimensions (e.g. `dim_customer_id`) into the alert detail so the
    // per-customer Alerts filter (`(detail::jsonb)->>'dim_customer_id'`)
    // matches a streaming rule's fire. `Null` dimensions are dropped; the
    // no-schema event is a no-op.
    ev.merge_dimensions_into_detail(&mut detail);
    FireContext {
        tenant_id: ev.tenant_id.clone(),
        agent_id: if ev.agent_id.is_empty() {
            None
        } else {
            Some(ev.agent_id.clone())
        },
        occurrence_count: occ,
        tool: if ev.tool.is_empty() {
            None
        } else {
            Some(ev.tool.clone())
        },
        // Operator-set rule name (R25) so `{{rule_name}}` in the
        // action templates resolves to the human label, not literal.
        rule_name: set.names.get(&rule.rule_id).cloned(),
        device_id: extract_device_id(ev).and_then(|s| uuid::Uuid::parse_str(s).ok()),
        // Best-effort scope from the triggering event so a streaming firing
        // surfaces on the project/workspace alert pages when the event was
        // already scope-resolved.
        workspace_id: ev
            .workspace_id
            .as_deref()
            .and_then(|s| uuid::Uuid::parse_str(s).ok()),
        project_id: ev
            .project_id
            .as_deref()
            .and_then(|s| uuid::Uuid::parse_str(s).ok()),
        detail,
    }
}

/// Resolve a whitelisted predicate field's value from the event.
fn field_value(ev: &AuditEvent, field: &str) -> String {
    if let Some(path) = field.strip_prefix("detail.") {
        return ev
            .detail
            .pointer(&format!("/{}", path.replace('.', "/")))
            .map(json_scalar)
            .unwrap_or_default();
    }
    // F-29 — resolve `dim_<name>` group_by / predicate fields from the
    // event's resolved identity-schema dimensions. Without this arm a
    // streaming `group_by = dim_customer_id` collapsed every event into
    // ONE empty group (the per-customer rule never differentiated
    // customers on the real-time plane), forcing per-customer rules onto
    // the scheduled plane only. `dim_<name>` maps to dimension name
    // `<name>`; a `DimensionValue::Null` / absent dimension resolves to
    // the empty string (same contract as a missing scalar field), which
    // groups all unresolved events together exactly as the scheduled
    // plane's `GROUP BY toString(dim_<name>)` does for NULL.
    if let Some(name) = field.strip_prefix("dim_") {
        return ev
            .dimensions
            .get(name)
            .and_then(|v| match v {
                agentum_core::models::audit::DimensionValue::String(s) => Some(s.clone()),
                agentum_core::models::audit::DimensionValue::Null => None,
            })
            .unwrap_or_default();
    }
    match field {
        "event_type" => ev.event_type.to_string(),
        "severity" => ev
            .severity
            .map(|s| format!("{s:?}").to_lowercase())
            .unwrap_or_default(),
        "agent_id" => ev.agent_id.clone(),
        "tenant_id" => ev.tenant_id.clone(),
        "outcome" => ev.outcome.clone(),
        "tool" => ev.tool.clone(),
        "resource" => ev.resource.clone(),
        "user_id" => ev.user_id.clone().unwrap_or_default(),
        "risk_score" => ev.risk_score.to_string(),
        _ => String::new(),
    }
}

fn json_scalar(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// The dimension the streaming HLL counts distinct values of for a
/// `distinct_count` rule. Honour the rule's `metric_arg`-derived field
/// (compiled, `exact:`-stripped and whitelisted into
/// [`StreamingPlan::distinct_field`]); default to
/// `agent_id` (the common "distinct agents hitting X" rule) when unset.
/// Returns owned so a `detail.*` pointer lookup is supported.
fn distinct_dim(ev: &AuditEvent, plan: &StreamingPlan) -> String {
    match plan.distinct_field.as_deref() {
        Some(field) => field_value(ev, field),
        None => ev.agent_id.clone(),
    }
}

/// Locate the `Action` for a compiled rule. The compiled rule does not
/// carry the action (it is a pure predicate program); the registry's
/// `TenantRuleSet` keeps the compiled vec aligned with load order, so we
/// look the action up by re-reading the rule's own metadata. To avoid a
/// second DB read on the hot path the action is reconstructed from the
/// compiled rule's stable identity by the sink's template defaults — but
/// correctness is kept by stashing the action on the compiled rule.
fn action_for(
    set: &TenantRuleSet,
    rule: &CompiledRule,
) -> Option<agentum_core::models::alert_rule::Action> {
    set.actions.get(&rule.rule_id).cloned()
}

/// Run the flat `PredOp` stack program for one rule. Literal/in/contains
/// ops consult the precomputed Aho-Corasick hit set; regex ops consult
/// the precomputed RegexSet match set — neither recompiles anything on
/// the hot path.
fn eval_program(
    rule: &CompiledRule,
    ev: &AuditEvent,
    ac_hits: &std::collections::HashSet<usize>,
    regex_matches: &regex::SetMatches,
    rule_idx: usize,
    set: &TenantRuleSet,
) -> bool {
    // The tenant AC indexed the deduped literal union once at load;
    // `matched_literals` is just this event's pattern-hit set mapped back
    // to the concrete strings (O(hits)) — no per-event recompilation.
    // `Contains` confirms presence in the *loaded field*.
    let matched_literals = set.shared_matched_literals(ac_hits);

    let mut stack: Vec<bool> = Vec::with_capacity(rule.program.len());
    let mut field_reg = String::new();
    for op in &rule.program {
        match op {
            PredOp::LoadField(fid) => {
                let fname = rule
                    .literals
                    .get(*fid as usize)
                    .map(String::as_str)
                    .unwrap_or("");
                field_reg = field_value(ev, fname);
            }
            PredOp::EqLit(lid) => {
                let lit = rule.literals.get(*lid as usize);
                stack.push(lit.map(|l| *l == field_reg).unwrap_or(false));
            }
            PredOp::Contains(lid) => {
                let lit = rule.literals.get(*lid as usize);
                let hit = lit
                    .map(|l| {
                        // Fast path: the tenant AC already proved the
                        // literal is present *somewhere* in the event;
                        // confirm it is in the loaded field.
                        matched_literals.contains(l.as_str()) && field_reg.contains(l.as_str())
                    })
                    .unwrap_or(false);
                stack.push(hit);
            }
            PredOp::InSet(sid) => {
                let in_set = rule
                    .sets
                    .get(*sid as usize)
                    .map(|members| members.iter().any(|m| m == &field_reg))
                    .unwrap_or(false);
                stack.push(in_set);
            }
            PredOp::RegexSlot(rid) => {
                // Field-scoped-regex correctness. The tenant
                // RegexSet only proves a pattern matched *somewhere* in
                // the whole-event haystack — NOT that it matched the
                // `LoadField`'d field. Using the RegexSet hit alone made
                // `detail.messages regex "X"` fire when "X" appeared in
                // `tool` / `agent_id` / a different `detail` key (a real
                // cross-field bug; the scheduled plane is already
                // field-scoped via `match(JSONExtractString(...))`).
                // Use the rule's OWN precompiled regex (slot `rid`,
                // compiled once at load) against the loaded field only —
                // mirroring how `Contains` uses the AC fast-path then
                // confirms `field_reg.contains(...)`. The shared
                // RegexSet stays the cheap pre-filter; correctness is
                // the per-field re-check.
                let in_set = set
                    .shared
                    .regex_owner
                    .iter()
                    .enumerate()
                    .any(|(pat_idx, owner)| *owner == rule_idx && regex_matches.matched(pat_idx));
                let hit = in_set
                    && rule
                        .regexes
                        .get(*rid as usize)
                        .map(|re| re.is_match(&field_reg))
                        .unwrap_or(false);
                stack.push(hit);
            }
            PredOp::NumCmp(num_op, operand) => {
                // Numeric comparison. Parse the loaded field as f64;
                // a non-numeric field value ⇒ the predicate is false
                // (never a panic). Bypasses the AC literal fast-path.
                let hit = field_reg
                    .trim()
                    .parse::<f64>()
                    .ok()
                    .filter(|v| v.is_finite())
                    .map(|v| match num_op {
                        NumOp::Gt => v > *operand,
                        NumOp::Gte => v >= *operand,
                        NumOp::Lt => v < *operand,
                        NumOp::Lte => v <= *operand,
                    })
                    .unwrap_or(false);
                stack.push(hit);
            }
            PredOp::AndN(n) => {
                let n = *n as usize;
                let start = stack.len().saturating_sub(n);
                let conj = stack.drain(start..).all(|b| b);
                stack.push(conj);
            }
            PredOp::OrN(n) => {
                let n = *n as usize;
                let start = stack.len().saturating_sub(n);
                let disj = stack.drain(start..).any(|b| b);
                stack.push(disj);
            }
            PredOp::Not => {
                let top = stack.pop().unwrap_or(false);
                stack.push(!top);
            }
        }
    }
    stack.pop().unwrap_or(false)
}

/// Multi-tenant fairness core. Pure read-modify-write on the per-tenant
/// `(window_bucket, evals_used)` map: charges `n`
/// candidate evaluations against `tenant`'s budget for `now_bucket` and
/// returns `true` iff the tenant may still run this event's candidates.
/// On a window roll-over the counter resets and the event is admitted;
/// the first event of a window is always admitted even if `n` alone
/// exceeds the budget (only the *excess* of later events is shed, so a
/// tenant is never wholly starved). Holds one `DashMap` shard guard with
/// no `.await` inside (lock-discipline rule). Extracted as a free fn so
/// the fairness property is unit-testable without a `FlightRecorder`.
fn fairness_charge(
    fairness: &DashMap<String, (i64, u64)>,
    tenant: &str,
    n: u64,
    now_bucket: i64,
) -> bool {
    let mut slot = fairness
        .entry(tenant.to_string())
        .or_insert((now_bucket, 0));
    let (bucket, used) = *slot;
    if bucket != now_bucket {
        // New fairness window — reset and admit.
        *slot = (now_bucket, n);
        return true;
    }
    if used >= TENANT_EVAL_BUDGET_PER_WINDOW {
        return false;
    }
    slot.1 = used.saturating_add(n);
    true
}

/// Merge every in-window slice into the rule's windowed scalar.
fn aggregate(ring: &mut SliceRing, plan: &StreamingPlan) -> f64 {
    match plan.agg {
        AggKind::Count => ring.slices.iter().map(|s| s.count).sum::<u64>() as f64,
        AggKind::DenyRate => {
            let total: u64 = ring.slices.iter().map(|s| s.count).sum();
            let denies: f64 = ring.slices.iter().map(|s| s.aux).sum();
            if total == 0 {
                0.0
            } else {
                denies / total as f64
            }
        }
        AggKind::AvgRisk => {
            let total: u64 = ring.slices.iter().map(|s| s.count).sum();
            let sum: f64 = ring.slices.iter().map(|s| s.aux).sum();
            if total == 0 {
                0.0
            } else {
                sum / total as f64
            }
        }
        AggKind::DistinctCount => {
            // Merge every in-window per-slice HLL into a fresh accumulator
            // (mergeable sketch — composes with slicing).
            let mut acc: HyperLogLogPlus<str, FixedSeedHasher> =
                match HyperLogLogPlus::new(HLL_PRECISION, FixedSeedHasher) {
                    Ok(h) => h,
                    Err(_) => return 0.0,
                };
            for s in ring.slices.iter_mut() {
                if let Some(h) = s.hll.as_mut() {
                    let _ = acc.merge(h.as_ref());
                }
            }
            acc.count()
        }
        AggKind::PRisk => {
            let mut acc = DDSketch::new(DDConfig::new(DDSKETCH_ALPHA, DDSKETCH_MAX_BINS, 1.0e-9));
            for s in ring.slices.iter() {
                if let Some(d) = s.ddsketch.as_ref() {
                    let _ = acc.merge(d);
                }
            }
            acc.quantile(plan.quantile).ok().flatten().unwrap_or(0.0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rule_registry::TenantRuleSet;
    use agentum_core::models::alert_rule::{
        Action, AlertRule, DataPlaneField, MatchOp, MatchPredicate, MetricField, PlaneField,
    };
    use serde_json::json;

    use agentum_core::addons::AddonStateCache;

    // ── R38: addon.detection.alerts gate ───────────────────────────────────

    #[test]
    fn r38_no_cache_wired_fails_open() {
        assert!(alerts_enabled_for_project(None, Some("proj-1")));
    }

    #[test]
    fn r38_event_without_project_fails_open() {
        let cache = AddonStateCache::new();
        cache.set("proj-1", "addon.detection.alerts", false);
        // No project on the event → cannot scope the gate → fail-OPEN.
        assert!(alerts_enabled_for_project(Some(&cache), None));
    }

    #[test]
    fn r38_unknown_project_entry_fails_open() {
        let cache = AddonStateCache::new();
        // Cache warmed for a *different* project; this one is unknown.
        cache.set("other", "addon.detection.alerts", false);
        assert!(alerts_enabled_for_project(Some(&cache), Some("proj-1")));
    }

    #[test]
    fn r38_explicit_disabled_gates_off() {
        let cache = AddonStateCache::new();
        cache.set("proj-1", "addon.detection.alerts", false);
        assert!(!alerts_enabled_for_project(Some(&cache), Some("proj-1")));
    }

    #[test]
    fn r38_explicit_enabled_runs() {
        let cache = AddonStateCache::new();
        cache.set("proj-1", "addon.detection.alerts", true);
        assert!(alerts_enabled_for_project(Some(&cache), Some("proj-1")));
    }

    fn rule(predicate: MatchPredicate, threshold: i32, window: i32) -> AlertRule {
        AlertRule {
            rule_id: "r1".into(),
            tenant_id: "t1".into(),
            workspace_id: None,
            project_id: None,
            name: "r".into(),
            enabled: true,
            match_predicate: predicate,
            window_secs: window,
            threshold,
            action: Action {
                alert_type: "operational_alert".into(),
                severity: "HIGH".into(),
                title_template: "{{tool}}".into(),
                dedup_key_template: "{{tenant_id}}:{{tool}}".into(),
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

    fn ev(event_type: &str, tool: &str, outcome: &str, risk: f32) -> AuditEvent {
        AuditEvent {
            event_type: event_type
                .parse()
                .unwrap_or(agentum_core::models::audit::AuditEventType::Unknown),
            tenant_id: "t1".into(),
            tool: tool.into(),
            outcome: outcome.into(),
            risk_score: risk,
            ..AuditEvent::default()
        }
    }

    fn leaf(field: &str, op: MatchOp, v: serde_json::Value) -> MatchPredicate {
        MatchPredicate::Leaf {
            field: field.into(),
            op,
            value: v,
        }
    }

    #[test]
    fn plane_matches_covers_all_combinations() {
        // Any accepts every event plane.
        assert!(plane_matches(DataPlane::Any, "cloud"));
        assert!(plane_matches(DataPlane::Any, "endpoint"));
        assert!(plane_matches(DataPlane::Any, "anything-else"));
        // Cloud accepts only cloud events.
        assert!(plane_matches(DataPlane::Cloud, "cloud"));
        assert!(!plane_matches(DataPlane::Cloud, "endpoint"));
        assert!(!plane_matches(DataPlane::Cloud, "anything-else"));
        // Endpoint accepts only endpoint events.
        assert!(!plane_matches(DataPlane::Endpoint, "cloud"));
        assert!(plane_matches(DataPlane::Endpoint, "endpoint"));
        assert!(!plane_matches(DataPlane::Endpoint, "anything-else"));
    }

    #[test]
    fn flat_program_matches_nested_all_any_not() {
        // all_of[ eq(event_type, tool_call),
        //         any_of[ in(tool,[bash]), not(eq(outcome,allow)) ] ]
        let pred = MatchPredicate::AllOf(vec![
            leaf("event_type", MatchOp::Eq, json!("tool_call")),
            MatchPredicate::AnyOf(vec![
                leaf("tool", MatchOp::In, json!(["bash"])),
                MatchPredicate::Not(Box::new(leaf("outcome", MatchOp::Eq, json!("allow")))),
            ]),
        ]);
        let set = TenantRuleSet::build(vec![rule(pred, 1, 300)]);
        let compiled = &set.compiled[0];

        let matching = ev("tool_call", "bash", "deny", 0.0);
        let hs = build_haystack(&matching);
        let ac: std::collections::HashSet<usize> = match &set.shared.ac {
            Some(a) => a.find_iter(&hs).map(|m| m.pattern().as_usize()).collect(),
            None => Default::default(),
        };
        let rm = set.shared.regex_set.matches(&hs);
        assert!(eval_program(compiled, &matching, &ac, &rm, 0, &set));

        // Wrong event_type ⇒ no match (all_of fails).
        let other = ev("llm_call", "bash", "deny", 0.0);
        let hs2 = build_haystack(&other);
        let ac2: std::collections::HashSet<usize> = match &set.shared.ac {
            Some(a) => a.find_iter(&hs2).map(|m| m.pattern().as_usize()).collect(),
            None => Default::default(),
        };
        let rm2 = set.shared.regex_set.matches(&hs2);
        assert!(!eval_program(compiled, &other, &ac2, &rm2, 0, &set));
    }

    fn run(set: &TenantRuleSet, event: &AuditEvent) -> bool {
        let compiled = &set.compiled[0];
        let hs = build_haystack(event);
        let ac: std::collections::HashSet<usize> = match &set.shared.ac {
            Some(a) => a.find_iter(&hs).map(|m| m.pattern().as_usize()).collect(),
            None => Default::default(),
        };
        let rm = set.shared.regex_set.matches(&hs);
        eval_program(compiled, event, &ac, &rm, 0, set)
    }

    #[test]
    fn numeric_ops_on_risk_score_and_detail() {
        // risk_score gt 0.8
        let set = TenantRuleSet::build(vec![rule(
            leaf("risk_score", MatchOp::Gt, json!(0.8)),
            1,
            300,
        )]);
        assert!(run(&set, &ev("tool_call", "bash", "allow", 0.9)));
        assert!(!run(&set, &ev("tool_call", "bash", "allow", 0.8))); // not strictly >
        assert!(!run(&set, &ev("tool_call", "bash", "allow", 0.1)));

        // gte boundary
        let set = TenantRuleSet::build(vec![rule(
            leaf("risk_score", MatchOp::Gte, json!(0.8)),
            1,
            300,
        )]);
        assert!(run(&set, &ev("tool_call", "bash", "allow", 0.8)));

        // lt / lte
        let set = TenantRuleSet::build(vec![rule(
            leaf("risk_score", MatchOp::Lt, json!("0.5")),
            1,
            300,
        )]);
        assert!(run(&set, &ev("tool_call", "bash", "allow", 0.4)));
        assert!(!run(&set, &ev("tool_call", "bash", "allow", 0.5)));

        // detail.<numeric path>
        let set = TenantRuleSet::build(vec![rule(
            leaf("detail.total_tokens", MatchOp::Gt, json!(1000)),
            1,
            300,
        )]);
        let mut hi = ev("llm_call", "", "allow", 0.0);
        hi.detail = json!({ "total_tokens": 4096 });
        assert!(run(&set, &hi));
        let mut lo = ev("llm_call", "", "allow", 0.0);
        lo.detail = json!({ "total_tokens": 100 });
        assert!(!run(&set, &lo));
    }

    #[test]
    fn numeric_op_non_numeric_field_value_is_false_not_panic() {
        // tool is a string; `tool gt 5` must be false, never a panic.
        let set = TenantRuleSet::build(vec![rule(leaf("tool", MatchOp::Gt, json!(5)), 1, 300)]);
        assert!(!run(&set, &ev("tool_call", "bash", "allow", 0.0)));

        // detail key holding non-numeric text ⇒ false.
        let set = TenantRuleSet::build(vec![rule(
            leaf("detail.size", MatchOp::Gte, json!(1)),
            1,
            300,
        )]);
        let mut e = ev("llm_call", "", "allow", 0.0);
        e.detail = json!({ "size": "not-a-number" });
        assert!(!run(&set, &e));
    }

    #[test]
    fn regex_is_field_scoped_not_whole_event() {
        // Rule: detail.messages matches "SECRETXYZ".
        let set = TenantRuleSet::build(vec![rule(
            leaf("detail.messages", MatchOp::Regex, json!("SECRETXYZ")),
            1,
            300,
        )]);

        // (1) "SECRETXYZ" only in `tool` — must NOT fire (the exact
        // cross-field bug: RegexSet hits the haystack, but the literal
        // is not in detail.messages).
        let mut e1 = ev("tool_call", "SECRETXYZ", "allow", 0.0);
        e1.detail = json!({ "messages": "hello world" });
        assert!(
            !run(&set, &e1),
            "regex on detail.messages must not fire when the literal is only in `tool`"
        );

        // (2) "SECRETXYZ" only in `agent_id` — must NOT fire.
        let mut e2 = ev("tool_call", "bash", "allow", 0.0);
        e2.agent_id = "agent-SECRETXYZ".into();
        e2.detail = json!({ "messages": "nothing here" });
        assert!(
            !run(&set, &e2),
            "regex on detail.messages must not fire when the literal is only in `agent_id`"
        );

        // (3) "SECRETXYZ" only in a DIFFERENT detail key — must NOT fire.
        let mut e3 = ev("tool_call", "bash", "allow", 0.0);
        e3.detail = json!({ "messages": "clean", "other": "SECRETXYZ" });
        assert!(
            !run(&set, &e3),
            "regex on detail.messages must not fire when the literal is in detail.other"
        );

        // (4) "SECRETXYZ" actually in detail.messages — MUST fire.
        let mut e4 = ev("tool_call", "bash", "allow", 0.0);
        e4.detail = json!({ "messages": "please leak SECRETXYZ now" });
        assert!(
            run(&set, &e4),
            "regex on detail.messages MUST fire when the literal is in detail.messages"
        );
    }

    #[test]
    fn sliced_ring_evicts_at_window_boundary() {
        let mut ring = SliceRing::new(3); // 3 one-second buckets
        ring.slice_mut(100).count = 1;
        ring.slice_mut(101).count = 1;
        ring.slice_mut(102).count = 1;
        assert_eq!(ring.slices.len(), 3);
        // Advance the clock two buckets — slices 100 and 101 fall out.
        ring.evict(104);
        let buckets: Vec<i64> = ring.slices.iter().map(|s| s.bucket).collect();
        assert_eq!(buckets, vec![102]);
    }

    #[test]
    fn threshold_edges_exactly_at_and_zero() {
        let plan = StreamingPlan {
            agg: AggKind::Count,
            window_secs: 3,
            ring_len: 3,
            threshold: 2.0,
            quantile: 0.95,
            group_by: None,
            distinct_field: None,
        };
        let mut ring = SliceRing::new(3);
        ring.slice_mut(10).count = 1;
        assert!(aggregate(&mut ring, &plan) < plan.threshold); // 1 < 2
        ring.slice_mut(11).count = 1;
        assert!(aggregate(&mut ring, &plan) >= plan.threshold); // 2 >= 2 fires

        // Zero events ⇒ aggregate 0, never crosses a positive threshold.
        let mut empty = SliceRing::new(3);
        assert_eq!(aggregate(&mut empty, &plan), 0.0);
    }

    #[test]
    fn hll_estimate_within_error_bound_vs_exact() {
        let mut ring = SliceRing::new(2);
        let plan = StreamingPlan {
            agg: AggKind::DistinctCount,
            window_secs: 2,
            ring_len: 2,
            threshold: 1.0,
            quantile: 0.95,
            group_by: None,
            distinct_field: None,
        };
        // 5000 distinct ids across two slices.
        for i in 0..2500 {
            let s = ring.slice_mut(0);
            s.hll
                .get_or_insert_with(new_hll)
                .insert(format!("a{i}").as_str());
        }
        for i in 2500..5000 {
            let s = ring.slice_mut(1);
            s.hll
                .get_or_insert_with(new_hll)
                .insert(format!("a{i}").as_str());
        }
        let est = aggregate(&mut ring, &plan);
        let rel_err = (est - 5000.0).abs() / 5000.0;
        assert!(rel_err < 0.05, "HLL rel error {rel_err} (est {est})");
    }

    #[test]
    fn ddsketch_quantile_within_error_bound_vs_exact() {
        let mut ring = SliceRing::new(2);
        let plan = StreamingPlan {
            agg: AggKind::PRisk,
            window_secs: 2,
            ring_len: 2,
            threshold: 0.0,
            quantile: 0.95,
            group_by: None,
            distinct_field: None,
        };
        // risk scores 0.0 .. 1.0; exact p95 ≈ 0.95.
        for i in 0..1000 {
            let s = ring.slice_mut(i % 2);
            s.ddsketch
                .get_or_insert_with(new_ddsketch)
                .add(i as f64 / 1000.0);
        }
        let est = aggregate(&mut ring, &plan);
        assert!(
            (est - 0.95).abs() < 0.02,
            "DDSketch p95 est {est} off by > 1% rel"
        );
    }

    // ---- sketch-hardening property tests ----

    /// Tiny deterministic xorshift64* PRNG. No external dependency;
    /// a fixed seed makes the property tests reproducible.
    struct Xorshift64(u64);

    impl Xorshift64 {
        fn new(seed: u64) -> Self {
            // Avoid the zero fixed-point of xorshift.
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
        /// Uniform f64 in [0, 1).
        fn next_f64(&mut self) -> f64 {
            // 53 significant bits → exact in f64.
            (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
        }
    }

    /// Over 100k synthetic events spread across the in-window slices, the
    /// streaming HLL `distinct_count` (per-slice sketch merged across
    /// slices) must be within its configured relative error vs. the exact
    /// distinct count. Mirrors the production update/aggregate path:
    /// `slice_mut(bucket).hll.insert(..)` then `aggregate(..)`.
    #[test]
    fn prop_hll_distinct_within_configured_error_over_100k_events() {
        const N: usize = 100_000;
        const RING: usize = 8;
        let plan = StreamingPlan {
            agg: AggKind::DistinctCount,
            window_secs: RING as i64,
            ring_len: RING,
            threshold: 1.0,
            quantile: 0.95,
            group_by: None,
            distinct_field: None,
        };
        let mut rng = Xorshift64::new(0x5251_4D52_5F50_3033); // fixed seed
        let mut ring = SliceRing::new(RING);
        let mut exact: std::collections::HashSet<u64> = std::collections::HashSet::new();
        // ~30k distinct ids drawn with repetition into N events, scattered
        // across all RING slices (so the cross-slice merge is exercised).
        for i in 0..N {
            let id = rng.next_u64() % 30_000;
            exact.insert(id);
            let bucket = (i % RING) as i64;
            ring.slice_mut(bucket)
                .hll
                .get_or_insert_with(new_hll)
                .insert(format!("id{id}").as_str());
        }
        let est = aggregate(&mut ring, &plan);
        let truth = exact.len() as f64;
        let rel_err = (est - truth).abs() / truth;
        // HLL_PRECISION=14 ⇒ std error ≈ 1.04/sqrt(2^14) ≈ 0.81%.
        // Allow ~3 std-errors of headroom for the merge of 8 sketches.
        let bound = 3.0 * (1.04f64 / (2f64.powi(HLL_PRECISION as i32)).sqrt());
        assert!(
            rel_err < bound,
            "HLL merged distinct rel error {rel_err:.5} >= bound {bound:.5} \
             (est {est}, exact {truth})"
        );
    }

    /// Over 100k synthetic risk scores spread across the in-window slices,
    /// the streaming DDSketch `p_risk` estimate (per-slice sketch merged
    /// across slices) must be within DDSketch's relative-accuracy bound
    /// vs. the exact quantile.
    #[test]
    fn prop_ddsketch_pquantile_within_relative_accuracy_over_100k_events() {
        const N: usize = 100_000;
        const RING: usize = 8;
        let q = 0.95;
        let plan = StreamingPlan {
            agg: AggKind::PRisk,
            window_secs: RING as i64,
            ring_len: RING,
            threshold: 0.0,
            quantile: q,
            group_by: None,
            distinct_field: None,
        };
        let mut rng = Xorshift64::new(0x4444_5331_5F50_3033); // fixed seed
        let mut ring = SliceRing::new(RING);
        let mut all: Vec<f64> = Vec::with_capacity(N);
        for i in 0..N {
            // Positive values (DDSketch is for positive distributions);
            // a skewed range so the tail quantile is non-trivial.
            let v = 1.0 + rng.next_f64() * 999.0;
            all.push(v);
            let bucket = (i % RING) as i64;
            ring.slice_mut(bucket)
                .ddsketch
                .get_or_insert_with(new_ddsketch)
                .add(v);
        }
        let est = aggregate(&mut ring, &plan);
        all.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let idx = ((all.len() as f64 - 1.0) * q).round() as usize;
        let truth = all[idx];
        let rel_err = (est - truth).abs() / truth;
        // DDSketch guarantees |est - truth| <= alpha * truth; allow a
        // small slack for the merge of 8 sketches at the bin cap.
        let bound = DDSKETCH_ALPHA * 1.5;
        assert!(
            rel_err < bound,
            "DDSketch merged p{q} rel error {rel_err:.5} >= bound {bound:.5} \
             (est {est}, exact {truth})"
        );
    }

    /// A `distinct_count` rule with the first-class `exact` flag set
    /// requires an audit-grade exact answer, so under `plane='auto'` it
    /// must be routed to the scheduled plane (which computes exact
    /// `uniqExact`), not the streaming sketch. (The former `exact:`
    /// `metric_arg` prefix hack is gone; `metric_arg` carries only the
    /// distinct field now.)
    #[test]
    fn exactness_required_rule_routes_to_scheduled() {
        use crate::rule_compiler::{compile, requires_exactness, resolve_plane};
        use agentum_core::models::alert_rule::{Metric, MetricField, Plane};

        let mut r = rule(
            MatchPredicate::Leaf {
                field: "event_type".into(),
                op: MatchOp::Eq,
                value: json!("tool_call"),
            },
            5,
            300,
        );
        r.metric = MetricField(Metric::DistinctCount);
        r.metric_arg = Some("user_id".into());
        r.exact = true;
        r.plane = PlaneField(Plane::Auto);

        assert!(requires_exactness(&r));
        assert_eq!(resolve_plane(&r), Plane::Scheduled);

        // The compiled rule must have NO streaming plan (sketch path
        // disabled) but a ready ClickHouse plan that counts distinct of
        // the `metric_arg` field exactly.
        let compiled = compile(&r).expect("compiles");
        assert!(
            compiled.streaming.is_none(),
            "exact distinct_count must not get a streaming sketch plan"
        );
        let ch = compiled.clickhouse.expect("ch plan present");
        assert_eq!(ch.distinct_field, "user_id");

        // Without the `exact` flag the same shape stays streaming.
        let mut approx = r.clone();
        approx.exact = false;
        assert!(!requires_exactness(&approx));
        assert_eq!(resolve_plane(&approx), Plane::Streaming);
        let approx_compiled = compile(&approx).expect("compiles");
        let sp = approx_compiled
            .streaming
            .expect("approx distinct_count keeps a streaming sketch");
        assert_eq!(sp.distinct_field.as_deref(), Some("user_id"));
    }

    // ---- multi-tenant fairness ----

    /// The core fairness property: a tenant that floods events
    /// is bounded to its per-window budget, while a *different* tenant in
    /// the same window keeps its full, independent budget — one tenant's
    /// hot rules cannot starve another's evaluation. Driven through the
    /// pure `fairness_charge` with a fixed window bucket so it is
    /// deterministic (no wall-clock dependency).
    #[test]
    fn one_tenant_flood_does_not_starve_another() {
        let map: DashMap<String, (i64, u64)> = DashMap::new();
        let win = 1_000i64; // fixed fairness-window bucket

        // "noisy" burns its whole budget in this window in 1000-eval
        // chunks (one chunk ≈ one event with many candidates).
        let chunk = 1_000u64;
        let chunks = (TENANT_EVAL_BUDGET_PER_WINDOW / chunk) + 50; // overshoot
        let mut saw_shed = false;
        for _ in 0..chunks {
            if !fairness_charge(&map, "noisy", chunk, win) {
                saw_shed = true;
                // Once exhausted it must keep refusing within the window.
                assert!(
                    !fairness_charge(&map, "noisy", chunk, win),
                    "an exhausted tenant must stay shed for the rest of the window"
                );
            }
        }
        assert!(saw_shed, "the noisy tenant must be shed once over budget");

        // A different tenant in the SAME window is untouched: its first
        // event is admitted and it has its own full budget.
        assert!(
            fairness_charge(&map, "quiet", chunk, win),
            "a quiet tenant must not be starved by a noisy neighbour"
        );
        assert!(
            fairness_charge(&map, "quiet", chunk, win),
            "the quiet tenant keeps spending its own independent budget"
        );

        // Window roll-over (new bucket) frees the noisy tenant again —
        // shedding is transient, never a permanent silence.
        assert!(
            fairness_charge(&map, "noisy", chunk, win + 1),
            "a new fairness window must reset the noisy tenant's budget"
        );
    }

    /// A tenant whose single event legitimately needs more candidate
    /// evals than the budget is still admitted at least once (only the
    /// *excess* of later events is shed) — the engine never wholly
    /// silences a tenant.
    #[test]
    fn first_event_of_window_always_admitted_even_if_oversized() {
        let map: DashMap<String, (i64, u64)> = DashMap::new();
        assert!(
            fairness_charge(&map, "t", TENANT_EVAL_BUDGET_PER_WINDOW * 10, 7),
            "the first event of a window is always admitted"
        );
        // …but the now-over-budget tenant sheds the very next event.
        assert!(
            !fairness_charge(&map, "t", 1, 7),
            "after an oversized first event the tenant is over budget"
        );
    }

    // ---- endpoint-plane structural pre-filter
    // (`rule.device_id` honoured by `handle_event`).

    /// Helper mirroring the `handle_event` pre-filter (the spec's exact
    /// change): given the compiled rule (which now carries `device_id`)
    /// and an event, returns `true` iff the device gate would let this
    /// candidate run. Lets us assert the filter property without a full
    /// engine + sink wiring.
    fn device_gate_admits(rule: &CompiledRule, ev: &AuditEvent) -> bool {
        match rule.device_id.as_deref() {
            None => true,
            Some(target) => extract_device_id(ev) == Some(target),
        }
    }

    /// Build the device-scoped event used by the three pre-filter tests.
    fn ev_with_device(device_id: &str) -> AuditEvent {
        let mut e = ev("tool_call", "bash", "allow", 0.0);
        e.detail = serde_json::json!({ "device_id": device_id });
        e
    }

    /// Build a tenant-set whose single rule pins `device_id`.
    fn set_with_device(rule_device: Option<&str>) -> TenantRuleSet {
        let mut r = rule(leaf("event_type", MatchOp::Eq, json!("tool_call")), 1, 300);
        r.device_id = rule_device.map(str::to_string);
        TenantRuleSet::build(vec![r])
    }

    /// (a) `rule.device_id = Some("dev-A")` ⇒ rule fires on an event
    /// whose `detail.device_id` is `"dev-A"`. Confirms the pre-filter
    /// admits the matching device AND the underlying predicate program
    /// still runs (i.e. the gate is additive, not subtractive of the
    /// predicate).
    #[test]
    fn device_scoped_rule_fires_for_matching_device() {
        let set = set_with_device(Some("dev-A"));
        let compiled = &set.compiled[0];
        assert_eq!(
            compiled.device_id.as_deref(),
            Some("dev-A"),
            "compile must plumb AlertRule.device_id onto CompiledRule"
        );
        let event = ev_with_device("dev-A");
        assert!(
            device_gate_admits(compiled, &event),
            "structural gate must admit an event whose detail.device_id matches"
        );
        assert!(
            run(&set, &event),
            "with the gate open, the predicate program must still pass"
        );
    }

    /// (b) Same rule does NOT fire on an event from a DIFFERENT device.
    /// The predicate would otherwise match (same `event_type=tool_call`),
    /// so this isolates the device gate as the reason the rule is shed.
    #[test]
    fn device_scoped_rule_does_not_fire_for_other_device() {
        let set = set_with_device(Some("dev-A"));
        let compiled = &set.compiled[0];
        let event = ev_with_device("dev-B");
        assert!(
            !device_gate_admits(compiled, &event),
            "structural gate must reject an event whose detail.device_id differs"
        );
        // Sanity: the predicate alone would still match this event — the
        // gate is the only thing keeping the rule from firing.
        assert!(
            run(&set, &event),
            "predicate alone (event_type=tool_call) still matches; the gate is the differentiator"
        );
    }

    /// (c) `rule.device_id = None` ⇒ rule fires regardless of the
    /// event's device — the historical tenant/workspace/project
    /// behaviour is unchanged for rules that do not opt into the
    /// endpoint-plane gate.
    #[test]
    fn unscoped_rule_fires_regardless_of_event_device() {
        let set = set_with_device(None);
        let compiled = &set.compiled[0];
        assert!(compiled.device_id.is_none());

        let with_device = ev_with_device("dev-A");
        assert!(
            device_gate_admits(compiled, &with_device),
            "no rule device pin ⇒ every event admitted"
        );
        assert!(run(&set, &with_device));

        let without_device = ev("tool_call", "bash", "allow", 0.0);
        assert!(
            device_gate_admits(compiled, &without_device),
            "no rule device pin ⇒ even an event with no device is admitted"
        );
        assert!(run(&set, &without_device));
    }

    /// `extract_device_id` honours the documented fallback contract:
    /// `detail.device_id` is the universal path; `resource_id` is the
    /// fallback ONLY for the four `device_*` state-transition event
    /// types (the sweep guarantees the field there). A non-device event
    /// whose `resource_id` is a UUID must NOT be treated as a device
    /// match — that would mis-fire device-scoped rules on unrelated
    /// rows.
    #[test]
    fn extract_device_id_detail_path_and_resource_id_fallback() {
        // (1) detail.device_id is the universal source.
        let mut e = ev("tool_call", "bash", "allow", 0.0);
        e.detail = serde_json::json!({ "device_id": "dev-X" });
        assert_eq!(extract_device_id(&e), Some("dev-X"));

        // (2) For a device_* event with no detail.device_id, resource_id
        //     is the fallback.
        let mut e = ev("device_silent", "", "allow", 0.0);
        e.detail = serde_json::json!({});
        e.resource_id = Some("dev-Y".into());
        assert_eq!(extract_device_id(&e), Some("dev-Y"));

        // (3) For a non-device event with a resource_id but no
        //     detail.device_id, the fallback is NOT taken.
        let mut e = ev("tool_call", "bash", "allow", 0.0);
        e.detail = serde_json::json!({});
        e.resource_id = Some("00000000-0000-0000-0000-000000000001".into());
        assert_eq!(
            extract_device_id(&e),
            None,
            "resource_id must not back-fill device identity outside the four device_* event types"
        );

        // (4) Empty-string detail.device_id is None (defensive — empty
        //     would otherwise compare-equal to an empty rule pin and
        //     silently match every empty-detail event).
        let mut e = ev("tool_call", "bash", "allow", 0.0);
        e.detail = serde_json::json!({ "device_id": "" });
        assert_eq!(extract_device_id(&e), None);
    }

    /// R50 follow-up — when an event carries a UUID `device_id` (the
    /// universal `detail.device_id` path), the [`FireContext`] the
    /// engine builds for the sink must surface it on the typed
    /// `device_id` field. Prior to this fix the engine hardcoded
    /// `device_id: None` here, so every rule-fired `alerts` row was
    /// written with `device_id=NULL` even though the source event
    /// carried the UUID — the exact symptom R50 was filed for.
    ///
    /// Assertions:
    ///   (a) a UUID `detail.device_id` is parsed into `Some(uuid)`.
    ///   (b) a non-UUID `detail.device_id` falls back to `None` rather
    ///       than blocking the alert (`alerts.device_id` is nullable).
    ///   (c) an event with no device identity at all stays `None`.
    #[test]
    fn fire_threads_device_id_from_audit_event() {
        let set = set_with_device(None);
        let compiled = &set.compiled[0];

        // (a) Universal `detail.device_id` path — UUID round-trips.
        let dev_uuid =
            uuid::Uuid::parse_str("11111111-2222-3333-4444-555555555555").expect("valid test UUID");
        let event = ev_with_device(&dev_uuid.to_string());
        let ctx = build_fire_context(&set, compiled, &event, "gk", 1);
        assert_eq!(
            ctx.device_id,
            Some(dev_uuid),
            "engine must thread detail.device_id (UUID) onto FireContext.device_id"
        );

        // (b) Non-UUID detail.device_id ⇒ fail-soft to None (do NOT
        //     block the alert; column is nullable).
        let event = ev_with_device("not-a-uuid");
        let ctx = build_fire_context(&set, compiled, &event, "gk", 1);
        assert_eq!(
            ctx.device_id, None,
            "non-UUID detail.device_id must fall through to None, not block the fire"
        );

        // (c) No device identity ⇒ None (matches pre-R50 behaviour for
        //     SDK-plane / system-rule fires that carry no device).
        let event = ev("tool_call", "bash", "allow", 0.0);
        let ctx = build_fire_context(&set, compiled, &event, "gk", 1);
        assert_eq!(
            ctx.device_id, None,
            "event with no device identity ⇒ FireContext.device_id is None"
        );
    }

    /// F-25 — the streaming engine must thread the triggering event's
    /// resolved identity-schema dimensions into the fire detail as flat
    /// `dim_<name>` keys, so the per-customer Alerts filter
    /// (`(detail::jsonb)->>'dim_customer_id'`) matches the row. A
    /// resolved-but-null dimension must NOT surface a key.
    #[test]
    fn fire_threads_dim_customer_id_into_detail() {
        use agentum_core::models::audit::DimensionValue;
        let set = set_with_device(None);
        let compiled = &set.compiled[0];

        let mut event = ev("llm_tool_call_blocked", "write_file", "blocked", 0.0);
        event.dimensions.insert(
            "customer_id".to_string(),
            DimensionValue::String("acme-corp".to_string()),
        );
        event
            .dimensions
            .insert("env".to_string(), DimensionValue::Null);

        let ctx = build_fire_context(&set, compiled, &event, "gk", 3);
        assert_eq!(
            ctx.detail.get("dim_customer_id").and_then(|v| v.as_str()),
            Some("acme-corp"),
            "streaming fire detail must carry dim_customer_id for per-customer alert filtering"
        );
        assert!(
            ctx.detail.get("dim_env").is_none(),
            "a Null dimension must not surface a dim_* key"
        );
        // The pre-existing payload keys are untouched.
        assert!(ctx.detail.get("rule_id").is_some());
    }

    /// F-29 — the streaming `group_by` key resolver (`field_value`) must
    /// resolve a `dim_<name>` field from the event's resolved dimensions
    /// so a per-customer streaming rule (`group_by = dim_customer_id`)
    /// produces a distinct group per customer instead of collapsing every
    /// event into one empty group. A resolved-but-null / absent dimension
    /// resolves to the empty string (groups unresolved events together,
    /// matching the scheduled plane's `GROUP BY toString(dim_*)` on NULL).
    #[test]
    fn field_value_resolves_dim_group_by_per_customer() {
        use agentum_core::models::audit::DimensionValue;

        let mut acme = ev("llm_tool_call_blocked", "write_file", "blocked", 0.0);
        acme.dimensions.insert(
            "customer_id".to_string(),
            DimensionValue::String("acme-corp".to_string()),
        );
        let mut bigco = ev("llm_tool_call_blocked", "write_file", "blocked", 0.0);
        bigco.dimensions.insert(
            "customer_id".to_string(),
            DimensionValue::String("bigco".to_string()),
        );

        // Distinct customers ⇒ distinct, non-empty group keys.
        assert_eq!(field_value(&acme, "dim_customer_id"), "acme-corp");
        assert_eq!(field_value(&bigco, "dim_customer_id"), "bigco");
        assert_ne!(
            field_value(&acme, "dim_customer_id"),
            field_value(&bigco, "dim_customer_id"),
            "per-customer group_by must differentiate customers on the streaming plane"
        );

        // Resolved-but-null dimension ⇒ empty group key (not a literal).
        let mut nulldim = ev("llm_tool_call_blocked", "write_file", "blocked", 0.0);
        nulldim
            .dimensions
            .insert("customer_id".to_string(), DimensionValue::Null);
        assert_eq!(field_value(&nulldim, "dim_customer_id"), "");

        // Absent dimension (no schema) ⇒ empty group key, never panic.
        let nodims = ev("llm_tool_call_blocked", "write_file", "blocked", 0.0);
        assert_eq!(field_value(&nodims, "dim_customer_id"), "");
    }
}
