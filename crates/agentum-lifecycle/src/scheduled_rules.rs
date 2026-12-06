//! Scheduled rule plane.
//!
//! Rules whose shape (long window, exact `distinct_count`, `avg_risk`
//! over a big range, `group_by` over high cardinality) or operator pin
//! routes them off the in-process streaming engine run here: every
//! `schedule_secs` the compiled [`ClickHousePlan`] is executed against
//! the live ClickHouse `audit_events` (preferring the
//! `audit_hourly_mv` AggregatingMergeTree for count/avg/deny-rate), the
//! windowed value is compared to the threshold, and a breach is emitted
//! through the **same** [`AlertSink`] the streaming plane uses (zero new
//! delivery infrastructure).
//!
//! ## Single-fire across replicas
//!
//! Multiple API replicas each run this loop. Before a replica evaluates
//! a rule for a given tick it takes a Postgres **session-level
//! advisory lock** (`pg_try_advisory_lock`) keyed by a stable hash of
//! `rule_id`; only the holder evaluates, the rest skip this tick. The
//! lock is released immediately after the (bounded) evaluation so the
//! next tick is free to land on any replica.
//!
//! A dedicated background-job framework (a Postgres advisory-lock
//! singleton with retry and a DLQ) is not yet merged; this is the
//! minimal advisory-lock fallback.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use agentum_core::models::alert_rule::{DataPlane, Plane};
use chrono::Utc;

use crate::alert_sink::{AlertSink, FireContext};
use crate::rule_compiler::{resolve_plane, AggKind, ClickHousePlan};
use crate::rule_registry::RuleRegistry;

/// Base poll cadence. The loop wakes this often and fires any scheduled
/// rule whose own `schedule_secs` has elapsed since it last ran on this
/// replica. Kept small so a 30 s-`schedule_secs` rule (the migration-103
/// minimum) is not delayed by more than one tick.
const BASE_TICK: Duration = Duration::from_secs(15);

/// A scheduled rule that fired in the most recent evaluation window —
/// returned by [`evaluate_rule`] so the runner can drive the sink.
struct ScheduledFire {
    tenant_id: String,
    rule_id: String,
    /// Operator-set rule name so the `{{rule_name}}` action template
    /// placeholder resolves to the human label, not literal.
    name: String,
    action: agentum_core::models::alert_rule::Action,
    /// Windowed metric value the query returned (or, with a `group_by`,
    /// the breaching group's value).
    observed: f64,
    /// The breaching `group_by` key, if any (for the dedup template /
    /// detail payload).
    group_key: Option<String>,
    /// The rule's `group_by` field name (e.g. `dim_customer_id`), when
    /// grouped. F-25 — when this is a `dim_*` dimension the
    /// `group_key` is that dimension's value, so we stamp
    /// `detail[<group_by>] = group_key` to make the per-customer alert
    /// filter (`(detail::jsonb)->>'dim_customer_id'`) match scheduled
    /// fires. `None` for ungrouped rules.
    group_by: Option<String>,
    /// The firing rule's scope (from the rule's `workspace_id`/`project_id`),
    /// threaded onto the alert row so a project-scoped rule's firing shows on
    /// the project alerts page. `None` ⇒ tenant-wide rule.
    workspace_id: Option<String>,
    project_id: Option<String>,
}

/// The scheduled-plane runner. Holds only `Arc` handles + a borrowed
/// ClickHouse client; owns no rule state (the registry is the source of
/// truth, reloaded lock-free via `LISTEN/NOTIFY`).
pub struct ScheduledRuleRunner {
    registry: Arc<RuleRegistry>,
    sink: AlertSink,
    clickhouse: clickhouse::Client,
    /// Advisory-lock + last-run bookkeeping pool. Postgres only; on a
    /// non-PG pool the lock is skipped (single-process test/dev).
    pool: sqlx::AnyPool,
    /// Resolved-once pool kind (`true` ⇒ Postgres). The runner ticks
    /// every `BASE_TICK` over every tenant's rules; issuing `SELECT
    /// version()` per rule per tick is pure overhead since the pool
    /// kind is fixed for the process lifetime. Resolved lazily on the
    /// first tick and reused thereafter.
    // Same probe as `rule_registry::pool_is_pg` and
    // `agentum-authz::is_pg_pool`. A shared `agentum-core` helper would
    // be ideal; cached per-struct here.
    pg: tokio::sync::OnceCell<bool>,
    /// Override the base tick (tests). Production uses [`BASE_TICK`].
    tick: Duration,
}

impl ScheduledRuleRunner {
    pub fn new(
        registry: Arc<RuleRegistry>,
        sink: AlertSink,
        clickhouse: clickhouse::Client,
        pool: sqlx::AnyPool,
    ) -> Self {
        // Integration tests set `AGENTUM_R25_SCHED_TICK_MS` so the
        // assertion does not wait a full production `BASE_TICK`. Unset /
        // unparseable ⇒ the production cadence. Only honoured for the
        // base poll; the rule's own `schedule_secs` floor still applies
        // (the test pins both via the env vars below).
        let tick = std::env::var("AGENTUM_R25_SCHED_TICK_MS")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|ms| *ms > 0)
            .map(Duration::from_millis)
            .unwrap_or(BASE_TICK);
        Self {
            registry,
            sink,
            clickhouse,
            pool,
            pg: tokio::sync::OnceCell::new(),
            tick,
        }
    }

    /// Resolve the pool kind exactly once for the process lifetime
    /// (Postgres vs SQLite/dev). Subsequent ticks read the cached bool
    /// instead of re-issuing `SELECT version()` per rule per tick.
    async fn pool_is_pg(&self) -> bool {
        *self
            .pg
            .get_or_init(|| async { is_pg_pool(&self.pool).await })
            .await
    }

    /// Override the base poll cadence (integration tests use a short
    /// tick so the assertion does not wait a full 15 s).
    pub fn with_tick(mut self, tick: Duration) -> Self {
        self.tick = tick;
        self
    }

    fn register_metrics() {
        metrics::describe_counter!(
            "agentum_rule_group_key_overflow_total",
            "Streaming group_by rules demoted to the scheduled plane after \
             exceeding the in-process distinct-group-key cap"
        );
        metrics::describe_histogram!(
            "agentum_scheduled_rule_query_seconds",
            "Wall time of one scheduled-rule ClickHouse evaluation query"
        );
        metrics::describe_counter!(
            "agentum_scheduled_rule_fires_total",
            "Scheduled rules whose ClickHouse-evaluated metric crossed threshold"
        );
    }

    /// Spawn the long-lived loop. Fire-and-forget like the streaming
    /// engine / anomaly engine; a failure degrades scheduled-alert
    /// latency, never blocks audit ingest.
    pub fn spawn(self: Arc<Self>) {
        Self::register_metrics();
        tokio::spawn(async move {
            // `(tenant_id, rule_id)` -> last evaluation epoch on THIS
            // replica. The advisory lock prevents cross-replica double
            // fire; this map prevents intra-replica over-firing between
            // the rule's own `schedule_secs`.
            let mut last_run: HashMap<(String, String), i64> = HashMap::new();
            let mut ticker = tokio::time::interval(self.tick);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                ticker.tick().await;
                self.run_due_rules(&mut last_run).await;
            }
        });
    }

    /// One pass: for every scheduled rule whose interval has elapsed,
    /// try the advisory lock and (if held) evaluate + maybe fire.
    async fn run_due_rules(&self, last_run: &mut HashMap<(String, String), i64>) {
        let now = Utc::now().timestamp();

        // Snapshot the scheduled rules out of the lock-free registry
        // without holding any guard across `.await` (rules are cloned).
        let due: Vec<DueRule> = self.collect_due_rules(last_run, now);

        for d in due {
            // Stable per-rule advisory key so the same rule maps to the
            // same lock on every replica. The lock is held by a short
            // Postgres **transaction** for the duration of the (≤5 s,
            // capped) ClickHouse evaluation and auto-released on commit
            // — `pg_try_advisory_xact_lock` on the txn's own connection,
            // so acquire and release are guaranteed same-connection
            // (an `AnyPool` hands out a fresh connection per bare query,
            // which would break a session-level lock/unlock pair).
            let lock_key = advisory_key(&d.rule_id);
            let pg = self.pool_is_pg().await;

            let mut txn = if pg {
                match self.pool.begin().await {
                    Ok(t) => Some(t),
                    Err(e) => {
                        tracing::warn!(error = %e, "scheduled runner: begin txn failed; skipping tick");
                        continue;
                    }
                }
            } else {
                None // single-process dev/test — no cross-replica race
            };

            if let Some(t) = txn.as_mut() {
                // `::int` because the `sqlx::Any` driver cannot decode
                // the Postgres `BOOL` type (same coercion the rule
                // loader uses for `enabled`).
                let got: i32 = match sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)::int")
                    .bind(lock_key)
                    .fetch_one(&mut **t)
                    .await
                {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!(error = %e, "pg_try_advisory_xact_lock failed; skipping tick");
                        continue;
                    }
                };
                if got == 0 {
                    // Another replica owns this tick — roll back (frees
                    // nothing we hold) and still mark it run so this
                    // replica doesn't busy-retry every base tick.
                    let _ = t;
                    last_run.insert((d.tenant_id.clone(), d.rule_id.clone()), now);
                    // Drop the txn (implicit rollback) before continuing.
                    drop(txn);
                    continue;
                }
            }

            let started = std::time::Instant::now();
            let outcome = evaluate_rule(&self.clickhouse, &d).await;
            metrics::histogram!("agentum_scheduled_rule_query_seconds")
                .record(started.elapsed().as_secs_f64());

            // Commit (or drop) the txn to release the xact-scoped
            // advisory lock before driving the sink.
            if let Some(t) = txn.take() {
                if let Err(e) = t.commit().await {
                    tracing::warn!(
                        error = %e,
                        "scheduled runner: commit failed (advisory lock auto-frees on conn close)"
                    );
                }
            }
            last_run.insert((d.tenant_id.clone(), d.rule_id.clone()), now);

            match outcome {
                Ok(Some(fire)) => {
                    metrics::counter!("agentum_scheduled_rule_fires_total").increment(1);
                    self.fire(fire).await;
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        rule_id = %d.rule_id,
                        tenant_id = %d.tenant_id,
                        "scheduled alert-rule evaluation failed"
                    );
                }
            }
        }
    }

    /// Materialize the scheduled rules due this tick. Clones the small
    /// per-rule data out of the registry so no `ArcSwap` guard is held
    /// across the subsequent `.await`s.
    fn collect_due_rules(
        &self,
        last_run: &HashMap<(String, String), i64>,
        now: i64,
    ) -> Vec<DueRule> {
        let mut out = Vec::new();
        let map = self.registry.snapshot();
        for (tenant_id, set) in map.iter() {
            for compiled in &set.compiled {
                // A rule lands on the scheduled plane iff (a) it has no
                // streaming plan (plane-selected scheduled at compile)
                // OR (b) the engine demoted it for group-key overflow.
                // We also re-derive the effective plane from the rule's
                // own metadata via the action map's source where needed;
                // here the authoritative signal is `streaming.is_none()`
                // — the compiler already applied the plane selection.
                if compiled.streaming.is_some() {
                    continue;
                }
                let Some(plan) = compiled.clickhouse.clone() else {
                    continue;
                };
                let Some(action) = set.actions.get(&compiled.rule_id).cloned() else {
                    continue;
                };
                // Operator-set name; absent ⇒ empty so the
                // `{{rule_name}}` placeholder renders empty, not literal.
                let name = set
                    .names
                    .get(&compiled.rule_id)
                    .cloned()
                    .unwrap_or_default();
                let schedule_secs = schedule_secs_for(&plan);
                let key = (tenant_id.clone(), compiled.rule_id.clone());
                let last = last_run.get(&key).copied().unwrap_or(0);
                if now - last < schedule_secs {
                    continue;
                }
                out.push(DueRule {
                    tenant_id: tenant_id.clone(),
                    rule_id: compiled.rule_id.clone(),
                    name,
                    action,
                    plan,
                });
            }
        }
        out
    }

    async fn fire(&self, fire: ScheduledFire) {
        let mut detail = serde_json::json!({
            "rule_id": fire.rule_id,
            "plane": "scheduled",
            "observed": fire.observed,
        });
        if let (Some(gk), Some(obj)) = (fire.group_key.as_ref(), detail.as_object_mut()) {
            obj.insert(
                "group_key".to_string(),
                serde_json::Value::String(gk.clone()),
            );
            // F-25 — when the rule groups by an identity-schema dimension
            // (`dim_customer_id`, `dim_*`), the breaching `group_key` IS
            // that dimension's value. Stamp it under the dimension key so
            // the per-customer Alerts filter
            // (`(detail::jsonb)->>'dim_customer_id'`) matches scheduled
            // fires too — without it B2B2B per-customer alerting only
            // surfaced the surge as an opaque `group_key`. Only `dim_*`
            // group_bys are projected; other group_bys (agent_id,
            // event_type) keep the existing `group_key`-only payload.
            if let Some(field) = fire.group_by.as_ref() {
                if field.starts_with("dim_") && !obj.contains_key(field) {
                    obj.insert(field.clone(), serde_json::Value::String(gk.clone()));
                }
            }
        }
        let ctx = FireContext {
            tenant_id: fire.tenant_id.clone(),
            agent_id: None,
            // The windowed metric value backs the alert's occurrence
            // count (rounded for the count-like metrics; ratio/percentile
            // rules surface the value in `detail.observed`).
            occurrence_count: fire.observed.round().max(1.0) as i64,
            tool: None,
            rule_name: if fire.name.is_empty() {
                None
            } else {
                Some(fire.name.clone())
            },
            // R50 — scheduled rules fire on aggregated metric crossings
            // (no single source device); `device_id` is intrinsically
            // unknown at this layer, so the column stays NULL.
            device_id: None,
            // Scope the firing to the rule's workspace/project so a
            // project-scoped rule's alert surfaces on the project page.
            workspace_id: fire
                .workspace_id
                .as_deref()
                .and_then(|s| uuid::Uuid::parse_str(s).ok()),
            project_id: fire
                .project_id
                .as_deref()
                .and_then(|s| uuid::Uuid::parse_str(s).ok()),
            detail,
        };
        if let Err(e) = self.sink.fire(&fire.rule_id, &fire.action, &ctx).await {
            tracing::warn!(
                error = %e,
                rule_id = %fire.rule_id,
                "scheduled alert sink failed to record tenant-rule alert"
            );
        }
    }
}

/// One scheduled rule materialized for a tick.
struct DueRule {
    tenant_id: String,
    rule_id: String,
    /// Operator-set rule name — carried through to `ScheduledFire`
    /// so `{{rule_name}}` resolves in the action templates.
    name: String,
    action: agentum_core::models::alert_rule::Action,
    plan: ClickHousePlan,
}

/// Resolve the rule's effective evaluation cadence. The compiled
/// [`ClickHousePlan`] now carries the rule's operator-set
/// `schedule_secs` (migration-103 column, propagated at compile).
/// When set it is the cadence verbatim; when `None` we fall back to
/// the plan's window (a rule with no explicit cadence is evaluated
/// about once per window). Either way the result is clamped to the
/// migration-103 30..=86400 bound.
fn schedule_secs_for(plan: &ClickHousePlan) -> i64 {
    // Integration tests pin the effective interval via
    // `AGENTUM_R25_SCHED_INTERVAL_SECS` so the runner re-evaluates
    // within the test's poll budget (production has no such env set).
    if let Some(secs) = std::env::var("AGENTUM_R25_SCHED_INTERVAL_SECS")
        .ok()
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|s| *s > 0)
    {
        return secs;
    }
    // Operator-set cadence wins; absent ⇒ once per window. The
    // streaming-window cap means a scheduled rule's window is the
    // dominant cadence when no explicit `schedule_secs` is given.
    plan.schedule_secs
        .unwrap_or(plan.window_secs)
        .clamp(30, 86_400)
}

/// Stable advisory-lock key for a rule. Deterministic across replicas
/// and process restarts (the same `rule_id` always maps to the same
/// 64-bit key) so `pg_try_advisory_lock` truly singletons the rule.
fn advisory_key(rule_id: &str) -> i64 {
    // FNV-1a 64-bit over the rule_id, reinterpreted as i64 (Postgres
    // advisory-lock keys are signed bigint). Deterministic, no RNG.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in rule_id.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash as i64
}

/// Detect a Postgres-backed pool (vs SQLite/in-mem). Same posture as
/// `rule_registry::is_pg_pool`.
async fn is_pg_pool(pool: &sqlx::AnyPool) -> bool {
    sqlx::query("SELECT version()")
        .fetch_optional(pool)
        .await
        .map(|opt| {
            opt.and_then(|row| {
                use sqlx::Row;
                row.try_get::<String, _>(0).ok()
            })
            .map(|v| v.to_lowercase().contains("postgresql"))
            .unwrap_or(false)
        })
        .unwrap_or(false)
}

/// Single-column scalar result wrapper. The `clickhouse` crate
/// deserializes a query result via `RowBinary` into a type that derives
/// `clickhouse::Row`; a bare `f64` does not, so the proven pattern (same
/// as `behavioral.rs`) is a one-field `#[derive(Row)]` struct whose
/// field name matches the `SELECT ... AS value` alias.
#[derive(clickhouse::Row, serde::Deserialize)]
struct ScalarRow {
    value: f64,
}

/// Evaluate one scheduled rule's [`ClickHousePlan`] over its sliding
/// window ending now. Returns `Some(ScheduledFire)` iff the windowed
/// metric crosses the threshold (for a `group_by` rule, the
/// highest-breaching group). Pure w.r.t. the runner — split out for
/// unit-testable SQL shaping.
async fn evaluate_rule(
    ch: &clickhouse::Client,
    d: &DueRule,
) -> Result<Option<ScheduledFire>, agentum_core::AgentumError> {
    let sql = build_query(&d.tenant_id, &d.plan)?;

    if let Some(_g) = d.plan.group_by.as_ref() {
        #[derive(clickhouse::Row, serde::Deserialize)]
        struct GroupRow {
            grp: String,
            value: f64,
        }
        let rows: Vec<GroupRow> = ch
            .query(&sql)
            .fetch_all()
            .await
            .map_err(|e| agentum_core::AgentumError::AuditQuery(e.to_string()))?;
        // The highest-value group that breaches the threshold fires.
        let breach = rows
            .into_iter()
            .filter(|r| r.value >= d.plan.threshold)
            .max_by(|a, b| {
                a.value
                    .partial_cmp(&b.value)
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
        Ok(breach.map(|r| ScheduledFire {
            tenant_id: d.tenant_id.clone(),
            rule_id: d.rule_id.clone(),
            name: d.name.clone(),
            action: d.action.clone(),
            observed: r.value,
            group_key: Some(r.grp),
            group_by: d.plan.group_by.clone(),
            workspace_id: d.plan.workspace_id.clone(),
            project_id: d.plan.project_id.clone(),
        }))
    } else {
        let value = ch
            .query(&sql)
            .fetch_one::<ScalarRow>()
            .await
            .map_err(|e| agentum_core::AgentumError::AuditQuery(e.to_string()))?
            .value;
        if value >= d.plan.threshold {
            Ok(Some(ScheduledFire {
                tenant_id: d.tenant_id.clone(),
                rule_id: d.rule_id.clone(),
                name: d.name.clone(),
                action: d.action.clone(),
                observed: value,
                group_key: None,
                group_by: None,
                workspace_id: d.plan.workspace_id.clone(),
                project_id: d.plan.project_id.clone(),
            }))
        } else {
            Ok(None)
        }
    }
}

/// R38: SQL snippet pair `(FROM-clause, ts-projection)` per data plane.
///
/// The `FROM` is wrapped in parentheses with column renames so the rest
/// of the query (`WHERE ts >= ...`, `tenant_id = '...'`, `predicate_sql`)
/// continues to refer to `ts` and `event_type` uniformly. For `Endpoint`
/// the alias `occurred_at AS ts, kind AS event_type` is applied; for
/// `Cloud` the table is used directly; for `Any` we emit a `UNION ALL`
/// subquery that normalises both sides to the cloud-style column set.
///
/// The union side that doesn't carry a column projects an empty string
/// (`''`) so a predicate on, e.g., `tool` evaluates to false on the
/// endpoint side — never a runtime error, and consistent with the
/// "predicate-as-data-filter" semantics ClickHouse already gives us.
///
/// The literal `data_plane` discriminator (`'cloud'` / `'endpoint'`) is
/// projected by the union path but is unused today — kept so a future
/// rule can `WHERE data_plane = 'cloud'` if it cares.
/// U2 fix round 2 — operator "Test a command" dry runs (`policy_simulated`,
/// and legacy simulate-shell `state_transition` rows matched by `tool`) are
/// never alert-rule input: they enforced nothing, so they must not count as
/// events or denies. Same predicate the audit store uses for its own
/// aggregates (single source in `agentum-audit`).
use agentum_audit::store::{CH_NOT_SIMULATION, POLICY_SIMULATED_EVENT_TYPE};

fn from_clause_for_plane(plane: DataPlane) -> String {
    match plane {
        // Cloud rows: the simulation filter is ANDed into the WHERE by the
        // callers (`cloud_simulation_filter`).
        DataPlane::Cloud => "audit_events".to_string(),
        DataPlane::Endpoint => {
            // `project_id` is projected (CAST to non-nullable String) so the
            // scheduled-rule builder can add a `project_id = '<uuid>'` scope
            // filter for project-scoped endpoint rules. NULL-scoped rows
            // become '' and simply never match a populated filter.
            "(SELECT \
              tenant_id, \
              kind AS event_type, \
              severity, \
              agent_id, \
              device_id, \
              CAST(ifNull(toString(project_id), '') AS String) AS project_id, \
              occurred_at AS ts, \
              event_id, \
              payload AS detail \
            FROM endpoint_audit_events)"
                .to_string()
        }
        DataPlane::Any => {
            format!(
                "(\
            SELECT \
              tenant_id, event_type, severity, agent_id, \
              CAST('' AS String) AS device_id, \
              ts, event_id, detail, \
              CAST(outcome AS String) AS outcome, \
              CAST(tool AS String) AS tool, \
              CAST(user_id AS String) AS user_id, \
              CAST(resource AS String) AS resource, \
              toFloat64(ifNull(risk_score, 0.)) AS risk_score, \
              'cloud' AS data_plane \
            FROM audit_events \
            WHERE {CH_NOT_SIMULATION} \
            UNION ALL \
            SELECT \
              tenant_id, \
              kind AS event_type, \
              severity, \
              agent_id, \
              device_id, \
              occurred_at AS ts, \
              event_id, \
              payload AS detail, \
              CAST('' AS String) AS outcome, \
              CAST('' AS String) AS tool, \
              CAST('' AS String) AS user_id, \
              CAST('' AS String) AS resource, \
              toFloat64(0.) AS risk_score, \
              'endpoint' AS data_plane \
            FROM endpoint_audit_events)"
            )
        }
    }
}

/// U2 fix round 2 — the dry-run exclusion for a raw read, when the plane's
/// FROM is the bare cloud table (`Any` filters inside its cloud branch;
/// endpoint rows never carry simulations).
fn cloud_simulation_filter(plane: DataPlane) -> Option<&'static str> {
    matches!(plane, DataPlane::Cloud).then_some(CH_NOT_SIMULATION)
}

/// Raw metric expression for a plan. Every variant is a
/// non-nullable Float64 (an empty window ⇒ 0.0, never NULL/NaN) so the
/// `ScalarRow` RowBinary decode never fails. `distinct_field` /
/// `quantile` were whitelisted/clamped at compile.
fn raw_metric_expr(plan: &ClickHousePlan) -> String {
    match plan.agg {
        AggKind::Count => "toFloat64(count())".to_string(),
        AggKind::AvgRisk => "ifNull(toFloat64(avg(risk_score)), 0.)".to_string(),
        // F-14: reads stored audit rows (post-canonicalization) → deny is the
        // single canonical `blocked`.
        AggKind::DenyRate => "if(count() = 0, 0., \
             toFloat64(countIf(outcome = 'blocked')) / toFloat64(count()))"
            .to_string(),
        AggKind::DistinctCount => {
            format!("toFloat64(uniqExact({}))", plan.distinct_field)
        }
        AggKind::PRisk => {
            format!(
                "ifNull(toFloat64(quantile({})(risk_score)), 0.)",
                plan.quantile
            )
        }
    }
}

/// Build the injection-safe ClickHouse query for a plan over the window
/// `[now - window_secs, now]`, anchored on `tenant_id`. **Same posture
/// as `count_governance_events`**: `tenant_id` validated via
/// `ch_string_safe`, time bound is a numeric `toDateTime(<epoch>)`, and
/// the predicate fragment was lowered + validated at compile.
fn build_query(
    tenant_id: &str,
    plan: &ClickHousePlan,
) -> Result<String, agentum_core::AgentumError> {
    if tenant_id.contains('\'') || tenant_id.contains('\\') {
        return Err(agentum_core::AgentumError::AuditQuery(format!(
            "invalid tenant_id format: {tenant_id}"
        )));
    }
    let since = Utc::now().timestamp() - plan.window_secs;

    // Prefer the audit_hourly_mv AggregatingMergeTree for the simplest
    // count/avg/deny-rate shapes. The MV's *Merge functions
    // reconstruct the exact aggregate from partial states.
    //
    // R38: the MV is cloud-only; `compile_clickhouse_plan` already
    // forces `prefer_hourly_mv=false` for endpoint / any rules, so we
    // never reach this branch for them. The MV branch therefore reads
    // `audit_hourly_mv` unconditionally.
    if plan.prefer_hourly_mv {
        // Every expression is cast to a non-nullable Float64 so the
        // `ScalarRow` RowBinary decode (an `f64`) always succeeds — an
        // empty window yields 0.0, never NULL/NaN.
        let metric_expr = match plan.agg {
            AggKind::Count => "toFloat64(countMerge(events))".to_string(),
            AggKind::AvgRisk => "ifNull(toFloat64(avgMerge(avg_risk)), 0.)".to_string(),
            AggKind::DenyRate => "if(countMerge(events) = 0, 0., \
                 toFloat64(countIfMerge(denies)) / toFloat64(countMerge(events)))"
                .to_string(),
            // Unreachable: prefer_hourly_mv is only set for the three
            // above (compiler invariant); fall back defensively.
            _ => "toFloat64(countMerge(events))".to_string(),
        };
        // `audit_hourly_mv.hour` is the hour bucket; the window lower
        // bound is rounded to the hour the MV groups by.
        let mut conds = vec![
            format!("tenant_id = '{tenant_id}'"),
            format!("hour >= toStartOfHour(toDateTime({since}))"),
            // U2 fix round 2 — the dry-run bucket never feeds a rule. The
            // current fill view no longer aggregates simulations at all;
            // this also drops any `policy_simulated` bucket written by the
            // legacy view before the switch.
            format!("event_type != '{POLICY_SIMULATED_EVENT_TYPE}'"),
        ];
        if !plan.predicate_sql.is_empty() && plan.predicate_sql != "1" && plan.predicate_sql != "0"
        {
            conds.push(plan.predicate_sql.clone());
        }
        let where_clause = conds.join(" AND ");
        return Ok(format!(
            "SELECT {metric_expr} AS value FROM audit_hourly_mv \
             WHERE {where_clause} \
             SETTINGS max_execution_time = 5"
        ));
    }

    // R38: raw path — switch the `FROM` and the timestamp column source
    // by the rule's data plane. The endpoint table aliases
    // `occurred_at AS ts` and `kind AS event_type` so the rest of the
    // query (the predicate the compiler emitted on the cloud-style
    // column names) keeps working unchanged.
    let from_clause = from_clause_for_plane(plan.data_plane);
    let metric_expr = raw_metric_expr(plan);

    let mut conds = vec![
        format!("tenant_id = '{tenant_id}'"),
        format!("ts >= toDateTime({since})"),
    ];
    if let Some(f) = cloud_simulation_filter(plan.data_plane) {
        conds.push(f.to_string());
    }
    if !plan.predicate_sql.is_empty() && plan.predicate_sql != "1" && plan.predicate_sql != "0" {
        conds.push(plan.predicate_sql.clone());
    }
    // Project scope filter — endpoint plane only. `endpoint_audit_events`
    // carries `project_id`; the cloud `audit_events` path here does not
    // project it, so a project-scoped cloud rule would over-fire on the
    // whole tenant either way (and cloud rules are not project-scoped in
    // this product). `plan.project_id` was UUID-validated at compile, but
    // re-guard defensively against quote/backslash injection.
    if plan.data_plane == DataPlane::Endpoint {
        if let Some(pid) = plan.project_id.as_ref() {
            if !pid.is_empty() && !pid.contains('\'') && !pid.contains('\\') {
                conds.push(format!("project_id = '{pid}'"));
            }
        }
    }
    let where_clause = conds.join(" AND ");

    if let Some(grp) = plan.group_by.as_ref() {
        Ok(format!(
            "SELECT toString({grp}) AS grp, {metric_expr} AS value \
             FROM {from_clause} WHERE {where_clause} \
             GROUP BY grp \
             SETTINGS max_execution_time = 5"
        ))
    } else {
        Ok(format!(
            "SELECT {metric_expr} AS value FROM {from_clause} \
             WHERE {where_clause} \
             SETTINGS max_execution_time = 5"
        ))
    }
}

/// Backtest a compiled plan over an explicit historical `[from, to]`
/// window (RFC3339 epoch seconds). Returns the windowed metric value
/// (no `group_by` path — the backtest endpoint reports a single
/// would-fire count over the range). Reuses the exact same injection-
/// safe shaping as [`build_query`].
pub async fn backtest_value(
    ch: &clickhouse::Client,
    tenant_id: &str,
    plan: &ClickHousePlan,
    from_epoch: i64,
    to_epoch: i64,
) -> Result<f64, agentum_core::AgentumError> {
    if tenant_id.contains('\'') || tenant_id.contains('\\') {
        return Err(agentum_core::AgentumError::AuditQuery(format!(
            "invalid tenant_id format: {tenant_id}"
        )));
    }
    let metric_expr = raw_metric_expr(plan);
    let from_clause = from_clause_for_plane(plan.data_plane);
    let mut conds = vec![
        format!("tenant_id = '{tenant_id}'"),
        format!("ts >= toDateTime({from_epoch})"),
        format!("ts <= toDateTime({to_epoch})"),
    ];
    if let Some(f) = cloud_simulation_filter(plan.data_plane) {
        conds.push(f.to_string());
    }
    if !plan.predicate_sql.is_empty() && plan.predicate_sql != "1" && plan.predicate_sql != "0" {
        conds.push(plan.predicate_sql.clone());
    }
    let where_clause = conds.join(" AND ");
    let sql = format!(
        "SELECT {metric_expr} AS value FROM {from_clause} \
         WHERE {where_clause} \
         SETTINGS max_execution_time = 5"
    );
    Ok(ch
        .query(&sql)
        .fetch_one::<ScalarRow>()
        .await
        .map_err(|e| agentum_core::AgentumError::AuditQuery(e.to_string()))?
        .value)
}

/// Hourly sparkline (event counts per hour) over `[from, to]` from the
/// `audit_hourly_mv` AggregatingMergeTree. Injection-safe:
/// `tenant_id` validated, time bounds numeric.
pub async fn backtest_sparkline(
    ch: &clickhouse::Client,
    tenant_id: &str,
    from_epoch: i64,
    to_epoch: i64,
) -> Result<Vec<(String, u64)>, agentum_core::AgentumError> {
    if tenant_id.contains('\'') || tenant_id.contains('\\') {
        return Err(agentum_core::AgentumError::AuditQuery(format!(
            "invalid tenant_id format: {tenant_id}"
        )));
    }
    #[derive(clickhouse::Row, serde::Deserialize)]
    struct SparkRow {
        bucket: String,
        events: u64,
    }
    // The projected string alias must NOT reuse the column name `hour`
    // — an alias named identically to the `DateTime` column makes the
    // `WHERE hour >= toStartOfHour(...)` comparison ambiguous (ClickHouse
    // NO_COMMON_TYPE String vs DateTime). Group/order by the raw column,
    // project a distinctly-named string.
    let sql = format!(
        "SELECT toString(hour) AS bucket, countMerge(events) AS events \
         FROM audit_hourly_mv \
         WHERE tenant_id = '{tenant_id}' \
           AND hour >= toStartOfHour(toDateTime({from_epoch})) \
           AND hour <= toStartOfHour(toDateTime({to_epoch})) \
         GROUP BY hour ORDER BY hour ASC \
         SETTINGS max_execution_time = 5"
    );
    let rows: Vec<SparkRow> = ch
        .query(&sql)
        .fetch_all()
        .await
        .map_err(|e| agentum_core::AgentumError::AuditQuery(e.to_string()))?;
    Ok(rows.into_iter().map(|r| (r.bucket, r.events)).collect())
}

/// One reconstructed `audit_events` row backing an alert rule's firing
/// window. Every field is projected `COALESCE(...,'')` (or a numeric
/// `toUnixTimestamp`) so the `RowBinary` decode tolerates NULL/absent
/// columns exactly like the `behavioral.rs` decode pattern — an empty
/// string is rendered, never a decode failure.
#[derive(Debug, clickhouse::Row, serde::Deserialize, serde::Serialize)]
pub struct EvidenceRow {
    pub event_id: String,
    /// `toUnixTimestamp(ts)` — seconds since epoch (the API layer
    /// renders it back to RFC3339 so this crate never names `chrono`
    /// formatting concerns).
    pub ts: u32,
    pub event_type: String,
    pub agent_id: String,
    pub tool: String,
    pub outcome: String,
    pub resource: String,
    /// `detail` is a JSON string column; returned verbatim. The API
    /// layer parses it to a JSON value when valid, else echoes the
    /// string (mirrors the `routes/audit.rs` detail handling).
    pub detail: String,
}

/// Reconstruct the `audit_events` rows that match a compiled rule's
/// predicate within an explicit `[from_unix, to_unix]` firing window.
/// **Approximate** evidence — the streaming/scheduled engine's
/// `occurrence_count` remains authoritative; this is a best-effort
/// "what events were in this window" sample for the dashboard.
///
/// Injection-safe with the **same posture** as [`build_query`] /
/// [`backtest_value`]: `tenant_id` is rejected if it contains a quote
/// or backslash, the time bounds are numeric `toDateTime(<epoch>)`, and
/// `predicate_sql` is the compiler's already-lowered, already-validated
/// predicate tail (do **not** re-escape it). The predicate clause is
/// appended only when non-empty so an empty predicate never produces a
/// dangling `AND ()`. `limit` is clamped to `1..=500`.
pub async fn reconstruct_rule_evidence(
    ch: &clickhouse::Client,
    tenant_id: &str,
    from_unix: i64,
    to_unix: i64,
    predicate_sql: &str,
    limit: u32,
    data_plane: DataPlane,
) -> Result<Vec<EvidenceRow>, agentum_core::AgentumError> {
    let sql = evidence_query_sql(
        tenant_id,
        from_unix,
        to_unix,
        predicate_sql,
        limit,
        data_plane,
    )?;
    ch.query(&sql)
        .fetch_all::<EvidenceRow>()
        .await
        .map_err(|e| agentum_core::AgentumError::AuditQuery(e.to_string()))
}

/// Pure SQL builder for [`reconstruct_rule_evidence`] — split out so the
/// generated query shape (in particular, which `UNION ALL` leg the
/// dry-run exclusion lands in for `DataPlane::Any`) can be unit-tested
/// without a live ClickHouse.
fn evidence_query_sql(
    tenant_id: &str,
    from_unix: i64,
    to_unix: i64,
    predicate_sql: &str,
    limit: u32,
    data_plane: DataPlane,
) -> Result<String, agentum_core::AgentumError> {
    if tenant_id.contains('\'') || tenant_id.contains('\\') {
        return Err(agentum_core::AgentumError::AuditQuery(format!(
            "invalid tenant_id format: {tenant_id}"
        )));
    }
    let limit = limit.clamp(1, 500);

    let mut conds = vec![
        format!("tenant_id = '{tenant_id}'"),
        format!("ts >= toDateTime({from_unix})"),
        format!("ts <= toDateTime({to_unix})"),
    ];
    // Append the predicate only when it is a real fragment — the
    // compiler emits `"1"` / `"0"` / `""` for the trivial cases, none
    // of which should add a `(<frag>)` clause.
    if !predicate_sql.is_empty() && predicate_sql != "1" && predicate_sql != "0" {
        conds.push(format!("({predicate_sql})"));
    }
    // U2 fix round 2 — dry runs are never firing evidence. This covers
    // the single-plane `Cloud` case; `Any` ANDs the filter into its
    // cloud-only subquery below instead (`cloud_simulation_filter`
    // returns `None` for `Any` itself because its two UNION legs need
    // different clauses — the endpoint table has no `event_type`/`tool`
    // columns to filter on).
    if let Some(f) = cloud_simulation_filter(data_plane) {
        conds.push(f.to_string());
    }
    let where_clause = conds.join(" AND ");
    // Any-plane only: the cloud leg's own WHERE, with the dry-run
    // exclusion ANDed in. Never applied to the endpoint leg — raw
    // `endpoint_audit_events` carries no `event_type`/`tool` columns,
    // and endpoint rows are never simulations regardless.
    let any_cloud_where = format!("{where_clause} AND {CH_NOT_SIMULATION}");

    // R38: switch the projection by data plane so endpoint evidence
    // doesn't reference columns that don't exist (`tool`, `outcome`,
    // `resource`). The endpoint table has no per-event `outcome` /
    // `tool` / `resource` — those rendered as `''` keep `EvidenceRow`
    // decode-compatible without requiring a schema migration. The
    // endpoint `payload` JSON is projected into `detail` so the
    // dashboard can render the same way it does for cloud rows.
    //
    // `COALESCE(...,'')` keeps the decode tolerant of NULLs in the
    // cloud projection (same posture as `behavioral.rs` /
    // `store.rs`'s event projection).
    let sql = match data_plane {
        DataPlane::Cloud => format!(
            "SELECT COALESCE(event_id,'') AS event_id, \
                    toUnixTimestamp(ts) AS ts, \
                    COALESCE(event_type,'') AS event_type, \
                    COALESCE(agent_id,'') AS agent_id, \
                    COALESCE(tool,'') AS tool, \
                    COALESCE(outcome,'') AS outcome, \
                    COALESCE(resource,'') AS resource, \
                    COALESCE(detail,'') AS detail \
             FROM audit_events \
             WHERE {where_clause} \
             ORDER BY ts DESC \
             LIMIT {limit} \
             SETTINGS max_execution_time = 5"
        ),
        DataPlane::Endpoint => format!(
            "SELECT COALESCE(event_id,'') AS event_id, \
                    toUnixTimestamp(occurred_at) AS ts, \
                    COALESCE(kind,'') AS event_type, \
                    COALESCE(agent_id,'') AS agent_id, \
                    CAST('' AS String) AS tool, \
                    CAST('' AS String) AS outcome, \
                    CAST('' AS String) AS resource, \
                    COALESCE(payload,'') AS detail \
             FROM endpoint_audit_events \
             WHERE {where_clause} \
             ORDER BY ts DESC \
             LIMIT {limit} \
             SETTINGS max_execution_time = 5"
        ),
        // For Any rules, return cloud + endpoint evidence in time order.
        // Both sides project the same column shape so the union decode
        // into `EvidenceRow` is well-formed.
        DataPlane::Any => format!(
            "SELECT event_id, ts, event_type, agent_id, tool, outcome, resource, detail FROM (\
                SELECT COALESCE(event_id,'') AS event_id, \
                       toUnixTimestamp(ts) AS ts, \
                       COALESCE(event_type,'') AS event_type, \
                       COALESCE(agent_id,'') AS agent_id, \
                       COALESCE(tool,'') AS tool, \
                       COALESCE(outcome,'') AS outcome, \
                       COALESCE(resource,'') AS resource, \
                       COALESCE(detail,'') AS detail \
                FROM audit_events \
                WHERE {any_cloud_where} \
                UNION ALL \
                SELECT COALESCE(event_id,'') AS event_id, \
                       toUnixTimestamp(occurred_at) AS ts, \
                       COALESCE(kind,'') AS event_type, \
                       COALESCE(agent_id,'') AS agent_id, \
                       CAST('' AS String) AS tool, \
                       CAST('' AS String) AS outcome, \
                       CAST('' AS String) AS resource, \
                       COALESCE(payload,'') AS detail \
                FROM endpoint_audit_events \
                WHERE {where_clause}\
            ) \
            ORDER BY ts DESC \
            LIMIT {limit} \
            SETTINGS max_execution_time = 5"
        ),
    };

    Ok(sql)
}

/// 2026-06-03 alert-firing-and-audit-hierarchy plan Task 3.1 — distinct
/// scope counters across the rule's predicate window. Returned by the
/// firing-detail header endpoint to fill the four-counter stripe
/// (projects / fleets / endpoints / agents).
///
/// `fleets` is reported as `0` for now: neither `audit_events` nor
/// `endpoint_audit_events` carries a `fleet_id` column today (fleet
/// membership lives in Postgres `devices.fleet_id` / `fleets`). The
/// frontend renders the counter as "available when non-zero", so an
/// honest zero is preferable to a Postgres join on the hot read path.
#[derive(Debug, Default, Clone, Copy)]
pub struct ScopeCounts {
    pub projects: u64,
    pub fleets: u64,
    pub endpoints: u64,
    pub agents: u64,
}

/// 2026-06-03 alert-firing-and-audit-hierarchy plan Task 3.1 — one
/// 1-minute bucket of the firing's sparkline. `ts` is the unix
/// timestamp of `toStartOfMinute(ts)` so the API layer can render
/// to RFC3339.
#[derive(Debug, Clone, serde::Serialize, clickhouse::Row, serde::Deserialize)]
pub struct MinuteBucket {
    pub ts: u32,
    pub count: u64,
}

/// 2026-06-03 alert-firing-and-audit-hierarchy plan Task 3.1 — distinct
/// scope counters (`project_id`, `device_id` for endpoint plane, `agent_id`)
/// over the rule's predicate window. Mirrors [`reconstruct_rule_evidence`]'s
/// injection posture: rejects `tenant_id` containing a quote or backslash,
/// uses numeric `toDateTime(<epoch>)` bounds, and treats `predicate_sql`
/// as the compiler's already-validated tail.
///
/// The cloud `audit_events` table has no `device_id`; `endpoints` is
/// reported as `0` for that plane. `fleets` is always `0` (see
/// [`ScopeCounts`]).
pub async fn scope_counts_for_rule_window(
    ch: &clickhouse::Client,
    tenant_id: &str,
    from_unix: i64,
    to_unix: i64,
    predicate_sql: &str,
    data_plane: DataPlane,
) -> Result<ScopeCounts, agentum_core::AgentumError> {
    if tenant_id.contains('\'') || tenant_id.contains('\\') {
        return Err(agentum_core::AgentumError::AuditQuery(format!(
            "invalid tenant_id format: {tenant_id}"
        )));
    }
    let mut conds = vec![
        format!("tenant_id = '{tenant_id}'"),
        format!("ts >= toDateTime({from_unix})"),
        format!("ts <= toDateTime({to_unix})"),
    ];
    if !predicate_sql.is_empty() && predicate_sql != "1" && predicate_sql != "0" {
        conds.push(format!("({predicate_sql})"));
    }
    let where_clause = conds.join(" AND ");

    // The endpoint table has no `tool` / `outcome` / `resource` and uses
    // `occurred_at` instead of `ts`; mirror `reconstruct_rule_evidence`'s
    // shape — the `ts >= ...` clause inside `where_clause` is shared
    // (same posture as the existing helper).
    //
    // `device_id` exists only on the endpoint table; the cloud table has
    // no device concept, so we project literal `''` there to keep the
    // count honest (distinct of one empty string ⇒ either 0 or 1).
    let sql = match data_plane {
        DataPlane::Cloud => format!(
            "SELECT \
                count(DISTINCT toString(project_id)) AS projects, \
                0 AS endpoints, \
                count(DISTINCT toString(agent_id)) AS agents \
             FROM audit_events WHERE {where_clause} \
             SETTINGS max_execution_time = 5"
        ),
        DataPlane::Endpoint => {
            // For the endpoint plane the shared `where_clause` references
            // `ts`, but `endpoint_audit_events` has `occurred_at`. Rewrite
            // the time predicate inline. The predicate-tail (compiled by
            // `rule_compiler`) already speaks the endpoint vocabulary.
            let ep_where = where_clause
                .replace("ts >= toDateTime(", "occurred_at >= toDateTime(")
                .replace("ts <= toDateTime(", "occurred_at <= toDateTime(");
            format!(
                "SELECT \
                    count(DISTINCT toString(project_id)) AS projects, \
                    count(DISTINCT toString(device_id)) AS endpoints, \
                    count(DISTINCT toString(agent_id)) AS agents \
                 FROM endpoint_audit_events WHERE {ep_where} \
                 SETTINGS max_execution_time = 5"
            )
        }
        DataPlane::Any => {
            // Union the two planes and re-aggregate. Cloud has no
            // device_id; endpoint uses occurred_at. Project a per-row
            // (project_id, device_id, agent_id) tuple and count distincts
            // outside the union.
            let ep_where = where_clause
                .replace("ts >= toDateTime(", "occurred_at >= toDateTime(")
                .replace("ts <= toDateTime(", "occurred_at <= toDateTime(");
            format!(
                "SELECT \
                    count(DISTINCT project_id_s) AS projects, \
                    count(DISTINCT device_id_s) AS endpoints, \
                    count(DISTINCT agent_id_s) AS agents \
                 FROM ( \
                    SELECT toString(project_id) AS project_id_s, \
                           '' AS device_id_s, \
                           toString(agent_id) AS agent_id_s \
                      FROM audit_events WHERE {where_clause} \
                    UNION ALL \
                    SELECT toString(project_id) AS project_id_s, \
                           toString(device_id) AS device_id_s, \
                           toString(agent_id) AS agent_id_s \
                      FROM endpoint_audit_events WHERE {ep_where} \
                 ) \
                 SETTINGS max_execution_time = 5"
            )
        }
    };

    #[derive(clickhouse::Row, serde::Deserialize)]
    struct CountsRow {
        projects: u64,
        endpoints: u64,
        agents: u64,
    }
    let row: CountsRow = ch
        .query(&sql)
        .fetch_one()
        .await
        .map_err(|e| agentum_core::AgentumError::AuditQuery(e.to_string()))?;
    Ok(ScopeCounts {
        projects: row.projects,
        // No fleet_id column on either ClickHouse table today. Reported
        // honestly as 0; the firing-detail header treats fleets as
        // optional context the dashboard can render when non-zero.
        fleets: 0,
        endpoints: row.endpoints,
        agents: row.agents,
    })
}

/// 2026-06-03 alert-firing-and-audit-hierarchy plan Task 3.1 — minute
/// buckets for the firing-detail sparkline (≤60 buckets, ascending).
/// Same injection posture as [`scope_counts_for_rule_window`].
pub async fn events_per_minute_for_rule_window(
    ch: &clickhouse::Client,
    tenant_id: &str,
    from_unix: i64,
    to_unix: i64,
    predicate_sql: &str,
    data_plane: DataPlane,
) -> Result<Vec<MinuteBucket>, agentum_core::AgentumError> {
    if tenant_id.contains('\'') || tenant_id.contains('\\') {
        return Err(agentum_core::AgentumError::AuditQuery(format!(
            "invalid tenant_id format: {tenant_id}"
        )));
    }
    let mut conds = vec![
        format!("tenant_id = '{tenant_id}'"),
        format!("ts >= toDateTime({from_unix})"),
        format!("ts <= toDateTime({to_unix})"),
    ];
    if !predicate_sql.is_empty() && predicate_sql != "1" && predicate_sql != "0" {
        conds.push(format!("({predicate_sql})"));
    }
    let where_clause = conds.join(" AND ");

    let sql = match data_plane {
        DataPlane::Cloud => format!(
            "SELECT toUnixTimestamp(toStartOfMinute(ts)) AS ts, count() AS count \
             FROM audit_events WHERE {where_clause} \
             GROUP BY ts ORDER BY ts ASC LIMIT 60 \
             SETTINGS max_execution_time = 5"
        ),
        DataPlane::Endpoint => {
            let ep_where = where_clause
                .replace("ts >= toDateTime(", "occurred_at >= toDateTime(")
                .replace("ts <= toDateTime(", "occurred_at <= toDateTime(");
            format!(
                "SELECT toUnixTimestamp(toStartOfMinute(occurred_at)) AS ts, count() AS count \
                 FROM endpoint_audit_events WHERE {ep_where} \
                 GROUP BY ts ORDER BY ts ASC LIMIT 60 \
                 SETTINGS max_execution_time = 5"
            )
        }
        DataPlane::Any => {
            let ep_where = where_clause
                .replace("ts >= toDateTime(", "occurred_at >= toDateTime(")
                .replace("ts <= toDateTime(", "occurred_at <= toDateTime(");
            format!(
                "SELECT ts, sum(c) AS count FROM ( \
                    SELECT toUnixTimestamp(toStartOfMinute(ts)) AS ts, count() AS c \
                      FROM audit_events WHERE {where_clause} GROUP BY ts \
                    UNION ALL \
                    SELECT toUnixTimestamp(toStartOfMinute(occurred_at)) AS ts, count() AS c \
                      FROM endpoint_audit_events WHERE {ep_where} GROUP BY ts \
                 ) \
                 GROUP BY ts ORDER BY ts ASC LIMIT 60 \
                 SETTINGS max_execution_time = 5"
            )
        }
    };

    let rows: Vec<MinuteBucket> = ch
        .query(&sql)
        .fetch_all()
        .await
        .map_err(|e| agentum_core::AgentumError::AuditQuery(e.to_string()))?;
    Ok(rows)
}

/// `plane='auto'` helper re-exported for the runner / tests so callers
/// don't reach into `rule_compiler` directly.
pub fn is_scheduled(rule: &agentum_core::models::alert_rule::AlertRule) -> bool {
    matches!(resolve_plane(rule), Plane::Scheduled)
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_core::models::alert_rule::{
        Action, AlertRule, DataPlaneField, MatchOp, MatchPredicate, MetricField, PlaneField,
    };
    use serde_json::json;

    fn plan_for(rule: &AlertRule) -> ClickHousePlan {
        crate::rule_compiler::compile(rule)
            .expect("compiles")
            .clickhouse
            .expect("clickhouse plan")
    }

    fn rule(
        predicate: MatchPredicate,
        metric: agentum_core::models::alert_rule::Metric,
        group_by: Option<&str>,
    ) -> AlertRule {
        AlertRule {
            rule_id: "r-sched".into(),
            tenant_id: "00000000-0000-0000-0000-000000000001".into(),
            workspace_id: None,
            project_id: None,
            name: "sched".into(),
            enabled: true,
            match_predicate: predicate,
            window_secs: 7200,
            threshold: 10,
            action: Action {
                alert_type: "operational_alert".into(),
                severity: "warning".into(),
                title_template: "t".into(),
                dedup_key_template: "d:{{tenant_id}}".into(),
                suppress_system: false,
                sinks: vec![],
            },
            metric: MetricField(metric),
            metric_arg: None,
            group_by: group_by.map(str::to_string),
            plane: PlaneField(Plane::Scheduled),
            schedule_secs: None,
            exact: false,
            created_by: "op".into(),
            updated_at: None,
            device_id: None,
            data_plane: DataPlaneField::default(),
        }
    }

    #[test]
    fn schedule_secs_for_uses_explicit_cadence_not_window() {
        // schedule_secs=60, window_secs=7200 ⇒ schedules at 60.
        let mut r = rule(
            MatchPredicate::Leaf {
                field: "event_type".into(),
                op: MatchOp::Eq,
                value: json!("tool_call"),
            },
            agentum_core::models::alert_rule::Metric::Count,
            None,
        );
        r.window_secs = 7200;
        r.schedule_secs = Some(60);
        let plan = plan_for(&r);
        assert_eq!(plan.schedule_secs, Some(60));
        // Guard: the env override is unset in this unit test, so
        // schedule_secs_for returns the rule's own cadence (60), not
        // the 7200 s window.
        assert!(
            std::env::var("AGENTUM_R25_SCHED_INTERVAL_SECS").is_err(),
            "this unit test assumes the integration cadence env is unset"
        );
        assert_eq!(schedule_secs_for(&plan), 60);

        // Absent schedule_secs ⇒ fall back to the window.
        let mut none = r.clone();
        none.schedule_secs = None;
        let plan2 = plan_for(&none);
        assert_eq!(schedule_secs_for(&plan2), 7200);
    }

    #[test]
    fn advisory_key_is_deterministic_and_stable() {
        let a = advisory_key("rule-abc");
        let b = advisory_key("rule-abc");
        assert_eq!(a, b, "same rule_id ⇒ same key across calls/replicas");
        assert_ne!(advisory_key("rule-abc"), advisory_key("rule-xyz"));
        // A regression guard on the exact FNV-1a value so an accidental
        // hash change (which would split a rule across replicas) is loud.
        assert_eq!(advisory_key(""), 0xcbf2_9ce4_8422_2325u64 as i64);
    }

    #[test]
    fn build_query_count_event_type_uses_hourly_mv() {
        let r = rule(
            MatchPredicate::Leaf {
                field: "event_type".into(),
                op: MatchOp::Eq,
                value: json!("tool_call"),
            },
            agentum_core::models::alert_rule::Metric::Count,
            None,
        );
        let plan = plan_for(&r);
        assert!(plan.prefer_hourly_mv);
        let sql = build_query("00000000-0000-0000-0000-000000000001", &plan).unwrap();
        assert!(sql.contains("FROM audit_hourly_mv"), "got: {sql}");
        assert!(sql.contains("countMerge(events)"), "got: {sql}");
        assert!(
            sql.contains("tenant_id = '00000000-0000-0000-0000-000000000001'"),
            "got: {sql}"
        );
        assert!(
            sql.contains("SETTINGS max_execution_time = 5"),
            "got: {sql}"
        );
        assert!(
            sql.contains("event_type = 'tool_call'"),
            "predicate inlined safely: {sql}"
        );
    }

    #[test]
    fn build_query_distinct_count_uses_raw_uniqexact() {
        let mut r = rule(
            MatchPredicate::Leaf {
                field: "event_type".into(),
                op: MatchOp::Eq,
                value: json!("tool_call"),
            },
            agentum_core::models::alert_rule::Metric::DistinctCount,
            None,
        );
        r.metric_arg = Some("agent_id".into());
        let plan = plan_for(&r);
        assert!(!plan.prefer_hourly_mv);
        let sql = build_query("tid", &plan).unwrap();
        assert!(sql.contains("FROM audit_events"), "got: {sql}");
        assert!(sql.contains("uniqExact(agent_id)"), "got: {sql}");
        assert!(sql.contains("ts >= toDateTime("), "got: {sql}");
    }

    #[test]
    fn build_query_group_by_emits_grouped_select() {
        let r = rule(
            MatchPredicate::Leaf {
                field: "event_type".into(),
                op: MatchOp::Eq,
                value: json!("tool_call"),
            },
            agentum_core::models::alert_rule::Metric::Count,
            Some("agent_id"),
        );
        let plan = plan_for(&r);
        let sql = build_query("tid", &plan).unwrap();
        assert!(sql.contains("GROUP BY grp"), "got: {sql}");
        assert!(sql.contains("toString(agent_id) AS grp"), "got: {sql}");
    }

    #[test]
    fn build_query_rejects_tenant_id_breakout() {
        let r = rule(
            MatchPredicate::Leaf {
                field: "event_type".into(),
                op: MatchOp::Eq,
                value: json!("tool_call"),
            },
            agentum_core::models::alert_rule::Metric::Count,
            None,
        );
        let plan = plan_for(&r);
        let err = build_query("tid'; DROP", &plan).unwrap_err();
        assert!(matches!(err, agentum_core::AgentumError::AuditQuery(_)));
    }

    #[test]
    fn is_scheduled_reflects_plane_selection() {
        use agentum_core::models::alert_rule::Metric;
        // Scheduled-pinned ⇒ scheduled.
        assert!(is_scheduled(&rule(
            MatchPredicate::Leaf {
                field: "event_type".into(),
                op: MatchOp::Eq,
                value: json!("tool_call"),
            },
            Metric::Count,
            None,
        )));
        // Auto + streamable shape ⇒ NOT scheduled.
        let mut auto = rule(
            MatchPredicate::Leaf {
                field: "event_type".into(),
                op: MatchOp::Eq,
                value: json!("tool_call"),
            },
            Metric::Count,
            None,
        );
        auto.plane = PlaneField(Plane::Auto);
        auto.window_secs = 300;
        assert!(!is_scheduled(&auto));
    }

    // ---------- R38 ----------

    #[test]
    fn endpoint_rule_build_query_reads_endpoint_audit_events() {
        let mut r = rule(
            MatchPredicate::Leaf {
                field: "event_type".into(),
                op: MatchOp::Eq,
                value: json!("prompt_captured"),
            },
            agentum_core::models::alert_rule::Metric::Count,
            None,
        );
        r.data_plane = DataPlaneField(DataPlane::Endpoint);
        let plan = plan_for(&r);
        assert_eq!(plan.data_plane, DataPlane::Endpoint);
        // R38: endpoint rules never use the cloud-only hourly MV.
        assert!(
            !plan.prefer_hourly_mv,
            "endpoint plan must not use audit_hourly_mv"
        );
        let sql = build_query("00000000-0000-0000-0000-000000000001", &plan).unwrap();
        assert!(
            sql.contains("FROM endpoint_audit_events") || sql.contains("endpoint_audit_events"),
            "endpoint rule must FROM endpoint_audit_events; got: {sql}"
        );
        assert!(
            sql.contains("occurred_at AS ts"),
            "endpoint rule must alias occurred_at AS ts; got: {sql}"
        );
        assert!(
            sql.contains("kind AS event_type"),
            "endpoint rule must alias kind AS event_type; got: {sql}"
        );
        assert!(
            !sql.contains("FROM audit_events WHERE"),
            "endpoint rule must NOT read FROM audit_events; got: {sql}"
        );
    }

    #[test]
    fn any_rule_build_query_unions_both_tables() {
        let mut r = rule(
            MatchPredicate::Leaf {
                field: "event_type".into(),
                op: MatchOp::Eq,
                value: json!("tool_call"),
            },
            agentum_core::models::alert_rule::Metric::Count,
            None,
        );
        r.data_plane = DataPlaneField(DataPlane::Any);
        let plan = plan_for(&r);
        assert_eq!(plan.data_plane, DataPlane::Any);
        assert!(!plan.prefer_hourly_mv, "any-plane MUST NOT use MV");
        let sql = build_query("00000000-0000-0000-0000-000000000001", &plan).unwrap();
        assert!(sql.contains("UNION ALL"), "any rule must UNION ALL: {sql}");
        assert!(
            sql.contains("audit_events"),
            "any rule must reference audit_events: {sql}"
        );
        assert!(
            sql.contains("endpoint_audit_events"),
            "any rule must reference endpoint_audit_events: {sql}"
        );
        assert!(
            sql.contains("'cloud' AS data_plane") && sql.contains("'endpoint' AS data_plane"),
            "any rule must project a data_plane discriminator on each side: {sql}"
        );
    }

    #[test]
    fn cloud_rule_build_query_reads_audit_events_unchanged() {
        // Regression guard — Cloud (default) must keep its existing
        // FROM audit_events shape.
        let r = rule(
            MatchPredicate::Leaf {
                field: "event_type".into(),
                op: MatchOp::Eq,
                value: json!("policy_deny"),
            },
            agentum_core::models::alert_rule::Metric::DistinctCount,
            None,
        );
        let mut r = r;
        r.metric_arg = Some("agent_id".into());
        let plan = plan_for(&r);
        assert_eq!(plan.data_plane, DataPlane::Cloud);
        let sql = build_query("00000000-0000-0000-0000-000000000001", &plan).unwrap();
        assert!(sql.contains("FROM audit_events"), "got: {sql}");
        assert!(
            !sql.contains("endpoint_audit_events"),
            "cloud rule must not reference endpoint table: {sql}"
        );
    }

    #[test]
    fn endpoint_rule_compile_rejects_cloud_only_predicate_field() {
        // The compile path must not lower `tool` for an endpoint rule.
        // This is also rejected at AlertRule::validate, but defense-in-depth.
        let mut r = rule(
            MatchPredicate::Leaf {
                field: "tool".into(),
                op: MatchOp::Eq,
                value: json!("bash"),
            },
            agentum_core::models::alert_rule::Metric::Count,
            None,
        );
        r.data_plane = DataPlaneField(DataPlane::Endpoint);
        let err = crate::rule_compiler::compile(&r).unwrap_err();
        assert!(
            matches!(
                err,
                crate::rule_compiler::CompileError::ClickHouseLowering(_)
            ),
            "expected ClickHouseLowering, got {err:?}"
        );
    }

    // ── U2 fix round 2 — "Test a command" dry runs are never rule input ────

    fn deny_rate_rule(predicate: MatchPredicate) -> AlertRule {
        rule(
            predicate,
            agentum_core::models::alert_rule::Metric::DenyRate,
            None,
        )
    }

    #[test]
    fn mv_path_excludes_policy_simulated_bucket() {
        let plan = plan_for(&deny_rate_rule(MatchPredicate::AllOf(vec![])));
        assert!(plan.prefer_hourly_mv, "no-predicate deny rate reads the MV");
        let sql = build_query("00000000-0000-0000-0000-000000000001", &plan).unwrap();
        assert!(
            sql.contains("event_type != 'policy_simulated'"),
            "got: {sql}"
        );
    }

    #[test]
    fn raw_cloud_path_excludes_simulations() {
        let plan = plan_for(&deny_rate_rule(MatchPredicate::Not(Box::new(
            MatchPredicate::Leaf {
                field: "event_type".into(),
                op: MatchOp::Eq,
                value: json!("replay_attempt"),
            },
        ))));
        assert!(!plan.prefer_hourly_mv);
        let sql = build_query("tid", &plan).unwrap();
        assert!(
            sql.contains(agentum_audit::store::CH_NOT_SIMULATION),
            "got: {sql}"
        );
    }

    #[test]
    fn any_rule_evidence_excludes_cloud_simulations_only() {
        // `reconstruct_rule_evidence`'s Any-plane UNION must exclude dry
        // runs on its `audit_events` leg (same posture as `build_query` /
        // `backtest_value`'s Any-plane `from_clause_for_plane`), but must
        // NOT reference `CH_NOT_SIMULATION`'s columns on the
        // `endpoint_audit_events` leg — that raw table has no
        // `event_type`/`tool` columns to filter on.
        let sql = evidence_query_sql(
            "00000000-0000-0000-0000-000000000001",
            0,
            1_000_000,
            "",
            10,
            DataPlane::Any,
        )
        .unwrap();
        let legs: Vec<&str> = sql.split("UNION ALL").collect();
        assert_eq!(legs.len(), 2, "expected exactly one UNION ALL: {sql}");
        assert!(
            legs[0].contains(agentum_audit::store::CH_NOT_SIMULATION),
            "any-plane cloud leg must exclude dry runs: {sql}"
        );
        assert!(
            !legs[1].contains(agentum_audit::store::CH_NOT_SIMULATION),
            "any-plane endpoint leg must not reference cloud-only dry-run columns: {sql}"
        );
    }

    /// Live ClickHouse: a no-predicate deny-rate rule over a window that
    /// contains dry runs of both kinds (plus a legacy MV bucket written by
    /// the old unfiltered fill view) yields the same rate as without them,
    /// on the MV path and the raw path. Gated on `CLICKHOUSE_URL` /
    /// `TEST_CLICKHOUSE_URL`.
    #[tokio::test]
    async fn deny_rate_ignores_simulations_live() {
        let Some(url) = std::env::var("CLICKHOUSE_URL")
            .ok()
            .or_else(|| std::env::var("TEST_CLICKHOUSE_URL").ok())
        else {
            eprintln!("CLICKHOUSE_URL unset; skipping deny_rate_ignores_simulations_live");
            return;
        };
        let db = format!("agentum_test_{}", uuid::Uuid::new_v4().simple());
        let root = clickhouse::Client::default().with_url(&url);
        root.query(&format!("CREATE DATABASE IF NOT EXISTS {db}"))
            .execute()
            .await
            .expect("create db");
        let ch = clickhouse::Client::default()
            .with_url(&url)
            .with_database(&db);
        ch.query(
            "CREATE TABLE audit_events (ts DateTime, tenant_id String, agent_id String, \
             event_type String, tool String, outcome String, risk_score Float32) \
             ENGINE = MergeTree ORDER BY (tenant_id, ts)",
        )
        .execute()
        .await
        .expect("audit_events");
        ch.query(agentum_audit::store::AUDIT_HOURLY_MV_TABLE_DDL)
            .execute()
            .await
            .expect("mv table");
        ch.query(&agentum_audit::store::audit_hourly_mv_fill_ddl())
            .execute()
            .await
            .expect("mv fill");

        let tenant = uuid::Uuid::new_v4().to_string();
        let insert = |et: &'static str, tool: &'static str, outcome: &'static str| {
            let ch = ch.clone();
            let tenant = tenant.clone();
            async move {
                ch.query(
                    "INSERT INTO audit_events (ts, tenant_id, agent_id, event_type, tool, outcome, risk_score) \
                     VALUES (now(), ?, 'a1', ?, ?, ?, 0)",
                )
                .bind(tenant.as_str())
                .bind(et)
                .bind(tool)
                .bind(outcome)
                .execute()
                .await
                .expect("insert");
            }
        };
        // Real decisions: 1 of 4 blocked ⇒ 0.25.
        insert("decision_emitted", "bash", "blocked").await;
        for _ in 0..3 {
            insert("decision_emitted", "bash", "allowed").await;
        }
        // Dry runs, both kinds, incl. a blocked-outcome legacy row.
        insert("policy_simulated", "endpoint_simulate_shell", "simulated").await;
        insert("policy_simulated", "endpoint_simulate_shell", "blocked").await;
        insert("state_transition", "endpoint_simulate_shell", "blocked").await;
        insert("state_transition", "endpoint_simulate_shell", "blocked").await;
        // A bucket the legacy (unfiltered) fill view wrote before the switch.
        ch.query(
            "INSERT INTO audit_hourly_mv SELECT toStartOfHour(now()), ?, 'a1', 'policy_simulated', \
             countState(), avgState(toFloat32(0)), countIfState(toUInt8(1)) FROM numbers(3)",
        )
        .bind(tenant.as_str())
        .execute()
        .await
        .expect("legacy bucket");

        let eval = |plan: ClickHousePlan| {
            let ch = ch.clone();
            let tenant = tenant.clone();
            async move {
                let sql = build_query(&tenant, &plan).expect("sql");
                ch.query(&sql)
                    .fetch_one::<ScalarRow>()
                    .await
                    .expect("value")
                    .value
            }
        };
        let mv_plan = plan_for(&deny_rate_rule(MatchPredicate::AllOf(vec![])));
        assert!(mv_plan.prefer_hourly_mv);
        let raw_plan = plan_for(&deny_rate_rule(MatchPredicate::Not(Box::new(
            MatchPredicate::Leaf {
                field: "event_type".into(),
                op: MatchOp::Eq,
                value: json!("replay_attempt"),
            },
        ))));
        assert!(!raw_plan.prefer_hourly_mv);
        let mv = eval(mv_plan).await;
        let raw = eval(raw_plan).await;
        let _ = root
            .query(&format!("DROP DATABASE IF EXISTS {db}"))
            .execute()
            .await;
        assert!((mv - 0.25).abs() < 1e-9, "MV deny rate {mv}");
        assert!((raw - 0.25).abs() < 1e-9, "raw deny rate {raw}");
    }
}
