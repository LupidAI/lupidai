//! `RuleRegistry`.
//!
//! Holds an `ArcSwap<HashMap<TenantId, TenantRuleSet>>` so the streaming
//! engine's hot path reads the active rule set **lock-free** and a
//! reload never blocks evaluation (no lock held across `.await`;
//! `ArcSwap::load` is wait-free).
//!
//! Reload is driven by Postgres `LISTEN/NOTIFY` on the
//! `alert_rules_changed` channel, mirroring the policy-reload listener
//! (`agentum-authz::spawn_policy_notify_listener`) — same `PgListener` +
//! `is_pg_pool` no-op-on-SQLite shape, a sibling listener rather than a
//! second bespoke implementation.

use std::collections::HashMap;
use std::sync::Arc;

use agentum_core::models::alert_rule::{AlertRule, MAX_RULES_PER_TENANT};
use agentum_core::AgentumError;
use arc_swap::ArcSwap;
use smallvec::SmallVec;

use crate::rule_compiler::{
    build_tenant_shared, compile, requires_exactness, CompiledRule, TenantShared,
};

/// PG `LISTEN/NOTIFY` channel for cross-replica rule-reload fanout.
/// Sibling of `agentum_policy_reload`. Payload = tenant id.
pub const ALERT_RULES_CHANNEL: &str = "alert_rules_changed";

/// Per-tenant compiled rule set + shared evaluation structures. Built
/// once on load; the engine clones the `Arc` and reads it lock-free.
pub struct TenantRuleSet {
    pub compiled: Vec<CompiledRule>,
    pub shared: TenantShared,
    /// `event_type` string → candidate rule indices (predicate index).
    /// A rule with no `event_type` gate is added under the sentinel `*`
    /// so the engine still considers it.
    pub index: HashMap<String, SmallVec<[usize; 8]>>,
    /// `rule_id` → its [`Action`]. The compiled rule is a pure predicate
    /// program (no action), so the sink looks the action up here on fire.
    pub actions: HashMap<String, agentum_core::models::alert_rule::Action>,
    /// `rule_id` → the rule's operator-set `name`. Kept alongside
    /// `actions` (same key, same lifetime) so the streaming/scheduled
    /// fire paths can populate `FireContext::rule_name` and the
    /// `{{rule_name}}` template placeholder resolves to the human label.
    /// The compiled rule itself carries no name.
    pub names: HashMap<String, String>,
}

impl TenantRuleSet {
    /// Build a one-rule set for `POST /alert-rules/test`'s pure
    /// predicate dry-run (no DB, no engine). The predicate index /
    /// actions map are irrelevant for `eval_program`, so they are empty.
    pub fn single_for_dry_run(compiled: CompiledRule, shared: TenantShared) -> Self {
        Self {
            compiled: vec![compiled],
            shared,
            index: HashMap::new(),
            actions: HashMap::new(),
            names: HashMap::new(),
        }
    }

    /// Map this event's AC pattern-hit set back to the concrete literal
    /// strings present in the event (delegates to [`TenantShared`]).
    pub fn shared_matched_literals<'a>(
        &'a self,
        hits: &std::collections::HashSet<usize>,
    ) -> std::collections::HashSet<&'a str> {
        self.shared.matched_literals(hits)
    }
}

impl TenantRuleSet {
    pub(crate) fn build(rules: Vec<AlertRule>) -> Self {
        let mut compiled = Vec::with_capacity(rules.len());
        let mut actions: HashMap<String, agentum_core::models::alert_rule::Action> =
            HashMap::with_capacity(rules.len());
        let mut names: HashMap<String, String> = HashMap::with_capacity(rules.len());
        for r in &rules {
            // An `auto` rule the exactness gate forced onto the
            // scheduled plane is a demotion; count it once at
            // load (an explicit `scheduled` pin is the operator's choice,
            // not a demotion, so it is not counted).
            if matches!(r.plane(), agentum_core::models::alert_rule::Plane::Auto)
                && requires_exactness(r)
            {
                metrics::counter!("agentum_rule_exactness_demotion_total").increment(1);
            }
            match compile(r) {
                Ok(c) => {
                    actions.insert(r.rule_id.clone(), r.action.clone());
                    names.insert(r.rule_id.clone(), r.name.clone());
                    compiled.push(c)
                }
                Err(e) => {
                    // A row that fails to compile was already validated at
                    // upsert; a post-hoc failure (e.g. a manual DB edit)
                    // must not take down the whole tenant — skip it loud.
                    tracing::warn!(
                        rule_id = %r.rule_id,
                        error = %e,
                        "alert rule failed to compile at registry load; skipping"
                    );
                    metrics::counter!("agentum_rule_engine_rule_compile_failures_total")
                        .increment(1);
                }
            }
        }

        let mut index: HashMap<String, SmallVec<[usize; 8]>> = HashMap::new();
        for (idx, c) in compiled.iter().enumerate() {
            if c.gate_event_types.is_empty() {
                index.entry("*".to_string()).or_default().push(idx);
            } else {
                for et in &c.gate_event_types {
                    index.entry(et.clone()).or_default().push(idx);
                }
            }
        }

        let shared = build_tenant_shared(&compiled);
        Self {
            compiled,
            shared,
            index,
            actions,
            names,
        }
    }
}

/// Lock-free per-process alert-rule registry.
pub struct RuleRegistry {
    inner: ArcSwap<HashMap<String, Arc<TenantRuleSet>>>,
}

impl Default for RuleRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl RuleRegistry {
    pub fn new() -> Self {
        Self {
            inner: ArcSwap::from_pointee(HashMap::new()),
        }
    }

    /// Hot-path accessor — wait-free, no allocation. Returns the active
    /// rule set for `tenant_id`, or `None` if the tenant has no rules.
    pub fn get(&self, tenant_id: &str) -> Option<Arc<TenantRuleSet>> {
        self.inner.load().get(tenant_id).cloned()
    }

    /// Number of tenants currently holding at least one rule set
    /// (observability).
    pub fn tenant_count(&self) -> usize {
        self.inner.load().len()
    }

    /// `true` iff `tenant` has at least one enabled rule whose
    /// `action.suppress_system` is set
    /// **and** whose `action.alert_type` equals `system_alert_type` — i.e.
    /// a tenant rule explicitly covers (and asks to retire) the hardcoded
    /// audit→alert bridge arm that would emit `system_alert_type`. The
    /// hardcoded bridge consults this before emitting so the operator can
    /// cut over from a built-in arm to their own rule without a duplicate
    /// alert storm. Wait-free (one `ArcSwap::load` + a bounded scan over
    /// the tenant's ≤50 actions); safe to call on the bridge hot path.
    pub fn suppresses_system(&self, tenant_id: &str, system_alert_type: &str) -> bool {
        match self.inner.load().get(tenant_id) {
            Some(set) => set
                .actions
                .values()
                .any(|a| a.suppress_system && a.alert_type == system_alert_type),
            None => false,
        }
    }

    /// Lock-free snapshot of the entire `tenant_id → TenantRuleSet` map.
    /// Returned as an owned `Arc` clone so the caller can iterate every
    /// tenant's scheduled rules without holding an `ArcSwap` guard
    /// across an `.await` (the scheduled-plane runner).
    pub fn snapshot(&self) -> Arc<HashMap<String, Arc<TenantRuleSet>>> {
        self.inner.load_full()
    }

    /// Full load: replace the entire map from every `enabled` row in
    /// `alert_rules`. Called once at boot. Enforces
    /// `MAX_RULES_PER_TENANT` defensively at load (the upsert path is the
    /// primary gate; this is belt-and-suspenders against direct DB writes).
    pub async fn load_all(&self, pool: &sqlx::AnyPool) -> Result<(), AgentumError> {
        let rows = fetch_rules(pool, None).await?;
        let mut by_tenant: HashMap<String, Vec<AlertRule>> = HashMap::new();
        for r in rows {
            by_tenant.entry(r.tenant_id.clone()).or_default().push(r);
        }
        let mut map: HashMap<String, Arc<TenantRuleSet>> = HashMap::new();
        for (tenant, mut rules) in by_tenant {
            if rules.len() > MAX_RULES_PER_TENANT {
                tracing::warn!(
                    tenant_id = %tenant,
                    count = rules.len(),
                    cap = MAX_RULES_PER_TENANT,
                    "tenant exceeds MAX_RULES_PER_TENANT at load; truncating to the cap"
                );
                rules.truncate(MAX_RULES_PER_TENANT);
            }
            map.insert(tenant, Arc::new(TenantRuleSet::build(rules)));
        }
        self.inner.store(Arc::new(map));
        Ok(())
    }

    /// Reload exactly one tenant's rules (the LISTEN/NOTIFY fast path).
    /// Copy-on-write: clone the current map, swap the one tenant, store.
    pub async fn reload_tenant(
        &self,
        pool: &sqlx::AnyPool,
        tenant_id: &str,
    ) -> Result<(), AgentumError> {
        let mut rules = fetch_rules(pool, Some(tenant_id)).await?;
        let mut next: HashMap<String, Arc<TenantRuleSet>> = self.inner.load().as_ref().clone();
        if rules.is_empty() {
            next.remove(tenant_id);
        } else {
            if rules.len() > MAX_RULES_PER_TENANT {
                rules.truncate(MAX_RULES_PER_TENANT);
            }
            next.insert(tenant_id.to_string(), Arc::new(TenantRuleSet::build(rules)));
        }
        self.inner.store(Arc::new(next));
        Ok(())
    }
}

/// Best-effort `pg_notify('alert_rules_changed', tenant_id)`. Sibling of
/// `agentum-authz::notify_policy_peers`. No-ops cleanly on a
/// non-Postgres (SQLite/test) pool and on an empty payload.
pub async fn notify_rule_peers(pool: &sqlx::AnyPool, tenant_id: &str) {
    if tenant_id.is_empty() || !is_pg_pool(pool).await {
        return;
    }
    if let Err(e) = sqlx::query("SELECT pg_notify($1, $2)")
        .bind(ALERT_RULES_CHANNEL)
        .bind(tenant_id)
        .execute(pool)
        .await
    {
        tracing::warn!(
            error = %e,
            channel = ALERT_RULES_CHANNEL,
            tenant_id,
            "pg_notify for alert-rule reload failed; peers drift until next reload"
        );
    }
}

/// Spawn a Postgres `LISTEN alert_rules_changed` task that calls
/// `registry.reload_tenant` on every cross-process notification. Mirrors
/// `spawn_policy_notify_listener` including the SQLite no-op handle.
pub async fn spawn_rule_notify_listener(
    registry: Arc<RuleRegistry>,
    pool: sqlx::AnyPool,
    database_url: &str,
) -> Result<tokio::task::JoinHandle<()>, AgentumError> {
    if !is_pg_pool(&pool).await {
        tracing::debug!("alert-rule NOTIFY listener: non-PG backend, skipping");
        return Ok(tokio::spawn(async {}));
    }

    use sqlx::postgres::PgListener;
    let mut listener = PgListener::connect(database_url)
        .await
        .map_err(AgentumError::Database)?;
    listener
        .listen(ALERT_RULES_CHANNEL)
        .await
        .map_err(AgentumError::Database)?;
    tracing::info!(
        channel = ALERT_RULES_CHANNEL,
        "alert-rule reload NOTIFY listener active"
    );

    Ok(tokio::spawn(async move {
        loop {
            match listener.recv().await {
                Ok(n) => {
                    let payload = n.payload().trim().to_string();
                    if payload.is_empty() {
                        continue;
                    }
                    match registry.reload_tenant(&pool, &payload).await {
                        Ok(()) => tracing::debug!(
                            tenant_id = %payload,
                            "applied peer alert-rule reload via LISTEN/NOTIFY"
                        ),
                        Err(e) => tracing::warn!(
                            error = %e,
                            tenant_id = %payload,
                            "alert-rule reload via LISTEN/NOTIFY failed"
                        ),
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "alert-rule NOTIFY listener recv failed; backing off"
                    );
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                }
            }
        }
    }))
}

/// The canonical projected column list for an `alert_rules` row.
/// **Single source of truth** for both the registry's [`fetch_rules`]
/// and the API handler's `routes::alert_rules::load_rule` (the two
/// SELECTs + decoders were byte-identical and drifted easily).
///
/// JSONB columns are projected `::text` (the `sqlx::Any` + Postgres
/// driver decodes `jsonb` as a string, same convention
/// `routes/alerts.rs` uses for `detail`). NULLable scalar columns stay
/// `COALESCE`d to a sentinel rather than decoded straight into
/// `Option<_>`: the `sqlx::Any` driver **cannot** reliably round-trip
/// a SQL `NULL` into `Option<String>`/`Option<i64>` via the blanket
/// `FromRow` decoder (documented with evidence at
/// `crates/agentum-api/src/routes/admin_keys.rs:637-641` — a NULL
/// column carries SQL type `NULL` which fails the blanket `Option`
/// decoder; `COALESCE` to a sentinel is the proven crate-wide
/// workaround). `enabled`/`exact` are projected `::int` for the same
/// reason the driver cannot decode the Postgres `BOOL` type.
pub const RULE_ROW_COLUMNS: &str = "rule_id, tenant_id, name, \
     (enabled)::int AS enabled, \
     match_predicate::text AS match_predicate, window_secs, threshold, \
     action::text AS action, metric, \
     COALESCE(metric_arg,'') AS metric_arg, \
     COALESCE(group_by,'') AS group_by, plane, \
     COALESCE(schedule_secs, 0) AS schedule_secs, \
     (exact)::int AS exact, created_by, \
     COALESCE(updated_at::text,'') AS updated_at, \
     COALESCE(device_id::text,'') AS device_id, \
     COALESCE(workspace_id::text,'') AS workspace_id, \
     COALESCE(project_id::text,'') AS project_id, \
     COALESCE(data_plane,'cloud') AS data_plane, \
     (is_system)::int AS is_system";

/// One decoded `alert_rules` row, projected via [`RULE_ROW_COLUMNS`].
/// Shared by the registry and the API handler so the column list and
/// the NULL-sentinel / `::int` coercions never drift.
#[derive(sqlx::FromRow)]
pub struct RuleRow {
    pub rule_id: String,
    pub tenant_id: String,
    pub name: String,
    /// `enabled::int` (0/1) — the `sqlx::Any` driver cannot decode the
    /// Postgres `BOOL` type.
    pub enabled: i32,
    pub match_predicate: String,
    pub window_secs: i32,
    pub threshold: i32,
    pub action: String,
    pub metric: String,
    pub metric_arg: String,
    pub group_by: String,
    pub plane: String,
    pub schedule_secs: i64,
    /// `exact::int` (0/1) — same `BOOL`-decode limitation as `enabled`.
    pub exact: i32,
    pub created_by: String,
    /// `updated_at::text` (RFC3339) or `''` sentinel when NULL. Echoed to
    /// the editor for the optimistic-concurrency token.
    pub updated_at: String,
    /// `device_id::text` (UUID rendered) or `''` sentinel when NULL.
    /// Same NULL-sentinel posture as `metric_arg` / `group_by` — the
    /// `sqlx::Any` driver cannot decode a SQL `NULL` straight into
    /// `Option<String>`. The endpoint-plane structural pre-filter
    /// (`rule_engine::handle_event`) reads this on every event for rules
    /// whose `device_id` is `Some`.
    pub device_id: String,
    /// `workspace_id::text` (UUID rendered) or `''` sentinel when NULL.
    /// Same `sqlx::Any` NULL-decode posture as `device_id`.
    pub workspace_id: String,
    /// `project_id::text` (UUID rendered) or `''` sentinel when NULL. The
    /// scheduled-rule query builder adds a `project_id = '<uuid>'` filter
    /// on endpoint-plane rules when this is populated.
    pub project_id: String,
    /// R38: `data_plane` lowercase token (`cloud` / `endpoint` / `any`),
    /// `COALESCE`d to `cloud` so pre-migration rows decode to the
    /// historical cloud behaviour. Decoded into
    /// [`agentum_core::models::alert_rule::DataPlane`] in
    /// [`decode_rule_row`].
    pub data_plane: String,
    /// `is_system::int` (0/1) — the `sqlx::Any` driver cannot decode the
    /// Postgres `BOOL` type. System rules are seeded at tenant-create time
    /// by `agentum-lifecycle::system_rules` and the API DELETE handler
    /// returns 422 when this is `1` ("cannot delete system alert rule;
    /// disable it instead"). The dashboard surfaces this so operators see
    /// a "System" badge + a locked Delete button instead of the 422.
    pub is_system: i32,
}

/// Decode one [`RuleRow`] into the typed [`AlertRule`]. Single source of
/// truth for the JSONB-as-text re-parse, the typed enum [`FromStr`]
/// decode (no `serde_json::from_str(&format!("\"{}\"", ..))` JSON-literal
/// round-trip), and the NULL-sentinel → `Option` mapping.
pub fn decode_rule_row(r: RuleRow) -> Result<AlertRule, AgentumError> {
    use agentum_core::models::alert_rule::{
        DataPlane, DataPlaneField, Metric, MetricField, Plane, PlaneField,
    };
    use std::str::FromStr;

    let match_predicate =
        serde_json::from_str(&r.match_predicate).map_err(AgentumError::Serialization)?;
    let action = serde_json::from_str(&r.action).map_err(AgentumError::Serialization)?;
    let metric = Metric::from_str(&r.metric)?;
    let plane = Plane::from_str(&r.plane)?;
    let data_plane = DataPlane::from_str(&r.data_plane)?;
    Ok(AlertRule {
        rule_id: r.rule_id,
        tenant_id: r.tenant_id,
        name: r.name,
        enabled: r.enabled != 0,
        match_predicate,
        window_secs: r.window_secs,
        threshold: r.threshold,
        action,
        metric: MetricField(metric),
        metric_arg: if r.metric_arg.is_empty() {
            None
        } else {
            Some(r.metric_arg)
        },
        group_by: if r.group_by.is_empty() {
            None
        } else {
            Some(r.group_by)
        },
        plane: PlaneField(plane),
        schedule_secs: if r.schedule_secs == 0 {
            None
        } else {
            Some(r.schedule_secs as i32)
        },
        exact: r.exact != 0,
        created_by: r.created_by,
        updated_at: if r.updated_at.is_empty() {
            None
        } else {
            Some(r.updated_at)
        },
        device_id: if r.device_id.is_empty() {
            None
        } else {
            Some(r.device_id)
        },
        data_plane: DataPlaneField(data_plane),
        workspace_id: if r.workspace_id.is_empty() {
            None
        } else {
            Some(r.workspace_id)
        },
        project_id: if r.project_id.is_empty() {
            None
        } else {
            Some(r.project_id)
        },
    })
}

/// SELECT enabled rules, optionally scoped to one tenant. Decodes via
/// the shared [`decode_rule_row`] so the registry and the API handler
/// share exactly one row shape + column list.
async fn fetch_rules(
    pool: &sqlx::AnyPool,
    tenant_id: Option<&str>,
) -> Result<Vec<AlertRule>, AgentumError> {
    let base = format!("SELECT {RULE_ROW_COLUMNS} FROM alert_rules WHERE enabled = true");

    let rows: Vec<RuleRow> = match tenant_id {
        Some(t) => sqlx::query_as::<_, RuleRow>(&format!("{base} AND tenant_id = $1"))
            .bind(t)
            .fetch_all(pool)
            .await
            .map_err(AgentumError::Database)?,
        None => sqlx::query_as::<_, RuleRow>(&base)
            .fetch_all(pool)
            .await
            .map_err(AgentumError::Database)?,
    };

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(decode_rule_row(r)?);
    }
    Ok(out)
}

/// Detect a Postgres-backed pool (vs SQLite/in-mem test pool). Identical
/// posture to `agentum-authz`'s private `is_pg_pool`.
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

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_core::models::alert_rule::{
        Action, AlertRule, DataPlaneField, MatchOp, MatchPredicate, MetricField, PlaneField,
    };
    use serde_json::json;

    fn rule(id: &str, tenant: &str, event_type: &str) -> AlertRule {
        AlertRule {
            rule_id: id.into(),
            tenant_id: tenant.into(),
            workspace_id: None,
            project_id: None,
            name: format!("rule {id}"),
            enabled: true,
            match_predicate: MatchPredicate::Leaf {
                field: "event_type".into(),
                op: MatchOp::Eq,
                value: json!(event_type),
            },
            window_secs: 300,
            threshold: 5,
            action: Action {
                alert_type: "operational_alert".into(),
                severity: "HIGH".into(),
                title_template: "t".into(),
                dedup_key_template: "{{tenant_id}}".into(),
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

    #[test]
    fn predicate_index_routes_by_event_type_and_tenant_isolated() {
        let set_a = TenantRuleSet::build(vec![
            rule("a1", "ta", "tool_call"),
            rule("a2", "ta", "llm_call"),
        ]);
        assert_eq!(set_a.index.get("tool_call").map(|v| v.len()), Some(1));
        assert_eq!(set_a.index.get("llm_call").map(|v| v.len()), Some(1));
        assert!(!set_a.index.contains_key("auth_failed"));
        assert_eq!(set_a.compiled.len(), 2);

        // A different tenant's set is wholly independent.
        let set_b = TenantRuleSet::build(vec![rule("b1", "tb", "auth_failed")]);
        assert!(!set_b.index.contains_key("tool_call"));
        assert_eq!(set_b.index.get("auth_failed").map(|v| v.len()), Some(1));
    }

    #[test]
    fn registry_get_is_lock_free_and_tenant_scoped() {
        let reg = RuleRegistry::new();
        assert!(reg.get("ta").is_none());
        // Manually inject (the DB-load path is exercised by the
        // integration test; this asserts the swap + accessor contract).
        let mut map = HashMap::new();
        map.insert(
            "ta".to_string(),
            Arc::new(TenantRuleSet::build(vec![rule("a1", "ta", "tool_call")])),
        );
        reg.inner.store(Arc::new(map));
        assert!(reg.get("ta").is_some());
        assert!(reg.get("tb").is_none(), "no cross-tenant leak");
        assert_eq!(reg.tenant_count(), 1);
    }

    #[test]
    fn ungated_rule_indexed_under_wildcard() {
        // `any_of` over event_type produces no gate (compiler contract);
        // such a rule must still be reachable via the `*` bucket.
        let mut r = rule("u1", "ta", "tool_call");
        r.match_predicate = MatchPredicate::AnyOf(vec![
            MatchPredicate::Leaf {
                field: "event_type".into(),
                op: MatchOp::Eq,
                value: json!("tool_call"),
            },
            MatchPredicate::Leaf {
                field: "event_type".into(),
                op: MatchOp::Eq,
                value: json!("llm_call"),
            },
        ]);
        let set = TenantRuleSet::build(vec![r]);
        assert_eq!(set.index.get("*").map(|v| v.len()), Some(1));
        assert!(!set.index.contains_key("tool_call"));
    }

    // ---- suppress_system cutover ----

    #[test]
    fn suppresses_system_only_when_a_matching_rule_opts_in() {
        let reg = RuleRegistry::new();

        // A rule whose action emits `policy_deny` with suppress_system on.
        let mut suppressing = rule("s1", "ta", "policy_deny");
        suppressing.action.alert_type = "policy_deny".into();
        suppressing.action.suppress_system = true;
        // A non-suppressing rule for a different arm.
        let mut other = rule("s2", "ta", "auth_failed");
        other.action.alert_type = "auth_failed".into();
        other.action.suppress_system = false;

        let mut map = HashMap::new();
        map.insert(
            "ta".to_string(),
            Arc::new(TenantRuleSet::build(vec![suppressing, other])),
        );
        reg.inner.store(Arc::new(map));

        // Exact arm match + opt-in ⇒ suppressed.
        assert!(reg.suppresses_system("ta", "policy_deny"));
        // Same tenant, different arm, rule did NOT opt in ⇒ not suppressed.
        assert!(!reg.suppresses_system("ta", "auth_failed"));
        // An arm no rule covers ⇒ not suppressed (parallel cutover holds).
        assert!(!reg.suppresses_system("ta", "shadow_detected"));
        // A tenant with no rules at all ⇒ never suppresses (no leak).
        assert!(!reg.suppresses_system("tb", "policy_deny"));
    }
}
