//! User-defined alert-rule CRUD + dry-run.
//!
//! All reads/writes are scoped to the authenticated operator's tenant
//! (`OperatorIdentity::tenant_id`) — never a query/body parameter, the
//! same posture as `routes/audit.rs::query_audit_for_agent` and
//! `routes/alerts.rs` (cross-tenant bleed is a security bug).
//!
//! `PUT` validates with `AlertRule::validate()` **and** a
//! `RuleCompiler::compile()` dry-run before it persists, then
//! `pg_notify('alert_rules_changed', tenant_id)` so every API replica's
//! `RuleRegistry` reloads. `POST /alert-rules/test` runs the
//! compiled streaming predicate against a synthetic event without
//! touching the DB or the live engine.

use std::collections::HashMap;
use std::sync::Arc;

use axum::{
    extract::{Extension, Path, State},
    http::StatusCode,
    Json,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex as TokioMutex;
use uuid::Uuid;

use crate::{
    error::ApiError,
    middleware::{
        reject_read_only_for_mutation, reject_scoped_key, require_role, OperatorIdentity,
        OperatorRole,
    },
    orchestrator_glue::{cascade_role_from_operator, resolve_actor_pseudonym},
    state::AppState,
};
use agentum_core::models::alert_rule::Plane;
use agentum_core::models::alert_rule::{
    collect_referenced_fields, AlertRule, MatchPredicate, MAX_RULES_PER_TENANT, VALID_EVENT_TYPES,
};
use agentum_core::AgentumError;
use agentum_identity_schema::AgentSchema;
use agentum_lifecycle::rule_compiler::{compile, resolve_plane};
use agentum_lifecycle::rule_registry::RULE_ROW_COLUMNS;
use agentum_lifecycle::rule_registry::{decode_rule_row, notify_rule_peers, RuleRow};
use agentum_lifecycle::scheduled_rules::{
    backtest_sparkline, backtest_value, reconstruct_rule_evidence,
};
use agentum_revisions::dao::actor_pseudonyms::ActorPseudonymsDao;
use agentum_revisions::{
    propose_and_maybe_apply, ApplyStep, ProposalInput, ProposalOutcome, ProposedDiffClass,
};

/// Serialize a decoded [`AlertRule`] into the dashboard's list/get JSON
/// shape. The typed serde form already renders `match_predicate` /
/// `action` as objects, `enabled` / `exact` as bools, and elides
/// `None` `metric_arg` / `group_by` / `schedule_secs` (the model's
/// `skip_serializing_if`). One renderer for both the list and the
/// single-rule GET so the shapes can't diverge.
fn rule_to_json(rule: &AlertRule) -> serde_json::Value {
    serde_json::to_value(rule).unwrap_or(serde_json::Value::Null)
}

/// The plane the engine ACTUALLY runs this rule on and,
/// when scheduled, the effective poll cadence. `plane: auto` silently
/// demotes to scheduled for window > 1h / `group_by` / `exact`, so the
/// stored `plane` field alone is misleading — the dashboard shows
/// "Real-time" vs "Polled every Ns" from THIS. Mirrors
/// `scheduled_rules::schedule_secs_for` (sans the test-only env override).
fn plane_transparency(rule: &AlertRule) -> (&'static str, Option<i64>) {
    match resolve_plane(rule) {
        Plane::Streaming => ("streaming", None),
        // `resolve_plane` only ever returns Streaming or Scheduled.
        Plane::Scheduled | Plane::Auto => {
            let secs = rule
                .schedule_secs
                .map(i64::from)
                .unwrap_or(i64::from(rule.window_secs))
                .clamp(30, 86_400);
            ("scheduled", Some(secs))
        }
    }
}

/// Merge `firings` + the plane-transparency fields + the system-rule
/// flag into a rule's JSON. `is_system` is projected separately from
/// [`RULE_ROW_COLUMNS`] (the `AlertRule` model in `agentum-core` does
/// not carry it) and stitched in here so the dashboard can render the
/// "System" badge + lock destructive actions on seeded rules
/// (`agentum-lifecycle::system_rules`). Mirrors the API DELETE guard
/// at `routes/alert_rules.rs::delete_rule` that already returns 422
/// for `is_system = TRUE` rows.
fn enrich_rule_json(
    rule: &AlertRule,
    firings: serde_json::Value,
    is_system: bool,
) -> serde_json::Value {
    let mut v = rule_to_json(rule);
    let (resolved, interval) = plane_transparency(rule);
    if let serde_json::Value::Object(ref mut m) = v {
        m.insert("firings".to_string(), firings);
        m.insert(
            "resolved_plane".to_string(),
            serde_json::Value::from(resolved),
        );
        m.insert(
            "effective_interval_secs".to_string(),
            match interval {
                Some(s) => serde_json::Value::from(s),
                None => serde_json::Value::Null,
            },
        );
        m.insert("is_system".to_string(), serde_json::Value::from(is_system));
    }
    v
}

/// Per-rule firing rollup over the tenant's `alerts`, correlated by the
/// `detail.rule_id` marker `AlertSink::fire` stamps into every fired
/// alert. `last_fired_at` is `alerts.last_seen_at`
/// verbatim — that column is TEXT (an RFC3339 string), so it is returned
/// as-is and never parsed (same posture as `routes/alerts.rs`).
#[derive(Debug, Clone, Default)]
struct FiringStats {
    /// Distinct deduped `alerts` rows attributed to this rule.
    count: i64,
    /// Sum of `occurrence_count` across those rows (true fire volume).
    total_occurrences: i64,
    /// Max `last_seen_at` (TEXT, RFC3339) across those rows, if any.
    last_fired_at: Option<String>,
    /// Rows still `open`/`investigating` for this rule.
    open_count: i64,
}

impl FiringStats {
    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "count": self.count,
            "total_occurrences": self.total_occurrences,
            "last_fired_at": self
                .last_fired_at
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(serde_json::Value::from)
                .unwrap_or(serde_json::Value::Null),
            "open_count": self.open_count,
        })
    }
}

/// One tenant-scoped aggregation over `alerts`, grouped by the
/// `detail.rule_id` marker, returning a `rule_id -> FiringStats` map for
/// the whole tenant in a single query (no N+1).
///
/// `alerts.detail` is a TEXT column holding a JSON string, so it is cast
/// `::jsonb` before `->>` (the established in-repo pattern, mirrored in
/// `routes/alerts.rs` and the integration test). `tenant_id` binds as
/// `$1` (parameterized — never interpolated). `COUNT(*)` is i64 under
/// `sqlx::Any`; the open-count uses `SUM(CASE ... )::bigint` rather than
/// the `FILTER` aggregate because the `sqlx::Any` decoder chokes on the
/// `FILTER` form (same workaround the rest of this file documents for the
/// `Any` decode limits).
async fn firing_stats_for_tenant(
    state: &AppState,
    tenant_id: &str,
) -> Result<HashMap<String, FiringStats>, ApiError> {
    #[derive(sqlx::FromRow)]
    struct StatRow {
        rule_id: Option<String>,
        fire_count: i64,
        total_occurrences: i64,
        last_fired_at: Option<String>,
        open_count: i64,
    }

    // Scoped to rule_ids that STILL exist as alert_rules for this tenant:
    // alerts have no FK to alert_rules (deleting a rule does not cascade),
    // so an unscoped GROUP BY would attribute orphan alerts from deleted
    // rules to the summary, making `summary.fired` exceed `summary.total`.
    // `$2` is a second tenant_id bind (not a `$1` re-reference) — under
    // `sqlx::Any` the `$N`→`?` rewrite counts occurrences, so re-using a
    // placeholder would mis-map bind slots on the SQLite path.
    let rows: Vec<StatRow> = sqlx::query_as::<_, StatRow>(
        "SELECT (detail::jsonb)->>'rule_id' AS rule_id, \
                COUNT(*)::bigint AS fire_count, \
                COALESCE(SUM(occurrence_count),0)::bigint AS total_occurrences, \
                MAX(last_seen_at) AS last_fired_at, \
                COALESCE(SUM(CASE WHEN status IN ('open','investigating') \
                    THEN 1 ELSE 0 END),0)::bigint AS open_count \
         FROM alerts \
         WHERE tenant_id = $1 AND (detail::jsonb)->>'source' = 'tenant_rule' \
           AND (detail::jsonb)->>'rule_id' IN \
               (SELECT rule_id FROM alert_rules WHERE tenant_id = $2) \
         GROUP BY 1",
    )
    .bind(tenant_id)
    .bind(tenant_id)
    .fetch_all(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let mut map = HashMap::with_capacity(rows.len());
    for r in rows {
        // Rows whose `detail.rule_id` is NULL/absent are not attributable
        // to a rule — skip them rather than collapsing into one bucket.
        let Some(rid) = r.rule_id else { continue };
        map.insert(
            rid,
            FiringStats {
                count: r.fire_count,
                total_occurrences: r.total_occurrences,
                last_fired_at: r.last_fired_at,
                open_count: r.open_count,
            },
        );
    }
    Ok(map)
}

/// Single-rule firing rollup — the `GET /alert-rules/:id` path only
/// needs ONE rule's stats, so it must not pay for a whole-tenant
/// `GROUP BY` over the `alerts` table (that cost is fine amortised for
/// the paginated list, wasteful for a single fetch at high alert
/// volume). Same aggregation, scoped by `rule_id` (`$2`, a distinct
/// bind — never a `$1` re-reference, per the `sqlx::Any` rewrite note
/// above). A never-fired rule yields the default zeros / null.
async fn firing_stats_for_rule(
    state: &AppState,
    tenant_id: &str,
    rule_id: &str,
) -> Result<FiringStats, ApiError> {
    #[derive(sqlx::FromRow)]
    struct StatRow {
        fire_count: i64,
        total_occurrences: i64,
        last_fired_at: Option<String>,
        open_count: i64,
    }
    let row: Option<StatRow> = sqlx::query_as::<_, StatRow>(
        "SELECT COUNT(*)::bigint AS fire_count, \
                COALESCE(SUM(occurrence_count),0)::bigint AS total_occurrences, \
                MAX(last_seen_at) AS last_fired_at, \
                COALESCE(SUM(CASE WHEN status IN ('open','investigating') \
                    THEN 1 ELSE 0 END),0)::bigint AS open_count \
         FROM alerts \
         WHERE tenant_id = $1 AND (detail::jsonb)->>'source' = 'tenant_rule' \
           AND (detail::jsonb)->>'rule_id' = $2 \
         HAVING COUNT(*) > 0",
    )
    .bind(tenant_id)
    .bind(rule_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?;
    Ok(row
        .map(|r| FiringStats {
            count: r.fire_count,
            total_occurrences: r.total_occurrences,
            last_fired_at: r.last_fired_at,
            open_count: r.open_count,
        })
        .unwrap_or_default())
}

/// GET /alert-rules query params — server-side pagination / search /
/// filter / sort so the dashboard scales to thousands of rules. Mirrors
/// the canonical `routes/agents.rs::ListAgentsQuery` shape (limit/offset
/// bounded, search bound as a parameter — never interpolated). All
/// filter columns are validated against fixed allowlists before they
/// reach SQL.
#[derive(Debug, Deserialize)]
pub struct ListRulesQuery {
    /// Case-insensitive substring match on the rule name.
    #[serde(default)]
    pub search: Option<String>,
    /// `true` → only enabled, `false` → only disabled, absent → all.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// One of `critical|warning|info` (action.severity).
    #[serde(default)]
    pub severity: Option<String>,
    /// One of `auto|streaming|scheduled`.
    #[serde(default)]
    pub plane: Option<String>,
    /// `true` → rules that have produced ≥1 alert, `false` → never-fired.
    #[serde(default)]
    pub fired: Option<bool>,
    /// `name|updated|created|threshold|severity` (default `name`).
    #[serde(default)]
    pub sort_by: Option<String>,
    /// `asc|desc` (default `asc`).
    #[serde(default)]
    pub sort_dir: Option<String>,
    /// Page size — default 25, hard-capped at 200.
    #[serde(default)]
    pub limit: Option<usize>,
    /// Rows to skip — default 0.
    #[serde(default)]
    pub offset: Option<usize>,
}

/// GET /alert-rules — tenant-scoped, paginated, searchable, filterable.
#[utoipa::path(
    get,
    path = "/alert-rules",
    tag = "alert-rules",
    responses((status = 200, description = "Paginated alert-rule list")),
)]
pub async fn list_rules(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    axum::extract::Query(q): axum::extract::Query<ListRulesQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    // ── Build the dynamic WHERE with positional params only (the
    // `routes/alerts.rs` safe-binding idiom: `param_idx` counter, every
    // user value bound, enum filters validated → constant fragments). ──
    let mut conditions: Vec<String> = vec!["tenant_id = $1".to_string()];
    let mut param_idx: usize = 2;

    let search_pattern = q
        .search
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("%{}%", s.to_lowercase()));
    if search_pattern.is_some() {
        conditions.push(format!("LOWER(name) LIKE ${param_idx}"));
        param_idx += 1;
    }
    // `enabled` is a parsed bool (not free text) → safe constant fragment.
    match q.enabled {
        Some(true) => conditions.push("enabled = true".to_string()),
        Some(false) => conditions.push("enabled = false".to_string()),
        None => {}
    }
    let severity = q
        .severity
        .as_deref()
        .filter(|s| matches!(*s, "critical" | "warning" | "info"))
        .map(str::to_string);
    if severity.is_some() {
        conditions.push(format!("action->>'severity' = ${param_idx}"));
        param_idx += 1;
    }
    let plane = q
        .plane
        .as_deref()
        .filter(|s| matches!(*s, "auto" | "streaming" | "scheduled"))
        .map(str::to_string);
    if plane.is_some() {
        conditions.push(format!("plane = ${param_idx}"));
        param_idx += 1;
    }
    // `fired` correlates to the alerts table; tenant_id reuses $1.
    // Correlated EXISTS/NOT EXISTS (not IN/NOT IN): NULL-safe (no
    // NOT-IN-with-NULL footgun) and no `$1` re-reference (the correlation
    // uses `alert_rules.tenant_id`, so the `sqlx::Any` `$N`→`?` rewrite
    // can't mis-map a re-used placeholder on the SQLite path).
    const FIRED_EXISTS: &str = "EXISTS (SELECT 1 FROM alerts a WHERE a.tenant_id = \
         alert_rules.tenant_id AND (a.detail::jsonb)->>'source' = \
         'tenant_rule' AND (a.detail::jsonb)->>'rule_id' = \
         alert_rules.rule_id)";
    match q.fired {
        Some(true) => conditions.push(FIRED_EXISTS.to_string()),
        Some(false) => conditions.push(format!("NOT {FIRED_EXISTS}")),
        None => {}
    }
    let where_clause = format!("WHERE {}", conditions.join(" AND "));

    // Validated sort → constant ORDER BY fragment (never user input).
    // `name` tiebreak keeps pagination stable under equal sort keys.
    let sort_col = match q.sort_by.as_deref() {
        Some("updated") => "updated_at",
        Some("created") => "created_at",
        Some("threshold") => "threshold",
        Some("severity") => {
            "CASE action->>'severity' WHEN 'critical' THEN 0 \
             WHEN 'warning' THEN 1 ELSE 2 END"
        }
        _ => "name",
    };
    let sort_dir = if matches!(q.sort_dir.as_deref(), Some("desc")) {
        "DESC"
    } else {
        "ASC"
    };
    let limit = q.limit.unwrap_or(25).min(200) as i64;
    let offset = q.offset.unwrap_or(0).min(10_000_000) as i64;

    // Page query — bind in the SAME ORDER the params were numbered.
    let list_sql = format!(
        "SELECT {RULE_ROW_COLUMNS} FROM alert_rules {where_clause} \
         ORDER BY {sort_col} {sort_dir}, name ASC \
         LIMIT ${} OFFSET ${}",
        param_idx,
        param_idx + 1,
    );
    let mut list_q = sqlx::query_as::<_, RuleRow>(&list_sql).bind(&op.tenant_id);
    if let Some(p) = &search_pattern {
        list_q = list_q.bind(p);
    }
    if let Some(s) = &severity {
        list_q = list_q.bind(s);
    }
    if let Some(p) = &plane {
        list_q = list_q.bind(p);
    }
    let rows: Vec<RuleRow> = list_q
        .bind(limit)
        .bind(offset)
        .fetch_all(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

    // Count for the SAME filter set (no limit/offset).
    let count_sql = format!("SELECT COUNT(*) FROM alert_rules {where_clause}");
    let mut count_q = sqlx::query_scalar::<_, i64>(&count_sql).bind(&op.tenant_id);
    if let Some(p) = &search_pattern {
        count_q = count_q.bind(p);
    }
    if let Some(s) = &severity {
        count_q = count_q.bind(s);
    }
    if let Some(p) = &plane {
        count_q = count_q.bind(p);
    }
    let total: i64 = count_q
        .fetch_one(&state.pool)
        .await
        .map_err(AgentumError::Database)?;

    // ONE tenant-scoped firing aggregation for the whole list (no N+1).
    let stats = firing_stats_for_tenant(&state, &op.tenant_id).await?;

    // Global, UNFILTERED summary so the dashboard stat band always
    // reflects the true tenant totals — not just the visible page.
    #[derive(sqlx::FromRow)]
    struct SummaryRow {
        total: i64,
        enabled: i64,
        critical: i64,
    }
    let sum: SummaryRow = sqlx::query_as::<_, SummaryRow>(
        "SELECT COUNT(*)::bigint AS total, \
         COALESCE(SUM(CASE WHEN enabled THEN 1 ELSE 0 END),0)::bigint \
            AS enabled, \
         COALESCE(SUM(CASE WHEN action->>'severity' = 'critical' \
            THEN 1 ELSE 0 END),0)::bigint AS critical \
         FROM alert_rules WHERE tenant_id = $1",
    )
    .bind(&op.tenant_id)
    .fetch_one(&state.pool)
    .await
    .map_err(AgentumError::Database)?;
    let fired: i64 = stats.values().filter(|s| s.count > 0).count() as i64;
    let open: i64 = stats.values().map(|s| s.open_count).sum();

    let mut rules: Vec<serde_json::Value> = Vec::with_capacity(rows.len());
    for r in rows {
        // `is_system` is projected via `RULE_ROW_COLUMNS` but isn't a
        // field on `AlertRule` itself (the lifecycle model). Capture it
        // before `decode_rule_row` consumes the row, then stitch into
        // the JSON response shape via `enrich_rule_json`.
        let is_system = r.is_system != 0;
        let rule = decode_rule_row(r).map_err(ApiError)?;
        let firings = stats
            .get(&rule.rule_id)
            .cloned()
            .unwrap_or_default()
            .to_json();
        rules.push(enrich_rule_json(&rule, firings, is_system));
    }
    Ok(Json(serde_json::json!({
        // FIX-3 (P4-R1): alert rules are TENANT-scoped by design — the table
        // has no `project_id` column, `validate_dim_fields` unions dimensions
        // across every agent in the tenant, and the revision carrier is a
        // tenant-representative agent. The frontend renders this tab under a
        // project URL (`/workspaces/:ws/projects/:p/`), which made the same
        // tenant-wide rule set look project-scoped. Adding real project
        // scoping is a schema + validation redesign (out of scope here), so we
        // make the response HONEST instead: `scope: "tenant"` lets the UI label
        // these rules "tenant-wide" regardless of the URL they render under.
        "scope": "tenant",
        "rules": rules,
        "total": total,
        "limit": limit,
        "offset": offset,
        "summary": {
            "total": sum.total,
            "enabled": sum.enabled,
            "disabled": sum.total - sum.enabled,
            "critical": sum.critical,
            "fired": fired,
            "open": open,
        },
    })))
}

/// GET /alert-rules/:rule_id — tenant-scoped single rule (the frontend
/// edit page calls `api.alertRules.get(id)` and previously got a 405).
/// Reuses the shared `load_rule` decode path and is tenant-scoped from
/// `OperatorIdentity` exactly like `delete_rule`; 404 when the rule does
/// not exist for this tenant.
#[utoipa::path(
    get,
    path = "/alert-rules/{rule_id}",
    tag = "alert-rules",
    responses(
        (status = 200, description = "Single alert rule"),
        (status = 404, description = "No such rule for this tenant"),
    ),
)]
pub async fn get_rule(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(rule_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    let (rule, is_system) = load_rule_with_system(&state, &op.tenant_id, &rule_id).await?;

    // Same `firings` object as `list_rules`, but scoped to THIS rule —
    // a single GET must not pay for a whole-tenant GROUP BY.
    let firings = firing_stats_for_rule(&state, &op.tenant_id, &rule.rule_id)
        .await?
        .to_json();
    Ok(Json(enrich_rule_json(&rule, firings, is_system)))
}

/// Body for PUT — the DSL rule minus server-owned identity fields
/// (`rule_id` from the path, `tenant_id`/`created_by` from the identity).
#[derive(Debug, Deserialize)]
pub struct PutRuleBody {
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub match_predicate: serde_json::Value,
    pub window_secs: i32,
    pub threshold: i32,
    pub action: serde_json::Value,
    #[serde(default)]
    pub metric: Option<String>,
    #[serde(default)]
    pub metric_arg: Option<String>,
    #[serde(default)]
    pub group_by: Option<String>,
    #[serde(default)]
    pub plane: Option<String>,
    #[serde(default)]
    pub schedule_secs: Option<i32>,
    /// Operator's audit-grade-exactness flag for `distinct_count` /
    /// `p_risk` (replaces the `exact:` metric_arg prefix hack). Defaults
    /// to `false`.
    #[serde(default)]
    pub exact: bool,
    /// Optimistic-concurrency token: the `updated_at` the editor
    /// loaded. When present on an UPDATE and it no longer matches the
    /// stored row, the rule was changed by someone else since load —
    /// reject with 409 instead of silently clobbering their change.
    /// Absent ⇒ no check (backwards compatible; new rules omit it).
    #[serde(default)]
    pub expected_updated_at: Option<String>,
    /// Endpoint-plane device target.
    /// `Some(uuid)` ⇒ the rule only fires for audit events from that
    /// device (the evaluator structurally pre-filters by it before
    /// running the predicate program). `None` ⇒ historical "any device"
    /// behaviour, unchanged for tenant/workspace/project-scoped rules.
    /// Stored in `alert_rules.device_id` (migration 138).
    #[serde(default)]
    pub device_id: Option<String>,
    /// R38 — orthogonal data-plane selector. `cloud` (default) keeps the
    /// historical behaviour (rule reads `audit_events`); `endpoint` runs
    /// the rule against the endpoint plane (`endpoint_audit_events`);
    /// `any` UNION ALLs both. Validated server-side against the rule's
    /// event-type whitelist before the rule is persisted.
    #[serde(default)]
    pub data_plane: Option<String>,
}

fn default_true() -> bool {
    true
}

/// Stable 64-bit advisory-lock key for a tenant's alert-rule-cap
/// critical section. FNV-1a over `"alert_rules_cap:" + tenant_id`,
/// reinterpreted as the signed bigint Postgres advisory locks take.
/// Deterministic across replicas so concurrent PUTs for the same tenant
/// serialize on the same lock. Distinct namespace
/// prefix so it cannot collide with the scheduled runner's per-rule key.
fn cap_advisory_key(tenant_id: &str) -> i64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in b"alert_rules_cap:".iter().chain(tenant_id.as_bytes()) {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash as i64
}

/// `true` iff the pool is Postgres-backed (vs a SQLite dev/test pool).
/// Same probe posture as `agentum-lifecycle`'s `is_pg_pool`. Only
/// called once per `PUT` (a cold path), so it is not cached.
async fn pool_is_pg(pool: &sqlx::AnyPool) -> bool {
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

/// Assemble the typed [`AlertRule`] from path + identity + body. Returns
/// `AgentumError::Config` (422) on a malformed DSL shape.
fn assemble_rule(
    rule_id: &str,
    op: &OperatorIdentity,
    body: PutRuleBody,
) -> Result<AlertRule, AgentumError> {
    let v = serde_json::json!({
        "rule_id": rule_id,
        "tenant_id": op.tenant_id,
        "name": body.name,
        "enabled": body.enabled,
        "match_predicate": body.match_predicate,
        "window_secs": body.window_secs,
        "threshold": body.threshold,
        "action": body.action,
        "metric": body.metric.unwrap_or_else(|| "count".to_string()),
        "metric_arg": body.metric_arg,
        "group_by": body.group_by,
        "plane": body.plane.unwrap_or_else(|| "auto".to_string()),
        "schedule_secs": body.schedule_secs,
        "exact": body.exact,
        "created_by": op.email,
        "device_id": body.device_id,
        "data_plane": body.data_plane.unwrap_or_else(|| "cloud".to_string()),
    });
    serde_json::from_value::<AlertRule>(v)
        .map_err(|e| AgentumError::Config(format!("malformed alert rule: {e}")))
}

/// Install-time validator for
/// `dim_<name>` predicates. The DSL parser's `is_whitelisted_field`
/// accepts any syntactically valid `dim_<name>` so the
/// upsert-validator and compiler stay tenant-agnostic; this is the
/// separate per-tenant existence check.
///
/// Walks every field referenced in the rule's predicate. For each
/// `dim_<suffix>`, the `<suffix>` must appear as a declared dimension
/// name in at least one live agent schema in the rule's tenant. Live =
/// `applied_at IS NOT NULL AND retired_at IS NULL` (the same partial
/// unique index the schema store relies on). The union across all
/// agents is the right scope: rules are tenant-scoped, not
/// agent-scoped, so a dimension declared by *any* agent in the tenant
/// is queryable from the rule.
///
/// Returns a `BadRequest` carrying `unknown_dimension: '<name>' …` on
/// the first miss, which the API boundary surfaces as HTTP 422 via
/// `AgentumError`.
async fn validate_dim_fields(
    state: &AppState,
    op: &OperatorIdentity,
    predicate: &MatchPredicate,
) -> Result<(), AgentumError> {
    // Walk the predicate once, collect references, dedup, retain only
    // dim_* references (other fields are validated by the static
    // whitelist).
    let mut referenced = Vec::new();
    collect_referenced_fields(predicate, &mut referenced);
    let mut dim_suffixes: Vec<&str> = referenced
        .iter()
        .filter_map(|f| f.strip_prefix("dim_"))
        .collect();
    dim_suffixes.sort();
    dim_suffixes.dedup();
    if dim_suffixes.is_empty() {
        return Ok(());
    }

    let tenant_uuid = uuid::Uuid::parse_str(&op.tenant_id)
        .map_err(|e| AgentumError::Config(format!("tenant_id is not a valid UUID: {e}")))?;
    let live = state
        .tenant_schema_store
        .list_live_for_tenant(tenant_uuid)
        .await
        .map_err(AgentumError::from)?;

    // Union of declared dimension names across every live agent schema.
    // Track the maximum schema `version` we observed for the error
    // message so an operator sees what live revision they were
    // validated against.
    let mut declared: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut max_version: i32 = 0;
    for row in &live {
        max_version = max_version.max(row.version);
        // Parse the stored definition. Live rows were validated on
        // insert; a parse error here means a schema row predating the
        // dimension-validation change — we conservatively skip it and
        // continue with the rest of the tenant's union (matches the
        // posture `aggregate_tenant_dimensions` in `routes/schema.rs` takes).
        let Ok(schema) = serde_json::from_value::<AgentSchema>(row.definition.clone()) else {
            continue;
        };
        for dim in schema.dimensions {
            declared.insert(dim.name);
        }
    }

    for suffix in dim_suffixes {
        if !declared.contains(suffix) {
            return Err(AgentumError::BadRequest(format!(
                "unknown_dimension: '{suffix}' not declared in agent schema \
                 (live version {max_version})"
            )));
        }
    }
    Ok(())
}

/// R39 part C: build the advisory warnings for an alert-rule install. For
/// every `dim_<name>` the predicate references where `<name>` is the
/// `primary_key` of a tenant identity model whose `alerts` thread is OFF,
/// emit one human-readable warning. Returns an empty vec when nothing
/// applies. Never errors (the underlying loader degrades to empty) — this is
/// a non-fatal UX signal layered onto the 200 response.
async fn alerts_thread_off_warnings(
    state: &AppState,
    tenant_id: Uuid,
    predicate: &MatchPredicate,
) -> Vec<String> {
    let mut referenced = Vec::new();
    collect_referenced_fields(predicate, &mut referenced);
    let mut dim_suffixes: Vec<&str> = referenced
        .iter()
        .filter_map(|f| f.strip_prefix("dim_"))
        .collect();
    dim_suffixes.sort();
    dim_suffixes.dedup();
    if dim_suffixes.is_empty() {
        return Vec::new();
    }

    let alerts_off =
        crate::routes::identity_models::alerts_off_primary_keys_for_tenant(state, tenant_id).await;
    if alerts_off.is_empty() {
        return Vec::new();
    }

    dim_suffixes
        .into_iter()
        .filter(|suffix| alerts_off.iter().any(|pk| pk == suffix))
        .map(|suffix| {
            format!(
                "rule references dim_{suffix} but the identity model's `alerts` thread \
                 is off for primary key '{suffix}' — the rule was installed, but enable \
                 the alerts thread to surface per-customer alerts on this dimension"
            )
        })
        .collect()
}

/// PUT /alert-rules/:rule_id — validate + compile dry-run + upsert +
/// notify peers.
#[utoipa::path(
    put,
    path = "/alert-rules/{rule_id}",
    tag = "alert-rules",
    responses((status = 200, description = "Rule upserted")),
)]
pub async fn put_rule(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(rule_id): Path<String>,
    Json(body): Json<PutRuleBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_role(&op, OperatorRole::Operator)?;
    reject_scoped_key(&op)?;
    reject_read_only_for_mutation(&op)?;
    // B3-P3: tenant policy-management action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantPolicyManage,
        OperatorRole::Operator,
    )
    .await
    .map_err(ApiError)?;

    // Captured before `body` is consumed by `assemble_rule`.
    let expected_updated_at = body.expected_updated_at.clone();
    let rule = assemble_rule(&rule_id, &op, body).map_err(ApiError)?;
    // Validate (whitelists, ranges, regex compile-check) THEN a full
    // compiler dry-run so a rule that validates but cannot lower is
    // rejected before it ever reaches the registry. These
    // pre-write checks (validate + dim-field gate + dedup-template +
    // compile dry-run) ARE the Revision's simulating step — they run
    // before we propose so a malformed rule 4xx's at the API boundary
    // rather than landing as an `invalid` revision row.
    rule.validate().map_err(ApiError)?;
    // Separate install-time gate: every `dim_<name>` reference must point
    // at a dimension declared by some live agent schema in this tenant.
    // Runs after `rule.validate()` (which confirmed the predicate is
    // well-formed) and before the compiler dry-run (which would otherwise
    // happily emit a `dim_<typo>` column reference into the SQL plan).
    validate_dim_fields(&state, &op, &rule.match_predicate)
        .await
        .map_err(ApiError)?;
    // A `dedup_key_template` that interpolates a per-fire monotonic
    // token makes every fire a distinct dedup key — the dedup index
    // never collapses occurrences and the operator is paged on every
    // single event. `{{occurrence_count}}` is the only such token in
    // the render set (it is the merged count, different on every fire);
    // reject it in the dedup key specifically (it is fine in the title).
    if rule
        .action
        .dedup_key_template
        .contains("{{occurrence_count}}")
    {
        return Err(ApiError(AgentumError::Config(
            "dedup_key_template must not contain {{occurrence_count}} — \
             it changes on every fire, which defeats alert dedup and \
             pages on every event. Use stable tokens like {{tenant_id}}, \
             {{rule_id}}, {{agent_id}} or {{tool}}."
                .to_string(),
        )));
    }
    compile(&rule)
        .map_err(|e| ApiError(AgentumError::Config(format!("rule failed to compile: {e}"))))?;

    // ── Route through Revisions ─────────────────────────────────
    // The advisory-locked txn + count→exists→optimistic-concurrency→UPSERT
    // critical section now lives inside `PutRuleApply::apply` verbatim;
    // Owner+ self-approves on the fast path so the legacy single-request
    // wire shape (200 + `{rule_id}`) is preserved. Operator queues for
    // approval — see the `QueuedAwaitingApproval` branch below.
    let tenant_uuid = parse_tenant_uuid_for_alert_rules(&op)?;
    let (rep_agent, rep_project) =
        pick_tenant_representative_agent_for_alert_rules(&state.workspaces_pg_pool, tenant_uuid)
            .await?;
    let actor_pseudonym_id = resolve_op_pseudonym_for_alert_rules(&state, tenant_uuid, &op).await?;

    let rule_enabled_for_payload = rule.enabled;
    let rule_name_for_payload = rule.name.clone();
    // C3-FIX-3: retain a copy for the queued-apply draft (the value below is
    // moved into the fast-path `PutRuleApply`).
    let expected_updated_at_for_draft = expected_updated_at.clone();
    let applied_slot: Arc<TokioMutex<bool>> = Arc::new(TokioMutex::new(false));
    let apply_step = PutRuleApply {
        state: state.clone(),
        op: op.clone(),
        rule_id: rule_id.clone(),
        rule: rule.clone(),
        expected_updated_at,
        applied: applied_slot.clone(),
    };

    let input = ProposalInput {
        console_fast_path: false,
        tenant_id: tenant_uuid,
        agent_id: rep_agent,
        project_id: rep_project,
        actor_pseudonym_id,
        actor_role: cascade_role_from_operator(&op.role),
        diff_class: ProposedDiffClass::AlertRule,
        diff_payload: serde_json::json!({
            "op": "upsert",
            "rule_id": rule.rule_id,
            "name": rule_name_for_payload,
            "enabled": rule_enabled_for_payload,
            // NEVER include `match_predicate` / `action` bodies here —
            // they may carry sink webhook URLs and dedup secrets. The
            // alert_rules row itself carries the full data after apply.
        }),
        title: format!("Upsert alert rule: {}", rule.rule_id),
    };

    let outcome = propose_and_maybe_apply(
        &state.workspaces_pg_pool,
        &crate::orchestrator_glue::approval_keys_dao(&state),
        input,
        apply_step,
    )
    .await
    .map_err(|e| ApiError(AgentumError::Config(format!("revision proposal: {e}"))))?;

    // C3-FIX-3 (F-50): on the queued (two-person) path the on-chain diff_payload
    // omits the rule body (it can carry webhook secrets), so persist the full
    // `AlertRule` as an encrypted apply-draft keyed by revision_id. The
    // queued-apply replay reads it back and calls the SAME `apply_put_rule`.
    if let ProposalOutcome::QueuedAwaitingApproval { revision_id } = outcome {
        let spec = serde_json::json!({
            "op": "upsert",
            "tenant_id": op.tenant_id,
            "created_by_email": op.email,
            "rule_id": rule.rule_id,
            "rule": rule,
            "expected_updated_at": expected_updated_at_for_draft,
        });
        crate::dao::revision_apply_draft::insert_draft(
            &state.workspaces_pg_pool,
            state.registry.encryptor(),
            tenant_uuid,
            revision_id,
            "AlertRule",
            &spec,
        )
        .await
        .map_err(ApiError)?;
    }

    let mut detail = if *applied_slot.lock().await {
        serde_json::json!({ "rule_id": rule.rule_id })
    } else {
        serde_json::json!({
            "rule_id": rule.rule_id,
            "queued": true,
        })
    };

    // R39 part C: advisory (non-fatal) warning. When the rule references a
    // `dim_<primary_key>` whose tenant identity model has its `alerts` thread
    // OFF, surface a warning so the operator notices the customer dimension
    // is not enabled for alerting — but never hard-block (the dim still
    // works structurally; the thread toggle is UX intent only).
    let warnings = alerts_thread_off_warnings(&state, tenant_uuid, &rule.match_predicate).await;
    if !warnings.is_empty() {
        if let Some(obj) = detail.as_object_mut() {
            obj.insert("warnings".to_string(), serde_json::json!(warnings));
        }
    }

    Ok((StatusCode::OK, Json(outcome_response(&outcome, detail))))
}

/// Fast-path apply for `PUT /alert-rules/:rule_id`. Carries the
/// advisory-locked transactional core (count cap, exists check,
/// optimistic-concurrency token, UPSERT) plus the post-commit
/// `rule_registry.reload_tenant` + `notify_rule_peers` fan-out. The
/// orchestrator (`propose_and_maybe_apply`) invokes `apply()` on
/// the self-approve fast path; on the queued path the future approver
/// call re-runs this work from the persisted revision context.
struct PutRuleApply {
    state: Arc<AppState>,
    op: OperatorIdentity,
    rule_id: String,
    rule: AlertRule,
    expected_updated_at: Option<String>,
    applied: Arc<TokioMutex<bool>>,
}

#[async_trait::async_trait]
impl ApplyStep for PutRuleApply {
    async fn apply(&self, _pool: &sqlx::PgPool) -> Result<(), AgentumError> {
        apply_put_rule(
            &self.state,
            &self.op.tenant_id,
            &self.op.email,
            &self.rule_id,
            &self.rule,
            self.expected_updated_at.as_deref(),
        )
        .await?;
        *self.applied.lock().await = true;
        Ok(())
    }
}

/// Shared transactional upsert core for `PUT /alert-rules/:rule_id`. ONE
/// implementation, reached from both the fast-path [`PutRuleApply::apply`] and
/// the queued console-edit replay (C3-FIX-3 / F-50). The replay reconstructs
/// the full `AlertRule` from the encrypted apply-draft (the on-chain
/// `diff_payload` deliberately omits the `match_predicate` / `action` bodies),
/// so calling this fn guarantees the queued path lands byte-identically to the
/// fast path — no SQL drift.
pub(crate) async fn apply_put_rule(
    state: &AppState,
    tenant_id: &str,
    created_by_email: &str,
    rule_id: &str,
    rule: &AlertRule,
    expected_updated_at: Option<&str>,
) -> Result<(), AgentumError> {
    {
        // Bind the timestamp as an RFC3339 string (Postgres casts it to
        // TIMESTAMPTZ); the `sqlx::Any` driver cannot bind a typed
        // `chrono::DateTime` (it would force the `Postgres` backend and
        // break the `AnyPool` executor bound) — same convention the
        // notifier uses for `alerts.ts`.
        let now = Utc::now().to_rfc3339();
        let mp =
            serde_json::to_string(&rule.match_predicate).map_err(AgentumError::Serialization)?;
        let action_s = serde_json::to_string(&rule.action).map_err(AgentumError::Serialization)?;
        let metric_s = serde_json::to_value(rule.metric())
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_else(|| "count".to_string());
        let plane_s = serde_json::to_value(rule.plane())
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_else(|| "auto".to_string());

        // Close the TOCTOU on the per-tenant cap.
        // The old code did count → exists → upsert as three separate pooled
        // queries; two concurrent PUTs could both read `count = 49` and both
        // insert, breaching the 50-enabled-rule cap. We now run the
        // count + exists check + upsert inside ONE transaction and serialize
        // concurrent writers for the same tenant with a transaction-scoped
        // Postgres advisory lock keyed by a stable hash of the tenant id.
        // The lock auto-releases on commit/rollback (no leak on the error
        // path). On a non-Postgres pool (SQLite dev/test) the advisory lock
        // is skipped — single-process, no cross-connection race — but the
        // transaction still gives the count→insert atomicity.
        let pg = pool_is_pg(&state.pool).await;
        let mut tx = state.pool.begin().await.map_err(AgentumError::Database)?;

        if pg {
            // FNV-1a 64-bit over the tenant id namespaced to this cap, so a
            // tenant's alert-rule writes serialize among themselves without
            // colliding with any other advisory-lock user. The lock is
            // xact-scoped: released exactly when this `tx` ends.
            let lock_key = cap_advisory_key(tenant_id);
            sqlx::query("SELECT pg_advisory_xact_lock($1)")
                .bind(lock_key)
                .execute(&mut *tx)
                .await
                .map_err(AgentumError::Database)?;
        }

        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM alert_rules WHERE tenant_id = $1 AND enabled = true",
        )
        .bind(tenant_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(AgentumError::Database)?;
        let exists: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM alert_rules WHERE rule_id = $1 AND tenant_id = $2",
        )
        .bind(rule_id)
        .bind(tenant_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(AgentumError::Database)?;
        if exists == 0 && rule.enabled && count >= MAX_RULES_PER_TENANT as i64 {
            // Drop the txn (implicit rollback releases the advisory lock).
            return Err(AgentumError::Config(format!(
                "tenant has reached the {MAX_RULES_PER_TENANT}-enabled-rule cap"
            )));
        }

        // (#6) Optimistic-concurrency: if the editor sent the `updated_at`
        // it loaded and the stored row has since moved, someone else changed
        // this rule — 409 instead of silently clobbering their edit. Read
        // inside the same advisory-locked txn so it is race-free. Absent
        // token (new rule / older client) ⇒ no check (backwards compatible).
        if exists == 1 {
            if let Some(expected) = expected_updated_at {
                let current: Option<String> = sqlx::query_scalar(
                    "SELECT updated_at::text FROM alert_rules \
                     WHERE rule_id = $1 AND tenant_id = $2",
                )
                .bind(rule_id)
                .bind(tenant_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(AgentumError::Database)?
                .flatten();
                if let Some(cur) = current {
                    if cur != expected {
                        return Err(AgentumError::Conflict(format!(
                            "rule changed since you opened it (loaded {expected}, \
                             now {cur}) — reload and re-apply your changes"
                        )));
                    }
                }
            }
        }

        sqlx::query(
            "INSERT INTO alert_rules \
             (rule_id, tenant_id, name, enabled, match_predicate, window_secs, \
              threshold, action, metric, metric_arg, group_by, plane, \
              schedule_secs, exact, created_at, updated_at, created_by, device_id, \
              data_plane) \
             VALUES ($1,$2,$3,$4,$5::jsonb,$6,$7,$8::jsonb,$9, \
                     NULLIF($10,''), NULLIF($11,''), $12, \
                     NULLIF($13,0), ($14 <> 0), $15::timestamptz, $15::timestamptz, $16, \
                     NULLIF($17,'')::uuid, \
                     COALESCE(NULLIF($18,''), 'cloud')) \
             ON CONFLICT (rule_id) DO UPDATE SET \
                name = EXCLUDED.name, enabled = EXCLUDED.enabled, \
                match_predicate = EXCLUDED.match_predicate, \
                window_secs = EXCLUDED.window_secs, threshold = EXCLUDED.threshold, \
                action = EXCLUDED.action, metric = EXCLUDED.metric, \
                metric_arg = EXCLUDED.metric_arg, group_by = EXCLUDED.group_by, \
                plane = EXCLUDED.plane, schedule_secs = EXCLUDED.schedule_secs, \
                exact = EXCLUDED.exact, \
                updated_at = EXCLUDED.updated_at, \
                device_id = EXCLUDED.device_id, \
                data_plane = EXCLUDED.data_plane \
              WHERE alert_rules.tenant_id = $2",
        )
        .bind(&rule.rule_id)
        .bind(tenant_id)
        .bind(&rule.name)
        .bind(rule.enabled)
        .bind(&mp)
        .bind(rule.window_secs)
        .bind(rule.threshold)
        .bind(&action_s)
        .bind(&metric_s)
        .bind(rule.metric_arg.clone().unwrap_or_default())
        .bind(rule.group_by.clone().unwrap_or_default())
        .bind(&plane_s)
        .bind(rule.schedule_secs.unwrap_or(0))
        .bind(i32::from(rule.exact))
        .bind(&now)
        .bind(created_by_email)
        .bind(rule.device_id.clone().unwrap_or_default())
        .bind(rule.data_plane().as_str())
        .execute(&mut *tx)
        .await
        .map_err(AgentumError::Database)?;

        tx.commit().await.map_err(AgentumError::Database)?;

        // Reload this replica immediately, then fan out to peers.
        if let Err(e) = state
            .rule_registry
            .reload_tenant(&state.pool, tenant_id)
            .await
        {
            tracing::warn!(error = %e, "R25: local rule reload after PUT failed");
        }
        notify_rule_peers(&state.pool, tenant_id).await;

        Ok(())
    }
}

/// DELETE /alert-rules/:rule_id — tenant-scoped delete + notify peers.
#[utoipa::path(
    delete,
    path = "/alert-rules/{rule_id}",
    tag = "alert-rules",
    responses((status = 200, description = "Rule deleted")),
)]
pub async fn delete_rule(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(rule_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Operator)?;
    reject_scoped_key(&op)?;
    reject_read_only_for_mutation(&op)?;
    // B3-P3: tenant policy-management action gate (OperatorRole bridge).
    crate::middleware::scope_access::require_tenant_action(
        &state,
        &op,
        crate::middleware::scope_access::Action::TenantPolicyManage,
        OperatorRole::Operator,
    )
    .await
    .map_err(ApiError)?;

    // System-seeded rules are tenant-default;
    // operators may flip `enabled` off but cannot remove them. Reads
    // `is_system::int` because the `sqlx::Any` driver cannot decode a
    // Postgres `BOOL` (same posture as `RULE_ROW_COLUMNS`). This
    // existence + system-flag gate runs BEFORE proposing so the operator
    // gets a 404/422 at the API boundary rather than landing an invalid
    // revision row for a row that doesn't exist or can't be removed.
    let is_system: Option<i32> = sqlx::query_scalar(
        "SELECT (is_system)::int FROM alert_rules \
         WHERE rule_id = $1 AND tenant_id = $2",
    )
    .bind(&rule_id)
    .bind(&op.tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    match is_system {
        None => {
            return Err(ApiError(AgentumError::NotFound(format!(
                "alert rule '{rule_id}' not found for this tenant"
            ))));
        }
        Some(flag) if flag != 0 => {
            return Err(ApiError(AgentumError::Config(
                "cannot delete system alert rule; disable it instead".into(),
            )));
        }
        Some(_) => {}
    }

    // ── Route through Revisions ─────────────────────────────────
    let tenant_uuid = parse_tenant_uuid_for_alert_rules(&op)?;
    let (rep_agent, rep_project) =
        pick_tenant_representative_agent_for_alert_rules(&state.workspaces_pg_pool, tenant_uuid)
            .await?;
    let actor_pseudonym_id = resolve_op_pseudonym_for_alert_rules(&state, tenant_uuid, &op).await?;

    let applied_slot: Arc<TokioMutex<bool>> = Arc::new(TokioMutex::new(false));
    let apply_step = DeleteRuleApply {
        state: state.clone(),
        op: op.clone(),
        rule_id: rule_id.clone(),
        applied: applied_slot.clone(),
    };

    let input = ProposalInput {
        console_fast_path: false,
        tenant_id: tenant_uuid,
        agent_id: rep_agent,
        project_id: rep_project,
        actor_pseudonym_id,
        actor_role: cascade_role_from_operator(&op.role),
        diff_class: ProposedDiffClass::AlertRule,
        diff_payload: serde_json::json!({
            "op": "delete",
            "rule_id": rule_id,
        }),
        title: format!("Delete alert rule: {rule_id}"),
    };

    let outcome = propose_and_maybe_apply(
        &state.workspaces_pg_pool,
        &crate::orchestrator_glue::approval_keys_dao(&state),
        input,
        apply_step,
    )
    .await
    .map_err(|e| ApiError(AgentumError::Config(format!("revision proposal: {e}"))))?;

    let detail = if *applied_slot.lock().await {
        serde_json::json!({ "deleted": rule_id })
    } else {
        serde_json::json!({
            "rule_id": rule_id,
            "queued": true,
        })
    };

    Ok(Json(outcome_response(&outcome, detail)))
}

/// Fast-path apply for `DELETE /alert-rules/:rule_id`. The
/// `is_system` precondition was already enforced at the handler
/// boundary so this step only runs the tenant-scoped DELETE +
/// post-commit reload + notify peers. A `rows_affected() == 0` here
/// means the row vanished between the precondition check and the
/// apply (concurrent delete) — surface as `NotFound`.
struct DeleteRuleApply {
    state: Arc<AppState>,
    op: OperatorIdentity,
    rule_id: String,
    applied: Arc<TokioMutex<bool>>,
}

#[async_trait::async_trait]
impl ApplyStep for DeleteRuleApply {
    async fn apply(&self, _pool: &sqlx::PgPool) -> Result<(), AgentumError> {
        apply_delete_rule(&self.state, &self.op.tenant_id, &self.rule_id).await?;
        *self.applied.lock().await = true;
        Ok(())
    }
}

/// Shared tenant-scoped delete core for `DELETE /alert-rules/:rule_id`. ONE
/// implementation, reached from both the fast-path [`DeleteRuleApply::apply`]
/// and the queued console-edit replay (C3-FIX-3 / F-50). The `is_system`
/// precondition is enforced at the handler boundary; a `rows_affected() == 0`
/// here means the row vanished between the precondition and the apply.
pub(crate) async fn apply_delete_rule(
    state: &AppState,
    tenant_id: &str,
    rule_id: &str,
) -> Result<(), AgentumError> {
    let res = sqlx::query(
        "DELETE FROM alert_rules \
         WHERE rule_id = $1 AND tenant_id = $2 AND is_system = FALSE",
    )
    .bind(rule_id)
    .bind(tenant_id)
    .execute(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    if res.rows_affected() == 0 {
        return Err(AgentumError::NotFound(format!(
            "alert rule '{rule_id}' not found for this tenant"
        )));
    }

    if let Err(e) = state
        .rule_registry
        .reload_tenant(&state.pool, tenant_id)
        .await
    {
        tracing::warn!(error = %e, "R25: local rule reload after DELETE failed");
    }
    notify_rule_peers(&state.pool, tenant_id).await;

    Ok(())
}

// ───── Revision-routing helpers ──────────────────────────────────────
//
// Mirror of the helper trio in `routes::policies` / `routes::mcp_servers` /
// `routes::addons`. Alert rules are tenant-scoped (no
// per-agent owner), so — like the policy / MCP path — we pick the
// tenant's earliest project-scoped agent as the revision row's carrier.
// The `diff_payload` tags the row with `op` so the future approver UI
// can render the actual rule change.

/// Parse the operator's tenant_id (a string on `OperatorIdentity`) into a
/// `Uuid`. Revisions tables are FK-typed `UUID`; no `SYSTEM_TENANT_ID_STR`
/// sentinel allowed.
fn parse_tenant_uuid_for_alert_rules(op: &OperatorIdentity) -> Result<Uuid, ApiError> {
    Uuid::parse_str(&op.tenant_id).map_err(|_| {
        ApiError(AgentumError::Config(format!(
            "operator tenant_id `{}` is not a UUID; revisions require a tenant-scoped key",
            op.tenant_id
        )))
    })
}

/// Pick the tenant's earliest project-scoped agent as the revision
/// carrier for tenant-scope alert-rule edits. Mirrors
/// `routes::mcp_servers::pick_tenant_representative_agent`.
async fn pick_tenant_representative_agent_for_alert_rules(
    pool: &sqlx::PgPool,
    tenant_id: Uuid,
) -> Result<(Uuid, Uuid), ApiError> {
    let row: Option<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT agent_id::uuid, project_id FROM agents \
          WHERE tenant_id = $1::text AND project_id IS NOT NULL \
          ORDER BY created_at ASC LIMIT 1",
    )
    .bind(tenant_id.to_string())
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;
    row.ok_or_else(|| {
        ApiError(AgentumError::Config(
            "no project-scoped agent exists in this tenant; create an agent + project \
             before mutating alert rules"
                .into(),
        ))
    })
}

/// Resolve the operator's actor pseudonym for the revision row's
/// `submitted_by` column. Mirrors `routes::mcp_servers::resolve_op_pseudonym`.
async fn resolve_op_pseudonym_for_alert_rules(
    state: &Arc<AppState>,
    tenant_uuid: Uuid,
    op: &OperatorIdentity,
) -> Result<Uuid, ApiError> {
    let dao = Arc::new(ActorPseudonymsDao::new(
        state.workspaces_pg_pool.clone(),
        state.revisions_cipher.clone(),
    ));
    resolve_actor_pseudonym(&dao, tenant_uuid, &op.email, Some(&op.email), None)
        .await
        .map_err(ApiError)
}

/// Merge the `ProposalOutcome` envelope (`outcome`, `revision_id`) with
/// handler-specific detail. Mirrors `routes::mcp_servers::outcome_response`
/// so the frontend toast pattern reads `revision_id` off the same
/// key regardless of which surface produced the response.
fn outcome_response(outcome: &ProposalOutcome, detail: serde_json::Value) -> serde_json::Value {
    let mut v = serde_json::to_value(outcome).unwrap_or_else(|_| serde_json::json!({}));
    if let Some(obj) = v.as_object_mut() {
        if let serde_json::Value::Object(detail_obj) = detail {
            for (k, val) in detail_obj {
                obj.insert(k, val);
            }
        }
    }
    v
}

/// POST /alert-rules/test — synthetic-event dry-run of the streaming
/// predicate. Body: `{ "rule": <PutRuleBody>, "event": { ... } }`.
/// Returns `{ "would_fire": bool }` — does NOT touch the DB or engine.
#[utoipa::path(
    post,
    path = "/alert-rules/test",
    tag = "alert-rules",
    responses((status = 200, description = "Dry-run result")),
)]
pub async fn test_rule(
    State(_state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    let rule_body: PutRuleBody = serde_json::from_value(
        body.get("rule")
            .cloned()
            .ok_or_else(|| ApiError(AgentumError::Config("missing 'rule' in test body".into())))?,
    )
    .map_err(|e| ApiError(AgentumError::Config(format!("bad 'rule': {e}"))))?;
    let event = body
        .get("event")
        .cloned()
        .ok_or_else(|| ApiError(AgentumError::Config("missing 'event' in test body".into())))?;

    let rule = assemble_rule("dry-run", &op, rule_body).map_err(ApiError)?;
    rule.validate().map_err(ApiError)?;

    let would_fire = agentum_lifecycle::rule_engine::dry_run_predicate(&rule, &event)
        .map_err(|e| ApiError(AgentumError::Config(e)))?;

    Ok(Json(serde_json::json!({ "would_fire": would_fire })))
}

/// Body for `POST /alert-rules/preview` — a draft rule plus an optional
/// recent-event window size. `rule` is the same `PutRuleBody` shape the
/// `/test` endpoint accepts (assembled + validated identically). `limit`
/// defaults to 50 and is hard-capped at 200 so a draft preview can never
/// pull an unbounded slice of `audit_events`.
#[derive(Debug, Deserialize)]
pub struct PreviewBody {
    /// The draft rule, same shape `POST /alert-rules/test` accepts.
    pub rule: serde_json::Value,
    /// How many of the most-recent tenant events to evaluate against.
    #[serde(default)]
    pub limit: Option<u32>,
}

/// Default recent-event window for `POST /alert-rules/preview`.
const PREVIEW_DEFAULT_LIMIT: u32 = 50;
/// Hard cap on the recent-event window for `POST /alert-rules/preview`.
const PREVIEW_MAX_LIMIT: u32 = 200;
/// Max sample events echoed back in a preview response.
const PREVIEW_MAX_SAMPLES: usize = 10;

/// POST /alert-rules/preview — server-authoritative "how many of my
/// recent events would this draft rule match" answer.
///
/// Replaces a hacky client-side fan-out (the dashboard used to issue up
/// to 50 `POST /alert-rules/test` calls per keystroke and silently
/// swallow per-call errors, so under rate-limiting the match count was
/// systematically wrong). This is **one** authoritative call: assemble +
/// validate the draft exactly as `test_rule` does, fetch the most-recent
/// `limit` tenant events through the existing `AuditStore::query`, and
/// run the **same** `dry_run_predicate` the `/test` path uses against
/// each event in one in-process loop. Either a correct count or a clean
/// error — never a partial/silent result.
///
/// Tenant is taken from `OperatorIdentity`, never a body/query param
/// (same cross-tenant posture as every other handler in this file).
#[utoipa::path(
    post,
    path = "/alert-rules/preview",
    tag = "alert-rules",
    responses(
        (status = 200, description = "Recent-log match summary for the draft rule"),
        (status = 422, description = "Malformed / invalid draft rule"),
    ),
)]
pub async fn preview_rule(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Json(body): Json<PreviewBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    // (1) Assemble + validate the draft EXACTLY as `test_rule` does — a
    // malformed/invalid draft is a 4xx (`AgentumError::Config` → 422),
    // never a 500. We additionally `compile()` it once here so a rule
    // that validates but cannot lower is rejected before we touch the
    // audit store, mirroring the `put_rule` validate→compile order.
    let rule_body: PutRuleBody = serde_json::from_value(body.rule)
        .map_err(|e| ApiError(AgentumError::Config(format!("bad 'rule': {e}"))))?;
    let rule = assemble_rule("preview", &op, rule_body).map_err(ApiError)?;
    rule.validate().map_err(ApiError)?;
    compile(&rule)
        .map_err(|e| ApiError(AgentumError::Config(format!("rule failed to compile: {e}"))))?;

    let limit = body
        .limit
        .unwrap_or(PREVIEW_DEFAULT_LIMIT)
        .clamp(1, PREVIEW_MAX_LIMIT);

    // (2) Fetch the most-recent `limit` tenant events via the existing
    // audit-query path (tenant-scoped, no agent/type/time filter, newest
    // first by the store's default ordering). A store failure surfaces as
    // an `AgentumError` (5xx) — we never silently return 0.
    let empty_dim: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let events = state
        .audit_store
        .query(
            Some(op.tenant_id.as_str()),
            None,
            None,
            &[], // alert-rule body-search does not filter on event_types.
            None,
            None,
            None,
            None,
            None,
            None, // alert-rule body-search does not filter on tool.
            &[],
            None, // alert-rule body-search is tenant-scoped; no narrowing.
            None,
            // V01a — alert-rule body-search does not narrow by dimension.
            &empty_dim,
            limit,
            0,
            // alert-rule body-search is tenant-scoped — don't widen
            // to include inbound SuperAdmin cross-tenant events.
            false,
            // LOG-R1c — this call site does not filter on facet columns.
            None,
            None,
            // SUC-UI-1a — alert-rule body-search does not filter on pivot columns.
            None,
            None,
            None,
            None,
        )
        .await
        .map_err(ApiError)?;

    if events.is_empty() {
        return Ok(Json(serde_json::json!({
            "matched": 0,
            "total": 0,
            "window": serde_json::Value::Null,
            "samples": [],
        })));
    }

    // (3) Evaluate the SAME predicate the `/test` path uses against each
    // fetched event, in ONE in-process loop (no N HTTP calls). Each event
    // is rendered to the JSON `AuditEvent` shape `dry_run_predicate`
    // expects (the core model's serde form).
    let mut matched = 0usize;
    let mut samples: Vec<serde_json::Value> = Vec::with_capacity(PREVIEW_MAX_SAMPLES);
    let mut oldest = events[0].ts;
    let mut newest = events[0].ts;
    for ev in &events {
        if ev.ts < oldest {
            oldest = ev.ts;
        }
        if ev.ts > newest {
            newest = ev.ts;
        }
        let ev_json = serde_json::to_value(ev).map_err(AgentumError::Serialization)?;
        let fired = agentum_lifecycle::rule_engine::dry_run_predicate(&rule, &ev_json)
            .map_err(|e| ApiError(AgentumError::Config(e)))?;
        if fired {
            matched += 1;
            if samples.len() < PREVIEW_MAX_SAMPLES {
                samples.push(serde_json::json!({
                    "event_id": ev.event_id,
                    "ts": ev.ts.to_rfc3339(),
                    "event_type": ev.event_type.to_string(),
                    "agent_id": ev.agent_id,
                    "tool": ev.tool,
                    "outcome": ev.outcome,
                    "resource": ev.resource,
                }));
            }
        }
    }

    Ok(Json(serde_json::json!({
        "matched": matched,
        "total": events.len(),
        "window": {
            "from": oldest.to_rfc3339(),
            "to": newest.to_rfc3339(),
        },
        "samples": samples,
    })))
}

/// Body for `POST /alert-rules/:rule_id/backtest` — the historical
/// window to replay the compiled rule over.
#[derive(Debug, Deserialize)]
pub struct BacktestBody {
    /// RFC3339 lower bound (inclusive).
    pub from: String,
    /// RFC3339 upper bound (inclusive).
    pub to: String,
}

/// Fetch one tenant-scoped rule and rebuild the typed [`AlertRule`].
/// Uses the **shared** `RULE_ROW_COLUMNS` projection + `decode_rule_row`
/// from `agentum-lifecycle` so this handler and the registry's
/// `fetch_rules` can never drift (R25 remediation #9 — they were
/// byte-identical copies). Returns the `is_system` projection
/// alongside the rule so callers that surface it to the JSON response
/// (e.g. `get_rule`) don't pay for a second SELECT.
async fn load_rule_with_system(
    state: &AppState,
    tenant_id: &str,
    rule_id: &str,
) -> Result<(AlertRule, bool), ApiError> {
    let row: Option<RuleRow> = sqlx::query_as::<_, RuleRow>(&format!(
        "SELECT {RULE_ROW_COLUMNS} FROM alert_rules \
         WHERE rule_id = $1 AND tenant_id = $2"
    ))
    .bind(rule_id)
    .bind(tenant_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(AgentumError::Database)?;

    let r = row.ok_or_else(|| {
        ApiError(AgentumError::NotFound(format!(
            "alert rule '{rule_id}' not found for this tenant"
        )))
    })?;

    let is_system = r.is_system != 0;
    let rule = decode_rule_row(r).map_err(ApiError)?;
    Ok((rule, is_system))
}

/// Back-compat helper for callers that only need the typed rule
/// (backtest, evidence reconstruction). Drops the `is_system` projection.
async fn load_rule(
    state: &AppState,
    tenant_id: &str,
    rule_id: &str,
) -> Result<AlertRule, ApiError> {
    let (rule, _is_system) = load_rule_with_system(state, tenant_id, rule_id).await?;
    Ok(rule)
}

/// POST /alert-rules/:rule_id/backtest — compile the stored rule to a
/// `ClickHousePlan` and replay it over `[from, to]` against historical
/// `audit_events`. Returns the would-fire count, the sample firing
/// windows, and an hourly sparkline (from `audit_hourly_mv`). Exact and
/// instant — no data movement. Tenant-scoped from the
/// authenticated operator identity, never a body/query param.
#[utoipa::path(
    post,
    path = "/alert-rules/{rule_id}/backtest",
    tag = "alert-rules",
    responses((status = 200, description = "Backtest result")),
)]
pub async fn backtest_rule(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(rule_id): Path<String>,
    Json(body): Json<BacktestBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    let from = chrono::DateTime::parse_from_rfc3339(&body.from)
        .map_err(|e| ApiError(AgentumError::Config(format!("bad 'from': {e}"))))?;
    let to = chrono::DateTime::parse_from_rfc3339(&body.to)
        .map_err(|e| ApiError(AgentumError::Config(format!("bad 'to': {e}"))))?;
    if to <= from {
        return Err(ApiError(AgentumError::Config(
            "'to' must be after 'from'".into(),
        )));
    }

    let rule = load_rule(&state, &op.tenant_id, &rule_id).await?;
    rule.validate().map_err(ApiError)?;
    let compiled = compile(&rule)
        .map_err(|e| ApiError(AgentumError::Config(format!("rule failed to compile: {e}"))))?;
    let plan = compiled.clickhouse.ok_or_else(|| {
        ApiError(AgentumError::Config(
            "rule has no ClickHouse plan to backtest".into(),
        ))
    })?;

    let ch = state.audit_store.clickhouse_client().ok_or_else(|| {
        ApiError(AgentumError::Config(
            "backtest requires the ClickHouse audit store".into(),
        ))
    })?;

    let from_epoch = from.timestamp();
    let to_epoch = to.timestamp();

    // The windowed metric over the whole [from, to] range. For a
    // count-like metric this is the would-fire magnitude; the boolean
    // "would it have fired" is `value >= threshold`.
    let observed = backtest_value(ch, &op.tenant_id, &plan, from_epoch, to_epoch)
        .await
        .map_err(ApiError)?;
    let sparkline = backtest_sparkline(ch, &op.tenant_id, from_epoch, to_epoch)
        .await
        .map_err(ApiError)?;

    // would_fire_count: for count/distinct, the integer magnitude; for
    // ratio/percentile metrics it is 1 iff the threshold is crossed.
    let crosses = observed >= plan.threshold;
    let would_fire_count = match plan.agg {
        agentum_lifecycle::rule_compiler::AggKind::Count
        | agentum_lifecycle::rule_compiler::AggKind::DistinctCount => {
            if crosses {
                observed.round().max(0.0) as i64
            } else {
                0
            }
        }
        _ => i64::from(crosses),
    };

    // sample_windows: the hourly buckets whose own event count alone
    // already meets the threshold (a coarse but exact "when would this
    // have been hot" sample drawn from the same MV the sparkline uses).
    let sample_windows: Vec<serde_json::Value> = sparkline
        .iter()
        .filter(|(_, c)| (*c as f64) >= plan.threshold)
        .take(20)
        .map(|(h, c)| serde_json::json!({ "hour": h, "events": c }))
        .collect();

    let hourly_sparkline: Vec<serde_json::Value> = sparkline
        .into_iter()
        .map(|(h, c)| serde_json::json!({ "hour": h, "events": c }))
        .collect();

    Ok(Json(serde_json::json!({
        "rule_id": rule_id,
        "from": body.from,
        "to": body.to,
        "observed": observed,
        "threshold": plan.threshold,
        "would_fire": crosses,
        "would_fire_count": would_fire_count,
        "sample_windows": sample_windows,
        "hourly_sparkline": hourly_sparkline,
    })))
}

/// Query for `GET /alert-rules/:rule_id/evidence` — the firing window
/// and a result cap. `from`/`to` are RFC3339 (400 on parse failure);
/// `limit` defaults to 100 and is capped at 500.
#[derive(Debug, Deserialize)]
pub struct EvidenceQuery {
    /// RFC3339 lower bound (inclusive) of the alert's firing window.
    pub from: String,
    /// RFC3339 upper bound (inclusive) of the alert's firing window.
    pub to: String,
    #[serde(default)]
    pub limit: Option<u32>,
}

/// GET /alert-rules/:rule_id/evidence — reconstruct the `audit_events`
/// rows matching the stored rule's compiled predicate within the given
/// firing window. **Approximate**: the engine's `occurrence_count`
/// stays authoritative; this endpoint is a best-effort "which events
/// were in this window" sample for the dashboard. Tenant-scoped from
/// the authenticated operator identity, never a body/query param.
#[utoipa::path(
    get,
    path = "/alert-rules/{rule_id}/evidence",
    tag = "alert-rules",
    responses(
        (status = 200, description = "Approximate matching audit events"),
        (status = 404, description = "No such rule for this tenant"),
    ),
)]
pub async fn rule_evidence(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Path(rule_id): Path<String>,
    axum::extract::Query(q): axum::extract::Query<EvidenceQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    let from = chrono::DateTime::parse_from_rfc3339(&q.from)
        .map_err(|e| ApiError(AgentumError::Config(format!("bad 'from': {e}"))))?;
    let to = chrono::DateTime::parse_from_rfc3339(&q.to)
        .map_err(|e| ApiError(AgentumError::Config(format!("bad 'to': {e}"))))?;
    if to < from {
        return Err(ApiError(AgentumError::Config(
            "'to' must not be before 'from'".into(),
        )));
    }
    let limit = q.limit.unwrap_or(100).min(500);

    // 404 if the rule does not exist for this tenant (same path as the
    // backtest handler).
    let rule = load_rule(&state, &op.tenant_id, &rule_id).await?;
    rule.validate().map_err(ApiError)?;
    let compiled = compile(&rule)
        .map_err(|e| ApiError(AgentumError::Config(format!("rule failed to compile: {e}"))))?;
    let plan = compiled.clickhouse.ok_or_else(|| {
        ApiError(AgentumError::Config(
            "rule has no ClickHouse plan to reconstruct evidence for".into(),
        ))
    })?;

    let ch = state.audit_store.clickhouse_client().ok_or_else(|| {
        ApiError(AgentumError::Config(
            "evidence reconstruction requires the ClickHouse audit store".into(),
        ))
    })?;

    let rows = reconstruct_rule_evidence(
        ch,
        &op.tenant_id,
        from.timestamp(),
        to.timestamp(),
        &plan.predicate_sql,
        limit,
        plan.data_plane,
    )
    .await
    .map_err(ApiError)?;

    let events: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|r| {
            // `detail` is a JSON string column — parse it to a value
            // when valid, otherwise echo the raw string (same posture
            // as the audit-query detail handling).
            let detail = serde_json::from_str::<serde_json::Value>(&r.detail)
                .unwrap_or(serde_json::Value::String(r.detail));
            // `ts` is unix seconds; render back to RFC3339 here so the
            // lifecycle helper stays free of chrono formatting.
            let ts = chrono::DateTime::from_timestamp(i64::from(r.ts), 0)
                .map(|d| d.to_rfc3339())
                .unwrap_or_default();
            serde_json::json!({
                "event_id": r.event_id,
                "ts": ts,
                "event_type": r.event_type,
                "agent_id": r.agent_id,
                "tool": r.tool,
                "outcome": r.outcome,
                "resource": r.resource,
                "detail": detail,
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "approximate": true,
        "note": "audit events matching the rule predicate within the alert's \
                 firing window — approximate; the engine's occurrence_count is \
                 authoritative",
        "window": { "from": q.from, "to": q.to },
        "rule_id": rule_id,
        "count_returned": events.len(),
        "events": events,
    })))
}

/// One predicate field the builder can target. `name`/`type` are the
/// machine contract; `label`/`description` are operator-facing. `enum`
/// fields additionally carry their closed value set so the frontend
/// renders a select rather than a free-text input (and never hard-codes
/// the list).
#[derive(Debug, Serialize)]
pub struct SchemaField {
    name: &'static str,
    /// One of `enum` / `number` / `id` / `string` — drives the input
    /// widget the builder renders for this field.
    #[serde(rename = "type")]
    kind: &'static str,
    label: &'static str,
    description: &'static str,
    /// Present only for `kind == "enum"`; the closed value set.
    #[serde(skip_serializing_if = "Option::is_none")]
    enum_values: Option<Vec<&'static str>>,
}

/// A `{value,label}` option pair (predicate ops / planes).
#[derive(Debug, Serialize)]
pub struct SchemaOption {
    value: &'static str,
    label: &'static str,
}

/// An aggregation metric the rule builder offers. `needs_arg` tells the
/// frontend whether to show the `metric_arg` input; `arg_label` labels it.
#[derive(Debug, Serialize)]
pub struct SchemaMetric {
    value: &'static str,
    label: &'static str,
    needs_arg: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    arg_label: Option<&'static str>,
}

/// One known `detail.<path>` predicate field for a specific event type.
/// `path` is the dotted `detail.` selector the validator accepts; the
/// rest is operator-facing metadata so the builder can offer a real
/// picker instead of a free-text box. Static — every key here is
/// VERIFIED against the corresponding Rust emit site (no invented keys).
#[derive(Debug, Serialize)]
pub struct DetailKey {
    path: &'static str,
    label: &'static str,
    #[serde(rename = "type")]
    kind: &'static str,
    desc: &'static str,
}

const fn dk(
    path: &'static str,
    label: &'static str,
    kind: &'static str,
    desc: &'static str,
) -> DetailKey {
    DetailKey {
        path,
        label,
        kind,
        desc,
    }
}

/// The common `detail` shape every `anomaly_*` rule emits (verified in
/// `crates/agentum-audit/src/anomaly.rs` — the `maybe_fire` payload:
/// `rule`, `principal`, `window_seconds`, `trigger_count`, plus a
/// rule-specific threshold/baseline). Listed once, reused per rule.
fn anomaly_detail_keys() -> Vec<DetailKey> {
    vec![
        dk(
            "detail.rule",
            "Anomaly rule",
            "string",
            "The anomaly rule name (== the event_type).",
        ),
        dk(
            "detail.principal",
            "Principal",
            "string",
            "Operator / agent that triggered the anomaly.",
        ),
        dk(
            "detail.window_seconds",
            "Window (seconds)",
            "number",
            "Detection window length.",
        ),
        dk(
            "detail.trigger_count",
            "Trigger count",
            "number",
            "Observed count that crossed the anomaly threshold.",
        ),
    ]
}

/// The full authoritative DSL catalog returned by
/// `GET /alert-rules/schema`.
#[derive(Debug, Serialize)]
pub struct AlertRuleSchema {
    /// The canonical `event_type` whitelist, sourced verbatim from
    /// `agentum_core::models::alert_rule::VALID_EVENT_TYPES` (single
    /// source of truth — never duplicated here).
    event_types: &'static [&'static str],
    fields: Vec<SchemaField>,
    /// Free-form JSON-path prefix; `detail.<path>` predicate fields are
    /// accepted by the validator (`is_whitelisted_field`).
    detail_prefix: &'static str,
    ops: Vec<SchemaOption>,
    metrics: Vec<SchemaMetric>,
    planes: Vec<SchemaOption>,
    /// R38 — orthogonal data-plane selector (cloud / endpoint / any).
    /// Distinct from `planes` (scheduling cadence — auto / streaming /
    /// scheduled): `data_planes` picks WHICH audit store the rule reads.
    data_planes: Vec<SchemaOption>,
    /// R25 — event-aware `detail.<path>` keys. Map of `event_type` →
    /// the structured `detail` keys that event type's Rust emit site
    /// actually populates, so the builder can offer a real picker for
    /// `detail.*` predicates instead of a blind free-text box. Purely
    /// additive metadata; every key is verified against the emit code.
    detail_keys: HashMap<&'static str, Vec<DetailKey>>,
}

/// GET /alert-rules/schema — the authoritative DSL catalog (event-type
/// whitelist, predicate fields + their input kinds, comparison ops,
/// aggregation metrics, evaluation planes). Static metadata: the
/// `event_types` list is the SAME `VALID_EVENT_TYPES` const the
/// validator enforces (imported, not duplicated, so the builder can
/// never drift from what the upsert boundary accepts). The scalar
/// field set mirrors the validator's `WHITELISTED_FIELDS`; the
/// `severity` / `outcome` enum value lists are static here (source:
/// the audit `Severity` SCREAMING_SNAKE scale and the
/// allow/deny/error outcome convention used across the audit store).
/// No tenant scoping is needed (the catalog is process-static) but the
/// same `Viewer` + `reject_scoped_key` gate as every sibling handler is
/// applied for posture parity.
#[utoipa::path(
    get,
    path = "/alert-rules/schema",
    tag = "alert-rules",
    responses((status = 200, description = "Authoritative alert-rule DSL catalog")),
)]
pub async fn rule_schema(
    State(_state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
) -> Result<Json<AlertRuleSchema>, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    reject_scoped_key(&op)?;

    let schema = AlertRuleSchema {
        event_types: VALID_EVENT_TYPES,
        fields: vec![
            SchemaField {
                name: "event_type",
                kind: "enum",
                label: "Event type",
                description: "The audit event type the rule matches on.",
                enum_values: Some(VALID_EVENT_TYPES.to_vec()),
            },
            SchemaField {
                name: "severity",
                kind: "enum",
                label: "Severity",
                description: "Audit-event severity level.",
                enum_values: Some(vec!["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]),
            },
            SchemaField {
                name: "outcome",
                kind: "enum",
                label: "Outcome",
                description: "Whether the governed action was allowed, denied, or errored. \
                              Note: the emitted set is heterogeneous because the gateway, \
                              MCP and SDK planes were authored independently — `deny` / \
                              `denied` / `blocked` / `error` all indicate a failing / \
                              refused action, so a \"failing\" detection rule should use \
                              `outcome in [deny,denied,blocked,error]`.",
                // Source: the actual `outcome` string literals emitted
                // across gateway/mcp/sdk emit sites (the audit store does
                // NOT normalize these). The list is
                // deliberately heterogeneous: `allow`/`allowed`,
                // `deny`/`denied`/`blocked`, `error`, plus the
                // observe-mode `usage` / `observed` markers.
                enum_values: Some(vec![
                    "allow", "deny", "denied", "blocked", "error", "usage", "observed", "allowed",
                ]),
            },
            SchemaField {
                name: "risk_score",
                kind: "number",
                label: "Risk score",
                description: "0.0–1.0",
                enum_values: None,
            },
            SchemaField {
                name: "agent_id",
                kind: "id",
                label: "Agent ID",
                description: "The agent that produced the event.",
                enum_values: None,
            },
            SchemaField {
                name: "tenant_id",
                kind: "id",
                label: "Tenant ID",
                description: "The tenant the event belongs to.",
                enum_values: None,
            },
            SchemaField {
                name: "user_id",
                kind: "string",
                label: "User ID",
                description: "The end-user associated with the event, if any.",
                enum_values: None,
            },
            SchemaField {
                name: "tool",
                kind: "string",
                label: "Tool",
                description: "The tool / MCP tool name involved in the event.",
                enum_values: None,
            },
            SchemaField {
                name: "resource",
                kind: "string",
                label: "Resource",
                description: "The resource the action targeted.",
                enum_values: None,
            },
        ],
        detail_prefix: "detail.",
        ops: vec![
            SchemaOption {
                value: "eq",
                label: "is",
            },
            SchemaOption {
                value: "neq",
                label: "is not",
            },
            SchemaOption {
                value: "in",
                label: "is any of",
            },
            SchemaOption {
                value: "not_in",
                label: "is none of",
            },
            SchemaOption {
                value: "contains",
                label: "contains",
            },
            SchemaOption {
                value: "regex",
                label: "matches regex",
            },
            // Numeric comparison operators (the granularity unlock).
            // The builder renders a number input; the operand is
            // finite-`f64`-validated at the upsert boundary.
            SchemaOption {
                value: "gt",
                label: "greater than",
            },
            SchemaOption {
                value: "gte",
                label: "greater than or equal",
            },
            SchemaOption {
                value: "lt",
                label: "less than",
            },
            SchemaOption {
                value: "lte",
                label: "less than or equal",
            },
        ],
        metrics: vec![
            SchemaMetric {
                value: "count",
                label: "Count of events",
                needs_arg: false,
                arg_label: None,
            },
            SchemaMetric {
                value: "distinct_count",
                label: "Distinct count of a field",
                needs_arg: true,
                arg_label: Some("Field to count unique values of"),
            },
            SchemaMetric {
                value: "avg_risk",
                label: "Average risk score",
                needs_arg: false,
                arg_label: None,
            },
            SchemaMetric {
                value: "deny_rate",
                label: "Deny rate (%)",
                needs_arg: false,
                arg_label: None,
            },
            SchemaMetric {
                value: "p_risk",
                label: "Risk percentile",
                needs_arg: true,
                arg_label: Some("Percentile 0–1 (e.g. 0.95)"),
            },
        ],
        planes: vec![
            SchemaOption {
                value: "auto",
                label: "Automatic (recommended)",
            },
            SchemaOption {
                value: "streaming",
                label: "Real-time streaming",
            },
            SchemaOption {
                value: "scheduled",
                label: "Scheduled query",
            },
        ],
        data_planes: vec![
            SchemaOption {
                value: "cloud",
                label: "Cloud (audit_events)",
            },
            SchemaOption {
                value: "endpoint",
                label: "Endpoint (endpoint_audit_events)",
            },
            SchemaOption {
                value: "any",
                label: "Any (UNION of cloud + endpoint)",
            },
        ],
        // Every key below is VERIFIED against the Rust emit site (R25
        // investigation — no invented keys):
        //  - llm_prompt_observed:        routes/sdk.rs (observe-prompt)
        //  - llm_call:                   gateway/src/proxy.rs (LlmCall)
        //  - llm_tool_call_*:            gateway/src/mitm_impl.rs
        //  - mcp_tool_call (observed):   mcp/src/mcp_mitm.rs
        //  - mcp_tool_call (dlp):        mcp/src/mcp_mitm.rs
        //  - mcp_tool_deny:              mcp/src/enforcer.rs + mcp_mitm.rs
        //  - policy_deny:                gateway/src/enforcer.rs
        //  - data_redacted:              gateway/src/enforcer.rs + mcp/src/enforcer.rs
        //  - tool_schema_filtered:       gateway/src/tool_filter.rs
        //  - anomaly_*:                  audit/src/anomaly.rs (common shape)
        detail_keys: HashMap::from([
            (
                "llm_prompt_observed",
                vec![
                    dk(
                        "detail.messages",
                        "Prompt messages",
                        "text",
                        "Truncated prompt text (SDK llm_prompt_observed only).",
                    ),
                    dk("detail.model", "Model", "string", "Requested model id."),
                    dk(
                        "detail.provider",
                        "Provider",
                        "string",
                        "LLM provider (openai / anthropic / …).",
                    ),
                    dk(
                        "detail.prompt_byte_count",
                        "Prompt size (bytes)",
                        "number",
                        "Total prompt size in bytes.",
                    ),
                    dk(
                        "detail.request_id",
                        "Request ID",
                        "string",
                        "SDK-supplied request correlation id.",
                    ),
                    dk(
                        "detail.tools_advertised",
                        "Tools advertised",
                        "text",
                        "Tool names the prompt advertised.",
                    ),
                    dk(
                        "detail.source",
                        "Source",
                        "string",
                        "Always `sdk_observe_prompt`.",
                    ),
                ],
            ),
            (
                "llm_call",
                vec![
                    dk("detail.model", "Model", "string", "Model used."),
                    dk(
                        "detail.input_tokens",
                        "Input tokens",
                        "number",
                        "Prompt token count.",
                    ),
                    dk(
                        "detail.output_tokens",
                        "Output tokens",
                        "number",
                        "Completion token count.",
                    ),
                    dk(
                        "detail.total_tokens",
                        "Total tokens",
                        "number",
                        "Total token usage.",
                    ),
                    dk(
                        "detail.cost_usd",
                        "Cost (USD)",
                        "number",
                        "Estimated request cost in USD.",
                    ),
                    dk(
                        "detail.latency_ms",
                        "Latency (ms)",
                        "number",
                        "Upstream LLM wall-clock latency.",
                    ),
                ],
            ),
            (
                "llm_tool_call_allowed",
                vec![
                    dk(
                        "detail.tool_call_id",
                        "Tool call ID",
                        "string",
                        "Provider tool-call id.",
                    ),
                    dk("detail.provider", "Provider", "string", "LLM provider."),
                    dk(
                        "detail.reason",
                        "Reason",
                        "text",
                        "Decision reason / DLP marker.",
                    ),
                    dk("detail.mode", "Mode", "string", "Enforcement mode."),
                    dk(
                        "detail.streaming",
                        "Streaming",
                        "string",
                        "Whether the call was streamed.",
                    ),
                ],
            ),
            (
                "llm_tool_call_blocked",
                vec![
                    dk(
                        "detail.tool_call_id",
                        "Tool call ID",
                        "string",
                        "Provider tool-call id.",
                    ),
                    dk(
                        "detail.rule_id",
                        "Rule ID",
                        "string",
                        "Blocking rule id (arg-blocklist gate).",
                    ),
                    dk("detail.alert", "Alert", "text", "Arg-redaction alert text."),
                    dk(
                        "detail.gate",
                        "Gate",
                        "string",
                        "Which gate blocked it (e.g. `arg_blocklist`).",
                    ),
                    dk("detail.provider", "Provider", "string", "LLM provider."),
                    dk("detail.reason", "Reason", "text", "Decision reason."),
                ],
            ),
            (
                "mcp_tool_call",
                vec![
                    dk(
                        "detail.gate",
                        "Gate",
                        "string",
                        "`mcp_observed` / `mcp_dlp` (which path emitted it).",
                    ),
                    dk(
                        "detail.tool_call_id",
                        "Tool call ID",
                        "string",
                        "MCP tool-call id.",
                    ),
                    dk(
                        "detail.reason",
                        "Reason",
                        "text",
                        "DLP decision reason (dlp gate only).",
                    ),
                    dk(
                        "detail.provider",
                        "Provider",
                        "string",
                        "MCP provider / server.",
                    ),
                    dk("detail.host", "Host", "string", "Destination host."),
                    dk(
                        "detail.mcp_method",
                        "MCP method",
                        "string",
                        "JSON-RPC method (enforcer allow path).",
                    ),
                    dk(
                        "detail.arguments_size_bytes",
                        "Arguments size (bytes)",
                        "number",
                        "Tool-call argument blob size (observed gate).",
                    ),
                ],
            ),
            (
                "mcp_tool_deny",
                vec![
                    dk(
                        "detail.mcp_method",
                        "MCP method",
                        "string",
                        "Denied JSON-RPC method.",
                    ),
                    dk("detail.reason", "Reason", "text", "Policy deny reason."),
                    dk(
                        "detail.gate",
                        "Gate",
                        "string",
                        "`mcp_gate3` (arg-redaction deny path).",
                    ),
                    dk(
                        "detail.tool_call_id",
                        "Tool call ID",
                        "string",
                        "MCP tool-call id (gate3 path).",
                    ),
                    dk("detail.host", "Host", "string", "Destination host."),
                ],
            ),
            (
                "policy_deny",
                vec![
                    dk("detail.reason", "Reason", "text", "Policy decision reason."),
                    dk(
                        "detail.advice",
                        "Advice",
                        "text",
                        "`@advice(...)` annotations (when present).",
                    ),
                ],
            ),
            (
                "data_redacted",
                vec![
                    dk(
                        "detail.classes",
                        "Data classes",
                        "text",
                        "Redacted data-classification field names.",
                    ),
                    dk(
                        "detail.mcp_method",
                        "MCP method",
                        "string",
                        "JSON-RPC method (MCP redaction path only).",
                    ),
                    dk(
                        "detail.phase",
                        "Phase",
                        "string",
                        "request / response side (gateway response path).",
                    ),
                ],
            ),
            (
                "tool_schema_filtered",
                vec![
                    dk(
                        "detail.reason",
                        "Reason",
                        "text",
                        "Why the tool schema was filtered.",
                    ),
                    dk(
                        "detail.provider",
                        "Provider",
                        "string",
                        "LLM provider the schema was filtered for.",
                    ),
                ],
            ),
            ("anomaly_auth_spike", anomaly_detail_keys()),
            ("anomaly_new_geo", anomaly_detail_keys()),
            ("anomaly_off_hours", anomaly_detail_keys()),
            ("anomaly_bulk_access", anomaly_detail_keys()),
            ("anomaly_privilege_escalation", anomaly_detail_keys()),
            ("anomaly_audit_dump", anomaly_detail_keys()),
            ("anomaly_policy_change_storm", anomaly_detail_keys()),
            ("anomaly_config_tamper", anomaly_detail_keys()),
        ]),
    };

    Ok(Json(schema))
}

pub fn router() -> axum::Router<Arc<AppState>> {
    use axum::routing::{delete, get, post, put};
    axum::Router::new()
        .route("/alert-rules", get(list_rules))
        .route("/alert-rules/schema", get(rule_schema))
        .route("/alert-rules/test", post(test_rule))
        .route("/alert-rules/preview", post(preview_rule))
        .route("/alert-rules/:rule_id", get(get_rule))
        .route("/alert-rules/:rule_id", put(put_rule))
        .route("/alert-rules/:rule_id", delete(delete_rule))
        .route("/alert-rules/:rule_id/backtest", post(backtest_rule))
        .route("/alert-rules/:rule_id/evidence", get(rule_evidence))
}
