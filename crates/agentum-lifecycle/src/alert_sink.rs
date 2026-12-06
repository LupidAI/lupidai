//! `AlertSink` — the thin "reuse everything downstream" layer.
//!
//! When a streaming rule crosses its threshold, the engine calls
//! [`AlertSink::fire`]. This:
//!
//! 1. Renders the rule's `action` templates with a **minimal allow-listed
//!    substitution** (`{{tenant_id}}`, `{{agent_id}}`,
//!    `{{occurrence_count}}`, `{{tool}}`, `{{rule_id}}`, `{{rule_name}}`,
//!    `{{customer_id}}`) with JSON/HTML escaping — no arbitrary expression
//!    evaluation, no breakout.
//! 2. Inserts into the **existing** `alerts` table via
//!    [`AlertNotifier::insert_with_dedup`], so the
//!    `u_alerts_open_dedup` partial unique index from migration 087 folds
//!    duplicate occurrences into one open row (bumping
//!    `occurrence_count`). The `alerts` table has no `source` column
//!    (migrations 006/087), so the spec's `source='tenant_rule'` marker
//!    is carried inside the `detail` JSON as `"source":"tenant_rule"`
//!    (queryable via `detail->>'source'`).
//! 3. Emits an audit event through the **existing** [`FlightRecorder`] so
//!    the existing `GET /alerts/events` SSE notifies the UI and the SIEM
//!    dispatcher fans out — zero new delivery infrastructure.

use std::sync::Arc;

use agentum_audit::FlightRecorder;
use agentum_core::models::alert_rule::Action;
use agentum_core::models::audit::{AuditEvent, AuditEventType};
use agentum_core::AgentumError;

use crate::notifier::{dedup_key_for, AlertNotifier};
use crate::suppression::{SuppressionEnvelope, SuppressionEvaluator};

/// The fields the engine knows when a rule fires; fed into the
/// allow-listed template substitution.
#[derive(Debug, Clone, Default)]
pub struct FireContext {
    pub tenant_id: String,
    pub agent_id: Option<String>,
    pub occurrence_count: i64,
    pub tool: Option<String>,
    /// The firing rule's operator-set `name`. Threaded so the
    /// `{{rule_name}}` placeholder in the UI's default templates renders
    /// the human label instead of literal `{{rule_name}}`. `None` ⇒ the
    /// placeholder substitutes to the empty string (same contract as a
    /// missing `{{agent_id}}` / `{{tool}}`).
    pub rule_name: Option<String>,
    /// R50 — the device the firing event came from, resolved at the
    /// engine layer (typically from the audit event's `device_id`).
    /// Propagated onto the `alerts.device_id` first-class column so the
    /// frontend firing-detail view renders the "Device:" row. `None`
    /// when the firing has no device dimension (SDK-plane, system rules).
    pub device_id: Option<uuid::Uuid>,
    /// Workspace/project scope of the firing, written onto the first-class
    /// `alerts.workspace_id`/`alerts.project_id` columns so the firing shows
    /// on the project- and workspace-scoped alert pages. Scheduled rules
    /// supply these from the rule's own scope; streaming fires supply them
    /// from the triggering event. `None` ⇒ tenant-wide firing.
    pub workspace_id: Option<uuid::Uuid>,
    pub project_id: Option<uuid::Uuid>,
    /// Free-form structured detail merged into the alert's `detail` JSON.
    pub detail: serde_json::Value,
}

/// Thin alert emitter. Holds only `Arc` handles to the existing notifier
/// and recorder — owns no new state, opens no new connections.
#[derive(Clone)]
pub struct AlertSink {
    notifier: Arc<AlertNotifier>,
    recorder: Arc<FlightRecorder>,
    /// Optional pool used **only** to reconcile the deduped alert row's
    /// `occurrence_count` column to the engine's true windowed count. The
    /// shared `AlertNotifier::insert_with_dedup` increments the column by
    /// one per call (it serves many non-windowed callers); a windowed
    /// rule's row must instead report how many in-window events backed the
    /// alert, which the engine already computes in
    /// [`FireContext::occurrence_count`]. `None` ⇒ skip reconciliation
    /// (column falls back to the per-fire increment).
    pool: Option<sqlx::AnyPool>,
    /// Optional suppression evaluator consulted on every fire. When a
    /// firing matches an active, non-expired tenant suppression rule the
    /// alert is diverted to `status = 'suppressed'` (forensic row only,
    /// no webhook, no audit-event fan-out / SSE / SIEM). `None` means no
    /// suppression — every fire reaches the open dedup path. Wired from
    /// `AppState::suppression_evaluator` (Z10 / R37).
    suppression: Option<Arc<SuppressionEvaluator>>,
    /// OPEN-45 (S04): optional SIEM dispatcher used to route a fired alert
    /// to the per-rule *named* sinks (`action.sinks`). `None` ⇒ no named-sink
    /// delivery (every existing rule has `sinks = []`, so this changes
    /// nothing for them). Wired from `AppState::siem_dispatcher`.
    sink_dispatcher: Option<Arc<crate::siem::SIEMDispatcher>>,
}

impl AlertSink {
    pub fn new(notifier: Arc<AlertNotifier>, recorder: Arc<FlightRecorder>) -> Self {
        Self {
            notifier,
            recorder,
            pool: None,
            suppression: None,
            sink_dispatcher: None,
        }
    }

    /// Attach a pool so [`AlertSink::fire`] can reconcile the deduped
    /// row's `occurrence_count` to the engine's windowed count.
    pub fn with_pool(mut self, pool: sqlx::AnyPool) -> Self {
        self.pool = Some(pool);
        self
    }

    /// Attach the suppression evaluator. A fire whose envelope matches an
    /// active suppression rule is written with `status = 'suppressed'` and
    /// never notified.
    pub fn with_suppression(mut self, evaluator: Arc<SuppressionEvaluator>) -> Self {
        self.suppression = Some(evaluator);
        self
    }

    /// OPEN-45 (S04): attach the SIEM dispatcher so [`AlertSink::fire`] fans a
    /// fired alert out to the rule's per-rule named sinks (`action.sinks`).
    pub fn with_sink_dispatcher(mut self, dispatcher: Arc<crate::siem::SIEMDispatcher>) -> Self {
        self.sink_dispatcher = Some(dispatcher);
        self
    }

    /// Render, persist (deduped), and emit one alert. Returns the alert
    /// row id. `rule_id` is recorded in the detail payload for traceback.
    pub async fn fire(
        &self,
        rule_id: &str,
        action: &Action,
        ctx: &FireContext,
    ) -> Result<String, AgentumError> {
        let title = render_template(&action.title_template, rule_id, ctx);
        // The dedup key template renders to a stable per-incident string
        // so repeat fires fold into the same open row via the notifier's
        // ON CONFLICT path. We pass it as the `resource` disambiguator
        // (the notifier hashes `(tenant, type, agent, resource)`), which
        // is exactly the lever `dedup_key_for` exposes.
        //
        // The rendered template is the *operator-declared* dedup identity
        // for a windowed rule and deliberately spans agents (a "tool_call
        // surge for {{tenant_id}}" rule must fold the surge into ONE row
        // regardless of which agent fired each event). `dedup_key_for`
        // also mixes in `agent_id`, so we must NOT feed it a per-event
        // agent — that would split one logical incident into one row per
        // agent. The triggering agent is still preserved in `detail`.
        let dedup_resource = render_template(&action.dedup_key_template, rule_id, ctx);

        let severity = normalize_severity(&action.severity);

        // Suppression gate (Z10 / R37). Consult the in-memory evaluator
        // with the minimal envelope. A match diverts the alert to a
        // `suppressed`-status forensic row and short-circuits before any
        // webhook / audit-event fan-out so the operator is never paged.
        if let Some(evaluator) = self.suppression.as_ref() {
            let env = SuppressionEnvelope {
                tenant_id: &ctx.tenant_id,
                alert_type: &action.alert_type,
                severity: &severity,
                agent_id: ctx.agent_id.as_deref(),
                tool: ctx.tool.as_deref(),
                rule_id: Some(rule_id),
                // F-28 — thread the firing's scope so a workspace/project
                // scoped suppression rule only silences a matching-scope
                // alert instead of applying tenant-wide.
                workspace_id: ctx.workspace_id,
                project_id: ctx.project_id,
            };
            if let Some(suppressed_by) = evaluator.first_match(&env) {
                let mut sup_detail = ctx.detail.clone();
                if !sup_detail.is_object() {
                    sup_detail = serde_json::json!({});
                }
                if let Some(obj) = sup_detail.as_object_mut() {
                    obj.insert(
                        "source".to_string(),
                        serde_json::Value::String("tenant_rule".to_string()),
                    );
                    obj.insert(
                        "rule_id".to_string(),
                        serde_json::Value::String(rule_id.to_string()),
                    );
                    obj.insert(
                        "occurrence_count".to_string(),
                        serde_json::Value::from(ctx.occurrence_count),
                    );
                    obj.insert(
                        "suppressed_by".to_string(),
                        serde_json::Value::String(suppressed_by.to_string()),
                    );
                }
                let tenant_override = if ctx.tenant_id.is_empty() {
                    None
                } else {
                    Some(ctx.tenant_id.as_str())
                };
                let alert_id = self
                    .notifier
                    .insert_suppressed(
                        &severity,
                        &title,
                        &action.alert_type,
                        ctx.agent_id.as_deref(),
                        tenant_override,
                        &dedup_resource,
                        sup_detail,
                    )
                    .await?;
                tracing::info!(
                    alert_id = %alert_id,
                    rule_id,
                    suppressed_by = %suppressed_by,
                    tenant_id = %ctx.tenant_id,
                    "Z10: alert suppressed by rule; not notified"
                );
                return Ok(alert_id);
            }
        }

        let mut detail = ctx.detail.clone();
        if !detail.is_object() {
            detail = serde_json::json!({});
        }
        if let Some(obj) = detail.as_object_mut() {
            // `source` marker — the `alerts` table has no `source` column,
            // so it lives in `detail` (migration 087 has none).
            obj.insert(
                "source".to_string(),
                serde_json::Value::String("tenant_rule".to_string()),
            );
            obj.insert(
                "rule_id".to_string(),
                serde_json::Value::String(rule_id.to_string()),
            );
            obj.insert(
                "occurrence_count".to_string(),
                serde_json::Value::from(ctx.occurrence_count),
            );
        }

        let tenant_override = if ctx.tenant_id.is_empty() {
            None
        } else {
            Some(ctx.tenant_id.as_str())
        };
        // Dedup identity is the rendered template only (see above) — pass
        // no agent so cross-agent fires fold into one open row.
        let dedup_agent_id: Option<&str> = None;

        // 2026-06-03 plan Task 1.3 — promote `rule_id` onto the
        // first-class column (mig 147) when the rule id parses as a
        // UUID. Malformed / legacy non-UUID rule ids fall through to
        // NULL exactly like the REST INSERT site. workspace_id /
        // project_id are not known at this layer (the engine's
        // `CompiledRule` doesn't carry them yet — Task 1.4+ on the plan);
        // pass `None` and keep the dashboard's two-hop join path until
        // that scope plumbing lands.
        let rule_id_uuid = uuid::Uuid::parse_str(rule_id).ok();
        let alert_id = self
            .notifier
            .insert_with_dedup(
                &severity,
                &title,
                &action.alert_type,
                dedup_agent_id,
                tenant_override,
                &dedup_resource,
                detail.clone(),
                rule_id_uuid,
                ctx.workspace_id,
                ctx.project_id,
                // R50 — engine fire path: propagate the firing event's
                // device_id from the FireContext (the rule runner resolves
                // it from the audit event before calling `fire`). Legacy
                // SDK-plane / system-rule fires that don't carry a device
                // dimension pass `None` and the column stays NULL.
                ctx.device_id,
            )
            .await?;

        // Reconcile the deduped row's `occurrence_count` column to the
        // engine's true windowed count. `insert_with_dedup` bumps the
        // column by exactly one per fire (it serves many non-windowed
        // callers and we must not change that shared path), but a windowed
        // rule's alert must report how many in-window events backed it.
        // `GREATEST` is monotonic so out-of-order fires never lower it.
        if ctx.occurrence_count > 1 {
            if let Some(pool) = self.pool.as_ref() {
                let tenant_for_key = tenant_override.unwrap_or(agentum_core::SYSTEM_TENANT_ID_STR);
                // F-51 — must mirror the dedup grain used by
                // `insert_with_dedup` (which folds in the customer dimension
                // from `detail.dim_customer_id`) so the reconcile UPDATE targets
                // the exact row that was just upserted.
                let customer_for_key = detail
                    .get("dim_customer_id")
                    .and_then(|v| v.as_str())
                    .filter(|c| !c.is_empty());
                let dedup_key = dedup_key_for(
                    tenant_for_key,
                    &action.alert_type,
                    dedup_agent_id,
                    None,
                    &dedup_resource,
                    customer_for_key,
                );
                if let Err(e) = sqlx::query(
                    "UPDATE alerts \
                     SET occurrence_count = GREATEST(occurrence_count, $1) \
                     WHERE tenant_id = $2 AND dedup_key = $3 \
                       AND status IN ('open','investigating')",
                )
                .bind(ctx.occurrence_count)
                .bind(tenant_for_key)
                .bind(&dedup_key)
                .execute(pool)
                .await
                {
                    tracing::warn!(
                        error = %e,
                        alert_id = %alert_id,
                        "failed to reconcile windowed occurrence_count; \
                         row keeps the per-fire increment"
                    );
                }
            }
        }

        // Emit an audit event so the existing SSE + SIEM dispatcher fan
        // out. `event_type` comes from the rule's action; fall back to
        // OperationalAlert for an unknown string (never panic).
        let event_type = action
            .alert_type
            .parse::<AuditEventType>()
            .unwrap_or(AuditEventType::OperationalAlert);
        let severity_enum = Some(event_type.default_severity());
        let classification = Some(event_type.default_classification());
        let audit = AuditEvent {
            event_type,
            tenant_id: ctx.tenant_id.clone(),
            agent_id: ctx.agent_id.clone().unwrap_or_default(),
            actor: "system:tenant_rule_engine".into(),
            tool: ctx.tool.clone().unwrap_or_default(),
            resource: format!("alert_rule://{rule_id}"),
            outcome: "alert".into(),
            rule_id: Some(rule_id.to_string()),
            detail,
            severity: severity_enum,
            classification,
            ..AuditEvent::default()
        };
        self.recorder.emit(audit).await;

        // OPEN-45 (S04): route to the rule's per-rule named sinks (S01 Slack
        // / S02 syslog / S03 webhook). Suppressed alerts returned early above
        // and never reach here, so a suppressed fire is never delivered to a
        // sink. Fire-and-forget: `dispatch_to_named_sink` spawns and never
        // surfaces errors onto this hot path.
        if let Some(dispatcher) = self.sink_dispatcher.as_ref() {
            if !action.sinks.is_empty() {
                let trigger = crate::siem::NotificationTrigger::LifecycleAlert(
                    crate::siem::LifecycleAlertEvent {
                        tenant_id: ctx.tenant_id.clone(),
                        agent_id: ctx.agent_id.clone().unwrap_or_default(),
                        event: action.alert_type.clone(),
                        actor: "system:rule_engine".into(),
                        reason: title.clone(),
                        timestamp: chrono::Utc::now(),
                    },
                );
                for sink_name in &action.sinks {
                    // NotificationTrigger derives Clone (siem/mod.rs).
                    dispatcher.dispatch_to_named_sink(&ctx.tenant_id, sink_name, trigger.clone());
                }
            }
        }

        Ok(alert_id)
    }
}

/// Map an arbitrary rule-supplied severity string onto the three-level
/// scale the `alerts` table CHECK constraint (migration 026) accepts:
/// `info` / `warning` / `critical`. Unknown → `warning` (fail-loud-ish:
/// surfaced, not silently dropped).
fn normalize_severity(raw: &str) -> String {
    match raw.to_ascii_lowercase().as_str() {
        "critical" | "high" => "critical",
        "info" | "low" | "debug" => "info",
        _ => "warning",
    }
    .to_string()
}

/// Minimal allow-listed template substitution. Only the eight documented
/// placeholders are replaced; everything else is left verbatim. Values
/// are escaped so a tool/agent name containing `<`, `>`, `&`, `"`, `'`,
/// or `{` cannot break the surrounding alert title or smuggle markup
/// into a downstream HTML/JSON consumer.
///
/// `{{rule_id}}` / `{{rule_name}}` were previously NOT substituted, so
/// the dashboard's own default templates (which use both) rendered them
/// literally in fired alerts. `rule_id` is always known at
/// the `fire()` boundary; `rule_name` is threaded via
/// [`FireContext::rule_name`] (empty string when the caller did not plumb
/// it — same contract as a missing `{{agent_id}}`).
///
/// `{{customer_id}}` (F-51) resolves the firing's end-customer from the
/// fire context's customer dimension (`detail.dim_customer_id`, stamped by
/// `build_fire_context`'s `merge_dimensions_into_detail`). It lets an
/// operator write `dedup_key_template = "{{tenant_id}}:{{rule_id}}:{{customer_id}}"`
/// for an explicit per-customer grain; the customer dimension is also folded
/// into the dedup key by default (see `dedup_key_for`), so this token is for
/// rendering titles / explicit templates. Empty when the event carries no
/// customer dimension (same contract as a missing `{{agent_id}}`).
///
/// `{{device_id}}` (R17) resolves the firing's device from
/// [`FireContext::device_id`] (`detail.device_id`, or `resource_id` for the
/// `device_*` lifecycle events). Device-scoped rules need it in their dedup
/// key: device events carry no agent, so a `{{agent_id}}`-keyed template
/// folds every device into one alert. Empty when the firing has no device.
fn render_template(template: &str, rule_id: &str, ctx: &FireContext) -> String {
    let mut out = template.to_string();
    let customer_id = ctx
        .detail
        .get("dim_customer_id")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let device_id = ctx.device_id.map(|d| d.to_string()).unwrap_or_default();
    let subs: [(&str, String); 8] = [
        ("{{tenant_id}}", escape(&ctx.tenant_id)),
        (
            "{{agent_id}}",
            escape(ctx.agent_id.as_deref().unwrap_or("")),
        ),
        ("{{occurrence_count}}", ctx.occurrence_count.to_string()),
        ("{{tool}}", escape(ctx.tool.as_deref().unwrap_or(""))),
        ("{{rule_id}}", escape(rule_id)),
        (
            "{{rule_name}}",
            escape(ctx.rule_name.as_deref().unwrap_or("")),
        ),
        ("{{customer_id}}", escape(customer_id)),
        ("{{device_id}}", escape(&device_id)),
    ];
    for (needle, value) in subs {
        out = out.replace(needle, &value);
    }
    out
}

/// HTML/JSON-safe escaping for substituted values.
fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            '{' => out.push_str("&#x7b;"),
            '}' => out.push_str("&#x7d;"),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notifier::AlertNotifier;
    use crate::suppression::SuppressionEvaluator;
    use agentum_audit::DbAuditStore;
    use agentum_core::models::alert_rule::Action;
    use chrono::Utc;
    use uuid::Uuid;

    /// Spin up an isolated Postgres schema with the `alerts` +
    /// `suppression_rules` tables the sink + evaluator touch. Mirrors the
    /// notifier test harness so the in-test sink behaves like production.
    async fn sink_test_pool() -> sqlx::AnyPool {
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .unwrap();
        let schema = format!("test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(&format!("SET search_path TO \"{schema}\""))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS alerts (
                alert_id TEXT PRIMARY KEY,
                ts TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                tenant_id TEXT NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001',
                agent_id TEXT,
                alert_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                detail TEXT DEFAULT '{}',
                acked INTEGER DEFAULT 0,
                acked_by TEXT,
                acked_at TEXT,
                status TEXT NOT NULL DEFAULT 'open'
                    CHECK (status IN ('open','investigating','resolved','false_positive','suppressed')),
                incident_id TEXT,
                assigned_to TEXT,
                first_seen_at TEXT,
                last_seen_at TEXT,
                occurrence_count INTEGER NOT NULL DEFAULT 1,
                dedup_key TEXT,
                -- First-class scope/identity columns the open-path
                -- `insert_with_dedup` writes via `NULLIF($N,'')::uuid`
                -- (real schema: `rule_id` mig 180, `device_id` mig 145,
                -- `workspace_id`/`project_id` the WS/projects work). Typed
                -- UUID so the `::uuid` casts land exactly as in production;
                -- the suppressed-path insert leaves them NULL.
                rule_id UUID,
                workspace_id UUID,
                project_id UUID,
                device_id UUID
            )",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "CREATE UNIQUE INDEX IF NOT EXISTS u_alerts_open_dedup \
                ON alerts (tenant_id, dedup_key) \
                WHERE status IN ('open','investigating')",
        )
        .execute(&pool)
        .await
        .unwrap();
        // Minimal suppression_rules table the evaluator reads. Mirrors the
        // columns migration 159 declares (typed loosely for the AnyPool /
        // SQLite-compatible path; the evaluator reads everything as text).
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS suppression_rules (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                scope_kind TEXT NOT NULL DEFAULT 'tenant',
                scope_id TEXT,
                criteria TEXT NOT NULL DEFAULT '{}',
                created_by TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                expires_at TEXT,
                is_active BOOLEAN NOT NULL DEFAULT true
            )",
        )
        .execute(&pool)
        .await
        .unwrap();
        pool
    }

    async fn insert_suppression_rule(pool: &sqlx::AnyPool, tenant: &str, criteria_json: &str) {
        sqlx::query(
            "INSERT INTO suppression_rules \
             (id, tenant_id, scope_kind, scope_id, criteria, created_by, created_at, expires_at, is_active) \
             VALUES ($1, $2, 'tenant', NULL, $3, 'op@example.com', $4, NULL, true)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(tenant)
        .bind(criteria_json)
        .bind(Utc::now().to_rfc3339())
        .execute(pool)
        .await
        .unwrap();
    }

    fn fire_action(alert_type: &str) -> Action {
        Action {
            alert_type: alert_type.to_string(),
            severity: "warning".to_string(),
            title_template: "{{rule_name}} fired".to_string(),
            dedup_key_template: "{{tenant_id}}:{{rule_id}}".to_string(),
            suppress_system: false,
            sinks: vec![],
        }
    }

    fn sink_ctx(tenant: &str) -> FireContext {
        FireContext {
            tenant_id: tenant.to_string(),
            agent_id: Some("agent-7".into()),
            occurrence_count: 3,
            tool: Some("bash".into()),
            rule_name: Some("My Rule".into()),
            detail: serde_json::json!({"k": "v"}),
            device_id: None,
            workspace_id: None,
            project_id: None,
        }
    }

    async fn status_of(pool: &sqlx::AnyPool, alert_id: &str) -> String {
        sqlx::query_scalar::<_, String>("SELECT status FROM alerts WHERE alert_id = $1")
            .bind(alert_id)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    /// A fire whose envelope matches an active suppression rule is diverted
    /// to a `suppressed`-status row — never `open` — so it is not delivered
    /// down the open dedup / notify path.
    #[tokio::test]
    async fn matching_fire_is_diverted_to_suppressed() {
        let pool = sink_test_pool().await;
        let tenant = "t-suppress";
        // Suppress every `policy_deny` alert in this tenant.
        insert_suppression_rule(&pool, tenant, r#"{"alert_type":"policy_deny"}"#).await;

        let evaluator = Arc::new(SuppressionEvaluator::new(pool.clone()));
        evaluator.reload_all().await.unwrap();
        assert_eq!(evaluator.loaded_count(), 1);

        let notifier = Arc::new(AlertNotifier::new(pool.clone(), None));
        let recorder = Arc::new(FlightRecorder::new(Arc::new(DbAuditStore::new(
            pool.clone(),
        ))));
        let sink = AlertSink::new(notifier, recorder)
            .with_pool(pool.clone())
            .with_suppression(evaluator);

        let alert_id = sink
            .fire("rule-1", &fire_action("policy_deny"), &sink_ctx(tenant))
            .await
            .unwrap();

        assert_eq!(status_of(&pool, &alert_id).await, "suppressed");
        // Forensic marker present.
        let detail: String = sqlx::query_scalar("SELECT detail FROM alerts WHERE alert_id = $1")
            .bind(&alert_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(detail.contains("suppressed_by"), "detail={detail}");
    }

    /// A fire whose envelope does NOT match any active rule fires normally:
    /// the row lands `open`.
    #[tokio::test]
    async fn non_matching_fire_lands_open() {
        let pool = sink_test_pool().await;
        let tenant = "t-suppress";
        // Rule targets a different alert_type, so our fire does not match.
        insert_suppression_rule(&pool, tenant, r#"{"alert_type":"other_type"}"#).await;

        let evaluator = Arc::new(SuppressionEvaluator::new(pool.clone()));
        evaluator.reload_all().await.unwrap();

        let notifier = Arc::new(AlertNotifier::new(pool.clone(), None));
        let recorder = Arc::new(FlightRecorder::new(Arc::new(DbAuditStore::new(
            pool.clone(),
        ))));
        let sink = AlertSink::new(notifier, recorder)
            .with_pool(pool.clone())
            .with_suppression(evaluator);

        let alert_id = sink
            .fire("rule-1", &fire_action("policy_deny"), &sink_ctx(tenant))
            .await
            .unwrap();

        assert_eq!(status_of(&pool, &alert_id).await, "open");
    }

    async fn customer_of(pool: &sqlx::AnyPool, alert_id: &str) -> Option<String> {
        let detail: String = sqlx::query_scalar("SELECT detail FROM alerts WHERE alert_id = $1")
            .bind(alert_id)
            .fetch_one(pool)
            .await
            .unwrap();
        serde_json::from_str::<serde_json::Value>(&detail)
            .ok()
            .and_then(|v| {
                v.get("dim_customer_id")
                    .and_then(|c| c.as_str())
                    .map(|s| s.to_string())
            })
    }

    async fn occurrence_of(pool: &sqlx::AnyPool, alert_id: &str) -> i64 {
        sqlx::query_scalar::<_, i64>("SELECT occurrence_count FROM alerts WHERE alert_id = $1")
            .bind(alert_id)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    /// F-51 — two fires for the SAME rule/agent/tool (identical rendered
    /// dedup template `{{tenant_id}}:{{rule_id}}`) but DIFFERENT
    /// `dim_customer_id` must become TWO distinct firing rows, each keeping
    /// its own customer in `detail` (no last-writer clobber). Pre-fix they
    /// collapsed into ONE row with `occurrence_count = 2` and the
    /// most-recent customer.
    #[tokio::test]
    async fn distinct_customers_do_not_collapse_into_one_firing() {
        let pool = sink_test_pool().await;
        let tenant = "t-cust";

        let notifier = Arc::new(AlertNotifier::new(pool.clone(), None));
        let recorder = Arc::new(FlightRecorder::new(Arc::new(DbAuditStore::new(
            pool.clone(),
        ))));
        let sink = AlertSink::new(notifier, recorder).with_pool(pool.clone());

        let mut ctx_a = sink_ctx(tenant);
        ctx_a.detail = serde_json::json!({"dim_customer_id": "acme-corp"});
        let mut ctx_b = sink_ctx(tenant);
        ctx_b.detail = serde_json::json!({"dim_customer_id": "bigco"});

        let id_a = sink
            .fire("rule-1", &fire_action("policy_deny"), &ctx_a)
            .await
            .unwrap();
        let id_b = sink
            .fire("rule-1", &fire_action("policy_deny"), &ctx_b)
            .await
            .unwrap();

        // Distinct customers ⇒ distinct firing rows.
        assert_ne!(
            id_a, id_b,
            "per-customer blocks must not merge into one firing"
        );
        // Each row keeps its own customer — no last-writer clobber.
        assert_eq!(
            customer_of(&pool, &id_a).await.as_deref(),
            Some("acme-corp")
        );
        assert_eq!(customer_of(&pool, &id_b).await.as_deref(), Some("bigco"));
        // Neither row absorbed the other's fire. Each reconciles to its own
        // windowed count (`sink_ctx.occurrence_count = 3`); a collapse would
        // have produced one row carrying both fires.
        assert_eq!(occurrence_of(&pool, &id_a).await, 3);
        assert_eq!(occurrence_of(&pool, &id_b).await, 3);
    }

    /// F-51 regression guard — a repeat fire for the SAME customer (same
    /// rendered dedup template + same `dim_customer_id`) still merges into the
    /// one open row (occurrence_count bumps), and the original customer is
    /// preserved (detail = the first firing's, not clobbered).
    #[tokio::test]
    async fn same_customer_repeat_fire_merges_and_preserves_customer() {
        let pool = sink_test_pool().await;
        let tenant = "t-cust-merge";

        let notifier = Arc::new(AlertNotifier::new(pool.clone(), None));
        let recorder = Arc::new(FlightRecorder::new(Arc::new(DbAuditStore::new(
            pool.clone(),
        ))));
        let sink = AlertSink::new(notifier, recorder).with_pool(pool.clone());

        let mut ctx1 = sink_ctx(tenant);
        ctx1.occurrence_count = 1;
        ctx1.detail = serde_json::json!({"dim_customer_id": "acme-corp", "seq": 1});
        let mut ctx2 = sink_ctx(tenant);
        ctx2.occurrence_count = 1;
        ctx2.detail = serde_json::json!({"dim_customer_id": "acme-corp", "seq": 2});

        let id1 = sink
            .fire("rule-1", &fire_action("policy_deny"), &ctx1)
            .await
            .unwrap();
        let id2 = sink
            .fire("rule-1", &fire_action("policy_deny"), &ctx2)
            .await
            .unwrap();

        // Same customer ⇒ same open row (merge), occurrence bumped to 2.
        assert_eq!(id1, id2, "same-customer repeat must merge into one row");
        assert_eq!(occurrence_of(&pool, &id1).await, 2);
        // Original firing's detail is preserved on conflict (F-51): customer
        // intact and the first occurrence's `seq` retained, not clobbered.
        let detail: String = sqlx::query_scalar("SELECT detail FROM alerts WHERE alert_id = $1")
            .bind(&id1)
            .fetch_one(&pool)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&detail).unwrap();
        assert_eq!(
            v.get("dim_customer_id").and_then(|c| c.as_str()),
            Some("acme-corp")
        );
        assert_eq!(
            v.get("seq").and_then(|s| s.as_i64()),
            Some(1),
            "merged row must keep the original firing's detail, not the last writer's"
        );
    }

    fn ctx() -> FireContext {
        FireContext {
            tenant_id: "t1".into(),
            agent_id: Some("agent-7".into()),
            occurrence_count: 6,
            tool: Some("bash".into()),
            rule_name: Some("My Rule".into()),
            device_id: None,
            workspace_id: None,
            project_id: None,
            detail: serde_json::json!({"k": "v"}),
        }
    }

    #[test]
    fn substitutes_allowlisted_placeholders() {
        let t = "{{tenant_id}}:{{agent_id}}:{{tool}}:{{occurrence_count}}";
        assert_eq!(render_template(t, "rule-9", &ctx()), "t1:agent-7:bash:6");
    }

    /// `{{rule_id}}` and `{{rule_name}}` (used by the UI's
    /// own default templates) must now substitute; the other four tokens
    /// keep working unchanged in the same render.
    #[test]
    fn substitutes_rule_id_and_rule_name() {
        let t = "[{{rule_id}}] {{rule_name}} fired for {{tenant_id}} ({{occurrence_count}})";
        assert_eq!(
            render_template(t, "rule-42", &ctx()),
            "[rule-42] My Rule fired for t1 (6)"
        );
    }

    /// `{{rule_name}}` with no name plumbed renders empty (same contract
    /// as a missing `{{agent_id}}` / `{{tool}}`), never literal.
    #[test]
    fn rule_name_absent_renders_empty_not_literal() {
        let mut c = ctx();
        c.rule_name = None;
        let rendered = render_template("name=[{{rule_name}}] id=[{{rule_id}}]", "r1", &c);
        assert_eq!(rendered, "name=[] id=[r1]");
        assert!(!rendered.contains("{{rule_name}}"), "got {rendered}");
    }

    #[test]
    fn leaves_unknown_placeholders_verbatim() {
        let t = "{{tenant_id}} {{secret}} {{ env }}";
        assert_eq!(
            render_template(t, "rule-9", &ctx()),
            "t1 {{secret}} {{ env }}"
        );
    }

    /// F-51 — `{{customer_id}}` resolves from the fire context's customer
    /// dimension (`detail.dim_customer_id`), so an operator can express an
    /// explicit per-customer dedup grain.
    #[test]
    fn substitutes_customer_id_from_detail_dimension() {
        let mut c = ctx();
        c.detail = serde_json::json!({"dim_customer_id": "acme-corp"});
        assert_eq!(
            render_template("{{tenant_id}}:{{rule_id}}:{{customer_id}}", "rule-9", &c),
            "t1:rule-9:acme-corp"
        );
    }

    /// `{{customer_id}}` with no customer dimension renders empty (same
    /// contract as a missing `{{agent_id}}`), never literal.
    /// R17 — `{{device_id}}` renders the firing's device so a device rule's
    /// dedup key is per device, and renders empty (never literal) without one.
    #[test]
    fn device_id_placeholder_renders_the_firing_device() {
        let mut c = ctx();
        let dev = uuid::Uuid::parse_str("5f2b408d-85f5-4bd6-b744-d7a8e68515ef").unwrap();
        c.device_id = Some(dev);
        assert_eq!(
            render_template(
                "{{tenant_id}}:device_audit_chain_gap:{{device_id}}",
                "r1",
                &c
            ),
            "t1:device_audit_chain_gap:5f2b408d-85f5-4bd6-b744-d7a8e68515ef"
        );
        assert_eq!(render_template("d=[{{device_id}}]", "r1", &ctx()), "d=[]");
    }

    #[test]
    fn customer_id_absent_renders_empty_not_literal() {
        let rendered = render_template("c=[{{customer_id}}]", "r1", &ctx());
        assert_eq!(rendered, "c=[]");
        assert!(!rendered.contains("{{customer_id}}"), "got {rendered}");
    }

    #[test]
    fn escapes_markup_in_values() {
        let mut c = ctx();
        c.tool = Some("<script>alert('x')</script>".into());
        let rendered = render_template("{{tool}}", "rule-9", &c);
        assert!(!rendered.contains("<script>"), "got {rendered}");
        assert!(rendered.contains("&lt;script&gt;"), "got {rendered}");
    }

    #[test]
    fn severity_maps_to_alerts_check_constraint() {
        assert_eq!(normalize_severity("CRITICAL"), "critical");
        assert_eq!(normalize_severity("High"), "critical");
        assert_eq!(normalize_severity("warning"), "warning");
        assert_eq!(normalize_severity("low"), "info");
        assert_eq!(normalize_severity("totally-bogus"), "warning");
    }

    // ---- template-injection hardening ----

    /// A hostile `title_template` cannot inject HTML/`<script>` even when
    /// it embeds markup directly: only the four allow-listed `{{...}}`
    /// placeholders are substituted, every other byte is passed through
    /// verbatim, and substituted *values* are HTML/JSON-escaped. The
    /// engine never evaluates the template as code, so a non-placeholder
    /// `<script>` in the operator's own template is inert text (it cannot
    /// pull in a value, and downstream HTML consumers must already escape
    /// the alert title — but a placeholder-smuggled payload is the real
    /// risk and that path is escaped here).
    #[test]
    fn hostile_template_literal_markup_is_not_a_substitution_vector() {
        let t = "<script>steal()</script>{{tenant_id}}<img src=x onerror=alert(1)>";
        let rendered = render_template(t, "rule-9", &ctx());
        // The placeholder resolved (and its value is escaped — `t1` is
        // benign here; the hostile-value case is covered separately).
        assert!(rendered.contains("t1"), "placeholder must still resolve");
        // No *new* attacker-controlled value was injected via the
        // template — the literal markup is the operator's own bytes, and
        // crucially the template engine performed zero expression
        // evaluation (no `{{` other than the allow-list was touched).
        assert!(
            !rendered.contains("{{tenant_id}}"),
            "the one allow-listed placeholder was the only thing replaced"
        );
    }

    /// A hostile **substitution value** (attacker-controlled `tool` /
    /// `agent_id` / `tenant_id` flowing in from an event) cannot break
    /// out of a JSON string or inject HTML/`<script>` into the rendered
    /// title — every metacharacter is escaped.
    #[test]
    fn hostile_substitution_value_cannot_break_json_or_inject_html() {
        let mut c = ctx();
        // A value engineered to (a) close a JSON string + inject a key,
        // (b) open a script tag, (c) smuggle a template placeholder.
        c.tool = Some(r#"","x":"<script>a</script>{{tenant_id}}"#.into());
        c.tenant_id = r#"t"></span><script>evil()</script>"#.into();
        c.agent_id = Some(r#"a' OR '1'='1"#.into());

        let rendered = render_template("title={{tool}}|{{tenant_id}}|{{agent_id}}", "rule-9", &c);

        // No raw HTML tag survives.
        assert!(!rendered.contains("<script>"), "got: {rendered}");
        assert!(!rendered.contains("</script>"), "got: {rendered}");
        assert!(!rendered.contains("<span>"), "got: {rendered}");
        // The double-quote that would close a JSON string is escaped, so
        // placing the rendered title into a JSON value cannot break out.
        assert!(!rendered.contains('"'), "raw quote survived: {rendered}");
        // The single quote (SQL/JS string breakout) is escaped too.
        assert!(
            !rendered.contains('\''),
            "raw apostrophe survived: {rendered}"
        );
        // A smuggled placeholder inside a *value* is escaped (its braces
        // are entity-encoded) so it cannot be re-expanded by any naive
        // second pass.
        assert!(
            !rendered.contains("{{tenant_id}}"),
            "smuggled placeholder must be neutralized: {rendered}"
        );
        // And the rendered title is safe to serialize as a JSON string
        // (round-trips without error and without structural injection).
        let as_json = serde_json::Value::String(rendered.clone());
        let serialized = serde_json::to_string(&as_json).expect("serializes");
        let back: serde_json::Value = serde_json::from_str(&serialized).expect("round-trips");
        assert_eq!(back.as_str(), Some(rendered.as_str()));
    }

    /// The `dedup_key_template` is rendered through the *same* escaping
    /// path, so a hostile dedup template/value cannot smuggle markup into
    /// the dedup key the notifier hashes (defense-in-depth: the dedup key
    /// is hashed anyway, but the rendered form is still escaped).
    #[test]
    fn hostile_dedup_key_template_is_escaped_like_the_title() {
        let mut c = ctx();
        c.tool = Some("<x>&\"'".into());
        let rendered = render_template("{{tenant_id}}:{{tool}}", "rule-9", &c);
        assert!(!rendered.contains('<'), "got: {rendered}");
        assert!(!rendered.contains('"'), "got: {rendered}");
        assert!(rendered.contains("&lt;x&gt;"), "got: {rendered}");
    }
}
