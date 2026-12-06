use agentum_core::AgentumError;
use ahash::RandomState;
use chrono::Utc;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use uuid::Uuid;

/// Wire shape of an alert row served by [`AlertNotifier::list`]. Mirrors
/// the alerts table after migration 087. The richer `agentum_core::models::alert::Alert`
/// is the source-of-truth shape for new code; this struct exists for
/// SDK / dashboard backwards-compat — many consumers parse the
/// `String`-typed fields directly because they were built before the
/// core types existed. Extending it here means existing clients see
/// the new lifecycle fields without a breaking deserialise.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub alert_id: String,
    pub ts: String,
    pub agent_id: Option<String>,
    pub alert_type: String,
    pub severity: String,
    pub title: String,
    pub detail: serde_json::Value,
    pub acked: bool,
    pub acked_by: Option<String>,
    pub acked_at: Option<String>,
    /// Lifecycle status: open / investigating / resolved /
    /// false_positive / suppressed. Default `open` for fresh rows. See
    /// `agentum_core::models::alert::AlertStatus` for the enum and the
    /// migration's CHECK constraint for the on-disk validation.
    #[serde(default = "default_status_open")]
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned_to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<String>,
    /// Number of occurrences merged into this row via `dedup_key`.
    /// Starts at 1; incremented on every ON CONFLICT DO UPDATE.
    #[serde(default = "default_occurrence_count_one")]
    pub occurrence_count: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dedup_key: Option<String>,
    /// 2026-06-03 audit-hierarchy plan Task 1.3 — first-class column copy
    /// of the firing rule id (mig 147). Carried in `detail.rule_id` until
    /// the dashboard read-path migrates off the JSON probe; both writes
    /// happen in lock-step for one release. `None` ⇒ alert was not fired
    /// from a tenant rule (kill-switch, orphan, ad-hoc REST inject).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<Uuid>,
    /// First-class scope column copy (mig 137). The dashboard's per-workspace
    /// inbox filters on this directly instead of joining through agents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<Uuid>,
    /// First-class scope column copy (mig 137). Same rationale as
    /// `workspace_id` — direct filter for the per-project inbox.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<Uuid>,
}

fn default_status_open() -> String {
    "open".to_string()
}

/// Treat empty COALESCE-fallback strings from `sqlx::Any` as `None`.
/// The driver can't decode `Option<String>` cleanly under AnyPool so
/// every nullable text column is read as a non-null COALESCE'd empty
/// string — this helper restores the semantic `Option`.
#[inline]
fn opt_string(s: String) -> Option<String> {
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}
fn default_occurrence_count_one() -> i64 {
    1
}

/// Parse a COALESCE-fallback text-cast UUID column into `Option<Uuid>`.
/// `sqlx::Any` decodes nullable UUID columns inconsistently across
/// drivers, so the `list()` SELECT casts to text + COALESCE-to-empty;
/// this helper restores the semantic `Option<Uuid>` and treats malformed
/// stored data the same as NULL (fail-soft — never panic decoding).
#[inline]
fn parse_opt_uuid(s: &str) -> Option<Uuid> {
    if s.is_empty() {
        None
    } else {
        Uuid::parse_str(s).ok()
    }
}

/// Compute the canonical dedup_key for an alert.
///
/// The notifier writes this on every insert; the partial unique index
/// `u_alerts_open_dedup` (migration 087) folds repeat occurrences into
/// the same row by upserting on `(tenant_id, dedup_key)` while the row
/// is still in an open dedup slot (`status IN ('open','investigating')`).
///
/// Inputs are joined with U+001F (Unit Separator) so values containing
/// `:` or `|` cannot collide with adjacent fields. Output is `v1:` +
/// lowercase hex SHA-256 — the `v1:` prefix lets us migrate to a new
/// hash family without breaking existing rows (legacy rows would not
/// match the new prefix and a fresh occurrence would create a new
/// row, which is the correct fail-soft behaviour).
///
/// `resource` is the tightest disambiguator we have for free-form
/// alerts; today the audit→alert bridge passes the audit event's
/// `resource` field. For alerts with no resource (e.g. orphan
/// detection), pass empty — the key still bounds dedup to
/// (tenant, type, agent, device).
///
/// `device_id` splits the dedup signature across endpoint devices so
/// the same alert fired by two enrolled endpoints does not collapse
/// into a single row. Pass `None` for SDK-plane / cross-device events
/// (the default until EV-02.5 wires per-device rule evaluation).
///
/// `customer_id` (F-51) splits the dedup signature per end-customer when
/// the firing event carries a customer dimension (`detail.dim_customer_id`).
/// Without this, blocks across N customers for the same rule/agent/tool
/// collapsed into ONE firing row whose `dim_customer_id` showed only the
/// last writer, so the per-customer alert filter (F-25) only ever matched
/// the most-recent customer. The split is applied **only when a non-empty
/// customer id is present** — `None` / `Some("")` leaves the key byte-for-byte
/// identical to the pre-F-51 hash, so cross-customer surge rules (whose
/// events carry no customer dimension) and all legacy callers are unaffected.
pub fn dedup_key_for(
    tenant_id: &str,
    alert_type: &str,
    agent_id: Option<&str>,
    device_id: Option<&str>,
    resource: &str,
    customer_id: Option<&str>,
) -> String {
    let mut h = Sha256::new();
    const SEP: &[u8] = b"\x1f";
    h.update(tenant_id.as_bytes());
    h.update(SEP);
    h.update(alert_type.as_bytes());
    h.update(SEP);
    h.update(agent_id.unwrap_or("").as_bytes());
    h.update(SEP);
    h.update(device_id.unwrap_or("").as_bytes());
    h.update(SEP);
    h.update(resource.as_bytes());
    // F-51 — only fold the customer dimension into the grain when present.
    // Appending an empty field (even after a separator) would change every
    // legacy hash, so guard on a non-empty value to preserve the old key for
    // events that carry no customer dimension.
    if let Some(cust) = customer_id.filter(|c| !c.is_empty()) {
        h.update(SEP);
        h.update(cust.as_bytes());
    }
    let digest = h.finalize();
    let mut out = String::with_capacity(3 + digest.len() * 2);
    out.push_str("v1:");
    for b in digest {
        // Lowercase hex — written explicitly to avoid pulling in the
        // `hex` crate just for one call site. Same shape as the SQL
        // migration's `lower(encode(digest(..., 'sha256'), 'hex'))`.
        const HEX_CHARS: &[u8; 16] = b"0123456789abcdef";
        out.push(HEX_CHARS[(b >> 4) as usize] as char);
        out.push(HEX_CHARS[(b & 0x0f) as usize] as char);
    }
    out
}

/// F-51 — extract the firing's customer dimension from the alert `detail`
/// payload. `build_fire_context` stamps `dim_customer_id` via
/// `merge_dimensions_into_detail`; the audit→alert bridge stamps the same key.
/// Returns `None` for an absent / non-string / empty value so the dedup grain
/// is unchanged for events that carry no customer dimension.
fn customer_id_from_detail(detail: &serde_json::Value) -> Option<&str> {
    detail
        .get("dim_customer_id")
        .and_then(|v| v.as_str())
        .filter(|c| !c.is_empty())
}

/// One failed alert-webhook delivery held in the in-memory DLQ.
///
/// Carries the tenant (and, when known, workspace / agent) that owns the
/// alert so reads can be scoped: the DLQ is one per process and shared by
/// every tenant.
#[derive(Debug, Clone)]
pub struct AlertDlqEntry {
    /// Unique entry id (UUID).
    pub id: String,
    /// Tenant that owns the alert (the system tenant for platform-wide
    /// alerts such as kill-switch / orphan detection).
    pub tenant_id: String,
    /// The alert's workspace, when the firing carried one.
    pub workspace_id: Option<Uuid>,
    /// The alert's agent, when the firing carried one.
    pub agent_id: Option<String>,
    /// When the delivery failed (RFC 3339 UTC).
    pub failed_at: String,
    /// The webhook payload that failed to deliver.
    pub payload: serde_json::Value,
}

impl AlertDlqEntry {
    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "id": self.id,
            "ts": self.failed_at,
            "workspace_id": self.workspace_id,
            "payload": self.payload,
        })
    }
}

/// Tenant-partitioned in-memory DLQ for failed alert-webhook deliveries.
///
/// Entries are bucketed by tenant, and every read goes through
/// [`Self::drain_for`], which only touches one tenant's bucket. Capacity is
/// bounded per tenant (so one tenant's failures cannot crowd out another's)
/// and in total (memory bound).
#[derive(Clone)]
pub struct AlertWebhookDlq {
    by_tenant: Arc<DashMap<String, Vec<AlertDlqEntry>, RandomState>>,
}

impl Default for AlertWebhookDlq {
    fn default() -> Self {
        Self::new()
    }
}

impl AlertWebhookDlq {
    /// Most entries one tenant may hold.
    pub const MAX_PER_TENANT: usize = 1000;
    /// Most entries the whole process may hold.
    pub const MAX_TOTAL: usize = 10_000;

    pub fn new() -> Self {
        Self {
            by_tenant: Arc::new(DashMap::with_hasher(RandomState::new())),
        }
    }

    /// Total number of queued entries across all tenants.
    pub fn len(&self) -> usize {
        self.by_tenant.iter().map(|e| e.value().len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Queue `entry` under its tenant. Returns `false` (entry dropped) when
    /// the tenant's bucket or the whole queue is at capacity.
    pub fn push(&self, entry: AlertDlqEntry) -> bool {
        if self.len() >= Self::MAX_TOTAL {
            return false;
        }
        let mut bucket = self.by_tenant.entry(entry.tenant_id.clone()).or_default();
        if bucket.len() >= Self::MAX_PER_TENANT {
            return false;
        }
        bucket.push(entry);
        true
    }

    /// Remove and return `tenant_id`'s entries for which `in_scope` is true
    /// (oldest first). Other tenants' buckets are never read.
    pub fn drain_for<F>(&self, tenant_id: &str, in_scope: F) -> Vec<serde_json::Value>
    where
        F: Fn(&AlertDlqEntry) -> bool,
    {
        let taken: Vec<AlertDlqEntry> = {
            let Some(mut bucket) = self.by_tenant.get_mut(tenant_id) else {
                return Vec::new();
            };
            let (taken, kept): (Vec<_>, Vec<_>) = std::mem::take(bucket.value_mut())
                .into_iter()
                .partition(&in_scope);
            *bucket.value_mut() = kept;
            taken
        };
        // Guard dropped above; now drop the bucket if it emptied.
        self.by_tenant.remove_if(tenant_id, |_, v| v.is_empty());
        taken.iter().map(AlertDlqEntry::to_json).collect()
    }
}

/// Persists alerts to the database and optionally fires webhook notifications.
/// Failed webhook deliveries are stored in an in-memory, tenant-partitioned
/// Dead Letter Queue ([`AlertWebhookDlq`]).
#[derive(Clone)]
pub struct AlertNotifier {
    pool: sqlx::AnyPool,
    webhook_url: Option<String>,
    /// Shared HTTP client — `reqwest::Client` is internally `Arc`; cloning is free
    /// and all clones share the same connection pool. Creating a new client per
    /// webhook call would open a fresh TCP connection on every alert.
    http_client: reqwest::Client,
    /// In-memory DLQ of failed webhook deliveries. The queue is shared by
    /// every tenant in the process, so each entry is tagged with the tenant
    /// (and workspace / agent) that owns the alert and every read is scoped
    /// to one tenant. See [`AlertWebhookDlq`].
    dlq: AlertWebhookDlq,
    /// F-27 — optional suppression evaluator consulted on the open-path
    /// insert (`insert_with_dedup`). When a fire matches an active,
    /// in-scope tenant suppression rule the alert is diverted to a
    /// `status = 'suppressed'` forensic row (no webhook, no open dedup) so
    /// the operator is never paged. `None` ⇒ no suppression (every fire
    /// reaches the open dedup path — the legacy behaviour).
    ///
    /// Wiring this onto the notifier means the **audit→alert bridge**
    /// (which inserts via `insert_with_dedup` directly, not through
    /// `AlertSink`) now respects suppression rules too — previously the
    /// system-bridge alerts that dominate the UI were un-suppressible
    /// because `with_suppression` was attached only to `AlertSink`.
    suppression: Option<Arc<crate::suppression::SuppressionEvaluator>>,
}

impl AlertNotifier {
    pub fn new(pool: sqlx::AnyPool, webhook_url: Option<String>) -> Self {
        Self {
            pool,
            webhook_url,
            http_client: reqwest::Client::new(),
            dlq: AlertWebhookDlq::new(),
            suppression: None,
        }
    }

    /// F-27 — attach the suppression evaluator so the open-path insert
    /// (`insert_with_dedup`) diverts a matching fire to a `suppressed` row.
    /// Idempotent builder; pass the same evaluator the `AlertSink` uses so
    /// both the rule-engine and the audit→alert bridge honour the same
    /// suppression rules.
    pub fn with_suppression(
        mut self,
        evaluator: Arc<crate::suppression::SuppressionEvaluator>,
    ) -> Self {
        self.suppression = Some(evaluator);
        self
    }

    /// Drain the failed-webhook DLQ entries owned by `tenant_id` for which
    /// `in_scope` returns `true`, and return them as JSON
    /// (`{id, ts, workspace_id, payload}`, oldest first).
    ///
    /// Only `tenant_id`'s entries are ever examined: another tenant's failed
    /// payloads can never be returned or removed, whatever `in_scope` says.
    /// Entries `in_scope` rejects stay queued.
    pub fn drain_dlq_for<F>(&self, tenant_id: &str, in_scope: F) -> Vec<serde_json::Value>
    where
        F: Fn(&AlertDlqEntry) -> bool,
    {
        self.dlq.drain_for(tenant_id, in_scope)
    }

    pub async fn critical(
        &self,
        title: &str,
        alert_type: &str,
        agent_id: Option<&str>,
        detail: serde_json::Value,
    ) -> Result<String, AgentumError> {
        self.insert("critical", title, alert_type, agent_id, None, detail)
            .await
    }

    pub async fn warning(
        &self,
        title: &str,
        alert_type: &str,
        agent_id: Option<&str>,
        detail: serde_json::Value,
    ) -> Result<String, AgentumError> {
        self.insert("warning", title, alert_type, agent_id, None, detail)
            .await
    }

    /// Tenant-scoped alert variants. Use these when the underlying signal
    /// belongs to a specific tenant (audit-bridge, anomaly engine, etc.).
    /// Old `critical`/`warning` keep the system-tenant default for
    /// platform-wide events (kill-switch, orphan detection).
    pub async fn critical_for_tenant(
        &self,
        tenant_id: &str,
        title: &str,
        alert_type: &str,
        agent_id: Option<&str>,
        detail: serde_json::Value,
    ) -> Result<String, AgentumError> {
        self.insert(
            "critical",
            title,
            alert_type,
            agent_id,
            Some(tenant_id),
            detail,
        )
        .await
    }

    pub async fn warning_for_tenant(
        &self,
        tenant_id: &str,
        title: &str,
        alert_type: &str,
        agent_id: Option<&str>,
        detail: serde_json::Value,
    ) -> Result<String, AgentumError> {
        self.insert(
            "warning",
            title,
            alert_type,
            agent_id,
            Some(tenant_id),
            detail,
        )
        .await
    }

    async fn insert(
        &self,
        severity: &str,
        title: &str,
        alert_type: &str,
        agent_id: Option<&str>,
        tenant_id_override: Option<&str>,
        detail: serde_json::Value,
    ) -> Result<String, AgentumError> {
        // Backwards-compat shim: derive `resource` from the detail payload
        // if present (the audit→alert bridge stamps it on every emit), else
        // empty. Internal call sites that already know the resource should
        // use `insert_with_dedup` directly.
        let resource = detail
            .get("resource")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        self.insert_with_dedup(
            severity,
            title,
            alert_type,
            agent_id,
            tenant_id_override,
            &resource,
            detail,
            None,
            None,
            None,
            None,
        )
        .await
    }

    /// Idempotent insert keyed by `(tenant_id, dedup_key)`.
    ///
    /// First-time inserts add a fresh row; subsequent emits whose
    /// dedup_key matches an existing row in an open dedup slot
    /// (`status IN ('open','investigating')`) merge into that row by
    /// bumping `occurrence_count`, refreshing `last_seen_at`, and
    /// taking the **higher** of the two severities. The unique partial
    /// index `u_alerts_open_dedup` (migration 087) is the on-disk
    /// invariant the upsert leans on.
    ///
    /// Returns the canonical `alert_id` — the original row's id on a
    /// merge, the new row's id on first insert. The wire-level
    /// `occurrence_count` is included in the broadcast payload so SSE
    /// subscribers can update the dashboard's "fired N×" badge
    /// without an additional fetch.
    // reason: each parameter maps to a distinct alert column / dedup-key field;
    // bundling adds a one-off struct without simplifying the call site.
    #[allow(clippy::too_many_arguments)]
    pub async fn insert_with_dedup(
        &self,
        severity: &str,
        title: &str,
        alert_type: &str,
        agent_id: Option<&str>,
        tenant_id_override: Option<&str>,
        resource: &str,
        detail: serde_json::Value,
        // 2026-06-03 audit-hierarchy plan Task 1.3 — first-class column
        // writes for the firing rule + scope. All three are nullable;
        // `None` ⇒ NULL (existing legacy alerts: kill-switch, orphan
        // detection, ad-hoc REST inject). The engine fire path (see
        // `alert_sink::AlertSink::fire`) passes `Some(rule_id)` so the
        // R40 supersede + workspace/project inbox queries can read the
        // column directly instead of probing `detail::jsonb`.
        rule_id: Option<Uuid>,
        workspace_id: Option<Uuid>,
        project_id: Option<Uuid>,
        // R50 (2026-06-07) — `device_id` was never bound by the notifier
        // even though `alerts.device_id` ships since mig 137. The frontend
        // firing-detail page rendered an empty "Device:" row for every
        // engine-minted alert. Callers that know the device pass
        // `Some(uuid)`; legacy / scope-free fires pass `None` and the
        // column stays NULL via the `NULLIF($N,'')::uuid` shape below.
        device_id: Option<Uuid>,
    ) -> Result<String, AgentumError> {
        let new_alert_id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        let detail_str = serde_json::to_string(&detail).map_err(AgentumError::Serialization)?;

        // Use the caller-supplied tenant when known so multi-tenant alert
        // dashboards filter correctly; fall back to the system sentinel for
        // platform-wide events (kill-switch, orphan detection) where there is
        // no single owning tenant.
        let tenant_id = tenant_id_override.unwrap_or(agentum_core::SYSTEM_TENANT_ID_STR);
        // F-51 — fold the firing's customer dimension into the dedup grain by
        // default whenever the event carries one (`detail.dim_customer_id`,
        // stamped by `build_fire_context`'s `merge_dimensions_into_detail`).
        // This makes per-customer blocks distinct firing rows out of the box;
        // events with no customer dimension keep the legacy key unchanged.
        let customer_id = customer_id_from_detail(&detail);
        let dedup_key = dedup_key_for(tenant_id, alert_type, agent_id, None, resource, customer_id);

        // F-27 — suppression gate on the open path. The audit→alert bridge
        // inserts through here directly (not via `AlertSink`), so wiring the
        // evaluator onto the notifier is what makes system-bridge alerts —
        // the ones that dominate the UI — suppressible by a matching rule.
        // A match diverts to a `status = 'suppressed'` forensic row and
        // short-circuits before any open-dedup upsert / webhook. Empty/system
        // tenant never suppresses (no per-tenant rule context).
        if let Some(evaluator) = self.suppression.as_ref() {
            if !tenant_id.is_empty() && tenant_id != agentum_core::SYSTEM_TENANT_ID_STR {
                // The bridge stamps `tool` inside `detail`; recover it for the
                // suppression `tool` criterion (the rule-engine path passes it
                // via `AlertSink`, which uses its own envelope).
                let tool = detail.get("tool").and_then(|v| v.as_str());
                let env = crate::suppression::SuppressionEnvelope {
                    tenant_id,
                    alert_type,
                    severity,
                    agent_id,
                    tool,
                    rule_id: None,
                    workspace_id,
                    project_id,
                };
                if let Some(suppressed_by) = evaluator.first_match(&env) {
                    let mut sup_detail = detail.clone();
                    if !sup_detail.is_object() {
                        sup_detail = serde_json::json!({});
                    }
                    if let Some(obj) = sup_detail.as_object_mut() {
                        obj.insert(
                            "suppressed_by".to_string(),
                            serde_json::Value::String(suppressed_by.to_string()),
                        );
                    }
                    let alert_id = self
                        .insert_suppressed(
                            severity,
                            title,
                            alert_type,
                            agent_id,
                            tenant_id_override,
                            resource,
                            sup_detail,
                        )
                        .await?;
                    tracing::info!(
                        alert_id = %alert_id,
                        alert_type,
                        suppressed_by = %suppressed_by,
                        tenant_id,
                        "F-27: system/bridge alert suppressed by rule; not notified"
                    );
                    return Ok(alert_id);
                }
            }
        }

        // ON CONFLICT upserts on the partial unique index from migration
        // 087. The WHERE clause must match the index's WHERE clause
        // exactly so Postgres uses the partial index for arbitration.
        // On conflict:
        //   * occurrence_count += 1
        //   * last_seen_at      = NOW
        //   * severity          = max(existing, incoming)  (info < warning < critical)
        //   * detail            = alerts.detail (F-51: preserve the original
        //                          firing's detail so a merged row never
        //                          mis-attributes its `dim_customer_id` / `tool`
        //                          to the last writer. With the customer
        //                          dimension now in the dedup grain, distinct
        //                          customers no longer merge at all; preserving
        //                          the original detail also covers grandfathered
        //                          rows + the cross-customer surge path. A
        //                          field-level jsonb merge is not portable to the
        //                          AnyPool/SQLite test path — `detail` is TEXT.)
        //   * title             = EXCLUDED.title (latest wins)
        //
        // RETURNING gives us the row's actual `alert_id` and post-update
        // `occurrence_count` so the SSE payload is accurate whether the
        // call inserted or merged.
        #[derive(sqlx::FromRow)]
        struct UpsertRow {
            alert_id: String,
            occurrence_count: i64,
        }
        // 2026-06-03 plan Task 1.3 — UPSERT widened from 13 → 16 columns
        // to write `rule_id` / `workspace_id` / `project_id` directly.
        // `::uuid` casts wrap the optional binds so AnyPool can pass them
        // through as text (same pattern as the REST INSERT site, see
        // `crates/agentum-api/src/routes/alerts.rs::create_alert`). NULL
        // binds fall through to NULL columns. The ON CONFLICT DO UPDATE
        // intentionally does NOT touch these columns on merge — the
        // original firing's scope is the canonical one; later occurrences
        // of the same dedup_key keep that scope (a rule cannot move
        // workspaces mid-incident, and the row is closed by R40 supersede
        // when the rule changes).
        // Stringify the optional UUIDs and bind as plain `String` (never
        // a NULL `Option`). The SQL uses `NULLIF($N,'')::uuid` so an
        // empty string maps to a NULL `uuid`; a populated string is
        // parsed by Postgres. This avoids the `sqlx::Any` NULL→integer
        // inference path (caught by orphan + notifier unit tests:
        // "cannot cast type integer to uuid"). The REST INSERT site at
        // `routes/alerts.rs::create_alert` uses the simpler `$N::uuid`
        // shape because it talks to `state.pool` (a typed PgPool wrapped
        // in AnyPool with a real schema present); the notifier runs
        // against `sqlx::AnyPool` where the unit-test schema does not
        // necessarily carry inferable column metadata for NULL binds.
        let rule_id_s = rule_id.map(|u| u.to_string()).unwrap_or_default();
        let workspace_id_s = workspace_id.map(|u| u.to_string()).unwrap_or_default();
        let project_id_s = project_id.map(|u| u.to_string()).unwrap_or_default();
        // R50 — same string-stringify + `NULLIF($N,'')::uuid` shape as the
        // other UUID columns above. ON CONFLICT DO UPDATE backfills
        // device_id only when the existing row had NULL — first-occurrence
        // semantics for scope fields are preserved, but a later fire that
        // newly carries device_id rescues a previously-empty row.
        let device_id_s = device_id.map(|u| u.to_string()).unwrap_or_default();
        let row: UpsertRow = sqlx::query_as(
            "INSERT INTO alerts \
             (alert_id, ts, tenant_id, agent_id, alert_type, severity, \
              title, detail, status, occurrence_count, dedup_key, \
              first_seen_at, last_seen_at, \
              rule_id, workspace_id, project_id, device_id) \
             VALUES ($1, $2, $3, NULLIF($4, ''), $5, $6, $7, $8, 'open', 1, $9, $2, $2, \
                     NULLIF($10, '')::uuid, NULLIF($11, '')::uuid, NULLIF($12, '')::uuid, \
                     NULLIF($13, '')::uuid) \
             ON CONFLICT (tenant_id, dedup_key) WHERE status IN ('open','investigating') \
             DO UPDATE SET \
                occurrence_count = alerts.occurrence_count + 1, \
                last_seen_at     = $2, \
                severity         = CASE \
                    WHEN EXCLUDED.severity = 'critical' OR alerts.severity = 'critical' THEN 'critical' \
                    WHEN EXCLUDED.severity = 'warning'  OR alerts.severity = 'warning'  THEN 'warning'  \
                    ELSE 'info' END, \
                title            = EXCLUDED.title, \
                detail           = alerts.detail, \
                device_id        = COALESCE(alerts.device_id, EXCLUDED.device_id) \
             RETURNING alert_id, occurrence_count",
        )
        .bind(&new_alert_id)
        .bind(&now)
        .bind(tenant_id)
        .bind(agent_id.unwrap_or(""))
        .bind(alert_type)
        .bind(severity)
        .bind(title)
        .bind(&detail_str)
        .bind(&dedup_key)
        .bind(&rule_id_s)
        .bind(&workspace_id_s)
        .bind(&project_id_s)
        .bind(&device_id_s)
        .fetch_one(&self.pool)
        .await?;
        let alert_id = row.alert_id;
        let occurrence_count = row.occurrence_count;
        let merged = occurrence_count > 1;
        if merged {
            tracing::debug!(
                alert_id,
                occurrence_count,
                alert_type,
                tenant_id,
                "alert merged into existing open row"
            );
        }

        // Fire webhook non-blocking if configured; on failure push to DLQ.
        // Webhook payload now carries `occurrence_count` and a `merged`
        // flag so downstream consumers (PagerDuty mapper, on-call paging
        // scripts) can suppress repeat pages — fire-once-per-incident is
        // the common pattern.
        if let Some(url) = self.webhook_url.clone() {
            let payload = serde_json::json!({
                "alert_id": alert_id,
                "severity": severity,
                "title": title,
                "alert_type": alert_type,
                "agent_id": agent_id,
                "occurrence_count": occurrence_count,
                "merged": merged,
                "dedup_key": dedup_key,
            });
            let dlq = self.dlq.clone();
            let payload_clone = payload.clone();
            let client = self.http_client.clone();
            // Ownership tag for the DLQ entry, so a drain can be scoped to
            // the tenant (and workspace) the alert belongs to.
            let dlq_tenant_id = tenant_id.to_string();
            let dlq_agent_id = agent_id.filter(|a| !a.is_empty()).map(str::to_string);
            tokio::spawn(async move {
                let send_result = tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    client.post(&url).json(&payload).send(),
                )
                .await;

                let failed = match send_result {
                    Err(_) => {
                        // Timeout
                        tracing::warn!("webhook POST to {url} timed out after 10s");
                        true
                    }
                    Ok(Err(_)) => true,
                    Ok(Ok(resp)) => !resp.status().is_success(),
                };

                if failed {
                    let stored = dlq.push(AlertDlqEntry {
                        id: uuid::Uuid::new_v4().to_string(),
                        tenant_id: dlq_tenant_id.clone(),
                        workspace_id,
                        agent_id: dlq_agent_id,
                        failed_at: Utc::now().to_rfc3339(),
                        payload: payload_clone,
                    });
                    if stored {
                        tracing::warn!(
                            tenant_id = %dlq_tenant_id,
                            dlq_size = dlq.len(),
                            "webhook delivery failed; payload stored in DLQ"
                        );
                    } else {
                        tracing::warn!(
                            tenant_id = %dlq_tenant_id,
                            "DLQ at capacity, dropping failed webhook payload"
                        );
                    }
                }
            });
        }

        tracing::warn!(severity, title, alert_type, "alert fired");
        Ok(alert_id)
    }

    /// Insert a `status = 'suppressed'` forensic row for an alert that a
    /// suppression rule diverted (Z10 / R37). Unlike
    /// [`Self::insert_with_dedup`], this:
    ///
    /// * writes `status = 'suppressed'` directly (never `open`), so it
    ///   shows under the dashboard's Suppressed filter but never pages,
    /// * does **not** participate in the open dedup `ON CONFLICT` path
    ///   (the partial unique index only covers `open`/`investigating`),
    /// * fires **no** webhook.
    ///
    /// The row carries the same `dedup_key` (for traceback) and a
    /// `suppressed_by` marker in `detail` set by the caller.
    #[allow(clippy::too_many_arguments)]
    pub async fn insert_suppressed(
        &self,
        severity: &str,
        title: &str,
        alert_type: &str,
        agent_id: Option<&str>,
        tenant_id_override: Option<&str>,
        resource: &str,
        detail: serde_json::Value,
    ) -> Result<String, AgentumError> {
        let new_alert_id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        let detail_str = serde_json::to_string(&detail).map_err(AgentumError::Serialization)?;
        let tenant_id = tenant_id_override.unwrap_or(agentum_core::SYSTEM_TENANT_ID_STR);
        // F-51 — keep the suppressed forensic row keyed on the same grain as
        // the open-path row (including the customer dimension) so traceback
        // matches a later open firing for the same customer.
        let customer_id = customer_id_from_detail(&detail);
        let dedup_key = dedup_key_for(tenant_id, alert_type, agent_id, None, resource, customer_id);

        sqlx::query(
            "INSERT INTO alerts \
             (alert_id, ts, tenant_id, agent_id, alert_type, severity, \
              title, detail, status, occurrence_count, dedup_key, \
              first_seen_at, last_seen_at) \
             VALUES ($1, $2, $3, NULLIF($4, ''), $5, $6, $7, $8, 'suppressed', 1, $9, $2, $2)",
        )
        .bind(&new_alert_id)
        .bind(&now)
        .bind(tenant_id)
        .bind(agent_id.unwrap_or(""))
        .bind(alert_type)
        .bind(severity)
        .bind(title)
        .bind(&detail_str)
        .bind(&dedup_key)
        .execute(&self.pool)
        .await?;

        tracing::debug!(
            alert_id = %new_alert_id,
            alert_type,
            tenant_id,
            "alert written with status=suppressed; no notification"
        );
        Ok(new_alert_id)
    }

    pub async fn list(
        &self,
        only_unacked: bool,
        tenant_id: &str,
    ) -> Result<Vec<Alert>, AgentumError> {
        #[derive(sqlx::FromRow)]
        struct AlertRow {
            alert_id: String,
            ts: String,
            agent_id: String,
            alert_type: String,
            severity: String,
            title: String,
            detail: String,
            acked: i64,
            acked_by: String,
            acked_at: String,
            // Slice 2 lifecycle columns. COALESCE keeps the row decode
            // robust against pre-Slice-2 rows where these are NULL —
            // status defaults to 'open' (matches the migration's column
            // default), occurrence_count defaults to 1, and the
            // optional strings come back as empty rather than NULL so
            // sqlx::Any decodes cleanly.
            status: String,
            incident_id: String,
            assigned_to: String,
            first_seen_at: String,
            last_seen_at: String,
            occurrence_count: i64,
            dedup_key: String,
            // 2026-06-03 Task 1.3 read-back — string-cast in SQL so the
            // `sqlx::Any` driver decodes uniformly; we parse to
            // `Option<Uuid>` below.
            rule_id_text: String,
            workspace_id_text: String,
            project_id_text: String,
        }

        const SELECT: &str =
            "SELECT COALESCE(alert_id,'') AS alert_id, ts, COALESCE(agent_id,'') AS agent_id, \
             alert_type, severity, title, COALESCE(detail,'{}') AS detail, \
             COALESCE(acked,0) AS acked, COALESCE(acked_by,'') AS acked_by, \
             COALESCE(acked_at,'') AS acked_at, \
             COALESCE(status,'open') AS status, \
             COALESCE(incident_id,'') AS incident_id, \
             COALESCE(assigned_to,'') AS assigned_to, \
             COALESCE(first_seen_at,'') AS first_seen_at, \
             COALESCE(last_seen_at,'') AS last_seen_at, \
             COALESCE(occurrence_count,1) AS occurrence_count, \
             COALESCE(dedup_key,'') AS dedup_key, \
             COALESCE(rule_id::text,'')      AS rule_id_text, \
             COALESCE(workspace_id::text,'') AS workspace_id_text, \
             COALESCE(project_id::text,'')   AS project_id_text \
             FROM alerts";

        let rows: Vec<AlertRow> = if only_unacked {
            // `only_unacked` is the legacy filter shape; new callers should
            // prefer the API's status-based filter. We translate here so
            // existing CLI flows ("--only-unacked") still work — the
            // semantic equivalent is "alerts in an open dedup slot".
            sqlx::query_as(&format!(
                "{SELECT} WHERE tenant_id = $1 \
                  AND status IN ('open','investigating') \
                  ORDER BY ts DESC LIMIT 1000"
            ))
            .bind(tenant_id)
            .fetch_all(&self.pool)
            .await?
        } else {
            sqlx::query_as(&format!(
                "{SELECT} WHERE tenant_id = $1 ORDER BY ts DESC LIMIT 1000"
            ))
            .bind(tenant_id)
            .fetch_all(&self.pool)
            .await?
        };

        Ok(rows
            .into_iter()
            .map(|r| Alert {
                alert_id: r.alert_id,
                ts: r.ts,
                agent_id: if r.agent_id.is_empty() {
                    None
                } else {
                    Some(r.agent_id)
                },
                alert_type: r.alert_type,
                severity: r.severity,
                title: r.title,
                detail: serde_json::from_str(&r.detail).unwrap_or(serde_json::json!({})),
                acked: r.acked != 0,
                acked_by: if r.acked_by.is_empty() {
                    None
                } else {
                    Some(r.acked_by)
                },
                acked_at: if r.acked_at.is_empty() {
                    None
                } else {
                    Some(r.acked_at)
                },
                status: if r.status.is_empty() {
                    default_status_open()
                } else {
                    r.status
                },
                incident_id: opt_string(r.incident_id),
                assigned_to: opt_string(r.assigned_to),
                first_seen_at: opt_string(r.first_seen_at),
                last_seen_at: opt_string(r.last_seen_at),
                occurrence_count: r.occurrence_count,
                dedup_key: opt_string(r.dedup_key),
                rule_id: parse_opt_uuid(&r.rule_id_text),
                workspace_id: parse_opt_uuid(&r.workspace_id_text),
                project_id: parse_opt_uuid(&r.project_id_text),
            })
            .collect())
    }

    pub async fn ack(
        &self,
        alert_id: &str,
        acked_by: &str,
        tenant_id: &str,
    ) -> Result<(), AgentumError> {
        // Legacy entry point — pre-Slice-2 dashboards POST
        // /alerts/:id/ack expecting "acked" to be a boolean toggle.
        // We flip BOTH the legacy `acked` column AND the new `status`
        // to 'resolved' so the on-disk shape is consistent and the
        // dedup slot is freed for a future fresh occurrence.
        // `transition_status` is the canonical entry point for new
        // code; this stays for one release cycle for compat.
        let now = Utc::now().to_rfc3339();
        let result = sqlx::query(
            "UPDATE alerts \
                SET acked = 1, acked_by = $1, acked_at = $2, status = 'resolved' \
              WHERE alert_id = $3 AND tenant_id = $4",
        )
        .bind(acked_by)
        .bind(&now)
        .bind(alert_id)
        .bind(tenant_id)
        .execute(&self.pool)
        .await?;
        if result.rows_affected() == 0 {
            return Err(AgentumError::NotFound(format!(
                "alert not found: {alert_id}"
            )));
        }
        Ok(())
    }

    /// Transition an alert to a new lifecycle status.
    ///
    /// Validates the transition against
    /// [`agentum_core::models::alert::AlertStatus::can_transition_to`]
    /// (the canonical state-machine), which rejects nonsensical moves
    /// such as `Suppressed → Investigating`. Tenant-scoped to prevent
    /// cross-tenant writes via a known alert_id.
    ///
    /// Side-effects:
    ///   * `Resolved` / `FalsePositive` / `Suppressed` set the legacy
    ///     `acked` flag so old dashboards keep rendering correctly,
    ///     and free the `(tenant_id, dedup_key)` partial-unique slot
    ///     so a future occurrence creates a fresh row.
    ///   * `Open` / `Investigating` clear `acked` to keep the two
    ///     fields in lock-step. Reopening a resolved alert is a real
    ///     workflow ("we missed something — back to active").
    pub async fn transition_status(
        &self,
        alert_id: &str,
        next: agentum_core::models::alert::AlertStatus,
        actor: &str,
        tenant_id: &str,
    ) -> Result<(), AgentumError> {
        use agentum_core::models::alert::AlertStatus;

        // Read current status to validate the transition. Tenant-scoped
        // so we never expose another tenant's alert IDs through error
        // messages. Wrapped in a single transaction with the UPDATE so
        // a parallel transition can't race past the validate step.
        let mut tx = self.pool.begin().await?;
        #[derive(sqlx::FromRow)]
        struct StatusRow {
            status: String,
        }
        let cur: Option<StatusRow> = sqlx::query_as(
            "SELECT COALESCE(status,'open') AS status \
             FROM alerts WHERE alert_id = $1 AND tenant_id = $2 FOR UPDATE",
        )
        .bind(alert_id)
        .bind(tenant_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(StatusRow { status: cur_status }) = cur else {
            return Err(AgentumError::NotFound(format!(
                "alert not found: {alert_id}"
            )));
        };
        let cur_enum: AlertStatus = cur_status
            .parse()
            .map_err(|e: String| AgentumError::Config(e))?;
        if !cur_enum.can_transition_to(next) {
            return Err(AgentumError::Config(format!(
                "invalid transition: {} → {}",
                cur_enum.as_str(),
                next.as_str()
            )));
        }

        // Mirror status onto the legacy acked flag so old SDK/dashboard
        // versions keep showing the right state without code changes.
        // 'resolved' / 'false_positive' / 'suppressed' are all
        // not-actively-being-investigated → acked=1.
        let acked_int: i64 = if next.is_open_dedup_slot() { 0 } else { 1 };
        let now = Utc::now().to_rfc3339();

        // Conditional acked_by/acked_at — only set them when leaving
        // the open slot (so reopen doesn't mutate audit trail).
        let result = if !next.is_open_dedup_slot() {
            sqlx::query(
                "UPDATE alerts SET status = $1, acked = $2, acked_by = $3, acked_at = $4 \
                 WHERE alert_id = $5 AND tenant_id = $6",
            )
            .bind(next.as_str())
            .bind(acked_int)
            .bind(actor)
            .bind(&now)
            .bind(alert_id)
            .bind(tenant_id)
            .execute(&mut *tx)
            .await?
        } else {
            // Reopen — clear acked but keep historical acked_by/acked_at
            // so the audit trail of "operator X resolved this on Y" survives.
            sqlx::query(
                "UPDATE alerts SET status = $1, acked = 0 \
                 WHERE alert_id = $2 AND tenant_id = $3",
            )
            .bind(next.as_str())
            .bind(alert_id)
            .bind(tenant_id)
            .execute(&mut *tx)
            .await?
        };
        if result.rows_affected() == 0 {
            // Should be unreachable — we held the row lock — but guard
            // anyway so a caller getting the error message has a
            // consistent shape.
            return Err(AgentumError::NotFound(format!(
                "alert not found: {alert_id}"
            )));
        }

        tx.commit().await?;
        Ok(())
    }

    /// Bulk transition. Used by the dashboard's "Resolve N" /
    /// "Mark FP" toolbar. Each row is validated individually; one
    /// invalid transition does not abort the rest. Returns the number
    /// of rows that successfully transitioned.
    pub async fn bulk_transition_status(
        &self,
        alert_ids: &[String],
        next: agentum_core::models::alert::AlertStatus,
        actor: &str,
        tenant_id: &str,
    ) -> Result<usize, AgentumError> {
        let mut ok = 0usize;
        for id in alert_ids {
            match self.transition_status(id, next, actor, tenant_id).await {
                Ok(()) => ok += 1,
                Err(AgentumError::NotFound(_)) | Err(AgentumError::Config(_)) => {
                    // Skip individual failures so a partial bulk
                    // succeeds — common UX pattern for multi-select.
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(ok)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn test_pool() -> sqlx::AnyPool {
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .unwrap();
        // Create an isolated schema for this test run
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
                -- Slice 2 columns mirror migration 087 so the in-test
                -- notifier behaves identically to production.
                status TEXT NOT NULL DEFAULT 'open'
                    CHECK (status IN ('open','investigating','resolved','false_positive','suppressed')),
                incident_id TEXT,
                assigned_to TEXT,
                first_seen_at TEXT,
                last_seen_at TEXT,
                occurrence_count INTEGER NOT NULL DEFAULT 1,
                dedup_key TEXT,
                -- 2026-06-03 Task 1.3 — first-class column copies (mig 137 + 147).
                -- Modelled as UUID to match production (the integration test in
                -- agentum-integration-tests runs the real workspace migrations).
                rule_id UUID,
                workspace_id UUID,
                project_id UUID,
                -- 2026-06-07 R50 — `alerts.device_id` ships in mig 137; the
                -- notifier now binds it via `NULLIF($N,'')::uuid` (see
                -- `insert_with_dedup`). Mirrored here so the in-test schema
                -- accepts the widened INSERT.
                device_id UUID
            )",
        )
        .execute(&pool)
        .await
        .unwrap();
        // Partial unique index — required for the notifier's
        // ON CONFLICT … WHERE … DO UPDATE upsert path. Without this
        // the upsert SQL would fail to find an arbiter constraint.
        sqlx::query(
            "CREATE UNIQUE INDEX IF NOT EXISTS u_alerts_open_dedup \
                ON alerts (tenant_id, dedup_key) \
                WHERE status IN ('open','investigating')",
        )
        .execute(&pool)
        .await
        .unwrap();
        // F-27 — the suppression evaluator the notifier may consult reads
        // this table. Mirrors migration 159 columns (loosely typed for the
        // AnyPool / SQLite-compatible path).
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

    async fn insert_suppression_rule(
        pool: &sqlx::AnyPool,
        tenant: &str,
        scope_kind: &str,
        scope_id: Option<&str>,
        criteria_json: &str,
    ) {
        sqlx::query(
            "INSERT INTO suppression_rules \
             (id, tenant_id, scope_kind, scope_id, criteria, created_by, created_at, expires_at, is_active) \
             VALUES ($1, $2, $3, $4, $5, 'op@example.com', $6, NULL, true)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(tenant)
        .bind(scope_kind)
        .bind(scope_id.unwrap_or(""))
        .bind(criteria_json)
        .bind(chrono::Utc::now().to_rfc3339())
        .execute(pool)
        .await
        .unwrap();
    }

    async fn status_of(pool: &sqlx::AnyPool, alert_id: &str) -> String {
        sqlx::query_scalar::<_, String>("SELECT status FROM alerts WHERE alert_id = $1")
            .bind(alert_id)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn critical_alert_persisted() {
        let pool = test_pool().await;
        let notifier = AlertNotifier::new(pool.clone(), None);

        let id = notifier
            .critical(
                "test kill",
                "kill_switch",
                Some("agent-1"),
                serde_json::json!({}),
            )
            .await
            .unwrap();
        assert!(!id.is_empty());

        let alerts = notifier
            .list(false, agentum_core::SYSTEM_TENANT_ID_STR)
            .await
            .unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].severity, "critical");
    }

    #[tokio::test]
    async fn ack_marks_alert() {
        let pool = test_pool().await;
        let notifier = AlertNotifier::new(pool.clone(), None);

        let id = notifier
            .warning("stale agent", "access_review", None, serde_json::json!({}))
            .await
            .unwrap();

        notifier
            .ack(
                &id,
                "operator@example.com",
                agentum_core::SYSTEM_TENANT_ID_STR,
            )
            .await
            .unwrap();

        let unacked = notifier
            .list(true, agentum_core::SYSTEM_TENANT_ID_STR)
            .await
            .unwrap();
        assert!(unacked.is_empty());
    }

    // ── Slice 2 lifecycle / dedup tests ─────────────────────────────────
    #[tokio::test]
    async fn dedup_merges_repeat_occurrences_into_one_row() {
        // Same (tenant, alert_type, agent, resource) firing 5 times in
        // a row produces exactly ONE row in `alerts` (not five), with
        // occurrence_count = 5. This is the headline Slice 2 invariant
        // — the audit→alert bridge fires repeatedly when an agent
        // retries through several denied tools, and the dashboard
        // should see one mergeable incident, not noise.
        let pool = test_pool().await;
        let notifier = AlertNotifier::new(pool.clone(), None);
        for _ in 0..5 {
            notifier
                .insert_with_dedup(
                    "critical",
                    "Policy Denied: api.firecrawl.dev",
                    "policy_deny",
                    Some("agent-x"),
                    Some("tenant-a"),
                    "api.firecrawl.dev",
                    serde_json::json!({"resource": "api.firecrawl.dev"}),
                    None,
                    None,
                    None,
                    None,
                )
                .await
                .unwrap();
        }
        let alerts = notifier.list(false, "tenant-a").await.unwrap();
        assert_eq!(alerts.len(), 1, "expected one merged row, got {alerts:#?}");
        assert_eq!(alerts[0].occurrence_count, 5);
        assert_eq!(alerts[0].status, "open");
    }

    #[tokio::test]
    async fn distinct_resources_get_distinct_rows() {
        // Same agent + alert_type, but four distinct resources (the
        // firecrawl deny pattern: scrape / search / crawl / browser)
        // → four rows, each occurrence_count=1. The pre-Slice-2
        // (agent, type)-keyed cooldown collapsed these into one
        // critical alert; Slice 2 distinguishes them properly.
        let pool = test_pool().await;
        let notifier = AlertNotifier::new(pool.clone(), None);
        for resource in [
            "firecrawl_scrape",
            "firecrawl_search",
            "firecrawl_crawl",
            "firecrawl_browser",
        ] {
            notifier
                .insert_with_dedup(
                    "critical",
                    &format!("MCP Tool Denied: {resource}"),
                    "mcp_tool_deny",
                    Some("agent-x"),
                    Some("tenant-a"),
                    resource,
                    serde_json::json!({"resource": resource}),
                    None,
                    None,
                    None,
                    None,
                )
                .await
                .unwrap();
        }
        let alerts = notifier.list(false, "tenant-a").await.unwrap();
        assert_eq!(alerts.len(), 4);
        for a in alerts {
            assert_eq!(a.occurrence_count, 1);
        }
    }

    #[tokio::test]
    async fn severity_promotes_on_merge() {
        // First fire warning, then critical → merged row severity is
        // critical (max wins). Models the real flow where a low-risk
        // event escalates into a critical signal.
        let pool = test_pool().await;
        let notifier = AlertNotifier::new(pool.clone(), None);
        let detail = serde_json::json!({"resource": "host.example"});
        notifier
            .insert_with_dedup(
                "warning",
                "t",
                "type-a",
                Some("ag"),
                Some("ten"),
                "host.example",
                detail.clone(),
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        notifier
            .insert_with_dedup(
                "critical",
                "t",
                "type-a",
                Some("ag"),
                Some("ten"),
                "host.example",
                detail.clone(),
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        notifier
            .insert_with_dedup(
                "info",
                "t",
                "type-a",
                Some("ag"),
                Some("ten"),
                "host.example",
                detail,
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        let alerts = notifier.list(false, "ten").await.unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].severity, "critical");
        assert_eq!(alerts[0].occurrence_count, 3);
    }

    #[tokio::test]
    async fn resolve_frees_dedup_slot_for_new_occurrence() {
        // After an operator resolves an alert, a fresh occurrence of
        // the same dedup_key creates a NEW row — the dashboard treats
        // a recurrence after explicit resolution as a new incident.
        let pool = test_pool().await;
        let notifier = AlertNotifier::new(pool.clone(), None);
        let id_first = notifier
            .insert_with_dedup(
                "warning",
                "t",
                "type-a",
                Some("ag"),
                Some("ten"),
                "r",
                serde_json::json!({}),
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        notifier
            .transition_status(
                &id_first,
                agentum_core::models::alert::AlertStatus::Resolved,
                "op@x.com",
                "ten",
            )
            .await
            .unwrap();
        let id_second = notifier
            .insert_with_dedup(
                "warning",
                "t",
                "type-a",
                Some("ag"),
                Some("ten"),
                "r",
                serde_json::json!({}),
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert_ne!(id_first, id_second, "resolve must free the dedup slot");
        let alerts = notifier.list(false, "ten").await.unwrap();
        assert_eq!(alerts.len(), 2);
    }

    #[tokio::test]
    async fn transition_rejects_invalid_status_move() {
        // Suppressed → Investigating is not a valid transition (only
        // Suppressed → Open is). The DB-side state machine refuses.
        let pool = test_pool().await;
        let notifier = AlertNotifier::new(pool.clone(), None);
        let id = notifier
            .insert_with_dedup(
                "warning",
                "t",
                "type-a",
                Some("ag"),
                Some("ten"),
                "r",
                serde_json::json!({}),
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        notifier
            .transition_status(
                &id,
                agentum_core::models::alert::AlertStatus::Suppressed,
                "op",
                "ten",
            )
            .await
            .unwrap();
        let err = notifier
            .transition_status(
                &id,
                agentum_core::models::alert::AlertStatus::Investigating,
                "op",
                "ten",
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("invalid transition"), "got: {err}");
    }

    #[tokio::test]
    async fn dedup_key_format_is_stable_under_inputs() {
        // Same inputs → same key. Different inputs → different keys.
        // The on-disk migration backfill uses the same hash construction;
        // a divergence between rust and SQL would silently break dedup
        // for backfilled rows.
        let k1 = dedup_key_for("ten", "type-a", Some("ag"), None, "r", None);
        let k2 = dedup_key_for("ten", "type-a", Some("ag"), None, "r", None);
        assert_eq!(k1, k2);
        assert!(k1.starts_with("v1:"));
        assert_eq!(k1.len(), 3 + 64); // "v1:" + 32-byte sha256 in hex
        let k3 = dedup_key_for("ten", "type-a", Some("ag"), None, "r2", None);
        assert_ne!(k1, k3);
        let k4 = dedup_key_for("ten2", "type-a", Some("ag"), None, "r", None);
        assert_ne!(k1, k4);
        let k5 = dedup_key_for("ten", "type-a", None, None, "r", None);
        assert_ne!(k1, k5); // None != Some("ag")
    }

    /// F-51 (C3-FIX-8): the customer dimension splits the dedup grain when
    /// present, and `customer_id = None` / `Some("")` leaves the key
    /// byte-for-byte identical to the pre-F-51 hash (no regression to the
    /// cross-customer surge collapse).
    #[tokio::test]
    async fn dedup_key_splits_per_customer_keeping_none_stable() {
        let no_cust = dedup_key_for("ten", "tool_deny", Some("ag"), None, "/curl", None);
        let cust_a = dedup_key_for("ten", "tool_deny", Some("ag"), None, "/curl", Some("acme"));
        let cust_b = dedup_key_for("ten", "tool_deny", Some("ag"), None, "/curl", Some("bigco"));

        // Different customers → different keys (the F-51 fix: per-customer
        // blocks become distinct firing rows).
        assert_ne!(
            cust_a, cust_b,
            "dedup_key must split signatures across distinct customers"
        );
        // Customer-less events keep the legacy key: an empty customer id must
        // NOT change the hash vs `None`, and neither may collide with a real
        // customer's slot.
        let empty_cust = dedup_key_for("ten", "tool_deny", Some("ag"), None, "/curl", Some(""));
        assert_eq!(
            no_cust, empty_cust,
            "Some(\"\") must hash identically to None (no legacy regression)"
        );
        assert_ne!(
            no_cust, cust_a,
            "a present customer must not collide with the customer-less slot"
        );
    }

    /// EV-02.4: two devices firing the same (tenant, type, agent, resource)
    /// must NOT collapse into one signature. The pre-EV-02 dedup_key ignored
    /// device_id entirely, so endpoint-plane alerts from different devices
    /// were rolling up under one row. Adding device_id to the hash splits
    /// them; passing `None` keeps the pre-EV-02 behavior for SDK-plane and
    /// platform-wide alerts (no per-device dimension).
    #[tokio::test]
    async fn dedup_key_distinguishes_devices_keeping_none_stable() {
        let no_dev = dedup_key_for("ten", "tool_deny", Some("ag"), None, "/bin/curl", None);
        let dev_a = dedup_key_for(
            "ten",
            "tool_deny",
            Some("ag"),
            Some("dev-a"),
            "/bin/curl",
            None,
        );
        let dev_b = dedup_key_for(
            "ten",
            "tool_deny",
            Some("ag"),
            Some("dev-b"),
            "/bin/curl",
            None,
        );

        // Different devices → different keys (the EV-02 fix).
        assert_ne!(
            dev_a, dev_b,
            "dedup_key must split signatures across distinct devices"
        );
        // None is its own slot; pre-EV-02 SDK-plane callers continue to
        // collapse under one row.
        assert_ne!(
            no_dev, dev_a,
            "device_id=None must not collide with device_id=Some(_)"
        );
        // Stability: same device, same key.
        let dev_a_again = dedup_key_for(
            "ten",
            "tool_deny",
            Some("ag"),
            Some("dev-a"),
            "/bin/curl",
            None,
        );
        assert_eq!(dev_a, dev_a_again);
    }

    // ---- F-27: system/bridge alerts honour suppression rules ----

    /// F-27 — an alert inserted via `insert_with_dedup` (the path the
    /// audit→alert bridge uses) is diverted to a `suppressed` row when a
    /// matching tenant suppression rule is wired onto the notifier. This
    /// is the fix: previously only `AlertSink` consulted suppression, so
    /// system-bridge alerts were un-suppressible.
    #[tokio::test]
    async fn bridge_insert_is_suppressed_by_matching_rule() {
        let pool = test_pool().await;
        let tenant = "11111111-1111-1111-1111-111111111111";
        insert_suppression_rule(
            &pool,
            tenant,
            "tenant",
            None,
            r#"{"alert_type":"tool_call_blocked"}"#,
        )
        .await;

        let evaluator = Arc::new(crate::suppression::SuppressionEvaluator::new(pool.clone()));
        evaluator.reload_all().await.unwrap();

        let notifier = AlertNotifier::new(pool.clone(), None).with_suppression(evaluator);

        let id = notifier
            .insert_with_dedup(
                "critical",
                "Tool Call Blocked",
                "tool_call_blocked",
                Some("agent-1"),
                Some(tenant),
                "tool:write_file",
                serde_json::json!({"tool": "write_file"}),
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();

        assert_eq!(status_of(&pool, &id).await, "suppressed");
        let detail: String = sqlx::query_scalar("SELECT detail FROM alerts WHERE alert_id = $1")
            .bind(&id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(detail.contains("suppressed_by"), "detail={detail}");
    }

    /// A non-matching rule lets the bridge insert land `open` (control).
    #[tokio::test]
    async fn bridge_insert_not_suppressed_when_rule_does_not_match() {
        let pool = test_pool().await;
        let tenant = "11111111-1111-1111-1111-111111111111";
        insert_suppression_rule(
            &pool,
            tenant,
            "tenant",
            None,
            r#"{"alert_type":"some_other_type"}"#,
        )
        .await;

        let evaluator = Arc::new(crate::suppression::SuppressionEvaluator::new(pool.clone()));
        evaluator.reload_all().await.unwrap();
        let notifier = AlertNotifier::new(pool.clone(), None).with_suppression(evaluator);

        let id = notifier
            .insert_with_dedup(
                "critical",
                "Tool Call Blocked",
                "tool_call_blocked",
                Some("agent-1"),
                Some(tenant),
                "tool:write_file",
                serde_json::json!({"tool": "write_file"}),
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(status_of(&pool, &id).await, "open");
    }

    /// F-27 + F-28 — a project-scoped suppression rule only suppresses a
    /// bridge insert whose resolved project_id matches; a cross-project
    /// firing stays `open` (scope honoured at fire time, not tenant-wide).
    #[tokio::test]
    async fn bridge_project_scoped_rule_only_suppresses_matching_project() {
        let pool = test_pool().await;
        let tenant = "11111111-1111-1111-1111-111111111111";
        let proj = uuid::Uuid::new_v4();
        let other_proj = uuid::Uuid::new_v4();
        insert_suppression_rule(
            &pool,
            tenant,
            "project",
            Some(&proj.to_string()),
            r#"{"alert_type":"tool_call_blocked"}"#,
        )
        .await;

        let evaluator = Arc::new(crate::suppression::SuppressionEvaluator::new(pool.clone()));
        evaluator.reload_all().await.unwrap();
        let notifier = AlertNotifier::new(pool.clone(), None).with_suppression(evaluator);

        // Matching project ⇒ suppressed.
        let id_match = notifier
            .insert_with_dedup(
                "critical",
                "Tool Call Blocked",
                "tool_call_blocked",
                Some("agent-1"),
                Some(tenant),
                "tool:write_file:p1",
                serde_json::json!({"tool": "write_file"}),
                None,
                None,
                Some(proj),
                None,
            )
            .await
            .unwrap();
        assert_eq!(status_of(&pool, &id_match).await, "suppressed");

        // Different project ⇒ NOT suppressed (lands open).
        let id_other = notifier
            .insert_with_dedup(
                "critical",
                "Tool Call Blocked",
                "tool_call_blocked",
                Some("agent-2"),
                Some(tenant),
                "tool:write_file:p2",
                serde_json::json!({"tool": "write_file"}),
                None,
                None,
                Some(other_proj),
                None,
            )
            .await
            .unwrap();
        assert_eq!(status_of(&pool, &id_other).await, "open");
    }
}

/// Alert-webhook DLQ tenant isolation. Pure in-memory: no database needed.
#[cfg(test)]
mod dlq_tenant_isolation_tests {
    use super::{AlertDlqEntry, AlertWebhookDlq};
    use uuid::Uuid;

    fn entry(tenant: &str, workspace: Option<Uuid>, agent: Option<&str>) -> AlertDlqEntry {
        AlertDlqEntry {
            id: Uuid::new_v4().to_string(),
            tenant_id: tenant.to_string(),
            workspace_id: workspace,
            agent_id: agent.map(str::to_string),
            failed_at: "2026-12-05T00:00:00Z".to_string(),
            payload: serde_json::json!({ "title": format!("alert for {tenant}") }),
        }
    }

    #[test]
    fn drain_never_returns_or_removes_another_tenants_entries() {
        let dlq = AlertWebhookDlq::new();
        assert!(dlq.push(entry("tenant-a", None, Some("agent-a"))));
        assert!(dlq.push(entry("tenant-b", None, Some("agent-b"))));
        assert!(dlq.push(entry("tenant-b", None, None)));

        // tenant-a drains with an accept-everything filter: it must get only
        // its own entry, and tenant-b's two entries must still be queued.
        let drained = dlq.drain_for("tenant-a", |_| true);
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0]["payload"]["title"], "alert for tenant-a");
        assert_eq!(dlq.len(), 2);

        let drained_b = dlq.drain_for("tenant-b", |_| true);
        assert_eq!(drained_b.len(), 2);
        assert!(drained_b
            .iter()
            .all(|e| e["payload"]["title"] == "alert for tenant-b"));
        assert!(dlq.is_empty());
    }

    #[test]
    fn drain_keeps_entries_the_scope_filter_rejects() {
        let dlq = AlertWebhookDlq::new();
        let ws1 = Uuid::new_v4();
        let ws2 = Uuid::new_v4();
        assert!(dlq.push(entry("tenant-a", Some(ws1), None)));
        assert!(dlq.push(entry("tenant-a", Some(ws2), None)));

        let drained = dlq.drain_for("tenant-a", |e| e.workspace_id == Some(ws1));
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0]["workspace_id"], serde_json::json!(ws1));
        // The ws2 entry is left for a caller scoped to ws2.
        assert_eq!(dlq.len(), 1);
        let rest = dlq.drain_for("tenant-a", |e| e.workspace_id == Some(ws2));
        assert_eq!(rest.len(), 1);
        assert!(dlq.is_empty());
    }

    #[test]
    fn drain_for_unknown_tenant_is_empty() {
        let dlq = AlertWebhookDlq::new();
        assert!(dlq.push(entry("tenant-a", None, None)));
        assert!(dlq.drain_for("tenant-z", |_| true).is_empty());
        assert_eq!(dlq.len(), 1);
    }

    #[test]
    fn one_tenant_cannot_fill_another_tenants_capacity() {
        let dlq = AlertWebhookDlq::new();
        for _ in 0..AlertWebhookDlq::MAX_PER_TENANT {
            assert!(dlq.push(entry("noisy", None, None)));
        }
        // The noisy tenant is capped...
        assert!(!dlq.push(entry("noisy", None, None)));
        // ...but a different tenant can still queue its failures.
        assert!(dlq.push(entry("quiet", None, None)));
        assert_eq!(dlq.drain_for("quiet", |_| true).len(), 1);
    }
}
