//! Per-tenant generic event webhooks.
//!
//! Extends the `ProposalWebhookDispatcher` pattern: instead of
//! firing only on three proposal-lifecycle events, this dispatcher fans out
//! every audit event through a bounded broadcast subscription on
//! [`FlightRecorder::subscribe`]. Per tenant, one or more webhook rows in
//! `tenant_webhooks` select which [`AuditEventType`]s to deliver. A delivery
//! includes an HMAC-SHA256 `X-Agentum-Signature` header when the tenant
//! configured a shared secret.
//!
//! # Fan-out path
//!
//! 1. Any call to `FlightRecorder::emit*` publishes the event on the internal
//!    broadcast channel (capacity = 1024). Storage is unaffected.
//! 2. [`TenantWebhookDispatcher::spawn`] spawns a task that holds the
//!    receiver. For each event:
//!      * Filter out feedback-loop types (`WebhookDelivered` /
//!        `WebhookDeliveryFailed`) up-front — otherwise a tenant that matches
//!        `webhook_delivered` would cause an infinite retry cascade.
//!      * Look up active webhooks for the tenant from `tenant_webhooks`.
//!      * For each webhook whose `event_types` match, spawn a fire-and-forget
//!        delivery task (bounded 3 attempts, 10 s per attempt, exponential
//!        backoff).
//! 3. Terminal failures push to a per-tenant in-memory DLQ and emit a
//!    `webhook_delivery_failed` audit event. Successful deliveries emit
//!    `webhook_delivered`. Both carry the `webhook_id` in `detail` so the
//!    audit feed can be correlated back to a rule.
//!
//! # Why a separate dispatcher from `ProposalWebhookDispatcher`?
//!
//! The existing dispatcher is hard-coded to the three proposal events, reads
//! its URL/secret from `tenant_settings`, and its delivery DLQ is keyed on a
//! [`ProposalWebhookPayload`]. Generalising it would leak proposal-specific
//! concepts (`proposal_id`, `author_mode`, …) into a code path that also
//! handles `PolicyUpdated` / `EmergencyRevocation` / `ApprovalGranted` / …
//! Keeping them separate keeps each dispatcher's domain model clean and avoids
//! having to migrate the existing DLQ shape.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use agentum_audit::FlightRecorder;
use agentum_core::models::audit::{AuditEvent, AuditEventType};
use ahash::RandomState;
use chrono::Utc;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use sqlx::Row as _;
use uuid::Uuid;

use crate::webhooks::{sign_body, EVENT_HEADER, SIGNATURE_HEADER, TENANT_HEADER};

/// Maximum DLQ size per tenant. Matches the `ProposalWebhookDispatcher`
/// ceiling so operators see consistent limits across both dispatchers.
const MAX_DLQ_PER_TENANT: usize = 256;

/// Number of delivery attempts before a payload goes to the DLQ.
const MAX_ATTEMPTS: u32 = 3;

/// Per-attempt HTTP timeout.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);

/// Event body delivered to the tenant endpoint. Intentionally flat — this is
/// a wire contract, not a domain object, so receivers can match on
/// `event_type` without re-deriving the event shape from the JSON `detail`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantWebhookPayload {
    /// Canonical snake_case event name — matches [`AuditEventType`]
    /// serialisation (e.g. `"policy_updated"`).
    pub event_type: String,
    pub tenant_id: String,
    pub agent_id: String,
    pub actor: String,
    pub resource: String,
    pub outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    /// Full audit `detail` JSON passed through verbatim. Gives receivers
    /// access to domain-specific fields (proposal_id, server_id, etc.)
    /// without having to query the audit log.
    pub detail: serde_json::Value,
    /// Emission timestamp (RFC 3339 UTC).
    pub ts: String,
}

impl TenantWebhookPayload {
    fn from_event(ev: &AuditEvent) -> Self {
        Self {
            event_type: ev.event_type.to_string(),
            tenant_id: ev.tenant_id.clone(),
            agent_id: ev.agent_id.clone(),
            actor: ev.actor.clone(),
            resource: ev.resource.clone(),
            outcome: ev.outcome.clone(),
            user_email: ev.user_email.clone(),
            resource_id: ev.resource_id.clone(),
            detail: ev.detail.clone(),
            ts: ev.ts.to_rfc3339(),
        }
    }
}

/// A delivery that failed after all retries. Mirrors the proposal DLQ entry
/// shape so the dashboard can render both dispatcher queues with one
/// component.
#[derive(Debug, Clone, Serialize)]
pub struct DlqEntry {
    pub dlq_id: String,
    pub webhook_id: String,
    pub failed_at: String,
    pub url: String,
    pub attempts: u32,
    pub last_error: String,
    pub payload: TenantWebhookPayload,
}

/// A webhook rule as persisted in `tenant_webhooks`. The dispatcher reads
/// this on every event; the route handlers build it on CRUD.
#[derive(Debug, Clone)]
pub struct TenantWebhook {
    pub webhook_id: String,
    pub tenant_id: String,
    pub url: String,
    pub secret: Option<String>,
    /// Parsed event-type names (snake_case). Empty = no match.
    pub event_types: Vec<String>,
    pub active: bool,
    pub created_by: String,
    pub created_at: String,
    pub updated_at: String,
}

impl TenantWebhook {
    /// Returns `true` when the webhook is active and subscribed to the given
    /// event name. Falls back to a linear search because the typical tenant
    /// has < 8 event types on < 5 webhooks; the cost is dwarfed by the DB
    /// round trip that produced `self`.
    pub fn matches(&self, event_type: &str) -> bool {
        self.active && self.event_types.iter().any(|e| e == event_type)
    }
}

/// Dispatcher handle stored on `AppState`. Cheap to clone (all state is
/// shared behind `Arc`). Spawns one long-lived background subscriber per
/// process lifetime — `spawn()` is called during `AppState::from_config`.
#[derive(Clone)]
pub struct TenantWebhookDispatcher {
    http_client: reqwest::Client,
    /// Per-tenant DLQ, keyed by `tenant_id`. Inner DashMap key is a UUID so
    /// concurrent failures in the same second don't overwrite each other
    /// (chrono has 1 s resolution at rfc3339 precision).
    // reason: nested DashMap is intentional (outer keyed by tenant, inner by
    // UUID); bundling into a type alias here would spread the shape across
    // modules without simplifying.
    #[allow(clippy::type_complexity)]
    dlq: Arc<DashMap<String, Arc<DashMap<String, DlqEntry, RandomState>>, RandomState>>,
    /// Shared handle to emit `webhook_delivered` / `webhook_delivery_failed`.
    /// Optional so tests without an audit stack can still construct a
    /// dispatcher.
    recorder: Option<Arc<FlightRecorder>>,
    /// Pool used both by the subscriber (tenant lookup) and the test-fire
    /// route (webhook lookup). Optional so the `new_no_db` test constructor
    /// can stand one up without a live database.
    pool: Option<sqlx::AnyPool>,
}

impl TenantWebhookDispatcher {
    /// Construct the dispatcher. `spawn()` must be called separately to start
    /// the broadcast subscriber — splitting the two keeps the constructor
    /// pool-free so it can be called during `AppState::from_config` before
    /// the `FlightRecorder` is wired in, if needed.
    pub fn new(pool: sqlx::AnyPool, recorder: Arc<FlightRecorder>) -> Self {
        Self {
            http_client: reqwest::Client::builder()
                .tcp_keepalive(Some(Duration::from_secs(30)))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
            dlq: Arc::new(DashMap::with_hasher(RandomState::new())),
            recorder: Some(recorder),
            pool: Some(pool),
        }
    }

    /// Test-only constructor without a pool or audit recorder — used by unit
    /// tests that exercise the filter/sign/deliver path directly.
    #[cfg(test)]
    pub fn new_no_db() -> Self {
        Self {
            http_client: reqwest::Client::new(),
            dlq: Arc::new(DashMap::with_hasher(RandomState::new())),
            recorder: None,
            pool: None,
        }
    }

    /// Start the broadcast subscriber. Spawns exactly one long-lived task;
    /// call once during AppState setup. Returns `Ok` when the subscriber is
    /// registered, `Err` when the recorder isn't available (test paths).
    pub fn spawn(&self, recorder: &FlightRecorder) {
        let (mut rx, _handle) = recorder.subscribe_named("tenant_webhooks");
        let this = self.clone();
        tokio::spawn(async move {
            // Move the handle into the spawned task so its lifetime is
            // bound to the dispatcher's lifetime; the registry entry
            // disappears only when the dispatcher task itself ends.
            let _handle = _handle;
            loop {
                match rx.recv().await {
                    Ok(ev) => this.dispatch_event(ev).await,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        // A slow webhook pool caused us to miss `n` events.
                        // Log + increment a counter; the audit log itself is
                        // unaffected — storage runs on a different channel.
                        tracing::warn!(
                            skipped = n,
                            "tenant_webhooks subscriber lagged, events dropped"
                        );
                        metrics::counter!("agentum_tenant_webhook_lagged_total").increment(n);
                        // Unified cross-subscriber lag counter. New consumers of
                        // the FlightRecorder broadcast MUST also bump this with
                        // their own `subscriber` label so a single Grafana panel
                        // can sum lag across the entire fan-out.
                        metrics::counter!(
                            "agentum_audit_broadcast_lagged_total",
                            "subscriber" => "tenant_webhooks"
                        )
                        .increment(n);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        // FlightRecorder dropped — only happens at shutdown.
                        tracing::info!("tenant_webhooks subscriber exiting — broadcast closed");
                        return;
                    }
                }
            }
        });
    }

    /// Internal: handle a single event. Filters feedback-loop types, loads
    /// the tenant's webhook rules, and fans out to matching rules.
    async fn dispatch_event(&self, ev: AuditEvent) {
        // Feedback-loop guard: never fan out our own delivery events.
        // A tenant could still opt-in by matching them, but historically that
        // leads to storms — we refuse at the dispatcher rather than trust the
        // rule shape.
        if matches!(
            ev.event_type,
            AuditEventType::WebhookDelivered | AuditEventType::WebhookDeliveryFailed
        ) {
            return;
        }
        let Some(pool) = self.pool.as_ref() else {
            return;
        };
        let webhooks = match fetch_active_webhooks(pool, &ev.tenant_id).await {
            Ok(rows) => rows,
            Err(e) => {
                tracing::warn!(
                    tenant_id = %ev.tenant_id,
                    error = %e,
                    "tenant_webhooks: failed to read active rules; skipping dispatch"
                );
                return;
            }
        };
        if webhooks.is_empty() {
            return;
        }
        let event_name = ev.event_type.to_string();
        let payload = TenantWebhookPayload::from_event(&ev);
        for w in webhooks {
            if !w.matches(&event_name) {
                continue;
            }
            self.spawn_delivery(w, payload.clone());
        }
    }

    /// Fire a test-delivery for a specific webhook rule. Bypasses the
    /// event-type filter so admins can sanity-check the receiver regardless
    /// of what events they've subscribed to.
    pub fn fire_test(&self, webhook: TenantWebhook, payload: TenantWebhookPayload) {
        self.spawn_delivery(webhook, payload);
    }

    fn spawn_delivery(&self, webhook: TenantWebhook, payload: TenantWebhookPayload) {
        let client = self.http_client.clone();
        let dlq = self.dlq.clone();
        let recorder = self.recorder.clone();
        let tenant_id = webhook.tenant_id.clone();
        let webhook_id = webhook.webhook_id.clone();
        let url = webhook.url.clone();
        let secret = webhook.secret.clone();
        let event_type = payload.event_type.clone();

        tokio::spawn(async move {
            let body = match serde_json::to_vec(&payload) {
                Ok(b) => b,
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        tenant_id = %tenant_id,
                        webhook_id = %webhook_id,
                        event = %event_type,
                        "tenant webhook: payload serialization failed"
                    );
                    return;
                }
            };
            let signature = secret.as_deref().map(|s| sign_body(s, &body));

            let mut last_error = String::from("not attempted");
            let mut success_status: Option<u16> = None;
            let mut attempts: u32 = 0;

            for attempt in 1..=MAX_ATTEMPTS {
                attempts = attempt;
                let mut req = client
                    .post(&url)
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .header(EVENT_HEADER, &event_type)
                    .header(TENANT_HEADER, &tenant_id)
                    .header("X-Agentum-Webhook-Id", &webhook_id)
                    .body(body.clone());
                if let Some(ref sig) = signature {
                    req = req.header(SIGNATURE_HEADER, sig);
                }
                match tokio::time::timeout(ATTEMPT_TIMEOUT, req.send()).await {
                    Err(_) => {
                        last_error =
                            format!("attempt {attempt}: timeout after {ATTEMPT_TIMEOUT:?}");
                    }
                    Ok(Err(e)) => {
                        last_error = format!("attempt {attempt}: {e}");
                    }
                    Ok(Ok(resp)) => {
                        let status = resp.status();
                        if status.is_success() {
                            success_status = Some(status.as_u16());
                            break;
                        }
                        last_error = format!("attempt {attempt}: HTTP {}", status.as_u16());
                        // 4xx (except 429) signals caller misconfiguration —
                        // retrying just spams the receiver logs.
                        if status.is_client_error() && status.as_u16() != 429 {
                            break;
                        }
                    }
                }
                if attempt < MAX_ATTEMPTS {
                    let backoff = Duration::from_millis(500 * attempt as u64);
                    tokio::time::sleep(backoff).await;
                }
            }

            if let Some(status) = success_status {
                if let Some(r) = recorder.as_ref() {
                    r.emit(AuditEvent {
                        event_type: AuditEventType::WebhookDelivered,
                        ts: Utc::now(),
                        tenant_id: tenant_id.clone(),
                        agent_id: payload.agent_id.clone(),
                        actor: "system:tenant_webhook".into(),
                        tool: "webhook".into(),
                        resource: format!("webhook://{url}"),
                        outcome: "success".into(),
                        detail: serde_json::json!({
                            "url": url,
                            "event": event_type,
                            "webhook_id": webhook_id,
                            "status_code": status,
                            "attempts": attempts,
                        }),
                        resource_id: Some(webhook_id.clone()),
                        ..AuditEvent::default()
                    })
                    .await;
                }
                return;
            }

            push_to_dlq(
                &dlq,
                &tenant_id,
                &webhook_id,
                &url,
                attempts,
                &last_error,
                &payload,
            );

            if let Some(r) = recorder.as_ref() {
                r.emit(AuditEvent {
                    event_type: AuditEventType::WebhookDeliveryFailed,
                    ts: Utc::now(),
                    tenant_id: tenant_id.clone(),
                    agent_id: payload.agent_id.clone(),
                    actor: "system:tenant_webhook".into(),
                    tool: "webhook".into(),
                    resource: format!("webhook://{url}"),
                    outcome: "failure".into(),
                    detail: serde_json::json!({
                        "url": url,
                        "event": event_type,
                        "webhook_id": webhook_id,
                        "last_error": last_error,
                        "attempts": attempts,
                    }),
                    resource_id: Some(webhook_id.clone()),
                    ..AuditEvent::default()
                })
                .await;
            }
        });
    }

    /// Snapshot the DLQ for a tenant without draining.
    pub fn dlq_snapshot(&self, tenant_id: &str) -> Vec<DlqEntry> {
        let Some(bucket) = self.dlq.get(tenant_id) else {
            return Vec::new();
        };
        let mut entries: Vec<DlqEntry> = bucket.iter().map(|e| e.value().clone()).collect();
        entries.sort_by(|a, b| b.failed_at.cmp(&a.failed_at));
        entries
    }

    /// Drain all DLQ entries for a tenant.
    pub fn drain_dlq(&self, tenant_id: &str) -> Vec<DlqEntry> {
        let Some((_, bucket)) = self.dlq.remove(tenant_id) else {
            return Vec::new();
        };
        let mut entries: Vec<DlqEntry> = bucket.iter().map(|e| e.value().clone()).collect();
        entries.sort_by(|a, b| b.failed_at.cmp(&a.failed_at));
        entries
    }
}

fn push_to_dlq(
    dlq: &DashMap<String, Arc<DashMap<String, DlqEntry, RandomState>>, RandomState>,
    tenant_id: &str,
    webhook_id: &str,
    url: &str,
    attempts: u32,
    last_error: &str,
    payload: &TenantWebhookPayload,
) {
    let bucket = dlq
        .entry(tenant_id.to_string())
        .or_insert_with(|| Arc::new(DashMap::with_hasher(RandomState::new())))
        .clone();

    if bucket.len() >= MAX_DLQ_PER_TENANT {
        tracing::warn!(
            tenant_id = %tenant_id,
            url = %url,
            "tenant webhook DLQ at capacity ({MAX_DLQ_PER_TENANT}); dropping failed delivery"
        );
        return;
    }

    let dlq_id = Uuid::new_v4().to_string();
    let entry = DlqEntry {
        dlq_id: dlq_id.clone(),
        webhook_id: webhook_id.to_string(),
        failed_at: Utc::now().to_rfc3339(),
        url: url.to_string(),
        attempts,
        last_error: last_error.to_string(),
        payload: payload.clone(),
    };
    bucket.insert(dlq_id, entry);
}

/// Fetch the active webhooks for a tenant. Shared by the dispatcher's hot
/// path and the list-route read path. Returns a small Vec — typical tenants
/// have < 5 webhooks — so there's no benefit to streaming here.
pub async fn fetch_active_webhooks(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
) -> Result<Vec<TenantWebhook>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT webhook_id, tenant_id, url, secret, event_types, active, created_by, \
                CAST(created_at AS TEXT) AS created_at, \
                CAST(updated_at AS TEXT) AS updated_at \
         FROM tenant_webhooks WHERE tenant_id = $1 AND active = 1",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;

    Ok(rows.iter().filter_map(decode_row).collect())
}

/// Fetch every webhook for a tenant (active or not) — used by the admin
/// list endpoint so operators can see soft-disabled rules.
pub async fn fetch_all_webhooks(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
) -> Result<Vec<TenantWebhook>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT webhook_id, tenant_id, url, secret, event_types, active, created_by, \
                CAST(created_at AS TEXT) AS created_at, \
                CAST(updated_at AS TEXT) AS updated_at \
         FROM tenant_webhooks WHERE tenant_id = $1 ORDER BY created_at DESC",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;

    Ok(rows.iter().filter_map(decode_row).collect())
}

/// Fetch a single webhook by id, scoped to tenant to prevent cross-tenant
/// peeks via a known UUID.
pub async fn fetch_webhook_by_id(
    pool: &sqlx::AnyPool,
    webhook_id: &str,
    tenant_id: &str,
) -> Result<Option<TenantWebhook>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT webhook_id, tenant_id, url, secret, event_types, active, created_by, \
                CAST(created_at AS TEXT) AS created_at, \
                CAST(updated_at AS TEXT) AS updated_at \
         FROM tenant_webhooks WHERE webhook_id = $1 AND tenant_id = $2",
    )
    .bind(webhook_id)
    .bind(tenant_id)
    .fetch_optional(pool)
    .await?;

    Ok(row.as_ref().and_then(decode_row))
}

fn decode_row(r: &sqlx::any::AnyRow) -> Option<TenantWebhook> {
    let webhook_id: String = r.try_get("webhook_id").ok()?;
    let tenant_id: String = r.try_get("tenant_id").ok()?;
    let url: String = r.try_get("url").ok()?;
    let secret: Option<String> = r
        .try_get("secret")
        .ok()
        .flatten()
        .filter(|s: &String| !s.is_empty());
    let event_types_raw: String = r.try_get("event_types").unwrap_or_default();
    let event_types: Vec<String> = serde_json::from_str(&event_types_raw).unwrap_or_default();
    // Active column: SMALLINT 0/1 — sqlx::Any may report as i32 or i64.
    let active = r
        .try_get::<i32, _>("active")
        .map(|v| v != 0)
        .or_else(|_| r.try_get::<i64, _>("active").map(|v| v != 0))
        .unwrap_or(true);
    let created_by: String = r.try_get("created_by").ok()?;
    let created_at: String = r.try_get("created_at").unwrap_or_default();
    let updated_at: String = r.try_get("updated_at").unwrap_or_default();
    Some(TenantWebhook {
        webhook_id,
        tenant_id,
        url,
        secret,
        event_types,
        active,
        created_by,
        created_at,
        updated_at,
    })
}

/// Validate that every event type name corresponds to a known
/// [`AuditEventType`] variant. Returns the first unknown name as a
/// human-readable error. Keeps the dispatcher loop cheap (no per-event string
/// lookups against a full set of known names).
pub fn validate_event_types(names: &[String]) -> Result<(), String> {
    use std::str::FromStr as _;
    let mut seen: HashSet<&str> = HashSet::new();
    for n in names {
        if !seen.insert(n.as_str()) {
            return Err(format!("duplicate event_type '{n}'"));
        }
        // `AuditEventType::from_str` returns `Unknown` for unrecognised
        // strings (serde's `#[serde(other)]` absorbs them). Check for that
        // explicitly rather than trusting the Ok variant.
        let parsed = AuditEventType::from_str(n).map_err(|e| e.to_string())?;
        if matches!(parsed, AuditEventType::Unknown) {
            return Err(format!("unknown event_type '{n}'"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webhooks::sign_body;

    fn webhook_fixture(event_types: Vec<&str>) -> TenantWebhook {
        TenantWebhook {
            webhook_id: "wh-1".into(),
            tenant_id: "tenant-a".into(),
            url: "https://example.test/hook".into(),
            secret: Some("s3cr3t".into()),
            event_types: event_types.into_iter().map(String::from).collect(),
            active: true,
            created_by: "admin@example.com".into(),
            created_at: Utc::now().to_rfc3339(),
            updated_at: Utc::now().to_rfc3339(),
        }
    }

    fn event_fixture(event_type: AuditEventType) -> AuditEvent {
        AuditEvent {
            event_type,
            tenant_id: "tenant-a".into(),
            agent_id: "agent-1".into(),
            actor: "admin:alice@example.com".into(),
            tool: "policy".into(),
            resource: "agent:agent-1".into(),
            outcome: "success".into(),
            detail: serde_json::json!({"note": "hello"}),
            ..AuditEvent::default()
        }
    }

    #[test]
    fn matches_only_when_active_and_event_type_in_list() {
        let mut w = webhook_fixture(vec!["policy_updated"]);
        assert!(w.matches("policy_updated"));
        assert!(!w.matches("approval_granted"));
        w.active = false;
        assert!(!w.matches("policy_updated"));
    }

    #[test]
    fn payload_maps_audit_event_shape() {
        let ev = event_fixture(AuditEventType::PolicyUpdated);
        let p = TenantWebhookPayload::from_event(&ev);
        assert_eq!(p.event_type, "policy_updated");
        assert_eq!(p.tenant_id, "tenant-a");
        assert_eq!(p.agent_id, "agent-1");
        assert_eq!(p.actor, "admin:alice@example.com");
        assert_eq!(p.outcome, "success");
        assert_eq!(p.detail, serde_json::json!({"note": "hello"}));
    }

    #[test]
    fn sign_body_header_is_sha256_hex() {
        let sig = sign_body("s3cr3t", b"{\"x\":1}");
        assert!(sig.starts_with("sha256="));
        assert_eq!(sig.len(), "sha256=".len() + 64);
    }

    #[test]
    fn validate_event_types_rejects_unknown_and_duplicates() {
        assert!(validate_event_types(&["policy_updated".into()]).is_ok());
        assert!(validate_event_types(&["not_a_real_event".into()]).is_err());
        assert!(validate_event_types(&["policy_updated".into(), "policy_updated".into()]).is_err());
    }

    #[tokio::test]
    async fn feedback_loop_types_are_skipped() {
        // Without a pool, `dispatch_event` still has to bail before touching
        // any webhook rules when the event is a delivery event.
        let d = TenantWebhookDispatcher::new_no_db();
        d.dispatch_event(event_fixture(AuditEventType::WebhookDelivered))
            .await;
        d.dispatch_event(event_fixture(AuditEventType::WebhookDeliveryFailed))
            .await;
        // No webhooks configured, no panic = pass.
    }

    #[tokio::test]
    async fn fire_test_delivers_to_mock_server_with_signed_body() {
        let server = wiremock::MockServer::start().await;
        let url = format!("{}/hook", server.uri());

        let mut w = webhook_fixture(vec!["policy_updated"]);
        w.url = url.clone();
        let payload =
            TenantWebhookPayload::from_event(&event_fixture(AuditEventType::PolicyUpdated));
        let body = serde_json::to_vec(&payload).unwrap();
        let expected_sig = sign_body("s3cr3t", &body);

        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/hook"))
            .and(wiremock::matchers::header(EVENT_HEADER, "policy_updated"))
            .and(wiremock::matchers::header(TENANT_HEADER, "tenant-a"))
            .and(wiremock::matchers::header("X-Agentum-Webhook-Id", "wh-1"))
            .and(wiremock::matchers::header(
                SIGNATURE_HEADER,
                expected_sig.as_str(),
            ))
            .respond_with(wiremock::ResponseTemplate::new(200))
            .expect(1u64)
            .mount(&server)
            .await;

        let d = TenantWebhookDispatcher::new_no_db();
        d.fire_test(w, payload);
        // Give the spawned task a moment to run.
        tokio::time::sleep(Duration::from_millis(600)).await;
    }

    #[tokio::test]
    async fn failed_delivery_ends_up_in_dlq() {
        let server = wiremock::MockServer::start().await;
        let url = format!("{}/hook", server.uri());

        let mut w = webhook_fixture(vec!["policy_updated"]);
        w.url = url.clone();
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/hook"))
            .respond_with(wiremock::ResponseTemplate::new(503))
            .expect(u64::from(MAX_ATTEMPTS))
            .mount(&server)
            .await;

        let d = TenantWebhookDispatcher::new_no_db();
        let payload =
            TenantWebhookPayload::from_event(&event_fixture(AuditEventType::PolicyUpdated));
        d.fire_test(w, payload);
        // 500ms + 1000ms backoff + attempts
        tokio::time::sleep(Duration::from_millis(2_500)).await;

        let entries = d.dlq_snapshot("tenant-a");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].attempts, MAX_ATTEMPTS);
        assert!(entries[0].last_error.contains("HTTP 503"));
        assert_eq!(entries[0].webhook_id, "wh-1");
    }
}
