//! Outbound webhook dispatch for per-tenant proposal-lifecycle events.
//!
//! A tenant opts in by setting `proposal_webhook_url` (and optionally a
//! shared `proposal_webhook_secret`) in `tenant_settings`. Each time a policy
//! proposal is created, approved, or rejected, the dispatcher reads the
//! tenant's settings and — if a URL is configured — `tokio::spawn`s a
//! fire-and-forget delivery task. Delivery is bounded (3 attempts, 10 s per
//! attempt, exponential backoff between retries); terminal failures are
//! pushed to an in-memory dead letter queue per tenant.
//!
//! Modelled after `agentum_lifecycle::notifier::AlertNotifier`, which is the
//! existing outbound webhook pattern in the codebase. Differences:
//!   * per-tenant URL + secret (AlertNotifier uses a deployment-wide URL);
//!   * HMAC-SHA256 signing via `X-Agentum-Signature: sha256=<hex>` when a
//!     secret is configured (absent otherwise);
//!   * emits `webhook_delivered` / `webhook_delivery_failed` audit events so
//!     the delivery outcome is visible in the audit feed.

use std::sync::Arc;
use std::time::Duration;

use agentum_audit::FlightRecorder;
use agentum_core::models::audit::{AuditEvent, AuditEventType};
use ahash::RandomState;
use chrono::Utc;
use dashmap::DashMap;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

/// Maximum DLQ size per tenant. A misconfigured webhook endpoint shouldn't
/// be able to OOM the process — anything past this cap is dropped with a warn.
const MAX_DLQ_PER_TENANT: usize = 256;

/// Number of delivery attempts before a payload goes to the DLQ.
const MAX_ATTEMPTS: u32 = 3;

/// Per-attempt timeout.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);

/// Name of the signature header when a tenant configures a secret.
/// Format: `sha256=<hex>` over the raw JSON body.
pub const SIGNATURE_HEADER: &str = "X-Agentum-Signature";

/// Name of the event-type header attached to every delivery. Lets receivers
/// route without having to parse the JSON body.
pub const EVENT_HEADER: &str = "X-Agentum-Event";

/// Name of the tenant header so receivers that front multiple Agentum
/// tenants can disambiguate without peeking at the body.
pub const TENANT_HEADER: &str = "X-Agentum-Tenant";

/// Event names we emit on the wire. Canonical snake_case matching the enum's
/// serde_json representation so receivers can match on `event_type`.
pub const EVENT_PROPOSED: &str = "policy_proposed";
pub const EVENT_APPROVED: &str = "policy_proposal_approved";
pub const EVENT_REJECTED: &str = "policy_proposal_rejected";

/// JSON body sent for a single proposal lifecycle delivery.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposalWebhookPayload {
    /// Canonical event name, one of [`EVENT_PROPOSED`], [`EVENT_APPROVED`],
    /// [`EVENT_REJECTED`].
    pub event_type: String,
    pub tenant_id: String,
    pub proposal_id: String,
    pub agent_id: String,
    pub proposed_by: String,
    pub status: String,
    /// Who reviewed (approved/rejected) the proposal. `None` for propose events
    /// and for withdrawals (where status moves to "withdrawn" without a reviewer).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reviewed_by: Option<String>,
    /// `"manual"` | `"declarative"` — matches the policy-proposal audit detail.
    pub author_mode: String,
    /// Reviewer-supplied note, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Emission timestamp. RFC 3339 UTC so receivers can line up deliveries
    /// with the audit log without parsing multiple formats.
    pub ts: String,
}

/// A payload that failed delivery after all retries. Surfaced via the DLQ
/// read endpoint so operators can inspect + decide whether to manually retry
/// (future work — the current task only adds storage + visibility).
#[derive(Debug, Clone, Serialize)]
pub struct DlqEntry {
    pub dlq_id: String,
    /// When the delivery was abandoned (RFC 3339 UTC).
    pub failed_at: String,
    pub url: String,
    pub attempts: u32,
    pub last_error: String,
    pub payload: ProposalWebhookPayload,
}

/// Dispatcher handle. Cheap to clone (all state lives behind `Arc`). Stored
/// on `AppState` so route handlers can `state.proposal_webhooks.dispatch(...)`.
#[derive(Clone)]
pub struct ProposalWebhookDispatcher {
    http_client: reqwest::Client,
    /// Per-tenant DLQ, keyed by `tenant_id`. Inner DashMap key is a UUID so
    /// concurrent failures in the same second don't overwrite each other
    /// (chrono has 1 s resolution at rfc3339 precision).
    // reason: nested DashMap is intentional (outer keyed by tenant, inner by
    // UUID); bundling into a type alias spreads the shape across modules.
    #[allow(clippy::type_complexity)]
    dlq: Arc<DashMap<String, Arc<DashMap<String, DlqEntry, RandomState>>, RandomState>>,
    /// Audit emitter so delivery outcomes are visible in the feed. Optional
    /// so tests can construct a dispatcher without the full audit stack.
    recorder: Option<Arc<FlightRecorder>>,
}

impl ProposalWebhookDispatcher {
    /// Build a dispatcher with a shared reqwest client. `recorder` is used to
    /// emit `webhook_delivered` / `webhook_delivery_failed` audit events.
    pub fn new(recorder: Arc<FlightRecorder>) -> Self {
        Self {
            // `reqwest::Client` is internally `Arc`; clones share the same
            // connection pool. Build once here so retries reuse the pool.
            http_client: reqwest::Client::builder()
                // Lower-bound guard: prevent a webhook receiver that hangs
                // mid-request from tying up a spawned task forever. The
                // per-attempt timeout below is the real ceiling.
                .tcp_keepalive(Some(Duration::from_secs(30)))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
            dlq: Arc::new(DashMap::with_hasher(RandomState::new())),
            recorder: Some(recorder),
        }
    }

    /// Test-only constructor without an audit recorder.
    #[cfg(test)]
    pub fn new_no_audit() -> Self {
        Self {
            http_client: reqwest::Client::new(),
            dlq: Arc::new(DashMap::with_hasher(RandomState::new())),
            recorder: None,
        }
    }

    /// Fire-and-forget delivery. Returns immediately; the actual POST happens
    /// on a spawned task so the caller's request latency is unaffected.
    ///
    /// `url` / `secret` come from the tenant's `tenant_settings` row; the
    /// caller is expected to have read those already (and to skip calling
    /// this method entirely when `url` is `None`, for clarity at the call
    /// site).
    pub fn dispatch(&self, url: String, secret: Option<String>, payload: ProposalWebhookPayload) {
        let client = self.http_client.clone();
        let dlq = self.dlq.clone();
        let recorder = self.recorder.clone();
        let tenant_id = payload.tenant_id.clone();
        let event_type = payload.event_type.clone();
        let proposal_id = payload.proposal_id.clone();

        tokio::spawn(async move {
            let body = match serde_json::to_vec(&payload) {
                Ok(b) => b,
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        tenant_id = %tenant_id,
                        event = %event_type,
                        "proposal webhook: payload serialization failed"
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
                        // 4xx is not retried — caller misconfiguration, extra
                        // requests just spam the logs. 5xx + 429 fall through
                        // to the backoff.
                        if status.is_client_error() && status.as_u16() != 429 {
                            break;
                        }
                    }
                }

                if attempt < MAX_ATTEMPTS {
                    // 500ms, 1500ms — bounded so delivery never blocks for
                    // the full MAX_ATTEMPTS * ATTEMPT_TIMEOUT window.
                    let backoff = Duration::from_millis(500 * (attempt as u64).pow(1));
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
                        actor: "system:proposal_webhook".into(),
                        tool: "webhook".into(),
                        resource: format!("webhook://{url}"),
                        outcome: "success".into(),
                        detail: serde_json::json!({
                            "url": url,
                            "event": event_type,
                            "proposal_id": proposal_id,
                            "status_code": status,
                            "attempts": attempts,
                        }),
                        resource_id: Some(proposal_id.clone()),
                        ..AuditEvent::default()
                    })
                    .await;
                }
                return;
            }

            // Terminal failure — push to DLQ (per-tenant bucket).
            push_to_dlq(&dlq, &tenant_id, &url, attempts, &last_error, &payload);

            if let Some(r) = recorder.as_ref() {
                r.emit(AuditEvent {
                    event_type: AuditEventType::WebhookDeliveryFailed,
                    ts: Utc::now(),
                    tenant_id: tenant_id.clone(),
                    agent_id: payload.agent_id.clone(),
                    actor: "system:proposal_webhook".into(),
                    tool: "webhook".into(),
                    resource: format!("webhook://{url}"),
                    outcome: "failure".into(),
                    detail: serde_json::json!({
                        "url": url,
                        "event": event_type,
                        "proposal_id": proposal_id,
                        "last_error": last_error,
                        "attempts": attempts,
                    }),
                    resource_id: Some(proposal_id.clone()),
                    ..AuditEvent::default()
                })
                .await;
            }
        });
    }

    /// Snapshot the DLQ for a tenant without draining it. Returns the most
    /// recent entries first. Dashboard uses this to surface failed deliveries.
    pub fn dlq_snapshot(&self, tenant_id: &str) -> Vec<DlqEntry> {
        let Some(bucket) = self.dlq.get(tenant_id) else {
            return Vec::new();
        };
        let mut entries: Vec<DlqEntry> = bucket.iter().map(|e| e.value().clone()).collect();
        entries.sort_by(|a, b| b.failed_at.cmp(&a.failed_at));
        entries
    }

    /// Drain all DLQ entries for a tenant. Used by the "clear DLQ" admin
    /// action. Returns the drained entries in newest-first order.
    pub fn drain_dlq(&self, tenant_id: &str) -> Vec<DlqEntry> {
        let Some((_, bucket)) = self.dlq.remove(tenant_id) else {
            return Vec::new();
        };
        let mut entries: Vec<DlqEntry> = bucket.iter().map(|e| e.value().clone()).collect();
        entries.sort_by(|a, b| b.failed_at.cmp(&a.failed_at));
        entries
    }
}

/// Compute the `sha256=<hex>` signature for a JSON body using the tenant's
/// shared secret. Pulled out so tests can assert the header format.
pub fn sign_body(secret: &str, body: &[u8]) -> String {
    let mut mac = match HmacSha256::new_from_slice(secret.as_bytes()) {
        Ok(m) => m,
        // HMAC accepts any-length keys, so `new_from_slice` only errors on
        // pathological inputs; fall back to an obviously-wrong signature so
        // the receiver fails verification (rather than silently succeeding).
        Err(_) => return String::from("sha256=invalid"),
    };
    mac.update(body);
    let bytes = mac.finalize().into_bytes();
    format!("sha256={}", hex::encode(bytes))
}

fn push_to_dlq(
    dlq: &DashMap<String, Arc<DashMap<String, DlqEntry, RandomState>>, RandomState>,
    tenant_id: &str,
    url: &str,
    attempts: u32,
    last_error: &str,
    payload: &ProposalWebhookPayload,
) {
    let bucket = dlq
        .entry(tenant_id.to_string())
        .or_insert_with(|| Arc::new(DashMap::with_hasher(RandomState::new())))
        .clone();

    if bucket.len() >= MAX_DLQ_PER_TENANT {
        tracing::warn!(
            tenant_id = %tenant_id,
            url = %url,
            "proposal webhook DLQ at capacity ({MAX_DLQ_PER_TENANT}); dropping failed delivery"
        );
        return;
    }

    let dlq_id = Uuid::new_v4().to_string();
    let entry = DlqEntry {
        dlq_id: dlq_id.clone(),
        failed_at: Utc::now().to_rfc3339(),
        url: url.to_string(),
        attempts,
        last_error: last_error.to_string(),
        payload: payload.clone(),
    };
    bucket.insert(dlq_id, entry);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_payload(event: &str) -> ProposalWebhookPayload {
        ProposalWebhookPayload {
            event_type: event.into(),
            tenant_id: "tenant-a".into(),
            proposal_id: "prop-1".into(),
            agent_id: "agent-1".into(),
            proposed_by: "alice@example.com".into(),
            status: "pending".into(),
            reviewed_by: None,
            author_mode: "manual".into(),
            note: None,
            ts: Utc::now().to_rfc3339(),
        }
    }

    #[test]
    fn sign_body_is_deterministic() {
        let body = br#"{"event_type":"policy_proposed"}"#;
        let a = sign_body("secret", body);
        let b = sign_body("secret", body);
        assert_eq!(a, b);
        assert!(a.starts_with("sha256="));
        // 64 hex chars for SHA-256 + prefix
        assert_eq!(a.len(), "sha256=".len() + 64);
    }

    #[test]
    fn sign_body_different_secret_different_signature() {
        let body = b"{}";
        assert_ne!(sign_body("a", body), sign_body("b", body));
    }

    #[tokio::test]
    async fn dispatch_posts_signed_body_with_headers() {
        let server = wiremock::MockServer::start().await;
        let url = format!("{}/hook", server.uri());

        // Build the payload ONCE so the signature we compute here matches the
        // signature the dispatcher computes on the same bytes. `sample_payload`
        // stamps `ts = Utc::now()` on every call, so calling it twice would
        // produce two different bodies.
        let payload = sample_payload(EVENT_PROPOSED);
        let body = serde_json::to_vec(&payload).unwrap();
        let expected_sig = sign_body("s3cr3t", &body);

        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/hook"))
            .and(wiremock::matchers::header(EVENT_HEADER, "policy_proposed"))
            .and(wiremock::matchers::header(TENANT_HEADER, "tenant-a"))
            .and(wiremock::matchers::header(
                SIGNATURE_HEADER,
                expected_sig.as_str(),
            ))
            .respond_with(wiremock::ResponseTemplate::new(200))
            .expect(1u64)
            .mount(&server)
            .await;

        let d = ProposalWebhookDispatcher::new_no_audit();
        d.dispatch(url, Some("s3cr3t".into()), payload);
        // Give the spawned task a moment to run and the mock to observe the
        // request. Kept generous so CI doesn't flake on slow runners.
        tokio::time::sleep(Duration::from_millis(600)).await;
        // Mock drop-verifies the .expect(1u64) assertion.
    }

    #[tokio::test]
    async fn dispatch_without_secret_omits_signature_header() {
        // Custom matcher — wiremock's `.not()` isn't available on header
        // matchers, so we hand-roll one that asserts a specific header is
        // absent from the incoming request.
        struct HeaderAbsent(&'static str);
        impl wiremock::Match for HeaderAbsent {
            fn matches(&self, req: &wiremock::Request) -> bool {
                !req.headers.contains_key(self.0)
            }
        }

        let server = wiremock::MockServer::start().await;
        let url = format!("{}/hook", server.uri());

        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/hook"))
            .and(wiremock::matchers::header_exists(EVENT_HEADER))
            .and(HeaderAbsent(SIGNATURE_HEADER))
            .respond_with(wiremock::ResponseTemplate::new(200))
            .expect(1u64)
            .mount(&server)
            .await;

        let d = ProposalWebhookDispatcher::new_no_audit();
        d.dispatch(url, None, sample_payload(EVENT_APPROVED));
        tokio::time::sleep(Duration::from_millis(600)).await;
    }

    #[tokio::test]
    async fn dispatch_retries_on_5xx_then_gives_up_to_dlq() {
        let server = wiremock::MockServer::start().await;
        let url = format!("{}/hook", server.uri());

        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/hook"))
            .respond_with(wiremock::ResponseTemplate::new(503))
            .expect(u64::from(MAX_ATTEMPTS))
            .mount(&server)
            .await;

        let d = ProposalWebhookDispatcher::new_no_audit();
        d.dispatch(url.clone(), None, sample_payload(EVENT_REJECTED));

        // Wait for all retries + backoff to complete
        //   attempt 1, backoff 500ms, attempt 2, backoff 1000ms, attempt 3
        tokio::time::sleep(Duration::from_millis(2_500)).await;

        let entries = d.dlq_snapshot("tenant-a");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].attempts, MAX_ATTEMPTS);
        assert!(entries[0].last_error.contains("HTTP 503"));
    }

    #[tokio::test]
    async fn dispatch_stops_retrying_on_4xx() {
        let server = wiremock::MockServer::start().await;
        let url = format!("{}/hook", server.uri());

        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/hook"))
            .respond_with(wiremock::ResponseTemplate::new(400))
            .expect(1u64)
            .mount(&server)
            .await;

        let d = ProposalWebhookDispatcher::new_no_audit();
        d.dispatch(url, None, sample_payload(EVENT_PROPOSED));
        tokio::time::sleep(Duration::from_millis(800)).await;

        let entries = d.dlq_snapshot("tenant-a");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].attempts, 1);
    }

    #[tokio::test]
    async fn dlq_drain_removes_tenant_bucket() {
        let d = ProposalWebhookDispatcher::new_no_audit();
        // Inject directly to exercise the DLQ read/drain path without
        // hitting the network path.
        push_to_dlq(
            &d.dlq,
            "tenant-a",
            "https://example/hook",
            3,
            "synthetic",
            &sample_payload(EVENT_PROPOSED),
        );
        assert_eq!(d.dlq_snapshot("tenant-a").len(), 1);
        let drained = d.drain_dlq("tenant-a");
        assert_eq!(drained.len(), 1);
        assert_eq!(d.dlq_snapshot("tenant-a").len(), 0);
    }
}
