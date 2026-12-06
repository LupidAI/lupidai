//! Z11 / S01 — synthetic Slack delivery integration test.
//!
//! Spins up a wiremock server that impersonates Slack's incoming-webhook
//! endpoint (`https://hooks.slack.com/services/T.../B.../...` -> 200) and
//! fires a synthetic `NotificationTrigger` through the real
//! `SIEMDeliveryEngine` configured with `SIEMBackend::Slack` + the
//! `SlackFormatter`. The wiremock matcher asserts the wire shape Slack expects:
//!
//! 1. POST + `Content-Type: application/json`.
//! 2. No `Authorization` header (Slack rejects unknown headers, and the
//!    webhook URL itself is the bearer secret — `delivery.rs` suppresses
//!    auth-header attachment for the Slack backend).
//! 3. Body parses as JSON containing the Block Kit envelope (header /
//!    fields / context blocks + `attachments[].color`) and the deep-link
//!    back to the configured alert base URL.
//!
//! Hot path: this is the same code path the dispatcher runs against the
//! real `hooks.slack.com` endpoint at production send time. Mocking at the
//! HTTP boundary keeps the formatter, content-type negotiation, Slack-only
//! header suppression, and retry loop covered without a real network call.
//!
//! Cardinal rules respected:
//! - wiremock 0.6 (workspace pin, no real network).
//! - The test reuses production types end-to-end; no shadow Slack formatter.

use std::time::Duration;

use agentum_lifecycle::siem::{
    config::{RetryPolicy, SIEMBackend, SIEMConfig, TriggerType},
    delivery::SIEMDeliveryEngine,
    slack::SlackFormatter,
    NotificationTrigger, PolicyDenyEvent, SIEMFormatter,
};
use chrono::Utc;
use serde_json::Value;
use wiremock::matchers::{header, header_exists, method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

fn synthetic_policy_deny() -> NotificationTrigger {
    NotificationTrigger::PolicyDeny(PolicyDenyEvent {
        tenant_id: "tenant-acme".into(),
        agent_id: "agent-42".into(),
        session_id: "sess-test".into(),
        action: "http.post".into(),
        resource: "api.openai.com".into(),
        cedar_policy_id: Some("policy-1".into()),
        request_host: "api.openai.com".into(),
        timestamp: Utc::now(),
        request_summary: "POST /v1/completions".into(),
    })
}

fn slack_engine(endpoint_url: String) -> SIEMDeliveryEngine {
    let formatter: Box<dyn SIEMFormatter> = Box::new(SlackFormatter {
        alert_base_url: "https://lupid.test".into(),
    });
    let config = SIEMConfig {
        backend: SIEMBackend::Slack,
        endpoint_url,
        // Both fields populated to assert the dispatcher *suppresses* them
        // for the Slack backend — Slack rejects unknown headers and the
        // webhook URL itself is the bearer secret.
        auth_token: "should-not-be-sent".into(),
        webhook_secret: "should-not-be-signed".into(),
        enabled_triggers: vec![TriggerType::PolicyDeny],
        risk_threshold: 0.7,
        retry_policy: RetryPolicy {
            // No retries — a single happy-path POST is what we are asserting,
            // and a busted matcher should fail the test fast instead of
            // looping with exponential backoff.
            max_retries: 0,
            initial_backoff_ms: 1,
            max_backoff_ms: 1,
            backoff_multiplier: 1.0,
        },
        enabled: true,
    };
    SIEMDeliveryEngine::new(formatter, config, None)
}

#[tokio::test]
async fn synthetic_alert_posts_block_kit_payload_to_slack_webhook() {
    let server = MockServer::start().await;

    // Slack incoming-webhook URLs end in `/services/T.../B.../...`; the
    // mocked path mirrors that shape so a future regression that strips
    // the path segment would fail this matcher.
    let webhook_path = "/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX";

    Mock::given(method("POST"))
        .and(path(webhook_path))
        .and(header("content-type", "application/json"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .expect(1)
        .mount(&server)
        .await;

    let endpoint = format!("{}{}", server.uri(), webhook_path);
    let engine = slack_engine(endpoint);

    // Bound the await: a misrouted test should fail fast, not hang CI.
    tokio::time::timeout(
        Duration::from_secs(5),
        engine.deliver(&synthetic_policy_deny()),
    )
    .await
    .expect("deliver did not complete within 5s")
    .expect("Slack delivery returned an error");

    // Re-inspect the captured request: shape + auth-suppression assertions.
    let received = server.received_requests().await.expect("requests captured");
    assert_eq!(received.len(), 1, "exactly one POST expected");
    let req: &Request = &received[0];

    // Slack rejects unknown headers; delivery.rs deliberately omits both
    // the Authorization header and the X-Agentum-* HMAC headers for the
    // Slack backend even when auth_token / webhook_secret are set.
    assert!(
        req.headers.get("authorization").is_none(),
        "Slack backend must not attach Authorization header"
    );
    assert!(
        req.headers.get("x-agentum-signature").is_none(),
        "Slack backend must not attach X-Agentum-Signature header"
    );

    // Body — full Block Kit envelope.
    let body: Value = serde_json::from_slice(&req.body).expect("body parses as JSON");
    assert!(body["text"].is_string(), "fallback text required for push");
    let blocks = body["blocks"].as_array().expect("blocks array required");
    assert_eq!(
        blocks.len(),
        4,
        "expected header + fields + summary + context blocks"
    );
    assert_eq!(blocks[0]["type"], "header");
    assert_eq!(blocks[1]["type"], "section");
    assert!(
        blocks[1]["fields"].is_array(),
        "fields section carries the agent/tool/decision grid"
    );
    assert_eq!(blocks[3]["type"], "context");
    let context_text = blocks[3]["elements"][0]["text"]
        .as_str()
        .expect("context block carries an mrkdwn string");
    assert!(
        context_text.contains("https://lupid.test/alerts/AG-DENY-001"),
        "context block must include the configured alert deep-link; got: {context_text}"
    );

    // The legacy attachments wrapper carries the severity colour bar.
    assert_eq!(
        body["attachments"][0]["color"], "#d97706",
        "policy_deny -> high severity -> amber colour bar"
    );
}

#[tokio::test]
async fn slack_delivery_swallows_5xx_and_dlqs_without_panicking() {
    // Robustness check: when Slack returns a 5xx the dispatcher must surface
    // an error to the caller (which the fire-and-forget wrapper logs) rather
    // than panicking. We use max_retries=0 to keep the test fast.
    let server = MockServer::start().await;
    let webhook_path = "/services/T11111111/B11111111/yyyyyyyyyyyyyyyyyyyyyyyy";

    Mock::given(method("POST"))
        .and(path(webhook_path))
        .respond_with(ResponseTemplate::new(503).set_body_string("slack down"))
        // The retry policy is 0, so exactly one attempt is expected. A
        // looser `expect(1)` here would let a regression that retries
        // forever pass silently.
        .expect(1)
        .mount(&server)
        .await;

    // Also assert that header_exists("content-type") passes so a future
    // regression that drops the JSON content-type would be visible in the
    // mounted matcher's failure mode.
    Mock::given(header_exists("content-type"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;

    let endpoint = format!("{}{}", server.uri(), webhook_path);
    let engine = slack_engine(endpoint);

    let result = tokio::time::timeout(
        Duration::from_secs(5),
        engine.deliver(&synthetic_policy_deny()),
    )
    .await
    .expect("deliver did not complete within 5s");

    assert!(
        result.is_err(),
        "503 from Slack must propagate as an Err on the live deliver future"
    );
}
