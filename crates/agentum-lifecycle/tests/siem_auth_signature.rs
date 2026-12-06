//! F-44 — SIEM/webhook deliveries must ship with the configured bearer
//! `auth_token` (Authorization header) and HMAC `webhook_secret`
//! (`X-Agentum-Signature` header).
//!
//! The regression this guards: the SIEM config handler encrypts both secrets
//! with `encrypt_with_aad` (producing a `v2:`-prefixed AAD-authenticated
//! ciphertext bound to `siem:{tenant}:auth_token` /
//! `siem:{tenant}:webhook_secret`), but the dispatcher's
//! `load_engine_for_tenant` previously decrypted with the plain `.decrypt()`
//! path (no AAD). A `v2:` blob fails the plain path, and the
//! `.ok()...unwrap_or_default()` swallowed the error to an empty string — so
//! every outbound delivery went out unauthenticated and unsigned.
//!
//! This test covers both halves of the fix:
//!   1. `encrypt_with_aad` (API side) → `decrypt_with_aad` (dispatcher side)
//!      round-trips, while the plain `.decrypt()` path FAILS on the `v2:`
//!      blob (proving the AAD is load-bearing, not incidental).
//!   2. A real `SIEMDeliveryEngine` delivery (StructuredJSON / generic
//!      webhook) carries `Authorization: Bearer <token>` and a valid
//!      `X-Agentum-Signature` recomputable from the round-tripped secret.
//!
//! Mirrors the wiremock-at-the-HTTP-boundary posture of `slack_delivery.rs`.

use std::time::Duration;

use agentum_identity::CredentialEncryptor;
use agentum_lifecycle::siem::{
    config::{RetryPolicy, SIEMBackend, SIEMConfig, TriggerType},
    delivery::SIEMDeliveryEngine,
    json::StructuredJSONFormatter,
    NotificationTrigger, PolicyDenyEvent, SIEMFormatter,
};
use chrono::Utc;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

type HmacSha256 = Hmac<Sha256>;

const TENANT: &str = "tenant-f44";
const AUTH_TOKEN: &str = "super-secret-bearer-token";
const WEBHOOK_SECRET: &str = "webhook-signing-secret-32-bytes!!";

// AAD strings the API's `aad_for_siem_auth` / `aad_for_siem_webhook_secret`
// helpers produce (`crates/agentum-api/src/routes/siem.rs`). The dispatcher
// must decrypt with exactly these.
fn aad_for_siem_auth(tenant: &str) -> String {
    format!("siem:{tenant}:auth_token")
}
fn aad_for_siem_webhook_secret(tenant: &str) -> String {
    format!("siem:{tenant}:webhook_secret")
}

fn synthetic_policy_deny() -> NotificationTrigger {
    NotificationTrigger::PolicyDeny(PolicyDenyEvent {
        tenant_id: TENANT.into(),
        agent_id: "agent-7".into(),
        session_id: "sess-7".into(),
        action: "tool.call".into(),
        resource: "tool:livetest_siem_deny".into(),
        cedar_policy_id: Some("policy-deny-1".into()),
        request_host: "api.openai.com".into(),
        timestamp: Utc::now(),
        request_summary: "POST /v1/chat/completions".into(),
    })
}

/// (1) The AAD round-trip the dispatcher relies on. Encrypt exactly as the
/// API does, then confirm the AAD-bound decrypt recovers the plaintext while
/// the legacy plain `.decrypt()` path FAILS — which is precisely the silent
/// failure the dispatcher used to swallow.
#[test]
fn aad_encrypted_secrets_roundtrip_and_plain_decrypt_fails() {
    let (encryptor, _hex) = CredentialEncryptor::generate();

    for (plaintext, aad) in [
        (AUTH_TOKEN, aad_for_siem_auth(TENANT)),
        (WEBHOOK_SECRET, aad_for_siem_webhook_secret(TENANT)),
    ] {
        let blob = encryptor
            .encrypt_with_aad(plaintext.as_bytes(), aad.as_bytes())
            .expect("encrypt_with_aad");

        // AAD-bound decrypt (the fixed dispatcher path) recovers the value.
        let recovered = encryptor
            .decrypt_with_aad(&blob, aad.as_bytes())
            .map(|b| String::from_utf8(b).expect("utf8"))
            .expect("decrypt_with_aad must round-trip the secret");
        assert_eq!(
            recovered, plaintext,
            "AAD-bound decrypt must recover the configured secret"
        );

        // The legacy plain decrypt (the old buggy dispatcher path) MUST fail
        // on a `v2:` AAD blob — this is the bug that silently blanked the
        // token/secret. If this ever starts succeeding the regression guard
        // is moot.
        assert!(
            encryptor.decrypt(&blob).is_err(),
            "plain decrypt of a v2 AAD blob must fail (the F-44 bug)"
        );
    }
}

fn webhook_engine(endpoint_url: String) -> SIEMDeliveryEngine {
    // Simulate what `load_engine_for_tenant` produces AFTER the AAD-correct
    // decrypt: a config carrying the real bearer token + webhook secret.
    let formatter: Box<dyn SIEMFormatter> = Box::new(StructuredJSONFormatter::default());
    let config = SIEMConfig {
        backend: SIEMBackend::StructuredJson,
        endpoint_url,
        auth_token: AUTH_TOKEN.into(),
        webhook_secret: WEBHOOK_SECRET.into(),
        enabled_triggers: vec![TriggerType::PolicyDeny],
        risk_threshold: 0.7,
        retry_policy: RetryPolicy {
            max_retries: 0,
            initial_backoff_ms: 1,
            max_backoff_ms: 1,
            backoff_multiplier: 1.0,
        },
        enabled: true,
    };
    SIEMDeliveryEngine::new(formatter, config, None)
}

/// (2) The end-to-end wire assertion: a generic-webhook delivery carries the
/// bearer `Authorization` header AND a valid `X-Agentum-Signature` computed
/// from the configured secret over `nonce . timestamp . body`.
#[tokio::test]
async fn webhook_delivery_carries_auth_and_signature_headers() {
    let server = MockServer::start().await;
    let hook_path = "/hook";

    Mock::given(method("POST"))
        .and(path(hook_path))
        .and(header(
            "authorization",
            format!("Bearer {AUTH_TOKEN}").as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .expect(1)
        .mount(&server)
        .await;

    let endpoint = format!("{}{}", server.uri(), hook_path);
    let engine = webhook_engine(endpoint);

    tokio::time::timeout(
        Duration::from_secs(5),
        engine.deliver(&synthetic_policy_deny()),
    )
    .await
    .expect("deliver did not complete within 5s")
    .expect("webhook delivery returned an error");

    let received = server.received_requests().await.expect("requests captured");
    assert_eq!(received.len(), 1, "exactly one POST expected");
    let req: &Request = &received[0];

    // Authorization header present and correct (was silently dropped pre-fix).
    let auth = req
        .headers
        .get("authorization")
        .expect("Authorization header must be attached")
        .to_str()
        .expect("header is ascii");
    assert_eq!(auth, format!("Bearer {AUTH_TOKEN}"));

    // Signature header present and VERIFIABLE with the configured secret —
    // proving the webhook_secret round-tripped and is actually used to sign.
    let signature = req
        .headers
        .get("x-agentum-signature")
        .expect("X-Agentum-Signature header must be attached")
        .to_str()
        .expect("header is ascii")
        .to_string();
    let nonce = req
        .headers
        .get("x-agentum-nonce")
        .expect("X-Agentum-Nonce header must be attached")
        .to_str()
        .expect("ascii")
        .to_string();
    let timestamp = req
        .headers
        .get("x-agentum-timestamp")
        .expect("X-Agentum-Timestamp header must be attached")
        .to_str()
        .expect("ascii")
        .to_string();

    // Recompute the HMAC the dispatcher would have produced and confirm it
    // matches the header. Message format: nonce || "." || timestamp || "." || body.
    let mut mac = HmacSha256::new_from_slice(WEBHOOK_SECRET.as_bytes()).expect("hmac key");
    mac.update(nonce.as_bytes());
    mac.update(b".");
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(&req.body);
    let expected = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
    assert_eq!(
        signature, expected,
        "X-Agentum-Signature must be a valid HMAC over nonce.timestamp.body using the configured secret"
    );
}
