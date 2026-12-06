//! End-to-end: central publishes → Shield puller polls, verifies, applies.
//!
//! Stands up the real central-side `policy_distribution::public_router`
//! on a loopback port, runs the `PolicyPuller` against it, and asserts
//! these invariants:
//!   1. A happy-path publish is verified and applied exactly once.
//!   2. A subsequent poll with no change produces `Unchanged` (ETag path).
//!   3. A second publish (new bundle) rolls forward to the new hash.
//!   4. The puller sends X-API-Key and is accepted by a key-gated server.
//!   5. A puller with no key is rejected (401) by a key-gated server.
//!   6. A puller with the wrong key is rejected (401).
//!
//! Does **not** bring up `AppState` — we mount the handlers directly on
//! their own `PolicyStore`-backed router. That's the minimum central
//! surface the puller talks to.

use std::net::SocketAddr;
use std::time::Duration;

use std::sync::Arc;

use agentum_api::routes::policy_distribution::{
    admin_router_standalone, public_router_standalone, PolicyStore, PublishRequest,
};
use agentum_shield::policy_puller::{
    pin_publisher_pubkey, PolicyPuller, PullOutcome, PullerConfig, PullerError,
};
use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::Response;
use base64::prelude::*;
use tempfile::TempDir;
use tokio::net::TcpListener;

/// Build a real test server against a fresh `PolicyStore` — no API key guard.
async fn spawn_test_server() -> (
    String,
    String,
    Arc<PolicyStore>,
    tokio::task::JoinHandle<()>,
) {
    let store = PolicyStore::new_for_tests();
    let publisher_pubkey_hex = store.publisher_pubkey_hex();

    let app = axum::Router::new()
        .nest("/api/v1", public_router_standalone())
        .nest("/api/v1", admin_router_standalone())
        .with_state(store.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let join = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), publisher_pubkey_hex, store, join)
}

/// Build a test server that requires `X-API-Key: <expected_key>` on every
/// request to the public (read) routes. The admin write route is left open
/// so `publish_bundle` can seed bundles without needing a key.
async fn spawn_key_gated_server(
    expected_key: &'static str,
) -> (
    String,
    String,
    Arc<PolicyStore>,
    tokio::task::JoinHandle<()>,
) {
    let store = PolicyStore::new_for_tests();
    let publisher_pubkey_hex = store.publisher_pubkey_hex();

    // Middleware that enforces X-API-Key on the public read routes only.
    let guard = axum::middleware::from_fn(move |req: Request, next: Next| async move {
        let provided = req
            .headers()
            .get("X-API-Key")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if provided == expected_key {
            next.run(req).await
        } else {
            Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .body(axum::body::Body::from("missing or invalid X-API-Key"))
                .unwrap()
        }
    });

    let app = axum::Router::new()
        // Public routes get the key guard.
        .nest("/api/v1", public_router_standalone().layer(guard))
        // Admin write stays open so the test can seed bundles.
        .nest("/api/v1", admin_router_standalone())
        .with_state(store.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let join = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), publisher_pubkey_hex, store, join)
}

async fn publish_bundle(base: &str, bundle: &[u8], urgent: bool) {
    let client = reqwest::Client::new();
    let req = PublishRequest {
        bundle_b64: BASE64_STANDARD.encode(bundle),
        poll_interval_secs: Some(300),
        urgent,
    };
    let resp = client
        .post(format!("{base}/api/v1/policy/publish"))
        .json(&req)
        .send()
        .await
        .unwrap();
    assert!(
        resp.status().is_success(),
        "publish failed: {}",
        resp.status()
    );
}

#[tokio::test]
async fn e2e_publish_then_puller_applies_and_is_stable() {
    let (base, pubkey_hex, _store, server_handle) = spawn_test_server().await;

    // Seed the first policy version.
    publish_bundle(&base, b"cedar policy v1", false).await;

    // Configure the Shield-side puller.
    let td = TempDir::new().unwrap();
    let local_dir = td.path().join("state");
    let pinned = td.path().join("publisher.pub");
    pin_publisher_pubkey(&pinned, &pubkey_hex).unwrap();

    let mut puller = PolicyPuller::new(PullerConfig {
        central_url: base.clone(),
        local_dir: local_dir.clone(),
        pinned_pubkey_path: pinned,
        request_timeout: Duration::from_secs(5),
        api_key: None,
        service_secret: None,
        service_tenant: None,
    })
    .unwrap();

    // 1. First tick applies the policy.
    let outcome = puller.tick().await.expect("first tick succeeds");
    assert_eq!(outcome, PullOutcome::Applied);
    assert_eq!(puller.applied_version(), 1);
    let bundle_path = local_dir.join("bundle.current");
    assert!(bundle_path.exists());
    assert_eq!(std::fs::read(&bundle_path).unwrap(), b"cedar policy v1");

    // 2. Second tick sees no change (ETag path or same-hash short-circuit).
    let outcome = puller.tick().await.expect("second tick succeeds");
    assert_eq!(outcome, PullOutcome::Unchanged);
    assert_eq!(puller.applied_version(), 1);

    // 3. Publish a new version; puller rolls forward.
    publish_bundle(&base, b"cedar policy v2", false).await;
    let outcome = puller.tick().await.expect("third tick succeeds");
    assert_eq!(outcome, PullOutcome::Applied);
    assert_eq!(puller.applied_version(), 2);
    assert_eq!(std::fs::read(&bundle_path).unwrap(), b"cedar policy v2");

    server_handle.abort();
}

// ─── API key authentication tests ────────────────────────────────────────────

/// Puller configured with the correct API key successfully fetches and applies
/// a bundle from a key-gated server. Verifies that the `X-API-Key` header is
/// actually sent on manifest + bundle requests.
#[tokio::test]
async fn e2e_puller_with_correct_api_key_applies_bundle() {
    const KEY: &str = "test-api-key-correct-abc123";
    let (base, pubkey_hex, _store, server_handle) = spawn_key_gated_server(KEY).await;

    publish_bundle(&base, b"cedar policy with key", false).await;

    let td = TempDir::new().unwrap();
    let local_dir = td.path().join("state");
    let pinned = td.path().join("publisher.pub");
    pin_publisher_pubkey(&pinned, &pubkey_hex).unwrap();

    let mut puller = PolicyPuller::new(PullerConfig {
        central_url: base.clone(),
        local_dir: local_dir.clone(),
        pinned_pubkey_path: pinned,
        request_timeout: Duration::from_secs(5),
        api_key: Some(KEY.to_string()),
        service_secret: None,
        service_tenant: None,
    })
    .unwrap();

    let outcome = puller
        .tick()
        .await
        .expect("tick with correct key must succeed");
    assert_eq!(outcome, PullOutcome::Applied);
    assert_eq!(puller.applied_version(), 1);
    assert_eq!(
        std::fs::read(local_dir.join("bundle.current")).unwrap(),
        b"cedar policy with key"
    );

    server_handle.abort();
}

/// Puller with NO api_key gets 401 from a key-gated server and returns an
/// error — the bundle is never applied.
#[tokio::test]
async fn e2e_puller_without_api_key_is_rejected() {
    const KEY: &str = "test-api-key-required-xyz789";
    let (base, pubkey_hex, _store, server_handle) = spawn_key_gated_server(KEY).await;

    publish_bundle(&base, b"secret policy", false).await;

    let td = TempDir::new().unwrap();
    let local_dir = td.path().join("state");
    let pinned = td.path().join("publisher.pub");
    pin_publisher_pubkey(&pinned, &pubkey_hex).unwrap();

    let mut puller = PolicyPuller::new(PullerConfig {
        central_url: base.clone(),
        local_dir: local_dir.clone(),
        pinned_pubkey_path: pinned,
        request_timeout: Duration::from_secs(5),
        api_key: None, // no key
        service_secret: None,
        service_tenant: None,
    })
    .unwrap();

    let result = puller.tick().await;
    assert!(
        result.is_err(),
        "puller without key must fail against a key-gated server"
    );
    let err = result.unwrap_err();
    // The puller surfaces the actual HTTP status (401 on auth failure) via
    // PullerError::UnexpectedStatus so operators can tell auth from a 5xx
    // server fault at a glance.
    assert!(
        matches!(err, PullerError::UnexpectedStatus { code: 401 }),
        "expected UnexpectedStatus {{ code: 401 }} on auth failure, got: {err}"
    );
    // Bundle must NOT have been written.
    assert!(
        !local_dir.join("bundle.current").exists(),
        "bundle must not be applied after auth failure"
    );

    server_handle.abort();
}

/// Puller with a WRONG api_key gets 401 and returns an error — the bundle
/// is never applied, even if the puller would otherwise succeed.
#[tokio::test]
async fn e2e_puller_with_wrong_api_key_is_rejected() {
    const CORRECT_KEY: &str = "correct-key-qwerty";
    const WRONG_KEY: &str = "wrong-key-asdfgh";
    let (base, pubkey_hex, _store, server_handle) = spawn_key_gated_server(CORRECT_KEY).await;

    publish_bundle(&base, b"confidential policy", false).await;

    let td = TempDir::new().unwrap();
    let local_dir = td.path().join("state");
    let pinned = td.path().join("publisher.pub");
    pin_publisher_pubkey(&pinned, &pubkey_hex).unwrap();

    let mut puller = PolicyPuller::new(PullerConfig {
        central_url: base.clone(),
        local_dir: local_dir.clone(),
        pinned_pubkey_path: pinned,
        request_timeout: Duration::from_secs(5),
        api_key: Some(WRONG_KEY.to_string()),
        service_secret: None,
        service_tenant: None,
    })
    .unwrap();

    let result = puller.tick().await;
    assert!(
        result.is_err(),
        "puller with wrong key must fail against a key-gated server"
    );
    let err = result.unwrap_err();
    // The puller surfaces the actual HTTP status (401) via UnexpectedStatus
    // so operators can tell auth failure from server fault at a glance.
    assert!(
        matches!(err, PullerError::UnexpectedStatus { code: 401 }),
        "expected UnexpectedStatus {{ code: 401 }} on auth failure, got: {err}"
    );
    assert!(
        !local_dir.join("bundle.current").exists(),
        "bundle must not be applied after wrong-key rejection"
    );

    server_handle.abort();
}
