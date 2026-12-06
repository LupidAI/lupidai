//! Integration tests for agentum-pdp.
//!
//! Every test binds real TCP ports (`:0`) and speaks HTTP via reqwest,
//! exercising the full Axum handler stack — no tower oneshot shortcuts.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use agentum_pdp::engine::LocalEngine;
use agentum_pdp::server::{build_router, AppState};
use agentum_pdp::state::EnforcementBundle;
use agentum_pdp::sync::PolicySyncer;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

// ─── Cedar test fixtures ──────────────────────────────────────────────────────

const PERMIT_ALL: &str = "permit(principal, action, resource);";
const PERMIT_HTTP_GET_ONLY: &str = r#"permit(principal == Agentum::Agent::"test-agent-id", action == Agentum::Action::"http.get", resource);"#;
const FORBID_ALL: &str = "forbid(principal, action, resource);";
const AGENT_ID: &str = "550e8400-e29b-41d4-a716-446655440000";
const TENANT_ID: &str = "00000000-0000-0000-0000-000000000001";
const SECRET_BYTES: [u8; 32] = [0xcc; 32];

// ─── PdpServer helper ─────────────────────────────────────────────────────────

struct PdpServer {
    addr: SocketAddr,
    engine: Arc<LocalEngine>,
    client: reqwest::Client,
    _shutdown: oneshot::Sender<()>,
}

impl PdpServer {
    /// Start a PDP server with an optional initial policy.
    ///
    /// The syncer points to an unreachable address — sync is triggered
    /// explicitly in tests that need it.
    async fn start(policy: Option<&str>) -> Self {
        Self::start_inner(policy, "http://127.0.0.1:1", AGENT_ID, None).await
    }

    /// Start a PDP server whose syncer points to the given mock gateway.
    async fn start_with_syncer_pointing_to(gateway_addr: SocketAddr) -> Self {
        let url = format!("http://{gateway_addr}");
        Self::start_inner(None, &url, AGENT_ID, None).await
    }

    /// Start a PDP server with a custom `agent_id` (e.g. a non-UUID for Cedar fixture tests).
    async fn start_with_agent_id(policy: Option<&str>, agent_id: &str) -> Self {
        Self::start_inner(policy, "http://127.0.0.1:1", agent_id, None).await
    }

    /// Start a PDP server with a required service token on `/v1/authorize{,/batch}`.
    async fn start_with_service_token(policy: Option<&str>, token: &str) -> Self {
        Self::start_inner(policy, "http://127.0.0.1:1", AGENT_ID, Some(token)).await
    }

    async fn start_inner(
        policy: Option<&str>,
        gateway_url: &str,
        agent_id: &str,
        service_token: Option<&str>,
    ) -> Self {
        let engine = Arc::new(LocalEngine::new());
        if let Some(p) = policy {
            engine.load(p, EnforcementBundle::default()).unwrap();
        }

        let syncer = Arc::new(
            PolicySyncer::new(
                gateway_url.to_owned(),
                agent_id.to_owned(),
                "test@example.com".to_owned(),
                "viewer".to_owned(),
                TENANT_ID.to_owned(),
                SECRET_BYTES.to_vec(),
            )
            .unwrap(),
        );

        let state = AppState {
            engine: Arc::clone(&engine),
            syncer,
            agent_id: agent_id.to_owned(),
            started_at: Instant::now(),
            service_token: service_token.map(Arc::from),
            allowed_uids: Arc::from([] as [u32; 0]),
            audit_shipper: None,
            max_staleness_secs: None,
            sync_clock: Arc::new(std::sync::atomic::AtomicI64::new(0)),
            boot_grace_until_secs: 0,
        };

        let router = build_router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (tx, rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    let _ = rx.await;
                })
                .await
                .unwrap();
        });

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        PdpServer {
            addr,
            engine,
            client,
            _shutdown: tx,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }
}

// ─── MockGateway helper ───────────────────────────────────────────────────────

struct MockGateway {
    addr: SocketAddr,
    policy: Arc<RwLock<Option<String>>>,
    /// Records the most recent X-Agentum-Operator header the gateway received.
    received_header: Arc<RwLock<Option<String>>>,
    _shutdown: oneshot::Sender<()>,
}

impl MockGateway {
    async fn start(initial_policy: Option<&str>) -> Self {
        let policy: Arc<RwLock<Option<String>>> =
            Arc::new(RwLock::new(initial_policy.map(str::to_owned)));
        let received_header: Arc<RwLock<Option<String>>> = Arc::new(RwLock::new(None));

        let policy_clone = Arc::clone(&policy);
        let header_clone = Arc::clone(&received_header);

        let router = Router::new().route(
            "/api/v1/policies/:agent_id",
            get(
                move |axum::extract::Path(id): axum::extract::Path<String>,
                      headers: axum::http::HeaderMap| {
                    let policy = Arc::clone(&policy_clone);
                    let received = Arc::clone(&header_clone);
                    async move {
                        // Record the operator header if present.
                        if let Some(val) = headers.get("x-agentum-operator") {
                            if let Ok(s) = val.to_str() {
                                *received.write().unwrap() = Some(s.to_owned());
                            }
                        }
                        let p = policy.read().unwrap().clone();
                        Json(serde_json::json!({
                            "agent_id": id,
                            "policy": p
                        }))
                    }
                },
            ),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (tx, rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    let _ = rx.await;
                })
                .await
                .unwrap();
        });

        MockGateway {
            addr,
            policy,
            received_header,
            _shutdown: tx,
        }
    }

    fn set_policy(&self, policy: Option<&str>) {
        *self.policy.write().unwrap() = policy.map(str::to_owned);
    }

    fn last_received_header(&self) -> Option<String> {
        self.received_header.read().unwrap().clone()
    }
}

// ─── Authorize endpoint ───────────────────────────────────────────────────────

#[tokio::test]
async fn authorize_no_policy_is_deny() {
    let pdp = PdpServer::start(None).await;
    let resp = pdp
        .client
        .post(pdp.url("/v1/authorize"))
        .json(&serde_json::json!({ "action": "http.get", "resource": "x" }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["decision"], "deny");
    assert_eq!(body["reason"], "no policy loaded");
    assert_eq!(body["evaluated_locally"], true);
}

#[tokio::test]
async fn authorize_permit_all_allows_any_request() {
    let pdp = PdpServer::start(Some(PERMIT_ALL)).await;
    let resp = pdp
        .client
        .post(pdp.url("/v1/authorize"))
        .json(&serde_json::json!({ "action": "tool:stripe", "resource": "stripe-api" }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["decision"], "allow");
}

#[tokio::test]
async fn authorize_defaults_principal_to_configured_agent_id() {
    // PERMIT_HTTP_GET_ONLY allows principal == Agent::"test-agent-id"
    let pdp = PdpServer::start_with_agent_id(Some(PERMIT_HTTP_GET_ONLY), "test-agent-id").await;
    let resp = pdp
        .client
        .post(pdp.url("/v1/authorize"))
        .json(&serde_json::json!({ "action": "http.get", "resource": "anywhere" }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(
        body["decision"], "allow",
        "principal should have defaulted to test-agent-id: {body}"
    );
}

#[tokio::test]
async fn authorize_explicit_principal_overrides_default() {
    let pdp = PdpServer::start_with_agent_id(Some(PERMIT_HTTP_GET_ONLY), "test-agent-id").await;
    let resp = pdp
        .client
        .post(pdp.url("/v1/authorize"))
        .json(&serde_json::json!({
            "principal": "other-agent",
            "action": "http.get",
            "resource": "x"
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["decision"], "deny");
}

#[tokio::test]
async fn authorize_forbid_all_denies_everything() {
    let pdp = PdpServer::start(Some(FORBID_ALL)).await;
    let resp = pdp
        .client
        .post(pdp.url("/v1/authorize"))
        .json(&serde_json::json!({ "action": "http.get", "resource": "x" }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["decision"], "deny");
}

#[tokio::test]
async fn authorize_response_contains_latency_us() {
    let pdp = PdpServer::start(Some(PERMIT_ALL)).await;
    let resp = pdp
        .client
        .post(pdp.url("/v1/authorize"))
        .json(&serde_json::json!({ "action": "x", "resource": "y" }))
        .send()
        .await
        .unwrap();

    let body: Value = resp.json().await.unwrap();
    let latency = body["latency_us"]
        .as_u64()
        .expect("latency_us must be a u64");
    // latency_us is measured from Instant::now() inside the handler; even
    // 0 µs is technically valid on fast systems, so we just check it's present
    // and is a non-negative integer (as_u64 already guarantees non-negative).
    let _ = latency; // field existence already asserted above
}

#[tokio::test]
async fn authorize_response_contains_policy_hash() {
    let pdp = PdpServer::start(Some(PERMIT_ALL)).await;
    let resp = pdp
        .client
        .post(pdp.url("/v1/authorize"))
        .json(&serde_json::json!({ "action": "x", "resource": "y" }))
        .send()
        .await
        .unwrap();

    let body: Value = resp.json().await.unwrap();
    let hash = body["policy_hash"]
        .as_str()
        .expect("policy_hash is a string");
    assert_eq!(hash.len(), 64, "policy_hash should be a 64-char hex string");
    assert!(
        hash.chars().all(|c| c.is_ascii_hexdigit()),
        "policy_hash must be hex"
    );
}

#[tokio::test]
async fn authorize_evaluated_locally_is_always_true() {
    // With no policy
    let pdp = PdpServer::start(None).await;
    let body: Value = pdp
        .client
        .post(pdp.url("/v1/authorize"))
        .json(&serde_json::json!({ "action": "x", "resource": "y" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["evaluated_locally"], true);

    // With policy
    let pdp2 = PdpServer::start(Some(PERMIT_ALL)).await;
    let body2: Value = pdp2
        .client
        .post(pdp2.url("/v1/authorize"))
        .json(&serde_json::json!({ "action": "x", "resource": "y" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body2["evaluated_locally"], true);
}

// ─── Batch endpoint ───────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn batch_all_allow_with_permit_all() {
    let pdp = PdpServer::start(Some(PERMIT_ALL)).await;
    let resp = pdp
        .client
        .post(pdp.url("/v1/authorize/batch"))
        .json(&serde_json::json!({
            "requests": [
                { "id": "a", "principal": "alice", "action": "read",  "resource": "doc1" },
                { "id": "b", "principal": "bob",   "action": "write", "resource": "doc2" },
                { "id": "c", "principal": "carol", "action": "exec",  "resource": "job3" },
            ]
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    for item in body["results"].as_array().unwrap() {
        assert_eq!(item["decision"], "allow");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn batch_mixed_allow_deny() {
    let pdp = PdpServer::start_with_agent_id(Some(PERMIT_HTTP_GET_ONLY), "test-agent-id").await;
    let resp = pdp
        .client
        .post(pdp.url("/v1/authorize/batch"))
        .json(&serde_json::json!({
            "requests": [
                { "id": "r1", "principal": "test-agent-id", "action": "http.get",  "resource": "x" },
                { "id": "r2", "principal": "test-agent-id", "action": "http.post", "resource": "x" },
                { "id": "r3", "principal": "other",         "action": "http.get",  "resource": "x" },
            ]
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    let results = body["results"].as_array().unwrap();

    let by_id: HashMap<&str, &Value> = results
        .iter()
        .map(|r| (r["id"].as_str().unwrap(), r))
        .collect();

    assert_eq!(by_id["r1"]["decision"], "allow");
    assert_eq!(by_id["r2"]["decision"], "deny");
    assert_eq!(by_id["r3"]["decision"], "deny");
}

#[tokio::test]
async fn batch_exceeds_100_returns_422() {
    let pdp = PdpServer::start(Some(PERMIT_ALL)).await;
    let requests: Vec<Value> = (0..101)
        .map(|i| {
            serde_json::json!({
                "id": format!("r{i}"),
                "action": "read",
                "resource": "doc"
            })
        })
        .collect();

    let resp = pdp
        .client
        .post(pdp.url("/v1/authorize/batch"))
        .json(&serde_json::json!({ "requests": requests }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 422);
    let body: Value = resp.json().await.unwrap();
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("batch size exceeds limit"),
        "unexpected error: {body}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn batch_preserves_request_ids() {
    let pdp = PdpServer::start(Some(PERMIT_ALL)).await;
    let ids = ["alpha", "beta", "gamma", "delta", "epsilon"];
    let requests: Vec<Value> = ids
        .iter()
        .map(|id| serde_json::json!({ "id": id, "action": "x", "resource": "y" }))
        .collect();

    let resp = pdp
        .client
        .post(pdp.url("/v1/authorize/batch"))
        .json(&serde_json::json!({ "requests": requests }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    let returned_ids: Vec<&str> = body["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();

    for id in ids {
        assert!(
            returned_ids.contains(&id),
            "id {id} missing from batch response"
        );
    }
}

// ─── Health endpoint ──────────────────────────────────────────────────────────

#[tokio::test]
async fn health_before_any_policy_is_503_degraded() {
    let pdp = PdpServer::start(None).await;
    let resp = pdp.client.get(pdp.url("/v1/health")).send().await.unwrap();

    assert_eq!(resp.status(), 503);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "degraded");
    assert!(body["policy_hash"].is_null(), "policy_hash should be null");
}

#[tokio::test]
async fn health_after_policy_load_is_200_ok() {
    let pdp = PdpServer::start(Some(PERMIT_ALL)).await;
    let resp = pdp.client.get(pdp.url("/v1/health")).send().await.unwrap();

    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "ok");

    let hash = body["policy_hash"].as_str().expect("policy_hash present");
    assert_eq!(hash.len(), 64);
    assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));

    // synced_at should be an ISO8601 string
    let synced_at = body["synced_at"].as_str().expect("synced_at present");
    assert!(
        synced_at.contains('T'),
        "synced_at should be ISO8601: {synced_at}"
    );
}

#[tokio::test]
async fn health_contains_correct_agent_id() {
    let pdp = PdpServer::start(None).await;
    let body: Value = pdp
        .client
        .get(pdp.url("/v1/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(body["agent_id"], AGENT_ID);
}

#[tokio::test]
async fn health_uptime_secs_increases() {
    let pdp = PdpServer::start(Some(PERMIT_ALL)).await;

    let first: Value = pdp
        .client
        .get(pdp.url("/v1/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let first_uptime = first["uptime_secs"].as_u64().unwrap();

    tokio::time::sleep(Duration::from_secs(1)).await;

    let second: Value = pdp
        .client
        .get(pdp.url("/v1/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let second_uptime = second["uptime_secs"].as_u64().unwrap();

    assert!(
        second_uptime >= first_uptime,
        "uptime should not decrease: {first_uptime} -> {second_uptime}"
    );
}

// ─── Sync endpoint ────────────────────────────────────────────────────────────

#[tokio::test]
async fn sync_loads_policy_from_gateway() {
    let gw = MockGateway::start(Some(PERMIT_ALL)).await;
    let pdp = PdpServer::start_with_syncer_pointing_to(gw.addr).await;

    // No policy yet → 503
    let health: Value = pdp
        .client
        .get(pdp.url("/v1/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["status"], "degraded");

    // Trigger sync
    let sync_resp = pdp.client.post(pdp.url("/v1/sync")).send().await.unwrap();
    assert_eq!(sync_resp.status(), 200);
    let sync_body: Value = sync_resp.json().await.unwrap();
    assert_eq!(sync_body["synced"], true);
    assert!(!sync_body["policy_hash"].as_str().unwrap().is_empty());

    // Health should now be 200
    let health2 = pdp.client.get(pdp.url("/v1/health")).send().await.unwrap();
    assert_eq!(health2.status(), 200);

    // Authorize should allow
    let authz: Value = pdp
        .client
        .post(pdp.url("/v1/authorize"))
        .json(&serde_json::json!({ "action": "x", "resource": "y" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(authz["decision"], "allow");
}

#[tokio::test]
async fn sync_when_gateway_has_no_policy_loads_deny_all_bundle() {
    let gw = MockGateway::start(None).await;
    let pdp = PdpServer::start_with_syncer_pointing_to(gw.addr).await;

    let resp = pdp.client.post(pdp.url("/v1/sync")).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    // Observe-first onboarding (sync.rs, ENGINE-LIVE-ASSESSMENT 2026-06-21): a
    // missing Cedar policy no longer short-circuits as `Absent` — the bundle
    // (telemetry / capability / MCP metadata) still loads with an empty
    // PolicySet, so sync reports synced=true while the DECISION posture stays
    // deny-all.
    assert_eq!(body["synced"], true);

    // The decision posture must remain deny-all.
    let authz: Value = pdp
        .client
        .post(pdp.url("/v1/authorize"))
        .json(&serde_json::json!({ "action": "x", "resource": "y" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(authz["decision"], "deny");
}

#[tokio::test]
async fn sync_gateway_unreachable_returns_502() {
    // Port 1 is not expected to accept connections.
    let pdp = PdpServer::start(None).await;

    let resp = pdp.client.post(pdp.url("/v1/sync")).send().await.unwrap();
    assert_eq!(resp.status(), 502);
    let body: Value = resp.json().await.unwrap();
    assert!(!body["error"].as_str().unwrap().is_empty());
}

#[tokio::test]
async fn sync_policy_hot_swap() {
    let gw = MockGateway::start(Some(PERMIT_ALL)).await;
    let pdp = PdpServer::start_with_syncer_pointing_to(gw.addr).await;

    // Load PERMIT_ALL
    let s1: Value = pdp
        .client
        .post(pdp.url("/v1/sync"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(s1["synced"], true);

    // Should allow
    let a1: Value = pdp
        .client
        .post(pdp.url("/v1/authorize"))
        .json(&serde_json::json!({ "action": "x", "resource": "y" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(a1["decision"], "allow");

    // Swap policy on gateway
    gw.set_policy(Some(PERMIT_HTTP_GET_ONLY));

    // Re-sync
    let s2: Value = pdp
        .client
        .post(pdp.url("/v1/sync"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(s2["synced"], true);

    // http.post should now be denied (PERMIT_HTTP_GET_ONLY is loaded)
    let a2: Value = pdp
        .client
        .post(pdp.url("/v1/authorize"))
        .json(&serde_json::json!({ "action": "http.post", "resource": "y" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(a2["decision"], "deny");

    // http.get for test-agent-id should be allowed
    let a3: Value = pdp
        .client
        .post(pdp.url("/v1/authorize"))
        .json(&serde_json::json!({
            "principal": "test-agent-id",
            "action": "http.get",
            "resource": "y"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(a3["decision"], "allow");
}

#[tokio::test]
async fn sync_sends_correct_operator_header_to_gateway() {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    use std::time::{SystemTime, UNIX_EPOCH};

    let gw = MockGateway::start(Some(PERMIT_ALL)).await;
    let pdp = PdpServer::start_with_syncer_pointing_to(gw.addr).await;

    pdp.client.post(pdp.url("/v1/sync")).send().await.unwrap();

    let header = gw
        .last_received_header()
        .expect("gateway should have received X-Agentum-Operator");

    // Format: email|role|tenant|window.hmac_hex
    let dot_pos = header.rfind('.').expect("header must contain a dot");
    let payload = &header[..dot_pos];
    let hmac_hex = &header[dot_pos + 1..];

    let parts: Vec<&str> = payload.split('|').collect();
    assert_eq!(parts.len(), 4, "payload must have 4 pipe-separated parts");

    // Verify the HMAC using the known test secret
    let mut mac = Hmac::<Sha256>::new_from_slice(&SECRET_BYTES).unwrap();
    mac.update(payload.as_bytes());
    let expected_hmac = hex::encode(mac.finalize().into_bytes());
    assert_eq!(
        hmac_hex, expected_hmac,
        "HMAC in header does not match expected"
    );

    // Verify the window is current (within 1 window of tolerance)
    let current_window = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 300;
    let header_window: u64 = parts[3].parse().expect("window must be a u64");
    assert!(
        header_window == current_window || header_window == current_window - 1,
        "window {header_window} is not close to current {current_window}"
    );
}

// ─── Concurrent requests ──────────────────────────────────────────────────────

#[tokio::test]
async fn concurrent_authorize_requests_all_succeed() {
    let pdp = Arc::new(PdpServer::start(Some(PERMIT_ALL)).await);

    let mut handles = Vec::new();
    for _ in 0..20 {
        let url = pdp.url("/v1/authorize");
        let client = pdp.client.clone();
        handles.push(tokio::spawn(async move {
            let resp = client
                .post(&url)
                .json(&serde_json::json!({ "action": "x", "resource": "y" }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200);
            let body: Value = resp.json().await.unwrap();
            assert_eq!(body["decision"], "allow");
        }));
    }

    for h in handles {
        h.await.unwrap();
    }
}

#[tokio::test]
async fn concurrent_authorize_during_sync() {
    let gw = MockGateway::start(Some(FORBID_ALL)).await;
    let pdp = Arc::new(PdpServer::start(Some(PERMIT_ALL)).await);

    // Patch the engine so the syncer points to the mock gateway.
    // We do this by creating a fresh PDP that has a syncer to the gateway
    // but starts with PERMIT_ALL already loaded.
    let gw_url = format!("http://{}", gw.addr);
    let engine = Arc::clone(&pdp.engine);
    let syncer = Arc::new(
        PolicySyncer::new(
            gw_url,
            AGENT_ID.to_owned(),
            "test@example.com".to_owned(),
            "viewer".to_owned(),
            TENANT_ID.to_owned(),
            SECRET_BYTES.to_vec(),
        )
        .unwrap(),
    );

    let state = AppState {
        engine: Arc::clone(&engine),
        syncer,
        agent_id: AGENT_ID.to_owned(),
        started_at: Instant::now(),
        service_token: None,
        allowed_uids: Arc::from([] as [u32; 0]),
        audit_shipper: None,
        max_staleness_secs: None,
        sync_clock: Arc::new(std::sync::atomic::AtomicI64::new(0)),
        boot_grace_until_secs: 0,
    };
    let router = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let base = format!("http://{addr}");

    // Spawn 10 concurrent authorize tasks
    let mut handles = Vec::new();
    for _ in 0..10 {
        let url = format!("{base}/v1/authorize");
        let c = client.clone();
        handles.push(tokio::spawn(async move {
            let resp = c
                .post(&url)
                .json(&serde_json::json!({ "action": "x", "resource": "y" }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200, "authorize must return 200");
            let body: Value = resp.json().await.unwrap();
            let dec = body["decision"].as_str().unwrap().to_owned();
            assert!(
                dec == "allow" || dec == "deny",
                "decision must be allow or deny, got: {dec}"
            );
        }));
    }

    // Simultaneously trigger a sync (changes policy to FORBID_ALL)
    let sync_handle = {
        let url = format!("{base}/v1/sync");
        let c = client.clone();
        tokio::spawn(async move { c.post(&url).send().await.unwrap() })
    };

    for h in handles {
        h.await.unwrap();
    }
    sync_handle.await.unwrap();

    // After sync: new authorize should deny
    let post_sync: Value = client
        .post(format!("{base}/v1/authorize"))
        .json(&serde_json::json!({ "action": "x", "resource": "y" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(post_sync["decision"], "deny");

    let _ = tx.send(()); // shut down the extra server
}

// ─── L02 advice round-trip ────────────────────────────────────────────────────

const PERMIT_WITH_HITL: &str = r#"@advice("require_hitl:approvals=2,timeout=600")
permit(principal, action, resource);"#;

/// L02 verification test 8 — full HTTP round-trip: the `/v1/authorize`
/// response surfaces `advice` from a policy annotated with
/// `@advice("require_hitl:…")`, and a second identical request returns the
/// same advice (cache parity).
#[tokio::test]
async fn authorize_round_trip_surfaces_hitl_advice() {
    let pdp = PdpServer::start(Some(PERMIT_WITH_HITL)).await;

    let body: Value = pdp
        .client
        .post(pdp.url("/v1/authorize"))
        .json(&serde_json::json!({ "action": "read", "resource": "doc" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(body["decision"], "allow");
    let advice = body["advice"].as_array().expect("advice array present");
    assert_eq!(advice.len(), 1, "advice must surface on the response");
    // L02a — PDP returns Vec<String> matching central's wire shape; the SDK
    // re-parses verbatim. See `agentum-pdp/src/server.rs::AuthorizeResponse`.
    assert_eq!(advice[0], "require_hitl:approvals=2,timeout=600");

    // Second identical call — cache hit must return identical advice.
    let body2: Value = pdp
        .client
        .post(pdp.url("/v1/authorize"))
        .json(&serde_json::json!({ "action": "read", "resource": "doc" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        body["advice"], body2["advice"],
        "advice must be cache-stable across identical requests"
    );
}

// ─── L01 service-token auth ───────────────────────────────────────────────────

const SERVICE_TOKEN: &str = "s3cret-pdp-token";

#[tokio::test]
async fn authorize_without_token_returns_401() {
    let pdp = PdpServer::start_with_service_token(Some(PERMIT_ALL), SERVICE_TOKEN).await;
    let resp = pdp
        .client
        .post(pdp.url("/v1/authorize"))
        .json(&serde_json::json!({ "action": "x", "resource": "y" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn authorize_with_wrong_token_returns_401() {
    let pdp = PdpServer::start_with_service_token(Some(PERMIT_ALL), SERVICE_TOKEN).await;
    let resp = pdp
        .client
        .post(pdp.url("/v1/authorize"))
        .header("Authorization", "Bearer wrong-token")
        .json(&serde_json::json!({ "action": "x", "resource": "y" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn authorize_with_malformed_authorization_header_returns_401() {
    // `Basic …` (no `Bearer ` prefix) — strip_prefix returns None → 401.
    let pdp = PdpServer::start_with_service_token(Some(PERMIT_ALL), SERVICE_TOKEN).await;
    let resp = pdp
        .client
        .post(pdp.url("/v1/authorize"))
        .header("Authorization", format!("Basic {SERVICE_TOKEN}"))
        .json(&serde_json::json!({ "action": "x", "resource": "y" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn authorize_with_correct_token_returns_200() {
    let pdp = PdpServer::start_with_service_token(Some(PERMIT_ALL), SERVICE_TOKEN).await;
    let resp = pdp
        .client
        .post(pdp.url("/v1/authorize"))
        .header("Authorization", format!("Bearer {SERVICE_TOKEN}"))
        .json(&serde_json::json!({ "action": "x", "resource": "y" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["decision"], "allow");
}

#[tokio::test]
async fn health_unauthenticated_works_when_token_required() {
    // /v1/health must NOT require the bearer token — load balancers and
    // SDK discovery probes hit it without credentials.
    let pdp = PdpServer::start_with_service_token(Some(PERMIT_ALL), SERVICE_TOKEN).await;
    let resp = pdp.client.get(pdp.url("/v1/health")).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "ok");
}

#[tokio::test(flavor = "multi_thread")]
async fn batch_authorize_without_token_returns_401() {
    let pdp = PdpServer::start_with_service_token(Some(PERMIT_ALL), SERVICE_TOKEN).await;
    let resp = pdp
        .client
        .post(pdp.url("/v1/authorize/batch"))
        .json(&serde_json::json!({
            "requests": [
                { "id": "r1", "action": "x", "resource": "y" }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
}

#[tokio::test(flavor = "multi_thread")]
async fn batch_authorize_enforces_token() {
    let pdp = PdpServer::start_with_service_token(Some(PERMIT_ALL), SERVICE_TOKEN).await;
    let resp = pdp
        .client
        .post(pdp.url("/v1/authorize/batch"))
        .header("Authorization", format!("Bearer {SERVICE_TOKEN}"))
        .json(&serde_json::json!({
            "requests": [
                { "id": "r1", "action": "x", "resource": "y" }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    let results = body["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["decision"], "allow");
}

// ─── L04 SSE policy-invalidation subscriber ───────────────────────────────────

/// L04 verification test 5 — end-to-end SSE invalidation.
///
/// Spin up an axum server that exposes:
///   - `GET /api/v1/policies/:id` — returns the bundle, counting hits.
///   - `GET /api/v1/policy/stream` — SSE endpoint that emits a single
///     `policy` event ~50ms after connect.
///
/// Wire the PDP's SSE subscriber at this server. Assert that a fetch
/// happens within 2 s of the `policy` event without waiting for the
/// 60-second pull tick.
#[tokio::test(flavor = "multi_thread")]
async fn sse_subscriber_triggers_refetch_within_2s() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use agentum_pdp::sse_subscriber::{run as sse_run, SseConfig};
    use axum::response::sse::{Event, KeepAlive, Sse};
    use futures::stream;

    let policy_hits = Arc::new(AtomicUsize::new(0));
    let policy_hits_clone = Arc::clone(&policy_hits);

    let policy_route = axum::routing::get(
        move |axum::extract::Path(id): axum::extract::Path<String>| {
            let hits = Arc::clone(&policy_hits_clone);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                Json(serde_json::json!({
                    "agent_id": id,
                    "policy": PERMIT_ALL,
                }))
            }
        },
    );

    // SSE: emit a single `policy` event 50ms after connect, then keep-alive.
    let stream_route = axum::routing::get(|| async {
        let s = stream::unfold(0u32, |state| async move {
            if state == 0 {
                tokio::time::sleep(Duration::from_millis(50)).await;
                let json = serde_json::json!({
                    "version": 1,
                    "bundle_hash_hex": "deadbeef",
                    "reason": "urgent",
                })
                .to_string();
                let ev: Result<Event, std::convert::Infallible> =
                    Ok(Event::default().event("policy").data(json));
                Some((ev, state + 1))
            } else {
                // Hold the stream open so the subscriber doesn't reconnect
                // and double-count. Sleep a long time, then end.
                tokio::time::sleep(Duration::from_secs(5)).await;
                None
            }
        });
        Sse::new(s).keep_alive(KeepAlive::default())
    });

    let app = Router::new()
        .route("/api/v1/policies/:id", policy_route)
        .route("/api/v1/policy/stream", stream_route);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = listener.local_addr().unwrap();
    let (gw_tx, gw_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = gw_rx.await;
            })
            .await
            .unwrap();
    });

    let gateway_url = format!("http://{gw_addr}");

    // Build a real PolicySyncer pointed at the stub gateway.
    let engine = Arc::new(LocalEngine::new());
    let syncer = Arc::new(
        PolicySyncer::new(
            gateway_url.clone(),
            AGENT_ID.to_owned(),
            "test@example.com".to_owned(),
            "viewer".to_owned(),
            TENANT_ID.to_owned(),
            SECRET_BYTES.to_vec(),
        )
        .unwrap(),
    );

    // Spawn the background `run()` with a long tick (60s) so any refetch
    // observed during the 2s test window can only have come from
    // `sync_now()` triggered by SSE.
    let engine_clone = Arc::clone(&engine);
    let syncer_clone = Arc::clone(&syncer);
    let run_handle = tokio::spawn(async move {
        syncer_clone.run(engine_clone, 60, None).await;
    });

    // Spawn the SSE subscriber.
    let sub_cfg = SseConfig {
        url: SseConfig::resolve_url(&gateway_url, None),
        email: "test@example.com".into(),
        role: "viewer".into(),
        tenant_id: TENANT_ID.into(),
        secret_bytes: SECRET_BYTES.to_vec(),
        creds: None,
    };
    let sub_syncer = Arc::clone(&syncer);
    let sub_engine = Arc::clone(&engine);
    let sub_handle = tokio::spawn(async move {
        sse_run(sub_cfg, sub_syncer, sub_engine).await;
    });

    // Wait up to 2 s for the forced-on-connect fetch AND the event-driven
    // fetch. Asserting >= 2 is what catches regressions where the SSE
    // stream itself is broken (e.g. an immediate-timeout client config) —
    // a `>= 1` check would silently pass on the forced sync alone and
    // miss the fact that no events ever arrived.
    let deadline = std::time::Instant::now() + Duration::from_millis(2000);
    let mut hits = 0;
    while std::time::Instant::now() < deadline {
        hits = policy_hits.load(Ordering::SeqCst);
        if hits >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        hits >= 2,
        "SSE subscriber did not deliver event-driven refetch within 2s — got {hits} hits (expected forced-on-connect + event-driven)"
    );

    sub_handle.abort();
    run_handle.abort();
    let _ = gw_tx.send(());
}

// ─── PRE-S2-02 — SSE event-type extension ─────────────────────────────────────

/// PRE-S2-02 — a `schema_changed` SSE event triggers `sync_now()` on the
/// PDP subscriber within 2 s, mirroring the policy-event path.
#[tokio::test(flavor = "multi_thread")]
async fn sse_subscriber_triggers_refetch_on_schema_changed_within_2s() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use agentum_pdp::sse_subscriber::{run as sse_run, SseConfig};
    use axum::response::sse::{Event, KeepAlive, Sse};
    use futures::stream;

    let policy_hits = Arc::new(AtomicUsize::new(0));
    let policy_hits_clone = Arc::clone(&policy_hits);

    let policy_route = axum::routing::get(
        move |axum::extract::Path(id): axum::extract::Path<String>| {
            let hits = Arc::clone(&policy_hits_clone);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                Json(serde_json::json!({
                    "agent_id": id,
                    "policy": PERMIT_ALL,
                }))
            }
        },
    );

    // SSE: emit a single `schema_changed` event 50ms after connect, then keep-alive.
    let stream_route = axum::routing::get(|| async {
        let s = stream::unfold(0u32, |state| async move {
            if state == 0 {
                tokio::time::sleep(Duration::from_millis(50)).await;
                let json = serde_json::json!({
                    "kind": "schema_changed",
                    "schema_version": 1,
                    "schema_hash": "deadbeef",
                })
                .to_string();
                let ev: Result<Event, std::convert::Infallible> =
                    Ok(Event::default().event("schema_changed").data(json));
                Some((ev, state + 1))
            } else {
                tokio::time::sleep(Duration::from_secs(5)).await;
                None
            }
        });
        Sse::new(s).keep_alive(KeepAlive::default())
    });

    let app = Router::new()
        .route("/api/v1/policies/:id", policy_route)
        .route("/api/v1/policy/stream", stream_route);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = listener.local_addr().unwrap();
    let (gw_tx, gw_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = gw_rx.await;
            })
            .await
            .unwrap();
    });

    let gateway_url = format!("http://{gw_addr}");

    let engine = Arc::new(LocalEngine::new());
    let syncer = Arc::new(
        PolicySyncer::new(
            gateway_url.clone(),
            AGENT_ID.to_owned(),
            "test@example.com".to_owned(),
            "viewer".to_owned(),
            TENANT_ID.to_owned(),
            SECRET_BYTES.to_vec(),
        )
        .unwrap(),
    );

    let engine_clone = Arc::clone(&engine);
    let syncer_clone = Arc::clone(&syncer);
    let run_handle = tokio::spawn(async move {
        syncer_clone.run(engine_clone, 60, None).await;
    });

    let sub_cfg = SseConfig {
        url: SseConfig::resolve_url(&gateway_url, None),
        email: "test@example.com".into(),
        role: "viewer".into(),
        tenant_id: TENANT_ID.into(),
        secret_bytes: SECRET_BYTES.to_vec(),
        creds: None,
    };
    let sub_syncer = Arc::clone(&syncer);
    let sub_engine = Arc::clone(&engine);
    let sub_handle = tokio::spawn(async move {
        sse_run(sub_cfg, sub_syncer, sub_engine).await;
    });

    // The PDP's run() loop ticks `interval(60s)` immediately on entry AND
    // the SSE subscriber fires `sync_now()` on connect — both of those
    // baseline hits happen even without any SSE event. The schema_changed
    // event must trigger an additional `sync_now()`, taking us to >= 3
    // total. We give the event 2s to arrive and propagate.
    let deadline = std::time::Instant::now() + Duration::from_millis(2000);
    let mut hits = 0;
    while std::time::Instant::now() < deadline {
        hits = policy_hits.load(Ordering::SeqCst);
        if hits >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        hits >= 3,
        "schema_changed SSE event did not trigger refetch within 2s — got {hits} hits (expected baseline 2 + schema-event-driven)"
    );

    sub_handle.abort();
    run_handle.abort();
    let _ = gw_tx.send(());
}

/// S3-17 (supersedes PRE-S2-02) — a `capability_effective_set_changed`
/// SSE event MUST trigger `sync_now()` on the PDP subscriber (coarse
/// bundle refetch — v1 placeholder; per-scope cache routing lands with
/// S3-15b). We expect the baseline 2 fetches (t=0 interval tick +
/// forced-on-connect sync_now) PLUS at least one capability-event-driven
/// refetch, i.e. ≥ 3 hits within the test window.
#[tokio::test(flavor = "multi_thread")]
async fn sse_subscriber_triggers_refetch_on_capability_effective_set_changed_within_2s() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use agentum_pdp::sse_subscriber::{run as sse_run, SseConfig};
    use axum::response::sse::{Event, KeepAlive, Sse};
    use futures::stream;

    let policy_hits = Arc::new(AtomicUsize::new(0));
    let policy_hits_clone = Arc::clone(&policy_hits);

    let policy_route = axum::routing::get(
        move |axum::extract::Path(id): axum::extract::Path<String>| {
            let hits = Arc::clone(&policy_hits_clone);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                Json(serde_json::json!({
                    "agent_id": id,
                    "policy": PERMIT_ALL,
                }))
            }
        },
    );

    let stream_route = axum::routing::get(|| async {
        let s = stream::unfold(0u32, |state| async move {
            if state == 0 {
                tokio::time::sleep(Duration::from_millis(50)).await;
                let json = serde_json::json!({
                    "kind": "capability_effective_set_changed",
                    "scope_value": "acme",
                    "capability_set_hash": "cafef00d",
                })
                .to_string();
                let ev: Result<Event, std::convert::Infallible> = Ok(Event::default()
                    .event("capability_effective_set_changed")
                    .data(json));
                Some((ev, state + 1))
            } else {
                tokio::time::sleep(Duration::from_secs(5)).await;
                None
            }
        });
        Sse::new(s).keep_alive(KeepAlive::default())
    });

    let app = Router::new()
        .route("/api/v1/policies/:id", policy_route)
        .route("/api/v1/policy/stream", stream_route);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = listener.local_addr().unwrap();
    let (gw_tx, gw_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = gw_rx.await;
            })
            .await
            .unwrap();
    });

    let gateway_url = format!("http://{gw_addr}");

    let engine = Arc::new(LocalEngine::new());
    let syncer = Arc::new(
        PolicySyncer::new(
            gateway_url.clone(),
            AGENT_ID.to_owned(),
            "test@example.com".to_owned(),
            "viewer".to_owned(),
            TENANT_ID.to_owned(),
            SECRET_BYTES.to_vec(),
        )
        .unwrap(),
    );

    let engine_clone = Arc::clone(&engine);
    let syncer_clone = Arc::clone(&syncer);
    let run_handle = tokio::spawn(async move {
        syncer_clone.run(engine_clone, 60, None).await;
    });

    let sub_cfg = SseConfig {
        url: SseConfig::resolve_url(&gateway_url, None),
        email: "test@example.com".into(),
        role: "viewer".into(),
        tenant_id: TENANT_ID.into(),
        secret_bytes: SECRET_BYTES.to_vec(),
        creds: None,
    };
    let sub_syncer = Arc::clone(&syncer);
    let sub_engine = Arc::clone(&engine);
    let sub_handle = tokio::spawn(async move {
        sse_run(sub_cfg, sub_syncer, sub_engine).await;
    });

    // Poll for up to 2s for the third hit — baseline 2 (t=0 interval
    // tick + forced-on-connect sync_now) + ≥ 1 capability-event-driven
    // refetch. S3-17 flips this branch from "log + no-op" to
    // "log + sync_now()".
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut hits = 0usize;
    while std::time::Instant::now() < deadline {
        hits = policy_hits.load(Ordering::SeqCst);
        if hits >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        hits >= 3,
        "capability_effective_set_changed SSE event did not trigger refetch within 2s — got {hits} hits (expected baseline 2 + capability-event-driven)"
    );

    sub_handle.abort();
    run_handle.abort();
    let _ = gw_tx.send(());
}

// ─── P1c — SSE Last-Event-ID replay + persisted resume cursor ────────────────

/// P1c: the SSE subscriber must persist the last-seen `id:` in the shared
/// engine-creds store, and — after a restart — present that persisted value as
/// a `Last-Event-ID` header on the next connect so central's P0-S3 replay path
/// catches it up.
///
/// Harness mirrors the other SSE integration tests: a real axum `Sse` endpoint
/// on a `:0` TCP port. This stub also captures the incoming `Last-Event-ID`
/// header so we can assert the boot-load path (test (b) + (d) combined).
#[tokio::test]
async fn sse_persists_last_event_id_and_replays_on_reconnect() {
    use agentum_pdp::engine_creds::{EngineCredentials, SharedEngineCreds};
    use agentum_pdp::sse_subscriber::{run as sse_run, SseConfig};
    use axum::response::sse::{Event, KeepAlive, Sse};
    use futures::stream;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Captures the `Last-Event-ID` header central saw on the most recent
    // connect (None until the first connect that carries one).
    let seen_last_event_id: Arc<RwLock<Option<String>>> = Arc::new(RwLock::new(None));
    let connect_count = Arc::new(AtomicUsize::new(0));

    let seen_hdr = Arc::clone(&seen_last_event_id);
    let conn_ctr = Arc::clone(&connect_count);
    let stream_route = axum::routing::get(move |headers: axum::http::HeaderMap| {
        let seen_hdr = Arc::clone(&seen_hdr);
        let conn_ctr = Arc::clone(&conn_ctr);
        async move {
            conn_ctr.fetch_add(1, Ordering::SeqCst);
            if let Some(v) = headers.get("last-event-id").and_then(|h| h.to_str().ok()) {
                *seen_hdr.write().unwrap() = Some(v.to_string());
            }
            // Emit one id-stamped `policy` event (id=7), then hold open.
            let s = stream::unfold(0u32, |state| async move {
                if state == 0 {
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    let json = serde_json::json!({
                        "version": 1,
                        "bundle_hash_hex": "deadbeef",
                        "reason": "urgent",
                    })
                    .to_string();
                    let ev: Result<Event, std::convert::Infallible> =
                        Ok(Event::default().id("7").event("policy").data(json));
                    Some((ev, state + 1))
                } else {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    None
                }
            });
            Sse::new(s).keep_alive(KeepAlive::default())
        }
    });

    let app = Router::new().route("/api/v1/policy/stream", stream_route);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = listener.local_addr().unwrap();
    let (gw_tx, gw_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = gw_rx.await;
            })
            .await
            .unwrap();
    });
    let gateway_url = format!("http://{gw_addr}");

    let tmp = tempfile::tempdir().unwrap();
    let shared = SharedEngineCreds::new(
        EngineCredentials::default(),
        tmp.path().to_path_buf(),
        AGENT_ID.to_string(),
    );

    // ── Phase 1: first connect (no persisted cursor) records id=7 ──────────
    let engine = Arc::new(LocalEngine::new());
    let syncer = Arc::new(
        PolicySyncer::new(
            gateway_url.clone(),
            AGENT_ID.to_owned(),
            "test@example.com".to_owned(),
            "viewer".to_owned(),
            TENANT_ID.to_owned(),
            SECRET_BYTES.to_vec(),
        )
        .unwrap(),
    );
    let sub_cfg = SseConfig {
        url: SseConfig::resolve_url(&gateway_url, None),
        email: "test@example.com".into(),
        role: "viewer".into(),
        tenant_id: TENANT_ID.into(),
        secret_bytes: SECRET_BYTES.to_vec(),
        creds: Some(shared.clone()),
    };
    let sub_handle = tokio::spawn(sse_run(sub_cfg, Arc::clone(&syncer), Arc::clone(&engine)));

    // Wait until the store records the event id from the id-stamped frame.
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if shared.snapshot().last_event_id == Some(7) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        shared.snapshot().last_event_id,
        Some(7),
        "SSE subscriber must persist the last-seen id: (=7) in the shared store"
    );
    // (d) boot-load: a fresh loader sees the persisted cursor on disk.
    let reloaded = EngineCredentials::load(tmp.path(), AGENT_ID).expect("config.enc round-trips");
    assert_eq!(reloaded.last_event_id, Some(7));
    sub_handle.abort();

    // ── Phase 2: reconnect from the persisted cursor sends Last-Event-ID ───
    // A NEW subscriber built from the SAME persisted store (simulating a
    // restart) must present `Last-Event-ID: 7` on its first connect.
    *seen_last_event_id.write().unwrap() = None;
    let shared2 = SharedEngineCreds::new(
        EngineCredentials::load(tmp.path(), AGENT_ID).unwrap_or_default(),
        tmp.path().to_path_buf(),
        AGENT_ID.to_string(),
    );
    assert_eq!(
        shared2.snapshot().last_event_id,
        Some(7),
        "restart must seed the store from config.enc"
    );
    let engine2 = Arc::new(LocalEngine::new());
    let syncer2 = Arc::new(
        PolicySyncer::new(
            gateway_url.clone(),
            AGENT_ID.to_owned(),
            "test@example.com".to_owned(),
            "viewer".to_owned(),
            TENANT_ID.to_owned(),
            SECRET_BYTES.to_vec(),
        )
        .unwrap(),
    );
    let sub_cfg2 = SseConfig {
        url: SseConfig::resolve_url(&gateway_url, None),
        email: "test@example.com".into(),
        role: "viewer".into(),
        tenant_id: TENANT_ID.into(),
        secret_bytes: SECRET_BYTES.to_vec(),
        creds: Some(shared2),
    };
    let sub_handle2 = tokio::spawn(sse_run(sub_cfg2, syncer2, engine2));

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if seen_last_event_id.read().unwrap().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        seen_last_event_id.read().unwrap().as_deref(),
        Some("7"),
        "reconnect from a persisted cursor must send Last-Event-ID: 7"
    );

    sub_handle2.abort();
    let _ = gw_tx.send(());
}

// ─── PRE-S2-11 — workspace_id / project_id round-trip ────────────────────────

/// PRE-S2-11 — assert the new `workspace_id` + `project_id` fields on
/// `EnforcementBundle` deserialise cleanly from the API's bundle response
/// shape. Audit-only per ADR-0021; the engine never reads these for Cedar
/// context. This is the integration-test mirror of the inline
/// `bundle_response_carries_workspace_and_project` test in `sync.rs`,
/// exercising the public `EnforcementBundle` shape consumers depend on.
#[tokio::test]
async fn bundle_carries_workspace_project() {
    let workspace_uuid = "11111111-1111-1111-1111-111111111111";
    let project_uuid = "22222222-2222-2222-2222-222222222222";
    let body = serde_json::json!({
        "agent_id": AGENT_ID,
        "workspace_id": workspace_uuid,
        "project_id": project_uuid,
        "policy": PERMIT_ALL,
        "policy_hash": "deadbeef",
        "capabilities": {},
        "declared_tools": [],
        "argument_blocklist": [],
        "mcp_servers": {},
        "tool_to_server": {},
    });
    let bundle: EnforcementBundle =
        serde_json::from_value(body).expect("bundle JSON must deserialise");
    assert_eq!(bundle.workspace_id.as_deref(), Some(workspace_uuid));
    assert_eq!(bundle.project_id.as_deref(), Some(project_uuid));
}

/// PRE-S2-11 backward-compat — a bundle JSON without `workspace_id` or
/// `project_id` (older PDP on-disk cache, or a future tenant-scope-only
/// bundle path) must still deserialise; both fields default to `None`
/// via `#[serde(default)]`. Without this, an older serialised payload
/// from before the rollout would fail to load on engine startup.
#[tokio::test]
async fn bundle_without_workspace_project_deserializes_with_none() {
    let body = serde_json::json!({
        "agent_id": AGENT_ID,
        "policy": PERMIT_ALL,
        "policy_hash": "deadbeef",
        "capabilities": {},
        "declared_tools": [],
        "argument_blocklist": [],
        "mcp_servers": {},
        "tool_to_server": {},
    });
    let bundle: EnforcementBundle =
        serde_json::from_value(body).expect("legacy bundle JSON must deserialise");
    assert!(bundle.workspace_id.is_none());
    assert!(bundle.project_id.is_none());
}
