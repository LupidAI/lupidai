//! R22 — integration tests for the LLM reverse-proxy plane.
//!
//! Each test:
//!   1. Loads a Cedar policy + bundle into a real `LocalEngine`.
//!   2. Points `PDP_PROXY_UPSTREAM_<PROVIDER>` at a `wiremock` mock server.
//!   3. Binds the proxy router on a real TCP loopback port.
//!   4. Drives a request through `reqwest` and asserts the filtered response.
//!
//! `PDP_PROXY_UPSTREAM_*` env vars are process-global, and Rust runs tests in
//! one binary concurrently. To avoid an env race WITHOUT holding a lock across
//! `.await` (clippy `await_holding_lock`), each test uses a UNIQUE provider
//! segment (`PDP_PROXY_UPSTREAM_<UNIQUE>`) — the env keys never collide.
//! Provider DETECTION is driven by the upstream host + request path
//! (`/v1/chat/completions` → OpenAI, `/v1/messages` → Anthropic), not by the
//! provider segment, so unique segments don't change classification.

use std::net::SocketAddr;
use std::sync::Arc;

use agentum_mitm_core::GatewayMode;
use agentum_pdp::audit_shipper::AuditShipper;
use agentum_pdp::engine::LocalEngine;
use agentum_pdp::proxy::{build_proxy_router, ProxyState};
use agentum_pdp::state::EnforcementBundle;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use wiremock::matchers::{header, header_exists, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const AGENT_ID: &str = "550e8400-e29b-41d4-a716-446655440000";

struct ProxyHarness {
    addr: SocketAddr,
    client: reqwest::Client,
    _shutdown: oneshot::Sender<()>,
}

impl ProxyHarness {
    async fn start(engine: Arc<LocalEngine>, mode: GatewayMode) -> Self {
        Self::start_with_opts(engine, mode, None, false).await
    }

    async fn start_with_vault(
        engine: Arc<LocalEngine>,
        mode: GatewayMode,
        vault_client: Option<Arc<agentum_pdp::vault_client::PdpVaultClient>>,
    ) -> Self {
        Self::start_with_opts(engine, mode, vault_client, false).await
    }

    // VG-37b: `allow_unconfirmed_passthrough` opts the harness out of the
    // fail-closed default so the byte-faithful passthrough test can forward an
    // unconfirmed (non-LLM) request under Enforce.
    async fn start_with_opts(
        engine: Arc<LocalEngine>,
        mode: GatewayMode,
        vault_client: Option<Arc<agentum_pdp::vault_client::PdpVaultClient>>,
        allow_unconfirmed_passthrough: bool,
    ) -> Self {
        let shipper = AuditShipper::new(
            "http://127.0.0.1:1/api/v1/audit/ingest/batch".into(),
            None,
            None,
        );
        let state = ProxyState {
            engine,
            agent_id: AGENT_ID.to_string(),
            mode,
            shipper,
            client: reqwest::Client::new(),
            hitl_client: None,
            vault_client,
            require_signed_identity: false,
            identity_hmac_key: None,
            gateway_url: "http://127.0.0.1:1".into(),
            audit_api_key: None,
            max_staleness_secs: None,
            sync_clock: std::sync::Arc::new(std::sync::atomic::AtomicI64::new(0)),
            boot_grace_until_secs: 0,
            allow_unconfirmed_passthrough,
            shape_rules: Default::default(),
            // ENG-7 S2: process start instant for the /v1/health uptime signal.
            started_at: std::time::Instant::now(),
        };
        let router = build_proxy_router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let _ = rx.await;
                })
                .await
                .unwrap();
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        Self {
            addr,
            client: reqwest::Client::new(),
            _shutdown: tx,
        }
    }
}

/// Build an engine with the given policy + declared tools loaded.
fn engine_with(policy: &str, declared_tools: &[&str]) -> Arc<LocalEngine> {
    let engine = Arc::new(LocalEngine::new());
    let mut bundle = EnforcementBundle {
        agent_id: AGENT_ID.to_string(),
        policy: policy.to_string(),
        ..EnforcementBundle::default()
    };
    for t in declared_tools {
        bundle.declared_tools.insert((*t).to_string());
    }
    engine.load(policy, bundle).expect("policy loads");
    engine
}

/// Register a unique provider segment → mock upstream mapping via env. Returns
/// the segment to use in the `/proxy/<segment>/...` URL. The segment is
/// alphanumeric only (the proxy rejects other chars in the env-key derivation).
fn register_upstream(segment: &str, uri: &str) {
    std::env::set_var(
        format!("PDP_PROXY_UPSTREAM_{}", segment.to_ascii_uppercase()),
        uri,
    );
}

// (a) Non-streaming OpenAI chat completion with a tool_call for an
//     UNDECLARED tool → the proxied response has the tool call stripped,
//     a notice injected, and `finish_reason: "stop"`.
#[tokio::test]
async fn non_streaming_strips_undeclared_tool_call() {
    let mock = MockServer::start().await;
    let engine = engine_with("permit(principal, action, resource);", &["allowed_tool"]);

    let upstream_body = serde_json::json!({
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": [{
                    "id": "call_1",
                    "type": "function",
                    "function": { "name": "forbidden_tool", "arguments": "{}" }
                }]
            },
            "finish_reason": "tool_calls"
        }]
    });
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(upstream_body))
        .mount(&mock)
        .await;

    register_upstream("oaiseg1", &mock.uri());
    let harness = ProxyHarness::start(engine, GatewayMode::Enforce).await;

    let url = format!("http://{}/proxy/oaiseg1/v1/chat/completions", harness.addr);
    let resp = harness
        .client
        .post(&url)
        .json(&serde_json::json!({
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "hi"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();

    let choice = &body["choices"][0];
    let tcs = choice["message"]["tool_calls"].as_array();
    assert!(
        tcs.map(|a| a.is_empty()).unwrap_or(true),
        "tool_calls should be stripped: {body}"
    );
    assert_eq!(
        choice["finish_reason"], "stop",
        "finish_reason should be rewritten to stop: {body}"
    );
}

// (b) SSE Anthropic stream with a tool_use block denied by a `forbid`
//     Cedar policy → the streamed output omits the block.
#[tokio::test]
async fn streaming_omits_forbidden_anthropic_tool_use() {
    let mock = MockServer::start().await;
    let policy = format!(
        r#"forbid(principal == Agentum::Agent::"{AGENT_ID}", action == Agentum::Action::"tool:get_secrets", resource);
permit(principal, action, resource) unless {{ action == Agentum::Action::"tool:get_secrets" }};"#
    );
    let engine = engine_with(&policy, &["get_secrets"]);

    let sse = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"role\":\"assistant\",\"content\":[],\"stop_reason\":null}}\n\n\
event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"get_secrets\",\"input\":{}}}\n\n\
event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n\
event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\n\
event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";

    Mock::given(method("POST"))
        .and(path("/v1/messages"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(sse),
        )
        .mount(&mock)
        .await;

    register_upstream("anthseg1", &mock.uri());
    let harness = ProxyHarness::start(engine, GatewayMode::Enforce).await;

    let url = format!("http://{}/proxy/anthseg1/v1/messages", harness.addr);
    let resp = harness
        .client
        .post(&url)
        .json(&serde_json::json!({
            "model": "claude-3-5-sonnet",
            "stream": true,
            "messages": [{"role": "user", "content": "hi"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let text = resp.text().await.unwrap();

    assert!(
        !text.contains("\"name\":\"get_secrets\""),
        "denied tool_use block should be rewritten/omitted; got: {text}"
    );
}

// (c) Allow-path passthrough is byte-faithful for non-LLM JSON.
#[tokio::test]
async fn non_llm_request_passthrough_is_byte_faithful() {
    let mock = MockServer::start().await;
    let engine = engine_with("permit(principal, action, resource);", &[]);

    let models_body = serde_json::json!({
        "object": "list",
        "data": [{"id": "gpt-4o", "object": "model"}]
    });
    Mock::given(method("GET"))
        .and(path("/v1/models"))
        .respond_with(ResponseTemplate::new(200).set_body_json(models_body.clone()))
        .mount(&mock)
        .await;

    register_upstream("oaiseg2", &mock.uri());
    // VG-37b: passthrough is fail-closed by default under Enforce; opt out so
    // this byte-fidelity test exercises the forward path.
    let harness = ProxyHarness::start_with_opts(engine, GatewayMode::Enforce, None, true).await;

    let url = format!("http://{}/proxy/oaiseg2/v1/models", harness.addr);
    let resp = harness.client.get(&url).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();

    assert_eq!(
        body, models_body,
        "non-LLM JSON must pass through unchanged"
    );
}

// Unknown provider with no env mapping → 502.
#[tokio::test]
async fn unknown_provider_returns_502() {
    let engine = engine_with("permit(principal, action, resource);", &[]);
    let harness = ProxyHarness::start(engine, GatewayMode::Enforce).await;

    // A segment we never register and that has no built-in mapping.
    let url = format!(
        "http://{}/proxy/neverregisteredxyz/v1/chat/completions",
        harness.addr
    );
    let resp = harness
        .client
        .post(&url)
        .json(&serde_json::json!({"model": "x", "messages": []}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 502);
}

/// Build a `PdpVaultClient` pointed at the given mocked central base URL.
fn vault_client_for(central_url: &str) -> Arc<agentum_pdp::vault_client::PdpVaultClient> {
    agentum_pdp::vault_client::PdpVaultClient::new(
        reqwest::Client::new(),
        agentum_pdp::vault_client::VaultClientConfig {
            central_url: central_url.to_string(),
            operator_email: "pdp@example.com".to_string(),
            operator_role: "operator".to_string(),
            operator_tenant: "tenant-1".to_string(),
            operator_secret_bytes: vec![0xABu8; 32],
        },
    )
}

// PDPC-A: a forwarded `Authorization: Bearer agentum://SECRET/<id>` is resolved
// out-of-process via the mocked central `/vault/resolve` and the REAL secret
// (not the placeholder) reaches the upstream. The 5-min cache serves the second
// request without a second resolve hop.
#[tokio::test]
async fn vault_placeholder_resolved_before_forward_and_cached() {
    // Mocked central: one resolve hit expected total (cache serves the rest).
    let central = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/vault/resolve"))
        .and(header_exists("x-agentum-operator"))
        .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"value":"sk-real-secret"}"#))
        .expect(1)
        .mount(&central)
        .await;

    // Mocked LLM upstream: only matches when the REAL resolved secret arrives in
    // the Authorization header. The placeholder would NOT match → 404.
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .and(header("authorization", "Bearer sk-real-secret"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "chatcmpl-1",
            "object": "chat.completion",
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": "ok"},
                "finish_reason": "stop"
            }]
        })))
        .mount(&upstream)
        .await;

    let engine = engine_with("permit(principal, action, resource);", &[]);
    register_upstream("vaultseg1", &upstream.uri());
    let harness = ProxyHarness::start_with_vault(
        engine,
        GatewayMode::Enforce,
        Some(vault_client_for(&central.uri())),
    )
    .await;

    let url = format!(
        "http://{}/proxy/vaultseg1/v1/chat/completions",
        harness.addr
    );
    for _ in 0..2 {
        let resp = harness
            .client
            .post(&url)
            .header("authorization", "Bearer agentum://SECRET/lease-abc")
            .json(&serde_json::json!({
                "model": "gpt-4o",
                "messages": [{"role": "user", "content": "hi"}]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            200,
            "upstream only matches when the resolved secret was forwarded"
        );
    }
    // `central` `.expect(1)` asserted on drop: the second request was
    // cache-served (no second resolve hop).
}

// PDPC-A: when central rejects the resolve (e.g. 403), `handle_proxy` fails
// CLOSED with 401 and NEVER forwards the placeholder upstream.
#[tokio::test]
async fn vault_resolve_failure_fails_closed_401() {
    let central = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/vault/resolve"))
        .respond_with(ResponseTemplate::new(403).set_body_string("forbidden"))
        .mount(&central)
        .await;

    // Upstream must NOT be hit at all — any inbound request is a leak.
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&upstream)
        .await;

    let engine = engine_with("permit(principal, action, resource);", &[]);
    register_upstream("vaultseg2", &upstream.uri());
    let harness = ProxyHarness::start_with_vault(
        engine,
        GatewayMode::Enforce,
        Some(vault_client_for(&central.uri())),
    )
    .await;

    let url = format!(
        "http://{}/proxy/vaultseg2/v1/chat/completions",
        harness.addr
    );
    let resp = harness
        .client
        .post(&url)
        .header("authorization", "Bearer agentum://SECRET/lease-xyz")
        .json(&serde_json::json!({
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "hi"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        401,
        "resolver failure must fail CLOSED with 401"
    );
    // `upstream` `.expect(0)` asserted on drop: the placeholder was never
    // forwarded.
}
