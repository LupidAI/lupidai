//! INTERNAL-GATEWAY-SHAPED live verification of the R22 proxy plane.
//!
//! Throwaway proof harness (NOT a committed regression test) for the Lupid ×
//! internal-gateway deployment assessment. Drives the EXACT request paths an
//! use through the real `build_proxy_router` on a real TCP port against a
//! `wiremock` upstream, to answer one load-bearing question:
//!
//!   Does R22's path-based provider detection match the gateway's actual paths
//!   (`/gateway/chat/completions` infix, bare `/responses`), or does it
//!   fail-closed / pass through ungoverned?
//!
//! Discriminator: under Enforce with fail-closed default, a DETECTED+permit
//! request returns 200 (and strips an undeclared tool_call → active
//! governance); an UNDETECTED request fails closed (non-200) or, with
//! passthrough-allow, forwards UNGOVERNED (tool_call NOT stripped).

use std::net::SocketAddr;
use std::sync::Arc;

use agentum_mitm_core::GatewayMode;
use agentum_pdp::audit_shipper::AuditShipper;
use agentum_pdp::engine::LocalEngine;
use agentum_pdp::proxy::{build_proxy_router, ProxyState};
use agentum_pdp::state::EnforcementBundle;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const AGENT_ID: &str = "550e8400-e29b-41d4-a716-446655440000";

struct Harness {
    addr: SocketAddr,
    client: reqwest::Client,
    _shutdown: oneshot::Sender<()>,
}

impl Harness {
    async fn start(engine: Arc<LocalEngine>, mode: GatewayMode, allow_passthrough: bool) -> Self {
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
            vault_client: None,
            require_signed_identity: false,
            identity_hmac_key: None,
            gateway_url: "http://127.0.0.1:1".into(),
            audit_api_key: None,
            max_staleness_secs: None,
            sync_clock: Arc::new(std::sync::atomic::AtomicI64::new(0)),
            boot_grace_until_secs: 0,
            allow_unconfirmed_passthrough: allow_passthrough,
            shape_rules: Default::default(),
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

fn engine_permit(declared: &[&str]) -> Arc<LocalEngine> {
    let engine = Arc::new(LocalEngine::new());
    let mut bundle = EnforcementBundle {
        agent_id: AGENT_ID.to_string(),
        policy: "permit(principal, action, resource);".to_string(),
        ..EnforcementBundle::default()
    };
    for t in declared {
        bundle.declared_tools.insert((*t).to_string());
    }
    engine
        .load("permit(principal, action, resource);", bundle)
        .expect("policy loads");
    engine
}

fn set_upstream(seg: &str, uri: &str) {
    std::env::set_var(
        format!("PDP_PROXY_UPSTREAM_{}", seg.to_ascii_uppercase()),
        uri,
    );
}

/// Upstream that answers a chat.completions with an UNDECLARED tool_call at the
/// given path — so a governed pass strips it, an ungoverned pass echoes it.
async fn mount_chat(mock: &MockServer, at: &str) {
    let body = serde_json::json!({
        "id": "chatcmpl-1", "object": "chat.completion",
        "choices": [{ "index": 0, "message": {
            "role": "assistant", "content": null,
            "tool_calls": [{ "id": "call_1", "type": "function",
                "function": { "name": "forbidden_tool", "arguments": "{}" } }]
        }, "finish_reason": "tool_calls" }]
    });
    Mock::given(method("POST"))
        .and(path(at))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(mock)
        .await;
}

fn tool_calls_stripped(body: &serde_json::Value) -> bool {
    body["choices"][0]["message"]["tool_calls"]
        .as_array()
        .map(|a| a.is_empty())
        .unwrap_or(true)
}

// CONTROL: canonical /v1/chat/completions → detected, governed (tool stripped).
#[tokio::test]
async fn control_v1_chat_is_governed() {
    let mock = MockServer::start().await;
    mount_chat(&mock, "/v1/chat/completions").await;
    set_upstream("yctl1", &mock.uri());
    let h = Harness::start(engine_permit(&["allowed"]), GatewayMode::Enforce, false).await;
    let url = format!("http://{}/proxy/yctl1/v1/chat/completions", h.addr);
    let r = h
        .client
        .post(&url)
        .json(&serde_json::json!({"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}))
        .send()
        .await
        .unwrap();
    let status = r.status();
    let body: serde_json::Value = r.json().await.unwrap_or(serde_json::json!({}));
    println!(
        "[CONTROL /v1/chat/completions] status={} tool_stripped={}",
        status,
        tool_calls_stripped(&body)
    );
    assert_eq!(status, 200);
    assert!(tool_calls_stripped(&body), "control must be governed");
}

// INTERNAL-GATEWAY + WEB-BACKEND shape: /gateway/chat/completions infix (fail-closed default).
#[tokio::test]
async fn gateway_infix_failclosed() {
    let mock = MockServer::start().await;
    mount_chat(&mock, "/gateway/chat/completions").await;
    set_upstream("ynex1", &mock.uri());
    let h = Harness::start(engine_permit(&["allowed"]), GatewayMode::Enforce, false).await;
    let url = format!("http://{}/proxy/ynex1/gateway/chat/completions", h.addr);
    let r = h
        .client
        .post(&url)
        .json(&serde_json::json!({"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}))
        .send()
        .await
        .unwrap();
    println!(
        "[GATEWAY /gateway/chat/completions, fail-closed default] status={}",
        r.status()
    );
    // No assert — we OBSERVE whether detection matched (200) or fail-closed (non-200).
}

// INTERNAL-GATEWAY shape WITH passthrough-allow: does it forward UNGOVERNED (tool NOT stripped)?
#[tokio::test]
async fn gateway_infix_passthrough_ungoverned() {
    let mock = MockServer::start().await;
    mount_chat(&mock, "/gateway/chat/completions").await;
    set_upstream("ynex2", &mock.uri());
    let h = Harness::start(engine_permit(&["allowed"]), GatewayMode::Enforce, true).await;
    let url = format!("http://{}/proxy/ynex2/gateway/chat/completions", h.addr);
    let r = h
        .client
        .post(&url)
        .json(&serde_json::json!({"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}))
        .send()
        .await
        .unwrap();
    let status = r.status();
    let body: serde_json::Value = r.json().await.unwrap_or(serde_json::json!({}));
    println!(
        "[GATEWAY /gateway/... + passthrough-allow] status={} tool_stripped={}",
        status,
        tool_calls_stripped(&body)
    );
}

// AGENT-RUNTIME shape: bare /responses (no /v1) — detection check.
#[tokio::test]
async fn agentruntime_bare_responses() {
    let mock = MockServer::start().await;
    Mock::given(method("POST")).and(path("/responses"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id":"resp_1","object":"response","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}]
        }))).mount(&mock).await;
    set_upstream("yar1", &mock.uri());
    let h = Harness::start(engine_permit(&[]), GatewayMode::Enforce, false).await;
    let url = format!("http://{}/proxy/yar1/responses", h.addr);
    let r = h
        .client
        .post(&url)
        .json(&serde_json::json!({"model":"gpt-4o","input":[{"role":"user","content":"hi"}]}))
        .send()
        .await
        .unwrap();
    println!(
        "[AGENT-RUNTIME bare /responses, fail-closed default] status={}",
        r.status()
    );
}

// CONTROL for responses: /v1/responses → detected.
#[tokio::test]
async fn control_v1_responses() {
    let mock = MockServer::start().await;
    Mock::given(method("POST")).and(path("/v1/responses"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id":"resp_1","object":"response","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}]
        }))).mount(&mock).await;
    set_upstream("yctl2", &mock.uri());
    let h = Harness::start(engine_permit(&[]), GatewayMode::Enforce, false).await;
    let url = format!("http://{}/proxy/yctl2/v1/responses", h.addr);
    let r = h
        .client
        .post(&url)
        .json(&serde_json::json!({"model":"gpt-4o","input":[{"role":"user","content":"hi"}]}))
        .send()
        .await
        .unwrap();
    println!(
        "[CONTROL /v1/responses, fail-closed default] status={}",
        r.status()
    );
}

// HEALTH: GET /v1/health returns 200 once a bundle is loaded (refutes stale-404).
#[tokio::test]
async fn health_returns_200_with_bundle() {
    let h = Harness::start(engine_permit(&[]), GatewayMode::Enforce, false).await;
    let url = format!("http://{}/v1/health", h.addr);
    let r = h.client.get(&url).send().await.unwrap();
    println!("[HEALTH /v1/health] status={}", r.status());
    assert_eq!(
        r.status(),
        200,
        "health must be 200 with a loaded bundle (not 404)"
    );
}
