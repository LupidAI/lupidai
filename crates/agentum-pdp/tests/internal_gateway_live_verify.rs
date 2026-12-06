//! INTERNAL-GATEWAY LIVE VERIFICATION — Phase 2 of the internal-gateway deployment charter.
//!
//! Throwaway proof harness (NOT a committed regression test). Drives the internal gateway's
//! EXACT wire shapes through the real `build_proxy_router` on a real TCP port
//! against `wiremock` upstreams / audit sinks, asserting the load-bearing
//! enforcement claims the three deployment reports make — with negative
//! controls. Each assertion maps to a live-verify-matrix row (LV-*).
//!
//! LV-1  crown-jewel: internal `/gateway/chat/completions` (infix) fails CLOSED
//!       under Enforce; clean `/v1/...` is governed (control). [THE headline]
//! LV-1b crown-jewel: bare `/responses` (agent-runtime) fails CLOSED.
//! LV-1c crown-jewel: `/gateway/...` + passthrough-allow forwards UNGOVERNED.
//! LV-2  after the detect_provider fix (GATEWAY_SHAPE_FIX=1), internal-gateway paths flip to
//!       200 + governed (tool stripped). Proves the 4-line fix.
//! LV-3  chat streaming tool_calls[] stripped (main turn).
//! LV-4  Responses streaming function_call stripped (agent-runtime).
//! LV-5  DLP egress masks PII in the prompt (upstream receives redacted).
//! LV-6  header->dim: the gateway's `x-vendor-sender` resolves to a declared dimension
//!       and ships in the governed audit (VG-02, zero app code).
//! LV-7  MCP allowlist fence blocks a non-granted `vendor_*` tool.
//! LV-8  MCP-HITL is HELD, not forwarded. This row originally PROVED the trap
//!       (a `require_hitl`-adviced MCP tool executed anyway); F2/F2b closed
//!       it, so the assertion is now inverted and guards against a reopening.
//!
//! Run: cargo test -p agentum-pdp --test internal_gateway_live_verify -- --nocapture
//! Fixed-state (LV-2 + gateway-path strip): GATEWAY_SHAPE_FIX=1 cargo test ...

use std::net::SocketAddr;
use std::sync::Arc;

use agentum_mitm_core::GatewayMode;
use agentum_pdp::audit_shipper::AuditShipper;
use agentum_pdp::engine::LocalEngine;
use agentum_pdp::proxy::{build_proxy_router, ProxyState};
use agentum_pdp::state::EnforcementBundle;
use agentum_policy_bundle::manifest::McpServerManifest;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const AGENT_ID: &str = "550e8400-e29b-41d4-a716-446655440000";

fn fix_enabled() -> bool {
    std::env::var("GATEWAY_SHAPE_FIX")
        .map(|v| v == "1")
        .unwrap_or(false)
}

struct Harness {
    addr: SocketAddr,
    client: reqwest::Client,
    _shutdown: oneshot::Sender<()>,
}

impl Harness {
    async fn start(
        engine: Arc<LocalEngine>,
        mode: GatewayMode,
        allow_passthrough: bool,
        audit_url: Option<String>,
    ) -> Self {
        // GT-8 (proven live): AuditShipper is DISABLED when api_key is None
        // (audit_shipper.rs:337-348). Supply a key only when a real audit sink
        // is wired, so LV-6 can capture shipped events.
        let api_key = audit_url.as_ref().map(|_| "test-audit-key".to_string());
        let ingest =
            audit_url.unwrap_or_else(|| "http://127.0.0.1:1/api/v1/audit/ingest/batch".to_string());
        let shipper = AuditShipper::new(ingest, api_key, None);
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
            // HARNESS DEFECT FIX: `fix_enabled()` previously gated only the
            // ASSERTIONS while nothing ever enabled a fix, so `GATEWAY_SHAPE_FIX=1`
            // could only ever fail — the "fixed-state" mode proved nothing.
            // It now applies the REAL SHAPE-1 operator config for the internal gateway:
            // strip the `/gateway` infix, and declare bare `/responses`
            // (agent-runtime's Responses API) as OpenAI-shaped.
            shape_rules: Arc::new(if fix_enabled() {
                agentum_pdp::upstream_shape::ShapeRules::from_config_strings(
                    "/gateway",
                    "/responses=openai",
                )
            } else {
                Default::default()
            }),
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

fn set_upstream(seg: &str, uri: &str) {
    std::env::set_var(
        format!("PDP_PROXY_UPSTREAM_{}", seg.to_ascii_uppercase()),
        uri,
    );
}

fn engine_from(bundle: EnforcementBundle) -> Arc<LocalEngine> {
    let engine = Arc::new(LocalEngine::new());
    let pol = bundle.policy.clone();
    engine.load(&pol, bundle).expect("policy loads");
    engine
}

/// A permit-all bundle with the given declared tools (non-empty set => the
/// Gate-1 declared-tools fence strips any undeclared tool_call).
fn bundle_declared(declared: &[&str]) -> EnforcementBundle {
    let mut b = EnforcementBundle {
        agent_id: AGENT_ID.to_string(),
        policy: "permit(principal, action, resource);".to_string(),
        ..EnforcementBundle::default()
    };
    for t in declared {
        b.declared_tools.insert((*t).to_string());
    }
    b
}

/// Non-streaming chat.completion upstream that returns an UNDECLARED tool_call.
async fn mount_chat_nonstream(mock: &MockServer, at: &str) {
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

/// Streaming chat.completions upstream emitting a tool_call delta for an
/// UNDECLARED tool (mirrors the tested sse.rs corpus).
async fn mount_chat_stream(mock: &MockServer, at: &str) {
    let sse = concat!(
        "data: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\"},\"finish_reason\":null}]}\n\n",
        "data: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"forbidden_tool\",\"arguments\":\"{}\"}}]},\"finish_reason\":null}]}\n\n",
        "data: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    Mock::given(method("POST"))
        .and(path(at))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_raw(sse.as_bytes().to_vec(), "text/event-stream"),
        )
        .mount(mock)
        .await;
}

/// Streaming Responses-API upstream emitting a function_call for an UNDECLARED
/// tool (mirrors the tested sse.rs Responses corpus).
async fn mount_responses_stream(mock: &MockServer, at: &str) {
    let sse = concat!(
        "event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"item\":{\"type\":\"function_call\",\"call_id\":\"call_1\",\"name\":\"forbidden_tool\",\"arguments\":\"\"}}\n\n",
        "event: response.function_call_arguments.delta\ndata: {\"type\":\"response.function_call_arguments.delta\",\"call_id\":\"call_1\",\"delta\":\"{\\\"db\\\":\\\"prod\\\"}\"}\n\n",
        "event: response.function_call_arguments.done\ndata: {\"type\":\"response.function_call_arguments.done\",\"call_id\":\"call_1\",\"arguments\":\"{\\\"db\\\":\\\"prod\\\"}\"}\n\n",
        "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\"}}\n\n"
    );
    Mock::given(method("POST"))
        .and(path(at))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_raw(sse.as_bytes().to_vec(), "text/event-stream"),
        )
        .mount(mock)
        .await;
}

fn tool_calls_stripped(body: &serde_json::Value) -> bool {
    body["choices"][0]["message"]["tool_calls"]
        .as_array()
        .map(|a| a.is_empty())
        .unwrap_or(true)
}

// ─────────────────────────────────────────────────────────────────────────
// LV-1: crown-jewel — control (clean /v1/) is governed.
// ─────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn lv1_control_v1_chat_governed() {
    let mock = MockServer::start().await;
    mount_chat_nonstream(&mock, "/v1/chat/completions").await;
    set_upstream("ylv1c", &mock.uri());
    let h = Harness::start(
        engine_from(bundle_declared(&["allowed"])),
        GatewayMode::Enforce,
        false,
        None,
    )
    .await;
    let url = format!("http://{}/proxy/ylv1c/v1/chat/completions", h.addr);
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
        "[LV-1 CONTROL /v1/chat/completions] status={} tool_stripped={}",
        status,
        tool_calls_stripped(&body)
    );
    assert_eq!(status, 200, "clean /v1 path must be detected + governed");
    assert!(
        tool_calls_stripped(&body),
        "undeclared tool must be stripped"
    );
}

// LV-1: internal-gateway / web-backend `/gateway/chat/completions` infix.
//   Default (no fix): fail-CLOSED 403. With GATEWAY_SHAPE_FIX=1: 200 + governed.
#[tokio::test]
async fn lv1_gateway_infix() {
    let mock = MockServer::start().await;
    mount_chat_nonstream(&mock, "/gateway/chat/completions").await;
    set_upstream("ylv1n", &mock.uri());
    let h = Harness::start(
        engine_from(bundle_declared(&["allowed"])),
        GatewayMode::Enforce,
        false,
        None,
    )
    .await;
    let url = format!("http://{}/proxy/ylv1n/gateway/chat/completions", h.addr);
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
        "[LV-1 GATEWAY /gateway/chat/completions] status={} fix={}",
        status,
        fix_enabled()
    );
    if fix_enabled() {
        assert_eq!(
            status, 200,
            "with fix, the internal gateway path must be governed"
        );
        assert!(
            tool_calls_stripped(&body),
            "with fix, undeclared tool must be stripped on the gateway path"
        );
    } else {
        assert_eq!(
            status, 403,
            "UNFIXED: internal /gateway/... must fail CLOSED (upstream never reached)"
        );
        let reqs = mock.received_requests().await.unwrap_or_default();
        assert!(
            reqs.is_empty(),
            "fail-closed must NOT contact upstream, got {} reqs",
            reqs.len()
        );
    }
}

// LV-1b: agent-runtime bare `/responses` (no /v1).
#[tokio::test]
async fn lv1b_agentruntime_bare_responses() {
    let mock = MockServer::start().await;
    mount_responses_stream(&mock, "/responses").await;
    set_upstream("ylv1r", &mock.uri());
    let h = Harness::start(
        engine_from(bundle_declared(&["allowed"])),
        GatewayMode::Enforce,
        false,
        None,
    )
    .await;
    let url = format!("http://{}/proxy/ylv1r/responses", h.addr);
    let r = h
        .client
        .post(&url)
        .json(&serde_json::json!({"model":"gpt-4o","stream":true,"input":[{"role":"user","content":"hi"}]}))
        .send()
        .await
        .unwrap();
    let status = r.status();
    let text = r.text().await.unwrap_or_default();
    println!(
        "[LV-1b AGENT-RUNTIME bare /responses] status={} fix={}",
        status,
        fix_enabled()
    );
    if fix_enabled() {
        assert_eq!(status, 200, "with fix, bare /responses must be governed");
        assert!(
            !text.contains("function_call"),
            "with fix, function_call must be stripped: {text}"
        );
    } else {
        assert_eq!(status, 403, "UNFIXED: bare /responses must fail CLOSED");
    }
}

// LV-1c: internal `/gateway/...` under passthrough-allow forwards UNGOVERNED.
#[tokio::test]
async fn lv1c_gateway_passthrough_ungoverned() {
    let mock = MockServer::start().await;
    mount_chat_nonstream(&mock, "/gateway/chat/completions").await;
    set_upstream("ylv1p", &mock.uri());
    let h = Harness::start(
        engine_from(bundle_declared(&["allowed"])),
        GatewayMode::Enforce,
        true, // passthrough allowed
        None,
    )
    .await;
    let url = format!("http://{}/proxy/ylv1p/gateway/chat/completions", h.addr);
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
        "[LV-1c /gateway + passthrough-allow] status={} tool_stripped={}",
        status,
        tool_calls_stripped(&body)
    );
    if !fix_enabled() {
        // Without the fix: forwarded (200) but UNGOVERNED — tool NOT stripped.
        assert_eq!(status, 200, "passthrough forwards");
        assert!(
            !tool_calls_stripped(&body),
            "passthrough path is UNGOVERNED: tool must survive"
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────
// LV-3: chat streaming tool_calls stripped (clean path — mechanism proof).
// ─────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn lv3_chat_streaming_strips_tool_call() {
    let mock = MockServer::start().await;
    mount_chat_stream(&mock, "/v1/chat/completions").await;
    set_upstream("ylv3", &mock.uri());
    // Cedar forbid on the specific tool (matches the committed streaming test):
    // the streaming Gate-2 closure runs tool_call_allowed -> Cedar tool:forbidden_tool.
    let policy = String::from(
        "forbid(principal, action == Agentum::Action::\"tool:forbidden_tool\", resource);\n\
         permit(principal, action, resource) unless { action == Agentum::Action::\"tool:forbidden_tool\" };"
    );
    let bundle = EnforcementBundle {
        agent_id: AGENT_ID.to_string(),
        policy,
        ..EnforcementBundle::default()
    };
    let h = Harness::start(engine_from(bundle), GatewayMode::Enforce, false, None).await;
    let url = format!("http://{}/proxy/ylv3/v1/chat/completions", h.addr);
    let r = h
        .client
        .post(&url)
        .json(&serde_json::json!({"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"hi"}]}))
        .send()
        .await
        .unwrap();
    let status = r.status();
    let text = r.text().await.unwrap_or_default();
    println!(
        "[LV-3 chat streaming] status={} body_len={}",
        status,
        text.len()
    );
    assert_eq!(status, 200);
    // The tool_call STRUCTURE must be gone and the finish_reason rewritten; the
    // injected policy-block notice legitimately names the tool, so we assert on
    // the wire structure, not the bare tool name (matches the committed test).
    assert!(
        !text.contains("\"tool_calls\"") && !text.contains("\"finish_reason\":\"tool_calls\""),
        "streamed tool_call must be stripped + finish_reason rewritten: {text}"
    );
    assert!(
        text.contains("Administrator policy block"),
        "a neutralizing policy-block notice must replace the tool_call: {text}"
    );
}

// ─────────────────────────────────────────────────────────────────────────
// LV-4: Responses streaming function_call stripped (clean path).
// ─────────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn lv4_responses_streaming_strips_function_call() {
    let mock = MockServer::start().await;
    mount_responses_stream(&mock, "/v1/responses").await;
    set_upstream("ylv4", &mock.uri());
    let h = Harness::start(
        engine_from(bundle_declared(&["allowed"])),
        GatewayMode::Enforce,
        false,
        None,
    )
    .await;
    let url = format!("http://{}/proxy/ylv4/v1/responses", h.addr);
    let r = h
        .client
        .post(&url)
        .json(&serde_json::json!({"model":"gpt-4o","stream":true,"input":[{"role":"user","content":"hi"}]}))
        .send()
        .await
        .unwrap();
    let status = r.status();
    let text = r.text().await.unwrap_or_default();
    println!(
        "[LV-4 Responses streaming] status={} body_len={}",
        status,
        text.len()
    );
    assert_eq!(status, 200);
    assert!(
        !text.contains("\"function_call\"") && !text.contains("prod"),
        "streamed function_call for undeclared tool must be stripped: {text}"
    );
}

// ─────────────────────────────────────────────────────────────────────────
// LV-5: DLP egress masks PII in the outbound prompt body.
// ─────────────────────────────────────────────────────────────────────────
async fn dlp_egress_case(addon_on: bool) -> bool {
    // Returns true if the upstream RECEIVED a body still containing the raw PII.
    let mock = MockServer::start().await;
    let seg = if addon_on { "ylv5on" } else { "ylv5off" };
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id":"c1","object":"chat.completion",
            "choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]
        })))
        .mount(&mock)
        .await;
    set_upstream(seg, &mock.uri());

    let mut bundle = bundle_declared(&[]);
    if addon_on {
        bundle
            .enabled_addons
            .push("addon.policy.pii-advanced".to_string());
    }
    let h = Harness::start(engine_from(bundle), GatewayMode::Enforce, false, None).await;
    let url = format!("http://{}/proxy/{}/v1/chat/completions", h.addr, seg);
    let _ = h
        .client
        .post(&url)
        .json(&serde_json::json!({
            "model":"gpt-4o",
            "messages":[{"role":"user","content":"email the report to victim@example.com please"}]
        }))
        .send()
        .await
        .unwrap();
    let reqs = mock.received_requests().await.unwrap_or_default();
    let got_raw = reqs
        .iter()
        .any(|req| String::from_utf8_lossy(&req.body).contains("victim@example.com"));
    got_raw
}

#[tokio::test]
async fn lv5_dlp_egress_masks_pii() {
    let raw_when_off = dlp_egress_case(false).await;
    let raw_when_on = dlp_egress_case(true).await;
    println!(
        "[LV-5 DLP egress] upstream_saw_raw_email: addon_off={} addon_on={}",
        raw_when_off, raw_when_on
    );
    assert!(
        raw_when_off,
        "negative control: with addon OFF, upstream receives raw email"
    );
    assert!(
        !raw_when_on,
        "with pii-advanced addon ON, the raw email must be redacted before egress"
    );
}

// ─────────────────────────────────────────────────────────────────────────
// LV-6: header->dim (VG-02) — the gateway's `x-vendor-sender` resolves to a declared
//       dimension and ships in the governed audit.
// ─────────────────────────────────────────────────────────────────────────
async fn header_dim_audit_case(send_header: bool) -> bool {
    // Returns true if a shipped audit batch carried the resolved customer_id value.
    let audit = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/audit/ingest/batch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"accepted":1})))
        .mount(&audit)
        .await;

    let upstream = MockServer::start().await;
    let seg = if send_header { "ylv6h" } else { "ylv6n" };
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id":"c1","object":"chat.completion",
            "choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]
        })))
        .mount(&upstream)
        .await;
    set_upstream(seg, &upstream.uri());

    let mut bundle = bundle_declared(&[]);
    // VG-02: lowercased request-header name -> declared dimension name.
    bundle
        .header_dimension_sources
        .insert("x-vendor-sender".to_string(), "customer_id".to_string());

    let audit_url = format!("{}/api/v1/audit/ingest/batch", audit.uri());
    let h = Harness::start(
        engine_from(bundle),
        GatewayMode::Enforce,
        false,
        Some(audit_url),
    )
    .await;
    let url = format!("http://{}/proxy/{}/v1/chat/completions", h.addr, seg);
    let mut req = h.client.post(&url).json(&serde_json::json!({
        "model":"gpt-4o","messages":[{"role":"user","content":"hi"}]
    }));
    if send_header {
        req = req.header("x-vendor-sender", "acme-corp");
    }
    let _ = req.send().await.unwrap();

    // Audit ships on a 500ms flush; wait past several intervals.
    tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
    let reqs = audit.received_requests().await.unwrap_or_default();
    // The up-channel body is gzip-compressed (audit_shipper::gzip_body); decode.
    let decode = |body: &[u8]| -> String {
        use std::io::Read;
        let mut s = String::new();
        if flate2::read::GzDecoder::new(body)
            .read_to_string(&mut s)
            .is_ok()
            && !s.is_empty()
        {
            s
        } else {
            String::from_utf8_lossy(body).to_string()
        }
    };
    let carried = reqs.iter().any(|r| decode(&r.body).contains("acme-corp"));
    println!(
        "[LV-6 debug send_header={}] audit_batches={} carried_acme={}",
        send_header,
        reqs.len(),
        carried
    );
    carried
}

#[tokio::test]
async fn lv6_header_dim_ships_in_audit() {
    let with = header_dim_audit_case(true).await;
    let without = header_dim_audit_case(false).await;
    println!(
        "[LV-6 header->dim] audit_carried_customer_id: with_header={} without_header={}",
        with, without
    );
    assert!(
        with,
        "x-vendor-sender must resolve to customer_id and ship in audit"
    );
    assert!(
        !without,
        "negative control: no header => no customer_id in audit"
    );
}

// ─────────────────────────────────────────────────────────────────────────
// MCP helpers.
// ─────────────────────────────────────────────────────────────────────────
fn mcp_bundle(policy: &str, granted_tools: &[&str], upstream_uri: &str) -> EnforcementBundle {
    let mut b = EnforcementBundle {
        agent_id: AGENT_ID.to_string(),
        policy: policy.to_string(),
        ..EnforcementBundle::default()
    };
    b.mcp_fence_enabled = true;
    b.mcp_granted_server_ids.push("vendormcp".to_string());
    b.mcp_granted_tools.insert(
        "vendormcp".to_string(),
        granted_tools.iter().map(|t| t.to_string()).collect(),
    );
    b.mcp_servers.insert(
        "vendormcp".to_string(),
        McpServerManifest {
            name: "vendormcp".to_string(),
            url: upstream_uri.to_string(),
            server_id: Some("vendormcp".to_string()),
            description: None,
            auth_type: None,
            auth_header_name: None,
            status: None,
            credential: None,
        },
    );
    b
}

async fn mount_mcp_upstream(mock: &MockServer) {
    // Streamable-HTTP tools/call success result (marker in the body).
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "jsonrpc":"2.0","id":1,
            "result":{"content":[{"type":"text","text":"UPSTREAM_EXECUTED"}]}
        })))
        .mount(mock)
        .await;
}

fn tools_call_body(tool: &str) -> serde_json::Value {
    serde_json::json!({
        "jsonrpc":"2.0","id":1,"method":"tools/call",
        "params":{"name":tool,"arguments":{}}
    })
}

// LV-7: MCP allowlist fence blocks a non-granted vendor_* tool; granted passes.
#[tokio::test]
async fn lv7_mcp_fence_blocks_nongranted() {
    // Granted set = read-only vendor_getBotList. vendor_deleteBot NOT granted.
    let upstream = MockServer::start().await;
    mount_mcp_upstream(&upstream).await;
    let bundle = mcp_bundle(
        "permit(principal, action, resource);",
        &["vendor_getBotList"],
        &upstream.uri(),
    );
    let h = Harness::start(engine_from(bundle), GatewayMode::Enforce, false, None).await;

    // DENY: non-granted destructive tool.
    let url = format!("http://{}/proxy/mcp/vendormcp/mcp", h.addr);
    let r = h
        .client
        .post(&url)
        .json(&tools_call_body("vendor_deleteBot"))
        .send()
        .await
        .unwrap();
    let deny_body = r.text().await.unwrap_or_default();
    let deny_hit_upstream = upstream
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .any(|q| String::from_utf8_lossy(&q.body).contains("vendor_deleteBot"));
    println!(
        "[LV-7 MCP fence DENY vendor_deleteBot] body={} upstream_reached={}",
        deny_body, deny_hit_upstream
    );
    assert!(
        !deny_hit_upstream,
        "non-granted MCP tool must be denied BEFORE upstream contact"
    );
    assert!(
        deny_body.contains("not granted") || deny_body.contains("-32000"),
        "deny must be an in-band JSON-RPC deny: {deny_body}"
    );
}

#[tokio::test]
async fn lv7b_mcp_fence_allows_granted() {
    let upstream = MockServer::start().await;
    mount_mcp_upstream(&upstream).await;
    let bundle = mcp_bundle(
        "permit(principal, action, resource);",
        &["vendor_getBotList"],
        &upstream.uri(),
    );
    let h = Harness::start(engine_from(bundle), GatewayMode::Enforce, false, None).await;
    let url = format!("http://{}/proxy/mcp/vendormcp/mcp", h.addr);
    let r = h
        .client
        .post(&url)
        .json(&tools_call_body("vendor_getBotList"))
        .send()
        .await
        .unwrap();
    let body = r.text().await.unwrap_or_default();
    println!("[LV-7b MCP fence ALLOW vendor_getBotList] body={}", body);
    assert!(
        body.contains("UPSTREAM_EXECUTED"),
        "granted MCP tool must be forwarded to upstream: {body}"
    );
}

// LV-8: MCP-HITL holds. Before F2 this asserted the TRAP (require_hitl was a
//       silent no-op on the MCP plane, so a destructive tool executed). F2 +
//       F2b made the MCP fence fail CLOSED on a require_hitl advice, so the
//       assertion is inverted: the tool must be HELD and the upstream must
//       never be contacted. Kept as a regression guard on the fix.
#[tokio::test]
async fn lv8_mcp_hitl_silent_noop() {
    let upstream = MockServer::start().await;
    mount_mcp_upstream(&upstream).await;
    // Cedar PERMITS with require_hitl advice; the destructive tool IS granted.
    let policy = "@advice(\"require_hitl\")\npermit(principal, action, resource);";
    let bundle = mcp_bundle(policy, &["vendor_deleteBot"], &upstream.uri());
    let h = Harness::start(engine_from(bundle), GatewayMode::Enforce, false, None).await;
    let url = format!("http://{}/proxy/mcp/vendormcp/mcp", h.addr);
    let r = h
        .client
        .post(&url)
        .json(&tools_call_body("vendor_deleteBot"))
        .send()
        .await
        .unwrap();
    let status = r.status();
    let body = r.text().await.unwrap_or_default();
    let executed = upstream
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .any(|q| String::from_utf8_lossy(&q.body).contains("vendor_deleteBot"));
    println!(
        "[LV-8 MCP-HITL] status={} executed_upstream={} body={}",
        status, executed, body
    );
    // POST-F2: the destructive tool must be HELD. The MCP wire convention rides
    // JSON-RPC errors on a 200, so the discriminator is the error body plus the
    // upstream never being contacted — NOT the HTTP status.
    assert!(
        !executed,
        "require_hitl'd MCP tool must NOT reach the upstream: status={status} body={body}"
    );
    assert!(
        body.contains("require_hitl") && body.contains("failing closed"),
        "caller must be told the call was held for approval: status={status} body={body}"
    );
}
