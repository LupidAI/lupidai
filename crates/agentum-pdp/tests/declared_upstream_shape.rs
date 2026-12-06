//! SHAPE-1 — COMMITTED regression tests for operator-declared internal
//! gateway wire shapes (`crate::upstream_shape`, driven by
//! `PDP_PROXY_STRIP_PATH_PREFIX` + `PDP_PROXY_PATH_SHAPE`).
//!
//! Unlike `internal_gateway_live_verify.rs` / `internal_gateway_shaped_verify.rs` (throwaway,
//! env-gated proof harnesses), these run by default in `make test` and exist to
//! keep the feature's SAFETY properties from silently eroding. Each test names
//! the invariant it protects:
//!
//! T1 default config is INERT — an undeclared path behaves byte-identically to
//!    the pre-feature build (fails CLOSED under Enforce).
//! T2 a declared path is actually GOVERNED end-to-end (undeclared tool stripped
//!    from the response), i.e. the feature does the thing it exists for.
//! T3 **a declaration can never RE-SHAPE a canonical path.** This is the
//!    load-bearing property of the `.or()` ordering in `handle_proxy`: the
//!    shared classifier's verdict always wins, so an operator typo degrades to
//!    a no-op instead of mis-parsing real provider traffic.
//! T4 the model-less-body relaxation is scoped to DECLARED paths only —
//!    identical body + identical shape verdict, only the declaration differs.
//! T5 a segment-scoped declaration applies to its segment and no other.
//!
//! T3 and T4 are the ones worth defending: they are why this feature cannot be
//! used to weaken enforcement on traffic it was not aimed at.

use std::net::SocketAddr;
use std::sync::Arc;

use agentum_mitm_core::GatewayMode;
use agentum_pdp::audit_shipper::AuditShipper;
use agentum_pdp::engine::LocalEngine;
use agentum_pdp::proxy::{build_proxy_router, ProxyState};
use agentum_pdp::state::EnforcementBundle;
use agentum_pdp::upstream_shape::ShapeRules;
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
    /// `strip` / `shapes` are the raw operator config strings, so these tests
    /// exercise the same parse path a deployment does.
    async fn start(strip: &str, shapes: &str) -> Self {
        let engine = Arc::new(LocalEngine::new());
        let mut bundle = EnforcementBundle {
            agent_id: AGENT_ID.to_string(),
            policy: "permit(principal, action, resource);".to_string(),
            ..EnforcementBundle::default()
        };
        // Declare ONE tool so the fence is live but the request passes. The
        // upstream then answers with a DIFFERENT, undeclared tool, so stripping
        // is observable in the response.
        //
        // Do NOT leave declared_tools empty: with no posture set, FENCE-1's
        // `PDP_FENCE_DEFAULT_POSTURE=inherit` default is deliberately permissive
        // (empty declared ⇒ every tool passes), so an empty set would make these
        // tests silently prove nothing.
        bundle.declared_tools.insert("allowed".to_string());
        engine
            .load("permit(principal, action, resource);", bundle)
            .expect("policy loads");

        let state = ProxyState {
            engine,
            agent_id: AGENT_ID.to_string(),
            mode: GatewayMode::Enforce,
            shipper: AuditShipper::new(
                "http://127.0.0.1:1/api/v1/audit/ingest/batch".into(),
                None,
                None,
            ),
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
            allow_unconfirmed_passthrough: false,
            shape_rules: Arc::new(ShapeRules::from_config_strings(strip, shapes)),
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

    async fn post(
        &self,
        seg: &str,
        path: &str,
        body: serde_json::Value,
    ) -> (u16, serde_json::Value) {
        let url = format!("http://{}/proxy/{}{}", self.addr, seg, path);
        let r = self.client.post(&url).json(&body).send().await.unwrap();
        let status = r.status().as_u16();
        (status, r.json().await.unwrap_or(serde_json::json!({})))
    }
}

fn set_upstream(seg: &str, uri: &str) {
    std::env::set_var(
        format!("PDP_PROXY_UPSTREAM_{}", seg.to_ascii_uppercase()),
        uri,
    );
}

/// Upstream answering an OpenAI-shaped chat.completion carrying an UNDECLARED
/// tool_call: a governed pass strips it, an ungoverned pass echoes it.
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

fn stripped(body: &serde_json::Value) -> bool {
    body["choices"][0]["message"]["tool_calls"]
        .as_array()
        .map(|a| a.is_empty())
        .unwrap_or(true)
}

fn chat_body(with_model: bool) -> serde_json::Value {
    let mut b = serde_json::json!({ "messages": [{"role": "user", "content": "hi"}] });
    if with_model {
        b["model"] = serde_json::json!("gpt-4o");
    }
    b
}

// ── T1: empty config is a total no-op ────────────────────────────────────────
#[tokio::test]
async fn t1_default_config_is_inert() {
    let mock = MockServer::start().await;
    mount_chat(&mock, "/responses").await;
    set_upstream("shp1", &mock.uri());
    let h = Harness::start("", "").await;

    let (status, _) = h
        .post(
            "shp1",
            "/responses",
            serde_json::json!({
                "model": "gpt-4o", "input": [{"role": "user", "content": "hi"}]
            }),
        )
        .await;

    assert_eq!(
        status, 403,
        "with no declarations, bare /responses must stay unclassified and fail CLOSED"
    );
    assert!(
        mock.received_requests()
            .await
            .unwrap_or_default()
            .is_empty(),
        "fail-closed must not contact upstream"
    );
}

// ── T2: a declared path is genuinely governed ────────────────────────────────
#[tokio::test]
async fn t2_declared_path_is_governed_end_to_end() {
    let mock = MockServer::start().await;
    mount_chat(&mock, "/responses").await;
    set_upstream("shp2", &mock.uri());
    let h = Harness::start("", "/responses=openai").await;

    let (status, body) = h
        .post(
            "shp2",
            "/responses",
            serde_json::json!({
                "model": "gpt-4o", "input": [{"role": "user", "content": "hi"}]
            }),
        )
        .await;

    assert_eq!(
        status, 200,
        "declared path must be classified and forwarded"
    );
    assert!(
        stripped(&body),
        "declared path must be GOVERNED — the undeclared tool_call must be stripped"
    );
}

// ── T3: THE safety property — declarations cannot re-shape canonical paths ───
#[tokio::test]
async fn t3_declaration_cannot_reshape_a_canonical_path() {
    let mock = MockServer::start().await;
    mount_chat(&mock, "/v1/chat/completions").await;
    set_upstream("shp3", &mock.uri());
    // Operator typo / hostile config: declare a CANONICAL OpenAI path as Anthropic.
    let h = Harness::start("", "/v1/chat/completions=anthropic").await;

    let (status, body) = h
        .post("shp3", "/v1/chat/completions", chat_body(true))
        .await;

    // `.or()` order means the shared classifier (OpenAi) wins, so the OpenAI
    // response fence still understands the body. Were the order reversed, the
    // hint would be Anthropic and this OpenAI-shaped response would go
    // unparsed — the tool would survive.
    assert_eq!(status, 200);
    assert!(
        stripped(&body),
        "a declaration must NOT override the shared classifier — the canonical \
         path must still be governed as OpenAI"
    );
}

// ── T4: the model-less relaxation is declaration-scoped ──────────────────────
#[tokio::test]
async fn t4_model_less_body_confirms_only_on_a_declared_path() {
    // (a) DECLARED + no top-level model (the internal-gateway LLM_CONFIG convention, where
    //     the internal gateway resolves the model server-side) ⇒ governed.
    let mock_a = MockServer::start().await;
    mount_chat(&mock_a, "/internal/llm").await;
    set_upstream("shp4a", &mock_a.uri());
    let ha = Harness::start("", "/internal/llm=openai").await;
    let (sa, ba) = ha.post("shp4a", "/internal/llm", chat_body(false)).await;
    assert_eq!(sa, 200, "declared path must accept a model-less body");
    assert!(sa == 200 && stripped(&ba), "and must still be governed");

    // (b) UNDECLARED, same body, and a path the SHARED classifier already
    //     recognises (bare /chat/completions ⇒ OpenAi). The only difference is
    //     the declaration, so this isolates the relaxation: the shared
    //     confirm's top-level-model requirement must still bite ⇒ fail CLOSED.
    let mock_b = MockServer::start().await;
    mount_chat(&mock_b, "/chat/completions").await;
    set_upstream("shp4b", &mock_b.uri());
    let hb = Harness::start("", "").await;
    let (sb, _) = hb
        .post("shp4b", "/chat/completions", chat_body(false))
        .await;
    assert_eq!(
        sb, 403,
        "an UNDECLARED path must keep requiring a top-level model (fail CLOSED)"
    );
}

// ── T5: segment scoping ──────────────────────────────────────────────────────
#[tokio::test]
async fn t5_scoped_declaration_applies_only_to_its_segment() {
    let mock = MockServer::start().await;
    mount_chat(&mock, "/responses").await;
    set_upstream("shp5a", &mock.uri());
    set_upstream("shp5b", &mock.uri());
    // Declaration scoped to the `shp5a` upstream segment only.
    let h = Harness::start("", "shp5a:/responses=openai").await;

    let payload = serde_json::json!({
        "model": "gpt-4o", "input": [{"role": "user", "content": "hi"}]
    });
    let (sa, ba) = h.post("shp5a", "/responses", payload.clone()).await;
    let (sb, _) = h.post("shp5b", "/responses", payload).await;

    assert_eq!(sa, 200, "the scoped segment must be classified");
    assert!(stripped(&ba), "and governed");
    assert_eq!(
        sb, 403,
        "a DIFFERENT segment must be unaffected by another segment's declaration"
    );
}
