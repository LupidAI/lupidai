//! SCOPE-1 — END-TO-END proof that the per-scope tool allowlist actually
//! ENFORCES through the real proxy router, not just that the resolver returns the
//! right set (`engine.rs` unit tests cover that).
//!
//! This is the shared-LLM-gateway case that motivated the feature. One Lupid
//! agent fronts many tenants, so the agent-level `declared_tools` must be the
//! UNION of every tenant's tools. Without per-scope narrowing, tenant `bot1` is
//! authorized for tenant `bot2`'s tools — the union IS the vulnerability.
//!
//! The discriminator is deliberately strong: a SINGLE upstream response offers
//! BOTH tools on every request, and the only thing that differs between the two
//! requests is the scope value in `x-agentum-dimensions`. So the assertion
//! "bot1 keeps tool_a and loses tool_b, bot2 the exact mirror" cannot pass by
//! accident — a broken fence would let both through, or strip both.

use std::net::SocketAddr;
use std::sync::Arc;

use agentum_core::models::agent::GovernancePosture;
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
    async fn start(bundle: EnforcementBundle) -> Self {
        let engine = Arc::new(LocalEngine::new());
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

    /// POST as a given tenant, returning the surviving tool names.
    async fn call_as(&self, seg: &str, bot: Option<&str>) -> Vec<String> {
        let url = format!("http://{}/proxy/{}/v1/chat/completions", self.addr, seg);
        let mut req = self.client.post(&url).json(&serde_json::json!({
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "hi"}]
        }));
        if let Some(b) = bot {
            req = req.header("x-agentum-dimensions", format!("{{\"bot\":\"{b}\"}}"));
        }
        let r = req.send().await.unwrap();
        let body: serde_json::Value = r.json().await.unwrap_or(serde_json::json!({}));
        body["choices"][0]["message"]["tool_calls"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|c| c["function"]["name"].as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Shared-gateway bundle: the agent declares the UNION; each tenant is narrowed
/// to its own tool.
fn shared_gateway_bundle(mode: &str) -> EnforcementBundle {
    let mut b = EnforcementBundle {
        agent_id: AGENT_ID.to_string(),
        policy: "permit(principal, action, resource);".to_string(),
        scoping_dimension: Some("bot".to_string()),
        // Enforce so Gate-1 actually bites (an unset posture maps to Inherit,
        // which FENCE-1 leaves deliberately permissive).
        governance_posture: Some(GovernancePosture::Enforce),
        tool_fence_mode: mode.to_string(),
        ..EnforcementBundle::default()
    };
    b.declared_tools = ["tool_a".to_string(), "tool_b".to_string()]
        .into_iter()
        .collect();
    b.declared_tools_by_scope.insert(
        "bot1".to_string(),
        ["tool_a".to_string()].into_iter().collect(),
    );
    b.declared_tools_by_scope.insert(
        "bot2".to_string(),
        ["tool_b".to_string()].into_iter().collect(),
    );
    b
}

/// One upstream, offering BOTH tools on every request.
async fn mount_both_tools(mock: &MockServer) {
    let body = serde_json::json!({
        "id": "chatcmpl-1", "object": "chat.completion",
        "choices": [{ "index": 0, "message": {
            "role": "assistant", "content": null,
            "tool_calls": [
                { "id": "c1", "type": "function",
                  "function": { "name": "tool_a", "arguments": "{}" } },
                { "id": "c2", "type": "function",
                  "function": { "name": "tool_b", "arguments": "{}" } }
            ]
        }, "finish_reason": "tool_calls" }]
    });
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(mock)
        .await;
}

fn set_upstream(seg: &str, uri: &str) {
    std::env::set_var(
        format!("PDP_PROXY_UPSTREAM_{}", seg.to_ascii_uppercase()),
        uri,
    );
}

/// CONTROL — without the per-scope map, the SAME bundle/posture/upstream lets
/// BOTH tools through for every tenant. This is what makes the two tests below
/// meaningful: it proves they measure the per-scope narrowing rather than some
/// other fence (or a coincidentally-empty response). It is also the exact
/// pre-SCOPE-1 vulnerability, stated as an executable fact.
#[tokio::test]
async fn control_without_per_scope_map_every_tenant_gets_the_union() {
    let mock = MockServer::start().await;
    mount_both_tools(&mock).await;
    set_upstream("sc0", &mock.uri());
    let mut bundle = shared_gateway_bundle("");
    bundle.declared_tools_by_scope.clear(); // ← the only difference
    let h = Harness::start(bundle).await;

    let mut got = h.call_as("sc0", Some("bot1")).await;
    got.sort();
    assert_eq!(
        got,
        vec!["tool_a".to_string(), "tool_b".to_string()],
        "CONTROL: with a flat allowlist, bot1 reaches bot2's tool — the union IS \
         the vulnerability SCOPE-1 closes"
    );
}

/// THE headline: per-tenant least privilege on ONE shared agent.
#[tokio::test]
async fn per_scope_allowlist_isolates_tenants_on_a_shared_gateway() {
    let mock = MockServer::start().await;
    mount_both_tools(&mock).await;
    set_upstream("sc1", &mock.uri());
    let h = Harness::start(shared_gateway_bundle("")).await;

    let bot1 = h.call_as("sc1", Some("bot1")).await;
    let bot2 = h.call_as("sc1", Some("bot2")).await;

    assert_eq!(
        bot1,
        vec!["tool_a".to_string()],
        "bot1 keeps only its own tool"
    );
    assert_eq!(
        bot2,
        vec!["tool_b".to_string()],
        "bot2 keeps only its own tool"
    );
    // Stated as an explicit cross-tenant claim so a regression reads clearly.
    assert!(
        !bot1.contains(&"tool_b".to_string()) && !bot2.contains(&"tool_a".to_string()),
        "CROSS-TENANT LEAK: a tenant reached another tenant's tool"
    );
}

/// Same bundle, no scope on the wire. Default mode falls back to the agent-level
/// UNION (back-compat); `strict` denies everything. This is the fail-open that
/// strict mode exists to close, proven at the wire.
#[tokio::test]
async fn unscoped_request_falls_back_to_union_unless_strict() {
    let mock = MockServer::start().await;
    mount_both_tools(&mock).await;
    set_upstream("sc2", &mock.uri());

    let lenient = Harness::start(shared_gateway_bundle("")).await;
    let mut got = lenient.call_as("sc2", None).await;
    got.sort();
    assert_eq!(
        got,
        vec!["tool_a".to_string(), "tool_b".to_string()],
        "default mode must stay back-compatible: no scope ⇒ agent-level set"
    );

    let strict = Harness::start(shared_gateway_bundle("strict")).await;
    assert!(
        strict.call_as("sc2", None).await.is_empty(),
        "strict mode must deny every tool when no scope resolves"
    );
    // An unknown tenant is equally denied under strict.
    assert!(
        strict.call_as("sc2", Some("bot-unknown")).await.is_empty(),
        "strict mode must deny a scope central has not backfilled"
    );
    // ...while a known tenant still works, so strict is not simply a kill switch.
    assert_eq!(
        strict.call_as("sc2", Some("bot1")).await,
        vec!["tool_a".to_string()]
    );
}
