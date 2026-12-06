//! ENG-3: end-to-end test for the `mock-central` reference server's routing
//! layer. We can't spawn the compiled binary cleanly from an integration test,
//! so we rebuild the same router (bundle pull + audit sink) from the shared
//! `bundle_authoring` compile path against an ephemeral port and exercise it
//! over real HTTP — proving the bundle the mock serves carries the compiled
//! agent_id + a permit + the declared tools, and that the audit endpoint 200s.
//!
//! The binary's `policy_stream` / `admin_invalidate` SSE wiring is covered by
//! the existing `sse_subscriber_triggers_refetch_within_2s` integration test
//! (same axum SSE shape); this test focuses on the pull + audit contract.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use agentum_pdp::bundle_authoring::{compile_manifest, parse_and_validate, resolve_agent_id};
use agentum_pdp::state::EnforcementBundle;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use tokio::net::TcpListener;

const MANIFEST: &str = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: mock-demo-agent
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: web_search
      tools: [search]
      default_enabled: true
      risk: low
  policies:
    - id: p_default
      capability: web_search
      cedar: "permit(principal, action, resource);"
"#;

struct TestState {
    bundle: EnforcementBundle,
    audit_events: AtomicU64,
}

async fn get_bundle(
    State(s): State<Arc<TestState>>,
    Path(_id): Path<String>,
) -> impl axum::response::IntoResponse {
    (StatusCode::OK, Json(s.bundle.clone()))
}

async fn audit_ingest(
    State(s): State<Arc<TestState>>,
    body: Option<Json<serde_json::Value>>,
) -> impl axum::response::IntoResponse {
    let n = match body.as_ref().map(|Json(v)| v) {
        Some(serde_json::Value::Array(items)) => items.len() as u64,
        _ => 1,
    };
    s.audit_events.fetch_add(n, Ordering::Relaxed);
    (StatusCode::OK, Json(serde_json::json!({ "accepted": n })))
}

#[tokio::test(flavor = "multi_thread")]
async fn mock_central_serves_compiled_bundle_and_accepts_audit() {
    // Compile the manifest via the SAME shared path the binary uses.
    let manifest = parse_and_validate(MANIFEST).expect("manifest parses + validates");
    let agent_id = resolve_agent_id(None, &manifest).expect("agent id resolves");
    assert_eq!(agent_id, "mock-demo-agent");
    let compiled = compile_manifest(&manifest, &agent_id).expect("compiles");

    let state = Arc::new(TestState {
        bundle: compiled.bundle,
        audit_events: AtomicU64::new(0),
    });

    let app = Router::new()
        .route("/api/v1/service/policies/:agent_id/bundle", get(get_bundle))
        .route("/api/v1/audit/ingest/batch", post(audit_ingest))
        .with_state(Arc::clone(&state));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });

    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // 1. Fetch the bundle on the service-pull route and assert its shape.
    let resp = client
        .get(format!(
            "{base}/api/v1/service/policies/mock-demo-agent/bundle"
        ))
        .send()
        .await
        .expect("bundle request");
    assert_eq!(resp.status(), 200);
    let bundle: serde_json::Value = resp.json().await.expect("bundle json");

    assert_eq!(bundle["agent_id"], "mock-demo-agent");
    assert!(
        bundle["policy"]
            .as_str()
            .unwrap_or_default()
            .contains("permit"),
        "served bundle must carry a permit policy, got: {:?}",
        bundle["policy"]
    );
    let declared = bundle["declared_tools"]
        .as_array()
        .expect("declared_tools array");
    assert!(
        declared.iter().any(|t| t == "search"),
        "served bundle must declare the manifest's tools, got: {declared:?}"
    );
    assert!(
        bundle["capabilities"]
            .as_object()
            .map(|m| m.contains_key("web_search"))
            .unwrap_or(false),
        "served bundle must carry the manifest's capabilities"
    );

    // The bundle the mock serves must deserialise back into a full
    // EnforcementBundle (the exact contract the PDP's BundleResponse expects).
    let roundtrip: EnforcementBundle =
        serde_json::from_value(bundle.clone()).expect("served bundle round-trips");
    assert_eq!(roundtrip.agent_id, "mock-demo-agent");

    // 2. POST an audit batch and assert 200 + the counter advanced.
    let audit_resp = client
        .post(format!("{base}/api/v1/audit/ingest/batch"))
        .json(&serde_json::json!([
            { "event": "llm_call" },
            { "event": "llm_end" }
        ]))
        .send()
        .await
        .expect("audit request");
    assert_eq!(audit_resp.status(), 200);
    assert_eq!(state.audit_events.load(Ordering::Relaxed), 2);

    let _ = tx.send(());
    server.abort();
}
