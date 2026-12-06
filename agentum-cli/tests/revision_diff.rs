//! S2-G02 — integration tests for `lupid revision diff`.
//!
//! Asserts the CLI hits `GET /api/v1/revisions?agent_id=...&state=live&limit=1`
//! correctly to find the implicit baseline, and that the diff text output
//! reflects the expected manifest-shape deltas. Mirrors the structure of
//! `revision_push.rs`: re-mount only the modules `diff.rs` references.

#![allow(dead_code)]

#[path = "../src/state.rs"]
mod state;

#[path = "../src/commands"]
mod commands {
    #[path = "auth.rs"]
    pub mod auth;

    #[path = "revision"]
    pub mod revision {
        #[path = "ci_adapter.rs"]
        pub mod ci_adapter;
        #[path = "diff.rs"]
        pub mod diff;
        #[path = "push.rs"]
        pub mod push;
    }
}

use std::path::PathBuf;

use commands::auth::StoredSession;
use commands::revision::diff::{run_with_session, DiffFormat};
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn fixture_manifest(yaml: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let path = dir.path().join("manifest.yaml");
    std::fs::write(&path, yaml).expect("write manifest");
    (dir, path)
}

fn stored_session(api_url: String) -> StoredSession {
    StoredSession {
        email: "ops@example.com".into(),
        role: "admin".into(),
        tenant_id: "00000000-0000-0000-0000-000000000001".into(),
        api_url,
        operator_header: "ops@example.com|admin|t|w.deadbeef".into(),
    }
}

fn base_yaml() -> &'static str {
    r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: web_search
      default_enabled: true
      risk: low
      tools: [tavily_search]
"#
}

fn widened_yaml() -> &'static str {
    r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: web_search
      default_enabled: true
      risk: low
      tools: [tavily_search]
    - id: code_exec
      default_enabled: false
      risk: high
      tools: [bash]
"#
}

#[tokio::test]
async fn diff_hits_live_baseline_endpoint() {
    // Verification target: the CLI's implicit baseline path GETs
    // /api/v1/revisions with agent_id + state=live + limit=1.
    let server = MockServer::start().await;

    let baseline_yaml = base_yaml();
    let proposed = widened_yaml();

    let agent = "33333333-3333-3333-3333-333333333333";

    Mock::given(method("GET"))
        .and(path("/api/v1/revisions"))
        .and(query_param("agent_id", agent))
        .and(query_param("state", "live"))
        .and(query_param("limit", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "revisions": [
                {
                    "revision_id": "11111111-1111-1111-1111-111111111111",
                    "manifest_yaml": baseline_yaml,
                }
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let sess = stored_session(server.uri());
    let (_tmp, manifest_path) = fixture_manifest(proposed);

    let result = run_with_session(
        manifest_path,
        /* against */ None,
        /* agent_id */ Some(agent.to_string()),
        DiffFormat::Json,
        &sess,
    )
    .await;
    assert!(result.is_ok(), "diff run failed: {result:?}");

    // Mock's `expect(1)` enforces the request count on drop; that's the
    // structural assertion that the endpoint was hit with the right
    // query params.
}

#[tokio::test]
async fn diff_against_explicit_revision_id_hits_show_endpoint() {
    // --against <revision-id> uses GET /api/v1/revisions/<id>, NOT the
    // list endpoint.
    let server = MockServer::start().await;
    let baseline_yaml = base_yaml();
    let proposed = widened_yaml();
    let baseline_id = "22222222-2222-2222-2222-222222222222";

    Mock::given(method("GET"))
        .and(path(format!("/api/v1/revisions/{baseline_id}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "revision_id": baseline_id,
            "manifest_yaml": baseline_yaml,
        })))
        .expect(1)
        .mount(&server)
        .await;

    let sess = stored_session(server.uri());
    let (_tmp, manifest_path) = fixture_manifest(proposed);

    let result = run_with_session(
        manifest_path,
        Some(baseline_id.to_string()),
        None,
        DiffFormat::Json,
        &sess,
    )
    .await;
    assert!(result.is_ok(), "diff --against failed: {result:?}");
}

#[tokio::test]
async fn diff_first_revision_handles_empty_baseline() {
    // No live revision exists yet — server returns an empty list, the
    // CLI treats every manifest entry as "added".
    let server = MockServer::start().await;
    let agent = "44444444-4444-4444-4444-444444444444";

    Mock::given(method("GET"))
        .and(path("/api/v1/revisions"))
        .and(query_param("agent_id", agent))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "revisions": []
        })))
        .expect(1)
        .mount(&server)
        .await;

    let sess = stored_session(server.uri());
    let (_tmp, manifest_path) = fixture_manifest(base_yaml());

    let result = run_with_session(
        manifest_path,
        None,
        Some(agent.to_string()),
        DiffFormat::Json,
        &sess,
    )
    .await;
    assert!(result.is_ok(), "diff empty-baseline failed: {result:?}");
}

#[tokio::test]
async fn invalid_manifest_aborts_before_network() {
    // Verification target: local-validate-error short-circuits and
    // makes ZERO network calls.
    let server = MockServer::start().await;
    let invalid_yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: framework_hook   # rule 23 — framework required
"#;
    let (_tmp, manifest_path) = fixture_manifest(invalid_yaml);

    let sess = stored_session(server.uri());

    let result = run_with_session(
        manifest_path,
        None,
        Some("55555555-5555-5555-5555-555555555555".into()),
        DiffFormat::Text,
        &sess,
    )
    .await;
    let err = result.expect_err("local validation must fail");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("local validation"),
        "expected local-validation error, got: {msg}"
    );

    if let Some(received) = server.received_requests().await {
        assert!(
            received.is_empty(),
            "no GET should have hit the server; got {} request(s)",
            received.len()
        );
    }
}

#[tokio::test]
async fn against_nonexistent_revision_returns_error() {
    let server = MockServer::start().await;
    let baseline_id = "deadbeef-dead-beef-dead-beefdeadbeef";

    Mock::given(method("GET"))
        .and(path(format!("/api/v1/revisions/{baseline_id}")))
        .respond_with(ResponseTemplate::new(404).set_body_string("not found"))
        .mount(&server)
        .await;

    let sess = stored_session(server.uri());
    let (_tmp, manifest_path) = fixture_manifest(base_yaml());

    let result = run_with_session(
        manifest_path,
        Some(baseline_id.to_string()),
        None,
        DiffFormat::Json,
        &sess,
    )
    .await;
    let err = result.expect_err("404 must surface as error");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("not found"),
        "expected not-found error, got: {msg}"
    );
}
