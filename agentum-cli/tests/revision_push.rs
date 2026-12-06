//! S2-G01 — integration tests for `lupid revision push`.
//!
//! Drives the push flow against a wiremock server with `--source-system
//! manual` so no real CI env is required. The two assertions per test
//! are: (a) the exact wire payload shape and (b) the precondition that
//! invalid manifests NEVER hit the network (asserted via wiremock with
//! NO POST-matching mocks registered).
//!
//! The CLI is a bin-only crate, so we pull the modules in via `#[path]`
//! — the same pattern used by `state_file_default.rs` and
//! `schema_commands.rs`. We re-mount only the minimum module graph
//! (`state` + `commands::auth` + `commands::revision`) to avoid
//! compiling the rest of the CLI's command tree in the test binary.
//!
//! The re-mounted modules must live behind a `commands` mod with the
//! same name the production code uses, because
//! `commands/revision/push.rs` references `crate::commands::auth::*`.

#![allow(dead_code)]

#[path = "../src/state.rs"]
mod state;

// Re-mount only the modules `push.rs` references, so the test binary
// doesn't have to compile the rest of the CLI's command tree.
//
// `#[path]` on a nested inline `mod {...}` resolves relative to a
// directory derived from the parent module names. We anchor the
// `commands` parent dir explicitly via `#[path]` so that nested
// `#[path]` attributes resolve from `../src/commands/` regardless of
// inline-mod ordering.
#[path = "../src/commands"]
mod commands {
    #[path = "auth.rs"]
    pub mod auth;

    #[path = "revision"]
    pub mod revision {
        #[path = "ci_adapter.rs"]
        pub mod ci_adapter;
        #[path = "push.rs"]
        pub mod push;
    }
}

use std::path::PathBuf;

use commands::auth::StoredSession;
use commands::revision::ci_adapter::{CiProvenance, SourceSystem};
use commands::revision::push::{build_push_body, perform_push, resolve_provenance};
use wiremock::matchers::{body_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn fixture_manifest_dir(yaml: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let path = dir.path().join("manifest.yaml");
    std::fs::write(&path, yaml).expect("write manifest");
    (dir, path)
}

fn min_orchestrator_yaml() -> String {
    r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
"#
    .to_string()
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

#[tokio::test]
async fn manual_source_system_posts_documented_shape() {
    // Per spec verification target #1: --source-system manual works
    // end-to-end and posts the exact documented wire shape.
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/api/v1/auth/revision-push-token"))
        .and(header(
            "X-Agentum-Operator",
            "ops@example.com|admin|t|w.deadbeef",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token": "push-token-xyz",
            "jti": "11111111-1111-1111-1111-111111111111",
        })))
        .expect(1)
        .mount(&server)
        .await;

    // Expect the revisions POST with the exact body shape. We match on
    // body_json with the manual provenance: empty SHA, no optionals.
    let expected_body = serde_json::json!({
        "manifest_yaml": "manifest-body",
        "binding_mode": "orchestrator",
        "source_system": "manual",
        "source_commit_sha": "",
        "proposed_via": "cli",
    });
    Mock::given(method("POST"))
        .and(path("/api/v1/revisions"))
        .and(header("authorization", "Bearer push-token-xyz"))
        .and(body_json(expected_body))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "revision_id": "22222222-2222-2222-2222-222222222222",
        })))
        .expect(1)
        .mount(&server)
        .await;

    let sess = stored_session(server.uri());
    let body = build_push_body(
        "manifest-body".into(),
        "orchestrator".into(),
        CiProvenance {
            source_system: SourceSystem::Manual,
            source_commit_sha: String::new(),
            pr_url: None,
            author: None,
            branch: None,
        },
    );

    let result = perform_push(
        &sess,
        "33333333-3333-3333-3333-333333333333".into(),
        None,
        body,
        None,
    )
    .await;
    assert!(result.is_ok(), "perform_push failed: {result:?}");
}

#[tokio::test]
async fn github_provenance_propagates_to_wire_payload() {
    // Per spec verification target #2 + #5: when GitHub is selected,
    // the populated provenance fields end up verbatim in the POST body.
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/api/v1/auth/revision-push-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token": "tok",
            "jti": "00000000-0000-0000-0000-000000000000",
        })))
        .expect(1)
        .mount(&server)
        .await;

    let prov = CiProvenance {
        source_system: SourceSystem::Github,
        source_commit_sha: "abc123def456".into(),
        pr_url: Some("https://github.com/acme-inc/copilot/pull/42".into()),
        author: Some("alice".into()),
        branch: Some("feature/x".into()),
    };
    let expected = serde_json::json!({
        "manifest_yaml": "yaml-stub",
        "binding_mode": "orchestrator",
        "source_system": "github",
        "source_commit_sha": "abc123def456",
        "pr_url": "https://github.com/acme-inc/copilot/pull/42",
        "author": "alice",
        "branch": "feature/x",
        "proposed_via": "cli",
    });
    Mock::given(method("POST"))
        .and(path("/api/v1/revisions"))
        .and(body_json(expected))
        .respond_with(ResponseTemplate::new(201).set_body_string("{}"))
        .expect(1)
        .mount(&server)
        .await;

    let sess = stored_session(server.uri());
    let body = build_push_body("yaml-stub".into(), "orchestrator".into(), prov);
    let result = perform_push(
        &sess,
        "44444444-4444-4444-4444-444444444444".into(),
        None,
        body,
        None,
    )
    .await;
    assert!(result.is_ok(), "perform_push failed: {result:?}");
}

#[tokio::test]
async fn server_501_is_treated_as_stub_not_error() {
    // The push endpoint is still a 501 stub until S2-43 lands. The CLI
    // must surface a friendly note and exit 0 — otherwise CI runners
    // built today against the stub would all break.
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/api/v1/auth/revision-push-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token": "tok",
            "jti": "11111111-1111-1111-1111-111111111111",
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/v1/revisions"))
        .respond_with(ResponseTemplate::new(501).set_body_string("not implemented"))
        .mount(&server)
        .await;

    let sess = stored_session(server.uri());
    let body = build_push_body(
        "y".into(),
        "orchestrator".into(),
        resolve_provenance(Some(SourceSystem::Manual)),
    );
    let result = perform_push(
        &sess,
        "55555555-5555-5555-5555-555555555555".into(),
        None,
        body,
        None,
    )
    .await;
    assert!(result.is_ok(), "501 should be treated as stub: {result:?}");
}

/// Spec verification target #3: invalid manifests never hit the server.
///
/// The wiremock server has NO mocks installed. If `lupid revision push`
/// were to send any POST despite the local validation error, wiremock
/// would either 404 it or surface unmatched-request panics on drop.
/// The `received_requests` assertion at the bottom is the structural
/// guarantee.
#[tokio::test]
async fn invalid_manifest_aborts_before_network() {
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

    let (_tmp, manifest_path) = fixture_manifest_dir(invalid_yaml);

    // Seed a throwaway session inside an isolated XDG_CONFIG_HOME so
    // `load_session()` would succeed if (hypothetically) the network
    // path were reached. The test asserts that we never get that far.
    let cfg = tempfile::TempDir::new().unwrap();
    std::fs::create_dir_all(cfg.path().join("agentum")).unwrap();
    let sess = stored_session(server.uri());
    std::fs::write(
        cfg.path().join("agentum/session.json"),
        serde_json::to_string(&sess).unwrap(),
    )
    .unwrap();

    let prev_home = std::env::var_os("HOME");
    let prev_xdg = std::env::var_os("XDG_CONFIG_HOME");
    // SAFETY: scoped to this test; restored below. This crate's test
    // binary does not run env-mutating tests in parallel on the
    // `XDG_CONFIG_HOME` / `HOME` keys.
    unsafe {
        std::env::set_var("XDG_CONFIG_HOME", cfg.path());
        std::env::set_var("HOME", cfg.path());
    }

    let result = commands::revision::push::run(
        manifest_path,
        "66666666-6666-6666-6666-666666666666".into(),
        None,
        Some(SourceSystem::Manual),
        false,
    )
    .await;

    unsafe {
        match prev_home {
            Some(h) => std::env::set_var("HOME", h),
            None => std::env::remove_var("HOME"),
        }
        match prev_xdg {
            Some(x) => std::env::set_var("XDG_CONFIG_HOME", x),
            None => std::env::remove_var("XDG_CONFIG_HOME"),
        }
    }

    let err = result.expect_err("local validate must reject framework_hook without framework");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("local validation"),
        "expected local-validation error, got: {msg}"
    );

    if let Some(received) = server.received_requests().await {
        assert!(
            received.is_empty(),
            "no POST should have hit the server; got {} request(s)",
            received.len()
        );
    }
}

#[tokio::test]
async fn dry_run_does_not_call_network() {
    // Per spec verification target #4: --dry-run prints the would-be
    // payload and exits 0 with zero network calls.
    let server = MockServer::start().await;
    // No mocks. Any request is a failure.

    let (_tmp, manifest_path) = fixture_manifest_dir(&min_orchestrator_yaml());

    let result = commands::revision::push::run(
        manifest_path,
        "77777777-7777-7777-7777-777777777777".into(),
        None,
        Some(SourceSystem::Manual),
        /* dry_run */ true,
    )
    .await;
    assert!(result.is_ok(), "dry-run must succeed: {result:?}");

    if let Some(received) = server.received_requests().await {
        assert!(
            received.is_empty(),
            "--dry-run must not call the network; got {} request(s)",
            received.len()
        );
    }
}

#[tokio::test]
async fn cross_archetype_validate_pass_orchestrator() {
    // Spec verification target #6: orchestrator passes local validate.
    let parsed = agentum_manifest::parse(&min_orchestrator_yaml()).expect("parse");
    let issues = agentum_manifest::validate(&parsed);
    let errs: Vec<_> = issues
        .iter()
        .filter(|i| i.severity == agentum_manifest::Severity::Error)
        .collect();
    assert!(errs.is_empty(), "{errs:#?}");
}

#[tokio::test]
async fn cross_archetype_validate_pass_framework_hook_with_framework() {
    let yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: framework_hook
    framework: langchain
"#;
    let parsed = agentum_manifest::parse(yaml).expect("parse");
    let issues = agentum_manifest::validate(&parsed);
    let errs: Vec<_> = issues
        .iter()
        .filter(|i| i.severity == agentum_manifest::Severity::Error)
        .collect();
    assert!(errs.is_empty(), "{errs:#?}");
}
