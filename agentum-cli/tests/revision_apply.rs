//! S2-G04 — integration tests for `lupid revision apply`.

#![allow(dead_code)]

#[path = "../src/state.rs"]
mod state;

#[path = "../src/commands"]
mod commands {
    #[path = "auth.rs"]
    pub mod auth;

    #[path = "revision"]
    pub mod revision {
        #[path = "apply.rs"]
        pub mod apply;
    }
}

use commands::auth::StoredSession;
use commands::revision::apply::{perform_apply, ApplyArgs, ApplyFormat};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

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
async fn apply_happy_path_returns_ok_with_cedar_hash() {
    let server = MockServer::start().await;
    let revision_id = "22222222-2222-2222-2222-222222222222";

    Mock::given(method("POST"))
        .and(path(format!("/api/v1/revisions/{revision_id}/apply")))
        .and(header(
            "X-Agentum-Operator",
            "ops@example.com|admin|t|w.deadbeef",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "revision_id": revision_id,
            "cedar_hash": "feedface",
            "applied_at": "2026-05-30T10:00:00Z",
            "quorum_status": "acked_within_timeout"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let sess = stored_session(server.uri());
    let args = ApplyArgs {
        revision_id: revision_id.to_string(),
        format: ApplyFormat::Text,
    };

    let result = perform_apply(&sess, &args).await;
    assert!(result.is_ok(), "apply happy path failed: {result:?}");
}

#[tokio::test]
async fn apply_timeout_partial_is_still_ok_for_cli_exit() {
    let server = MockServer::start().await;
    let revision_id = "22222222-2222-2222-2222-222222222222";

    Mock::given(method("POST"))
        .and(path(format!("/api/v1/revisions/{revision_id}/apply")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "revision_id": revision_id,
            "cedar_hash": "feedface",
            "applied_at": "2026-05-30T10:00:00Z",
            "quorum_status": "timeout_partial"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let sess = stored_session(server.uri());
    let args = ApplyArgs {
        revision_id: revision_id.to_string(),
        format: ApplyFormat::Text,
    };

    // timeout_partial must NOT fail the CLI — the revision is live, it
    // just didn't get quorum-acked. The warning is rendered to stderr.
    let result = perform_apply(&sess, &args).await;
    assert!(
        result.is_ok(),
        "timeout_partial should remain Ok: {result:?}"
    );
}

#[tokio::test]
async fn apply_wrong_state_surfaces_actual_state() {
    let server = MockServer::start().await;
    let revision_id = "22222222-2222-2222-2222-222222222222";

    Mock::given(method("POST"))
        .and(path(format!("/api/v1/revisions/{revision_id}/apply")))
        .respond_with(ResponseTemplate::new(422).set_body_json(serde_json::json!({
            "error": "wrong_state",
            "expected": "approved",
            "actual": "awaiting_approval"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let sess = stored_session(server.uri());
    let args = ApplyArgs {
        revision_id: revision_id.to_string(),
        format: ApplyFormat::Text,
    };

    let err = perform_apply(&sess, &args)
        .await
        .expect_err("422 wrong_state must surface as Err");
    let msg = format!("{err:#}");
    assert!(msg.contains("awaiting_approval"), "msg={msg}");
}

#[tokio::test]
async fn apply_quorum_no_longer_met_412_surfaces_missing_roles() {
    let server = MockServer::start().await;
    let revision_id = "22222222-2222-2222-2222-222222222222";

    Mock::given(method("POST"))
        .and(path(format!("/api/v1/revisions/{revision_id}/apply")))
        .respond_with(ResponseTemplate::new(412).set_body_json(serde_json::json!({
            "error": "quorum_no_longer_met",
            "revision_id": revision_id,
            "missing_roles": ["security_lead"],
            "decisions_counted": 1
        })))
        .expect(1)
        .mount(&server)
        .await;

    let sess = stored_session(server.uri());
    let args = ApplyArgs {
        revision_id: revision_id.to_string(),
        format: ApplyFormat::Text,
    };

    let err = perform_apply(&sess, &args)
        .await
        .expect_err("412 must surface as Err");
    let msg = format!("{err:#}");
    assert!(msg.contains("quorum_no_longer_met"), "msg={msg}");
    assert!(msg.contains("security_lead"), "msg={msg}");
}

#[tokio::test]
async fn apply_lock_timeout_503_suggests_retry() {
    let server = MockServer::start().await;
    let revision_id = "22222222-2222-2222-2222-222222222222";

    Mock::given(method("POST"))
        .and(path(format!("/api/v1/revisions/{revision_id}/apply")))
        .respond_with(ResponseTemplate::new(503).set_body_json(serde_json::json!({
            "error": "lock_timeout",
            "details": "pool timed out"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let sess = stored_session(server.uri());
    let args = ApplyArgs {
        revision_id: revision_id.to_string(),
        format: ApplyFormat::Text,
    };

    let err = perform_apply(&sess, &args)
        .await
        .expect_err("503 must surface as Err");
    let msg = format!("{err:#}");
    assert!(msg.contains("contended"), "msg={msg}");
    assert!(msg.contains("retry"), "msg={msg}");
}
