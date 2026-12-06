//! S2-G03 — integration tests for `lupid revision approve`.
//!
//! Drives the approve flow against a wiremock server. Mirrors the
//! `revision_diff.rs` / `revision_push.rs` module-remount pattern so
//! we don't have to compile the rest of the CLI's command tree.

#![allow(dead_code)]

#[path = "../src/state.rs"]
mod state;

#[path = "../src/commands"]
mod commands {
    #[path = "auth.rs"]
    pub mod auth;

    #[path = "revision"]
    pub mod revision {
        #[path = "approve.rs"]
        pub mod approve;
    }
}

use commands::auth::StoredSession;
use commands::revision::approve::{
    perform_approve, ApproveArgs, ApproveFormat, AttestationClassFlag,
};
use wiremock::matchers::{body_json, header, method, path};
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

fn revision_view(state: &str, manifest_hash_hex: &str) -> serde_json::Value {
    // Mirrors the shape of RevisionWire; only `state` +
    // `manifest_hash_hex` are load-bearing for the approve flow.
    serde_json::json!({
        "revision_id": "22222222-2222-2222-2222-222222222222",
        "parent_revision_id": null,
        "tenant_id": "00000000-0000-0000-0000-000000000001",
        "agent_id": "11111111-1111-1111-1111-111111111111",
        "state": state,
        "manifest_hash_hex": manifest_hash_hex,
        "printer_version": 1,
        "binding_mode": "orchestrator",
        "submitted_by": "33333333-3333-3333-3333-333333333333",
        "submitted_at": "2026-05-30T09:00:00Z",
        "state_changed_at": "2026-05-30T09:30:00Z",
        "is_live": false,
        "governing_revision_id": null,
        "source_system": "manual",
        "source_commit_sha": null,
        "proposed_via": "cli",
    })
}

#[tokio::test]
async fn approve_happy_path_hits_endpoint_with_canonical_bytes() {
    let server = MockServer::start().await;
    let revision_id = "22222222-2222-2222-2222-222222222222";
    let manifest_hash = "abc123def456";

    // GET to lift manifest_hash_hex.
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/revisions/{revision_id}")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(revision_view("awaiting_approval", manifest_hash)),
        )
        .expect(1)
        .mount(&server)
        .await;

    // POST approve must forward the canonical_bytes_hex value verbatim
    // and the configured attestation_class.
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/revisions/{revision_id}/approve")))
        .and(header(
            "X-Agentum-Operator",
            "ops@example.com|admin|t|w.deadbeef",
        ))
        .and(body_json(serde_json::json!({
            "attestation_class": "server_attested",
            "canonical_bytes_hex": manifest_hash,
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "decision_id": "44444444-4444-4444-4444-444444444444",
            "revision_id": revision_id,
            "attestation_class": "server_attested",
            "key_id": "55555555-5555-5555-5555-555555555555",
            "signed_at": "2026-05-30T10:00:00Z"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let sess = stored_session(server.uri());
    let args = ApproveArgs {
        revision_id: revision_id.to_string(),
        attestation_class: AttestationClassFlag::ServerAttested,
        format: ApproveFormat::Text,
    };

    let result = perform_approve(&sess, &args).await;
    assert!(result.is_ok(), "approve happy path failed: {result:?}");
}

#[tokio::test]
async fn approve_refuses_when_revision_not_in_awaiting_approval() {
    // GET returns state=draft -> CLI aborts BEFORE any POST.
    let server = MockServer::start().await;
    let revision_id = "22222222-2222-2222-2222-222222222222";

    Mock::given(method("GET"))
        .and(path(format!("/api/v1/revisions/{revision_id}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(revision_view("draft", "abc")))
        .expect(1)
        .mount(&server)
        .await;

    // Note: no POST mock registered — if approve fires the request, the
    // mock server returns 404 and the test still fails, but the
    // `await server` drop will print no expect-count mismatch because
    // we never `.expect(1)`d a POST. Belt-and-braces.

    let sess = stored_session(server.uri());
    let args = ApproveArgs {
        revision_id: revision_id.to_string(),
        attestation_class: AttestationClassFlag::ServerAttested,
        format: ApproveFormat::Text,
    };

    let result = perform_approve(&sess, &args).await;
    let err = result.expect_err("draft state must abort approve");
    let msg = format!("{err:#}");
    assert!(msg.contains("awaiting_approval"), "msg={msg}");
    assert!(msg.contains("draft"), "msg={msg}");
}

#[tokio::test]
async fn approve_surfaces_sod_violation_from_422() {
    let server = MockServer::start().await;
    let revision_id = "22222222-2222-2222-2222-222222222222";

    Mock::given(method("GET"))
        .and(path(format!("/api/v1/revisions/{revision_id}")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(revision_view("awaiting_approval", "deadbeef")),
        )
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(format!("/api/v1/revisions/{revision_id}/approve")))
        .respond_with(ResponseTemplate::new(422).set_body_json(serde_json::json!({
            "error": "segregation_of_duties_violation: submitter=alice approver=alice"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let sess = stored_session(server.uri());
    let args = ApproveArgs {
        revision_id: revision_id.to_string(),
        attestation_class: AttestationClassFlag::ServerAttested,
        format: ApproveFormat::Text,
    };

    let err = perform_approve(&sess, &args)
        .await
        .expect_err("SOD must surface as Err");
    let msg = format!("{err:#}");
    assert!(msg.contains("segregation_of_duties_violation"), "msg={msg}");
}

#[tokio::test]
async fn approve_no_active_key_suggests_admin_command() {
    let server = MockServer::start().await;
    let revision_id = "22222222-2222-2222-2222-222222222222";

    Mock::given(method("GET"))
        .and(path(format!("/api/v1/revisions/{revision_id}")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(revision_view("awaiting_approval", "deadbeef")),
        )
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(format!("/api/v1/revisions/{revision_id}/approve")))
        .respond_with(
            ResponseTemplate::new(422).set_body_json(serde_json::json!({
                "error": "no_active_approval_key: tenant 00000000-0000-0000-0000-000000000001; provision via S2-A05"
            })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let sess = stored_session(server.uri());
    let args = ApproveArgs {
        revision_id: revision_id.to_string(),
        attestation_class: AttestationClassFlag::ServerAttested,
        format: ApproveFormat::Text,
    };

    let err = perform_approve(&sess, &args)
        .await
        .expect_err("no key must surface as Err");
    let msg = format!("{err:#}");
    assert!(msg.contains("no_active_approval_key"), "msg={msg}");
    assert!(msg.contains("lupid admin approval-keys mint"), "msg={msg}");
}
