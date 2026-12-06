//! Integration tests for `agentum schema {validate, push, pull, history}`
//! (S1-11). Drives the command functions directly with a `wiremock`-
//! backed `ApiClient`, since spawning the CLI binary would require a
//! full build + serial port allocation.
//!
//! These tests cover the wire-format contracts in the S1-11 spec:
//!   - push body shape (`{definition, manifest_revision_id}`)
//!   - push --dry-run targets the `/schema/validate` endpoint with
//!     `{definition, policy_text: null}`
//!   - pull default has NO query string (server defaults `live=true`)
//!   - pull --version N sends `?version=N`
//!   - history --limit N sends `?limit=N`
//!   - --tenant overrides AGENTUM_TENANT_ID
//!   - missing tenant → error

use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::Mutex;
use wiremock::matchers::{body_json, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

// Re-use the CLI crate's public modules through the `agentum-cli` lib
// target. Since the crate is bin-only today, we instead pull the source
// files in via `#[path]` includes. `dead_code` is silenced because each
// included module exposes more surface than this test needs.
#[allow(dead_code)]
#[path = "../src/api_client.rs"]
mod api_client;
#[allow(dead_code)]
#[path = "../src/output.rs"]
mod output;
// PRE-S2-08a: schema.rs references `crate::state::load_from_cwd()` as
// the third agent-id resolution tier. Pull state.rs in alongside so
// the bin-only crate's source files compile in this test target.
#[allow(dead_code)]
#[path = "../src/commands/schema.rs"]
mod schema;
#[allow(dead_code)]
#[path = "../src/state.rs"]
mod state;

use api_client::ApiClient;
use output::OutputFormat;
use schema::{HistoryArgs, PullArgs, PushArgs, SchemaCmd, ValidateArgs};

// Tests that touch AGENTUM_TENANT_ID must serialise so they don't race
// when cargo schedules them on multiple threads. Using `tokio::sync::Mutex`
// keeps the guard `Send` across `.await`.
static ENV_LOCK: Mutex<()> = Mutex::const_new(());

const TID: &str = "11111111-2222-3333-4444-555555555555";
/// PRE-S2-08 — the URL surface is per-agent. Tests use the same UUID
/// shape since the wiremock matcher is string-based and doesn't
/// resolve agent→tenant.
const AID: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

fn valid_yaml() -> String {
    // Minimal schema that passes all 10 validation rules in S1-04.
    r#"version: 1
scoping_dimension: account_id
dimensions:
  - name: account_id
    source:
      kind: request_header
      header: x-account-id
      when_missing: reject
    scoping: true
    required: true
    cedar: { attribute: account, type: String }
    clickhouse: { column: dim_account_id, codec: 'LowCardinality(String)' }
"#
    .to_string()
}

fn invalid_yaml() -> String {
    // Rule 1: at most one scoping dimension; this file declares zero
    // scoping dims but references one in `scoping_dimension`, which the
    // validator rejects.
    r#"version: 1
scoping_dimension: account_id
dimensions:
  - name: account_id
    source: { kind: context, path: account_id }
    scoping: false
"#
    .to_string()
}

fn write_tmp(contents: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let p = dir.path().join("schema.yaml");
    std::fs::write(&p, contents).expect("write fixture");
    (dir, p)
}

fn build_client(server: &MockServer) -> Arc<ApiClient> {
    Arc::new(ApiClient::new(&server.uri(), Some("test-token"), None))
}

#[tokio::test]
async fn push_happy_path_posts_correct_body() {
    let server = MockServer::start().await;
    let (_keep, file) = write_tmp(&valid_yaml());

    // The server expects `{definition, manifest_revision_id, allow_data_loss}`
    // (S1-11a added the third field) — `definition` is the YAML transcoded
    // to JSON.
    let expected_definition: serde_json::Value = serde_yaml::from_str(&valid_yaml()).unwrap();
    let expected_body = serde_json::json!({
        "definition": expected_definition,
        "manifest_revision_id": serde_json::Value::Null,
        "allow_data_loss": false,
    });

    Mock::given(method("POST"))
        .and(path(format!("/api/v1/agents/{AID}/schema")))
        .and(body_json(&expected_body))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "version": 1,
            "applied_at": "2026-05-17T00:00:00Z",
            "added_columns": ["dim_account_id"],
            "previous_version": null,
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = build_client(&server);
    schema::run(
        SchemaCmd::Push(PushArgs {
            file,
            dry_run: false,
            agent: Some(AID.into()),
            allow_data_loss: false,
        }),
        client,
        OutputFormat::Json,
        true,
    )
    .await
    .expect("push should succeed");
}

#[tokio::test]
async fn push_dry_run_hits_validate_endpoint() {
    let server = MockServer::start().await;
    let (_keep, file) = write_tmp(&valid_yaml());

    let expected_definition: serde_json::Value = serde_yaml::from_str(&valid_yaml()).unwrap();
    let expected_body = serde_json::json!({
        "definition": expected_definition,
        "policy_text": serde_json::Value::Null,
    });

    // The /schema endpoint must NOT be hit on --dry-run.
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/agents/{AID}/schema")))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(format!("/api/v1/agents/{AID}/schema/validate")))
        .and(body_json(&expected_body))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "valid": true,
            "schema_errors": [],
            "policy_diagnostics": [],
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = build_client(&server);
    schema::run(
        SchemaCmd::Push(PushArgs {
            file,
            dry_run: true,
            agent: Some(AID.into()),
            allow_data_loss: false,
        }),
        client,
        OutputFormat::Json,
        true,
    )
    .await
    .expect("dry-run validate should succeed");
}

#[tokio::test]
async fn pull_default_sends_no_query_string() {
    let server = MockServer::start().await;

    // Default pull: NO ?version, NO ?live=... — the server's default is
    // `live=true` and `?live=false` would 422.
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/agents/{AID}/schema")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "tenant_id": TID,
            "version": 1,
            "definition": {
                "version": 1,
                "scoping_dimension": "account_id",
                "dimensions": [],
            },
            "scoping_dimension": "account_id",
            "manifest_revision_id": null,
            "created_at": "2026-05-17T00:00:00Z",
            "applied_at": "2026-05-17T00:00:00Z",
            "retired_at": null,
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = build_client(&server);
    schema::run(
        SchemaCmd::Pull(PullArgs {
            version: None,
            output_file: None,
            agent: Some(AID.into()),
        }),
        client,
        OutputFormat::Json,
        true,
    )
    .await
    .expect("pull should succeed");
}

#[tokio::test]
async fn pull_with_version_sends_version_query() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path(format!("/api/v1/agents/{AID}/schema")))
        .and(query_param("version", "3"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "tenant_id": TID,
            "version": 3,
            "definition": { "version": 3, "dimensions": [] },
            "scoping_dimension": null,
            "manifest_revision_id": null,
            "created_at": "2026-05-17T00:00:00Z",
            "applied_at": "2026-05-17T00:00:00Z",
            "retired_at": null,
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = build_client(&server);
    schema::run(
        SchemaCmd::Pull(PullArgs {
            version: Some(3),
            output_file: None,
            agent: Some(AID.into()),
        }),
        client,
        OutputFormat::Json,
        true,
    )
    .await
    .expect("pull --version should succeed");
}

#[tokio::test]
async fn pull_writes_yaml_to_output_file() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("pulled.yaml");

    Mock::given(method("GET"))
        .and(path(format!("/api/v1/agents/{AID}/schema")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "tenant_id": TID,
            "version": 1,
            "definition": {
                "version": 1,
                "scoping_dimension": "account_id",
                "dimensions": [],
            },
            "scoping_dimension": "account_id",
            "manifest_revision_id": null,
            "created_at": "2026-05-17T00:00:00Z",
            "applied_at": null,
            "retired_at": null,
        })))
        .mount(&server)
        .await;

    let client = build_client(&server);
    schema::run(
        SchemaCmd::Pull(PullArgs {
            version: None,
            output_file: Some(out.clone()),
            agent: Some(AID.into()),
        }),
        client,
        OutputFormat::Table, // YAML path
        true,
    )
    .await
    .expect("pull -o should succeed");

    let body = std::fs::read_to_string(&out).expect("output file should exist");
    assert!(body.contains("scoping_dimension"), "yaml body: {body}");
    assert!(body.contains("account_id"), "yaml body: {body}");
}

#[tokio::test]
async fn pull_defaults_to_yaml_when_output_flag_implicit() {
    // Regression for the policy-reviewer note: the global `--output` flag
    // defaults to `json`, so an operator running bare `agentum schema
    // pull > schema.yaml` would otherwise get JSON. With
    // `output_explicit=false`, pull MUST coerce to Table (YAML body)
    // regardless of the inherited Json default.
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("pulled.yaml");

    Mock::given(method("GET"))
        .and(path(format!("/api/v1/agents/{AID}/schema")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "tenant_id": TID,
            "version": 1,
            "definition": {
                "version": 1,
                "scoping_dimension": "account_id",
                "dimensions": [],
            },
            "scoping_dimension": "account_id",
            "manifest_revision_id": null,
            "created_at": "2026-05-17T00:00:00Z",
            "applied_at": null,
            "retired_at": null,
        })))
        .mount(&server)
        .await;

    let client = build_client(&server);
    // fmt=Json (the global default), but output_explicit=false →
    // pull should still produce YAML.
    schema::run(
        SchemaCmd::Pull(PullArgs {
            version: None,
            output_file: Some(out.clone()),
            agent: Some(AID.into()),
        }),
        client,
        OutputFormat::Json,
        false,
    )
    .await
    .expect("pull should succeed");

    let body = std::fs::read_to_string(&out).expect("output file should exist");
    // YAML output contains the field name unquoted (no JSON braces).
    assert!(
        body.contains("scoping_dimension") && !body.trim_start().starts_with('{'),
        "expected YAML, got: {body}"
    );
}

#[tokio::test]
async fn pull_honors_explicit_output_json() {
    // The inverse: when --output json IS passed explicitly, pull must
    // dump the JSON envelope (with the tenant_id / version / definition
    // wrapper), not bare YAML.
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("pulled.json");

    Mock::given(method("GET"))
        .and(path(format!("/api/v1/agents/{AID}/schema")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "tenant_id": TID,
            "version": 1,
            "definition": {
                "version": 1,
                "scoping_dimension": "account_id",
                "dimensions": [],
            },
            "scoping_dimension": "account_id",
            "manifest_revision_id": null,
            "created_at": "2026-05-17T00:00:00Z",
            "applied_at": null,
            "retired_at": null,
        })))
        .mount(&server)
        .await;

    let client = build_client(&server);
    schema::run(
        SchemaCmd::Pull(PullArgs {
            version: None,
            output_file: Some(out.clone()),
            agent: Some(AID.into()),
        }),
        client,
        OutputFormat::Json,
        true, // explicit
    )
    .await
    .expect("pull should succeed");

    let body = std::fs::read_to_string(&out).expect("output file should exist");
    let parsed: serde_json::Value =
        serde_json::from_str(&body).expect("explicit --output json must yield JSON envelope");
    assert_eq!(parsed["version"], 1);
    assert!(parsed["definition"].is_object());
}

#[tokio::test]
async fn history_sends_limit_query() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path(format!("/api/v1/agents/{AID}/schema/history")))
        .and(query_param("limit", "5"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "entries": [
                {
                    "version": 1,
                    "scoping_dimension": "account_id",
                    "manifest_revision_id": null,
                    "created_at": "2026-05-17T00:00:00Z",
                    "applied_at": "2026-05-17T00:00:00Z",
                    "retired_at": null,
                }
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = build_client(&server);
    schema::run(
        SchemaCmd::History(HistoryArgs {
            limit: 5,
            agent: Some(AID.into()),
        }),
        client,
        OutputFormat::Json,
        true,
    )
    .await
    .expect("history should succeed");
}

#[tokio::test]
async fn validate_succeeds_on_valid_yaml_without_network() {
    // No MockServer — `validate` is local-only. We pass a dummy client
    // pointed at an unreachable URL; if validate touched the network,
    // the test would hang or error.
    let (_keep, file) = write_tmp(&valid_yaml());
    let client = Arc::new(ApiClient::new("http://127.0.0.1:1", None, None));
    schema::run(
        SchemaCmd::Validate(ValidateArgs { file }),
        client,
        OutputFormat::Table,
        true,
    )
    .await
    .expect("validate should succeed on valid YAML");
}

#[tokio::test]
async fn push_local_validation_fails_before_network() {
    let server = MockServer::start().await;
    let (_keep, file) = write_tmp(&invalid_yaml());

    // If we hit the wire, the spec is broken. Mount a Mock that fails the
    // assertion if any /schema POST arrives.
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/agents/{AID}/schema")))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let client = build_client(&server);
    let err = schema::run(
        SchemaCmd::Push(PushArgs {
            file,
            dry_run: false,
            agent: Some(AID.into()),
            allow_data_loss: false,
        }),
        client,
        OutputFormat::Json,
        true,
    )
    .await
    .expect_err("invalid yaml should reject before network");
    assert!(
        err.to_string().contains("local validation failed"),
        "error message should mention local validation: {err}",
    );
}

#[tokio::test]
async fn agent_flag_overrides_env() {
    let _g = ENV_LOCK.lock().await;
    let server = MockServer::start().await;
    let other_aid = "99999999-9999-9999-9999-999999999999";
    std::env::set_var("AGENTUM_AGENT_ID", other_aid);

    // The flag MUST win — the request must go to AID, NOT the env value.
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/agents/{AID}/schema/history")))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "entries": [] })),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/agents/{other_aid}/schema/history")))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let client = build_client(&server);
    let res = schema::run(
        SchemaCmd::History(HistoryArgs {
            limit: 20,
            agent: Some(AID.into()),
        }),
        client,
        OutputFormat::Json,
        true,
    )
    .await;
    std::env::remove_var("AGENTUM_AGENT_ID");
    res.expect("history should succeed with --agent overriding env");
}

#[tokio::test]
async fn agent_unset_errors() {
    let _g = ENV_LOCK.lock().await;
    std::env::remove_var("AGENTUM_AGENT_ID");
    let server = MockServer::start().await;
    let client = build_client(&server);

    let err = schema::run(
        SchemaCmd::History(HistoryArgs {
            limit: 20,
            agent: None,
        }),
        client,
        OutputFormat::Json,
        true,
    )
    .await
    .expect_err("missing agent should error");
    assert!(err.to_string().contains("agent required"), "error: {err}");
}
