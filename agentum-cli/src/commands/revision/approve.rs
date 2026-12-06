//! `lupid revision approve` (record a signed approval).
//!
//! Drives `POST /api/v1/revisions/:id/approve` against an existing
//! revision in state `awaiting_approval`. The CLI:
//!
//!   1. Loads the operator session (see [`crate::commands::auth`]).
//!   2. GETs the revision to (a) verify it is in the expected state and
//!      (b) lift the server-canonical `manifest_hash_hex` value.
//!   3. POSTs `{attestation_class, canonical_bytes_hex}` to the approve
//!      endpoint, where `canonical_bytes_hex` is the manifest hash hex
//!      returned by step 2 (the handler decodes the hex back to bytes and
//!      the `record_approval_decision` DAO signs over those exact bytes).
//!   4. Maps the typed error envelopes (`segregation_of_duties_violation`,
//!      `no_active_approval_key`, 409 duplicate) onto operator-friendly
//!      messages.
//!
//! ## Output
//!
//! - **Text (default):** `Revision approved (decision_id=<uuid>)` on the
//!   happy path; the structured-error message on the unhappy path.
//! - **JSON (`--format json`):** the raw `ApprovalDecisionWire` shape
//!   (decision_id / revision_id / attestation_class / key_id /
//!   signed_at) for CI pipelines.
//!
//! ## Out of scope
//!
//! - WebAuthn-class attestation (`client_attested` would still send the
//!   manifest_hash_hex; if the server requires a WebAuthn signature
//!   payload it will reject).
//! - Multi-approver UX (showing who else has approved). Lives behind
//!   `lupid revision status` in a future ticket.
//! - The `--reject` subcommand (server endpoint is still 501).

use anyhow::{anyhow, Context, Result};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use crate::commands::auth::{load_session, StoredSession};

/// Wire-mirror of `RevisionWire` from the API (subset we depend on).
///
/// `state` is the on-the-wire string ("draft" / "validating" /
/// "simulating" / "awaiting_approval" / "approved" / "applied" /
/// "live" / "superseded" / "rolled_back"); `manifest_hash_hex` is the
/// canonical-manifest SHA-256 the server computed at push time.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ServerRevisionView {
    pub(crate) state: String,
    pub(crate) manifest_hash_hex: String,
}

/// Wire-mirror of `ApprovalDecisionWire` from the API.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct ApprovalDecisionResponse {
    pub(crate) decision_id: String,
    pub(crate) revision_id: String,
    pub(crate) attestation_class: String,
    pub(crate) key_id: String,
    pub(crate) signed_at: String,
}

/// CLI flag for `--attestation-class`. Matches the server-side CHECK
/// constraint; default is `server_attested` because the CLI
/// session is the server-attested path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AttestationClassFlag {
    ServerAttested,
    ClientAttested,
    BreakGlass,
}

impl AttestationClassFlag {
    pub(crate) fn as_wire(self) -> &'static str {
        match self {
            AttestationClassFlag::ServerAttested => "server_attested",
            AttestationClassFlag::ClientAttested => "client_attested",
            AttestationClassFlag::BreakGlass => "break_glass",
        }
    }
}

/// Output format for `--format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ApproveFormat {
    Text,
    Json,
}

/// Parsed CLI arguments for `lupid revision approve`.
///
/// Threaded through [`perform_approve`] so the integration test can
/// drive the wire path against a wiremock server without touching the
/// disk-backed session reader (which would race other tests in the
/// same binary).
#[derive(Debug, Clone)]
pub struct ApproveArgs {
    pub revision_id: String,
    pub attestation_class: AttestationClassFlag,
    pub format: ApproveFormat,
}

/// Entry point invoked by the CLI dispatcher.
pub async fn run(
    revision_id: String,
    attestation_class: AttestationClassFlag,
    format: ApproveFormat,
) -> Result<()> {
    let sess = load_session().context("load session")?;
    let args = ApproveArgs {
        revision_id,
        attestation_class,
        format,
    };
    perform_approve(&sess, &args).await
}

/// Wire-driving entry point. Takes the session by reference so the
/// integration test can pass a fixture session pointed at a wiremock
/// server.
pub async fn perform_approve(sess: &StoredSession, args: &ApproveArgs) -> Result<()> {
    let client = reqwest::Client::new();
    let base = sess.api_url.trim_end_matches('/');

    // ── 1. Fetch the revision to lift the canonical manifest hash.
    let view = fetch_revision(&client, sess, base, &args.revision_id).await?;

    if view.state != "awaiting_approval" {
        return Err(anyhow!(
            "revision {} is in state {:?}; approve requires state \
             'awaiting_approval'",
            args.revision_id,
            view.state
        ));
    }
    if view.manifest_hash_hex.is_empty() {
        return Err(anyhow!(
            "revision {} returned an empty manifest_hash_hex — refusing \
             to sign an empty byte string",
            args.revision_id
        ));
    }

    // ── 2. POST /api/v1/revisions/:id/approve.
    let url = format!("{base}/api/v1/revisions/{}/approve", args.revision_id);
    let body = serde_json::json!({
        "attestation_class": args.attestation_class.as_wire(),
        "canonical_bytes_hex": view.manifest_hash_hex,
    });
    let resp = client
        .post(&url)
        .header("X-Agentum-Operator", &sess.operator_header)
        .header("X-Tenant-ID", &sess.tenant_id)
        .json(&body)
        .send()
        .await
        .context("POST /api/v1/revisions/:id/approve")?;

    let status = resp.status();
    let raw = resp.text().await.unwrap_or_default();
    map_approve_response(status, &raw, &args.revision_id, args.format)
}

/// GET /api/v1/revisions/:id and parse the subset of the body the
/// approve flow depends on (state + manifest_hash_hex).
async fn fetch_revision(
    client: &reqwest::Client,
    sess: &StoredSession,
    base: &str,
    revision_id: &str,
) -> Result<ServerRevisionView> {
    let url = format!("{base}/api/v1/revisions/{revision_id}");
    let resp = client
        .get(&url)
        .header("X-Agentum-Operator", &sess.operator_header)
        .header("X-Tenant-ID", &sess.tenant_id)
        .send()
        .await
        .context("GET /api/v1/revisions/:id")?;
    let status = resp.status();
    let raw = resp.text().await.unwrap_or_default();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Err(anyhow!("revision {revision_id} not found"));
    }
    if !status.is_success() {
        return Err(anyhow!(
            "fetch revision {revision_id} failed: {status} — {raw}"
        ));
    }
    let view: ServerRevisionView =
        serde_json::from_str(&raw).context("parse /api/v1/revisions/:id response")?;
    Ok(view)
}

/// Map the approve response onto either a success print or an error.
///
/// Extracted so the unit tests can drive every branch without going
/// through wiremock.
pub(crate) fn map_approve_response(
    status: reqwest::StatusCode,
    raw: &str,
    revision_id: &str,
    format: ApproveFormat,
) -> Result<()> {
    if status.is_success() {
        let decision: ApprovalDecisionResponse =
            serde_json::from_str(raw).context("parse ApprovalDecisionWire response")?;
        render_success(&decision, format)?;
        return Ok(());
    }

    let err_msg = parse_error_message(raw);

    // 422 surfaces the typed approval errors via the `Config` -> 422
    // mapping in `crates/agentum-api/src/error.rs`. We pattern-match on
    // the well-known prefixes documented by `approval_error_to_response`.
    if status == reqwest::StatusCode::UNPROCESSABLE_ENTITY {
        if err_msg.starts_with("segregation_of_duties_violation") {
            return Err(anyhow!(
                "approve refused — segregation_of_duties_violation: {err_msg}\n\
                 the same actor cannot both submit and approve a revision"
            ));
        }
        if err_msg.starts_with("no_active_approval_key") {
            return Err(anyhow!(
                "approve refused — {err_msg}\n\
                 hint: mint one via `lupid admin approval-keys mint --tenant <id>`"
            ));
        }
    }

    if status == reqwest::StatusCode::CONFLICT {
        return Err(anyhow!(
            "approve refused — already approved by this actor with this \
             attestation class on revision {revision_id} ({err_msg})"
        ));
    }

    Err(anyhow!(
        "approve revision {revision_id} failed: {status} — {err_msg}"
    ))
}

fn render_success(decision: &ApprovalDecisionResponse, format: ApproveFormat) -> Result<()> {
    match format {
        ApproveFormat::Json => {
            let pretty = serde_json::to_string_pretty(decision)
                .context("serialise ApprovalDecisionResponse")?;
            println!("{pretty}");
        }
        ApproveFormat::Text => {
            println!(
                "Revision approved (decision_id={}, attestation_class={}, key_id={}, signed_at={})",
                decision.decision_id,
                decision.attestation_class,
                decision.key_id,
                decision.signed_at
            );
        }
    }
    Ok(())
}

/// Pull the `error` field out of the API's standard
/// `{"error": "..."}` envelope. Falls back to the raw body when the
/// shape isn't parseable so we still surface something useful.
fn parse_error_message(raw: &str) -> String {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) {
        if let Some(s) = v.get("error").and_then(|x| x.as_str()) {
            return s.to_string();
        }
    }
    raw.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attestation_class_wire_strings_match_migration_141() {
        assert_eq!(
            AttestationClassFlag::ServerAttested.as_wire(),
            "server_attested"
        );
        assert_eq!(
            AttestationClassFlag::ClientAttested.as_wire(),
            "client_attested"
        );
        assert_eq!(AttestationClassFlag::BreakGlass.as_wire(), "break_glass");
    }

    fn ok_body() -> String {
        serde_json::json!({
            "decision_id": "11111111-1111-1111-1111-111111111111",
            "revision_id": "22222222-2222-2222-2222-222222222222",
            "attestation_class": "server_attested",
            "key_id": "33333333-3333-3333-3333-333333333333",
            "signed_at": "2026-05-30T10:00:00Z"
        })
        .to_string()
    }

    #[test]
    fn happy_path_returns_ok() {
        let result = map_approve_response(
            reqwest::StatusCode::OK,
            &ok_body(),
            "22222222-2222-2222-2222-222222222222",
            ApproveFormat::Text,
        );
        assert!(result.is_ok(), "expected ok, got {result:?}");
    }

    #[test]
    fn happy_path_json_format_parses() {
        let result = map_approve_response(
            reqwest::StatusCode::OK,
            &ok_body(),
            "22222222-2222-2222-2222-222222222222",
            ApproveFormat::Json,
        );
        assert!(result.is_ok());
    }

    #[test]
    fn sod_violation_surfaces_clear_message() {
        let body = serde_json::json!({
            "error": "segregation_of_duties_violation: submitter=abc approver=abc"
        })
        .to_string();
        let err = map_approve_response(
            reqwest::StatusCode::UNPROCESSABLE_ENTITY,
            &body,
            "rev-id",
            ApproveFormat::Text,
        )
        .expect_err("422 SOD must surface as Err");
        let msg = format!("{err:#}");
        assert!(msg.contains("segregation_of_duties_violation"), "msg={msg}");
        assert!(
            msg.contains("same actor"),
            "expected SOD remediation hint, got {msg}"
        );
    }

    #[test]
    fn no_active_key_suggests_admin_command() {
        let body = serde_json::json!({
            "error": "no_active_approval_key: tenant 00000000-0000-0000-0000-000000000001; provision via S2-A05"
        })
        .to_string();
        let err = map_approve_response(
            reqwest::StatusCode::UNPROCESSABLE_ENTITY,
            &body,
            "rev-id",
            ApproveFormat::Text,
        )
        .expect_err("422 no-key must surface as Err");
        let msg = format!("{err:#}");
        assert!(msg.contains("no_active_approval_key"), "msg={msg}");
        assert!(
            msg.contains("lupid admin approval-keys mint"),
            "expected admin hint, got {msg}"
        );
    }

    #[test]
    fn duplicate_decision_409_surfaces_already_approved() {
        let body = serde_json::json!({
            "error": "duplicate_decision: approver X already recorded a server_attested decision"
        })
        .to_string();
        let err = map_approve_response(
            reqwest::StatusCode::CONFLICT,
            &body,
            "rev-id",
            ApproveFormat::Text,
        )
        .expect_err("409 must surface as Err");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("already approved"),
            "expected duplicate message, got {msg}"
        );
    }

    #[test]
    fn other_error_surfaces_status_and_body() {
        let err = map_approve_response(
            reqwest::StatusCode::INTERNAL_SERVER_ERROR,
            "boom",
            "rev-id",
            ApproveFormat::Text,
        )
        .expect_err("500 surfaces as Err");
        let msg = format!("{err:#}");
        assert!(msg.contains("500"), "msg should include status: {msg}");
        assert!(msg.contains("boom"), "msg should include body: {msg}");
    }

    #[test]
    fn parse_error_message_handles_non_envelope() {
        // When the body isn't JSON the helper returns it verbatim.
        assert_eq!(parse_error_message("plain text"), "plain text");
    }

    #[test]
    fn parse_error_message_pulls_error_field() {
        let raw = serde_json::json!({"error": "hello"}).to_string();
        assert_eq!(parse_error_message(&raw), "hello");
    }
}
