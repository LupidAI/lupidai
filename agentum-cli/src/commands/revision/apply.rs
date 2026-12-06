//! S2-G04 — `lupid revision apply` (apply an approved revision).
//!
//! Drives `POST /api/v1/revisions/:id/apply` against an approved
//! revision. The handler (wired in commit `886ca041`) advances the
//! state machine, compiles + persists the Cedar bytes, fires the
//! Postgres `pg_notify('agentum_policy_reload', ...)` trigger, and
//! broadcasts `UrgentEvent::SchemaChanged` onto the central SSE plane.
//!
//! ## Output
//!
//! - **Text (default):** one line summarising `cedar_hash`,
//!   `applied_at`, and `quorum_status`. When
//!   `quorum_status == "timeout_partial"` (the documented D07
//!   partial-success case) we emit a `warning:` prefix on a second
//!   line so CI logs surface it.
//! - **JSON (`--format json`):** the raw `AppliedRevisionWire` shape
//!   (revision_id / cedar_hash / applied_at / quorum_status).
//!
//! ## Error mapping
//!
//! Per the handler's contract (`apply_error_to_response`):
//!   - 422 `wrong_state` → "expected approved, got <actual>".
//!   - 422 `compilation_failed` → forward the `details` field.
//!   - 412 `quorum_no_longer_met` → forward `missing_roles`.
//!   - 503 `lock_timeout` → "Apply is contended; retry shortly."
//!   - other → forward the body verbatim.
//!
//! ## Out of scope
//!
//! - `--rollback` (S2-D14 + S2-G05 not drafted; the API endpoint is
//!   still 501).
//! - `--wait-for-pdps` (the server-side wait is bounded by
//!   `DEFAULT_QUORUM_WAIT` and surfaces via `quorum_status`; richer
//!   per-PDP visibility is `lupid revision status`).

use anyhow::{anyhow, Context, Result};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use crate::commands::auth::{load_session, StoredSession};

/// Wire-mirror of `AppliedRevisionWire` from the API.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct AppliedRevisionResponse {
    pub(crate) revision_id: String,
    pub(crate) cedar_hash: String,
    pub(crate) applied_at: String,
    pub(crate) quorum_status: String,
}

/// Output format for `--format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ApplyFormat {
    Text,
    Json,
}

/// Parsed CLI arguments for `lupid revision apply`.
#[derive(Debug, Clone)]
pub struct ApplyArgs {
    pub revision_id: String,
    pub format: ApplyFormat,
}

/// Entry point invoked by the CLI dispatcher.
pub async fn run(revision_id: String, format: ApplyFormat) -> Result<()> {
    let sess = load_session().context("load session")?;
    let args = ApplyArgs {
        revision_id,
        format,
    };
    perform_apply(&sess, &args).await
}

/// Wire-driving entry point. Takes the session by reference so the
/// integration test can pass a fixture session pointed at a wiremock
/// server.
pub async fn perform_apply(sess: &StoredSession, args: &ApplyArgs) -> Result<()> {
    let client = reqwest::Client::new();
    let base = sess.api_url.trim_end_matches('/');

    let url = format!("{base}/api/v1/revisions/{}/apply", args.revision_id);
    // Empty body — the handler reads no fields from the request body.
    let resp = client
        .post(&url)
        .header("X-Agentum-Operator", &sess.operator_header)
        .header("X-Tenant-ID", &sess.tenant_id)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body("{}")
        .send()
        .await
        .context("POST /api/v1/revisions/:id/apply")?;

    let status = resp.status();
    let raw = resp.text().await.unwrap_or_default();
    map_apply_response(status, &raw, &args.revision_id, args.format)
}

/// Map the apply response onto either a success print or an error.
///
/// Extracted so the unit tests can drive every branch without going
/// through wiremock.
pub(crate) fn map_apply_response(
    status: reqwest::StatusCode,
    raw: &str,
    revision_id: &str,
    format: ApplyFormat,
) -> Result<()> {
    if status.is_success() {
        let applied: AppliedRevisionResponse =
            serde_json::from_str(raw).context("parse AppliedRevisionWire response")?;
        render_success(&applied, format)?;
        return Ok(());
    }

    // The apply handler returns structured `{"error": "<code>", ...}`
    // bodies for the typed variants. Parse opportunistically.
    let parsed: Option<serde_json::Value> = serde_json::from_str(raw).ok();
    let code = parsed
        .as_ref()
        .and_then(|v| v.get("error").and_then(|e| e.as_str()))
        .unwrap_or("");

    if status == reqwest::StatusCode::UNPROCESSABLE_ENTITY {
        if code == "wrong_state" {
            let actual = parsed
                .as_ref()
                .and_then(|v| v.get("actual").and_then(|s| s.as_str()))
                .unwrap_or("(unknown)");
            return Err(anyhow!(
                "apply refused — revision {revision_id} is in state \
                 {actual:?}; apply requires state 'approved'"
            ));
        }
        if code == "compilation_failed" {
            let details = parsed
                .as_ref()
                .and_then(|v| v.get("details").and_then(|s| s.as_str()))
                .unwrap_or("(no details)");
            return Err(anyhow!(
                "apply refused — Cedar compilation failed: {details}"
            ));
        }
        if code == "manifest_parse_failed" {
            let details = parsed
                .as_ref()
                .and_then(|v| v.get("details").and_then(|s| s.as_str()))
                .unwrap_or("(no details)");
            return Err(anyhow!("apply refused — manifest parse failed: {details}"));
        }
    }

    if status == reqwest::StatusCode::PRECONDITION_FAILED && code == "quorum_no_longer_met" {
        let missing = parsed
            .as_ref()
            .and_then(|v| v.get("missing_roles"))
            .map(|v| v.to_string())
            .unwrap_or_else(|| "[]".to_string());
        let counted = parsed
            .as_ref()
            .and_then(|v| v.get("decisions_counted"))
            .map(|v| v.to_string())
            .unwrap_or_else(|| "0".to_string());
        return Err(anyhow!(
            "apply refused — quorum_no_longer_met (missing_roles={missing}, \
             decisions_counted={counted})"
        ));
    }

    if status == reqwest::StatusCode::SERVICE_UNAVAILABLE {
        return Err(anyhow!(
            "apply is contended (503); retry shortly. server said: {}",
            parse_error_message(raw)
        ));
    }

    Err(anyhow!(
        "apply revision {revision_id} failed: {status} — {}",
        parse_error_message(raw)
    ))
}

fn render_success(applied: &AppliedRevisionResponse, format: ApplyFormat) -> Result<()> {
    match format {
        ApplyFormat::Json => {
            let pretty = serde_json::to_string_pretty(applied)
                .context("serialise AppliedRevisionResponse")?;
            println!("{pretty}");
        }
        ApplyFormat::Text => {
            println!(
                "Revision applied (revision_id={}, cedar_hash={}, applied_at={}, quorum_status={})",
                applied.revision_id, applied.cedar_hash, applied.applied_at, applied.quorum_status,
            );
            if applied.quorum_status == "timeout_partial" {
                eprintln!(
                    "warning: PDP quorum timed out; the revision is live in the \
                     control plane but not all PDPs acked within the wait window. \
                     Subscribers will still pick up the change via SSE/NOTIFY."
                );
            }
        }
    }
    Ok(())
}

/// Pull the `error` field out of the API's standard
/// `{"error": "..."}` envelope. Falls back to the raw body when the
/// shape isn't parseable.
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

    fn ok_body(quorum_status: &str) -> String {
        serde_json::json!({
            "revision_id": "22222222-2222-2222-2222-222222222222",
            "cedar_hash": "deadbeef",
            "applied_at": "2026-05-30T10:00:00Z",
            "quorum_status": quorum_status,
        })
        .to_string()
    }

    #[test]
    fn happy_path_returns_ok() {
        let result = map_apply_response(
            reqwest::StatusCode::OK,
            &ok_body("acked_within_timeout"),
            "22222222-2222-2222-2222-222222222222",
            ApplyFormat::Text,
        );
        assert!(result.is_ok(), "expected ok, got {result:?}");
    }

    #[test]
    fn happy_path_timeout_partial_still_ok() {
        // timeout_partial is a documented partial-success — `Ok` from
        // the CLI's perspective; the warning is rendered via stderr.
        let result = map_apply_response(
            reqwest::StatusCode::OK,
            &ok_body("timeout_partial"),
            "22222222-2222-2222-2222-222222222222",
            ApplyFormat::Text,
        );
        assert!(result.is_ok(), "timeout_partial must remain Ok");
    }

    #[test]
    fn happy_path_json_format_parses() {
        let result = map_apply_response(
            reqwest::StatusCode::OK,
            &ok_body("acked_within_timeout"),
            "22222222-2222-2222-2222-222222222222",
            ApplyFormat::Json,
        );
        assert!(result.is_ok());
    }

    #[test]
    fn wrong_state_surfaces_expected_vs_actual() {
        let body = serde_json::json!({
            "error": "wrong_state",
            "expected": "approved",
            "actual": "awaiting_approval",
        })
        .to_string();
        let err = map_apply_response(
            reqwest::StatusCode::UNPROCESSABLE_ENTITY,
            &body,
            "rev-id",
            ApplyFormat::Text,
        )
        .expect_err("422 wrong_state must surface as Err");
        let msg = format!("{err:#}");
        assert!(msg.contains("awaiting_approval"), "msg={msg}");
        assert!(msg.contains("approved"), "msg={msg}");
    }

    #[test]
    fn compilation_failed_forwards_details() {
        let body = serde_json::json!({
            "error": "compilation_failed",
            "details": "policy parse error at line 3",
        })
        .to_string();
        let err = map_apply_response(
            reqwest::StatusCode::UNPROCESSABLE_ENTITY,
            &body,
            "rev-id",
            ApplyFormat::Text,
        )
        .expect_err("422 compilation_failed must surface as Err");
        let msg = format!("{err:#}");
        assert!(msg.contains("Cedar compilation failed"), "msg={msg}");
        assert!(msg.contains("policy parse error"), "msg={msg}");
    }

    #[test]
    fn quorum_no_longer_met_surfaces_missing_roles() {
        let body = serde_json::json!({
            "error": "quorum_no_longer_met",
            "revision_id": "rev-id",
            "missing_roles": ["security_lead"],
            "decisions_counted": 1,
        })
        .to_string();
        let err = map_apply_response(
            reqwest::StatusCode::PRECONDITION_FAILED,
            &body,
            "rev-id",
            ApplyFormat::Text,
        )
        .expect_err("412 must surface as Err");
        let msg = format!("{err:#}");
        assert!(msg.contains("quorum_no_longer_met"), "msg={msg}");
        assert!(msg.contains("security_lead"), "msg={msg}");
    }

    #[test]
    fn lock_timeout_503_suggests_retry() {
        let body = serde_json::json!({
            "error": "lock_timeout",
            "details": "pool timed out",
        })
        .to_string();
        let err = map_apply_response(
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            &body,
            "rev-id",
            ApplyFormat::Text,
        )
        .expect_err("503 must surface as Err");
        let msg = format!("{err:#}");
        assert!(msg.contains("contended"), "msg={msg}");
        assert!(msg.contains("retry"), "msg={msg}");
    }

    #[test]
    fn unknown_error_surfaces_status_and_body() {
        let err = map_apply_response(
            reqwest::StatusCode::INTERNAL_SERVER_ERROR,
            r#"{"error":"boom"}"#,
            "rev-id",
            ApplyFormat::Text,
        )
        .expect_err("500 surfaces as Err");
        let msg = format!("{err:#}");
        assert!(msg.contains("500"), "msg={msg}");
        assert!(msg.contains("boom"), "msg={msg}");
    }
}
