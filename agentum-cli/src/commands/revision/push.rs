//! `lupid revision push` (multi-CI).
//!
//! The full push flow:
//!
//! 1. Read the manifest YAML from disk.
//! 2. Local-validate via `agentum_manifest::{parse, validate}`. **Any
//!    `Severity::Error` issue aborts BEFORE the network call.** Warnings
//!    are printed and the push continues.
//! 3. Resolve CI provenance (`--source-system auto` probes the
//!    environment; explicit values bypass auto-detection).
//! 4. If `--dry-run`: print the wire payload and exit 0 — no network.
//! 5. Exchange the operator session for a short-lived push token via
//!    `POST /api/v1/auth/revision-push-token`.
//! 6. POST the manifest + provenance to `/api/v1/revisions` with
//!    `Authorization: Bearer <push-token>`.
//!
//! The integration test suite drives this against a wiremock server with
//! `--source-system manual` — the per-CI adapter unit tests cover the
//! provenance probes themselves (see `ci_adapter.rs`).

use std::path::PathBuf;

use anyhow::{anyhow, Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::commands::auth::{load_session, StoredSession};
use crate::commands::revision::ci_adapter::{
    probe_auto, process_env, provenance_for, CiProvenance, SourceSystem,
};
use crate::state::{self, LupidState};

/// Wire payload posted to `POST /api/v1/revisions`.
///
/// Field shape is fixed and is the contract the (currently
/// 501) server endpoint will eventually consume. `binding_mode` is
/// extracted from `spec.runtime.binding_mode` of the parsed manifest so
/// the server can route to the appropriate state-machine handler without
/// re-parsing the YAML.
#[derive(Debug, Clone, Serialize)]
pub struct RevisionPushBody {
    pub manifest_yaml: String,
    pub binding_mode: String,
    pub source_system: &'static str,
    pub source_commit_sha: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pr_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    pub proposed_via: &'static str,
}

#[derive(Debug, Deserialize)]
struct PushTokenResponse {
    token: String,
    #[allow(dead_code)]
    jti: String,
}

/// Build the wire payload from a parsed manifest + provenance.
///
/// `manifest_yaml` is the raw YAML the operator wrote — the server stores
/// it verbatim. `binding_mode` is lifted from the typed manifest because
/// the server may use it to dispatch state-machine handlers without
/// re-parsing.
pub(crate) fn build_push_body(
    manifest_yaml: String,
    binding_mode: String,
    prov: CiProvenance,
) -> RevisionPushBody {
    RevisionPushBody {
        manifest_yaml,
        binding_mode,
        source_system: prov.source_system.as_wire_str(),
        source_commit_sha: prov.source_commit_sha,
        pr_url: prov.pr_url,
        author: prov.author,
        branch: prov.branch,
        proposed_via: "cli",
    }
}

/// Resolve the provenance for the configured `--source-system` flag.
///
/// `None` means `auto`: probe in priority order and fall back to a Manual
/// provenance (empty SHA) when no CI is detected. An explicit `Manual`
/// always yields the empty-SHA fallback.
pub(crate) fn resolve_provenance(system: Option<SourceSystem>) -> CiProvenance {
    let env = process_env();
    match system {
        Some(SourceSystem::Manual) => provenance_for(SourceSystem::Manual, &env),
        Some(explicit) => provenance_for(explicit, &env),
        None => probe_auto(&env).unwrap_or_else(|| provenance_for(SourceSystem::Manual, &env)),
    }
}

/// Entry point invoked by the CLI dispatcher.
pub async fn run(
    manifest: PathBuf,
    agent_id: String,
    ttl_secs: Option<u64>,
    source_system: Option<SourceSystem>,
    dry_run: bool,
) -> Result<()> {
    // ── 1. Read manifest body.
    let manifest_yaml = std::fs::read_to_string(&manifest)
        .with_context(|| format!("read manifest {}", manifest.display()))?;

    // A top-level `lupid_internal:` document is a console metadata edit
    // envelope (orchestrator.rs:509), not a canonical agent manifest the
    // CLI can validate or push. The strict `deny_unknown_fields` parser
    // rejects it; surface a clear, self-describing message (mirroring the
    // server-side envelope guards) instead of an opaque parse error.
    if manifest_yaml.trim_start().starts_with("lupid_internal:") {
        return Err(anyhow!(
            "manifest {} is a console metadata edit (lupid_internal), not a \
             pushable agent manifest — no manifest validation/push available",
            manifest.display()
        ));
    }

    // ── 2. Local validate. Errors abort BEFORE the network call.
    let parsed = match agentum_manifest::parse(&manifest_yaml) {
        Ok(m) => m,
        Err(e) => {
            return Err(anyhow!(
                "manifest {} failed to parse: {e}",
                manifest.display()
            ));
        }
    };
    let issues = agentum_manifest::validate(&parsed);
    let mut had_error = false;
    for issue in &issues {
        match issue.severity {
            agentum_manifest::Severity::Error => {
                had_error = true;
                eprintln!(
                    "error  [{:?}] {}: {}",
                    issue.code, issue.path, issue.message
                );
            }
            agentum_manifest::Severity::Warning => {
                eprintln!(
                    "warn   [{:?}] {}: {}",
                    issue.code, issue.path, issue.message
                );
            }
            agentum_manifest::Severity::Info => {
                eprintln!(
                    "info   [{:?}] {}: {}",
                    issue.code, issue.path, issue.message
                );
            }
        }
    }
    if had_error {
        return Err(anyhow!(
            "manifest failed local validation — push aborted (no network call made)"
        ));
    }

    let binding_mode = parsed.spec.runtime.binding_mode.clone();

    // ── 3. CI provenance.
    let prov = resolve_provenance(source_system);
    let body = build_push_body(manifest_yaml, binding_mode, prov);

    // ── 4. Dry-run short-circuit.
    if dry_run {
        let pretty = serde_json::to_string_pretty(&body).context("serialise dry-run payload")?;
        println!("{pretty}");
        eprintln!("--dry-run: no network call made");
        return Ok(());
    }

    // ── 5. Real push: load session, exchange for push token, POST.
    let sess = load_session().context("load session")?;
    let cwd = std::env::current_dir().context("current_dir")?;
    perform_push(&sess, agent_id, ttl_secs, body, Some(&cwd)).await
}

/// Exchanges the operator session for a push token and POSTs the body to
/// `/api/v1/revisions`.
///
/// Extracted from `run()` so the integration test can drive the network
/// stage directly against wiremock without going through env/file
/// resolution. The `state_dir` parameter controls where the post-push
/// `.lupid-state.json` is written: production callers pass
/// `Some(cwd)`; tests pass `None` to suppress the write so the file
/// doesn't pollute the workspace root and racetrip other test binaries
/// that walk the cwd chain (see `tests/schema_commands.rs`).
pub(crate) async fn perform_push(
    sess: &StoredSession,
    agent_id: String,
    ttl_secs: Option<u64>,
    body: RevisionPushBody,
    state_dir: Option<&std::path::Path>,
) -> Result<()> {
    let client = reqwest::Client::new();
    let base = sess.api_url.trim_end_matches('/');

    // ── 5a. Push-token exchange.
    let exchange_url = format!("{base}/api/v1/auth/revision-push-token");
    let mut req_body = serde_json::Map::new();
    req_body.insert(
        "agent_id".into(),
        serde_json::Value::String(agent_id.clone()),
    );
    if let Some(ttl) = ttl_secs {
        req_body.insert("ttl_secs".into(), serde_json::Value::Number(ttl.into()));
    }
    let resp = client
        .post(&exchange_url)
        .header("X-Agentum-Operator", &sess.operator_header)
        .header("X-Tenant-ID", &sess.tenant_id)
        .json(&serde_json::Value::Object(req_body))
        .send()
        .await
        .context("POST /api/v1/auth/revision-push-token")?;

    let status = resp.status();
    let raw = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(anyhow!("push-token exchange failed: {} — {}", status, raw));
    }
    let token_resp: PushTokenResponse =
        serde_json::from_str(&raw).context("parse push-token response")?;

    // ── 5b. POST /api/v1/revisions.
    let revisions_url = format!("{base}/api/v1/revisions");
    let resp2 = client
        .post(&revisions_url)
        .header(
            reqwest::header::AUTHORIZATION,
            format!("Bearer {}", token_resp.token),
        )
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .json(&body)
        .send()
        .await
        .context("POST /api/v1/revisions")?;

    let status2 = resp2.status();
    let body2 = resp2.text().await.unwrap_or_default();
    if status2 == reqwest::StatusCode::NOT_IMPLEMENTED {
        eprintln!(
            "POST /api/v1/revisions → 501 (S2-LAYER-G stub). \
             Push-token credential model + multi-CI provenance are wired."
        );
        println!("{body2}");
        return Ok(());
    }
    if !status2.is_success() {
        return Err(anyhow!("revision push failed: {} — {}", status2, body2));
    }
    println!("{body2}");

    // Persist `.lupid-state.json`. Failures here are
    // non-fatal: the push already succeeded server-side. Tests opt out
    // by passing `state_dir = None`.
    if let Some(dir) = state_dir {
        if let Err(e) = persist_push_state(&body2, &agent_id, &sess.tenant_id, dir) {
            tracing::warn!(error = %e, "failed to update .lupid-state.json after successful push");
        }
    }
    Ok(())
}

/// Best-effort write of the post-push CLI state file.
fn persist_push_state(
    body2: &str,
    agent_id: &str,
    tenant_id: &str,
    dir: &std::path::Path,
) -> anyhow::Result<()> {
    let state = LupidState {
        agent_id: Uuid::parse_str(agent_id).ok(),
        tenant_id: Uuid::parse_str(tenant_id).ok(),
        last_pushed_revision_id: serde_json::from_str::<serde_json::Value>(body2)
            .ok()
            .as_ref()
            .and_then(|v| v.get("revision_id"))
            .and_then(|v| v.as_str())
            .and_then(|s| Uuid::parse_str(s).ok()),
        last_pushed_at: Some(Utc::now()),
    };
    state::write_atomic(&state, dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::revision::ci_adapter::SourceSystem;

    /// Minimal manifest fixture per `binding_mode`.
    fn fixture(binding_mode: &str, extra: &str) -> String {
        format!(
            r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: {binding_mode}
{extra}
"#
        )
    }

    #[tokio::test]
    async fn r73_push_lupid_internal_envelope_prints_neutral_message() {
        use std::io::Write;

        // A top-level `lupid_internal:` document is a console metadata edit
        // envelope, not a pushable manifest. The R73 guard must short-circuit
        // BEFORE any parse/validate/network with a clear, self-describing
        // message — not the opaque generic "failed to parse" error.
        let mut tmp = tempfile::Builder::new()
            .suffix(".lupid.yaml")
            .tempfile()
            .expect("create temp manifest");
        write!(
            tmp,
            "lupid_internal:\n  source: dashboard_edit\n  diff_class: agent_metadata\n  title: 'edit owner email'\n"
        )
        .expect("write envelope");

        let err = run(
            tmp.path().to_path_buf(),
            "00000000-0000-0000-0000-000000000001".to_string(),
            None,
            Some(SourceSystem::Manual),
            // dry_run=true is irrelevant: the guard fires before the dry-run
            // branch, so this never touches the network either way.
            true,
        )
        .await
        .expect_err("envelope push must be rejected with a neutral message");

        let msg = err.to_string();
        assert!(
            msg.contains("console metadata edit (lupid_internal)"),
            "expected the neutral lupid_internal message, got: {msg}"
        );
        assert!(
            !msg.contains("failed to parse"),
            "must NOT surface the opaque generic parse error, got: {msg}"
        );
    }

    #[test]
    fn build_body_pins_proposed_via_cli() {
        let prov = CiProvenance {
            source_system: SourceSystem::Manual,
            source_commit_sha: String::new(),
            pr_url: None,
            author: None,
            branch: None,
        };
        let body = build_push_body("---\n".into(), "orchestrator".into(), prov);
        assert_eq!(body.proposed_via, "cli");
        assert_eq!(body.source_system, "manual");
        assert_eq!(body.binding_mode, "orchestrator");
    }

    #[test]
    fn wire_payload_shape_matches_spec_2_6_4() {
        // Lock down the exact field set.
        let prov = CiProvenance {
            source_system: SourceSystem::Github,
            source_commit_sha: "abc123".into(),
            pr_url: Some("https://github.com/org/repo/pull/1".into()),
            author: Some("alice".into()),
            branch: Some("main".into()),
        };
        let body = build_push_body("yaml-body".into(), "orchestrator".into(), prov);
        let json = serde_json::to_value(&body).unwrap();
        let obj = json.as_object().unwrap();
        // Required fields present.
        for key in [
            "manifest_yaml",
            "binding_mode",
            "source_system",
            "source_commit_sha",
            "pr_url",
            "author",
            "branch",
            "proposed_via",
        ] {
            assert!(obj.contains_key(key), "missing key {key}");
        }
        assert_eq!(json["proposed_via"], "cli");
        assert_eq!(json["source_system"], "github");
        assert_eq!(json["source_commit_sha"], "abc123");
        assert_eq!(json["manifest_yaml"], "yaml-body");
        assert_eq!(json["binding_mode"], "orchestrator");
    }

    #[test]
    fn wire_payload_omits_none_optionals() {
        let prov = CiProvenance {
            source_system: SourceSystem::Manual,
            source_commit_sha: String::new(),
            pr_url: None,
            author: None,
            branch: None,
        };
        let body = build_push_body("y".into(), "orchestrator".into(), prov);
        let v = serde_json::to_value(&body).unwrap();
        let obj = v.as_object().unwrap();
        assert!(!obj.contains_key("pr_url"));
        assert!(!obj.contains_key("author"));
        assert!(!obj.contains_key("branch"));
    }

    #[test]
    fn local_validate_passes_orchestrator() {
        let yaml = fixture("orchestrator", "");
        let parsed = agentum_manifest::parse(&yaml).expect("parse orchestrator");
        let issues = agentum_manifest::validate(&parsed);
        let errors: Vec<_> = issues
            .iter()
            .filter(|i| i.severity == agentum_manifest::Severity::Error)
            .collect();
        assert!(
            errors.is_empty(),
            "orchestrator should not error: {errors:#?}"
        );
    }

    #[test]
    fn local_validate_passes_framework_hook_with_framework() {
        let yaml = fixture("framework_hook", "    framework: langchain");
        let parsed = agentum_manifest::parse(&yaml).expect("parse framework_hook");
        let issues = agentum_manifest::validate(&parsed);
        let errors: Vec<_> = issues
            .iter()
            .filter(|i| i.severity == agentum_manifest::Severity::Error)
            .collect();
        assert!(
            errors.is_empty(),
            "framework_hook+framework should not error: {errors:#?}"
        );
    }

    #[test]
    fn local_validate_errors_framework_hook_without_framework() {
        // framework_hook MUST set runtime.framework.
        let yaml = fixture("framework_hook", "");
        let parsed = agentum_manifest::parse(&yaml).expect("parse framework_hook");
        let issues = agentum_manifest::validate(&parsed);
        assert!(
            issues.iter().any(|i| matches!(
                i.code,
                agentum_manifest::ValidationIssueCode::FrameworkRequiredForFrameworkHook
            ) && i.severity == agentum_manifest::Severity::Error),
            "expected FrameworkRequiredForFrameworkHook error, got {issues:#?}"
        );
    }

    #[test]
    fn local_validate_accepts_acl_edge_per_subagent_actor_per_instance() {
        // The CLI's local validate accepts all 5 binding modes
        // by themselves (only truly unknown strings are rejected). The
        // gating for per_subagent / acl_edge / actor_per_instance
        // is a separate runtime gate and not a local
        // CLI concern — the CLI only runs `agentum_manifest::validate`.
        for mode in ["per_subagent", "acl_edge", "actor_per_instance"] {
            let yaml = fixture(mode, "");
            let parsed =
                agentum_manifest::parse(&yaml).unwrap_or_else(|e| panic!("parse {mode}: {e}"));
            let issues = agentum_manifest::validate(&parsed);
            let errors: Vec<_> = issues
                .iter()
                .filter(|i| i.severity == agentum_manifest::Severity::Error)
                .collect();
            assert!(
                errors.is_empty(),
                "binding_mode={mode} should validate clean at CLI layer: {errors:#?}"
            );
        }
    }

    #[test]
    fn local_validate_rejects_unknown_binding_mode() {
        let yaml = fixture("nonsense", "");
        let parsed = agentum_manifest::parse(&yaml).expect("parse");
        let issues = agentum_manifest::validate(&parsed);
        assert!(
            issues.iter().any(|i| matches!(
                i.code,
                agentum_manifest::ValidationIssueCode::BindingModeNotInAllowedSet
            ) && i.severity == agentum_manifest::Severity::Error),
            "expected BindingModeNotInAllowedSet error"
        );
    }

    #[test]
    fn resolve_provenance_explicit_manual_yields_empty_sha() {
        let prov = resolve_provenance(Some(SourceSystem::Manual));
        assert_eq!(prov.source_system, SourceSystem::Manual);
        assert_eq!(prov.source_commit_sha, "");
    }
}
