//! `lupid revision *` subcommands.
//!
//! Three modules:
//!
//! * [`push`] — the full multi-CI push flow (local validate, CI
//!   provenance, push-token exchange, POST /api/v1/revisions).
//! * [`ci_adapter`] — per-CI environment-variable probes
//!   (GitHub Actions / GitLab CI / Bitbucket Pipelines / Jenkins) plus
//!   the explicit `manual` fallback.
//! * This [`mod`] — `RevisionCmd` dispatcher; also hosts the
//!   push-principals admin surface.

pub mod apply;
pub mod approve;
pub mod ci_adapter;
pub mod diff;
pub mod push;

use std::path::PathBuf;

use anyhow::{anyhow, Context, Result};
use clap::Subcommand;

use crate::commands::auth::load_session;
use apply::ApplyFormat;
use approve::{ApproveFormat, AttestationClassFlag};
use ci_adapter::SourceSystem;

#[derive(Debug, Subcommand)]
pub enum RevisionCmd {
    /// Push a manifest revision to Agentum.
    ///
    /// Local validation runs BEFORE any network call: a manifest with any
    /// `Severity::Error` issue aborts immediately and the operator's
    /// session token is never exchanged.
    Push {
        /// Path to the manifest YAML file (Spec 2 shape).
        manifest: PathBuf,
        /// Agent UUID the revision targets.
        #[arg(long)]
        agent_id: String,
        /// Optional TTL for the minted push token (seconds; default 3600, max 86400).
        #[arg(long)]
        ttl_secs: Option<u64>,
        /// CI source system the push originated from. `auto` (default)
        /// probes well-known CI env vars in priority order
        /// (GitHub → GitLab → Bitbucket → Jenkins); pass `manual` from
        /// a developer laptop. The value is forwarded verbatim to the
        /// server as `source_system`.
        #[arg(long, default_value = "auto")]
        source_system: SourceSystemFlag,
        /// Print the would-be wire payload and exit without making any
        /// network call. Useful for verifying provenance + manifest
        /// validation locally before granting a CI runner credentials.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Diff a local manifest against a baseline revision.
    ///
    /// By default the baseline is the agent's current `live` revision;
    /// pass `--against <revision-id>` to pin a different baseline. The
    /// classifier surfaces `widened` / `narrowed` / `noop` only — per
    /// the cardinal manifest rule, an unclassifiable diff
    /// (`inconclusive`) is coerced to `widened` so callers always see
    /// the safe-pessimistic answer.
    ///
    /// Examples:
    ///   lupid revision diff ./agent.lupid.yaml
    ///   lupid revision diff ./agent.lupid.yaml --against <revision-id>
    ///   lupid revision diff ./agent.lupid.yaml --format json
    Diff {
        /// Path to the proposed manifest YAML file.
        manifest: PathBuf,
        /// Baseline revision UUID. If omitted, the agent's current
        /// `live` revision is used (and if the agent has none, the
        /// baseline is the empty manifest — every entry surfaces as
        /// `added`).
        #[arg(long)]
        against: Option<String>,
        /// Agent UUID. Falls back to `AGENTUM_AGENT_ID` env var, then
        /// to `.lupid-state.json` discovered by walking the cwd chain.
        /// Required only when `--against` is omitted (we still need an
        /// agent to look up the live baseline).
        #[arg(long)]
        agent_id: Option<String>,
        /// Output format. `text` (default) is `git diff`-style;
        /// `json` emits the structured `DiffReport`.
        #[arg(long, default_value = "text")]
        format: diff::DiffFormat,
    },
    /// Approve a revision sitting in state `awaiting_approval`.
    ///
    /// Fetches the revision to lift its server-canonical
    /// `manifest_hash_hex`, then POSTs an approval decision signed
    /// against that hash under the tenant's active approval key. The
    /// segregation-of-duties guard (server-side) blocks the original
    /// submitter from approving their own revision.
    ///
    /// Examples:
    ///   lupid revision approve --revision <uuid>
    ///   lupid revision approve --revision <uuid> --attestation-class break_glass
    ///   lupid revision approve --revision <uuid> --format json
    Approve {
        /// Revision UUID to approve.
        #[arg(long)]
        revision: String,
        /// Attestation class. Default is `server-attested` (the CLI
        /// session is by definition server-attested). `break-glass`
        /// is for emergency overrides; `client-attested` is the
        /// WebAuthn path and is forwarded as-is — the server
        /// will reject if it requires a WebAuthn signature payload.
        #[arg(long, default_value = "server-attested")]
        attestation_class: AttestationClassFlag,
        /// Output format. `text` (default) is human-readable; `json`
        /// emits the structured `ApprovalDecisionWire`.
        #[arg(long, default_value = "text")]
        format: ApproveFormat,
    },
    /// Apply an approved revision, making it the agent's live policy.
    ///
    /// The server advances the state machine, compiles + persists the
    /// Cedar bytes, fires `pg_notify('agentum_policy_reload', ...)`,
    /// and broadcasts an `UrgentEvent::SchemaChanged` onto the central
    /// SSE plane. `quorum_status == "timeout_partial"` is a documented
    /// partial-success: the revision is live but not all PDPs acked
    /// within the wait window.
    ///
    /// Examples:
    ///   lupid revision apply --revision <uuid>
    ///   lupid revision apply --revision <uuid> --format json
    Apply {
        /// Revision UUID to apply.
        #[arg(long)]
        revision: String,
        /// Output format. `text` (default) is human-readable; `json`
        /// emits the structured `AppliedRevisionWire`.
        #[arg(long, default_value = "text")]
        format: ApplyFormat,
    },
    /// Manage the OIDC push-principal allowlist for CI integrations.
    ///
    /// Each row authorises one `(agent_id, oidc_iss, oidc_sub_pattern)`
    /// tuple to mint a revision push token via the OIDC bearer exchange
    /// on `POST /api/v1/auth/revision-push-token`.
    PushPrincipals {
        #[command(subcommand)]
        cmd: PushPrincipalsCmd,
    },
}

/// Clap surface for `--source-system`. Mirrors [`SourceSystem`] but adds
/// an `auto` value which the push flow translates into a `None` probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum SourceSystemFlag {
    Auto,
    Github,
    Gitlab,
    Bitbucket,
    Jenkins,
    Manual,
}

impl SourceSystemFlag {
    /// `None` means "auto-probe"; `Some(_)` means "use this system".
    pub fn to_explicit(self) -> Option<SourceSystem> {
        match self {
            SourceSystemFlag::Auto => None,
            SourceSystemFlag::Github => Some(SourceSystem::Github),
            SourceSystemFlag::Gitlab => Some(SourceSystem::Gitlab),
            SourceSystemFlag::Bitbucket => Some(SourceSystem::Bitbucket),
            SourceSystemFlag::Jenkins => Some(SourceSystem::Jenkins),
            SourceSystemFlag::Manual => Some(SourceSystem::Manual),
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum PushPrincipalsCmd {
    /// List push-principal rows (active + revoked) for an agent.
    List {
        #[arg(long)]
        agent: String,
    },
    /// Add (or un-revoke) a push-principal row.
    Add {
        #[arg(long)]
        agent: String,
        /// OIDC issuer URL (e.g. `https://token.actions.githubusercontent.com`).
        #[arg(long = "oidc-iss")]
        oidc_iss: String,
        /// Glob pattern on the OIDC `sub` claim. `*` matches any
        /// substring. Bare-asterisk patterns are rejected server-side.
        /// Example: `repo:org/repo:ref:*`.
        #[arg(long = "oidc-sub-pattern")]
        oidc_sub_pattern: String,
        #[arg(long)]
        description: Option<String>,
    },
    /// Soft-delete a push-principal row (sets `revoked_at = NOW()`).
    Revoke {
        #[arg(long)]
        agent: String,
        #[arg(long = "oidc-iss")]
        oidc_iss: String,
        #[arg(long = "oidc-sub-pattern")]
        oidc_sub_pattern: String,
    },
}

pub async fn run(cmd: RevisionCmd) -> Result<()> {
    match cmd {
        RevisionCmd::Push {
            manifest,
            agent_id,
            ttl_secs,
            source_system,
            dry_run,
        } => {
            push::run(
                manifest,
                agent_id,
                ttl_secs,
                source_system.to_explicit(),
                dry_run,
            )
            .await
        }
        RevisionCmd::Diff {
            manifest,
            against,
            agent_id,
            format,
        } => diff::run(manifest, against, agent_id, format).await,
        RevisionCmd::Approve {
            revision,
            attestation_class,
            format,
        } => approve::run(revision, attestation_class, format).await,
        RevisionCmd::Apply { revision, format } => apply::run(revision, format).await,
        RevisionCmd::PushPrincipals { cmd } => run_push_principals(cmd).await,
    }
}

async fn run_push_principals(cmd: PushPrincipalsCmd) -> Result<()> {
    let sess = load_session().context("load session")?;
    let client = reqwest::Client::new();
    let base = sess.api_url.trim_end_matches('/');

    match cmd {
        PushPrincipalsCmd::List { agent } => {
            let url = format!("{base}/api/v1/agents/{agent}/push-principals");
            let resp = client
                .get(&url)
                .header("X-Agentum-Operator", &sess.operator_header)
                .header("X-Tenant-ID", &sess.tenant_id)
                .send()
                .await
                .context("GET push-principals")?;
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            if !status.is_success() {
                return Err(anyhow!("list failed: {} — {}", status, body));
            }
            println!("{body}");
        }
        PushPrincipalsCmd::Add {
            agent,
            oidc_iss,
            oidc_sub_pattern,
            description,
        } => {
            // Defensive guard mirroring server-side validation. The server
            // is authoritative; this is a friendlier error.
            let trimmed = oidc_sub_pattern.trim();
            if trimmed.is_empty() || trimmed.chars().all(|c| c == '*') {
                return Err(anyhow!(
                    "--oidc-sub-pattern `{}` is too permissive — at least one literal segment is \
                     required (e.g. `repo:org/repo:ref:*`)",
                    oidc_sub_pattern
                ));
            }
            let url = format!("{base}/api/v1/agents/{agent}/push-principals");
            let mut body_json = serde_json::Map::new();
            body_json.insert("oidc_iss".into(), serde_json::Value::String(oidc_iss));
            body_json.insert(
                "oidc_sub_pattern".into(),
                serde_json::Value::String(oidc_sub_pattern),
            );
            if let Some(d) = description {
                body_json.insert("description".into(), serde_json::Value::String(d));
            }
            let resp = client
                .post(&url)
                .header("X-Agentum-Operator", &sess.operator_header)
                .header("X-Tenant-ID", &sess.tenant_id)
                .json(&serde_json::Value::Object(body_json))
                .send()
                .await
                .context("POST push-principals")?;
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            if !status.is_success() {
                return Err(anyhow!("add failed: {} — {}", status, body));
            }
            println!("{body}");
        }
        PushPrincipalsCmd::Revoke {
            agent,
            oidc_iss,
            oidc_sub_pattern,
        } => {
            let url = format!("{base}/api/v1/agents/{agent}/push-principals");
            let body_json = serde_json::json!({
                "oidc_iss": oidc_iss,
                "oidc_sub_pattern": oidc_sub_pattern,
            });
            let resp = client
                .delete(&url)
                .header("X-Agentum-Operator", &sess.operator_header)
                .header("X-Tenant-ID", &sess.tenant_id)
                .json(&body_json)
                .send()
                .await
                .context("DELETE push-principals")?;
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            if !status.is_success() {
                return Err(anyhow!("revoke failed: {} — {}", status, body));
            }
            println!("{body}");
        }
    }
    Ok(())
}
