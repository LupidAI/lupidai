//! `agentum doctor` — startup hygiene checks for the operator.
//!
//! H5: the only subcommand today is `--config`, which loads the active
//! configuration the same way `serve` does, runs the strict
//! `AgentumConfig::validate` invariants, and walks the source YAML for
//! inline secrets that ought to live in env vars. It's read-only with
//! respect to the running config — exits non-zero on errors so it
//! composes cleanly with shell scripts and CI gates.
//!
//! ENG-3 adds `engine --agent <id>`, an onboarding-readiness preflight that
//! resolves the agent's EMPTY identity through the same engine the R22/PDP
//! plane uses at runtime and predicts whether a canonical governed turn would
//! be denied BEFORE any traffic. It exits non-zero when `would_deny` is true so
//! it composes cleanly into CI / onboarding gates.
//!
//! Exit codes:
//!   0 — all validation passed AND no warnings (config); ready=true (engine)
//!   1 — at least one validation error (load or strict validate failed);
//!       also the engine preflight's `would_deny=true` exit
//!   2 — validation passed but at least one inline-secret warning fired

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use clap::Subcommand;
use serde_json::json;

use agentum_core::config::{lint_secrets_in_yaml, AgentumConfig};
use agentum_sdk::AgentumClient;

use crate::output::OutputFormat;

#[derive(Debug, Subcommand)]
pub enum DoctorCmd {
    /// Validate the active configuration and lint the YAML for inline secrets.
    Config(ConfigArgs),
    /// ENG-3 onboarding-readiness preflight: resolve the agent's EMPTY identity
    /// (as the R22/PDP plane does at runtime) and predict whether a canonical
    /// governed turn would be denied BEFORE any traffic. Exits non-zero when
    /// the turn would be denied.
    Engine(EngineArgs),
}

#[derive(Debug, clap::Args)]
pub struct ConfigArgs {
    /// Path to the YAML config file to lint. Defaults to `./agentum.yaml`.
    /// Validation always uses `AgentumConfig::load()`'s standard resolution
    /// (YAML + env vars), regardless of this path.
    #[arg(long, default_value = "agentum.yaml")]
    yaml_path: PathBuf,
}

#[derive(Debug, clap::Args)]
pub struct EngineArgs {
    /// Agent UUID to preflight.
    #[arg(long)]
    agent: String,
}

pub async fn run(cmd: DoctorCmd, client: Arc<AgentumClient>, fmt: OutputFormat) -> Result<()> {
    match cmd {
        DoctorCmd::Config(args) => run_config(args, fmt).await,
        DoctorCmd::Engine(args) => run_engine(args, client, fmt).await,
    }
}

async fn run_config(args: ConfigArgs, fmt: OutputFormat) -> Result<()> {
    let mut exit_code = 0i32;

    // 1. Load + validate the active config. Surface the error message but
    //    keep going so the operator sees BOTH the validation failure AND
    //    the YAML lint output in a single run.
    let validation: Result<(), String> = match AgentumConfig::load_and_validate() {
        Ok(_) => Ok(()),
        Err(e) => {
            exit_code = 1;
            Err(e.to_string())
        }
    };

    // 2. Lint the YAML file for inline secrets. The lint is a separate
    //    pass over the *source* file (not the merged config), so it can
    //    detect a real-looking secret even when env vars would override it.
    let warnings = match lint_secrets_in_yaml(&args.yaml_path) {
        Ok(w) => w,
        Err(e) => {
            // The lint errored — surface as a validation-level error
            // because a broken YAML at the lint path usually means the
            // server would fail to read the same file.
            exit_code = exit_code.max(1);
            eprintln!("[doctor] lint error: {e}");
            Vec::new()
        }
    };
    if !warnings.is_empty() && exit_code == 0 {
        exit_code = 2;
    }

    // 3. Render.
    match fmt {
        OutputFormat::Json => {
            let payload = json!({
                "yaml_path": args.yaml_path.display().to_string(),
                "validation": match &validation {
                    Ok(_) => json!({ "ok": true }),
                    Err(msg) => json!({ "ok": false, "error": msg }),
                },
                "warnings": warnings,
                "exit_code": exit_code,
            });
            println!("{}", serde_json::to_string_pretty(&payload)?);
        }
        OutputFormat::Table => {
            println!("agentum doctor — config");
            println!("yaml_path: {}", args.yaml_path.display());
            println!();
            match &validation {
                Ok(_) => println!("[validation] OK"),
                Err(msg) => println!("[validation] FAILED: {msg}"),
            }
            println!();
            if warnings.is_empty() {
                println!("[lint] no inline secrets detected");
            } else {
                println!("[lint] {} inline secret(s) found:", warnings.len());
                for w in &warnings {
                    println!("  - {}: {}", w.key, w.message);
                }
            }
            println!();
            println!("exit_code: {exit_code}");
        }
    }

    if exit_code != 0 {
        std::process::exit(exit_code);
    }
    Ok(())
}

/// ENG-3: onboarding-readiness preflight. Hits
/// `GET /agents/:id/onboarding-readiness`, renders the verdict, and exits
/// non-zero (1) when `would_deny` is true so the check is CI/scriptable.
async fn run_engine(args: EngineArgs, client: Arc<AgentumClient>, fmt: OutputFormat) -> Result<()> {
    let verdict = client.get_onboarding_readiness(&args.agent).await?;

    let would_deny = verdict
        .get("would_deny")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let ready = verdict
        .get("ready")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let degraded = verdict
        .get("degraded")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    match fmt {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&verdict)?);
        }
        OutputFormat::Table => {
            println!("agentum doctor — engine (onboarding readiness)");
            println!("agent: {}", args.agent);
            println!();
            println!("[readiness] {}", if ready { "READY" } else { "NOT READY" });
            if degraded {
                println!("[schema]    DEGRADED — no identity resolver configured");
            }
            if let Some(action) = verdict.get("action").and_then(|v| v.as_str()) {
                let resource = verdict
                    .get("resource")
                    .and_then(|v| v.as_str())
                    .unwrap_or("*");
                println!("[action]    {action} on {resource}");
            }
            if let Some(decision) = verdict.get("decision") {
                let outcome = decision
                    .get("outcome")
                    .and_then(|v| v.as_str())
                    .unwrap_or("?");
                let rule = decision
                    .get("rule_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("<none>");
                let reason = decision
                    .get("reason")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                println!("[decision]  {outcome} (rule: {rule})");
                if !reason.is_empty() {
                    println!("            reason: {reason}");
                }
            }
            if let Some(dims) = verdict
                .get("resolved_dimensions")
                .and_then(|v| v.as_object())
            {
                if dims.is_empty() {
                    println!("[dims]      (none resolved from empty identity)");
                } else {
                    println!("[dims]      resolved from EMPTY identity:");
                    for (k, v) in dims {
                        println!("              {k} = {}", v.as_str().unwrap_or(""));
                    }
                }
            }
            println!();
            if let Some(warnings) = verdict.get("warnings").and_then(|v| v.as_array()) {
                if warnings.is_empty() {
                    println!("[warnings]  none");
                } else {
                    println!("[warnings]  {} warning(s):", warnings.len());
                    for w in warnings {
                        if let Some(s) = w.as_str() {
                            println!("  - {s}");
                        }
                    }
                }
            }
            println!();
            println!("exit_code: {}", if would_deny { 1 } else { 0 });
        }
    }

    // CI/scriptable contract: a predicted deny for the default (unauthenticated)
    // turn is a hard failure — exit non-zero so onboarding gates catch the
    // P0-3/PE-2 footgun before any traffic.
    if would_deny {
        std::process::exit(1);
    }
    Ok(())
}
