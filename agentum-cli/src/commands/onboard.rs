//! `agentum onboard` — single-command webapp agent onboarding.
//!
//! Wraps the Phase 1–4 server-side primitives (`POST /api/v1/sdk/register`)
//! into a one-line operator workflow. The most common usage is:
//!
//! ```text
//! agentum onboard --name librechat-instance-1 --print-env
//! ```
//!
//! The command is idempotent: running it twice with the same `--name`
//! returns the same `agent_id` without creating a duplicate row. On first
//! create it also writes a permit-all default Cedar policy (Phase 4) so the
//! agent is immediately usable. Operators tighten the policy later via
//! `agentum policy put` once they have a sense of the agent's traffic.
//!
//! `--print-env` emits the .env-style snippet a webapp drops into its own
//! configuration. The output never includes `AGENTUM_AGENT_ID` — the SDK
//! middleware resolves the name to an id at startup, so changing the
//! backing agent is now a server-side action that requires zero edits to
//! the webapp's config.

use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Args;
use serde_json::json;

use crate::{
    api_client::ApiClient,
    output::{self, OutputFormat},
};

#[derive(Debug, Args)]
pub struct OnboardArgs {
    /// Stable agent name (e.g. "librechat-instance-1"). Webapp config will
    /// reference this name only — never a UUID.
    #[arg(long)]
    pub name: String,

    /// Free-text purpose description. Default mentions the framework.
    #[arg(long)]
    pub purpose: Option<String>,

    /// Framework / runtime label, e.g. "librechat", "langchain", "openwebui".
    #[arg(long, default_value = "agentum-sdk")]
    pub framework: String,

    /// Optional comma-separated declared_tools (LibreChat MCP wire-format
    /// names, e.g. `firecrawl_scrape_mcp_firecrawl-mcp,...`). On every
    /// invocation the server diffs the supplied list against what's
    /// stored and patches the row in-place.
    #[arg(long)]
    pub declared_tools: Option<String>,

    /// Skip writing the default permit Cedar policy on first-create.
    /// Use when the operator wants to bring their own policy via
    /// `agentum policy put` immediately after onboarding.
    #[arg(long, default_value_t = false)]
    pub no_default_policy: bool,

    /// Print a .env block ready to paste into the webapp's config.
    #[arg(long, default_value_t = false)]
    pub print_env: bool,

    /// API base URL of the webapp will use to reach Agentum. Defaults to
    /// the same `--api-url` the CLI is targeting. Only used when
    /// rendering the `--print-env` block.
    #[arg(long)]
    pub webapp_base_url: Option<String>,
}

pub async fn run(args: OnboardArgs, api: Arc<ApiClient>, _output: OutputFormat) -> Result<()> {
    let declared_tools_vec: Option<Vec<String>> = args.declared_tools.as_ref().map(|s| {
        s.split(',')
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect()
    });

    let mut body = json!({
        "name": args.name,
        "framework": args.framework,
    });
    if let Some(p) = &args.purpose {
        body["purpose"] = json!(p);
    }
    if let Some(tools) = &declared_tools_vec {
        body["declared_tools"] = json!(tools);
    }
    if args.no_default_policy {
        body["default_policy"] = json!(false);
    }

    let req = api.post("sdk/register").json(&body);
    let resp = api
        .send_json(req)
        .await
        .context("failed to call POST /api/v1/sdk/register")?;

    output::print_json(&resp);

    if args.print_env {
        let webapp_base_url = args
            .webapp_base_url
            .clone()
            .unwrap_or_else(|| api.base_url().to_string());
        let api_key_hint = std::env::var("AGENTUM_API_KEY")
            .unwrap_or_else(|_| "<set AGENTUM_API_KEY>".to_string());
        eprintln!();
        eprintln!("# ─── Drop the following block into your webapp's .env ───");
        eprintln!("AGENTUM_BASE_URL={webapp_base_url}");
        eprintln!("AGENTUM_API_KEY={api_key_hint}");
        eprintln!("AGENTUM_AGENT_NAME={}", args.name);
        if let Some(tools) = declared_tools_vec.as_ref() {
            if !tools.is_empty() {
                eprintln!("AGENTUM_DECLARED_TOOLS={}", tools.join(","));
            }
        }
        eprintln!("# ─── No AGENTUM_AGENT_ID needed: SDK resolves name → id at startup");
    }

    Ok(())
}
