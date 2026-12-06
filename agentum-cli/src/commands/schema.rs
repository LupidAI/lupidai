//! `agentum schema {validate, push, pull, history}` (per-agent).
//!
//! Operator-facing CLI for the per-agent identity-schema lifecycle.
//! Every subcommand that talks to the server now takes an
//! `--agent <id>` flag (or falls back to `AGENTUM_AGENT_ID`). The four
//! subcommands wrap the install endpoint, the read /
//! validate / history endpoints, and the local parser:
//!
//! - `validate` runs `AgentSchema::parse(&yaml)` locally and exits 0/2
//!   without touching the network. No `--agent` needed (purely local).
//! - `push` POSTs `{ "definition": <yaml-as-json> }` to
//!   `/agents/:agent_id/schema`; with `--dry-run` it targets the
//!   `/schema/validate` endpoint instead and never installs.
//! - `pull` GETs `/agents/:agent_id/schema` (defaulting to the live
//!   schema) and writes YAML to stdout or `-o <file>`. `--version N`
//!   selects an explicit version.
//! - `history` GETs `/agents/:agent_id/schema/history?limit=N` and renders
//!   either a table (default) or raw JSON via the global `--output`.
//!
//! ### Agent resolution
//!
//! `--agent <id>` wins over `AGENTUM_AGENT_ID`; absence of both errors
//! out. The YAML is **not** read for an agent id — same foot-gun
//! rationale as the previous tenant-resolution rule.

use std::path::PathBuf;
use std::sync::Arc;

use agentum_identity_schema::AgentSchema;
use anyhow::{anyhow, Context, Result};
use clap::{Args, Subcommand};
use serde::Deserialize;

use crate::api_client::ApiClient;
use crate::output::{print_json, print_table, OutputFormat};

#[derive(Debug, Subcommand)]
pub enum SchemaCmd {
    /// Validate a tenant schema YAML locally (no API call).
    Validate(ValidateArgs),
    /// Push a tenant schema to the API (creates a new version, or
    /// idempotently re-applies an existing one).
    Push(PushArgs),
    /// Pull the live (or a specific version of the) tenant schema.
    ///
    /// Output is YAML by default; pass the global `--output json` flag
    /// to dump the raw server response instead.
    Pull(PullArgs),
    /// List schema version history.
    History(HistoryArgs),
}

#[derive(Debug, Args)]
pub struct ValidateArgs {
    /// Path to a tenant-schema YAML file.
    pub file: PathBuf,
}

#[derive(Debug, Args)]
pub struct PushArgs {
    /// Path to the agent-schema YAML file to install.
    pub file: PathBuf,
    /// Validate against the server (parse + Cedar policy diagnostics)
    /// without applying the schema.
    #[arg(long)]
    pub dry_run: bool,
    /// Agent UUID — required. Overrides `AGENTUM_AGENT_ID`.
    #[arg(long = "agent")]
    pub agent: Option<String>,
    /// Allow the install to drop `dim_<name>` columns even
    /// when the audit store contains non-empty data within the tier
    /// retention window.
    #[arg(long)]
    pub allow_data_loss: bool,
}

#[derive(Debug, Args)]
pub struct PullArgs {
    /// Specific schema version to fetch. Default: the live schema
    /// (server defaults `live=true`).
    #[arg(long)]
    pub version: Option<i32>,
    /// Write the pulled YAML to this file instead of stdout.
    #[arg(short, long = "output-file")]
    pub output_file: Option<PathBuf>,
    /// Agent UUID — required. Overrides `AGENTUM_AGENT_ID`.
    #[arg(long = "agent")]
    pub agent: Option<String>,
}

#[derive(Debug, Args)]
pub struct HistoryArgs {
    /// Maximum number of versions to list. The server clamps to
    /// `[1, 200]`; the CLI does not pre-validate.
    #[arg(long, default_value_t = 20)]
    pub limit: u32,
    /// Agent UUID — required. Overrides `AGENTUM_AGENT_ID`.
    #[arg(long = "agent")]
    pub agent: Option<String>,
}

/// `output_explicit` is `true` when the user passed `--output` on the
/// command line. `pull` uses it to default to YAML body output (Table
/// mode) when the global flag was left at its default; every other
/// subcommand ignores it and uses `fmt` as given.
pub async fn run(
    cmd: SchemaCmd,
    client: Arc<ApiClient>,
    fmt: OutputFormat,
    output_explicit: bool,
) -> Result<()> {
    match cmd {
        SchemaCmd::Validate(args) => validate(args),
        SchemaCmd::Push(args) => push(args, client, fmt).await,
        SchemaCmd::Pull(args) => {
            // `pull` is the one subcommand whose natural body format is
            // YAML, not JSON. When the user did NOT pass `--output`, force
            // Table → YAML. Passing `--output json` explicitly still opts
            // into the JSON envelope.
            let effective = if output_explicit {
                fmt
            } else {
                OutputFormat::Table
            };
            pull(args, client, effective).await
        }
        SchemaCmd::History(args) => history(args, client, fmt).await,
    }
}

// ─── agent resolution ──────────────────────────────────────────────────

/// Three-tier agent resolution:
/// 1. `--agent <id>` flag (explicit, wins everything).
/// 2. `AGENTUM_AGENT_ID` env var.
/// 3. `agent_id` from `.lupid-state.json` discovered by walking cwd
///    upward (written by `lupid revision push`).
///
/// Empty / whitespace-only values at tiers 1 and 2 are treated as
/// missing so callers can fall through. `validate` doesn't call this
/// at all (it's local-only YAML parsing).
fn resolve_agent(flag: Option<String>) -> Result<String> {
    if let Some(t) = flag {
        let t = t.trim().to_string();
        if !t.is_empty() {
            return Ok(t);
        }
    }
    if let Ok(t) = std::env::var("AGENTUM_AGENT_ID") {
        if !t.trim().is_empty() {
            return Ok(t.trim().to_string());
        }
    }
    if let Some(state) = crate::state::load_from_cwd() {
        if let Some(aid) = state.agent_id {
            return Ok(aid.to_string());
        }
    }
    Err(anyhow!(
        "agent required: pass --agent <id>, set AGENTUM_AGENT_ID, \
         or run `lupid revision push` in this directory to create .lupid-state.json"
    ))
}

// ─── validate (local) ─────────────────────────────────────────────────

fn validate(args: ValidateArgs) -> Result<()> {
    let yaml = std::fs::read_to_string(&args.file)
        .with_context(|| format!("read {}", args.file.display()))?;
    match AgentSchema::parse(&yaml) {
        Ok(s) => {
            println!(
                "schema valid ({} dimensions, scoping: {})",
                s.dimensions.len(),
                s.scoping_dimension.as_deref().unwrap_or("<none>"),
            );
            Ok(())
        }
        Err(e) => {
            eprintln!("schema invalid: {e}");
            std::process::exit(2);
        }
    }
}

// ─── push ─────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct InstallResponse {
    version: i32,
    applied_at: String,
    #[serde(default)]
    added_columns: Vec<String>,
    previous_version: Option<i32>,
    /// Server reports the `dim_<name>` columns that were
    /// dropped on this install (either cleanly, or because the
    /// operator passed `--allow-data-loss`). Skipped from the server
    /// response when empty, hence `#[serde(default)]`.
    #[serde(default)]
    dropped_columns: Vec<String>,
}

async fn push(args: PushArgs, client: Arc<ApiClient>, fmt: OutputFormat) -> Result<()> {
    let agent = resolve_agent(args.agent)?;
    let yaml = std::fs::read_to_string(&args.file)
        .with_context(|| format!("read {}", args.file.display()))?;

    // Local parse + validate first — fail fast before the network call.
    AgentSchema::parse(&yaml).map_err(|e| anyhow!("local validation failed: {e}"))?;

    // Convert YAML → JSON Value for transport. The server's
    // `Json<InstallRequest>` extractor parses `definition` via
    // `AgentSchema::parse_value`.
    let definition: serde_json::Value = serde_yaml::from_str(&yaml)
        .context("yaml parses locally but cannot be transcoded to a JSON value")?;

    if args.dry_run {
        let body = serde_json::json!({
            "definition": definition,
            "policy_text": serde_json::Value::Null,
        });
        let resp = client
            .send_json(
                client
                    .post(&format!("agents/{agent}/schema/validate"))
                    .json(&body),
            )
            .await?;
        // The validate endpoint always returns 200; the `valid` boolean
        // tells us whether install would succeed.
        let valid = resp.get("valid").and_then(|v| v.as_bool()).unwrap_or(false);
        if fmt == OutputFormat::Table {
            let mut rows: Vec<Vec<String>> = vec![vec!["valid".into(), valid.to_string()]];
            if let Some(errs) = resp.get("schema_errors").and_then(|v| v.as_array()) {
                for (i, e) in errs.iter().enumerate() {
                    rows.push(vec![
                        format!("schema_error[{i}]"),
                        e.as_str().unwrap_or("").to_string(),
                    ]);
                }
            }
            if let Some(diags) = resp.get("policy_diagnostics").and_then(|v| v.as_array()) {
                for (i, d) in diags.iter().enumerate() {
                    rows.push(vec![format!("policy_diagnostic[{i}]"), d.to_string()]);
                }
            }
            print_table(&["field", "value"], rows);
        } else {
            print_json(&resp);
        }
        if !valid {
            std::process::exit(2);
        }
        return Ok(());
    }

    let body = serde_json::json!({
        "definition": definition,
        "manifest_revision_id": serde_json::Value::Null,
        "allow_data_loss": args.allow_data_loss,
    });
    if args.allow_data_loss {
        // One-line warning on stderr so the operator's terminal logs it
        // (CI also captures it). No interactive prompt — CI uses this
        // flag and would hang on a confirmation gate.
        eprintln!(
            "warning: --allow-data-loss is enabled; the server may drop dim columns \
             that still hold audit data within the retention window"
        );
    }
    let resp = client
        .send_json(client.post(&format!("agents/{agent}/schema")).json(&body))
        .await?;

    if fmt == OutputFormat::Table {
        let parsed: InstallResponse = serde_json::from_value(resp.clone())
            .context("server returned an unexpected install-response shape")?;
        let mut rows: Vec<Vec<String>> = vec![
            vec!["version".into(), parsed.version.to_string()],
            vec!["applied_at".into(), parsed.applied_at],
            vec![
                "previous_version".into(),
                parsed
                    .previous_version
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "<none>".into()),
            ],
            vec![
                "added_columns".into(),
                if parsed.added_columns.is_empty() {
                    "<none>".into()
                } else {
                    parsed.added_columns.join(", ")
                },
            ],
            // Surface the columns the server retired. Parallel
            // shape to `added_columns` so an operator scanning the table
            // sees both sides of the install delta. Server omits the
            // field on the wire when empty (skip_serializing_if).
            vec![
                "dropped_columns".into(),
                if parsed.dropped_columns.is_empty() {
                    "<none>".into()
                } else {
                    parsed.dropped_columns.join(", ")
                },
            ],
        ];
        if parsed.added_columns.is_empty()
            && parsed.dropped_columns.is_empty()
            && parsed.previous_version.is_some()
        {
            rows.push(vec![
                "note".into(),
                "idempotent re-install (no schema change)".into(),
            ]);
        }
        print_table(&["field", "value"], rows);
    } else {
        print_json(&resp);
    }
    Ok(())
}

// ─── pull ─────────────────────────────────────────────────────────────

async fn pull(args: PullArgs, client: Arc<ApiClient>, fmt: OutputFormat) -> Result<()> {
    let agent = resolve_agent(args.agent)?;
    let path = match args.version {
        Some(v) => format!("agents/{agent}/schema?version={v}"),
        // Default: no query — server defaults `live=true`. NEVER send
        // `?live=false`; the server returns 422 by design (typo guard).
        None => format!("agents/{agent}/schema"),
    };
    let resp = client.send_json(client.get(&path)).await?;

    if fmt == OutputFormat::Json {
        // JSON mode: dump the raw server response verbatim.
        if let Some(file) = args.output_file {
            std::fs::write(&file, serde_json::to_string_pretty(&resp)?)
                .with_context(|| format!("write {}", file.display()))?;
        } else {
            print_json(&resp);
        }
        return Ok(());
    }

    // Table mode → YAML output. The server stores the canonical JSON
    // form of the definition; re-emit as YAML for operator-friendly
    // diffs. Cosmetic differences from the originally-pushed YAML are
    // expected and documented in --help.
    let definition = resp
        .get("definition")
        .ok_or_else(|| anyhow!("server response missing `definition` field"))?;
    let yaml = serde_yaml::to_string(definition)
        .context("failed to serialise schema definition to YAML")?;

    if let Some(file) = args.output_file {
        std::fs::write(&file, &yaml).with_context(|| format!("write {}", file.display()))?;
    } else {
        print!("{yaml}");
    }
    Ok(())
}

// ─── history ──────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct HistoryEntry {
    version: i32,
    #[serde(default)]
    scoping_dimension: Option<String>,
    created_at: String,
    #[serde(default)]
    applied_at: Option<String>,
    #[serde(default)]
    retired_at: Option<String>,
}

#[derive(Debug, Deserialize)]
struct HistoryResponse {
    #[serde(default)]
    entries: Vec<HistoryEntry>,
}

async fn history(args: HistoryArgs, client: Arc<ApiClient>, fmt: OutputFormat) -> Result<()> {
    let agent = resolve_agent(args.agent)?;
    let path = format!("agents/{agent}/schema/history?limit={}", args.limit);
    let resp = client.send_json(client.get(&path)).await?;

    if fmt == OutputFormat::Table {
        let parsed: HistoryResponse = serde_json::from_value(resp.clone())
            .context("server returned an unexpected history-response shape")?;
        if parsed.entries.is_empty() {
            println!("(no schema versions for agent {agent})");
            return Ok(());
        }
        let rows: Vec<Vec<String>> = parsed
            .entries
            .into_iter()
            .map(|e| {
                vec![
                    e.version.to_string(),
                    e.scoping_dimension.unwrap_or_else(|| "<none>".into()),
                    e.created_at,
                    e.applied_at.unwrap_or_else(|| "<none>".into()),
                    e.retired_at.unwrap_or_else(|| "<none>".into()),
                ]
            })
            .collect();
        print_table(
            &[
                "version",
                "scoping_dimension",
                "created_at",
                "applied_at",
                "retired_at",
            ],
            rows,
        );
    } else {
        print_json(&resp);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    // Serialise tests that read/write the AGENTUM_AGENT_ID env var so
    // they don't race when cargo runs them in parallel threads.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn resolve_agent_flag_wins_over_env() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::set_var("AGENTUM_AGENT_ID", "from-env");
        let resolved = resolve_agent(Some("from-flag".into())).unwrap();
        assert_eq!(resolved, "from-flag");
        std::env::remove_var("AGENTUM_AGENT_ID");
    }

    #[test]
    fn resolve_agent_falls_back_to_env() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::set_var("AGENTUM_AGENT_ID", "env-agent");
        let resolved = resolve_agent(None).unwrap();
        assert_eq!(resolved, "env-agent");
        std::env::remove_var("AGENTUM_AGENT_ID");
    }

    #[test]
    fn resolve_agent_errors_when_unset() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::remove_var("AGENTUM_AGENT_ID");
        let err = resolve_agent(None).unwrap_err();
        assert!(err.to_string().contains("agent required"));
    }

    #[test]
    fn resolve_agent_treats_empty_flag_as_missing() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::set_var("AGENTUM_AGENT_ID", "env-agent");
        let resolved = resolve_agent(Some("   ".into())).unwrap();
        assert_eq!(resolved, "env-agent");
        std::env::remove_var("AGENTUM_AGENT_ID");
    }

    #[test]
    fn schema_cmd_variants_compile() {
        let _v = SchemaCmd::Validate(ValidateArgs {
            file: PathBuf::from("/tmp/x.yaml"),
        });
        let _p = SchemaCmd::Push(PushArgs {
            file: PathBuf::from("/tmp/x.yaml"),
            dry_run: false,
            agent: None,
            allow_data_loss: false,
        });
        let _pl = SchemaCmd::Pull(PullArgs {
            version: None,
            output_file: None,
            agent: None,
        });
        let _h = SchemaCmd::History(HistoryArgs {
            limit: 20,
            agent: None,
        });
    }
}
