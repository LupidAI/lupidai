use std::sync::Arc;

use anyhow::Result;
use clap::Subcommand;

use agentum_sdk::AgentumClient;

use crate::api_client::ApiClient;
use crate::output::{print_json, print_table, OutputFormat};

#[derive(Debug, Subcommand)]
pub enum PolicyCmd {
    /// List all Cedar policy files on the server
    List,
    /// Print the Cedar policy for a specific agent
    Get {
        /// Agent UUID
        agent_id: String,
    },
    /// Upload a Cedar policy file for a specific agent
    Set {
        /// Agent UUID
        agent_id: String,
        /// Path to the local .cedar file to upload
        file: String,
    },
    /// Load (bulk upload) Cedar policy files from a directory
    Load {
        /// Path to directory containing .cedar files (filename stem = agent_id)
        dir: String,
    },
    /// Simulate a policy decision
    Simulate {
        #[arg(long)]
        agent_id: String,
        #[arg(long)]
        action: String,
        #[arg(long)]
        resource: String,
    },
    /// Hot-reload Cedar policies from the canonical Postgres store
    /// across the API process(es). Cross-replica fan-out is automatic
    /// via the `cedar_policies` DB trigger; this command is mainly for
    /// manual re-warming after a backup restore.
    Reload,
    /// R23: validate a Cedar file against the policy schema and the
    /// agent's overlay (identity dimensions, tool descriptors), or report
    /// every stored policy of a tenant (`--all-agents --tenant <id>`).
    Validate {
        /// Path to the .cedar file (not with `--all-agents`).
        file: Option<String>,
        #[arg(long)]
        agent_id: Option<String>,
        /// Report every stored policy of `--tenant`.
        #[arg(long)]
        all_agents: bool,
        #[arg(long)]
        tenant: Option<String>,
    },
    /// R23 §8.2: convert Gate-3 device rows (argument regexes, tool lists)
    /// to Cedar. Dry run by default; `--propose` creates one revision per
    /// agent; `--finalize` stops shipping the rows to engines.
    MigrateGate3 {
        #[arg(long)]
        tenant: Option<String>,
        /// Convert the global 'gateway' row for every agent of this tenant.
        #[arg(long)]
        gateway_tenant: Option<String>,
        #[arg(long, conflicts_with_all = ["finalize", "finalize_gateway"])]
        propose: bool,
        #[arg(long, conflicts_with = "finalize_gateway")]
        finalize: bool,
        /// Finalize the deployment-wide 'gateway' row (SuperAdmin; every
        /// tenant whose agents fall back to it must have converted it).
        #[arg(long)]
        finalize_gateway: bool,
        /// Finalize although some rules could not be converted (they stop
        /// being enforced; read the dry-run report first).
        #[arg(long)]
        accept_unconverted: bool,
        /// First engine version built with R23 (required by `--finalize`):
        /// `2.1.0` for release engines (the engine release build); every
        /// older engine reports `2.0.0`.
        #[arg(long)]
        min_engine_version: Option<String>,
        /// Only report (the default). Refused together with `--propose`,
        /// `--finalize` or `--finalize-gateway`, which change state.
        #[arg(long, conflicts_with_all = ["propose", "finalize", "finalize_gateway"])]
        dry_run: bool,
    },
}

/// What `lupid policy migrate-gate3` asks for.
#[derive(Debug, Default, Clone, Copy)]
pub struct MigrateGate3Steps {
    pub propose: bool,
    pub finalize: bool,
    pub finalize_gateway: bool,
    pub accept_unconverted: bool,
}

/// The request body of `POST /admin/policy/migrate-gate3`.
pub fn migrate_gate3_body(
    tenant: Option<&str>,
    gateway_tenant: Option<&str>,
    steps: MigrateGate3Steps,
    min_engine_version: Option<&str>,
) -> serde_json::Value {
    serde_json::json!({
        "tenant_id": tenant,
        "gateway_tenant": gateway_tenant,
        "propose": steps.propose,
        "finalize": steps.finalize,
        "finalize_gateway": steps.finalize_gateway,
        "accept_unconverted": steps.accept_unconverted,
        "min_engine_version": min_engine_version,
    })
}

pub async fn run(
    cmd: PolicyCmd,
    client: Arc<AgentumClient>,
    api: Arc<ApiClient>,
    fmt: OutputFormat,
) -> Result<()> {
    match cmd {
        PolicyCmd::List => {
            let json = api.send_json(api.get("policies")).await?;
            let policies = json["policies"].as_array().cloned().unwrap_or_default();
            if policies.is_empty() {
                println!("No Cedar policy files found.");
                return Ok(());
            }
            if fmt == OutputFormat::Table {
                let rows = policies
                    .iter()
                    .map(|p| {
                        vec![
                            p["name"].as_str().unwrap_or("?").to_string(),
                            p["size_bytes"].as_u64().unwrap_or(0).to_string(),
                        ]
                    })
                    .collect();
                print_table(&["policy_file", "size_bytes"], rows);
            } else {
                print_json(&json);
            }
        }
        PolicyCmd::Get { agent_id } => {
            let json = api
                .send_json(api.get(&format!("policies/{agent_id}")))
                .await?;
            match json["policy"].as_str() {
                Some(content) => println!("{content}"),
                None => println!("(no policy found for agent {agent_id})"),
            }
        }
        PolicyCmd::Set { agent_id, file } => {
            let content = std::fs::read_to_string(&file)
                .map_err(|e| anyhow::anyhow!("cannot read {file}: {e}"))?;
            let body = serde_json::json!({"policy": content});
            let json = api
                .send_json(api.put(&format!("policies/{agent_id}")).json(&body))
                .await?;
            print_json(&json);
        }
        PolicyCmd::Load { dir } => {
            let entries = std::fs::read_dir(&dir)
                .map_err(|e| anyhow::anyhow!("cannot read dir {dir}: {e}"))?;
            let mut loaded = 0u32;
            let mut errors = 0u32;
            for entry in entries {
                let entry = entry?;
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("cedar") {
                    continue;
                }
                let stem = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_string();
                let content = match std::fs::read_to_string(&path) {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("  error reading {}: {e}", path.display());
                        errors += 1;
                        continue;
                    }
                };
                let body = serde_json::json!({"policy": content});
                match api
                    .send_json(api.put(&format!("policies/{stem}")).json(&body))
                    .await
                {
                    Ok(_) => {
                        println!("  loaded {} → agent {stem}", path.display());
                        loaded += 1;
                    }
                    Err(e) => {
                        eprintln!("  error loading {stem}: {e}");
                        errors += 1;
                    }
                }
            }
            println!("Done. {loaded} loaded, {errors} errors.");
        }
        PolicyCmd::Simulate {
            agent_id,
            action,
            resource,
        } => {
            let resp = client
                .simulate_policy(&agent_id, &action, &resource)
                .await?;
            if fmt == OutputFormat::Table {
                let mut rows = vec![vec!["outcome".into(), resp.outcome.clone()]];
                if let Some(rule) = &resp.rule_id {
                    rows.push(vec!["rule_id".into(), rule.clone()]);
                }
                if let Some(reason) = &resp.reason {
                    rows.push(vec!["reason".into(), reason.clone()]);
                }
                print_table(&["field", "value"], rows);
            } else {
                let v = serde_json::json!({
                    "outcome": resp.outcome,
                    "rule_id": resp.rule_id,
                    "reason": resp.reason,
                });
                print_json(&v);
            }
        }
        PolicyCmd::Reload => {
            let json = api.send_json(api.post("policies/reload")).await?;
            print_json(&json);
        }
        PolicyCmd::Validate {
            file,
            agent_id,
            all_agents,
            tenant,
        } => {
            if all_agents {
                let tenant =
                    tenant.ok_or_else(|| anyhow::anyhow!("--all-agents needs --tenant <id>"))?;
                let json = api
                    .send_json(api.get(&format!("tenants/{tenant}/policy-validation-report")))
                    .await?;
                print_json(&json);
            } else {
                let file = file.ok_or_else(|| anyhow::anyhow!("a .cedar file is required"))?;
                let agent_id = agent_id.ok_or_else(|| anyhow::anyhow!("--agent-id is required"))?;
                let content = std::fs::read_to_string(&file)
                    .map_err(|e| anyhow::anyhow!("cannot read {file}: {e}"))?;
                let body = serde_json::json!({ "agent_id": agent_id, "policy": content });
                let json = api
                    .send_json(api.post("policy-schema/validate").json(&body))
                    .await?;
                print_json(&json);
                if json["valid"].as_bool() == Some(false) {
                    anyhow::bail!("the policy has schema errors");
                }
            }
        }
        PolicyCmd::MigrateGate3 {
            tenant,
            gateway_tenant,
            propose,
            finalize,
            finalize_gateway,
            accept_unconverted,
            min_engine_version,
            dry_run: _,
        } => {
            let body = migrate_gate3_body(
                tenant.as_deref(),
                gateway_tenant.as_deref(),
                MigrateGate3Steps {
                    propose,
                    finalize,
                    finalize_gateway,
                    accept_unconverted,
                },
                min_engine_version.as_deref(),
            );
            let json = api
                .send_json(api.post("admin/policy/migrate-gate3").json(&body))
                .await?;
            print_json(&json);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_cmd_variants_compile() {
        let _list = PolicyCmd::List;
        let _get = PolicyCmd::Get {
            agent_id: "uuid".into(),
        };
        let _set = PolicyCmd::Set {
            agent_id: "uuid".into(),
            file: "/tmp/p.cedar".into(),
        };
        let _load = PolicyCmd::Load {
            dir: "/tmp/policies".into(),
        };
        let _sim = PolicyCmd::Simulate {
            agent_id: "uuid".into(),
            action: "http.get".into(),
            resource: "api.openai.com".into(),
        };
        let _reload = PolicyCmd::Reload;
    }

    #[test]
    fn r23_policy_subcommands_parse() {
        use clap::Parser;
        #[derive(Parser)]
        struct Cli {
            #[command(subcommand)]
            cmd: PolicyCmd,
        }
        let cli = Cli::parse_from(["x", "validate", "p.cedar", "--agent-id", "a1"]);
        assert!(matches!(
            cli.cmd,
            PolicyCmd::Validate {
                file: Some(_),
                agent_id: Some(_),
                all_agents: false,
                ..
            }
        ));
        let cli = Cli::parse_from(["x", "migrate-gate3", "--propose", "--gateway-tenant", "t1"]);
        match cli.cmd {
            PolicyCmd::MigrateGate3 {
                propose,
                finalize,
                gateway_tenant,
                ..
            } => {
                assert!(propose && !finalize);
                assert_eq!(gateway_tenant.as_deref(), Some("t1"));
            }
            other => panic!("{other:?}"),
        }
        assert!(Cli::try_parse_from(["x", "migrate-gate3", "--propose", "--finalize"]).is_err());
        // `--dry-run` never proposes or finalizes.
        for step in ["--propose", "--finalize", "--finalize-gateway"] {
            assert!(
                Cli::try_parse_from(["x", "migrate-gate3", "--dry-run", step]).is_err(),
                "--dry-run {step}"
            );
        }
        assert!(Cli::try_parse_from(["x", "migrate-gate3", "--dry-run"]).is_ok());
        let body = migrate_gate3_body(
            Some("t"),
            None,
            MigrateGate3Steps {
                finalize: true,
                accept_unconverted: true,
                ..MigrateGate3Steps::default()
            },
            Some("2.3.0"),
        );
        assert_eq!(body["finalize"], true);
        assert_eq!(body["accept_unconverted"], true);
        assert_eq!(body["finalize_gateway"], false);
        assert_eq!(body["min_engine_version"], "2.3.0");
    }

    #[test]
    fn load_cmd_variant_compiles() {
        let _load = PolicyCmd::Load {
            dir: "/tmp/policies".into(),
        };
    }
}
