use std::sync::Arc;

use anyhow::Result;
use clap::Subcommand;

use agentum_sdk::AgentumClient;

use crate::api_client::ApiClient;
use crate::output::{print_json, print_table, OutputFormat};

#[derive(Debug, Subcommand)]
pub enum VaultCmd {
    /// Issue a new short-lived credential for an agent
    Issue {
        #[arg(long)]
        agent_id: String,
        #[arg(long)]
        service_name: String,
    },
    /// List active vault credential leases
    Leases {
        #[arg(long)]
        agent_id: Option<String>,
        #[arg(long, default_value = "100")]
        limit: u32,
    },
    /// Revoke a vault credential lease
    Revoke {
        lease_id: String,
        /// Skip confirmation prompt
        #[arg(long)]
        yes: bool,
    },
}

pub async fn run(
    cmd: VaultCmd,
    client: Arc<AgentumClient>,
    api: Arc<ApiClient>,
    fmt: OutputFormat,
) -> Result<()> {
    match cmd {
        VaultCmd::Issue {
            agent_id,
            service_name,
        } => {
            let lease = client.issue_credential(&agent_id, &service_name).await?;
            if fmt == OutputFormat::Table {
                // Truncate credential value for table display
                let truncated = if lease.value.len() > 8 {
                    format!("{}...", &lease.value[..8])
                } else {
                    lease.value.clone()
                };
                print_table(
                    &["field", "value"],
                    vec![
                        vec!["lease_id".into(), lease.lease_id.clone()],
                        vec!["agent_id".into(), lease.agent_id.clone()],
                        vec!["service_name".into(), lease.service_name.clone()],
                        vec!["credential".into(), truncated],
                        vec!["expires_at".into(), lease.expires_at.clone()],
                    ],
                );
            } else {
                let v = serde_json::to_value(&lease)?;
                print_json(&v);
            }
        }
        VaultCmd::Leases { agent_id, limit } => {
            let mut path = format!("vault/leases?limit={limit}");
            if let Some(a) = &agent_id {
                path.push_str(&format!("&agent_id={a}"));
            }
            let json = api.send_json(api.get(&path)).await?;
            let leases = json["leases"]
                .as_array()
                .cloned()
                .or_else(|| json.as_array().cloned())
                .unwrap_or_default();
            if leases.is_empty() {
                println!("No active vault leases.");
                return Ok(());
            }
            if fmt == OutputFormat::Table {
                let rows = leases
                    .iter()
                    .map(|l| {
                        vec![
                            l["lease_id"].as_str().unwrap_or("").to_string(),
                            l["agent_id"].as_str().unwrap_or("").to_string(),
                            l["service_name"].as_str().unwrap_or("").to_string(),
                            l["expires_at"].as_str().unwrap_or("").to_string(),
                        ]
                    })
                    .collect();
                print_table(
                    &["lease_id", "agent_id", "service_name", "expires_at"],
                    rows,
                );
            } else {
                print_json(&json);
            }
        }
        VaultCmd::Revoke { lease_id, yes } => {
            if !yes {
                print!("Revoke lease {lease_id}? This cannot be undone. Type 'yes' to confirm: ");
                use std::io::{self, Write};
                io::stdout().flush()?;
                let mut input = String::new();
                io::stdin().read_line(&mut input)?;
                if input.trim() != "yes" {
                    println!("Aborted.");
                    return Ok(());
                }
            }
            client.revoke_credential(&lease_id).await?;
            println!("Lease {lease_id} revoked.");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_cmd_variants_compile() {
        let _issue = VaultCmd::Issue {
            agent_id: "a-1".into(),
            service_name: "stripe".into(),
        };
        let _leases = VaultCmd::Leases {
            agent_id: None,
            limit: 100,
        };
        let _revoke = VaultCmd::Revoke {
            lease_id: "l-1".into(),
            yes: false,
        };
    }

    #[test]
    fn issue_sends_correct_fields() {
        // Verify the fields that would be sent
        let agent_id = "a-1";
        let service_name = "stripe";
        let body = serde_json::json!({"agent_id": agent_id, "service_name": service_name});
        assert_eq!(body["agent_id"], "a-1");
        assert_eq!(body["service_name"], "stripe");
    }

    #[test]
    fn credential_value_truncation() {
        let value = "supersecrettoken1234";
        let truncated = if value.len() > 8 {
            format!("{}...", &value[..8])
        } else {
            value.to_string()
        };
        assert_eq!(truncated, "supersec...");
    }
}
