use std::sync::Arc;

use anyhow::Result;
use clap::Subcommand;

use agentum_sdk::AgentumClient;

use crate::output::{print_json, print_table, OutputFormat};

#[derive(Debug, Subcommand)]
pub enum ShadowCmd {
    /// List all detected shadow agents
    List,
    /// Promote a shadow agent to a registered agent
    Promote { shadow_id: String },
}

pub async fn run(cmd: ShadowCmd, client: Arc<AgentumClient>, fmt: OutputFormat) -> Result<()> {
    match cmd {
        ShadowCmd::List => {
            let agents = client.list_shadow_agents().await?;
            if agents.is_empty() {
                println!("No shadow agents detected.");
                return Ok(());
            }
            if fmt == OutputFormat::Table {
                let rows = agents
                    .iter()
                    .map(|a| {
                        vec![
                            a.shadow_id.clone(),
                            a.source_ip.clone().unwrap_or_else(|| "—".into()),
                            a.request_count.to_string(),
                            a.first_seen.clone(),
                            a.last_seen.clone(),
                        ]
                    })
                    .collect();
                print_table(
                    &[
                        "shadow_id",
                        "source_ip",
                        "requests",
                        "first_seen",
                        "last_seen",
                    ],
                    rows,
                );
            } else {
                let v = serde_json::to_value(&agents)?;
                print_json(&v);
            }
        }
        ShadowCmd::Promote { shadow_id } => {
            let resp = client.promote_shadow_agent(&shadow_id).await?;
            if fmt == OutputFormat::Table {
                print_table(
                    &["field", "value"],
                    vec![
                        vec!["agent_id".into(), resp.agent_id.clone()],
                        vec!["name".into(), resp.name.clone()],
                        vec!["status".into(), resp.status.clone()],
                    ],
                );
            } else {
                let v = serde_json::json!({
                    "agent_id": resp.agent_id,
                    "name": resp.name,
                    "status": resp.status,
                });
                print_json(&v);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shadow_cmd_variants_compile() {
        let _list = ShadowCmd::List;
        let _promote = ShadowCmd::Promote {
            shadow_id: "sh-1".into(),
        };
    }
}
