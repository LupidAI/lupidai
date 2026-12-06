use std::sync::Arc;

use anyhow::Result;
use clap::Subcommand;

use agentum_sdk::AgentumClient;

use crate::output::{colorize_status, print_json, print_table, OutputFormat};

#[derive(Debug, Subcommand)]
pub enum HealthCmd {
    /// Combined health check (database + subsystems)
    Check,
    /// Liveness probe — always returns 200 while the server process is running
    Live,
    /// Readiness probe — verifies database connectivity and all subsystems
    Ready,
}

pub async fn run(cmd: HealthCmd, client: Arc<AgentumClient>, fmt: OutputFormat) -> Result<()> {
    match cmd {
        HealthCmd::Check => {
            let resp = client.health().await?;
            if fmt == OutputFormat::Table {
                let status = colorize_status(&resp.status);
                let mut rows = vec![vec!["status".into(), status]];
                if let Some(v) = &resp.version {
                    rows.push(vec!["version".into(), v.clone()]);
                }
                if let Some(u) = resp.uptime_seconds {
                    rows.push(vec!["uptime_seconds".into(), u.to_string()]);
                }
                print_table(&["key", "value"], rows);
            } else {
                let v = serde_json::to_value(&resp)?;
                print_json(&v);
            }
        }
        HealthCmd::Live => {
            // Hit /health/live directly via the typed SDK base URL
            let url = format!("{}/health/live", client.base_url());
            let resp = reqwest::get(&url).await?;
            let status = resp.status();
            let body: serde_json::Value = resp.json().await.unwrap_or_default();
            if fmt == OutputFormat::Table {
                print_table(&["status"], vec![vec![status.as_str().to_string()]]);
            } else {
                print_json(&body);
            }
        }
        HealthCmd::Ready => {
            let url = format!("{}/health/ready", client.base_url());
            let resp = reqwest::get(&url).await?;
            let body: serde_json::Value = resp.json().await.unwrap_or_default();
            if fmt == OutputFormat::Table {
                let status = body["status"].as_str().unwrap_or("unknown");
                print_table(
                    &["key", "value"],
                    vec![vec!["status".into(), status.into()]],
                );
            } else {
                print_json(&body);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_cmd_variants_compile() {
        let _check = HealthCmd::Check;
        let _live = HealthCmd::Live;
        let _ready = HealthCmd::Ready;
    }
}
