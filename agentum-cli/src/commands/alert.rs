use std::sync::Arc;

use anyhow::Result;
use clap::Subcommand;

use agentum_sdk::AgentumClient;

use crate::api_client::ApiClient;
use crate::output::{colorize_severity, print_json, print_table, OutputFormat};

#[derive(Debug, Subcommand)]
pub enum AlertCmd {
    /// List alerts, optionally filtered
    List {
        #[arg(long)]
        agent_id: Option<String>,
        #[arg(long)]
        severity: Option<String>,
        #[arg(long, default_value = "100")]
        limit: u32,
    },
    /// Acknowledge an alert
    Ack {
        alert_id: String,
        /// Operator name or email acknowledging the alert
        #[arg(long)]
        acked_by: Option<String>,
    },
    /// Stream live alerts via SSE (press Ctrl-C to stop)
    Watch,
    /// Show the dead-letter queue (failed alert deliveries)
    Dlq,
}

pub async fn run(
    cmd: AlertCmd,
    client: Arc<AgentumClient>,
    api: Arc<ApiClient>,
    fmt: OutputFormat,
) -> Result<()> {
    match cmd {
        AlertCmd::List {
            agent_id,
            severity,
            limit,
        } => {
            // The SDK list_alerts() has no filter params; use ApiClient for filtered requests
            let mut path = format!("alerts?limit={limit}");
            if let Some(a) = &agent_id {
                path.push_str(&format!("&agent_id={a}"));
            }
            if let Some(s) = &severity {
                path.push_str(&format!("&severity={s}"));
            }
            let json = api.send_json(api.get(&path)).await?;
            let alerts = json["alerts"]
                .as_array()
                .cloned()
                .or_else(|| json.as_array().cloned())
                .unwrap_or_default();
            if alerts.is_empty() {
                println!("No alerts found.");
                return Ok(());
            }
            if fmt == OutputFormat::Table {
                let rows = alerts
                    .iter()
                    .map(|a| {
                        vec![
                            a["alert_id"].as_str().unwrap_or("").to_string(),
                            a["ts"].as_str().unwrap_or("").to_string(),
                            a["agent_id"].as_str().unwrap_or("").to_string(),
                            colorize_severity(a["severity"].as_str().unwrap_or("")),
                            a["title"].as_str().unwrap_or("").to_string(),
                            a["acked"]
                                .as_bool()
                                .map(|b| if b { "yes" } else { "no" })
                                .unwrap_or("no")
                                .to_string(),
                        ]
                    })
                    .collect();
                print_table(
                    &["alert_id", "ts", "agent_id", "severity", "title", "acked"],
                    rows,
                );
            } else {
                print_json(&json);
            }
        }
        AlertCmd::Ack { alert_id, acked_by } => {
            let r = client.ack_alert(&alert_id, acked_by.as_deref()).await?;
            if fmt == OutputFormat::Table {
                print_table(
                    &["field", "value"],
                    vec![
                        vec!["alert_id".into(), r.alert_id.clone()],
                        vec!["acked".into(), r.acked.to_string()],
                    ],
                );
            } else {
                let v = serde_json::to_value(&r)?;
                print_json(&v);
            }
        }
        AlertCmd::Watch => {
            println!("Watching alert stream (Ctrl-C to stop)...");
            let url = format!("{}/api/v1/alerts/stream", api.base_url());
            let resp = api.build_get_request(&url).send().await?;
            stream_sse(resp).await?;
        }
        AlertCmd::Dlq => {
            let json = api.send_json(api.get("alerts/dlq")).await?;
            print_json(&json);
        }
    }
    Ok(())
}

async fn stream_sse(mut resp: reqwest::Response) -> Result<()> {
    let mut buf = String::new();
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("\nStopped.");
                break;
            }
            chunk = resp.chunk() => {
                match chunk? {
                    None => break,
                    Some(bytes) => {
                        buf.push_str(&String::from_utf8_lossy(&bytes));
                        while let Some(pos) = buf.find('\n') {
                            let line = buf[..pos].trim_end_matches('\r').to_string();
                            buf.drain(..=pos);
                            if let Some(data) = line.strip_prefix("data:") {
                                println!("{}", data.trim());
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alert_cmd_variants_compile() {
        let _list = AlertCmd::List {
            agent_id: None,
            severity: None,
            limit: 100,
        };
        let _ack = AlertCmd::Ack {
            alert_id: "a-1".into(),
            acked_by: None,
        };
        let _watch = AlertCmd::Watch;
        let _dlq = AlertCmd::Dlq;
    }

    #[test]
    fn list_url_includes_severity_filter() {
        let mut path = "alerts?limit=100".to_string();
        let severity = Some("critical".to_string());
        if let Some(s) = &severity {
            path.push_str(&format!("&severity={s}"));
        }
        assert!(path.contains("severity=critical"));
    }

    #[test]
    fn list_url_includes_agent_id_filter() {
        let mut path = "alerts?limit=100".to_string();
        let agent_id = Some("a-1".to_string());
        if let Some(a) = &agent_id {
            path.push_str(&format!("&agent_id={a}"));
        }
        assert!(path.contains("agent_id=a-1"));
    }
}
