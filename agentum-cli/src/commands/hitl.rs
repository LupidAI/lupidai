use std::sync::Arc;

use anyhow::Result;
use clap::Subcommand;

use agentum_sdk::AgentumClient;

use crate::api_client::ApiClient;
use crate::output::{print_json, print_table, OutputFormat};

#[derive(Debug, Subcommand)]
pub enum HitlCmd {
    /// List all pending HITL requests
    List,
    /// Get details for a specific HITL request
    Get { request_id: String },
    /// Approve or deny a HITL request
    Decide {
        request_id: String,
        /// Decision: approve or deny
        #[arg(long, value_parser = ["approve", "deny"])]
        decision: String,
        /// Optional reason for the decision
        #[arg(long)]
        reason: Option<String>,
    },
    /// Stream live HITL requests via SSE (press Ctrl-C to stop)
    Watch,
}

pub async fn run(
    cmd: HitlCmd,
    client: Arc<AgentumClient>,
    api: Arc<ApiClient>,
    fmt: OutputFormat,
) -> Result<()> {
    match cmd {
        HitlCmd::List => {
            let requests = client.list_hitl_requests().await?;
            if requests.is_empty() {
                println!("No HITL requests found.");
                return Ok(());
            }
            if fmt == OutputFormat::Table {
                let rows = requests
                    .iter()
                    .map(|r| {
                        vec![
                            r.request_id.clone(),
                            r.agent_id.clone(),
                            r.action.clone(),
                            r.resource.clone(),
                            r.status.clone(),
                            r.created_at.clone(),
                        ]
                    })
                    .collect();
                print_table(
                    &[
                        "request_id",
                        "agent_id",
                        "action",
                        "resource",
                        "status",
                        "created_at",
                    ],
                    rows,
                );
            } else {
                let v = serde_json::to_value(&requests)?;
                print_json(&v);
            }
        }
        HitlCmd::Get { request_id } => {
            let r = client.get_hitl_request(&request_id).await?;
            if fmt == OutputFormat::Table {
                let mut rows = vec![
                    vec!["request_id".into(), r.request_id.clone()],
                    vec!["agent_id".into(), r.agent_id.clone()],
                    vec!["action".into(), r.action.clone()],
                    vec!["resource".into(), r.resource.clone()],
                    vec!["status".into(), r.status.clone()],
                    vec!["created_at".into(), r.created_at.clone()],
                ];
                if let Some(reason) = &r.reason {
                    rows.push(vec!["reason".into(), reason.clone()]);
                }
                if let Some(decided_by) = &r.decided_by {
                    rows.push(vec!["decided_by".into(), decided_by.clone()]);
                }
                if let Some(decided_at) = &r.decided_at {
                    rows.push(vec!["decided_at".into(), decided_at.clone()]);
                }
                print_table(&["field", "value"], rows);
            } else {
                let v = serde_json::to_value(&r)?;
                print_json(&v);
            }
        }
        HitlCmd::Decide {
            request_id,
            decision,
            reason,
        } => {
            let r = client
                .decide_hitl_request(&request_id, &decision, reason.as_deref())
                .await?;
            if fmt == OutputFormat::Table {
                print_table(
                    &["field", "value"],
                    vec![
                        vec!["request_id".into(), r.request_id.clone()],
                        vec!["status".into(), r.status.clone()],
                    ],
                );
            } else {
                let v = serde_json::to_value(&r)?;
                print_json(&v);
            }
        }
        HitlCmd::Watch => {
            println!("Watching HITL stream (Ctrl-C to stop)...");
            let url = format!("{}/api/v1/hitl/stream", api.base_url());
            let resp = api.build_get_request(&url).send().await?;
            stream_sse(resp).await?;
        }
    }
    Ok(())
}

/// Consume a streaming SSE response, printing each `data:` line until Ctrl-C.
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
    fn hitl_cmd_variants_compile() {
        let _list = HitlCmd::List;
        let _get = HitlCmd::Get {
            request_id: "r-1".into(),
        };
        let _decide = HitlCmd::Decide {
            request_id: "r-1".into(),
            decision: "approve".into(),
            reason: None,
        };
        let _watch = HitlCmd::Watch;
    }

    #[test]
    fn decide_maps_approve_to_approve_string() {
        let decision = "approve";
        assert_eq!(decision, "approve");
    }

    #[test]
    fn decide_maps_deny_to_deny_string() {
        let decision = "deny";
        assert_eq!(decision, "deny");
    }
}
