use std::sync::Arc;

use anyhow::Result;
use clap::Subcommand;

use agentum_sdk::AgentumClient;

use crate::api_client::ApiClient;
use crate::output::{colorize_status, print_json, print_success, print_table, OutputFormat};

#[derive(Debug, Subcommand)]
pub enum SessionCmd {
    /// List all sessions (optionally filtered by agent)
    List {
        #[arg(long)]
        agent_id: Option<String>,
        #[arg(long, default_value = "50")]
        limit: u32,
        #[arg(long, default_value = "0")]
        offset: u32,
    },
    /// Get details for a specific session
    Get { session_id: String },
    /// End (terminate) a session
    End { session_id: String },
    /// Replay all audit events for a session in chronological order
    Replay { session_id: String },
}

pub async fn run(
    cmd: SessionCmd,
    client: Arc<AgentumClient>,
    api: Arc<ApiClient>,
    fmt: OutputFormat,
) -> Result<()> {
    match cmd {
        SessionCmd::List {
            agent_id,
            limit,
            offset,
        } => {
            // The SDK list_sessions() doesn't take query params, use ApiClient directly
            let mut path = format!("sessions?limit={limit}&offset={offset}");
            if let Some(a) = &agent_id {
                path.push_str(&format!("&agent_id={a}"));
            }
            let json = api.send_json(api.get(&path)).await?;
            if fmt == OutputFormat::Table {
                let sessions = json["sessions"]
                    .as_array()
                    .cloned()
                    .or_else(|| json.as_array().cloned())
                    .unwrap_or_default();
                let rows = sessions
                    .iter()
                    .map(|s| {
                        vec![
                            s["session_id"].as_str().unwrap_or("").to_string(),
                            s["agent_id"].as_str().unwrap_or("").to_string(),
                            colorize_status(s["status"].as_str().unwrap_or("active")),
                            s["started_at"].as_str().unwrap_or("").to_string(),
                            s["tenant_id"].as_str().unwrap_or("—").to_string(),
                        ]
                    })
                    .collect();
                print_table(
                    &[
                        "session_id",
                        "agent_id",
                        "status",
                        "started_at",
                        "tenant_id",
                    ],
                    rows,
                );
            } else {
                print_json(&json);
            }
        }
        SessionCmd::Get { session_id } => {
            let sess = client.get_session(&session_id).await?;
            if fmt == OutputFormat::Table {
                print_table(
                    &["field", "value"],
                    vec![
                        vec!["session_id".into(), sess.session_id.clone()],
                        vec!["agent_id".into(), sess.agent_id.clone()],
                        vec!["started_at".into(), sess.started_at.clone()],
                        vec![
                            "tenant_id".into(),
                            sess.tenant_id.clone().unwrap_or_else(|| "—".into()),
                        ],
                    ],
                );
            } else {
                let v = serde_json::json!({
                    "session_id": sess.session_id,
                    "agent_id": sess.agent_id,
                    "started_at": sess.started_at,
                    "tenant_id": sess.tenant_id,
                });
                print_json(&v);
            }
        }
        SessionCmd::End { session_id } => {
            client.end_session(&session_id).await?;
            print_success(&format!("Session {session_id} ended."));
        }
        SessionCmd::Replay { session_id } => {
            let json = api
                .send_json(api.get(&format!("sessions/{session_id}/replay")))
                .await?;
            if fmt == OutputFormat::Table {
                let events = json["events"]
                    .as_array()
                    .cloned()
                    .or_else(|| json.as_array().cloned())
                    .unwrap_or_default();
                let rows = events
                    .iter()
                    .enumerate()
                    .map(|(i, e)| {
                        vec![
                            (i + 1).to_string(),
                            e["ts"].as_str().unwrap_or("").to_string(),
                            e["event_type"].as_str().unwrap_or("").to_string(),
                            e["outcome"].as_str().unwrap_or("").to_string(),
                            e["tool"].as_str().unwrap_or("").to_string(),
                            e["resource"].as_str().unwrap_or("").to_string(),
                        ]
                    })
                    .collect();
                print_table(
                    &["#", "ts", "event_type", "outcome", "tool", "resource"],
                    rows,
                );
            } else {
                print_json(&json);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_cmd_variants_compile() {
        let _list = SessionCmd::List {
            agent_id: None,
            limit: 50,
            offset: 0,
        };
        let _get = SessionCmd::Get {
            session_id: "s-1".into(),
        };
        let _end = SessionCmd::End {
            session_id: "s-1".into(),
        };
        let _replay = SessionCmd::Replay {
            session_id: "s-1".into(),
        };
    }

    #[test]
    fn list_url_includes_agent_id_filter() {
        let mut path = "sessions?limit=50&offset=0".to_string();
        let agent_id = Some("a-1".to_string());
        if let Some(a) = &agent_id {
            path.push_str(&format!("&agent_id={a}"));
        }
        assert!(path.contains("agent_id=a-1"));
    }

    #[test]
    fn list_table_renders_session_id_column() {
        // Test that the table builder can handle session data
        let sessions = [serde_json::json!({
            "session_id": "s-1",
            "agent_id": "a-1",
            "status": "active",
            "started_at": "2024-01-01T00:00:00Z",
            "tenant_id": null,
        })];
        let rows: Vec<Vec<String>> = sessions
            .iter()
            .map(|s| {
                vec![
                    s["session_id"].as_str().unwrap_or("").to_string(),
                    s["agent_id"].as_str().unwrap_or("").to_string(),
                    s["status"].as_str().unwrap_or("active").to_string(),
                    s["started_at"].as_str().unwrap_or("").to_string(),
                    s["tenant_id"].as_str().unwrap_or("—").to_string(),
                ]
            })
            .collect();
        assert_eq!(rows[0][0], "s-1");
        assert_eq!(rows[0][1], "a-1");
    }
}
