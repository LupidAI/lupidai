use std::sync::Arc;

use anyhow::Result;
use clap::Subcommand;

use agentum_sdk::AgentumClient;

use crate::api_client::ApiClient;
use crate::output::{colorize_status, print_json, print_table, OutputFormat};

#[derive(Debug, Subcommand)]
pub enum AgentCmd {
    /// Register a new agent
    Register {
        #[arg(long)]
        name: String,
        #[arg(long)]
        owner_email: String,
        #[arg(long, default_value = "production agent")]
        purpose: String,
    },
    /// List all agents
    List {
        #[arg(long)]
        status: Option<String>,
        #[arg(long)]
        team: Option<String>,
        #[arg(long)]
        search: Option<String>,
        #[arg(long, default_value = "100")]
        limit: u32,
        #[arg(long, default_value = "0")]
        offset: u32,
    },
    /// Get details for a specific agent
    Get { agent_id: String },
    /// Fetch aggregate stats across all agents
    Stats,
    /// Update mutable fields on an existing agent
    Update {
        agent_id: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        owner_email: Option<String>,
        #[arg(long)]
        purpose: Option<String>,
        #[arg(long)]
        framework: Option<String>,
    },
    /// Emergency kill switch — quarantines agent and revokes all sessions
    Kill { agent_id: String },
    /// Rotate agent Ed25519 keypair and reissue credentials
    Rotate { agent_id: String },
    /// Suspend an active agent (soft block — preserves config, no session revocation)
    Suspend {
        agent_id: String,
        #[arg(long, default_value = "manual suspension via CLI")]
        reason: String,
    },
    /// Reactivate a suspended or quarantined agent
    Activate { agent_id: String },
    /// Quarantine an agent (hard block — revokes all active sessions immediately)
    Quarantine { agent_id: String },
    /// Orphan agent detection
    Orphans {
        #[command(subcommand)]
        cmd: OrphansCmd,
    },
    /// Delegation token management
    Delegate {
        #[command(subcommand)]
        cmd: DelegateCmd,
    },
}

#[derive(Debug, Subcommand)]
pub enum OrphansCmd {
    /// List agents inactive for the threshold period
    List {
        #[arg(long, default_value = "30")]
        threshold_days: i64,
    },
    /// Detect orphans and create warning alerts for each
    Detect {
        #[arg(long, default_value = "30")]
        threshold_days: i64,
    },
}

#[derive(Debug, Subcommand)]
pub enum DelegateCmd {
    /// Issue a delegation token allowing another agent to act on behalf of this agent
    Issue {
        agent_id: String,
        #[arg(long)]
        delegate_id: String,
        /// Comma-separated scope entries
        #[arg(long, value_delimiter = ',')]
        scope: Vec<String>,
    },
    /// Verify a delegation token for an agent
    Verify {
        agent_id: String,
        #[arg(long)]
        token: String,
    },
}

pub async fn run(
    cmd: AgentCmd,
    client: Arc<AgentumClient>,
    api: Arc<ApiClient>,
    fmt: OutputFormat,
) -> Result<()> {
    match cmd {
        AgentCmd::Register {
            name,
            owner_email,
            purpose,
        } => {
            let resp = client.register_agent(&name, &owner_email, &purpose).await?;
            if fmt == OutputFormat::Table {
                print_table(
                    &["field", "value"],
                    vec![
                        vec!["agent_id".into(), resp.agent_id.clone()],
                        vec!["name".into(), resp.name.clone()],
                        vec!["status".into(), colorize_status(&resp.status)],
                        vec![
                            "jwt_preview".into(),
                            format!("{}...", &resp.session_jwt[..50.min(resp.session_jwt.len())]),
                        ],
                    ],
                );
            } else {
                let v = serde_json::json!({
                    "agent_id": resp.agent_id,
                    "name": resp.name,
                    "status": resp.status,
                    "session_jwt": &resp.session_jwt[..50.min(resp.session_jwt.len())],
                });
                print_json(&v);
            }
        }
        AgentCmd::List {
            status,
            team,
            search,
            limit,
            offset,
        } => {
            let mut path = format!("agents?limit={limit}&offset={offset}");
            if let Some(s) = &status {
                path.push_str(&format!("&status={s}"));
            }
            if let Some(t) = &team {
                path.push_str(&format!("&team={t}"));
            }
            if let Some(s) = &search {
                path.push_str(&format!("&search={s}"));
            }
            let json = api.send_json(api.get(&path)).await?;
            if fmt == OutputFormat::Table {
                let agents = json["agents"]
                    .as_array()
                    .cloned()
                    .or_else(|| json.as_array().cloned())
                    .unwrap_or_default();
                let rows = agents
                    .iter()
                    .map(|a| {
                        vec![
                            a["agent_id"].as_str().unwrap_or("").to_string(),
                            a["name"].as_str().unwrap_or("").to_string(),
                            colorize_status(a["status"].as_str().unwrap_or("")),
                            a["owner_email"].as_str().unwrap_or("").to_string(),
                            a["created_at"].as_str().unwrap_or("").to_string(),
                        ]
                    })
                    .collect();
                print_table(
                    &["agent_id", "name", "status", "owner_email", "created_at"],
                    rows,
                );
            } else {
                print_json(&json);
            }
        }
        AgentCmd::Get { agent_id } => {
            // Fetch agent details and last 10 audit events concurrently.
            let (agent_json, audit_json) = tokio::try_join!(
                api.send_json(api.get(&format!("agents/{agent_id}"))),
                api.send_json(api.get(&format!("audit?agent_id={agent_id}&limit=10"))),
            )?;
            if fmt == OutputFormat::Table {
                // Agent details as key-value table
                println!("=== Agent ===");
                let rows = vec![
                    vec![
                        "agent_id".into(),
                        agent_json["agent_id"].as_str().unwrap_or("").to_string(),
                    ],
                    vec![
                        "name".into(),
                        agent_json["name"].as_str().unwrap_or("").to_string(),
                    ],
                    vec![
                        "status".into(),
                        colorize_status(agent_json["status"].as_str().unwrap_or("")),
                    ],
                    vec![
                        "owner_email".into(),
                        agent_json["owner_email"].as_str().unwrap_or("").to_string(),
                    ],
                    vec![
                        "purpose".into(),
                        agent_json["purpose"].as_str().unwrap_or("").to_string(),
                    ],
                    vec![
                        "framework".into(),
                        agent_json["framework"].as_str().unwrap_or("").to_string(),
                    ],
                    vec![
                        "created_at".into(),
                        agent_json["created_at"].as_str().unwrap_or("").to_string(),
                    ],
                ];
                print_table(&["field", "value"], rows);

                println!("\n=== Last 10 Audit Events ===");
                let events = audit_json["events"]
                    .as_array()
                    .cloned()
                    .or_else(|| audit_json.as_array().cloned())
                    .unwrap_or_default();
                let audit_rows = events
                    .iter()
                    .map(|e| {
                        vec![
                            e["ts"].as_str().unwrap_or("").to_string(),
                            e["event_type"].as_str().unwrap_or("").to_string(),
                            e["outcome"].as_str().unwrap_or("").to_string(),
                            e["resource"].as_str().unwrap_or("").to_string(),
                        ]
                    })
                    .collect();
                print_table(&["ts", "event_type", "outcome", "resource"], audit_rows);
            } else {
                println!("=== Agent ===");
                print_json(&agent_json);
                println!("\n=== Last 10 Audit Events ===");
                print_json(&audit_json);
            }
        }
        AgentCmd::Stats => {
            let json = api.send_json(api.get("agents/stats")).await?;
            if fmt == OutputFormat::Table {
                let rows = json
                    .as_object()
                    .map(|m| {
                        m.iter()
                            .map(|(k, v)| vec![k.clone(), v.to_string()])
                            .collect()
                    })
                    .unwrap_or_default();
                print_table(&["status", "count"], rows);
            } else {
                print_json(&json);
            }
        }
        AgentCmd::Update {
            agent_id,
            name,
            owner_email,
            purpose,
            framework,
        } => {
            let mut body = serde_json::json!({});
            if let Some(v) = name {
                body["name"] = v.into();
            }
            if let Some(v) = owner_email {
                body["owner_email"] = v.into();
            }
            if let Some(v) = purpose {
                body["purpose"] = v.into();
            }
            if let Some(v) = framework {
                body["framework"] = v.into();
            }
            let json = api
                .send_json(api.put(&format!("agents/{agent_id}")).json(&body))
                .await?;
            print_json(&json);
        }
        AgentCmd::Kill { agent_id } => {
            eprint!("WARNING: Kill switch is irreversible. Agent {agent_id} will be decommissioned.\nType 'yes' to confirm: ");
            let mut input = String::new();
            std::io::stdin().read_line(&mut input)?;
            if input.trim() != "yes" {
                println!("Aborted.");
                return Ok(());
            }
            let json = api
                .send_json(api.post(&format!("agents/{agent_id}/kill")))
                .await?;
            print_json(&json);
        }
        AgentCmd::Rotate { agent_id } => {
            let json = api
                .send_json(api.post(&format!("agents/{agent_id}/rotate")))
                .await?;
            print_json(&json);
        }
        AgentCmd::Suspend { agent_id, reason } => {
            let body = serde_json::json!({ "reason": reason });
            let json = api
                .send_json(api.post(&format!("agents/{agent_id}/suspend")).json(&body))
                .await?;
            print_json(&json);
        }
        AgentCmd::Activate { agent_id } => {
            let json = api
                .send_json(api.post(&format!("agents/{agent_id}/activate")))
                .await?;
            print_json(&json);
        }
        AgentCmd::Quarantine { agent_id } => {
            eprint!("WARNING: Quarantine will revoke all active sessions for agent {agent_id}.\nType 'yes' to confirm: ");
            let mut input = String::new();
            std::io::stdin().read_line(&mut input)?;
            if input.trim() != "yes" {
                println!("Aborted.");
                return Ok(());
            }
            let json = api
                .send_json(api.post(&format!("agents/{agent_id}/quarantine")))
                .await?;
            print_json(&json);
        }
        AgentCmd::Orphans { cmd } => match cmd {
            OrphansCmd::List { threshold_days } => {
                let json = api
                    .send_json(api.get(&format!("agents/orphans?threshold_days={threshold_days}")))
                    .await?;
                if fmt == OutputFormat::Table {
                    let agents = json["agents"]
                        .as_array()
                        .cloned()
                        .or_else(|| json.as_array().cloned())
                        .unwrap_or_default();
                    let rows = agents
                        .iter()
                        .map(|a| {
                            vec![
                                a["agent_id"].as_str().unwrap_or("").to_string(),
                                a["name"].as_str().unwrap_or("").to_string(),
                                colorize_status(a["status"].as_str().unwrap_or("")),
                                a["last_active"].as_str().unwrap_or("never").to_string(),
                            ]
                        })
                        .collect();
                    print_table(&["agent_id", "name", "status", "last_active"], rows);
                } else {
                    print_json(&json);
                }
            }
            OrphansCmd::Detect { threshold_days } => {
                let body = serde_json::json!({ "threshold_days": threshold_days });
                let json = api
                    .send_json(api.post("agents/orphans/detect").json(&body))
                    .await?;
                print_json(&json);
            }
        },
        AgentCmd::Delegate { cmd } => match cmd {
            DelegateCmd::Issue {
                agent_id,
                delegate_id,
                scope,
            } => {
                let scope_refs: Vec<&str> = scope.iter().map(String::as_str).collect();
                let resp = client
                    .issue_delegation(&agent_id, &delegate_id, &scope_refs)
                    .await?;
                if fmt == OutputFormat::Table {
                    print_table(
                        &["field", "value"],
                        vec![
                            vec!["delegation_token".into(), resp.delegation_token.clone()],
                            vec!["expires_at".into(), resp.expires_at.clone()],
                        ],
                    );
                } else {
                    let v = serde_json::to_value(&resp)?;
                    print_json(&v);
                }
            }
            DelegateCmd::Verify { agent_id, token } => {
                let resp = client.verify_delegation(&agent_id, &token).await?;
                if fmt == OutputFormat::Table {
                    let mut rows = vec![vec!["valid".into(), resp.valid.to_string()]];
                    if let Some(did) = &resp.delegator_id {
                        rows.push(vec!["delegator_id".into(), did.clone()]);
                    }
                    if let Some(del) = &resp.delegate_id {
                        rows.push(vec!["delegate_id".into(), del.clone()]);
                    }
                    rows.push(vec!["scope".into(), resp.scope.join(", ")]);
                    print_table(&["field", "value"], rows);
                } else {
                    let v = serde_json::to_value(&resp)?;
                    print_json(&v);
                }
            }
        },
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_cmd_variants_compile() {
        let _r = AgentCmd::Register {
            name: "bot".into(),
            owner_email: "a@b.com".into(),
            purpose: "test".into(),
        };
        let _l = AgentCmd::List {
            status: None,
            team: None,
            search: None,
            limit: 100,
            offset: 0,
        };
        let _g = AgentCmd::Get {
            agent_id: "x".into(),
        };
        let _s = AgentCmd::Stats;
        let _u = AgentCmd::Update {
            agent_id: "x".into(),
            name: None,
            owner_email: None,
            purpose: None,
            framework: None,
        };
        let _k = AgentCmd::Kill {
            agent_id: "x".into(),
        };
    }

    #[test]
    fn update_builds_correct_json_body() {
        let mut body = serde_json::json!({});
        let name: Option<String> = Some("new-name".into());
        let owner_email: Option<String> = None;
        if let Some(v) = name {
            body["name"] = v.into();
        }
        if let Some(v) = owner_email {
            body["owner_email"] = v.into();
        }
        assert_eq!(body["name"], "new-name");
        assert!(body["owner_email"].is_null());
    }

    #[test]
    fn orphans_cmd_variants_compile() {
        let _list = OrphansCmd::List { threshold_days: 30 };
        let _detect = OrphansCmd::Detect { threshold_days: 14 };
    }

    #[test]
    fn delegate_issue_sends_scope_array() {
        let scope = ["read".to_string(), "write".to_string()];
        let scope_refs: Vec<&str> = scope.iter().map(String::as_str).collect();
        let body = serde_json::json!({ "delegate_id": "a-2", "scope": scope_refs });
        assert_eq!(body["scope"][0], "read");
        assert_eq!(body["scope"][1], "write");
    }

    #[test]
    fn delegate_cmd_variants_compile() {
        let _issue = DelegateCmd::Issue {
            agent_id: "a-1".into(),
            delegate_id: "a-2".into(),
            scope: vec!["read".into()],
        };
        let _verify = DelegateCmd::Verify {
            agent_id: "a-1".into(),
            token: "tok".into(),
        };
    }
}
