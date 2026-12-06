use std::sync::Arc;

use anyhow::Result;
use clap::Subcommand;

use agentum_sdk::AgentumClient;

use crate::api_client::ApiClient;
use crate::output::{colorize_status, print_json, print_table, OutputFormat};

// ── Top-level MCP subcommand ──────────────────────────────────────────────────

#[derive(Debug, Subcommand)]
pub enum McpCmd {
    /// MCP server management
    Server {
        #[command(subcommand)]
        cmd: McpServerCmd,
    },
    /// MCP session management
    Session {
        #[command(subcommand)]
        cmd: McpSessionCmd,
    },
    /// List MCP tool call log
    ToolCalls {
        #[arg(long, default_value = "100")]
        limit: u32,
        #[arg(long, default_value = "0")]
        offset: u32,
    },
    /// R23: generate tool descriptors from an MCP server's `tools/list`
    /// result (types from each tool's `inputSchema`; suggested roles are
    /// stored unconfirmed). Dry run unless `--apply`.
    ImportTools {
        /// Registered server name.
        #[arg(long)]
        server: String,
        /// File holding the `tools/list` result (`{"tools": [...]}` or the array).
        #[arg(long)]
        file: String,
        /// Tenant id.
        #[arg(long)]
        tenant: String,
        /// Only show the descriptors (the default).
        #[arg(long, default_value_t = true, conflicts_with = "apply")]
        dry_run: bool,
        /// Store the descriptors.
        #[arg(long)]
        apply: bool,
    },
}

/// The request body of `POST /tenants/:tid/tool-descriptors/import-mcp`.
pub fn import_tools_body(server: &str, tools: serde_json::Value, store: bool) -> serde_json::Value {
    serde_json::json!({ "server": server, "tools": tools, "dry_run": !store })
}

// ── Server subcommands ────────────────────────────────────────────────────────

#[derive(Debug, Subcommand)]
pub enum McpServerCmd {
    /// List all registered MCP servers
    List,
    /// Get details for a specific MCP server
    Get { server_id: String },
    /// Register a new MCP server
    Create {
        #[arg(long)]
        name: String,
        #[arg(long)]
        url: String,
        #[arg(long, default_value = "none")]
        auth_type: String,
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        api_key: Option<String>,
    },
    /// Update a registered MCP server
    Update {
        server_id: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        status: Option<String>,
    },
    /// Delete a registered MCP server
    Delete { server_id: String },
    /// Grant an agent access to tools on a server
    AccessGrant {
        server_id: String,
        #[arg(long)]
        agent_id: String,
        /// Comma-separated tool names
        #[arg(long, value_delimiter = ',')]
        tools: Vec<String>,
    },
    /// Revoke an agent's access to a server
    AccessRevoke {
        server_id: String,
        #[arg(long)]
        agent_id: String,
    },
    /// List agents with access to a server
    AccessList { server_id: String },
}

// ── Session subcommands ───────────────────────────────────────────────────────

#[derive(Debug, Subcommand)]
pub enum McpSessionCmd {
    /// List MCP sessions
    List {
        #[arg(long, default_value = "100")]
        limit: u32,
        #[arg(long, default_value = "0")]
        offset: u32,
    },
    /// Get details for a specific MCP session
    Get { session_id: String },
    /// Terminate an active MCP session
    Terminate { session_id: String },
}

// ── run ───────────────────────────────────────────────────────────────────────

pub async fn run(
    cmd: McpCmd,
    client: Arc<AgentumClient>,
    api: Arc<ApiClient>,
    fmt: OutputFormat,
) -> Result<()> {
    match cmd {
        McpCmd::Server { cmd } => run_server(cmd, client, api, fmt).await?,
        McpCmd::Session { cmd } => run_session(cmd, api, fmt).await?,
        McpCmd::ToolCalls { limit, offset } => {
            let json = api
                .send_json(api.get(&format!("mcp/tool-calls?limit={limit}&offset={offset}")))
                .await?;
            print_json(&json);
        }
        McpCmd::ImportTools {
            server,
            file,
            tenant,
            dry_run: _,
            apply,
        } => {
            let text = std::fs::read_to_string(&file)
                .map_err(|e| anyhow::anyhow!("cannot read {file}: {e}"))?;
            let tools: serde_json::Value = serde_json::from_str(&text)
                .map_err(|e| anyhow::anyhow!("{file} is not JSON: {e}"))?;
            let body = import_tools_body(&server, tools, apply);
            let json = api
                .send_json(
                    api.post(&format!("tenants/{tenant}/tool-descriptors/import-mcp"))
                        .json(&body),
                )
                .await?;
            print_json(&json);
        }
    }
    Ok(())
}

async fn run_server(
    cmd: McpServerCmd,
    client: Arc<AgentumClient>,
    api: Arc<ApiClient>,
    fmt: OutputFormat,
) -> Result<()> {
    match cmd {
        McpServerCmd::List => {
            let servers = client.list_mcp_servers().await?;
            if servers.is_empty() {
                println!("No MCP servers registered.");
                return Ok(());
            }
            if fmt == OutputFormat::Table {
                let rows = servers
                    .iter()
                    .map(|s| {
                        vec![
                            s.server_id.clone(),
                            s.name.clone(),
                            s.url.clone(),
                            s.auth_type.clone(),
                            colorize_status(&s.status),
                        ]
                    })
                    .collect();
                print_table(&["server_id", "name", "url", "auth_type", "status"], rows);
            } else {
                let v = serde_json::to_value(&servers)?;
                print_json(&v);
            }
        }
        McpServerCmd::Get { server_id } => {
            let s = client.get_mcp_server(&server_id).await?;
            if fmt == OutputFormat::Table {
                print_table(
                    &["field", "value"],
                    vec![
                        vec!["server_id".into(), s.server_id.clone()],
                        vec!["name".into(), s.name.clone()],
                        vec!["url".into(), s.url.clone()],
                        vec!["auth_type".into(), s.auth_type.clone()],
                        vec!["status".into(), colorize_status(&s.status)],
                        vec!["description".into(), s.description.clone()],
                    ],
                );
            } else {
                let v = serde_json::to_value(&s)?;
                print_json(&v);
            }
        }
        McpServerCmd::Create {
            name,
            url,
            auth_type,
            description,
            api_key,
        } => {
            let mut body = serde_json::json!({
                "name": name,
                "url": url,
                "auth_type": auth_type,
            });
            if let Some(d) = description {
                body["description"] = serde_json::Value::String(d);
            }
            if let Some(k) = api_key {
                body["api_key"] = serde_json::Value::String(k);
            }
            let json = api.send_json(api.post("mcp/servers").json(&body)).await?;
            print_json(&json);
        }
        McpServerCmd::Update {
            server_id,
            name,
            url,
            status,
        } => {
            let mut body = serde_json::json!({});
            if let Some(n) = name {
                body["name"] = n.into();
            }
            if let Some(u) = url {
                body["url"] = u.into();
            }
            if let Some(s) = status {
                body["status"] = s.into();
            }
            let json = api
                .send_json(api.put(&format!("mcp/servers/{server_id}")).json(&body))
                .await?;
            print_json(&json);
        }
        McpServerCmd::Delete { server_id } => {
            let json = api
                .send_json(api.delete(&format!("mcp/servers/{server_id}")))
                .await?;
            print_json(&json);
        }
        McpServerCmd::AccessGrant {
            server_id,
            agent_id,
            tools,
        } => {
            let body = serde_json::json!({ "agent_id": agent_id, "tools": tools });
            let json = api
                .send_json(
                    api.post(&format!("mcp/servers/{server_id}/access"))
                        .json(&body),
                )
                .await?;
            print_json(&json);
        }
        McpServerCmd::AccessRevoke {
            server_id,
            agent_id,
        } => {
            let json = api
                .send_json(api.delete(&format!("mcp/servers/{server_id}/access/{agent_id}")))
                .await?;
            print_json(&json);
        }
        McpServerCmd::AccessList { server_id } => {
            let json = api
                .send_json(api.get(&format!("mcp/servers/{server_id}/access")))
                .await?;
            print_json(&json);
        }
    }
    Ok(())
}

async fn run_session(cmd: McpSessionCmd, api: Arc<ApiClient>, fmt: OutputFormat) -> Result<()> {
    match cmd {
        McpSessionCmd::List { limit, offset } => {
            let json = api
                .send_json(api.get(&format!("mcp/sessions?limit={limit}&offset={offset}")))
                .await?;
            let sessions = json["sessions"]
                .as_array()
                .cloned()
                .or_else(|| json.as_array().cloned())
                .unwrap_or_default();
            if sessions.is_empty() {
                println!("No MCP sessions found.");
                return Ok(());
            }
            if fmt == OutputFormat::Table {
                let rows = sessions
                    .iter()
                    .map(|s| {
                        vec![
                            s["session_id"].as_str().unwrap_or("").to_string(),
                            s["agent_id"].as_str().unwrap_or("").to_string(),
                            s["server_id"].as_str().unwrap_or("").to_string(),
                            s["started_at"].as_str().unwrap_or("").to_string(),
                        ]
                    })
                    .collect();
                print_table(&["session_id", "agent_id", "server_id", "started_at"], rows);
            } else {
                print_json(&json);
            }
        }
        McpSessionCmd::Get { session_id } => {
            let json = api
                .send_json(api.get(&format!("mcp/sessions/{session_id}")))
                .await?;
            print_json(&json);
        }
        McpSessionCmd::Terminate { session_id } => {
            let json = api
                .send_json(api.post(&format!("mcp/sessions/{session_id}/terminate")))
                .await?;
            print_json(&json);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn r23_import_tools_parses_and_defaults_to_dry_run() {
        use clap::Parser;
        #[derive(Parser)]
        struct Cli {
            #[command(subcommand)]
            cmd: super::McpCmd,
        }
        let cli = Cli::parse_from([
            "x",
            "import-tools",
            "--server",
            "github",
            "--file",
            "tools.json",
            "--tenant",
            "t1",
        ]);
        match cli.cmd {
            super::McpCmd::ImportTools { apply, server, .. } => {
                assert!(!apply);
                assert_eq!(server, "github");
            }
            other => panic!("{other:?}"),
        }
        let body = super::import_tools_body("github", serde_json::json!({"tools": []}), false);
        assert_eq!(body["dry_run"], true);
        let body = super::import_tools_body("github", serde_json::json!([]), true);
        assert_eq!(body["dry_run"], false);
    }

    use super::*;

    #[test]
    fn mcp_server_cmd_variants_compile() {
        let _list = McpServerCmd::List;
        let _get = McpServerCmd::Get {
            server_id: "s-1".into(),
        };
        let _create = McpServerCmd::Create {
            name: "test".into(),
            url: "http://localhost".into(),
            auth_type: "none".into(),
            description: None,
            api_key: None,
        };
        let _update = McpServerCmd::Update {
            server_id: "s-1".into(),
            name: None,
            url: None,
            status: None,
        };
        let _delete = McpServerCmd::Delete {
            server_id: "s-1".into(),
        };
        let _grant = McpServerCmd::AccessGrant {
            server_id: "s-1".into(),
            agent_id: "a-1".into(),
            tools: vec!["read".into()],
        };
        let _revoke = McpServerCmd::AccessRevoke {
            server_id: "s-1".into(),
            agent_id: "a-1".into(),
        };
        let _access_list = McpServerCmd::AccessList {
            server_id: "s-1".into(),
        };
    }

    #[test]
    fn mcp_session_cmd_variants_compile() {
        let _list = McpSessionCmd::List {
            limit: 100,
            offset: 0,
        };
        let _get = McpSessionCmd::Get {
            session_id: "ms-1".into(),
        };
        let _term = McpSessionCmd::Terminate {
            session_id: "ms-1".into(),
        };
    }

    #[test]
    fn access_grant_builds_correct_body() {
        let agent_id = "a-1";
        let tools = vec!["stripe.read".to_string(), "stripe.write".to_string()];
        let body = serde_json::json!({ "agent_id": agent_id, "tools": tools });
        assert_eq!(body["agent_id"], "a-1");
        assert_eq!(body["tools"][0], "stripe.read");
    }
}
