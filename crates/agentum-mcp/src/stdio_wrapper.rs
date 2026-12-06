//! Wraps a local stdio MCP server as a child process, communicating via
//! stdin/stdout JSON-RPC. The MCP gateway invokes tools on these wrappers
//! after policy checks pass.

use std::collections::HashMap;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, BufWriter};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

/// Wraps a local stdio MCP server, exposing it for programmatic tool invocation.
pub struct StdioMcpWrapper {
    pub server_name: String,
    command: String,
    args: Vec<String>,
    env: HashMap<String, String>,
    child: Option<Child>,
    stdin: Option<BufWriter<ChildStdin>>,
    stdout: Option<BufReader<ChildStdout>>,
    next_id: AtomicU64,
}

impl StdioMcpWrapper {
    pub fn new(
        server_name: String,
        command: String,
        args: Vec<String>,
        env: HashMap<String, String>,
    ) -> Self {
        Self {
            server_name,
            command,
            args,
            env,
            child: None,
            stdin: None,
            stdout: None,
            next_id: AtomicU64::new(1),
        }
    }

    /// Start the MCP server process and perform the initialize handshake.
    pub async fn start(&mut self) -> Result<()> {
        let mut cmd = Command::new(&self.command);
        cmd.args(&self.args);
        for (k, v) in &self.env {
            cmd.env(k, v);
        }
        cmd.stdin(Stdio::piped());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::inherit());

        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to start MCP server '{}'", self.server_name))?;

        self.stdin = child.stdin.take().map(BufWriter::new);
        self.stdout = child.stdout.take().map(BufReader::new);
        self.child = Some(child);

        // Send MCP initialize handshake
        let init_resp = self
            .send_request(
                "initialize",
                json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": { "name": "agentum-mcp-gateway", "version": "0.1.0" }
                }),
            )
            .await?;

        tracing::info!(
            server = %self.server_name,
            protocol = init_resp.get("protocolVersion").and_then(|v| v.as_str()).unwrap_or("unknown"),
            "MCP stdio server initialized"
        );

        // Send initialized notification (no response expected)
        self.send_notification("notifications/initialized", json!({}))
            .await?;

        Ok(())
    }

    /// List available tools from the MCP server.
    pub async fn list_tools(&mut self) -> Result<Vec<serde_json::Value>> {
        let resp = self.send_request("tools/list", json!({})).await?;
        let tools = resp
            .get("tools")
            .and_then(|t| t.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(tools)
    }

    /// Call a tool on the MCP server.
    ///
    /// GOVERNANCE CONTRACT (MCP-REDESIGN Phase 4): this is a raw subprocess
    /// bridge — it performs NO Cedar / fence / audit check itself. The MCP
    /// enforcement (the canonical `mcp.tool.call` + `mcp/{server_id}/{tool}`
    /// fence in `McpEnforcerPipeline::enforce`) runs UPSTREAM at the gateway
    /// before any call reaches this wrapper, so the governed path is covered.
    /// A caller that invokes `call_tool` directly (bypassing the pipeline) gets
    /// no governance — that in-wrapper defense-in-depth (threading the policy
    /// engine + identity here) is a deliberate, tracked follow-up, not a
    /// silent gap.
    pub async fn call_tool(
        &mut self,
        name: &str,
        arguments: serde_json::Value,
    ) -> Result<serde_json::Value> {
        self.send_request(
            "tools/call",
            json!({
                "name": name,
                "arguments": arguments,
            }),
        )
        .await
    }

    /// Send a JSON-RPC request and read the response.
    async fn send_request(
        &mut self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let request = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });

        self.write_message(&request).await?;
        let response = self.read_message().await?;

        if let Some(error) = response.get("error") {
            anyhow::bail!(
                "MCP server '{}' returned error for {}: {}",
                self.server_name,
                method,
                serde_json::to_string(error).unwrap_or_default()
            );
        }

        Ok(response.get("result").cloned().unwrap_or(json!(null)))
    }

    /// Send a JSON-RPC notification (no response expected).
    async fn send_notification(&mut self, method: &str, params: serde_json::Value) -> Result<()> {
        let notification = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        self.write_message(&notification).await
    }

    /// Write a JSON-RPC message to the server's stdin (newline-delimited JSON).
    async fn write_message(&mut self, msg: &serde_json::Value) -> Result<()> {
        let stdin = self
            .stdin
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("MCP server stdin not available"))?;
        let line = serde_json::to_string(msg)?;
        stdin.write_all(line.as_bytes()).await?;
        stdin.write_all(b"\n").await?;
        stdin.flush().await?;
        Ok(())
    }

    /// Read a JSON-RPC response from the server's stdout (newline-delimited JSON).
    async fn read_message(&mut self) -> Result<serde_json::Value> {
        let stdout = self
            .stdout
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("MCP server stdout not available"))?;
        let mut line = String::new();
        // Read lines, skipping empty lines and notifications until we get a response with "id"
        loop {
            line.clear();
            let bytes_read = stdout.read_line(&mut line).await?;
            if bytes_read == 0 {
                anyhow::bail!(
                    "MCP server '{}' closed stdout unexpectedly",
                    self.server_name
                );
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let value: serde_json::Value = serde_json::from_str(trimmed)
                .with_context(|| format!("invalid JSON from MCP server: {}", trimmed))?;
            // Skip notifications (no "id" field)
            if value.get("id").is_some() {
                return Ok(value);
            }
        }
    }

    /// Gracefully shut down the MCP server.
    pub async fn shutdown(&mut self) -> Result<()> {
        if self.stdin.is_some() {
            // Drop stdin to signal EOF to the child
            self.stdin = None;
        }
        if let Some(ref mut child) = self.child {
            match tokio::time::timeout(std::time::Duration::from_secs(5), child.wait()).await {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => tracing::warn!(error = %e, "MCP server wait failed"),
                Err(_) => {
                    tracing::warn!(server = %self.server_name, "MCP server did not exit, killing");
                    let _ = child.kill().await;
                }
            }
        }
        Ok(())
    }

    /// Check if the child process is still running.
    pub fn is_running(&mut self) -> bool {
        self.child
            .as_mut()
            .map(|c| c.try_wait().ok().flatten().is_none())
            .unwrap_or(false)
    }
}

impl Drop for StdioMcpWrapper {
    fn drop(&mut self) {
        // Best-effort kill on drop
        if let Some(ref mut child) = self.child {
            let _ = child.start_kill();
        }
    }
}
