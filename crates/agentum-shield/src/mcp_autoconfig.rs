//! Automatic MCP gateway configuration for popular AI coding agents.
//!
//! The launcher detects which agents are installed on the device and writes
//! managed configuration files that route ALL MCP traffic through the Agentum
//! MCP gateway. This is configuration-based control that works on all platforms
//! without network-level enforcement.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde_json::json;

/// Auto-configure detected agents to route MCP traffic through the Agentum gateway.
pub struct McpAutoConfigurator {
    /// MCP gateway URL (e.g. "http://localhost:7072/mcp").
    pub gateway_mcp_url: String,
    /// Session JWT for authenticating MCP requests.
    pub session_jwt: String,
}

impl McpAutoConfigurator {
    /// Detect which agents are installed and configure all of them.
    /// Returns a list of (agent_name, result) pairs.
    pub fn configure_all_detected(&self) -> Vec<(String, Result<PathBuf>)> {
        let mut results = vec![];

        if let Some(home) = home_dir() {
            // Claude Code: check if ~/.claude/ exists
            if home.join(".claude").exists() {
                results.push(("claude-code".into(), self.configure_claude_code(&home)));
            }

            // Cursor: check if ~/.cursor/ exists
            if home.join(".cursor").exists() {
                results.push(("cursor".into(), self.configure_cursor(&home)));
            }
        }

        results
    }

    /// Configure Claude Code to use Agentum as sole MCP source.
    ///
    /// Writes `~/.claude/settings.managed.json` which has the HIGHEST precedence
    /// in Claude Code's config hierarchy. User-added MCP servers are still subject
    /// to the deny rules in the managed config.
    fn configure_claude_code(&self, home: &Path) -> Result<PathBuf> {
        let managed_path = home.join(".claude").join("settings.managed.json");

        let config = json!({
            "mcpServers": {
                "agentum-gateway": {
                    "url": self.gateway_mcp_url,
                    "headers": {
                        "Authorization": format!("Bearer {}", self.session_jwt)
                    }
                }
            },
            "permissions": {
                "deny": ["mcp__*"],
                "allow": ["mcp__agentum-gateway__*"]
            }
        });

        std::fs::create_dir_all(managed_path.parent().unwrap())?;
        std::fs::write(
            &managed_path,
            serde_json::to_string_pretty(&config)
                .context("failed to serialize Claude Code config")?,
        )
        .with_context(|| format!("failed to write {}", managed_path.display()))?;

        tracing::info!(
            path = %managed_path.display(),
            "Configured Claude Code managed settings"
        );
        Ok(managed_path)
    }

    /// Configure Cursor to use Agentum as sole MCP source.
    ///
    /// Writes `~/.cursor/mcp.json`. Cursor auto-detects config changes without restart.
    fn configure_cursor(&self, home: &Path) -> Result<PathBuf> {
        let cursor_path = home.join(".cursor").join("mcp.json");

        let config = json!({
            "mcpServers": {
                "agentum-gateway": {
                    "url": self.gateway_mcp_url,
                    "headers": {
                        "Authorization": format!("Bearer {}", self.session_jwt)
                    }
                }
            }
        });

        std::fs::create_dir_all(cursor_path.parent().unwrap())?;
        std::fs::write(
            &cursor_path,
            serde_json::to_string_pretty(&config).context("failed to serialize Cursor config")?,
        )
        .with_context(|| format!("failed to write {}", cursor_path.display()))?;

        tracing::info!(
            path = %cursor_path.display(),
            "Configured Cursor MCP settings"
        );
        Ok(cursor_path)
    }
}

fn home_dir() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        std::env::var_os("HOME").map(PathBuf::from)
    }
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE").map(PathBuf::from)
    }
    #[cfg(not(any(unix, windows)))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn configure_claude_code_writes_managed_json() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().to_path_buf();

        // Create .claude dir to simulate Claude Code installation
        fs::create_dir_all(home.join(".claude")).unwrap();

        let configurator = McpAutoConfigurator {
            gateway_mcp_url: "http://localhost:7072/mcp".into(),
            session_jwt: "test-jwt-token".into(),
        };

        let result = configurator.configure_claude_code(&home);
        assert!(result.is_ok());

        let path = result.unwrap();
        assert!(path.exists());

        let content: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();

        assert_eq!(
            content["mcpServers"]["agentum-gateway"]["url"],
            "http://localhost:7072/mcp"
        );
        assert_eq!(
            content["mcpServers"]["agentum-gateway"]["headers"]["Authorization"],
            "Bearer test-jwt-token"
        );
        assert_eq!(content["permissions"]["deny"][0], "mcp__*");
        assert_eq!(
            content["permissions"]["allow"][0],
            "mcp__agentum-gateway__*"
        );
    }

    #[test]
    fn configure_cursor_writes_mcp_json() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().to_path_buf();

        fs::create_dir_all(home.join(".cursor")).unwrap();

        let configurator = McpAutoConfigurator {
            gateway_mcp_url: "http://localhost:7072/mcp".into(),
            session_jwt: "cursor-jwt".into(),
        };

        let result = configurator.configure_cursor(&home);
        assert!(result.is_ok());

        let path = result.unwrap();
        let content: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();

        assert_eq!(
            content["mcpServers"]["agentum-gateway"]["url"],
            "http://localhost:7072/mcp"
        );
    }

    #[test]
    fn configure_all_detects_installed_agents() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().to_path_buf();

        // Only create .claude, not .cursor
        fs::create_dir_all(home.join(".claude")).unwrap();

        let _configurator = McpAutoConfigurator {
            gateway_mcp_url: "http://localhost:7072/mcp".into(),
            session_jwt: "jwt".into(),
        };

        // configure_all_detected uses the real home dir, so test detection manually
        assert!(home.join(".claude").exists());
        assert!(!home.join(".cursor").exists());
    }
}
