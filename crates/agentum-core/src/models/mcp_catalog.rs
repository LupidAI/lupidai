//! Pre-approved MCP server catalog.
//!
//! Defines the default set of MCP servers that can be auto-configured on
//! devices. Each entry specifies the server's default state (enabled/disabled)
//! and whether HITL approval is required for activation.

use serde::{Deserialize, Serialize};

/// A catalog entry for a well-known MCP server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpCatalogEntry {
    pub name: String,
    pub description: String,
    pub category: McpCategory,
    pub default_enabled: bool,
    pub requires_hitl: bool,
    /// Default command to launch the stdio server (if applicable).
    pub default_command: Option<String>,
    /// Default arguments for the command.
    pub default_args: Vec<String>,
    /// NPM package name for `npx` invocation.
    pub npx_package: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum McpCategory {
    Code,
    Communication,
    Database,
    Cloud,
    Search,
    Custom,
}

impl std::fmt::Display for McpCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            McpCategory::Code => write!(f, "code"),
            McpCategory::Communication => write!(f, "communication"),
            McpCategory::Database => write!(f, "database"),
            McpCategory::Cloud => write!(f, "cloud"),
            McpCategory::Search => write!(f, "search"),
            McpCategory::Custom => write!(f, "custom"),
        }
    }
}

/// Return the default MCP server catalog.
pub fn default_catalog() -> Vec<McpCatalogEntry> {
    vec![
        // -- Code (enabled by default) ----------------------------------------
        McpCatalogEntry {
            name: "filesystem".into(),
            description: "Read/write files and directories".into(),
            category: McpCategory::Code,
            default_enabled: true,
            requires_hitl: false,
            default_command: Some("npx".into()),
            default_args: vec![
                "-y".into(),
                "@modelcontextprotocol/server-filesystem".into(),
            ],
            npx_package: Some("@modelcontextprotocol/server-filesystem".into()),
        },
        McpCatalogEntry {
            name: "git".into(),
            description: "Git repository operations".into(),
            category: McpCategory::Code,
            default_enabled: true,
            requires_hitl: false,
            default_command: Some("npx".into()),
            default_args: vec!["-y".into(), "mcp-server-git".into()],
            npx_package: Some("mcp-server-git".into()),
        },
        McpCatalogEntry {
            name: "github".into(),
            description: "GitHub API (issues, PRs, repos)".into(),
            category: McpCategory::Code,
            default_enabled: true,
            requires_hitl: false,
            default_command: Some("npx".into()),
            default_args: vec!["-y".into(), "@modelcontextprotocol/server-github".into()],
            npx_package: Some("@modelcontextprotocol/server-github".into()),
        },
        // -- Search (enabled by default) --------------------------------------
        McpCatalogEntry {
            name: "brave-search".into(),
            description: "Brave Search web search API".into(),
            category: McpCategory::Search,
            default_enabled: true,
            requires_hitl: false,
            default_command: Some("npx".into()),
            default_args: vec![
                "-y".into(),
                "@modelcontextprotocol/server-brave-search".into(),
            ],
            npx_package: Some("@modelcontextprotocol/server-brave-search".into()),
        },
        // -- Communication (disabled, requires HITL) --------------------------
        McpCatalogEntry {
            name: "slack".into(),
            description: "Slack messaging and channels".into(),
            category: McpCategory::Communication,
            default_enabled: false,
            requires_hitl: true,
            default_command: Some("npx".into()),
            default_args: vec!["-y".into(), "@modelcontextprotocol/server-slack".into()],
            npx_package: Some("@modelcontextprotocol/server-slack".into()),
        },
        // -- Database (disabled, requires HITL) -------------------------------
        McpCatalogEntry {
            name: "postgres".into(),
            description: "PostgreSQL database access".into(),
            category: McpCategory::Database,
            default_enabled: false,
            requires_hitl: true,
            default_command: Some("npx".into()),
            default_args: vec!["-y".into(), "@modelcontextprotocol/server-postgres".into()],
            npx_package: Some("@modelcontextprotocol/server-postgres".into()),
        },
        // -- Cloud (disabled, requires HITL) ----------------------------------
        McpCatalogEntry {
            name: "aws".into(),
            description: "AWS cloud service operations".into(),
            category: McpCategory::Cloud,
            default_enabled: false,
            requires_hitl: true,
            default_command: None,
            default_args: vec![],
            npx_package: None,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_catalog_not_empty() {
        let catalog = default_catalog();
        assert!(!catalog.is_empty());
    }

    #[test]
    fn test_default_catalog_has_expected_entries() {
        let catalog = default_catalog();
        let names: Vec<&str> = catalog.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"filesystem"));
        assert!(names.contains(&"git"));
        assert!(names.contains(&"github"));
        assert!(names.contains(&"brave-search"));
        assert!(names.contains(&"slack"));
        assert!(names.contains(&"postgres"));
        assert!(names.contains(&"aws"));
    }

    #[test]
    fn test_code_servers_enabled_by_default() {
        let catalog = default_catalog();
        for entry in &catalog {
            if entry.category == McpCategory::Code {
                assert!(
                    entry.default_enabled,
                    "{} should be enabled by default",
                    entry.name
                );
                assert!(
                    !entry.requires_hitl,
                    "{} should not require HITL",
                    entry.name
                );
            }
        }
    }

    #[test]
    fn test_sensitive_servers_require_hitl() {
        let catalog = default_catalog();
        let hitl_categories = [
            McpCategory::Communication,
            McpCategory::Database,
            McpCategory::Cloud,
        ];
        for entry in &catalog {
            if hitl_categories.contains(&entry.category) {
                assert!(entry.requires_hitl, "{} should require HITL", entry.name);
                assert!(
                    !entry.default_enabled,
                    "{} should be disabled by default",
                    entry.name
                );
            }
        }
    }

    #[test]
    fn test_category_display() {
        assert_eq!(McpCategory::Code.to_string(), "code");
        assert_eq!(McpCategory::Communication.to_string(), "communication");
        assert_eq!(McpCategory::Database.to_string(), "database");
        assert_eq!(McpCategory::Cloud.to_string(), "cloud");
        assert_eq!(McpCategory::Search.to_string(), "search");
        assert_eq!(McpCategory::Custom.to_string(), "custom");
    }

    #[test]
    fn test_catalog_entry_serialization() {
        let entry = McpCatalogEntry {
            name: "test".into(),
            description: "A test server".into(),
            category: McpCategory::Custom,
            default_enabled: false,
            requires_hitl: true,
            default_command: Some("test-cmd".into()),
            default_args: vec!["--flag".into()],
            npx_package: None,
        };
        let json = serde_json::to_string(&entry).unwrap();
        let deserialized: McpCatalogEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.name, "test");
        assert_eq!(deserialized.category, McpCategory::Custom);
        assert!(deserialized.requires_hitl);
        assert!(!deserialized.default_enabled);
    }
}
