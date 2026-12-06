//! Bundle manifest parsing.
//!
//! `bundle.yaml` carries the commit SHA that identifies this bundle and
//! a format version so the puller can fail fast on incompatible layouts.
//! Everything else about the bundle (the cedar files, the MCP server
//! descriptors) is inferred from the tar layout; the manifest is just
//! the top-level directive.

use serde::{Deserialize, Serialize};

/// Parsed contents of `bundle.yaml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleManifest {
    /// Commit SHA (git-style or any other stable identifier).  Audit
    /// events record this verbatim; also used to short-circuit
    /// idempotent sync ticks.
    pub commit_sha: String,
    /// Format version of the bundle layout. Currently always 1.
    /// Reserved so a future format change can be detected and rejected
    /// with a clean error instead of a confusing parse failure.
    #[serde(default = "default_format_version")]
    pub format_version: u32,
    /// Optional human-readable description surfaced in the dashboard.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional commit author (informational).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
}

fn default_format_version() -> u32 {
    1
}

impl BundleManifest {
    /// Supported format version.  Any `format_version` above this is
    /// rejected with a clean error.
    pub const CURRENT_FORMAT_VERSION: u32 = 1;
}

/// A single MCP server descriptor from `mcp/<name>.yaml`.
///
/// Intentionally does NOT contain secret material — `api_key` and
/// `oauth_client_secret` are never allowed in a bundle.  Secrets must
/// live in an external secrets manager referenced via
/// [`McpCredentialManifest`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct McpServerManifest {
    pub name: String,
    pub url: String,
    /// Canonical registered `server_id` (MCP-REDESIGN Phase 1). Carried
    /// additively so the bundle can identify the server by the same stable
    /// key across every plane. `Option` + `serde(default)` for back-compat
    /// with PDPs/bundles that predate Phase 1. Phase 2 switches the bundle's
    /// `tool_to_server` / `mcp_servers` map keys to this id; Phase 1 only
    /// carries it — lookup keys are unchanged here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_header_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<McpCredentialManifest>,
}

/// External-secrets-manager credential reference for an MCP server in
/// a bundle.  The value of the secret is NEVER in the bundle; only the
/// reference (ARN, vault path, key vault name) that the Agentum
/// deployment uses to resolve it at runtime.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct McpCredentialManifest {
    /// One of `aws_sm`, `hashicorp`, `azure_kv`.  `static` is rejected
    /// in bundle mode because static secrets can't safely live in git.
    pub source: String,
    /// ARN / path / secret name as understood by the configured backend.
    pub reference: String,
    /// Optional override of the deployment default TTL (300 s).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_ttl_seconds: Option<i64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_manifest() {
        let yaml = "commit_sha: abc123\n";
        let m: BundleManifest = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(m.commit_sha, "abc123");
        assert_eq!(m.format_version, 1);
    }

    #[test]
    fn parses_manifest_with_version() {
        let yaml = "commit_sha: deadbeef\nformat_version: 1\nauthor: alice\n";
        let m: BundleManifest = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(m.commit_sha, "deadbeef");
        assert_eq!(m.author.as_deref(), Some("alice"));
    }

    #[test]
    fn mcp_server_manifest_parses_without_credential() {
        let yaml = r#"
name: github
url: https://mcp.example.com/github
description: GitHub MCP
auth_type: bearer
"#;
        let s: McpServerManifest = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(s.name, "github");
        assert!(s.credential.is_none());
    }

    #[test]
    fn mcp_server_manifest_parses_with_external_credential() {
        let yaml = r#"
name: github
url: https://mcp.example.com/github
credential:
  source: aws_sm
  reference: arn:aws:secretsmanager:us-east-1:123:secret:github
  cache_ttl_seconds: 600
"#;
        let s: McpServerManifest = serde_yaml::from_str(yaml).unwrap();
        let c = s.credential.expect("credential");
        assert_eq!(c.source, "aws_sm");
        assert_eq!(c.cache_ttl_seconds, Some(600));
    }
}
