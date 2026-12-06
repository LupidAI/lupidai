use std::collections::HashSet;

use serde::{Deserialize, Serialize};

/// Device-level tool governance policy, pushed from the central Agentum control plane.
/// The endpoint user CANNOT modify this — it is server-authored and read-only locally.
///
/// R23 §8: the tool lists (`allowed_tools`, `blocked_tools`) and
/// `allowed_mcp_servers` are carried but no longer decide anything — tool
/// calls are Cedar's to decide, and `lupid policy migrate-gate3` converts a
/// row that sets them into Cedar rules. The Gate-3 `argument_blocklist`
/// (regex over the serialised arguments) is gone from this type: a rule on
/// tool arguments is a Cedar rule on `context.arguments` /
/// `context.arguments_text`. A pushed policy that still carries the key
/// loads (unknown keys are ignored).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceToolPolicy {
    /// Device this policy applies to.
    pub device_id: String,
    /// Monotonically increasing version string for change detection.
    pub policy_version: String,
    /// Tools the LLM was allowed to invoke (both built-in and MCP). Not
    /// enforced since R23 (see the type docs); `["*"]` is the default.
    pub allowed_tools: HashSet<String>,
    /// Tools that were explicitly blocked. Not enforced since R23.
    pub blocked_tools: HashSet<String>,
    /// MCP servers the device was allowed to connect to. Never enforced.
    pub allowed_mcp_servers: Vec<ApprovedMcpServer>,
    /// LLM API providers the device can reach ("openai", "anthropic", "google").
    pub allowed_providers: HashSet<String>,
    /// When true, the proxy overrides `stream: true` to `stream: false` in LLM
    /// API requests, ensuring the full response is buffered for inspection.
    /// Adds ~1–5s perceived latency but is the most reliable enforcement mode.
    #[serde(default)]
    pub force_non_streaming: bool,
    /// V.1 — Behavior when Shield observes an outbound LLM-bound flow
    /// that it cannot inspect (no MITM, no uprobe attached). Both
    /// modes emit a dedicated `UninterceptedFlow` audit event; this
    /// knob ONLY decides whether to ALSO RST the connection.
    ///
    /// Serialized as a plain string (not a typed enum) so future
    /// variants can ship through the policy-distribution pipe
    /// without breaking older endpoints. Recognized values:
    ///
    ///   * `"warn"` — emit audit, allow the connection to proceed
    ///     (default; matches the observe-first principle every other
    ///     enforcement surface in Agentum uses out of the box).
    ///   * `"block"` — emit audit, RST the connection via the
    ///     existing netfilter blocking mechanism.
    ///
    /// Unknown values fall back to `"warn"` with a warning log so
    /// mistyped configs never fail-open-to-block.
    #[serde(default = "default_on_no_visibility")]
    pub on_no_visibility: String,
}

/// Default policy for uncovered flows — warn (emit audit, allow) so
/// the observe-first onboarding doesn't accidentally break agents on
/// rollout. Operators flip to `"block"` per tenant once their
/// visibility dashboard is clean.
fn default_on_no_visibility() -> String {
    "warn".to_string()
}

impl DeviceToolPolicy {
    /// Return a default allow-all policy for devices that haven't received
    /// a policy push yet. This is the most permissive state — new devices
    /// start governed but unrestricted until an admin configures their policy.
    pub fn default_allow_all(device_id: &str) -> Self {
        let mut allowed = HashSet::new();
        allowed.insert("*".to_string());
        let mut providers = HashSet::new();
        providers.insert("openai".to_string());
        providers.insert("anthropic".to_string());
        providers.insert("google".to_string());
        Self {
            device_id: device_id.to_string(),
            policy_version: "v0".to_string(),
            allowed_tools: allowed,
            blocked_tools: HashSet::new(),
            allowed_mcp_servers: Vec::new(),
            allowed_providers: providers,
            force_non_streaming: false,
            on_no_visibility: default_on_no_visibility(),
        }
    }
}

/// An MCP server approved for use on a device.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovedMcpServer {
    /// Human-readable name (e.g. "filesystem", "github", "brave-search").
    pub name: String,
    /// How the MCP server is invoked.
    pub server_type: McpServerType,
    /// Server-specific configuration (command, args, env for stdio; URL for HTTP).
    pub config: serde_json::Value,
    /// If set, only these tools from this server are allowed. None = all tools.
    pub approved_tools: Option<HashSet<String>>,
}

/// How an MCP server is accessed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum McpServerType {
    /// Local process communicating via stdin/stdout JSON-RPC.
    Stdio,
    /// Remote server communicating via Streamable HTTP.
    StreamableHttp,
    /// Server-sent events transport (legacy MCP).
    Sse,
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── R23 §8: the Gate-3 argument rules are gone ─────────────────

    /// A policy pushed without the retired `argument_blocklist` loads (the
    /// field used to be required), and one that still carries it loads
    /// too: the key is ignored and not written back.
    #[test]
    fn policy_loads_with_or_without_the_retired_argument_blocklist() {
        let without = r#"{
            "device_id": "dev-1",
            "policy_version": "v4",
            "allowed_tools": ["*"],
            "blocked_tools": [],
            "allowed_mcp_servers": [],
            "allowed_providers": ["openai"]
        }"#;
        let p: DeviceToolPolicy =
            serde_json::from_str(without).expect("a policy without argument_blocklist loads");
        assert_eq!(p.policy_version, "v4");

        let with = r#"{
            "device_id": "dev-1",
            "policy_version": "v3",
            "allowed_tools": ["*"],
            "blocked_tools": [],
            "allowed_mcp_servers": [],
            "allowed_providers": ["openai"],
            "argument_blocklist": [
                {"tool_name": "bash", "pattern": "rm\\s+-rf", "severity": "block_and_alert"},
                "curl"
            ]
        }"#;
        let p: DeviceToolPolicy = serde_json::from_str(with).expect("a pre-R23 policy loads");
        let back = serde_json::to_value(&p).expect("serialize");
        assert!(back.get("argument_blocklist").is_none(), "{back}");
    }

    // ── V.1 per-tenant `on_no_visibility` knob ─────────────────────

    #[test]
    fn on_no_visibility_defaults_to_warn_when_missing_in_json() {
        // The policy-distribution pipe delivers older manifests that
        // predate V.1 and never mention `on_no_visibility`. Those
        // must load cleanly, defaulting to `"warn"` (the safer
        // observe-first choice) — never "block", which would be a
        // silent upgrade to fail-closed enforcement.
        let j = r#"{
            "device_id": "dev-1",
            "policy_version": "v3",
            "allowed_tools": ["*"],
            "blocked_tools": [],
            "allowed_mcp_servers": [],
            "allowed_providers": ["openai"],
            "argument_blocklist": []
        }"#;
        let p: DeviceToolPolicy = serde_json::from_str(j).expect("load legacy policy");
        assert_eq!(p.on_no_visibility, "warn");
    }

    #[test]
    fn on_no_visibility_serde_roundtrip_keeps_block_value() {
        let mut p = DeviceToolPolicy::default_allow_all("dev-x");
        p.on_no_visibility = "block".into();
        let j = serde_json::to_string(&p).expect("serialize");
        assert!(j.contains("\"on_no_visibility\":\"block\""));
        let back: DeviceToolPolicy = serde_json::from_str(&j).expect("deserialize");
        assert_eq!(back.on_no_visibility, "block");
    }

    #[test]
    fn default_allow_all_sets_on_no_visibility_warn() {
        let p = DeviceToolPolicy::default_allow_all("dev-new");
        assert_eq!(p.on_no_visibility, "warn");
    }
}
