//! R23 §7: how the endpoint describes a tool call to Cedar.
//!
//! Every endpoint path that asks the local PDP about a tool call (the
//! shield-proxy Gate 2 and MCP request gate, the uprobe audit paths of the
//! proxy and of the daemon) describes it here, with the descriptors and the
//! registered MCP servers of the loaded bundle
//! (`LocalEngine::describe_inputs`): one place, one plane label
//! (`context.plane = "endpoint"`), one credential detector
//! ([`crate::secret::DlpSecretDetector`]).

use agentum_llm_filter::describe::{tool_call_with, Described};
use agentum_policy_model::context::{CallMeta, Plane};
use agentum_policy_model::descriptor::DescriptorSet;
use agentum_policy_model::mcp::McpDirectory;

use crate::secret::DlpSecretDetector;

/// Describe one tool call on the endpoint plane: the requests (base,
/// `@unanalyzable`, one per program a shell command runs), each with the
/// complete context v3. `dlp_scope` selects the DLP detector that masks
/// credential values in the arguments (`None` = the process detector).
pub fn endpoint_tool_call(
    descriptors: &DescriptorSet,
    mcp: &McpDirectory,
    tool_name: &str,
    arguments_json: &str,
    meta: &CallMeta<'_>,
    dlp_scope: Option<&str>,
) -> Described {
    tool_call_with(
        descriptors,
        mcp,
        Plane::Endpoint,
        tool_name,
        arguments_json,
        meta,
        &DlpSecretDetector::new(dlp_scope),
    )
}

/// The context of the BASE request (`tool:<name>`) of a tool call, for a
/// check of the tool by name (a tool a prompt declares, a call whose
/// arguments the seam does not have): [`endpoint_tool_call`] with no session
/// facts. Its program requests, if any, are not returned.
pub fn endpoint_tool_context(
    descriptors: &DescriptorSet,
    mcp: &McpDirectory,
    tool_name: &str,
    arguments_json: &str,
) -> serde_json::Value {
    endpoint_tool_call(
        descriptors,
        mcp,
        tool_name,
        arguments_json,
        &CallMeta::default(),
        None,
    )
    .requests
    .into_iter()
    .next()
    .map_or(serde_json::Value::Null, |r| r.context.value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_context_is_v3_endpoint_with_projected_arguments() {
        let ctx = endpoint_tool_context(
            DescriptorSet::builtin(),
            McpDirectory::empty(),
            "Write",
            r#"{"file_path":"/etc/x","content":"hi"}"#,
        );
        assert_eq!(ctx["v"], 3);
        assert_eq!(ctx["plane"], "endpoint");
        assert_eq!(ctx["tool"], "Write");
        assert_eq!(ctx["arguments"]["file_path"], "/etc/x");
        assert_eq!(ctx["descriptor"]["known"], true);
    }

    /// The endpoint masks argument values with the DLP detector: a value
    /// the prefix table does not know is `<redacted>` and listed as masked.
    #[test]
    fn arguments_are_masked_with_the_dlp_detector() {
        let ctx = endpoint_tool_context(
            DescriptorSet::builtin(),
            McpDirectory::empty(),
            "some_tool",
            r#"{"note":"aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}"#,
        );
        assert_eq!(ctx["arguments"]["note"], "<redacted>");
        assert!(!ctx["arguments_text"]
            .as_str()
            .unwrap_or("")
            .contains("wJalrXUtnFEMI"));
        assert_eq!(
            ctx["arguments_meta"]["masked"],
            serde_json::json!(["/note"])
        );
    }

    /// An MCP wire name for a server the bundle does not register is the
    /// `~` identity: no rule about a registered server matches it.
    #[test]
    fn unregistered_mcp_wire_name_is_tilde() {
        let ctx = endpoint_tool_context(
            DescriptorSet::builtin(),
            McpDirectory::empty(),
            "mcp__github__create_issue",
            "{}",
        );
        assert_eq!(ctx["mcp"]["server"], "~github");
        assert_eq!(ctx["mcp"]["registered"], false);
        let mut dir = McpDirectory::new();
        dir.add_server("github", "sid-1", "https://mcp.github.example/mcp");
        let ctx = endpoint_tool_context(
            DescriptorSet::builtin(),
            &dir,
            "mcp__github__create_issue",
            "{}",
        );
        assert_eq!(ctx["mcp"]["server"], "github");
        assert_eq!(ctx["mcp"]["registered"], true);
    }
}
