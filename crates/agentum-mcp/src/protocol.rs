use serde::{Deserialize, Serialize};

/// A JSON-RPC 2.0 request — the core MCP message format.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpRequest {
    pub jsonrpc: String,
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<serde_json::Value>,
}

/// MCP method constants.
pub const METHOD_TOOLS_CALL: &str = "tools/call";
pub const METHOD_TOOLS_LIST: &str = "tools/list";
pub const METHOD_RESOURCES_READ: &str = "resources/read";

/// Extract the tool name from a `tools/call` params object.
/// MCP spec: `{"name": "<tool>", "arguments": {...}}`
pub fn extract_tool_name(params: &serde_json::Value) -> Option<&str> {
    params.get("name")?.as_str()
}

/// Build a JSON-RPC 2.0 error response for blocked requests.
pub fn blocked_response(id: Option<serde_json::Value>, reason: &str) -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "error": {
            "code": -32600,
            "message": "agentum_blocked",
            "data": { "reason": reason }
        },
        "id": id
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_tools_call_request() {
        let json = r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"stripe_charge","arguments":{}},"id":"1"}"#;
        let req: McpRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.method, "tools/call");
        let name = extract_tool_name(req.params.as_ref().unwrap()).unwrap();
        assert_eq!(name, "stripe_charge");
    }

    #[test]
    fn blocked_response_has_error_field() {
        let resp = blocked_response(Some(serde_json::json!("1")), "policy denied");
        assert!(resp.get("error").is_some());
        assert_eq!(resp["error"]["message"], "agentum_blocked");
    }
}
