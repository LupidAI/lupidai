//! Response-side tool call accumulator for streaming SSE responses.
//!
//! Defense-in-depth: accumulates tool_use content blocks from streamed LLM
//! responses for policy inspection. The primary enforcement is request-side
//! tool schema filtering (tool_filter.rs).

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

/// Accumulates streamed tool call content blocks for policy inspection.
/// Tracks per-index content blocks and emits complete tool calls when
/// content_block_stop is received.
pub struct ToolCallAccumulator {
    pending: HashMap<u32, AccumulatingToolCall>,
}

struct AccumulatingToolCall {
    tool_name: String,
    tool_id: String,
    input_json_fragments: Vec<String>,
}

/// A fully accumulated tool call, ready for policy inspection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompletedToolCall {
    pub index: u32,
    pub tool_name: String,
    pub tool_id: String,
    pub input_json: String,
}

impl ToolCallAccumulator {
    pub fn new() -> Self {
        Self {
            pending: HashMap::new(),
        }
    }

    /// Process a raw SSE data line. Returns `Some(CompletedToolCall)` when a
    /// tool_use content block is fully received and ready for inspection.
    ///
    /// Handles Anthropic SSE format:
    /// - `content_block_start` with `type: "tool_use"` → begin accumulation
    /// - `content_block_delta` with `type: "input_json_delta"` → append fragment
    /// - `content_block_stop` → complete the tool call
    pub fn process_sse_data(&mut self, data: &str) -> Option<CompletedToolCall> {
        let value: serde_json::Value = serde_json::from_str(data).ok()?;
        let event_type = value.get("type")?.as_str()?;

        match event_type {
            "content_block_start" => {
                let index = value.get("index")?.as_u64()? as u32;
                let block = value.get("content_block")?;
                if block.get("type")?.as_str()? == "tool_use" {
                    let tool_name = block.get("name")?.as_str()?.to_string();
                    let tool_id = block.get("id")?.as_str()?.to_string();
                    self.pending.insert(
                        index,
                        AccumulatingToolCall {
                            tool_name,
                            tool_id,
                            input_json_fragments: Vec::new(),
                        },
                    );
                }
                None
            }
            "content_block_delta" => {
                let index = value.get("index")?.as_u64()? as u32;
                if let Some(acc) = self.pending.get_mut(&index) {
                    if let Some(delta) = value.get("delta") {
                        if delta.get("type")?.as_str()? == "input_json_delta" {
                            if let Some(fragment) =
                                delta.get("partial_json").and_then(|v| v.as_str())
                            {
                                acc.input_json_fragments.push(fragment.to_string());
                            }
                        }
                    }
                }
                None
            }
            "content_block_stop" => {
                let index = value.get("index")?.as_u64()? as u32;
                self.pending.remove(&index).map(|acc| CompletedToolCall {
                    index,
                    tool_name: acc.tool_name,
                    tool_id: acc.tool_id,
                    input_json: acc.input_json_fragments.join(""),
                })
            }
            _ => None,
        }
    }

    /// Process an OpenAI-format non-streaming response. Extracts tool calls
    /// from `choices[].message.tool_calls[]`.
    pub fn extract_openai_tool_calls(body: &serde_json::Value) -> Vec<CompletedToolCall> {
        let mut calls = Vec::new();
        if let Some(choices) = body.get("choices").and_then(|c| c.as_array()) {
            for choice in choices {
                if let Some(tool_calls) = choice
                    .get("message")
                    .and_then(|m| m.get("tool_calls"))
                    .and_then(|t| t.as_array())
                {
                    for (i, tc) in tool_calls.iter().enumerate() {
                        if let (Some(id), Some(func)) =
                            (tc.get("id").and_then(|v| v.as_str()), tc.get("function"))
                        {
                            let name = func.get("name").and_then(|n| n.as_str()).unwrap_or("");
                            let args = func
                                .get("arguments")
                                .and_then(|a| a.as_str())
                                .unwrap_or("{}");
                            calls.push(CompletedToolCall {
                                index: i as u32,
                                tool_name: name.to_string(),
                                tool_id: id.to_string(),
                                input_json: args.to_string(),
                            });
                        }
                    }
                }
            }
        }
        calls
    }

    /// Process an Anthropic-format non-streaming response. Extracts tool_use
    /// content blocks from `content[]`.
    pub fn extract_anthropic_tool_calls(body: &serde_json::Value) -> Vec<CompletedToolCall> {
        let mut calls = Vec::new();
        if let Some(content) = body.get("content").and_then(|c| c.as_array()) {
            for (i, block) in content.iter().enumerate() {
                if block.get("type").and_then(|t| t.as_str()) == Some("tool_use") {
                    let name = block.get("name").and_then(|n| n.as_str()).unwrap_or("");
                    let id = block.get("id").and_then(|v| v.as_str()).unwrap_or("");
                    let input = block
                        .get("input")
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "{}".into());
                    calls.push(CompletedToolCall {
                        index: i as u32,
                        tool_name: name.to_string(),
                        tool_id: id.to_string(),
                        input_json: input,
                    });
                }
            }
        }
        calls
    }

    /// Check if any pending tool calls haven't completed (connection dropped mid-stream).
    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }
}

impl Default for ToolCallAccumulator {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_anthropic_sse_accumulation() {
        let mut acc = ToolCallAccumulator::new();

        // content_block_start for a tool_use block
        let start = json!({
            "type": "content_block_start",
            "index": 1,
            "content_block": {
                "type": "tool_use",
                "id": "toolu_abc123",
                "name": "get_weather",
                "input": {}
            }
        });
        let result = acc.process_sse_data(&start.to_string());
        assert!(result.is_none());
        assert!(acc.has_pending());

        // content_block_delta with partial JSON
        let delta1 = json!({
            "type": "content_block_delta",
            "index": 1,
            "delta": {
                "type": "input_json_delta",
                "partial_json": "{\"location\": \"San"
            }
        });
        let result = acc.process_sse_data(&delta1.to_string());
        assert!(result.is_none());

        let delta2 = json!({
            "type": "content_block_delta",
            "index": 1,
            "delta": {
                "type": "input_json_delta",
                "partial_json": " Francisco\"}"
            }
        });
        let result = acc.process_sse_data(&delta2.to_string());
        assert!(result.is_none());

        // content_block_stop completes the tool call
        let stop = json!({
            "type": "content_block_stop",
            "index": 1
        });
        let result = acc.process_sse_data(&stop.to_string());
        assert!(result.is_some());
        let completed = result.unwrap();
        assert_eq!(completed.tool_name, "get_weather");
        assert_eq!(completed.tool_id, "toolu_abc123");
        assert_eq!(completed.input_json, "{\"location\": \"San Francisco\"}");
        assert_eq!(completed.index, 1);
        assert!(!acc.has_pending());
    }

    #[test]
    fn test_anthropic_sse_ignores_text_blocks() {
        let mut acc = ToolCallAccumulator::new();

        let start = json!({
            "type": "content_block_start",
            "index": 0,
            "content_block": {
                "type": "text",
                "text": ""
            }
        });
        let result = acc.process_sse_data(&start.to_string());
        assert!(result.is_none());
        assert!(!acc.has_pending());
    }

    #[test]
    fn test_anthropic_sse_multiple_tool_calls() {
        let mut acc = ToolCallAccumulator::new();

        // Start two tool calls
        let start0 = json!({
            "type": "content_block_start",
            "index": 0,
            "content_block": {
                "type": "tool_use",
                "id": "toolu_001",
                "name": "read_file",
                "input": {}
            }
        });
        acc.process_sse_data(&start0.to_string());

        let start1 = json!({
            "type": "content_block_start",
            "index": 1,
            "content_block": {
                "type": "tool_use",
                "id": "toolu_002",
                "name": "write_file",
                "input": {}
            }
        });
        acc.process_sse_data(&start1.to_string());
        assert!(acc.has_pending());

        // Delta for index 0
        let delta0 = json!({
            "type": "content_block_delta",
            "index": 0,
            "delta": {
                "type": "input_json_delta",
                "partial_json": "{\"path\": \"/tmp/a.txt\"}"
            }
        });
        acc.process_sse_data(&delta0.to_string());

        // Delta for index 1
        let delta1 = json!({
            "type": "content_block_delta",
            "index": 1,
            "delta": {
                "type": "input_json_delta",
                "partial_json": "{\"path\": \"/tmp/b.txt\"}"
            }
        });
        acc.process_sse_data(&delta1.to_string());

        // Stop index 0
        let stop0 = json!({"type": "content_block_stop", "index": 0});
        let r0 = acc.process_sse_data(&stop0.to_string()).unwrap();
        assert_eq!(r0.tool_name, "read_file");
        assert!(acc.has_pending());

        // Stop index 1
        let stop1 = json!({"type": "content_block_stop", "index": 1});
        let r1 = acc.process_sse_data(&stop1.to_string()).unwrap();
        assert_eq!(r1.tool_name, "write_file");
        assert!(!acc.has_pending());
    }

    #[test]
    fn test_anthropic_sse_invalid_json() {
        let mut acc = ToolCallAccumulator::new();
        let result = acc.process_sse_data("not valid json");
        assert!(result.is_none());
    }

    #[test]
    fn test_anthropic_sse_unknown_event() {
        let mut acc = ToolCallAccumulator::new();
        let event = json!({"type": "message_start", "message": {}});
        let result = acc.process_sse_data(&event.to_string());
        assert!(result.is_none());
    }

    #[test]
    fn test_openai_non_streaming() {
        let body = json!({
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "tool_calls": [
                            {
                                "id": "call_abc123",
                                "type": "function",
                                "function": {
                                    "name": "get_weather",
                                    "arguments": "{\"location\": \"NYC\"}"
                                }
                            },
                            {
                                "id": "call_def456",
                                "type": "function",
                                "function": {
                                    "name": "get_time",
                                    "arguments": "{\"timezone\": \"EST\"}"
                                }
                            }
                        ]
                    }
                }
            ]
        });

        let calls = ToolCallAccumulator::extract_openai_tool_calls(&body);
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].tool_name, "get_weather");
        assert_eq!(calls[0].tool_id, "call_abc123");
        assert_eq!(calls[0].input_json, "{\"location\": \"NYC\"}");
        assert_eq!(calls[0].index, 0);
        assert_eq!(calls[1].tool_name, "get_time");
        assert_eq!(calls[1].tool_id, "call_def456");
        assert_eq!(calls[1].index, 1);
    }

    #[test]
    fn test_openai_non_streaming_no_tool_calls() {
        let body = json!({
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": "Hello!"
                    }
                }
            ]
        });

        let calls = ToolCallAccumulator::extract_openai_tool_calls(&body);
        assert!(calls.is_empty());
    }

    #[test]
    fn test_openai_non_streaming_empty_body() {
        let body = json!({});
        let calls = ToolCallAccumulator::extract_openai_tool_calls(&body);
        assert!(calls.is_empty());
    }

    #[test]
    fn test_anthropic_non_streaming() {
        let body = json!({
            "id": "msg_123",
            "type": "message",
            "role": "assistant",
            "content": [
                {
                    "type": "text",
                    "text": "Let me check the weather."
                },
                {
                    "type": "tool_use",
                    "id": "toolu_xyz",
                    "name": "get_weather",
                    "input": {"location": "Paris"}
                },
                {
                    "type": "tool_use",
                    "id": "toolu_abc",
                    "name": "get_time",
                    "input": {"timezone": "CET"}
                }
            ]
        });

        let calls = ToolCallAccumulator::extract_anthropic_tool_calls(&body);
        // Index 0 is text, so we get tool calls at indices 1 and 2
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].tool_name, "get_weather");
        assert_eq!(calls[0].tool_id, "toolu_xyz");
        assert_eq!(calls[0].index, 1); // positional index in content array
        assert_eq!(calls[1].tool_name, "get_time");
        assert_eq!(calls[1].tool_id, "toolu_abc");
        assert_eq!(calls[1].index, 2);
    }

    #[test]
    fn test_anthropic_non_streaming_no_tools() {
        let body = json!({
            "content": [
                {"type": "text", "text": "Hello!"}
            ]
        });

        let calls = ToolCallAccumulator::extract_anthropic_tool_calls(&body);
        assert!(calls.is_empty());
    }

    #[test]
    fn test_anthropic_non_streaming_empty_body() {
        let body = json!({});
        let calls = ToolCallAccumulator::extract_anthropic_tool_calls(&body);
        assert!(calls.is_empty());
    }

    #[test]
    fn test_stop_without_start_is_noop() {
        let mut acc = ToolCallAccumulator::new();
        let stop = json!({"type": "content_block_stop", "index": 5});
        let result = acc.process_sse_data(&stop.to_string());
        assert!(result.is_none());
        assert!(!acc.has_pending());
    }

    #[test]
    fn test_delta_without_start_is_noop() {
        let mut acc = ToolCallAccumulator::new();
        let delta = json!({
            "type": "content_block_delta",
            "index": 3,
            "delta": {
                "type": "input_json_delta",
                "partial_json": "{\"key\": \"value\"}"
            }
        });
        let result = acc.process_sse_data(&delta.to_string());
        assert!(result.is_none());
    }
}
