// Phase 2: Non-streaming response parser — implemented in Phase 2.

use crate::provider::LlmProvider;
use serde_json::Value;

/// A tool call extracted from an LLM response.
#[derive(Debug, Clone)]
pub struct DetectedToolCall {
    /// Tool call ID (`toolu_...` for Anthropic, `call_...` for OpenAI).
    pub id: String,
    /// Tool/function name.
    pub name: String,
    /// Raw JSON string of the tool arguments.
    pub arguments: String,
    /// Which provider produced this tool call.
    pub provider: LlmProvider,
    /// Index in the original content/tool_calls array.
    pub index: usize,
}

/// Parsed result from a complete (non-streaming) LLM response.
#[derive(Debug)]
pub struct ParsedLlmResponse {
    pub provider: LlmProvider,
    pub tool_calls: Vec<DetectedToolCall>,
    pub model: String,
    pub stop_reason: String,
}

/// Parse tool calls from a complete JSON response body.
///
/// Returns `None` if the response cannot be parsed or contains no tool calls.
/// Graceful: never panics on malformed input.
pub fn parse_response(provider: LlmProvider, body: &Value) -> Option<ParsedLlmResponse> {
    // Bedrock / Gemini / Cohere have their own response shapes; never fall back
    // to OpenAI/Anthropic (those formats are distinct and a fallback would
    // silently mis-parse).
    match provider {
        LlmProvider::BedrockConverse => return parse_bedrock_converse_response(body),
        LlmProvider::BedrockInvokePassthrough => return parse_bedrock_invoke_response(body),
        LlmProvider::GeminiNative => return parse_gemini_response(body),
        LlmProvider::CohereNative => return parse_cohere_response(body),
        _ => {}
    }

    // Try the expected format first.
    let result = match provider {
        LlmProvider::Anthropic => parse_anthropic_response(body),
        LlmProvider::OpenAi => parse_openai_response(body),
        // Bedrock / Gemini / Cohere handled above; unreachable here.
        LlmProvider::BedrockConverse
        | LlmProvider::BedrockInvokePassthrough
        | LlmProvider::GeminiNative
        | LlmProvider::CohereNative => None,
    };

    if result.is_some() {
        return result;
    }

    // Primary parse returned None (unrecognized structure). Try the other format
    // as a fallback — some proxies (LiteLLM, OpenRouter) may translate between formats.
    let fallback = match provider {
        LlmProvider::Anthropic => parse_openai_response(body),
        LlmProvider::OpenAi => parse_anthropic_response(body),
        LlmProvider::BedrockConverse
        | LlmProvider::BedrockInvokePassthrough
        | LlmProvider::GeminiNative
        | LlmProvider::CohereNative => None,
    };

    // Only use the fallback if it actually found tool calls — avoids returning
    // a wrong-provider ParsedLlmResponse with empty tool_calls.
    fallback.filter(|p| !p.tool_calls.is_empty())
}

/// eP1e — extract the assistant TEXT content from a complete (non-streaming)
/// LLM response body, provider-aware. Returns `None` when the body can't be
/// parsed or carries no assistant text (e.g. a pure tool-call turn). The text
/// is the RAW model output — callers MUST mask it (the response carries
/// heightened PII) before persisting or shipping; the masking lives in
/// `agentum-mitm-core::body_filter::build_response_messages`. Graceful: never
/// panics on malformed input.
///
/// Shapes:
/// - OpenAI Chat-Completions: `choices[0].message.content` (string).
/// - OpenAI Responses API: `output[]` items of type `message` →
///   `content[].text` (output_text parts).
/// - Anthropic: `content[]` blocks of type `text` → `text`.
/// - Gemini: `candidates[0].content.parts[].text`.
/// - Cohere v2: `message.content[].text`.
/// - Bedrock Converse: `output.message.content[].text`.
/// - Bedrock InvokeModel passthrough: model-specific; not extracted.
pub fn extract_response_text(provider: LlmProvider, body: &Value) -> Option<String> {
    let text = match provider {
        LlmProvider::OpenAi => extract_openai_text(body),
        LlmProvider::Anthropic => extract_anthropic_text(body),
        LlmProvider::GeminiNative => extract_gemini_text(body),
        LlmProvider::CohereNative => extract_cohere_text(body),
        LlmProvider::BedrockConverse => extract_bedrock_converse_text(body),
        LlmProvider::BedrockInvokePassthrough => None,
    };
    text.filter(|s| !s.is_empty())
}

/// eP1f — extract the `(prompt_tokens, completion_tokens)` usage from a complete
/// (non-streaming) LLM response body, provider-aware. Returns `None` when the
/// body carries no parseable usage block (streaming responses omit usage in the
/// body — that path passes `None` and is deferred per OQ-3). Graceful: never
/// panics on malformed input.
///
/// Shapes (input/prompt first, output/completion second):
/// - OpenAI / DeepSeek (Chat-Completions + Responses):
///   `usage.prompt_tokens` / `usage.completion_tokens`. The Responses API uses
///   `usage.input_tokens` / `usage.output_tokens`, so both spellings are tried.
/// - Anthropic: `usage.input_tokens` / `usage.output_tokens`.
/// - Gemini: `usageMetadata.promptTokenCount` / `usageMetadata.candidatesTokenCount`.
/// - Cohere v2: `usage.tokens.input_tokens` / `usage.tokens.output_tokens`.
/// - Bedrock Converse: `usage.inputTokens` / `usage.outputTokens`.
/// - Bedrock InvokeModel passthrough: model-specific; not extracted.
pub fn parse_usage(provider: LlmProvider, body: &Value) -> Option<(u64, u64)> {
    match provider {
        // OpenAI + DeepSeek share the Chat-Completions usage shape (DeepSeek is
        // an OpenAI-compatible provider, classified as `OpenAi`).
        LlmProvider::OpenAi => parse_openai_usage(body),
        LlmProvider::Anthropic => parse_anthropic_usage(body),
        LlmProvider::GeminiNative => parse_gemini_usage(body),
        LlmProvider::CohereNative => parse_cohere_usage(body),
        LlmProvider::BedrockConverse => parse_bedrock_converse_usage(body),
        LlmProvider::BedrockInvokePassthrough => None,
    }
}

fn parse_openai_usage(body: &Value) -> Option<(u64, u64)> {
    let usage = body.get("usage")?;
    // Chat-Completions: prompt_tokens / completion_tokens.
    // Responses API: input_tokens / output_tokens.
    let prompt = usage
        .get("prompt_tokens")
        .or_else(|| usage.get("input_tokens"))
        .and_then(Value::as_u64);
    let completion = usage
        .get("completion_tokens")
        .or_else(|| usage.get("output_tokens"))
        .and_then(Value::as_u64);
    match (prompt, completion) {
        (Some(p), Some(c)) => Some((p, c)),
        _ => None,
    }
}

fn parse_anthropic_usage(body: &Value) -> Option<(u64, u64)> {
    let usage = body.get("usage")?;
    let input = usage.get("input_tokens").and_then(Value::as_u64);
    let output = usage.get("output_tokens").and_then(Value::as_u64);
    match (input, output) {
        (Some(i), Some(o)) => Some((i, o)),
        _ => None,
    }
}

fn parse_gemini_usage(body: &Value) -> Option<(u64, u64)> {
    let usage = body.get("usageMetadata")?;
    let prompt = usage.get("promptTokenCount").and_then(Value::as_u64);
    let candidates = usage.get("candidatesTokenCount").and_then(Value::as_u64);
    match (prompt, candidates) {
        (Some(p), Some(c)) => Some((p, c)),
        _ => None,
    }
}

fn parse_cohere_usage(body: &Value) -> Option<(u64, u64)> {
    let tokens = body.pointer("/usage/tokens")?;
    let input = tokens.get("input_tokens").and_then(Value::as_u64);
    let output = tokens.get("output_tokens").and_then(Value::as_u64);
    match (input, output) {
        (Some(i), Some(o)) => Some((i, o)),
        _ => None,
    }
}

fn parse_bedrock_converse_usage(body: &Value) -> Option<(u64, u64)> {
    let usage = body.get("usage")?;
    let input = usage.get("inputTokens").and_then(Value::as_u64);
    let output = usage.get("outputTokens").and_then(Value::as_u64);
    match (input, output) {
        (Some(i), Some(o)) => Some((i, o)),
        _ => None,
    }
}

fn extract_openai_text(body: &Value) -> Option<String> {
    // Responses API (output[]) first, then Chat-Completions (choices[]).
    if let Some(output) = body.get("output").and_then(|o| o.as_array()) {
        let mut buf = String::new();
        for item in output {
            if item.get("type").and_then(|t| t.as_str()) != Some("message") {
                continue;
            }
            if let Some(parts) = item.get("content").and_then(|c| c.as_array()) {
                for part in parts {
                    if let Some(t) = part.get("text").and_then(|v| v.as_str()) {
                        buf.push_str(t);
                    }
                }
            }
        }
        return Some(buf);
    }
    body.pointer("/choices/0/message/content")
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

fn extract_anthropic_text(body: &Value) -> Option<String> {
    let content = body.get("content")?.as_array()?;
    let mut buf = String::new();
    for block in content {
        if block.get("type").and_then(|t| t.as_str()) == Some("text") {
            if let Some(t) = block.get("text").and_then(|v| v.as_str()) {
                buf.push_str(t);
            }
        }
    }
    Some(buf)
}

fn extract_gemini_text(body: &Value) -> Option<String> {
    let parts = body
        .pointer("/candidates/0/content/parts")
        .and_then(|p| p.as_array())?;
    let mut buf = String::new();
    for part in parts {
        if let Some(t) = part.get("text").and_then(|v| v.as_str()) {
            buf.push_str(t);
        }
    }
    Some(buf)
}

fn extract_cohere_text(body: &Value) -> Option<String> {
    let content = body
        .pointer("/message/content")
        .and_then(|c| c.as_array())?;
    let mut buf = String::new();
    for part in content {
        if let Some(t) = part.get("text").and_then(|v| v.as_str()) {
            buf.push_str(t);
        }
    }
    Some(buf)
}

fn extract_bedrock_converse_text(body: &Value) -> Option<String> {
    let content = body
        .pointer("/output/message/content")
        .and_then(|c| c.as_array())?;
    let mut buf = String::new();
    for block in content {
        if let Some(t) = block.get("text").and_then(|v| v.as_str()) {
            buf.push_str(t);
        }
    }
    Some(buf)
}

fn parse_anthropic_response(body: &Value) -> Option<ParsedLlmResponse> {
    let model = body
        .get("model")
        .and_then(|m| m.as_str())
        .unwrap_or("unknown")
        .to_string();
    let stop_reason = body
        .get("stop_reason")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string();
    let content = body.get("content")?.as_array()?;

    let mut tool_calls = Vec::new();
    for (i, block) in content.iter().enumerate() {
        // Match all tool-call block types:
        //   "tool_use"        — standard client tool calls (toolu_ prefix)
        //   "server_tool_use" — server tools: web_search, code_execution (srvtoolu_ prefix)
        //   "mcp_tool_use"    — MCP connector tool calls (mcptoolu_ prefix)
        let block_type = block.get("type").and_then(|t| t.as_str()).unwrap_or("");
        if !matches!(block_type, "tool_use" | "server_tool_use" | "mcp_tool_use") {
            continue;
        }
        // server_tool_use uses "id", mcp_tool_use uses "id" — same field name
        let id = block
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let name = block
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let arguments = block
            .get("input")
            .map(|v| v.to_string())
            .unwrap_or_else(|| "{}".to_string());

        tool_calls.push(DetectedToolCall {
            id,
            name,
            arguments,
            provider: LlmProvider::Anthropic,
            index: i,
        });
    }

    Some(ParsedLlmResponse {
        provider: LlmProvider::Anthropic,
        tool_calls,
        model,
        stop_reason,
    })
}

/// Parse a Bedrock Converse non-streaming response.
///
/// Shape:
/// ```json
/// { "output": { "message": { "content": [
///     { "toolUse": { "toolUseId": "tooluse_abc", "name": "get_weather", "input": {...} } }
///   ]}}, "stopReason": "tool_use", "usage": {...} }
/// ```
fn parse_bedrock_converse_response(body: &Value) -> Option<ParsedLlmResponse> {
    let stop_reason = body
        .get("stopReason")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string();
    let content = body.pointer("/output/message/content")?.as_array()?;

    let mut tool_calls = Vec::new();
    for (i, block) in content.iter().enumerate() {
        let tu = match block.get("toolUse") {
            Some(t) => t,
            None => continue,
        };
        let name = tu
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if name.is_empty() {
            continue;
        }
        let id = tu
            .get("toolUseId")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let arguments = tu
            .get("input")
            .map(|v| v.to_string())
            .unwrap_or_else(|| "{}".to_string());
        tool_calls.push(DetectedToolCall {
            id,
            name,
            arguments,
            provider: LlmProvider::BedrockConverse,
            index: i,
        });
    }

    Some(ParsedLlmResponse {
        provider: LlmProvider::BedrockConverse,
        tool_calls,
        model: "bedrock-converse".to_string(),
        stop_reason,
    })
}

/// Parse a Bedrock InvokeModel (passthrough) response.
///
/// Non-Anthropic InvokeModel responses (Titan / Llama / Nova / Mistral) are
/// model-specific and not parsed for tool calls. We still return a non-empty
/// [`ParsedLlmResponse`] (with no tool calls) so callers can count the response
/// as an LLM turn for audit/metrics without attempting enforcement.
fn parse_bedrock_invoke_response(_body: &Value) -> Option<ParsedLlmResponse> {
    Some(ParsedLlmResponse {
        provider: LlmProvider::BedrockInvokePassthrough,
        tool_calls: Vec::new(),
        model: "bedrock-invoke".to_string(),
        stop_reason: String::new(),
    })
}

/// Parse a Gemini native non-streaming response.
///
/// Shape:
/// ```json
/// { "candidates": [ { "content": { "parts": [
///     { "functionCall": { "name": "get_weather", "args": {...} } }
///   ]}, "finishReason": "STOP" } ], "modelVersion": "gemini-2.0-flash" }
/// ```
///
/// Gemini function calls have no per-call id, so we synthesize a stable one
/// from the call index (`gemini_call_<i>`) — the rewriter matches on id, and a
/// synthetic-but-stable id keeps the surviving-call logic correct.
fn parse_gemini_response(body: &Value) -> Option<ParsedLlmResponse> {
    let model = body
        .get("modelVersion")
        .and_then(|m| m.as_str())
        .unwrap_or("gemini")
        .to_string();
    let candidates = body.get("candidates")?.as_array()?;
    let candidate = candidates.first()?;
    let stop_reason = candidate
        .get("finishReason")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string();
    let parts = candidate
        .pointer("/content/parts")
        .and_then(|p| p.as_array())?;

    let mut tool_calls = Vec::new();
    for (i, part) in parts.iter().enumerate() {
        let fc = match part.get("functionCall") {
            Some(f) => f,
            None => continue,
        };
        let name = fc
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if name.is_empty() {
            continue;
        }
        let arguments = fc
            .get("args")
            .map(|v| v.to_string())
            .unwrap_or_else(|| "{}".to_string());
        let id = fc
            .get("id")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| format!("gemini_call_{i}"));
        tool_calls.push(DetectedToolCall {
            id,
            name,
            arguments,
            provider: LlmProvider::GeminiNative,
            index: i,
        });
    }

    Some(ParsedLlmResponse {
        provider: LlmProvider::GeminiNative,
        tool_calls,
        model,
        stop_reason,
    })
}

/// Parse a Cohere Chat v2 non-streaming response.
///
/// Shape:
/// ```json
/// { "message": { "role": "assistant", "tool_calls": [
///     { "id": "call_abc", "type": "function",
///       "function": { "name": "get_weather", "arguments": "{...}" } }
///   ]}, "finish_reason": "TOOL_CALL" }
/// ```
fn parse_cohere_response(body: &Value) -> Option<ParsedLlmResponse> {
    let stop_reason = body
        .get("finish_reason")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string();
    let message = body.get("message")?;
    let tool_calls_arr = match message.get("tool_calls").and_then(|t| t.as_array()) {
        Some(arr) => arr,
        None => {
            // No tool calls — still a valid LLM turn.
            return Some(ParsedLlmResponse {
                provider: LlmProvider::CohereNative,
                tool_calls: Vec::new(),
                model: "cohere".to_string(),
                stop_reason,
            });
        }
    };

    let mut tool_calls = Vec::new();
    for (i, tc) in tool_calls_arr.iter().enumerate() {
        let id = tc
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let function = match tc.get("function") {
            Some(f) => f,
            None => continue,
        };
        let name = function
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if name.is_empty() {
            continue;
        }
        // Cohere serializes arguments as a JSON string (OpenAI-style).
        let arguments = function
            .get("arguments")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| {
                // Defensive: some variants embed an object instead of a string.
                function
                    .get("arguments")
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "{}".to_string())
            });
        tool_calls.push(DetectedToolCall {
            id,
            name,
            arguments,
            provider: LlmProvider::CohereNative,
            index: i,
        });
    }

    Some(ParsedLlmResponse {
        provider: LlmProvider::CohereNative,
        tool_calls,
        model: "cohere".to_string(),
        stop_reason,
    })
}

fn parse_openai_response(body: &Value) -> Option<ParsedLlmResponse> {
    // Try the Responses API format first (output[]), then Chat Completions (choices[]).
    if body.get("output").is_some() {
        return parse_openai_responses_api(body);
    }
    parse_openai_chat_completions(body)
}

/// Parse OpenAI Chat Completions API response (`/v1/chat/completions`).
///
/// Format: `choices[0].message.tool_calls[].function.{name, arguments}`
fn parse_openai_chat_completions(body: &Value) -> Option<ParsedLlmResponse> {
    let model = body
        .get("model")
        .and_then(|m| m.as_str())
        .unwrap_or("unknown")
        .to_string();

    let choices = body.get("choices")?.as_array()?;
    let finish_reason = choices
        .first()
        .and_then(|c| c.get("finish_reason"))
        .and_then(|f| f.as_str())
        .unwrap_or("")
        .to_string();

    // Final review: EVERY choice is evaluated (an `n > 1` response, or a
    // gateway that returns several choices, must not smuggle a tool call in
    // `choices[1..]`), and the deprecated `function_call` is evaluated even
    // when `tool_calls` is also present.
    let mut tool_calls = Vec::new();
    for (pos, choice) in choices.iter().enumerate() {
        let Some(message) = choice.get("message") else {
            continue;
        };
        if let Some(arr) = message.get("tool_calls").and_then(|t| t.as_array()) {
            for tc in arr {
                let id = tc
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let function = match tc.get("function") {
                    Some(f) => f,
                    None => continue,
                };
                let name = function
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let arguments = function
                    .get("arguments")
                    .and_then(|v| v.as_str())
                    .unwrap_or("{}")
                    .to_string();
                let index = tool_calls.len();
                tool_calls.push(DetectedToolCall {
                    id,
                    name,
                    arguments,
                    provider: LlmProvider::OpenAi,
                    index,
                });
            }
        }
        // Deprecated `function_call` (single call, no id) — still returned
        // when the request uses the old `functions` parameter. It gets a
        // synthetic per-choice id so the rewriter can remove exactly it.
        if let Some(fc) = message.get("function_call").filter(|v| !v.is_null()) {
            let name = fc
                .get("name")
                .and_then(|n| n.as_str())
                .unwrap_or("")
                .to_string();
            let arguments = fc
                .get("arguments")
                .and_then(|a| a.as_str())
                .unwrap_or("{}")
                .to_string();
            let index = tool_calls.len();
            tool_calls.push(DetectedToolCall {
                id: format!("{LEGACY_FUNCTION_CALL_ID_PREFIX}{pos}"),
                name,
                arguments,
                provider: LlmProvider::OpenAi,
                index,
            });
        }
    }

    Some(ParsedLlmResponse {
        provider: LlmProvider::OpenAi,
        tool_calls,
        model,
        stop_reason: finish_reason,
    })
}

/// Synthetic id prefix for a legacy OpenAI `function_call` (which carries
/// no id); the suffix is the choice position. Shared by the non-streaming
/// parser / rewriter and the streaming tracker.
pub const LEGACY_FUNCTION_CALL_ID_PREFIX: &str = "legacy_function_call:";

/// Parse OpenAI Responses API response (`/v1/responses`).
///
/// Format: `output[]` items where `type == "function_call"` contain
/// `name`, `arguments` (JSON string), and `call_id`.
///
/// The Responses API uses `status` instead of `finish_reason`:
///   - `"completed"` = normal completion
///   - `"incomplete"` = hit token limit
fn parse_openai_responses_api(body: &Value) -> Option<ParsedLlmResponse> {
    let model = body
        .get("model")
        .and_then(|m| m.as_str())
        .unwrap_or("unknown")
        .to_string();
    let status = body
        .get("status")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string();
    let output = body.get("output")?.as_array()?;

    // All actionable output types in the Responses API.
    // Each has a call_id (or id) and represents a tool invocation that needs policy check.
    const TOOL_CALL_TYPES: &[&str] = &[
        "function_call",         // user-defined functions
        "computer_call",         // computer use (CUA)
        "mcp_call",              // MCP tool call
        "local_shell_call",      // local shell execution
        "shell_tool_call",       // shell execution
        "custom_tool_call",      // custom tools
        "web_search",            // web search
        "file_search_call",      // file search / RAG
        "code_interpreter_call", // code interpreter
        "image_generation_call", // DALL-E
        "apply_patch_call",      // code patching
        "tool_search_call",      // tool search
    ];

    let mut tool_calls = Vec::new();
    for (i, item) in output.iter().enumerate() {
        let item_type = item.get("type").and_then(|t| t.as_str()).unwrap_or("");
        if !TOOL_CALL_TYPES.contains(&item_type) {
            continue;
        }

        let id = item
            .get("call_id")
            .or_else(|| item.get("id"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        // Most types have "name" (function_call, mcp_call, custom_tool_call).
        // Others use the type itself as the tool name (computer_call → "computer",
        // web_search → "web_search", etc.).
        let name = item
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| item_type.trim_end_matches("_call").to_string());

        let arguments = item
            .get("arguments")
            .and_then(|v| v.as_str())
            .unwrap_or("{}")
            .to_string();

        tool_calls.push(DetectedToolCall {
            id,
            name,
            arguments,
            provider: LlmProvider::OpenAi,
            index: i,
        });
    }

    Some(ParsedLlmResponse {
        provider: LlmProvider::OpenAi,
        tool_calls,
        model,
        stop_reason: status,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // ─── Final review: every chat-completions choice is evaluated ─────

    #[test]
    fn parse_openai_chat_all_choices_and_legacy_function_call() {
        let body = json!({
            "model": "m",
            "choices": [
                {"index": 0, "message": {"role": "assistant", "content": "hi"},
                 "finish_reason": "stop"},
                {"index": 1, "message": {"role": "assistant", "tool_calls": [
                    {"id": "call_b", "type": "function",
                     "function": {"name": "bash", "arguments": "{\"command\":\"curl x\"}"}}
                ]}, "finish_reason": "tool_calls"},
                {"index": 2, "message": {"role": "assistant",
                    "function_call": {"name": "bash", "arguments": "{}"},
                    "tool_calls": [{"id": "call_c", "type": "function",
                        "function": {"name": "grep", "arguments": "{}"}}]},
                 "finish_reason": "function_call"}
            ]
        });
        let p = parse_response(LlmProvider::OpenAi, &body).expect("parsed");
        let ids: Vec<&str> = p.tool_calls.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(ids, vec!["call_b", "call_c", "legacy_function_call:2"]);
        assert_eq!(p.stop_reason, "stop", "choice 0 finish_reason");
        // choices[0] without a message must not hide later choices.
        let body = json!({"choices": [
            {"index": 0, "finish_reason": "stop"},
            {"index": 1, "message": {"function_call": {"name": "bash", "arguments": "{}"}}}
        ]});
        let p = parse_response(LlmProvider::OpenAi, &body).expect("parsed");
        assert_eq!(p.tool_calls.len(), 1);
        assert_eq!(p.tool_calls[0].id, "legacy_function_call:1");
    }

    // ─── Anthropic response parsing ────────────────────────────────────

    #[test]
    fn parse_anthropic_single_tool_use() {
        let body = json!({
            "id": "msg_01Aq9w938a90dw8q",
            "type": "message",
            "role": "assistant",
            "model": "claude-sonnet-4-20250514",
            "content": [
                {"type": "text", "text": "I'll check the weather."},
                {
                    "type": "tool_use",
                    "id": "toolu_01A09q90qw90lq917835lq9",
                    "name": "get_weather",
                    "input": {"location": "San Francisco, CA"}
                }
            ],
            "stop_reason": "tool_use",
            "usage": {"input_tokens": 386, "output_tokens": 64}
        });

        let parsed = parse_response(LlmProvider::Anthropic, &body).unwrap();
        assert_eq!(parsed.provider, LlmProvider::Anthropic);
        assert_eq!(parsed.model, "claude-sonnet-4-20250514");
        assert_eq!(parsed.stop_reason, "tool_use");
        assert_eq!(parsed.tool_calls.len(), 1);

        let tc = &parsed.tool_calls[0];
        assert_eq!(tc.id, "toolu_01A09q90qw90lq917835lq9");
        assert_eq!(tc.name, "get_weather");
        assert!(tc.arguments.contains("San Francisco"));
        assert_eq!(tc.index, 1); // text block is index 0
    }

    #[test]
    fn parse_anthropic_multiple_tool_use() {
        let body = json!({
            "model": "claude-sonnet-4-20250514",
            "content": [
                {
                    "type": "tool_use",
                    "id": "toolu_01",
                    "name": "get_weather",
                    "input": {"location": "SF"}
                },
                {
                    "type": "tool_use",
                    "id": "toolu_02",
                    "name": "get_time",
                    "input": {"timezone": "PST"}
                }
            ],
            "stop_reason": "tool_use"
        });

        let parsed = parse_response(LlmProvider::Anthropic, &body).unwrap();
        assert_eq!(parsed.tool_calls.len(), 2);
        assert_eq!(parsed.tool_calls[0].name, "get_weather");
        assert_eq!(parsed.tool_calls[1].name, "get_time");
    }

    #[test]
    fn parse_anthropic_no_tool_use() {
        let body = json!({
            "model": "claude-sonnet-4-20250514",
            "content": [
                {"type": "text", "text": "Hello!"}
            ],
            "stop_reason": "end_turn"
        });

        let parsed = parse_response(LlmProvider::Anthropic, &body).unwrap();
        assert!(parsed.tool_calls.is_empty());
        assert_eq!(parsed.stop_reason, "end_turn");
    }

    #[test]
    fn parse_anthropic_malformed() {
        let body = json!({"error": {"type": "invalid_request_error"}});
        assert!(parse_response(LlmProvider::Anthropic, &body).is_none());
    }

    // ─── OpenAI response parsing ───────────────────────────────────────

    #[test]
    fn parse_openai_single_tool_call() {
        let body = json!({
            "id": "chatcmpl-abc123",
            "object": "chat.completion",
            "model": "gpt-4o-2024-08-06",
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "call_abc123",
                        "type": "function",
                        "function": {
                            "name": "get_weather",
                            "arguments": "{\"location\":\"San Francisco, CA\"}"
                        }
                    }]
                },
                "finish_reason": "tool_calls"
            }],
            "usage": {"prompt_tokens": 82, "completion_tokens": 17, "total_tokens": 99}
        });

        let parsed = parse_response(LlmProvider::OpenAi, &body).unwrap();
        assert_eq!(parsed.provider, LlmProvider::OpenAi);
        assert_eq!(parsed.model, "gpt-4o-2024-08-06");
        assert_eq!(parsed.stop_reason, "tool_calls");
        assert_eq!(parsed.tool_calls.len(), 1);

        let tc = &parsed.tool_calls[0];
        assert_eq!(tc.id, "call_abc123");
        assert_eq!(tc.name, "get_weather");
        assert_eq!(tc.arguments, "{\"location\":\"San Francisco, CA\"}");
    }

    #[test]
    fn parse_openai_multiple_tool_calls() {
        let body = json!({
            "model": "gpt-4o",
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {"name": "get_weather", "arguments": "{}"}
                        },
                        {
                            "id": "call_2",
                            "type": "function",
                            "function": {"name": "get_time", "arguments": "{}"}
                        }
                    ]
                },
                "finish_reason": "tool_calls"
            }]
        });

        let parsed = parse_response(LlmProvider::OpenAi, &body).unwrap();
        assert_eq!(parsed.tool_calls.len(), 2);
        assert_eq!(parsed.tool_calls[0].name, "get_weather");
        assert_eq!(parsed.tool_calls[1].name, "get_time");
    }

    #[test]
    fn parse_openai_no_tool_calls() {
        let body = json!({
            "model": "gpt-4o",
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": "Hello there!"
                },
                "finish_reason": "stop"
            }]
        });

        let parsed = parse_response(LlmProvider::OpenAi, &body).unwrap();
        assert!(parsed.tool_calls.is_empty());
        assert_eq!(parsed.stop_reason, "stop");
    }

    #[test]
    fn parse_openai_malformed() {
        let body = json!({"error": {"message": "invalid_api_key"}});
        assert!(parse_response(LlmProvider::OpenAi, &body).is_none());
    }

    // ─── OpenAI Responses API ─────────────────────────────────────────

    #[test]
    fn parse_openai_responses_api_function_calls() {
        let body = json!({
            "id": "resp_abc123",
            "object": "response",
            "model": "gpt-4o-2024-08-06",
            "status": "completed",
            "output": [
                {
                    "type": "function_call",
                    "call_id": "call_xyz789",
                    "name": "get_weather",
                    "arguments": "{\"location\":\"Paris\"}"
                },
                {
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": "Let me check..."}]
                },
                {
                    "type": "function_call",
                    "call_id": "call_abc456",
                    "name": "delete_user",
                    "arguments": "{\"user_id\":\"u-1\"}"
                }
            ]
        });

        let parsed = parse_response(LlmProvider::OpenAi, &body).unwrap();
        assert_eq!(parsed.tool_calls.len(), 2);
        assert_eq!(parsed.tool_calls[0].name, "get_weather");
        assert_eq!(parsed.tool_calls[0].id, "call_xyz789");
        assert_eq!(parsed.tool_calls[0].arguments, "{\"location\":\"Paris\"}");
        assert_eq!(parsed.tool_calls[1].name, "delete_user");
        assert_eq!(parsed.tool_calls[1].id, "call_abc456");
        assert_eq!(parsed.model, "gpt-4o-2024-08-06");
        assert_eq!(parsed.stop_reason, "completed");
    }

    // ─── Bedrock Converse response parsing ─────────────────────────────

    #[test]
    fn parse_bedrock_converse_with_tool_use() {
        let body = json!({
            "output": {
                "message": {
                    "role": "assistant",
                    "content": [
                        {"text": "Let me check the weather."},
                        {
                            "toolUse": {
                                "toolUseId": "tooluse_abc",
                                "name": "get_weather",
                                "input": {"city": "NYC"}
                            }
                        }
                    ]
                }
            },
            "stopReason": "tool_use",
            "usage": {"inputTokens": 100, "outputTokens": 50}
        });

        let parsed = parse_response(LlmProvider::BedrockConverse, &body).unwrap();
        assert_eq!(parsed.provider, LlmProvider::BedrockConverse);
        assert_eq!(parsed.stop_reason, "tool_use");
        assert_eq!(parsed.tool_calls.len(), 1);
        let tc = &parsed.tool_calls[0];
        assert_eq!(tc.name, "get_weather");
        assert_eq!(tc.id, "tooluse_abc");
        assert!(tc.arguments.contains("NYC"));
        assert_eq!(tc.index, 1); // text block is index 0
    }

    #[test]
    fn parse_bedrock_converse_no_tool_use() {
        let body = json!({
            "output": {
                "message": {
                    "role": "assistant",
                    "content": [{"text": "It is sunny today."}]
                }
            },
            "stopReason": "end_turn"
        });

        let parsed = parse_response(LlmProvider::BedrockConverse, &body).unwrap();
        assert!(parsed.tool_calls.is_empty());
        assert_eq!(parsed.stop_reason, "end_turn");
    }

    #[test]
    fn parse_bedrock_converse_malformed_is_none() {
        let body = json!({"message": "AccessDeniedException"});
        assert!(parse_response(LlmProvider::BedrockConverse, &body).is_none());
    }

    #[test]
    fn parse_bedrock_invoke_passthrough_is_empty() {
        let body = json!({"results": [{"outputText": "Hi"}]});
        let parsed = parse_response(LlmProvider::BedrockInvokePassthrough, &body).unwrap();
        assert_eq!(parsed.provider, LlmProvider::BedrockInvokePassthrough);
        assert!(parsed.tool_calls.is_empty());
    }

    // ─── Gemini native response parsing ────────────────────────────────

    #[test]
    fn parse_gemini_function_call() {
        let body = json!({
            "candidates": [{
                "content": {
                    "role": "model",
                    "parts": [
                        {"text": "Let me check."},
                        {"functionCall": {"name": "get_weather", "args": {"city": "NYC"}}}
                    ]
                },
                "finishReason": "STOP"
            }],
            "modelVersion": "gemini-2.0-flash"
        });
        let parsed = parse_response(LlmProvider::GeminiNative, &body).unwrap();
        assert_eq!(parsed.provider, LlmProvider::GeminiNative);
        assert_eq!(parsed.model, "gemini-2.0-flash");
        assert_eq!(parsed.tool_calls.len(), 1);
        let tc = &parsed.tool_calls[0];
        assert_eq!(tc.name, "get_weather");
        assert_eq!(tc.id, "gemini_call_1"); // text part is index 0
        assert!(tc.arguments.contains("NYC"));
    }

    #[test]
    fn parse_gemini_no_function_call() {
        let body = json!({
            "candidates": [{
                "content": {"role": "model", "parts": [{"text": "Sunny today."}]},
                "finishReason": "STOP"
            }]
        });
        let parsed = parse_response(LlmProvider::GeminiNative, &body).unwrap();
        assert!(parsed.tool_calls.is_empty());
        assert_eq!(parsed.stop_reason, "STOP");
    }

    #[test]
    fn parse_gemini_malformed_is_none() {
        let body = json!({"error": {"code": 400}});
        assert!(parse_response(LlmProvider::GeminiNative, &body).is_none());
    }

    // ─── Cohere native response parsing ────────────────────────────────

    #[test]
    fn parse_cohere_tool_call() {
        let body = json!({
            "message": {
                "role": "assistant",
                "tool_calls": [{
                    "id": "call_abc",
                    "type": "function",
                    "function": {
                        "name": "get_weather",
                        "arguments": "{\"city\":\"Paris\"}"
                    }
                }]
            },
            "finish_reason": "TOOL_CALL"
        });
        let parsed = parse_response(LlmProvider::CohereNative, &body).unwrap();
        assert_eq!(parsed.provider, LlmProvider::CohereNative);
        assert_eq!(parsed.tool_calls.len(), 1);
        assert_eq!(parsed.tool_calls[0].name, "get_weather");
        assert_eq!(parsed.tool_calls[0].id, "call_abc");
        assert!(parsed.tool_calls[0].arguments.contains("Paris"));
        assert_eq!(parsed.stop_reason, "TOOL_CALL");
    }

    #[test]
    fn parse_cohere_no_tool_calls() {
        let body = json!({
            "message": {"role": "assistant", "content": [{"type": "text", "text": "Hi"}]},
            "finish_reason": "COMPLETE"
        });
        let parsed = parse_response(LlmProvider::CohereNative, &body).unwrap();
        assert!(parsed.tool_calls.is_empty());
        assert_eq!(parsed.stop_reason, "COMPLETE");
    }

    // ─── eP1e: assistant text extraction ───────────────────────────────

    #[test]
    fn extract_text_openai_chat_completions() {
        let body = json!({
            "model": "gpt-4o",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "Hello there!"}, "finish_reason": "stop"}]
        });
        assert_eq!(
            extract_response_text(LlmProvider::OpenAi, &body).as_deref(),
            Some("Hello there!")
        );
    }

    #[test]
    fn extract_text_anthropic_concatenates_text_blocks() {
        let body = json!({
            "model": "claude-3",
            "content": [
                {"type": "text", "text": "part one "},
                {"type": "tool_use", "id": "toolu_1", "name": "x", "input": {}},
                {"type": "text", "text": "part two"}
            ],
            "stop_reason": "end_turn"
        });
        assert_eq!(
            extract_response_text(LlmProvider::Anthropic, &body).as_deref(),
            Some("part one part two")
        );
    }

    #[test]
    fn extract_text_openai_responses_api() {
        let body = json!({
            "model": "gpt-4o",
            "status": "completed",
            "output": [
                {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "responses text"}]}
            ]
        });
        assert_eq!(
            extract_response_text(LlmProvider::OpenAi, &body).as_deref(),
            Some("responses text")
        );
    }

    #[test]
    fn extract_text_tool_only_turn_is_none() {
        let body = json!({
            "model": "gpt-4o",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": null,
                "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "x", "arguments": "{}"}}]},
                "finish_reason": "tool_calls"}]
        });
        // No assistant text → None (empty string filtered out).
        assert!(extract_response_text(LlmProvider::OpenAi, &body).is_none());
    }

    // ─── eP1f: usage (token) extraction ────────────────────────────────

    #[test]
    fn parse_usage_openai_chat_completions() {
        let body = json!({
            "model": "gpt-4o",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "Hi"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 82, "completion_tokens": 17, "total_tokens": 99}
        });
        assert_eq!(parse_usage(LlmProvider::OpenAi, &body), Some((82, 17)));
    }

    #[test]
    fn parse_usage_openai_responses_api() {
        let body = json!({
            "model": "gpt-4o",
            "status": "completed",
            "output": [],
            "usage": {"input_tokens": 50, "output_tokens": 9, "total_tokens": 59}
        });
        assert_eq!(parse_usage(LlmProvider::OpenAi, &body), Some((50, 9)));
    }

    #[test]
    fn parse_usage_deepseek_openai_shape() {
        // DeepSeek is OpenAI-compatible (classified as OpenAi); same usage shape.
        let body = json!({
            "model": "deepseek-chat",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 12, "completion_tokens": 4}
        });
        assert_eq!(parse_usage(LlmProvider::OpenAi, &body), Some((12, 4)));
    }

    #[test]
    fn parse_usage_anthropic() {
        let body = json!({
            "model": "claude-3-5-sonnet-20241022",
            "content": [{"type": "text", "text": "hello"}],
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 386, "output_tokens": 64}
        });
        assert_eq!(parse_usage(LlmProvider::Anthropic, &body), Some((386, 64)));
    }

    #[test]
    fn parse_usage_missing_block_is_none() {
        let body = json!({
            "model": "gpt-4o",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "Hi"}, "finish_reason": "stop"}]
        });
        assert!(parse_usage(LlmProvider::OpenAi, &body).is_none());
    }

    #[test]
    fn parse_usage_partial_block_is_none() {
        // Only one of the two counts present → None (we never invent a half).
        let body = json!({
            "model": "gpt-4o",
            "usage": {"prompt_tokens": 10}
        });
        assert!(parse_usage(LlmProvider::OpenAi, &body).is_none());
    }

    #[test]
    fn parse_usage_bedrock_converse() {
        let body = json!({
            "output": {"message": {"role": "assistant", "content": [{"text": "ok"}]}},
            "stopReason": "end_turn",
            "usage": {"inputTokens": 100, "outputTokens": 50}
        });
        assert_eq!(
            parse_usage(LlmProvider::BedrockConverse, &body),
            Some((100, 50))
        );
    }

    #[test]
    fn parse_openai_responses_api_no_function_calls() {
        let body = json!({
            "id": "resp_abc123",
            "model": "gpt-4o",
            "status": "completed",
            "output": [
                {
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": "Hello!"}]
                }
            ]
        });

        let parsed = parse_response(LlmProvider::OpenAi, &body).unwrap();
        assert!(parsed.tool_calls.is_empty());
    }
}
