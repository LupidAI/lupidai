use serde_json::Value;

/// Recognized LLM API providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LlmProvider {
    Anthropic,
    OpenAi,
    /// Bedrock Converse API (`/model/*/converse`, `/model/*/converse-stream`).
    /// JSON wire format: `{messages[], system[], toolConfig{tools[]}, ...}`.
    /// Response: `{output:{message:{content:[{toolUse:{toolUseId,name,input}}]}}, stopReason}`.
    BedrockConverse,
    /// Bedrock InvokeModel (`/model/*/invoke`, `/model/*/invoke-with-response-stream`)
    /// for non-Anthropic models (Titan, Llama, Nova, Mistral). Format is
    /// model-specific; we observe but do not attempt tool-call parsing for these
    /// models (Anthropic-on-Bedrock is classified as [`LlmProvider::Anthropic`]).
    BedrockInvokePassthrough,
    /// Google Gemini native generative-language API
    /// (`generativelanguage.googleapis.com`, `:generateContent` /
    /// `:streamGenerateContent`). Request wire format:
    /// `{contents:[{role,parts:[{text}|{functionCall}|{functionResponse}]}], tools[]}`.
    /// Response: `{candidates:[{content:{parts:[{functionCall:{name,args}}]},finishReason}]}`.
    /// Streaming is newline-/`data:`-delimited JSON, NOT the AWS event-stream framing.
    GeminiNative,
    /// Cohere native Chat API v2 (`api.cohere.com` / `api.cohere.ai`, `/v2/chat`).
    /// Request: `{model, messages:[{role,content}], tools[]}`. Response:
    /// `{message:{tool_calls:[{id,function:{name,arguments}}]}, finish_reason}`.
    /// (Cohere's OpenAI-compatible `/v1/chat/completions` is still classified as
    /// [`LlmProvider::OpenAi`]; only the native `/v2/chat` shape uses this arm.)
    CohereNative,
}

impl LlmProvider {
    pub fn as_str(&self) -> &'static str {
        match self {
            LlmProvider::Anthropic => "anthropic",
            LlmProvider::OpenAi => "openai",
            LlmProvider::BedrockConverse => "bedrock-converse",
            LlmProvider::BedrockInvokePassthrough => "bedrock-invoke-passthrough",
            LlmProvider::GeminiNative => "gemini-native",
            LlmProvider::CohereNative => "cohere-native",
        }
    }
}

impl std::fmt::Display for LlmProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Detect LLM provider from the target host and request path.
///
/// This is the **cheap, request-time hint** — it identifies traffic that MIGHT
/// be an LLM API call based on the URL pattern.  It intentionally over-matches
/// to avoid missing any LLM provider.
///
/// False positives are safe because:
/// - `parse_response()` validates the response body structure before any rewriting
/// - `confirm_llm_request()` can validate the request body for a stronger signal
/// - No response modification occurs unless tool calls are found in the expected format
///
/// Uses a two-tier strategy:
///   1. **Path-based detection** (host-independent) — covers all providers
///   2. **Host-specific overrides** — for non-standard paths (Azure, Bedrock, Vertex)
pub fn detect_provider(host: &str, path: &str) -> Option<LlmProvider> {
    let host_no_port = host.split(':').next().unwrap_or(host);

    // ── Tier 1: Path-based detection (covers ALL providers using standard paths) ──

    // Anthropic Messages API — any host serving /v1/messages, PLUS any
    // Anthropic-compatible gateway that serves it under a prefix (e.g.
    // DeepSeek's `/anthropic/v1/messages`). The prefix form is matched on
    // the FINAL path segments (`ends_with`, query string stripped) rather
    // than loosened to a bare `contains`, so a path that merely has
    // "/v1/messages" somewhere in the middle (not as a prefix or a
    // trailing segment) still does not classify.
    //
    // False-positive guard note (fix round 1): this over-match is bounded
    // DIFFERENTLY on each plane. On the cloud gateway and the PDP R22
    // reverse proxy, `confirm_llm_request` (below) runs on the request
    // body and rejects non-LLM callers before any rewriting happens. The
    // endpoint shield-proxy / `agentum-mitm-core` body filter does NOT
    // call `confirm_llm_request` at all — it bounds false positives
    // structurally instead: `filter_sse_stream` / `filter_non_streaming_body`
    // hand the RESPONSE body to the provider-shaped SSE/JSON parsers
    // (`StreamingToolCallTracker` / `parse_tool_calls`), and a body that
    // isn't actually Anthropic/OpenAI-shaped simply yields zero detected
    // tool calls — there is nothing to strip or rewrite, so a false
    // positive here degrades to a no-op forward, not an incorrect block.
    let path_no_query = path.split('?').next().unwrap_or(path);
    if path.starts_with("/v1/messages") || path_no_query.ends_with("/v1/messages") {
        return Some(LlmProvider::Anthropic);
    }

    // OpenAI Chat Completions — any host serving /v1/chat/completions or /chat/completions.
    // OpenRouter and similar OpenAI-compatible aggregators serve under
    // /api/v1/chat/completions; without this, prompt/usage capture silently
    // skips for those providers even though all other gateway logic fires.
    if path.starts_with("/v1/chat/completions")
        || path.starts_with("/chat/completions")
        || path.starts_with("/api/v1/chat/completions")
    {
        return Some(LlmProvider::OpenAi);
    }

    // OpenAI Responses API — any host serving /v1/responses (or /api/v1 variant).
    if path.starts_with("/v1/responses") || path.starts_with("/api/v1/responses") {
        return Some(LlmProvider::OpenAi);
    }

    // ── Tier 2: Host-specific overrides (non-standard paths) ──────────────────

    // ChatGPT-auth Codex path. The Codex CLI, when signed in with a ChatGPT
    // account (not an API key), routes through chatgpt.com's backend instead of
    // api.openai.com. The backend serves the Responses-API request shape under
    // /backend-api/... (e.g. /backend-api/codex/responses) and the legacy chat
    // surface under /backend-api/conversation. Without this arm detect_provider
    // returned None for that host+path, so mitm.rs fell through to a plain copy
    // and produced no prompt capture. The request body is confirmed downstream
    // via confirm_llm_request (Responses `input` or chat `messages`).
    if (host_no_port == "chatgpt.com" || host_no_port.ends_with(".chatgpt.com"))
        && (path.starts_with("/backend-api") || path.contains("/conversation"))
    {
        return Some(LlmProvider::OpenAi);
    }

    // Azure OpenAI — uses /openai/deployments/{id}/chat/completions
    if host_no_port.ends_with(".openai.azure.com")
        && (path.contains("/chat/completions") || path.contains("/responses"))
    {
        return Some(LlmProvider::OpenAi);
    }

    // AWS Bedrock — wraps multiple model families behind the bedrock-runtime host.
    if host_no_port.ends_with(".amazonaws.com") && host_no_port.contains("bedrock-runtime") {
        // Converse / Converse-stream is a single model-agnostic JSON shape.
        if path.contains("/converse") {
            return Some(LlmProvider::BedrockConverse);
        }
        // InvokeModel / invoke-with-response-stream: the model ID is in the path.
        // Anthropic-on-Bedrock carries `anthropic_version` in the body and uses the
        // standard Anthropic Messages wire shape, so route it to the Anthropic arm.
        if path.contains("/invoke") {
            if path.contains("/anthropic.") || path.contains("/claude") {
                return Some(LlmProvider::Anthropic);
            }
            return Some(LlmProvider::BedrockInvokePassthrough);
        }
    }

    // Google Vertex AI with Anthropic models
    if host_no_port.ends_with(".googleapis.com")
        && host_no_port.contains("aiplatform")
        && path.contains("/anthropic/")
    {
        return Some(LlmProvider::Anthropic);
    }

    // Google Gemini native generative-language API. The model ID lives in the
    // path (`/v1beta/models/gemini-2.0-flash:generateContent`), so we match on
    // the host + the `:generateContent` / `:streamGenerateContent` method
    // suffix rather than a fixed prefix. Without this arm `detect_provider`
    // returned `None` for Gemini and the entire response-side filter
    // (DLP scan + Gate-1/2/3 + stop_reason rewrite) was dead (PASS2-GEMINI-01).
    if host_no_port == "generativelanguage.googleapis.com"
        && (path.contains(":generateContent") || path.contains(":streamGenerateContent"))
    {
        return Some(LlmProvider::GeminiNative);
    }

    // Cohere native Chat API v2 (`/v2/chat`). Cohere's OpenAI-compatible
    // `/v1/chat/completions` endpoint is already classified as
    // [`LlmProvider::OpenAi`] by the Tier-1 path check above; this arm covers
    // the native `/v2/chat` shape, which the OpenAI arm cannot parse.
    if (host_no_port == "api.cohere.com" || host_no_port == "api.cohere.ai")
        && path.starts_with("/v2/chat")
    {
        return Some(LlmProvider::CohereNative);
    }

    None
}

/// Validate that a request body is actually an LLM API call, not a false positive.
///
/// `detect_provider()` matches on URL path alone, which can false-positive on
/// non-LLM APIs that happen to use `/v1/messages` or similar paths (e.g. a chat
/// app, notification service, CRM).
///
/// This function checks for structural markers that only exist in real LLM requests:
///
/// | Provider | Required field | Why it's unique |
/// |----------|---------------|-----------------|
/// | Anthropic | `model` + `messages` array | No other API uses this exact combo at /v1/messages |
/// | OpenAI | `model` + `messages` array | Same — /v1/chat/completions is already specific enough |
/// | OpenAI Responses | `model` + `input` | Responses API uses `input` instead of `messages` |
///
/// Returns the confirmed provider, or `None` if the body doesn't look like an LLM request.
/// When `None`, the caller should skip LLM-specific processing (PII scan, tool filter)
/// and forward the request/response unchanged.
pub fn confirm_llm_request(hint: LlmProvider, body: &Value) -> Option<LlmProvider> {
    // Bedrock requests carry the model ID in the URL path, not the body, so the
    // "must have a model field" precondition below does not apply to them.
    match hint {
        LlmProvider::BedrockConverse => {
            // Converse: model-agnostic JSON with a top-level "messages" array.
            if body.get("messages").and_then(|m| m.as_array()).is_some() {
                return Some(LlmProvider::BedrockConverse);
            }
            return None;
        }
        LlmProvider::BedrockInvokePassthrough => {
            // No structural marker we can rely on for model-specific InvokeModel
            // formats. Confirm on the presence of any non-empty object body.
            if body.is_object() && !body.as_object().map(|o| o.is_empty()).unwrap_or(true) {
                return Some(LlmProvider::BedrockInvokePassthrough);
            }
            return None;
        }
        LlmProvider::GeminiNative => {
            // Gemini requests carry the model ID in the URL path, not the body.
            // The structural marker is the top-level `contents` array.
            if body.get("contents").and_then(|c| c.as_array()).is_some() {
                return Some(LlmProvider::GeminiNative);
            }
            return None;
        }
        _ => {}
    }

    // Must have a "model" field — every other LLM API requires this
    body.get("model").and_then(|m| m.as_str())?;

    match hint {
        LlmProvider::Anthropic => {
            // Anthropic: must have "messages" array
            if body.get("messages").and_then(|m| m.as_array()).is_some() {
                return Some(LlmProvider::Anthropic);
            }
            None
        }
        LlmProvider::OpenAi => {
            // Chat Completions: "messages" array
            if body.get("messages").and_then(|m| m.as_array()).is_some() {
                return Some(LlmProvider::OpenAi);
            }
            // Responses API: "input" field (string or array)
            if body.get("input").is_some() {
                return Some(LlmProvider::OpenAi);
            }
            None
        }
        LlmProvider::CohereNative => {
            // Cohere Chat v2: "messages" array (same field name as OpenAI but a
            // distinct content/tool-call shape — see extract + parse arms).
            if body.get("messages").and_then(|m| m.as_array()).is_some() {
                return Some(LlmProvider::CohereNative);
            }
            None
        }
        // Bedrock + Gemini variants are confirmed in the earlier match (which
        // returns before the "model" precondition); they never reach this
        // inner match.
        LlmProvider::BedrockConverse
        | LlmProvider::BedrockInvokePassthrough
        | LlmProvider::GeminiNative => None,
    }
}

/// Whether the request body asks for streaming (`"stream": true`).
pub fn is_streaming_request(body: &Value) -> bool {
    body.get("stream")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

/// Metadata extracted from an LLM API request for audit logging.
#[derive(Debug, Clone)]
pub struct LlmRequestMeta {
    pub provider: LlmProvider,
    pub model: String,
    pub tools_requested: Vec<String>,
    pub streaming: bool,
    /// Rough estimate: chars / 4
    pub estimated_prompt_tokens: usize,
}

/// Extract all user-visible text from a request body for PII scanning.
///
/// Concatenates message content from both Anthropic and OpenAI formats,
/// producing a single string suitable for `DataClassifier::scan()`.
/// This is more precise than scanning raw JSON because it excludes
/// schema definitions, tool names, and other structural fields.
pub fn extract_prompt_text(provider: LlmProvider, body: &Value) -> String {
    let mut text = String::new();

    // Gemini uses a `contents` array (not `messages`); extract its text parts
    // separately so DLP prompt scanning runs on native Gemini requests.
    if provider == LlmProvider::GeminiNative {
        if let Some(contents) = body.get("contents").and_then(|c| c.as_array()) {
            for msg in contents {
                extract_gemini_message_text(msg, &mut text);
            }
        }
        return text;
    }

    let messages = match body.get("messages").and_then(|m| m.as_array()) {
        Some(msgs) => msgs,
        None => return text,
    };

    for msg in messages {
        match provider {
            LlmProvider::Anthropic => extract_anthropic_message_text(msg, &mut text),
            LlmProvider::OpenAi => extract_openai_message_text(msg, &mut text),
            LlmProvider::BedrockConverse => extract_bedrock_converse_message_text(msg, &mut text),
            // Cohere Chat v2 messages: `content` is a string or an array of
            // `{type:"text",text}` parts (OpenAI-like) — reuse the OpenAI
            // text extractor, which handles both shapes.
            LlmProvider::CohereNative => extract_openai_message_text(msg, &mut text),
            // InvokeModel bodies are model-specific; no generic message extraction.
            LlmProvider::BedrockInvokePassthrough => {}
            // Gemini handled above (uses `contents`, returns early).
            LlmProvider::GeminiNative => {}
        }
    }

    text
}

/// A single extracted message from the request body, tagged with the
/// original array index + canonical role so DLP call sites can emit
/// per-message audit events.
///
/// **Tool-result content is deliberately excluded** — that surface is
/// covered by `extract_tool_results_{openai,anthropic}` + the
/// `scan_request_tool_results` body-filter hook, so including it here
/// would double-emit on the same bytes. The two DLP surfaces are
/// disjoint by design (see sprint D.3 QA gate, row 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedMessage {
    /// Canonical role string: `"user"`, `"system"`, `"assistant"`, or
    /// `"developer"` (OpenAI). Anything else is stored as-is.
    pub role: String,
    /// 0-based index into `body.messages[]`. Stable across the request
    /// so dashboards can correlate findings back to the original
    /// message position.
    pub index: u32,
    /// The extracted text. Empty string ⇒ the helper couldn't find any
    /// user-visible text in that message (tool_use only, image only,
    /// etc.). Callers skip empty entries rather than scanning them.
    pub text: String,
}

/// Extract per-message text from a request body for prompt-side DLP.
///
/// Returns one [`ExtractedMessage`] per input message in the request.
/// Messages with no user-visible text (e.g. pure `tool_use` assistant
/// turns, image-only turns) are included with `text = ""` so the
/// caller can still decide whether to scan or skip — having the index
/// preserved matters for audit correlation.
///
/// Tool-result content is excluded on purpose; see [`ExtractedMessage`]
/// for the rationale.
pub fn extract_prompt_messages(provider: LlmProvider, body: &Value) -> Vec<ExtractedMessage> {
    let mut out = Vec::new();

    // Gemini uses a `contents` array (not `messages`). Each entry has a `role`
    // (`"user"` / `"model"`) and a `parts` array; we extract the text parts and
    // skip `functionResponse` parts (the tool-result DLP surface owns those).
    if provider == LlmProvider::GeminiNative {
        if let Some(contents) = body.get("contents").and_then(|c| c.as_array()) {
            for (idx, msg) in contents.iter().enumerate() {
                let role = msg
                    .get("role")
                    .and_then(|r| r.as_str())
                    .unwrap_or("unknown")
                    .to_string();
                let mut text = String::new();
                extract_gemini_prompt_only(msg, &mut text);
                out.push(ExtractedMessage {
                    role,
                    index: idx as u32,
                    text,
                });
            }
        }
        return out;
    }

    // OpenAI Responses API: the conversation lives in a top-level `input` array
    // (not `messages`), and the system prompt is a top-level `instructions`
    // string. This is the shape codex uses over its WebSocket transport
    // (EP-WS-H1 P2.0). Handle it before the `messages` path so the chat
    // Completions shape is unaffected.
    if provider == LlmProvider::OpenAi && body.get("messages").is_none() {
        if let Some(input) = body.get("input").and_then(|i| i.as_array()) {
            let mut idx: u32 = 0;
            // Leading system message from the root `instructions` string.
            if let Some(instructions) = body.get("instructions").and_then(|i| i.as_str()) {
                if !instructions.is_empty() {
                    out.push(ExtractedMessage {
                        role: "system".to_string(),
                        index: idx,
                        text: instructions.to_string(),
                    });
                    idx += 1;
                }
            }
            for item in input {
                let role = item
                    .get("role")
                    .and_then(|r| r.as_str())
                    .unwrap_or("unknown")
                    .to_string();
                let mut text = String::new();
                extract_openai_responses_item_text(item, &mut text);
                out.push(ExtractedMessage {
                    role,
                    index: idx,
                    text,
                });
                idx += 1;
            }
            return out;
        }
    }

    let messages = match body.get("messages").and_then(|m| m.as_array()) {
        Some(msgs) => msgs,
        None => return out,
    };

    for (idx, msg) in messages.iter().enumerate() {
        let role = msg
            .get("role")
            .and_then(|r| r.as_str())
            .unwrap_or("unknown")
            .to_string();
        let mut text = String::new();
        match provider {
            LlmProvider::Anthropic => extract_anthropic_prompt_only(msg, &mut text),
            LlmProvider::OpenAi => extract_openai_prompt_only(msg, &mut text),
            LlmProvider::BedrockConverse => extract_bedrock_converse_prompt_only(msg, &mut text),
            // Cohere Chat v2: skip role="tool" (tool-result DLP surface owns it),
            // otherwise reuse the OpenAI extractor for string/array content.
            LlmProvider::CohereNative => extract_openai_prompt_only(msg, &mut text),
            LlmProvider::BedrockInvokePassthrough => {}
            // Gemini handled above (uses `contents`, returns early).
            LlmProvider::GeminiNative => {}
        }
        out.push(ExtractedMessage {
            role,
            index: idx as u32,
            text,
        });
    }

    out
}

/// Extract user-visible text from a single Gemini `contents[]` entry,
/// **including** `functionResponse` text (full PII surface). Gemini parts are
/// always an array under `parts`; the text-bearing shapes are:
///   - `{ "text": "..." }`                               — user/model text
///   - `{ "functionResponse": { "response": {...} } }`   — tool result
fn extract_gemini_message_text(msg: &Value, out: &mut String) {
    let parts = match msg.get("parts").and_then(|p| p.as_array()) {
        Some(p) => p,
        None => return,
    };
    for part in parts {
        if let Some(t) = part.get("text").and_then(|t| t.as_str()) {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(t);
            continue;
        }
        // functionResponse carries the tool result; its `response` object can
        // hold arbitrary PII. Serialize it so DLP scans the values.
        if let Some(fr) = part.get("functionResponse").and_then(|f| f.get("response")) {
            let s = fr.to_string();
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&s);
        }
    }
}

/// Gemini variant that stops at `functionResponse` (the tool-result DLP
/// surface owns that content — including it here would double-emit).
fn extract_gemini_prompt_only(msg: &Value, out: &mut String) {
    let parts = match msg.get("parts").and_then(|p| p.as_array()) {
        Some(p) => p,
        None => return,
    };
    for part in parts {
        if let Some(t) = part.get("text").and_then(|t| t.as_str()) {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(t);
        }
        // Skip functionCall (no user text) and functionResponse
        // (owned by the tool-result DLP surface).
    }
}

/// Anthropic variant that stops at `tool_result` (the tool-result DLP
/// surface owns that content — we don't want to double-emit).
fn extract_anthropic_prompt_only(msg: &Value, out: &mut String) {
    let content = match msg.get("content") {
        Some(c) => c,
        None => return,
    };

    match content {
        Value::String(s) => {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(s);
        }
        Value::Array(blocks) => {
            for block in blocks {
                let block_type = block.get("type").and_then(|t| t.as_str()).unwrap_or("");
                if block_type == "text" {
                    if let Some(t) = block.get("text").and_then(|t| t.as_str()) {
                        if !out.is_empty() {
                            out.push('\n');
                        }
                        out.push_str(t);
                    }
                }
                // Skip tool_use (no user text), image (not text), and
                // tool_result (owned by scan_request_tool_results).
            }
        }
        _ => {}
    }
}

/// OpenAI variant that excludes role="tool" messages entirely (those
/// are the tool-result DLP surface).
fn extract_openai_prompt_only(msg: &Value, out: &mut String) {
    // Skip role="tool" — the tool-result DLP hook owns that content.
    if msg.get("role").and_then(|r| r.as_str()) == Some("tool") {
        return;
    }
    extract_openai_message_text(msg, out);
}

/// Extract user-visible text from a single OpenAI Responses-API `input[]`
/// item (EP-WS-H1 P2.0).
///
/// Responses-API items carry `content` as either a string or an array of
/// typed parts. The text-bearing part shapes are:
///   - `{ "type": "input_text",  "text": "..." }`   — user/system text
///   - `{ "type": "output_text", "text": "..." }`   — prior assistant text
///   - `{ "type": "function_call_output", "output": "..." }` — tool result
///
/// Some items are bare (no `content`) and instead carry a top-level `text`
/// (reasoning summaries) — handled as a fallback.
fn extract_openai_responses_item_text(item: &Value, out: &mut String) {
    let push = |out: &mut String, s: &str| {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(s);
    };

    match item.get("content") {
        Some(Value::String(s)) => {
            push(out, s);
            return;
        }
        Some(Value::Array(parts)) => {
            for part in parts {
                let part_type = part.get("type").and_then(|t| t.as_str()).unwrap_or("");
                match part_type {
                    "input_text" | "output_text" | "text" | "summary_text" => {
                        if let Some(t) = part.get("text").and_then(|t| t.as_str()) {
                            push(out, t);
                        }
                    }
                    "function_call_output" => {
                        if let Some(o) = part.get("output").and_then(|o| o.as_str()) {
                            push(out, o);
                        }
                    }
                    _ => {}
                }
            }
            return;
        }
        _ => {}
    }

    // Bare item shapes: function_call_output carried at the item level, or a
    // top-level `text` string.
    if let Some(o) = item.get("output").and_then(|o| o.as_str()) {
        push(out, o);
        return;
    }
    if let Some(t) = item.get("text").and_then(|t| t.as_str()) {
        push(out, t);
    }
}

/// Extract user-visible text from a single Bedrock Converse message,
/// **including** `toolResult` content blocks (full PII surface).
///
/// Converse content is always an array of blocks. The blocks relevant to
/// text extraction are:
///   - `{ "text": "..." }`                       — user/assistant text
///   - `{ "toolResult": { "content": [ { "text": "..." }, ... ] } }`
///
/// `toolUse` and `image`/`document` blocks carry no user-visible PII text.
fn extract_bedrock_converse_message_text(msg: &Value, out: &mut String) {
    let content = match msg.get("content").and_then(|c| c.as_array()) {
        Some(c) => c,
        None => return,
    };
    for block in content {
        if let Some(t) = block.get("text").and_then(|t| t.as_str()) {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(t);
            continue;
        }
        if let Some(tr) = block.get("toolResult") {
            if let Some(sub) = tr.get("content").and_then(|c| c.as_array()) {
                for sb in sub {
                    if let Some(t) = sb.get("text").and_then(|t| t.as_str()) {
                        if !out.is_empty() {
                            out.push('\n');
                        }
                        out.push_str(t);
                    }
                }
            }
        }
    }
}

/// Converse variant that stops at `toolResult` (the tool-result DLP surface
/// owns that content — including it here would double-emit).
fn extract_bedrock_converse_prompt_only(msg: &Value, out: &mut String) {
    let content = match msg.get("content").and_then(|c| c.as_array()) {
        Some(c) => c,
        None => return,
    };
    for block in content {
        if let Some(t) = block.get("text").and_then(|t| t.as_str()) {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(t);
        }
        // Skip toolUse (no user text), image/document, and toolResult
        // (owned by scan_request_tool_results).
    }
}

/// Extract text from a single Anthropic message.
///
/// Anthropic messages have `content` as either a string or an array of
/// content blocks (text, image, tool_use, tool_result).
fn extract_anthropic_message_text(msg: &Value, out: &mut String) {
    let content = match msg.get("content") {
        Some(c) => c,
        None => return,
    };

    match content {
        Value::String(s) => {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(s);
        }
        Value::Array(blocks) => {
            for block in blocks {
                let block_type = block.get("type").and_then(|t| t.as_str()).unwrap_or("");

                match block_type {
                    "text" => {
                        if let Some(t) = block.get("text").and_then(|t| t.as_str()) {
                            if !out.is_empty() {
                                out.push('\n');
                            }
                            out.push_str(t);
                        }
                    }
                    "tool_result" => {
                        // tool_result content can be a string or array of blocks
                        if let Some(c) = block.get("content") {
                            match c {
                                Value::String(s) => {
                                    if !out.is_empty() {
                                        out.push('\n');
                                    }
                                    out.push_str(s);
                                }
                                Value::Array(sub_blocks) => {
                                    for sb in sub_blocks {
                                        if sb.get("type").and_then(|t| t.as_str()) == Some("text") {
                                            if let Some(t) = sb.get("text").and_then(|t| t.as_str())
                                            {
                                                if !out.is_empty() {
                                                    out.push('\n');
                                                }
                                                out.push_str(t);
                                            }
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    // Skip tool_use, image — not user-visible text for PII scanning
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

/// Extract text from a single OpenAI message.
///
/// OpenAI messages have `content` as a string, null, or an array of
/// content parts (text, image_url).
fn extract_openai_message_text(msg: &Value, out: &mut String) {
    let content = match msg.get("content") {
        Some(c) => c,
        None => return,
    };

    match content {
        Value::String(s) => {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(s);
        }
        Value::Array(parts) => {
            for part in parts {
                if part.get("type").and_then(|t| t.as_str()) == Some("text") {
                    if let Some(t) = part.get("text").and_then(|t| t.as_str()) {
                        if !out.is_empty() {
                            out.push('\n');
                        }
                        out.push_str(t);
                    }
                }
            }
        }
        _ => {} // null or other
    }
}

/// Extract metadata from an LLM request body for audit logging.
pub fn extract_request_meta(provider: LlmProvider, body: &Value) -> LlmRequestMeta {
    let model = body
        .get("model")
        .and_then(|m| m.as_str())
        .unwrap_or("unknown")
        .to_string();

    let streaming = is_streaming_request(body);

    let tools_requested = extract_tool_names(provider, body);

    let prompt_text = extract_prompt_text(provider, body);
    let estimated_prompt_tokens = prompt_text.len() / 4;

    LlmRequestMeta {
        provider,
        model,
        tools_requested,
        streaming,
        estimated_prompt_tokens,
    }
}

/// Extract tool/function names from the request's tool definitions.
fn extract_tool_names(provider: LlmProvider, body: &Value) -> Vec<String> {
    // Converse declares tools under `toolConfig.tools[].toolSpec.name`, not the
    // top-level `tools[]` array used by OpenAI/Anthropic.
    if provider == LlmProvider::BedrockConverse {
        let tools = match body.pointer("/toolConfig/tools").and_then(|t| t.as_array()) {
            Some(t) => t,
            None => return Vec::new(),
        };
        return tools
            .iter()
            .filter_map(|tool| {
                tool.get("toolSpec")
                    .and_then(|s| s.get("name"))
                    .and_then(|n| n.as_str())
                    .map(String::from)
            })
            .collect();
    }

    // Gemini declares tools under `tools[].functionDeclarations[].name`, a
    // two-level shape distinct from the flat `tools[]` used by the others.
    if provider == LlmProvider::GeminiNative {
        let tools = match body.get("tools").and_then(|t| t.as_array()) {
            Some(t) => t,
            None => return Vec::new(),
        };
        let mut names = Vec::new();
        for tool in tools {
            if let Some(decls) = tool.get("functionDeclarations").and_then(|d| d.as_array()) {
                for decl in decls {
                    if let Some(n) = decl.get("name").and_then(|n| n.as_str()) {
                        names.push(n.to_string());
                    }
                }
            }
        }
        return names;
    }

    let tools = match body.get("tools").and_then(|t| t.as_array()) {
        Some(t) => t,
        None => return Vec::new(),
    };

    tools
        .iter()
        .filter_map(|tool| match provider {
            LlmProvider::Anthropic => {
                // Anthropic: tools[].name
                tool.get("name").and_then(|n| n.as_str()).map(String::from)
            }
            // OpenAI + Cohere Chat v2: tools[].function.name
            LlmProvider::OpenAi | LlmProvider::CohereNative => tool
                .get("function")
                .and_then(|f| f.get("name"))
                .and_then(|n| n.as_str())
                .map(String::from),
            // InvokeModel passthrough: model-specific, no generic tool list.
            // BedrockConverse + GeminiNative handled above.
            LlmProvider::BedrockConverse
            | LlmProvider::BedrockInvokePassthrough
            | LlmProvider::GeminiNative => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // ─── detect_provider ───────────────────────────────────────────────

    #[test]
    fn detect_anthropic() {
        assert_eq!(
            detect_provider("api.anthropic.com", "/v1/messages"),
            Some(LlmProvider::Anthropic)
        );
    }

    #[test]
    fn detect_anthropic_with_port() {
        assert_eq!(
            detect_provider("api.anthropic.com:443", "/v1/messages"),
            Some(LlmProvider::Anthropic)
        );
    }

    #[test]
    fn detect_anthropic_subpath() {
        assert_eq!(
            detect_provider("api.anthropic.com", "/v1/messages?beta=true"),
            Some(LlmProvider::Anthropic)
        );
    }

    #[test]
    fn detect_openai() {
        assert_eq!(
            detect_provider("api.openai.com", "/v1/chat/completions"),
            Some(LlmProvider::OpenAi)
        );
    }

    #[test]
    fn detect_azure_openai() {
        assert_eq!(
            detect_provider(
                "my-resource.openai.azure.com",
                "/openai/deployments/gpt-4/chat/completions?api-version=2024-02-01"
            ),
            Some(LlmProvider::OpenAi)
        );
    }

    #[test]
    fn detect_none_for_stripe() {
        assert_eq!(detect_provider("api.stripe.com", "/v1/charges"), None);
    }

    // ─── Anthropic-compatible prefixed paths (ONPREM Task 2) ───────
    //
    // DeepSeek's Anthropic-compatible endpoint is `/anthropic/v1/messages`,
    // not a bare `/v1/messages` prefix. Before this fix `detect_provider`
    // returned `None` for it, so shield-proxy's body filter never ran
    // Gate-1/2/3 on DeepSeek's Anthropic-shaped responses — SRE agent tool
    // calls streamed through unenforced.

    #[test]
    fn detect_anthropic_compatible_prefixed_path() {
        assert_eq!(
            detect_provider("api.deepseek.com", "/anthropic/v1/messages"),
            Some(LlmProvider::Anthropic)
        );
    }

    #[test]
    fn detect_anthropic_compatible_prefixed_path_with_query() {
        assert_eq!(
            detect_provider("api.deepseek.com", "/anthropic/v1/messages?beta=true"),
            Some(LlmProvider::Anthropic)
        );
    }

    #[test]
    fn detect_openrouter_api_v1_chat_completions_still_openai() {
        // OPEN-26 coverage, pinned here too: the Anthropic ends_with rule
        // must not steal OpenAI-shaped paths that happen to share no
        // suffix with "/v1/messages".
        assert_eq!(
            detect_provider("openrouter.ai", "/api/v1/chat/completions"),
            Some(LlmProvider::OpenAi)
        );
    }

    #[test]
    fn detect_none_for_path_that_merely_contains_v1_messages() {
        // Guard against over-matching: a path that CONTAINS "/v1/messages"
        // in the middle — neither a prefix (existing Tier-1 rule) nor a
        // final-segment suffix (the new rule) — must stay unclassified.
        assert_eq!(
            detect_provider("api.example.com", "/foo/v1/messages/bar"),
            None
        );
    }

    // ─── OpenAI-compatible provider routing via Tier 1 path detection (OPEN-26) ──
    //
    // The six providers added to the agentum-llm-domains seed list (Groq, Mistral,
    // Together, Fireworks, OpenRouter, Cohere) all speak /v1/chat/completions and
    // therefore route to LlmProvider::OpenAi without any host-specific override.

    #[test]
    fn detect_groq_openai_compat() {
        assert_eq!(
            detect_provider("api.groq.com", "/v1/chat/completions"),
            Some(LlmProvider::OpenAi)
        );
    }

    #[test]
    fn detect_mistral_openai_compat() {
        assert_eq!(
            detect_provider("api.mistral.ai", "/v1/chat/completions"),
            Some(LlmProvider::OpenAi)
        );
    }

    #[test]
    fn detect_together_openai_compat() {
        assert_eq!(
            detect_provider("api.together.xyz", "/v1/chat/completions"),
            Some(LlmProvider::OpenAi)
        );
    }

    #[test]
    fn detect_fireworks_openai_compat() {
        assert_eq!(
            detect_provider("api.fireworks.ai", "/v1/chat/completions"),
            Some(LlmProvider::OpenAi)
        );
    }

    #[test]
    fn detect_cohere_openai_compat() {
        // Cohere exposes an OpenAI-compatible /v1/chat/completions endpoint.
        assert_eq!(
            detect_provider("api.cohere.com", "/v1/chat/completions"),
            Some(LlmProvider::OpenAi)
        );
    }

    #[test]
    fn detect_openrouter_api_v1() {
        // OpenRouter serves /api/v1/chat/completions (already in the Tier 1 check).
        assert_eq!(
            detect_provider("openrouter.ai", "/api/v1/chat/completions"),
            Some(LlmProvider::OpenAi)
        );
    }

    // ─── Bedrock detection ─────────────────────────────────────────────

    #[test]
    fn detect_bedrock_converse() {
        assert_eq!(
            detect_provider(
                "bedrock-runtime.us-east-1.amazonaws.com",
                "/model/amazon.titan-tg1-large/converse"
            ),
            Some(LlmProvider::BedrockConverse)
        );
    }

    #[test]
    fn detect_bedrock_converse_stream() {
        assert_eq!(
            detect_provider(
                "bedrock-runtime.us-east-1.amazonaws.com",
                "/model/anthropic.claude-3-sonnet/converse-stream"
            ),
            Some(LlmProvider::BedrockConverse)
        );
    }

    #[test]
    fn detect_bedrock_invoke_anthropic() {
        assert_eq!(
            detect_provider(
                "bedrock-runtime.us-east-1.amazonaws.com",
                "/model/anthropic.claude-3-sonnet-20240229-v1:0/invoke"
            ),
            Some(LlmProvider::Anthropic)
        );
    }

    #[test]
    fn detect_bedrock_invoke_passthrough() {
        assert_eq!(
            detect_provider(
                "bedrock-runtime.us-east-1.amazonaws.com",
                "/model/amazon.titan-tg1-large/invoke"
            ),
            Some(LlmProvider::BedrockInvokePassthrough)
        );
    }

    #[test]
    fn detect_none_for_anthropic_wrong_path() {
        assert_eq!(detect_provider("api.anthropic.com", "/v1/complete"), None);
    }

    // ─── is_streaming_request ──────────────────────────────────────────

    #[test]
    fn streaming_true() {
        let body = json!({"model": "claude-sonnet-4-20250514", "stream": true});
        assert!(is_streaming_request(&body));
    }

    #[test]
    fn streaming_false() {
        let body = json!({"model": "claude-sonnet-4-20250514", "stream": false});
        assert!(!is_streaming_request(&body));
    }

    #[test]
    fn streaming_absent() {
        let body = json!({"model": "claude-sonnet-4-20250514"});
        assert!(!is_streaming_request(&body));
    }

    // ─── extract_prompt_text ───────────────────────────────────────────

    #[test]
    fn extract_anthropic_string_content() {
        let body = json!({
            "messages": [
                {"role": "user", "content": "My SSN is 123-45-6789"}
            ]
        });
        let text = extract_prompt_text(LlmProvider::Anthropic, &body);
        assert_eq!(text, "My SSN is 123-45-6789");
    }

    #[test]
    fn extract_anthropic_content_blocks() {
        let body = json!({
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "Look at this image"},
                        {"type": "image", "source": {"type": "base64", "data": "abc"}}
                    ]
                }
            ]
        });
        let text = extract_prompt_text(LlmProvider::Anthropic, &body);
        assert_eq!(text, "Look at this image");
    }

    #[test]
    fn extract_anthropic_tool_result() {
        let body = json!({
            "messages": [
                {"role": "user", "content": "What's the weather?"},
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "toolu_abc",
                            "content": "72F in San Francisco, john@example.com"
                        }
                    ]
                }
            ]
        });
        let text = extract_prompt_text(LlmProvider::Anthropic, &body);
        assert!(text.contains("What's the weather?"));
        assert!(text.contains("john@example.com"));
    }

    #[test]
    fn extract_openai_string_content() {
        let body = json!({
            "messages": [
                {"role": "system", "content": "You are helpful."},
                {"role": "user", "content": "My email is test@test.com"}
            ]
        });
        let text = extract_prompt_text(LlmProvider::OpenAi, &body);
        assert!(text.contains("You are helpful."));
        assert!(text.contains("test@test.com"));
    }

    #[test]
    fn extract_openai_multipart_content() {
        let body = json!({
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "What is this?"},
                        {"type": "image_url", "image_url": {"url": "https://example.com/img.png"}}
                    ]
                }
            ]
        });
        let text = extract_prompt_text(LlmProvider::OpenAi, &body);
        assert_eq!(text, "What is this?");
    }

    #[test]
    fn extract_openai_null_content() {
        let body = json!({
            "messages": [
                {"role": "assistant", "content": null, "tool_calls": []}
            ]
        });
        let text = extract_prompt_text(LlmProvider::OpenAi, &body);
        assert!(text.is_empty());
    }

    #[test]
    fn extract_empty_messages() {
        let body = json!({"model": "gpt-4o"});
        let text = extract_prompt_text(LlmProvider::OpenAi, &body);
        assert!(text.is_empty());
    }

    // ─── extract_prompt_messages — Responses API `input` shape (EP-WS-H1) ──

    #[test]
    fn extract_responses_input_array_with_instructions() {
        // The codex WS prompt shape: top-level `instructions` (system) +
        // `input` array of items whose content is an array of typed parts.
        let body = json!({
            "type": "response.create",
            "model": "gpt-5.5",
            "instructions": "You are Codex.",
            "input": [
                {
                    "role": "user",
                    "content": [
                        {"type": "input_text", "text": "My email is test@test.com"}
                    ]
                },
                {
                    "role": "assistant",
                    "content": [
                        {"type": "output_text", "text": "Prior reply"}
                    ]
                },
                {
                    "type": "function_call_output",
                    "output": "tool result body"
                }
            ]
        });
        let msgs = extract_prompt_messages(LlmProvider::OpenAi, &body);
        // 1 system (instructions) + 3 input items.
        assert_eq!(msgs.len(), 4);
        assert_eq!(msgs[0].role, "system");
        assert_eq!(msgs[0].index, 0);
        assert_eq!(msgs[0].text, "You are Codex.");
        assert_eq!(msgs[1].role, "user");
        assert_eq!(msgs[1].index, 1);
        assert_eq!(msgs[1].text, "My email is test@test.com");
        assert_eq!(msgs[2].role, "assistant");
        assert_eq!(msgs[2].text, "Prior reply");
        // function_call_output item has no `role` field → "unknown".
        assert_eq!(msgs[3].role, "unknown");
        assert_eq!(msgs[3].text, "tool result body");
    }

    #[test]
    fn extract_responses_input_string_content() {
        let body = json!({
            "model": "gpt-5.5",
            "input": [
                {"role": "user", "content": "plain string content"}
            ]
        });
        let msgs = extract_prompt_messages(LlmProvider::OpenAi, &body);
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].role, "user");
        assert_eq!(msgs[0].text, "plain string content");
    }

    #[test]
    fn extract_responses_empty_input() {
        // Empty `input` array, no instructions → zero messages, no panic.
        let body = json!({
            "model": "gpt-5.5",
            "input": []
        });
        let msgs = extract_prompt_messages(LlmProvider::OpenAi, &body);
        assert!(msgs.is_empty());
    }

    #[test]
    fn extract_responses_input_does_not_shadow_messages() {
        // If `messages` is present, the chat Completions path wins even when
        // `input` also exists.
        let body = json!({
            "model": "gpt-4o",
            "input": [{"role": "user", "content": "from input"}],
            "messages": [{"role": "user", "content": "from messages"}]
        });
        let msgs = extract_prompt_messages(LlmProvider::OpenAi, &body);
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].text, "from messages");
    }

    // ─── extract_request_meta ──────────────────────────────────────────

    #[test]
    fn meta_anthropic_with_tools() {
        let body = json!({
            "model": "claude-sonnet-4-20250514",
            "stream": true,
            "tools": [
                {"name": "get_weather", "description": "Get weather", "input_schema": {}},
                {"name": "search_web", "description": "Search", "input_schema": {}}
            ],
            "messages": [{"role": "user", "content": "Hello"}]
        });
        let meta = extract_request_meta(LlmProvider::Anthropic, &body);
        assert_eq!(meta.provider, LlmProvider::Anthropic);
        assert_eq!(meta.model, "claude-sonnet-4-20250514");
        assert!(meta.streaming);
        assert_eq!(meta.tools_requested, vec!["get_weather", "search_web"]);
        assert!(meta.estimated_prompt_tokens > 0);
    }

    #[test]
    fn meta_openai_with_functions() {
        let body = json!({
            "model": "gpt-4o",
            "tools": [
                {
                    "type": "function",
                    "function": {"name": "get_weather", "parameters": {}}
                }
            ],
            "messages": [{"role": "user", "content": "Hello world"}]
        });
        let meta = extract_request_meta(LlmProvider::OpenAi, &body);
        assert_eq!(meta.model, "gpt-4o");
        assert!(!meta.streaming);
        assert_eq!(meta.tools_requested, vec!["get_weather"]);
    }

    #[test]
    fn meta_no_tools() {
        let body = json!({
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "Hi"}]
        });
        let meta = extract_request_meta(LlmProvider::OpenAi, &body);
        assert!(meta.tools_requested.is_empty());
    }

    // ─── OpenAI Responses API detection ───────────────────────────────

    #[test]
    fn detect_openai_responses_api() {
        assert_eq!(
            detect_provider("api.openai.com", "/v1/responses"),
            Some(LlmProvider::OpenAi)
        );
    }

    #[test]
    fn detect_azure_responses_api() {
        assert_eq!(
            detect_provider(
                "mycompany.openai.azure.com",
                "/openai/deployments/gpt-4o/responses?api-version=2025-03-01"
            ),
            Some(LlmProvider::OpenAi)
        );
    }

    #[test]
    fn detect_chatgpt_codex_backend_responses() {
        // Codex CLI signed in with a ChatGPT account routes through chatgpt.com.
        assert_eq!(
            detect_provider("chatgpt.com", "/backend-api/codex/responses"),
            Some(LlmProvider::OpenAi)
        );
    }

    #[test]
    fn detect_chatgpt_conversation_backend() {
        assert_eq!(
            detect_provider("chatgpt.com", "/backend-api/conversation"),
            Some(LlmProvider::OpenAi)
        );
    }

    #[test]
    fn detect_chatgpt_non_backend_path_is_none() {
        // Static asset / web UI fetches on chatgpt.com must not classify as LLM.
        assert_eq!(detect_provider("chatgpt.com", "/static/main.js"), None);
    }

    // ─── confirm_llm_request ──────────────────────────────────────────

    #[test]
    fn confirm_anthropic_real_request() {
        let body = json!({
            "model": "claude-sonnet-4-20250514",
            "max_tokens": 1024,
            "messages": [{"role": "user", "content": "Hello"}]
        });
        assert_eq!(
            confirm_llm_request(LlmProvider::Anthropic, &body),
            Some(LlmProvider::Anthropic)
        );
    }

    #[test]
    fn confirm_openai_real_request() {
        let body = json!({
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "Hello"}]
        });
        assert_eq!(
            confirm_llm_request(LlmProvider::OpenAi, &body),
            Some(LlmProvider::OpenAi)
        );
    }

    #[test]
    fn confirm_openai_responses_api_request() {
        let body = json!({
            "model": "gpt-4o",
            "input": "What is the weather?"
        });
        assert_eq!(
            confirm_llm_request(LlmProvider::OpenAi, &body),
            Some(LlmProvider::OpenAi)
        );
    }

    #[test]
    fn reject_non_llm_chat_app() {
        // A chat app at /v1/messages with no "model" field
        let body = json!({
            "sender": "user-123",
            "text": "Hey, what's up?",
            "channel": "general"
        });
        assert_eq!(confirm_llm_request(LlmProvider::Anthropic, &body), None);
    }

    #[test]
    fn reject_non_llm_notification_api() {
        // A notification API at /v1/messages
        let body = json!({
            "to": "+1234567890",
            "body": "Your order shipped",
            "from": "+0987654321"
        });
        assert_eq!(confirm_llm_request(LlmProvider::Anthropic, &body), None);
    }

    // ─── Bedrock confirm + meta ───────────────────────────────────────

    #[test]
    fn confirm_bedrock_converse_request() {
        let body = json!({
            "messages": [{"role": "user", "content": [{"text": "Hi"}]}]
        });
        assert_eq!(
            confirm_llm_request(LlmProvider::BedrockConverse, &body),
            Some(LlmProvider::BedrockConverse)
        );
    }

    #[test]
    fn confirm_bedrock_converse_without_messages_is_none() {
        let body = json!({"foo": "bar"});
        assert_eq!(
            confirm_llm_request(LlmProvider::BedrockConverse, &body),
            None
        );
    }

    #[test]
    fn confirm_bedrock_invoke_passthrough_any_body() {
        let body = json!({"inputText": "hello", "textGenerationConfig": {}});
        assert_eq!(
            confirm_llm_request(LlmProvider::BedrockInvokePassthrough, &body),
            Some(LlmProvider::BedrockInvokePassthrough)
        );
    }

    #[test]
    fn bedrock_converse_tool_names_from_tool_config() {
        let body = json!({
            "messages": [{"role": "user", "content": [{"text": "weather?"}]}],
            "toolConfig": {
                "tools": [
                    {"toolSpec": {"name": "get_weather", "inputSchema": {}}},
                    {"toolSpec": {"name": "search_web", "inputSchema": {}}}
                ]
            }
        });
        let meta = extract_request_meta(LlmProvider::BedrockConverse, &body);
        assert_eq!(meta.tools_requested, vec!["get_weather", "search_web"]);
    }

    #[test]
    fn bedrock_converse_prompt_text_extracted() {
        let body = json!({
            "messages": [
                {"role": "user", "content": [{"text": "My SSN is 123-45-6789"}]}
            ]
        });
        let text = extract_prompt_text(LlmProvider::BedrockConverse, &body);
        assert_eq!(text, "My SSN is 123-45-6789");
    }

    // ─── Gemini native detection + confirm + extract ──────────────────

    #[test]
    fn detect_gemini_generate_content() {
        assert_eq!(
            detect_provider(
                "generativelanguage.googleapis.com",
                "/v1beta/models/gemini-2.0-flash:generateContent"
            ),
            Some(LlmProvider::GeminiNative)
        );
    }

    #[test]
    fn detect_gemini_stream_generate_content() {
        assert_eq!(
            detect_provider(
                "generativelanguage.googleapis.com",
                "/v1beta/models/gemini-2.0-flash:streamGenerateContent?alt=sse"
            ),
            Some(LlmProvider::GeminiNative)
        );
    }

    #[test]
    fn detect_gemini_with_port() {
        assert_eq!(
            detect_provider(
                "generativelanguage.googleapis.com:443",
                "/v1beta/models/gemini-pro:generateContent"
            ),
            Some(LlmProvider::GeminiNative)
        );
    }

    #[test]
    fn confirm_gemini_request_has_contents() {
        let body = json!({
            "contents": [
                {"role": "user", "parts": [{"text": "hi"}]}
            ]
        });
        assert_eq!(
            confirm_llm_request(LlmProvider::GeminiNative, &body),
            Some(LlmProvider::GeminiNative)
        );
    }

    #[test]
    fn confirm_gemini_without_contents_is_none() {
        let body = json!({"foo": "bar"});
        assert_eq!(confirm_llm_request(LlmProvider::GeminiNative, &body), None);
    }

    #[test]
    fn extract_gemini_prompt_text() {
        let body = json!({
            "contents": [
                {"role": "user", "parts": [
                    {"text": "My SSN is 123-45-6789"},
                    {"text": "and my email is a@b.com"}
                ]}
            ]
        });
        let text = extract_prompt_text(LlmProvider::GeminiNative, &body);
        assert!(text.contains("123-45-6789"));
        assert!(text.contains("a@b.com"));
    }

    #[test]
    fn extract_gemini_tool_names() {
        let body = json!({
            "contents": [{"role": "user", "parts": [{"text": "weather?"}]}],
            "tools": [
                {"functionDeclarations": [
                    {"name": "get_weather"},
                    {"name": "search_web"}
                ]}
            ]
        });
        let meta = extract_request_meta(LlmProvider::GeminiNative, &body);
        assert_eq!(meta.tools_requested, vec!["get_weather", "search_web"]);
    }

    // ─── Cohere native detection + confirm + extract ──────────────────

    #[test]
    fn detect_cohere_v2_chat() {
        assert_eq!(
            detect_provider("api.cohere.com", "/v2/chat"),
            Some(LlmProvider::CohereNative)
        );
    }

    #[test]
    fn detect_cohere_v2_chat_ai_host() {
        assert_eq!(
            detect_provider("api.cohere.ai", "/v2/chat"),
            Some(LlmProvider::CohereNative)
        );
    }

    #[test]
    fn detect_cohere_v1_compat_still_openai() {
        // The OpenAI-compatible endpoint stays classified as OpenAI.
        assert_eq!(
            detect_provider("api.cohere.com", "/v1/chat/completions"),
            Some(LlmProvider::OpenAi)
        );
    }

    #[test]
    fn confirm_cohere_request_has_messages() {
        let body = json!({
            "model": "command-r-plus",
            "messages": [{"role": "user", "content": "hi"}]
        });
        assert_eq!(
            confirm_llm_request(LlmProvider::CohereNative, &body),
            Some(LlmProvider::CohereNative)
        );
    }

    #[test]
    fn extract_cohere_tool_names() {
        let body = json!({
            "model": "command-r-plus",
            "messages": [{"role": "user", "content": "weather?"}],
            "tools": [
                {"type": "function", "function": {"name": "get_weather", "parameters": {}}}
            ]
        });
        let meta = extract_request_meta(LlmProvider::CohereNative, &body);
        assert_eq!(meta.tools_requested, vec!["get_weather"]);
    }

    #[test]
    fn reject_has_model_but_no_messages() {
        // Has "model" but no "messages" or "input" — not an LLM request
        let body = json!({
            "model": "sedan",
            "year": 2024,
            "color": "blue"
        });
        assert_eq!(confirm_llm_request(LlmProvider::Anthropic, &body), None);
        assert_eq!(confirm_llm_request(LlmProvider::OpenAi, &body), None);
    }

    // ─────────────────────────────────────────────────────────────────────
    // SHAPE-1 TRIPWIRES — these pin the SHARED classifier's current
    // behaviour on purpose. Internal-gateway support is deliberately
    // R22-LOCAL (`agentum_pdp::upstream_shape`) because this classifier is also
    // consumed by the cloud gateway and the endpoint shield-proxy. If someone
    // later "fixes an internal gateway" by widening an arm HERE, these tests fail loudly and
    // point at the cross-plane blast radius instead of shipping it silently.
    //
    // Concretely: several endpoint-plane MCP fences are keyed on
    // `provider.is_none()`. Making bare `/responses` classify globally would
    // starve those fences — a silent enforcement REGRESSION, not a fix.
    // If you intend that, delete these tests in a commit that says why.
    // ─────────────────────────────────────────────────────────────────────

    #[test]
    fn tripwire_bare_responses_is_not_classified_globally() {
        // agent-runtime posts `${baseURL}/responses`. Intentionally UNCLASSIFIED
        // here; R22 opts in per-deployment via PDP_PROXY_PATH_SHAPE.
        assert_eq!(
            detect_provider("internal-gw.example.com", "/responses"),
            None
        );
        assert_eq!(detect_provider("", "/responses"), None);
    }

    #[test]
    fn tripwire_bare_chat_completions_is_classified() {
        // The narrow case that DOES work without any declaration — this is why
        // the original F1 prefix-strip proof was genuine but did not generalise.
        assert_eq!(
            detect_provider("internal-gw.example.com", "/chat/completions"),
            Some(LlmProvider::OpenAi)
        );
    }

    #[test]
    fn tripwire_confirm_requires_top_level_model() {
        // Internal gateways resolve the model server-side and omit it. The
        // relaxation lives in `agentum_pdp::upstream_shape::confirm_declared_shape`
        // and applies ONLY to operator-declared paths — never here.
        let with_model = serde_json::json!({
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "hi"}]
        });
        let without_model = serde_json::json!({ "messages": [{"role": "user", "content": "hi"}] });
        assert_eq!(
            confirm_llm_request(LlmProvider::OpenAi, &with_model),
            Some(LlmProvider::OpenAi)
        );
        assert_eq!(
            confirm_llm_request(LlmProvider::OpenAi, &without_model),
            None,
            "shared confirm must keep requiring a top-level model"
        );
    }
}
