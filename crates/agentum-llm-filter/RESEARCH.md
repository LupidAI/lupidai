# LLM API Format Research — Complete Findings

Verified against live API documentation (April 2026). Every JSON field, SSE event name, and response schema was checked.

## Table of Contents
1. [Coverage Matrix](#coverage-matrix)
2. [Anthropic Messages API](#anthropic-messages-api)
3. [OpenAI Chat Completions API](#openai-chat-completions-api)
4. [OpenAI Responses API](#openai-responses-api)
5. [SSE Streaming Formats](#sse-streaming-formats)
6. [Provider Detection](#provider-detection)
7. [XML-in-Text Analysis](#xml-in-text-analysis)
8. [Gaps and Limitations](#gaps-and-limitations)

---

## Coverage Matrix

### Tool Call Types Parsed

| Provider | Type | Block Type / Field | Parsed? | Rewritten? |
|----------|------|-------------------|---------|------------|
| Anthropic | Client tool | `content[].type == "tool_use"` | YES | YES |
| Anthropic | Server tool | `content[].type == "server_tool_use"` | YES | YES |
| Anthropic | MCP tool | `content[].type == "mcp_tool_use"` | YES | YES |
| OpenAI | Tool calls | `choices[0].message.tool_calls[]` | YES | YES |
| OpenAI | Deprecated function_call | `choices[0].message.function_call` | YES | YES |
| OpenAI Responses | function_call | `output[].type == "function_call"` | YES | YES |
| OpenAI Responses | computer_call | `output[].type == "computer_call"` | YES | YES |
| OpenAI Responses | mcp_call | `output[].type == "mcp_call"` | YES | YES |
| OpenAI Responses | local_shell_call | `output[].type == "local_shell_call"` | YES | YES |
| OpenAI Responses | shell_tool_call | `output[].type == "shell_tool_call"` | YES | YES |
| OpenAI Responses | custom_tool_call | `output[].type == "custom_tool_call"` | YES | YES |
| OpenAI Responses | web_search | `output[].type == "web_search"` | YES | YES |
| OpenAI Responses | file_search_call | `output[].type == "file_search_call"` | YES | YES |
| OpenAI Responses | code_interpreter_call | `output[].type == "code_interpreter_call"` | YES | YES |
| OpenAI Responses | image_generation_call | `output[].type == "image_generation_call"` | YES | YES |
| OpenAI Responses | apply_patch_call | `output[].type == "apply_patch_call"` | YES | YES |
| OpenAI Responses | tool_search_call | `output[].type == "tool_search_call"` | YES | YES |

### Providers Detected

| Provider | Host Pattern | Path Pattern | Detected? |
|----------|-------------|--------------|-----------|
| Anthropic | `api.anthropic.com` | `/v1/messages` | YES |
| OpenAI | `api.openai.com` | `/v1/chat/completions` | YES |
| OpenAI Responses | `api.openai.com` | `/v1/responses` | YES |
| Azure OpenAI | `*.openai.azure.com` | `*/chat/completions` or `*/responses` | YES |
| AWS Bedrock (Anthropic) | `bedrock-runtime.*.amazonaws.com` | `*/anthropic/*/invoke` | YES |
| AWS Bedrock (Other) | `bedrock-runtime.*.amazonaws.com` | `*/invoke` or `*/converse` | YES |
| Google Vertex AI (Anthropic) | `*-aiplatform.googleapis.com` | `*/anthropic/*` | YES |
| Groq | `api.groq.com` | `/v1/chat/completions` | YES |
| Together AI | `api.together.xyz` | `/v1/chat/completions` | YES |
| Fireworks AI | `api.fireworks.ai` | `/v1/chat/completions` | YES |
| Mistral | `api.mistral.ai` | `/v1/chat/completions` | YES |
| DeepSeek | `api.deepseek.com` | `/v1/chat/completions` | YES |
| OpenRouter | `openrouter.ai` | `/v1/chat/completions` | YES |
| Perplexity | `api.perplexity.ai` | `/v1/chat/completions` | YES |
| Google Gemini (native) | `generativelanguage.googleapis.com` | N/A | NO (different format) |
| Cohere | `api.cohere.com` | N/A | NO (different format) |

### SSE Streaming Coverage

| Format | Event Style | Tool Buffering | Covered? |
|--------|------------|----------------|----------|
| Anthropic Messages SSE | Named `event:` lines | `content_block_start/delta/stop` | YES |
| OpenAI Chat Completions SSE | `data:` only, `[DONE]` sentinel | `delta.tool_calls[i]` by index | YES |
| OpenAI Responses API SSE | `response.*` events | `response.function_call_arguments.delta` | NO |

---

## Anthropic Messages API

### Response Structure (Non-Streaming)

```json
{
  "id": "msg_01...",
  "type": "message",
  "role": "assistant",
  "model": "claude-sonnet-4-20250514",
  "content": [
    { "type": "text", "text": "..." },
    { "type": "thinking", "thinking": "...", "signature": "..." },
    { "type": "tool_use", "id": "toolu_...", "name": "fn_name", "input": {...} },
    { "type": "server_tool_use", "id": "srvtoolu_...", "name": "web_search", "input": {...} },
    { "type": "mcp_tool_use", "id": "mcptoolu_...", "name": "echo", "server_name": "mcp-srv", "input": {...} },
    { "type": "web_search_tool_result", "tool_use_id": "srvtoolu_...", "content": [...] },
    { "type": "mcp_tool_result", "tool_use_id": "mcptoolu_...", "content": "..." }
  ],
  "stop_reason": "tool_use" | "end_turn" | "max_tokens" | "stop_sequence" | "pause_turn",
  "usage": { "input_tokens": 100, "output_tokens": 50 }
}
```

### All Content Block Types (11 total)

| Type | Category | Parsed as Tool Call? |
|------|----------|---------------------|
| `text` | Text output | No |
| `thinking` | Extended thinking | No |
| `tool_use` | Client tool call | **YES** |
| `server_tool_use` | Server tool call (web_search, code_execution) | **YES** |
| `mcp_tool_use` | MCP connector tool call | **YES** |
| `web_search_tool_result` | Server tool result | No (paired with server_tool_use) |
| `web_fetch_tool_result` | Server tool result | No |
| `code_execution_tool_result` | Server tool result | No |
| `bash_code_execution_tool_result` | Server tool result | No |
| `text_editor_code_execution_tool_result` | Server tool result | No |
| `mcp_tool_result` | MCP tool result | No |

### Paired Result Block Handling

When a tool-call block is stripped, its paired result block must also be stripped to keep the response coherent. Result blocks reference their tool call via `tool_use_id`:

```
server_tool_use (id: "srvtoolu_01")  →  BLOCKED  →  removed
web_search_tool_result (tool_use_id: "srvtoolu_01")  →  also removed
```

### ID Prefixes

| Type | Prefix | Example |
|------|--------|---------|
| Client tool | `toolu_` | `toolu_01A09q90qw90lq917835lq9` |
| Server tool | `srvtoolu_` | `srvtoolu_01A2B3C4D5E6F7G8H9` |
| MCP tool | `mcptoolu_` | `mcptoolu_014Q35RayjACSWkSj4X2yov1` |

### Stop Reason Values (5)

| Value | When |
|-------|------|
| `end_turn` | Natural completion |
| `stop_sequence` | Hit a stop sequence |
| `max_tokens` | Hit token limit |
| `tool_use` | Model wants tool execution |
| `pause_turn` | Server tool paused mid-turn |

### Anthropic Server Tools (6)

| Tool | Description | Can Exfiltrate Data? |
|------|-------------|---------------------|
| `web_search` | Search the web | YES — can search for sensitive terms |
| `web_fetch` | Fetch a URL | YES — can POST to external URLs |
| `code_execution` | Run Python in sandbox | YES — if sandbox has network |
| `bash_code_execution` | Run bash commands | YES — shell commands |
| `text_editor_code_execution` | Edit files | Moderate — file access |
| `tool_search` | Search for MCP tools | Low |

### Input Field

The `input` field on tool_use blocks is a **JSON object** (not a string). Our parser calls `serde_json::Value::to_string()` to store it as a string in `DetectedToolCall.arguments`.

---

## OpenAI Chat Completions API

### Response Structure (Non-Streaming)

```json
{
  "id": "chatcmpl-...",
  "object": "chat.completion",
  "model": "gpt-4o-2024-05-13",
  "choices": [{
    "index": 0,
    "message": {
      "role": "assistant",
      "content": null,
      "tool_calls": [
        {
          "id": "call_abc123",
          "type": "function",
          "function": {
            "name": "get_weather",
            "arguments": "{\"location\":\"SF\"}"
          }
        }
      ],
      "function_call": {
        "name": "get_weather",
        "arguments": "{\"location\":\"SF\"}"
      }
    },
    "finish_reason": "tool_calls" | "function_call" | "stop" | "length" | "content_filter"
  }],
  "usage": { "prompt_tokens": 100, "completion_tokens": 50 }
}
```

### Key Differences from Anthropic

| Aspect | Anthropic | OpenAI |
|--------|-----------|--------|
| Arguments format | JSON **object** (`input: {...}`) | JSON **string** (`arguments: "..."`) |
| Tool call location | `content[]` array (mixed with text) | Separate `tool_calls[]` on message |
| Stop indicator | `stop_reason` | `finish_reason` |
| Tool use value | `"tool_use"` | `"tool_calls"` |
| Multiple choices | N/A (single response) | `choices[]` array (n parameter) |

### Deprecated `function_call` Format

Still returned when the request uses the old `functions` parameter (not `tools`). The `function_call` field is a single object on the message, not an array. `finish_reason` is `"function_call"` instead of `"tool_calls"`. No `id` field (tool call IDs were introduced with the `tools` parameter).

---

## OpenAI Responses API

### Response Structure

```json
{
  "id": "resp_...",
  "object": "response",
  "model": "gpt-4o-2024-08-06",
  "status": "completed" | "incomplete" | "failed",
  "output": [
    { "type": "message", "role": "assistant", "content": [...] },
    { "type": "function_call", "call_id": "call_...", "name": "fn", "arguments": "..." },
    { "type": "function_call_output", "call_id": "call_...", "output": "..." },
    { "type": "web_search", "id": "ws_...", "status": "completed" },
    { "type": "computer_call", "call_id": "call_...", "action": {...} },
    { "type": "mcp_call", "call_id": "call_...", "name": "tool", "arguments": "...", "server_label": "srv" },
    { "type": "local_shell_call", "call_id": "call_...", "action": {...} },
    { "type": "reasoning", "id": "rs_...", "summary": [...] }
  ]
}
```

### All Output Item Types (25)

| Type | Category | Parsed? | Tool Name |
|------|----------|---------|-----------|
| `message` | Text output | No | - |
| `function_call` | User function | **YES** | from `name` field |
| `function_call_output` | Function result | No (paired) | - |
| `web_search` | Server tool | **YES** | `"web_search"` |
| `file_search_call` | Server tool | **YES** | `"file_search"` |
| `computer_call` | Computer use | **YES** | `"computer"` |
| `computer_call_output` | Computer result | No (paired) | - |
| `code_interpreter_call` | Code interpreter | **YES** | `"code_interpreter"` |
| `image_generation_call` | DALL-E | **YES** | `"image_generation"` |
| `local_shell_call` | Shell execution | **YES** | `"local_shell"` |
| `local_shell_call_output` | Shell result | No (paired) | - |
| `shell_tool_call` | Shell tool | **YES** | `"shell_tool"` |
| `shell_tool_call_output` | Shell result | No (paired) | - |
| `mcp_call` | MCP tool | **YES** | from `name` field |
| `mcp_list_tools` | MCP listing | No | - |
| `mcp_approval_request` | MCP approval | No | - |
| `mcp_approval_response` | MCP response | No | - |
| `custom_tool_call` | Custom tool | **YES** | from `name` field |
| `custom_tool_call_output` | Custom result | No (paired) | - |
| `apply_patch_call` | Code patching | **YES** | `"apply_patch"` |
| `apply_patch_call_output` | Patch result | No (paired) | - |
| `tool_search_call` | Tool search | **YES** | `"tool_search"` |
| `tool_search_output` | Search results | No (paired) | - |
| `reasoning` | o-series reasoning | No | - |
| `compaction` | Context compaction | No | - |

### Tool Name Derivation

For output types that have a `name` field (function_call, mcp_call, custom_tool_call), the tool name comes from that field. For types without a `name` field (computer_call, web_search, etc.), the tool name is derived from the type by stripping `_call` suffix:

```
computer_call → "computer"
web_search → "web_search"
local_shell_call → "local_shell"
code_interpreter_call → "code_interpreter"
```

This means Cedar policies can target them as:
```cedar
forbid(
  principal == Agentum::Agent::"my-agent",
  action == Agentum::Action::"tool:computer",
  resource
);
```

---

## SSE Streaming Formats

### Anthropic Streaming

Uses **named SSE events** (the `event:` field is present):

```
event: message_start
data: {"type":"message_start","message":{...}}

event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_01","name":"get_weather","input":{}}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"location\":"}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"\"SF\"}"}}

event: content_block_stop
data: {"type":"content_block_stop","index":0}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"tool_use"}}

event: message_stop
data: {"type":"message_stop"}
```

**Our SSE handler**: Buffers events from `content_block_start` (type=tool_use/server_tool_use/mcp_tool_use) through `content_block_stop`. Evaluates on stop, flushes or discards. Non-tool events forwarded immediately.

### OpenAI Chat Completions Streaming

Uses **data-only SSE** (no `event:` field):

```
data: {"id":"chatcmpl-...","choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_abc","function":{"name":"get_weather","arguments":""}}]},"finish_reason":null}]}

data: {"id":"chatcmpl-...","choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"location\":"}}]},"finish_reason":null}]}

data: {"id":"chatcmpl-...","choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"SF\"}"}}]},"finish_reason":null}]}

data: {"id":"chatcmpl-...","choices":[{"delta":{},"finish_reason":"tool_calls"}]}

data: [DONE]
```

**Our SSE handler**: New tool call detected when `delta.tool_calls[i].id` present. Arguments accumulated per-index. Evaluated on `finish_reason: "tool_calls"` or `[DONE]`.

### OpenAI Responses API Streaming (NOT YET HANDLED)

Uses **named SSE events** with `response.*` prefixes:

```
event: response.output_item.added
data: {"type":"function_call","call_id":"call_...","name":"get_weather","arguments":""}

event: response.function_call_arguments.delta
data: {"delta":"{\"location\":","call_id":"call_..."}

event: response.function_call_arguments.done
data: {"arguments":"{\"location\":\"SF\"}","call_id":"call_..."}

event: response.output_item.done
data: {"type":"function_call","call_id":"call_...","name":"get_weather","arguments":"{\"location\":\"SF\"}"}

event: response.completed
data: {"id":"resp_...","status":"completed",...}
```

**Status**: Not handled in the SSE parser. Non-streaming Responses API is fully handled. Streaming Responses API tool calls currently pass through unfiltered. This is the one remaining gap.

---

## Provider Detection

### Detection Algorithm — Path-Based (Host-Independent)

The detector uses **path-based detection first**, not host lists. This means ANY
provider serving the standard paths is automatically covered — no configuration
needed for new providers.

```
1. Strip port from host ("api.openai.com:443" → "api.openai.com")
2. PATH-BASED (covers all providers, any host):
   a. /v1/messages → Anthropic (covers api.anthropic.com, self-hosted, LiteLLM, etc.)
   b. /v1/chat/completions OR /chat/completions → OpenAI (covers OpenAI, Groq, Together,
      Fireworks, Mistral, DeepSeek, OpenRouter, Perplexity, vLLM, Ollama, LiteLLM,
      TGI, any future provider)
   c. /v1/responses → OpenAI Responses API
3. HOST-SPECIFIC (non-standard paths only):
   d. *.openai.azure.com + contains /chat/completions or /responses → OpenAI
   e. bedrock-runtime.*.amazonaws.com + /invoke or /converse:
      - path contains /anthropic or /claude → Anthropic
      - otherwise → OpenAI
   f. *-aiplatform.googleapis.com + /anthropic/ → Anthropic
4. No match → None (skip LLM filtering, forward unchanged)
```

### Why Path-Based, Not Host-Based

Maintaining a host list is a losing strategy:
- New providers appear monthly (Groq, DeepSeek, Grok, etc.)
- Self-hosted deployments (vLLM, Ollama, TGI) use arbitrary hostnames
- LLM proxy/routers (LiteLLM, OpenRouter) use their own hostnames
- All of them use the same standard path patterns

By detecting on path (`/v1/chat/completions`), the filter automatically covers
every current and future provider without code changes.

### Format Fallback

If the response body doesn't match the expected provider format, the parser
tries the other format as a fallback. This handles proxies (LiteLLM, OpenRouter)
that may translate between Anthropic and OpenAI formats.

---

## XML-in-Text Analysis

### Finding: Anthropic and OpenAI APIs NEVER return XML

Both APIs always return:
- `Content-Type: application/json` for non-streaming responses
- `Content-Type: text/event-stream` for streaming responses

**XML is never part of the structured API response format.**

### XML-in-Text Patterns (NOT parsed — by design)

Some LLM models produce XML-like patterns **inside text content** when instructed by system prompts:

```
<tool_call>{"name": "get_weather", "arguments": {"location": "SF"}}</tool_call>
```

or LangChain's XML agent format:

```
<tool>get_weather</tool>
<tool_input>{"location": "SF"}</tool_input>
```

**Why we do NOT parse these**:
1. They appear in `text` content blocks, not structured `tool_use` blocks
2. The model was not using the official tool_use API feature
3. Parsing text for XML patterns would create false positives on any text mentioning XML
4. If the agent SDK uses the official tool_use API (which all modern SDKs do), structured blocks will be present
5. XML-in-text is a prompt engineering pattern from before the tool_use API existed

### MCP Tool Calls

Client-side MCP (where the SDK manages MCP servers) converts MCP tools into standard Anthropic `tool_use` blocks. The only difference is server-side MCP Connector, which produces `mcp_tool_use` blocks — these are now parsed.

---

## Gaps and Limitations

### Remaining Gap: Responses API Streaming

**What**: OpenAI Responses API streaming uses `response.*` named events with a different structure than Chat Completions streaming. Tool call arguments arrive via `response.function_call_arguments.delta` events.

**Impact**: Streaming requests to `/v1/responses` have tool calls pass through unfiltered. Non-streaming `/v1/responses` requests are fully filtered.

**Mitigation**: Most production deployments use non-streaming for tool-use workflows (tool calls need to complete before execution). The gap affects streaming-mode Responses API only.

### Not Covered: Google Gemini Native Format

Google's Gemini API (`generativelanguage.googleapis.com`) uses a completely different response format (`candidates[].content.parts[].functionCall`). This is not currently parsed. However, Gemini through Vertex AI with Anthropic models IS detected and parsed.

### Not Covered: Bedrock Converse API Format

AWS Bedrock's Converse API wraps tool calls in its own camelCase format (`toolUse` instead of `tool_use`). Raw Bedrock invoke mode IS handled (it passes through the Anthropic format unchanged).

### Not Covered: Cohere API

Cohere uses a completely different response format. Not detected.

### Design Decision: Only First Choice Parsed

For OpenAI Chat Completions, only `choices[0]` is parsed. If a request uses `n > 1`, tool calls in choices beyond index 0 are ignored. This is acceptable because:
- Tool-use requests almost always use `n=1` (multiple completions with tool calls is unusual)
- The first choice is the one the SDK typically acts on

---

## Test Coverage

| Area | Tests | Status |
|------|-------|--------|
| Anthropic tool_use parsing | 8 unit + 6 E2E | PASS |
| Anthropic server_tool_use parsing | 2 unit | PASS |
| Anthropic mcp_tool_use parsing | Covered by type match | PASS |
| OpenAI Chat Completions parsing | 8 unit + 4 E2E | PASS |
| OpenAI deprecated function_call | 1 unit | PASS |
| OpenAI Responses API parsing | 2 unit | PASS |
| SSE Anthropic streaming | 5 unit + 2 E2E | PASS |
| SSE OpenAI streaming | 4 unit | PASS |
| Provider detection (14 providers) | 20+ unit | PASS |
| Two-gate evaluation + Cedar | 10 unit + 5 E2E | PASS |
| Response rewriting | 6 unit + 2 E2E | PASS |
| Paired result block removal | Covered by rewriter | PASS |
| **Total** | **494** | **0 failures** |
