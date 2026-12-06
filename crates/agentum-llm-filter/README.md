# agentum-llm-filter

LLM-aware network interception layer for the Agentum gateway. Understands Anthropic and OpenAI API formats and can parse, evaluate, and block individual tool calls from LLM responses before they reach the AI agent.

## Architecture

```
Agent --> Agentum Gateway (MITM TLS proxy, port 7070)
  |
  +--> [REQUEST to LLM]
  |      |-- Provider detection (api.anthropic.com / api.openai.com)
  |      |-- Prompt text extraction for PII scanning
  |      |-- Request metadata for audit (model, tools, streaming)
  |
  +--> [RESPONSE from LLM]
         |-- Non-streaming: JSON parse -> tool call extraction -> policy eval -> rewrite
         |-- Streaming SSE: event-by-event parse -> buffer tool calls -> eval -> flush/discard
         |-- Audit: every tool call decision logged (LlmToolCallAllowed / LlmToolCallBlocked)
```

## Modules

### `provider` - LLM Provider Detection & Request Analysis

- `detect_provider(host, path)` - Identifies Anthropic or OpenAI from target host/path
- `extract_prompt_text(provider, body)` - Extracts user-visible text from messages for PII scanning
- `extract_request_meta(provider, body)` - Extracts model name, tools requested, streaming flag
- `is_streaming_request(body)` - Checks for `"stream": true`

### `response` - Non-Streaming Response Parser

- `parse_response(provider, body)` - Extracts tool calls from complete JSON responses
- Anthropic: Parses `content[]` blocks where `type == "tool_use"`
- OpenAI: Parses `choices[0].message.tool_calls[]` array

### `evaluator` - Tool Call Policy Evaluation

- `evaluate_tool_calls_simple(tool_calls, ctx)` - Checks against `declared_tools` (sync)
- `evaluate_tool_calls(tool_calls, ctx, policy_check)` - Full eval with Cedar policy callback (async)
- `tool_in_declared(name, declared)` - Wildcard-aware tool name matching (`stripe.*`, `*`)

### `rewriter` - Response Rewriting

- `rewrite_response(provider, body, decisions)` - Strips blocked tool calls from JSON
- Anthropic: Removes `tool_use` blocks, fixes `stop_reason` to `"end_turn"` if all blocked
- OpenAI: Removes from `tool_calls[]`, deletes key if empty, fixes `finish_reason` to `"stop"`

### `sse` - SSE Streaming Filter

- `SseParser` - Incremental SSE event parser handling partial reads
- `StreamingToolCallTracker` - State machine that buffers tool call events, evaluates on completion
  - Anthropic: `content_block_start` -> `content_block_delta` -> `content_block_stop`
  - OpenAI: `delta.tool_calls[i]` with incremental `function.arguments`
- Non-tool events forwarded immediately (zero added latency)

## Three-Gate Evaluation

Each detected tool call is evaluated through three gates:

1. **Declared tools boundary** - Is the tool name in the agent's `allowed_tools` JWT claim?
   - Supports exact match: `"get_weather"` 
   - Supports wildcard suffix: `"stripe.*"` matches `"stripe.charges.create"`
   - Supports match-all: `"*"`

2. **Cedar policy** - Does the Cedar policy allow `Agentum::Action::"mcp.tool.call"` for this agent?
   - Uses the existing `PolicyEngine` with cached evaluation
   - Action: `mcp.tool.call`, resource: tool name (e.g. `Agentum::Resource::"stripe.charges.create"`)

3. **Argument-level blocklist** - Does any `ArgumentRule` regex match the tool call arguments?
   - Per-rule `RuleSeverity`: `Warn`, `Block`, or `BlockAndAlert`
   - Matched rules are reported as audit events regardless of severity

If any blocking gate denies, the tool call is stripped from the response.

## Gateway Integration

The filter is integrated into three proxy response paths:

1. **H1.1 CONNECT tunnel** (`proxy_tls_streams`) - Non-streaming JSON + SSE streaming
2. **H2 CONNECT tunnel** (`proxy_h2_upstream`) - Non-streaming JSON (H2 responses are fully buffered)
3. **Plain HTTP** (`forward_http`) - Not typically used for LLM APIs (requires TLS)

### Observe vs Enforce Mode

- **Enforce mode**: Tool calls are blocked and stripped from responses
- **Observe mode**: Tool calls are logged but not blocked (responses pass through unchanged)

## Audit Events

| Event Type | When |
|---|---|
| `LlmToolCallAllowed` | Tool call detected and forwarded to agent |
| `LlmToolCallBlocked` | Tool call detected and stripped from response |
| `LlmRequestScanned` | LLM request PII scan completed |

## Metrics

| Metric | Type | Labels |
|---|---|---|
| `agentum_llm_filter_tool_calls_total` | counter | `provider`, `outcome` (allowed/blocked) |

## Testing

```bash
# Run all unit tests (56 tests)
cargo test -p agentum-llm-filter

# Run gateway integration tests
cargo test -p agentum-gateway --lib
```

## Why Not eBPF?

The existing eBPF TC hook operates at the packet level (IP/port) and cannot see decrypted TLS content. TLS termination happens in userspace (rustls), so response parsing must also happen in userspace. eBPF remains correctly scoped to fast-path caching of authorized IP/port flows.
