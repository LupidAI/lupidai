# Stdio MCP Interception — Python & TypeScript SDK

## Why this exists

The Agentum gateway proxy mediates outbound HTTP traffic by setting
`HTTPS_PROXY` (and a CA cert) inside the agent process. Every `httpx`,
`requests`, `fetch`, OpenAI/Anthropic SDK call is therefore routed
through the proxy, where Cedar evaluates each request before letting
it reach the upstream provider.

**Stdio MCP servers break this model.** They are spawned as child
processes; the MCP client speaks JSON-RPC 2.0 to them over stdin/stdout
pipes. None of that traffic ever crosses the network, never traverses
`HTTPS_PROXY`, and is therefore invisible to the gateway. A malicious or
buggy stdio MCP can do anything it likes — exfiltrate files, hit
internal APIs, run shell commands — and Agentum has no record.

The stdio interception shim closes this hole at the **MCP client SDK
layer**, before the JSON-RPC `tools/call` request leaves the agent.

## What the shim does

| Step | Action |
|------|--------|
| 1 | Monkey-patch the official MCP SDK's call-tool method (`mcp.ClientSession.call_tool` in Python, `Client.prototype.callTool` in TypeScript). |
| 2 | Resolve the **canonical Cedar action subject** (see below). |
| 3 | `POST /api/v1/sdk/evaluate-tool-call` with `{agent_id, tool_name, arguments}` and `X-Api-Key`. |
| 4 | On `decision == "allow"`: call the original method (the JSON-RPC `tools/call` proceeds normally). |
| 5 | On `decision == "deny"`: return a synthetic MCP-spec `CallToolResult` with `isError: true` and a `[agentum] tool call denied by policy: ...` text block. The pipe is **never** written to. |
| 6 | Audit emit (best-effort) for both outcomes via `POST /api/v1/audit/events`. |

The patch is **fail-closed**: connection errors, non-2xx responses, and
non-JSON bodies all map to deny. Silent pass-through on infra failure
would be a security hole.

## Canonical name format (THE ONE RULE)

Both languages produce the same Cedar action subject:

```
{tool_name}_mcp_{server_name}
```

`tool_name` is the bare name from the JSON-RPC `params.name` field
(e.g. `firecrawl_scrape`). `server_name` is sourced, in order:

1. **Explicit override**: `session._agentum_server_name` (Python) or
   `client._agentumServerName` (TypeScript) set by user code.
2. **Server self-report**: the `serverInfo.name` field returned in the
   `initialize` response. Both shims auto-capture this by patching the
   `initialize` / `connect` methods so call_tool sees it on the very
   first call after handshake.
3. **Fallback**: the bare tool name (no `_mcp_<server>` suffix).

### Why this format

The Anthropic and OpenAI APIs already namespace MCP tool calls when an
LLM picks one — the wire-level tool name the gateway proxy sees is
`firecrawl_scrape_mcp_firecrawl-mcp`, not the bare `firecrawl_scrape`.
By matching that convention in the SDK shim:

- **One Cedar policy file** governs both planes. An operator writes
  `forbid(action == Agentum::Action::"tool:dangerous_op_mcp_firecrawl-mcp")`
  once, and it applies whether the call comes from the gateway proxy
  (LLM → provider API → MCP) or from the SDK shim (agent code →
  stdio MCP).
- **No ambiguity** when two MCP servers expose the same bare tool name
  (e.g. both a `github` and a `gitlab` MCP exposing `create_issue`).

### Helper exports

- Python: `from agentum_sdk.instrumentation.mcp_stdio_patch import namespaced_tool_name`
- TypeScript: `import { namespacedToolName } from '@lupid/agentum-sdk';`

Both take `(tool_name, server_name)` and return the canonical form,
falling back to the bare tool name if `server_name` is empty.

## Wiring into `init()`

Both SDKs install the shim automatically during `agentum.init(...)`:

```python
import agentum_sdk
agentum_sdk.init(gateway="http://localhost:7071", api_key="...")
# The shim is now in place. Any subsequent `mcp.ClientSession`
# you construct will mediate every tools/call.
```

```ts
import { init } from '@lupid/agentum-sdk';
await init({ baseUrl: 'http://localhost:7071', apiKey: '...' });
// Same — `Client.prototype.callTool` is patched.
```

If the official MCP SDK (`mcp` for Python, `@modelcontextprotocol/sdk`
for TypeScript) is **not** installed, the shim is a quiet no-op — it
costs nothing.

## Standalone install

You can also call the shim directly without going through `init()`:

```python
from agentum_sdk.instrumentation import mcp_stdio_patch

mcp_stdio_patch.install_mcp_stdio_patch(
    gateway="http://localhost:7071",
    api_key="ak_…",
    agent_id="agent_…",
)
# … later …
mcp_stdio_patch.uninstall_mcp_stdio_patch()
```

```ts
import { installMcpStdioPatch, uninstallMcpStdioPatch } from '@lupid/agentum-sdk';

installMcpStdioPatch({
  gateway: 'http://localhost:7071',
  apiKey: 'ak_…',
  agentId: 'agent_…',
});
// … later …
uninstallMcpStdioPatch();
```

The patch is idempotent (a second install is a no-op) and stores the
originals as `_agentum_original_call_tool` / `_agentumOriginalCallTool`
so it can fully restore the SDK on uninstall — important for tests.

## Verification

The end-to-end test
`sdk/python/tests/test_mcp_stdio_e2e.py::test_stdio_mcp_shim_allow_and_deny`
proves the design works against a real stdio MCP server fixture:

- `HTTPS_PROXY` is **explicitly unset** (the whole point — the gateway
  proxy cannot see this traffic).
- A Cedar policy is installed via `PUT /api/v1/policies/:agent_id`
  permitting `safe_tool_mcp_agentum-test-mcp` and forbidding
  `dangerous_tool_mcp_agentum-test-mcp`.
- `safe_tool` returns the upstream MCP server's actual reply.
- `dangerous_tool` returns a synthetic `CallToolResult{isError: true}`
  with the deny reason — and crucially the `would have hit prod-db`
  string from the upstream server is **never** present, proving the
  pipe was never written.

A companion test
(`test_shim_fails_closed_when_gateway_unreachable`) points the shim at
a port nothing is listening on and confirms every call denies.

## Limitations / future work

- The shim only handles the **client** side. A compromised stdio MCP
  server can still misbehave once allowed; that's a separate problem
  for endpoint sandboxing (see Phase 7.3 / ISS-039).
- We don't currently inspect `tools/list` responses to feed Cedar's
  catalog. That's a logical next step for write-side policies.
- The `server_name` heuristic relies on `serverInfo.name` being unique
  per deployment. Operators with two stdio MCPs of the same identity
  string should set `_agentum_server_name` explicitly per session.
