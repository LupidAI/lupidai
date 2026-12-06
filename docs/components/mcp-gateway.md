# MCP Gateway

The MCP Gateway (`:7072`) is a **JSON-RPC 2.0 enforcement layer** for AI tool calls using the Model Context Protocol (MCP). It sits between AI agents and MCP servers, enforcing per-agent, per-tool access controls.

---

## What Is MCP?

The **Model Context Protocol (MCP)** is an open standard that allows AI models to interact with external tools and data sources via JSON-RPC 2.0. An MCP server exposes tools (functions) that AI agents can call — for example, a filesystem server might expose `read_file`, `write_file`, and `list_directory`.

Agentum's MCP gateway adds an authorization layer so operators can:
- Control which agents can access which MCP servers
- Restrict agents to specific tools within a server
- Audit all tool calls
- Terminate misbehaving MCP sessions

---

## Architecture

```
AI Agent (LangChain, etc.)
    │
    │  JSON-RPC 2.0: {"method": "tools/call", "params": {"name": "read_file", ...}}
    │  HTTP to: http://localhost:7072
    ▼
MCP Gateway :7072
    │
    ├─ Verify agent JWT
    │
    ├─ Look up access grant: agent → server mapping
    │    └─ If no grant: return JSON-RPC error
    │
    ├─ Check tool in allowed_tools list
    │    └─ If not allowed: return JSON-RPC error
    │
    ├─ Log to audit: tool_call event
    │
    ├─ Circuit breaker: check server is healthy
    │    └─ If OPEN: return JSON-RPC error 503
    │
    └─ Forward to MCP server endpoint
         └─ Return response to agent
```

---

## Circuit Breaker

Each registered MCP server has an independent circuit breaker that prevents cascading failures:

```
CLOSED (normal)
    │
    │ N consecutive failures
    ▼
OPEN (all requests rejected with "server unavailable")
    │
    │ After backoff period
    ▼
HALF-OPEN (one test request)
    │
    ├─ Success → CLOSED
    └─ Failure → OPEN (longer backoff)
```

**Default settings:**
- Open after: 5 consecutive failures
- Backoff duration: 30 seconds (doubles on repeat failures, caps at 5 minutes)
- Half-open probe timeout: 10 seconds

---

## Session Management

When an agent first connects to the MCP gateway for a given server, a **MCP session** is created. This session:
- Tracks all tool calls made during the session
- Has a configurable timeout (idle or absolute)
- Can be terminated by operators via the dashboard or API
- Is logged in `mcp_sessions` table

---

## Tool Authorization Matrix

```
mcp_server_access table:
  (agent_id, server_id) → allowed_tools[]

Example:
  (agent-A, filesystem-server) → ["read_file", "list_directory"]
  (agent-B, filesystem-server) → []  (all tools — empty = unrestricted)
  (agent-C, filesystem-server) → (no record — access denied entirely)
```

When `allowed_tools` is empty (`[]`), the agent can call **any tool** on that server. When it contains specific tools, only those tools are permitted.

---

## JSON-RPC Error Codes

| Code | Message | Description |
|---|---|---|
| `-32603` | `Tool not allowed` | Tool not in allowed_tools list |
| `-32603` | `No access grant` | Agent not granted access to this server |
| `-32603` | `Server unavailable` | Circuit breaker OPEN |
| `-32603` | `JWT invalid` | Agent authentication failed |
| `-32603` | `Session terminated` | Session was ended by operator |

---

## Integration Example

### Python Agent with MCP

```python
from mcp import Client

# Use Agentum's MCP gateway instead of connecting directly to MCP server
client = Client("http://localhost:7072", headers={
    "Authorization": f"Bearer {agent_jwt}",
    "X-MCP-Server": "filesystem-server"  # Route to the correct MCP server
})

# This call goes through the authorization gate
result = await client.call_tool("read_file", {"path": "/tmp/data.csv"})
```

### Registering and Granting Access

```bash
# 1. Register MCP server
curl -X POST http://localhost:7071/api/v1/mcp/servers \
  -d '{"name":"filesystem","endpoint":"http://mcp-fs:3000","description":"Filesystem tools"}'

# server_id from response: abc-server-uuid

# 2. Grant agent access to specific tools only
curl -X POST http://localhost:7071/api/v1/mcp/servers/abc-server-uuid/access \
  -d '{"agent_id":"agent-uuid","allowed_tools":["read_file","list_directory"]}'

# Agent can now call read_file and list_directory
# Agent CANNOT call write_file or delete_file
```

---

## Monitoring

### Dashboard MCP Page

The `/mcp` dashboard page shows:
- Active MCP sessions with tool call counts
- Tool call history with outcomes (allow/deny)
- Circuit breaker state per server
- Ability to terminate sessions

### Audit Events

All MCP tool calls are logged:
```json
{
  "event_type": "auth.allow",
  "tool": "read_file",
  "resource": "filesystem-server",
  "outcome": "allow",
  "detail": {
    "tool_name": "read_file",
    "server_id": "server-uuid",
    "session_id": "mcp-sess-uuid",
    "arguments_hash": "sha256:..."
  }
}
```
