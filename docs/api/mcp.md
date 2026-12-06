# MCP API

The MCP (Model Context Protocol) API manages authorization enforcement for AI tool calls. Agentum runs an MCP gateway on port `:7072` that intercepts JSON-RPC tool calls and enforces per-agent, per-tool access controls.

---

## MCP Gateway Overview

The MCP gateway acts as a JSON-RPC enforcement layer between AI agents and MCP servers:

```
AI Agent
    │
    │  JSON-RPC 2.0 requests
    ▼
MCP Gateway :7072
    ├─ Verify agent JWT
    ├─ Check agent has access grant for this server
    ├─ Check requested tool is in allowed_tools list
    ├─ Log to audit trail
    └─ Forward to MCP server OR return error
    │
    ▼
MCP Server (registered endpoint)
```

---

## MCP Servers

### `GET /mcp/servers` — List MCP Servers

**Required role:** `viewer`

**Response:**
```json
{
  "items": [
    {
      "server_id": "server-uuid",
      "name": "filesystem-server",
      "endpoint": "http://mcp-server:3000",
      "description": "Local filesystem access tools",
      "created_at": "2025-01-15T10:00:00Z"
    }
  ],
  "total": 3
}
```

---

### `POST /mcp/servers` — Register MCP Server

**Required role:** `admin`

**Request:**
```json
{
  "name": "filesystem-server",
  "endpoint": "http://mcp-server:3000",
  "description": "Local filesystem access tools"
}
```

**Response — 201 Created:**
```json
{
  "server_id": "server-uuid",
  "name": "filesystem-server",
  "endpoint": "http://mcp-server:3000",
  "created_at": "2025-01-15T10:00:00Z"
}
```

---

### `POST /mcp/servers/{server_id}/access` — Grant Agent Access

Grant a specific agent access to a registered MCP server, with optional per-tool scoping.

**Required role:** `admin`

**Request:**
```json
{
  "agent_id": "agent-uuid",
  "allowed_tools": ["read_file", "list_directory"]
}
```

| Field | Type | Description |
|---|---|---|
| `agent_id` | UUID | Agent to grant access |
| `allowed_tools` | string[] | Specific tools the agent can call. Empty array = all tools |

**Response — 201 Created:**
```json
{
  "access_id": "access-uuid",
  "agent_id": "agent-uuid",
  "server_id": "server-uuid",
  "allowed_tools": ["read_file", "list_directory"],
  "created_at": "2025-01-15T10:00:00Z"
}
```

---

## MCP Sessions

A session is created when an agent connects to an MCP server through the gateway.

### `GET /mcp/sessions` — List MCP Sessions

**Required role:** `viewer`

**Query parameters:** `agent_id`, `server_id`, `status` (`active`, `terminated`), `page`, `per_page`

**Response:**
```json
{
  "items": [
    {
      "session_id": "mcp-sess-uuid",
      "agent_id": "agent-uuid",
      "server_id": "server-uuid",
      "server_name": "filesystem-server",
      "status": "active",
      "started_at": "2025-01-15T10:00:00Z",
      "tool_call_count": 42
    }
  ],
  "total": 5
}
```

---

### `POST /mcp/sessions/{session_id}/terminate` — Terminate MCP Session

Immediately terminate an active MCP session.

**Required role:** `operator`

**Response:**
```json
{
  "session_id": "mcp-sess-uuid",
  "status": "terminated",
  "terminated_at": "2025-01-15T10:30:00Z"
}
```

---

## MCP Tool Call History

### `GET /mcp/tool-calls` — List Tool Calls

**Required role:** `viewer`

**Query parameters:** `agent_id`, `server_id`, `session_id`, `tool_name`, `outcome`, `from`, `to`, `page`, `per_page`

**Response:**
```json
{
  "items": [
    {
      "call_id": "call-uuid",
      "session_id": "mcp-sess-uuid",
      "agent_id": "agent-uuid",
      "server_id": "server-uuid",
      "tool_name": "read_file",
      "arguments": {"path": "/tmp/data.csv"},
      "outcome": "allow",
      "ts": "2025-01-15T10:05:00Z",
      "latency_ms": 45
    }
  ],
  "total": 42
}
```

---

## Circuit Breaker

The MCP gateway has a per-server circuit breaker that protects against failed MCP servers:

| State | Behavior | Trigger |
|---|---|---|
| `closed` (normal) | All requests forwarded | — |
| `open` (failed) | All requests rejected with 503 | N consecutive failures |
| `half-open` (testing) | One test request allowed | After backoff period |

Circuit breaker state is visible in the MCP dashboard page and resets automatically. Operators can also manually reset it via the dashboard.

---

## Per-Tool Authorization Example

Configure a LangChain agent that can only read files, never write:

```bash
# 1. Register the filesystem MCP server
curl -X POST /api/v1/mcp/servers \
  -d '{"name":"filesystem","endpoint":"http://mcp-fs:3000"}'

# 2. Grant agent read-only access (specific tools only)
curl -X POST /api/v1/mcp/servers/{server_id}/access \
  -d '{
    "agent_id": "agent-uuid",
    "allowed_tools": ["read_file", "list_directory", "get_file_info"]
    # Note: write_file, delete_file are NOT in the list
  }'

# 3. Agent connects to MCP gateway (not directly to MCP server)
# Agent uses: http://localhost:7072 as MCP endpoint
# Gateway intercepts all tool calls and enforces the allowed_tools list
```

If the agent tries to call `write_file`, the gateway returns a JSON-RPC error:
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "error": {
    "code": -32603,
    "message": "Tool 'write_file' not in allowed_tools for agent 550e8400..."
  }
}
```
