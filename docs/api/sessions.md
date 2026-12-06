# Sessions, Tokens & Delegation API

Manage JWT sessions, capability tokens, and agent-to-agent delegation chains.

---

## Sessions

A session represents an authenticated JWT issued to an agent. The gateway validates the session on every request.

### `GET /sessions` — List Sessions

**Required role:** `viewer`

**Query parameters:**

| Parameter | Description |
|---|---|
| `agent_id` | Filter by agent |
| `status` | `active`, `ended`, `revoked` |
| `page`, `per_page` | Pagination |

**Response:**
```json
{
  "items": [
    {
      "session_id": "sess-uuid",
      "agent_id": "agent-uuid",
      "jwt_jti": "jti-unique-id",
      "started_at": "2025-01-15T10:00:00Z",
      "ended_at": null,
      "status": "active",
      "network_ctx": {
        "ip": "10.0.0.5",
        "user_agent": "LangChain/0.1.0"
      }
    }
  ],
  "total": 12
}
```

---

### `POST /sessions/{session_id}/end` — Terminate Session

Immediately revoke a session. The JWT JTI is added to the revocation blocklist.

**Required role:** `operator`

**Response:**
```json
{
  "session_id": "sess-uuid",
  "status": "revoked",
  "ended_at": "2025-01-15T10:30:00Z"
}
```

---

### `GET /sessions/{session_id}/replay` — Session Audit Replay

Get all audit events for a specific session in chronological order. Used for forensic investigation of what an agent did during a session.

**Required role:** `viewer`

**Response:**
```json
{
  "session_id": "sess-uuid",
  "agent_id": "agent-uuid",
  "events": [
    {
      "event_type": "auth.allow",
      "ts": "2025-01-15T10:00:01Z",
      "action": "http.get",
      "resource": "api.openai.com",
      "outcome": "allow",
      "latency_ms": 0.8
    },
    {
      "event_type": "auth.deny",
      "ts": "2025-01-15T10:00:05Z",
      "action": "http.delete",
      "resource": "production-db.internal",
      "outcome": "deny",
      "reason": "No matching permit policy"
    }
  ]
}
```

---

## Capability Tokens

Capability tokens are **scoped, time-limited access grants** that allow an agent to perform a specific action without going through the full Cedar policy evaluation on every request. They're useful for:

- Pre-authorizing a batch of operations
- Granting temporary elevated access for a specific task
- Delegating a subset of permissions to a sub-agent

### `POST /tokens` — Issue Capability Token

**Required role:** `admin`

**Request:**
```json
{
  "agent_id": "550e8400-e29b-41d4-a716-446655440000",
  "action": "http.post",
  "resource": "api.openai.com",
  "ttl_seconds": 1800
}
```

**Response:**
```json
{
  "token": "eyJhbGci...",
  "agent_id": "550e8400-...",
  "action": "http.post",
  "resource": "api.openai.com",
  "issued_at": "2025-01-15T10:00:00Z",
  "expires_at": "2025-01-15T10:30:00Z"
}
```

The token is HMAC-SHA256 signed with `AGENTUM_CAPABILITY_SECRET_HEX`. The gateway verifies it on receipt without a database lookup.

---

## Delegation

Agent-to-agent delegation allows Agent A to delegate a subset of its permissions to Agent B. The delegation chain is cryptographically verifiable.

**Use case:** A parent orchestrator agent delegates read-only permissions to a child worker agent.

### `POST /delegation` — Create Delegation

**Required role:** `admin`

**Request:**
```json
{
  "delegator_agent_id": "parent-agent-uuid",
  "delegate_agent_id": "child-agent-uuid",
  "actions": ["http.get"],
  "resources": ["api.openai.com"],
  "ttl_seconds": 7200,
  "max_depth": 1
}
```

| Field | Type | Description |
|---|---|---|
| `delegator_agent_id` | UUID | The parent agent granting permission |
| `delegate_agent_id` | UUID | The child agent receiving permission |
| `actions` | string[] | Actions the child can perform |
| `resources` | string[] | Resources the child can access |
| `ttl_seconds` | integer | How long the delegation lasts |
| `max_depth` | integer | Max chain depth (1 = cannot re-delegate) |

**Response:**
```json
{
  "delegation_id": "del-uuid",
  "delegator_agent_id": "parent-uuid",
  "delegate_agent_id": "child-uuid",
  "delegation_token": "eyJhbGci...",
  "current_depth": 1,
  "max_depth": 1,
  "expires_at": "2025-01-15T12:00:00Z"
}
```

The `delegation_token` is included by the child agent in its request headers. The gateway verifies the chain cryptographically.

---

### `GET /delegation/{delegation_id}` — Get Delegation

**Required role:** `viewer`

**Response:**
```json
{
  "delegation_id": "del-uuid",
  "delegator_agent_id": "parent-uuid",
  "delegate_agent_id": "child-uuid",
  "actions": ["http.get"],
  "resources": ["api.openai.com"],
  "current_depth": 1,
  "max_depth": 1,
  "status": "active",
  "expires_at": "2025-01-15T12:00:00Z"
}
```

---

## How the Gateway Uses These

```
Agent request arrives with:
  Authorization: Bearer <jwt>
  X-Capability-Token: <capability-token>   (optional)
  X-Delegation-Token: <delegation-chain>  (optional)

Gateway checks (in order):
  1. If X-Capability-Token present:
     → Verify HMAC signature
     → Check action + resource match
     → Check not expired
     → If valid: allow immediately (skip Cedar eval)

  2. If X-Delegation-Token present:
     → Verify chain signatures
     → Check depth ≤ max_depth
     → Check delegated action + resource match
     → If valid: allow within delegated scope

  3. If only JWT present:
     → Full Cedar policy evaluation
```
