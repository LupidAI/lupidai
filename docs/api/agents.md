# Agents API

Manage AI agent identities in the registry. Agents are the core entity in Agentum — each agent gets a unique Ed25519 keypair, a Cedar policy, and an audit trail.

---

## Data Model

```typescript
interface Agent {
  agent_id:        string;   // UUID
  tenant_id:       string;   // UUID
  name:            string;   // Unique within tenant
  owner_email:     string;
  status:          "provisioning" | "active" | "suspended" | "quarantined" | "decommissioned";
  trust_level:     "low" | "medium" | "high" | "critical";
  public_key_pem:  string | null;   // Ed25519 public key
  version:         number;          // Incremented on credential rotation
  created_at:      string;          // ISO 8601
  updated_at:      string;
}
```

---

## Endpoints

### `POST /agents` — Register Agent

Register a new AI agent. Generates an Ed25519 keypair; public key stored, private key encrypted at rest.

**Required role:** `operator`

**Request:**
```json
{
  "name": "my-langchain-agent",
  "owner_email": "dev@example.com",
  "trust_level": "medium"
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `name` | string | Yes | Unique name within tenant |
| `owner_email` | string | Yes | Email of agent owner/developer |
| `trust_level` | string | No | Default: `medium` |

**Response — 201 Created:**
```json
{
  "agent_id": "550e8400-e29b-41d4-a716-446655440000",
  "name": "my-langchain-agent",
  "owner_email": "dev@example.com",
  "status": "active",
  "trust_level": "medium",
  "public_key_pem": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2Vd...\n-----END PUBLIC KEY-----\n",
  "version": 1,
  "created_at": "2025-01-15T10:00:00Z",
  "updated_at": "2025-01-15T10:00:00Z"
}
```

**Errors:**
- `409 Conflict` — Agent name already taken within tenant

---

### `GET /agents` — List Agents

List all agents in the tenant with optional filtering.

**Required role:** `viewer`

**Query parameters:**

| Parameter | Type | Description |
|---|---|---|
| `status` | string | Filter by status: `active`, `suspended`, `quarantined`, `decommissioned` |
| `trust_level` | string | Filter by trust level |
| `search` | string | Full-text search on name and owner_email |
| `page` | integer | Page number (default: 1) |
| `per_page` | integer | Items per page (default: 20, max: 100) |

```bash
# List active agents
GET /api/v1/agents?status=active

# Search for agents owned by a specific team
GET /api/v1/agents?search=ml-team&status=active&per_page=50
```

**Response — 200 OK:**
```json
{
  "items": [
    {
      "agent_id": "550e8400-e29b-41d4-a716-446655440000",
      "name": "my-langchain-agent",
      "status": "active",
      "trust_level": "medium",
      "version": 1,
      "created_at": "2025-01-15T10:00:00Z"
    }
  ],
  "total": 42,
  "page": 1,
  "per_page": 20
}
```

---

### `GET /agents/stats` — Agent Statistics

Aggregate counts by status. Used by the dashboard overview page.

**Required role:** `viewer`

**Response — 200 OK:**
```json
{
  "total": 100,
  "active": 85,
  "suspended": 8,
  "quarantined": 3,
  "decommissioned": 4,
  "provisioning": 0
}
```

---

### `GET /agents/{agent_id}` — Get Agent

Get full details for a single agent.

**Required role:** `viewer`

**Response — 200 OK:**
```json
{
  "agent_id": "550e8400-e29b-41d4-a716-446655440000",
  "name": "my-langchain-agent",
  "owner_email": "dev@example.com",
  "status": "active",
  "trust_level": "medium",
  "public_key_pem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n",
  "version": 2,
  "created_at": "2025-01-15T10:00:00Z",
  "updated_at": "2025-01-16T08:30:00Z"
}
```

---

### `PUT /agents/{agent_id}` — Update Agent

Update agent metadata. Cannot change `agent_id`, `public_key_pem`, or `status` (use action endpoints for status changes).

**Required role:** `operator`

**Request:**
```json
{
  "name": "updated-agent-name",
  "owner_email": "newowner@example.com",
  "trust_level": "high"
}
```

All fields are optional — only provided fields are updated.

**Response — 200 OK:** Returns updated agent object.

---

### `POST /agents/{agent_id}/kill` — Kill Switch

Immediately decommission an agent. **Irreversible.** Terminates all active sessions within <3 seconds via Redis pub/sub propagation.

**Required role:** `operator`

**Request body:** Empty or `{}`

**Response — 200 OK:**
```json
{
  "agent_id": "550e8400-e29b-41d4-a716-446655440000",
  "status": "decommissioned",
  "sessions_terminated": 3,
  "killed_at": "2025-01-15T10:00:00Z"
}
```

**Side effects:**
- Sets agent status to `decommissioned`
- Inserts all active JWT JTIs into `revocation_blocklist`
- Publishes revocation event to Redis pub/sub
- All gateway instances update bloom filter within ~1s
- Creates audit event: `agent.kill`

---

### `POST /agents/{agent_id}/rotate` — Rotate Credentials

Rotate the agent's Ed25519 keypair. Generates a new keypair; old sessions remain valid until they expire naturally (or until explicitly revoked).

**Required role:** `operator`

**Request:** Empty

**Response — 200 OK:**
```json
{
  "agent_id": "550e8400-e29b-41d4-a716-446655440000",
  "version": 3,
  "public_key_pem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n",
  "rotated_at": "2025-01-15T10:00:00Z"
}
```

**Notes:**
- Increments `version` counter
- Old public key is no longer valid for new JWTs immediately
- Existing sessions authenticated with old key will fail on next verification
- Creates audit event: `agent.rotated`

---

### `POST /agents/{agent_id}/suspend` — Suspend Agent

Suspend the agent. All gateway traffic is blocked immediately. The agent can be re-activated with the `/activate` endpoint.

**Required role:** `operator`

**Request:** `{}` or `{"reason": "Suspicious activity detected"}`

**Response — 200 OK:**
```json
{
  "agent_id": "...",
  "status": "suspended",
  "suspended_at": "2025-01-15T10:00:00Z"
}
```

**Difference from kill:**
- `suspend` → `active`: reversible, agent can resume work
- `kill` → `decommissioned`: irreversible

---

### `POST /agents/{agent_id}/activate` — Re-activate Agent

Re-activate a suspended agent.

**Required role:** `operator`

**Response — 200 OK:**
```json
{
  "agent_id": "...",
  "status": "active",
  "activated_at": "2025-01-15T10:00:00Z"
}
```

---

### `POST /agents/{agent_id}/quarantine` — Quarantine Agent

Put agent in quarantine mode. Traffic is significantly restricted but not fully blocked. Used during security investigations.

**Required role:** `operator`

**Request:** `{"reason": "Potential prompt injection detected", "investigation_id": "INC-2025-001"}`

**Response — 200 OK:**
```json
{
  "agent_id": "...",
  "status": "quarantined",
  "quarantined_at": "2025-01-15T10:00:00Z"
}
```

---

## Agent State Machine

```
                ┌─────────────────┐
                │  Provisioning   │
                └────────┬────────┘
                         │ (setup complete)
                         ▼
                ┌─────────────────┐
          ┌────▶│     Active      │◀────┐
          │     └────────┬────────┘     │
          │              │               │
     activate       suspend/         (re-activate
          │         quarantine        from quarantine)
          │              │               │
          │     ┌────────▼────────┐      │
          └─────│   Suspended     │      │
                └────────┬────────┘      │
                         │               │
                    quarantine          │
                         │               │
                ┌────────▼────────┐      │
                │  Quarantined    │──────┘
                └────────┬────────┘
                         │
                        kill
                         │
                ┌────────▼────────┐
                │ Decommissioned  │  (terminal)
                └─────────────────┘
```

---

## Shadow Agent Promotion

Shadow agents are detected but unregistered agents. They appear in `/api/v1/shadow` and can be promoted:

```bash
POST /api/v1/shadow/{shadow_id}/promote
{
  "name": "detected-crewai-agent",
  "owner_email": "team@example.com",
  "trust_level": "low"
}
```

This creates a full agent record from the detected shadow, linking the shadow fingerprint to the new agent_id.

---

## Orphan Detection

```bash
GET /api/v1/orphans?inactive_days=30
```

Returns agents with no `audit_events` in the last N days. Useful for finding abandoned agents that should be decommissioned.

```json
{
  "orphans": [
    {
      "agent_id": "...",
      "name": "old-experiment-agent",
      "last_activity": "2024-11-01T08:00:00Z",
      "days_inactive": 75
    }
  ]
}
```
