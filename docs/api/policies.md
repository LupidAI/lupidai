# Policies API

Manage Cedar authorization policies for AI agents. Policies define what actions an agent is allowed to perform and on which resources.

---

## Cedar Policy Language

Agentum uses **AWS Cedar** — a formally verifiable authorization policy language. Cedar's key properties:

- **Formally proven:** Evaluation always terminates (no infinite loops possible)
- **Deny-overrides:** A `forbid` policy always wins over `permit`
- **Typed:** Entity types are validated at parse time
- **Fast:** Sub-millisecond evaluation for typical policy sets

### Cedar Entity Types in Agentum

| Cedar Type | Maps To | Example |
|---|---|---|
| `Agentum::Agent` | Agent UUID | `Agentum::Agent::"550e8400-e29b-41d4-a716-446655440000"` |
| `Agentum::Action` | HTTP method + action | `Agentum::Action::"http.get"` |
| `Agentum::Resource` | Target hostname/resource | `Agentum::Resource::"api.openai.com"` |

### Policy Syntax

```cedar
// Permit structure
permit(
  principal [== Agentum::Agent::"<agent_id>" | in <group>],
  action    [== Agentum::Action::"<action>" | in [...]],
  resource  [== Agentum::Resource::"<resource>" | any]
)
[when { <condition> }]
[unless { <condition> }];

// Forbid structure (deny-overrides: this wins over any permit)
forbid(
  principal,
  action,
  resource
)
[when { <condition> }];
```

### Common Action Strings

| Action String | Description |
|---|---|
| `http.get` | HTTP GET requests |
| `http.post` | HTTP POST requests |
| `http.put` | HTTP PUT requests |
| `http.delete` | HTTP DELETE requests |
| `http.patch` | HTTP PATCH requests |
| `mcp.call` | MCP tool invocation |
| `vault.read` | Read a credential |
| `vault.lease` | Issue a credential lease |

---

## Policy Examples

**Allow all (development only — never use in production):**
```cedar
permit(principal, action, resource);
```

**Allow specific agent, specific action:**
```cedar
permit(
  principal == Agentum::Agent::"550e8400-e29b-41d4-a716-446655440000",
  action == Agentum::Action::"http.get",
  resource
);
```

**Allow multiple actions:**
```cedar
permit(
  principal == Agentum::Agent::"550e8400-e29b-41d4-a716-446655440000",
  action in [
    Agentum::Action::"http.get",
    Agentum::Action::"http.post"
  ],
  resource
);
```

**Allow specific resource only:**
```cedar
permit(
  principal == Agentum::Agent::"550e8400-e29b-41d4-a716-446655440000",
  action == Agentum::Action::"http.get",
  resource == Agentum::Resource::"api.openai.com"
);
```

**Deny everything (lockdown policy):**
```cedar
forbid(principal, action, resource);
```

**Allow GET but deny DELETE on sensitive resources:**
```cedar
permit(
  principal == Agentum::Agent::"550e8400-e29b-41d4-a716-446655440000",
  action == Agentum::Action::"http.get",
  resource
);

forbid(
  principal == Agentum::Agent::"550e8400-e29b-41d4-a716-446655440000",
  action == Agentum::Action::"http.delete",
  resource == Agentum::Resource::"production-db.internal"
);
```

---

## Endpoints

### `GET /policies` — List All Policies

List all agents that have policy files.

**Required role:** `viewer`

**Response — 200 OK:**
```json
{
  "policies": [
    {
      "agent_id": "550e8400-e29b-41d4-a716-446655440000",
      "agent_name": "my-langchain-agent",
      "policy_hash": "a1b2c3d4e5f6...",
      "last_updated": "2025-01-15T10:00:00Z",
      "has_policy": true
    }
  ]
}
```

---

### `GET /policies/{agent_id}` — Get Agent Policy

Get the Cedar policy file for a specific agent.

**Required role:** `viewer`

**Response — 200 OK:**
```json
{
  "agent_id": "550e8400-e29b-41d4-a716-446655440000",
  "policy": "permit(principal == Agentum::Agent::\"550e8400-e29b-41d4-a716-446655440000\", action == Agentum::Action::\"http.get\", resource);",
  "policy_hash": "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6789abcdef0",
  "updated_at": "2025-01-15T10:00:00Z"
}
```

**Error:**
- `404 Not Found` — Agent has no policy file

---

### `PUT /policies/{agent_id}` — Update Policy

Replace the Cedar policy for an agent. The policy is validated before saving — invalid Cedar syntax returns an error.

**Required role:** `admin`

**Request:**
```json
{
  "policy": "permit(principal == Agentum::Agent::\"550e8400-...\", action == Agentum::Action::\"http.get\", resource);"
}
```

**Response — 200 OK:**
```json
{
  "agent_id": "550e8400-e29b-41d4-a716-446655440000",
  "policy_hash": "new_hash_after_update...",
  "updated_at": "2025-01-15T10:05:00Z",
  "valid": true
}
```

**Errors:**
- `400 Bad Request` — Invalid Cedar syntax:
  ```json
  {
    "error": "Cedar parse error: unexpected token 'permit' at line 3",
    "valid": false
  }
  ```

**Side effects:**
- Policy file written to `policies/cedar/{agent_id}.cedar`
- Triggers policy reload in local PDP sidecars on next sync cycle
- Creates audit event: `policy.updated`

---

### `POST /policies/simulate` — Simulate Authorization

Dry-run a Cedar authorization decision without affecting any real traffic. Use this to test policies before applying them.

**Required role:** `viewer`

**Request:**
```json
{
  "principal": "550e8400-e29b-41d4-a716-446655440000",
  "action": "http.get",
  "resource": "api.openai.com",
  "policy": null
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `principal` | string | Yes | Agent UUID (used to look up the policy) |
| `action` | string | Yes | Action string to evaluate |
| `resource` | string | Yes | Resource to evaluate against |
| `policy` | string | No | Override policy text to test (uses agent's stored policy if null) |

**Response — 200 OK:**
```json
{
  "decision": "allow",
  "rule_id": "policy20250115",
  "reason": null,
  "policy_hash": "a1b2c3d4...",
  "evaluated_locally": false
}
```

| Field | Description |
|---|---|
| `decision` | `"allow"` or `"deny"` |
| `rule_id` | First matching Cedar policy ID (if allow) |
| `reason` | Human-readable reason (if deny) |
| `policy_hash` | SHA-256 of the policy that was evaluated |
| `evaluated_locally` | `false` for server-side simulation |

**Example — Test a specific policy before saving:**
```bash
curl -X POST http://localhost:7071/api/v1/policies/simulate \
  -H "X-Agentum-Operator: <header>" \
  -H "Content-Type: application/json" \
  -d '{
    "principal": "550e8400-e29b-41d4-a716-446655440000",
    "action": "http.delete",
    "resource": "production-db.internal",
    "policy": "forbid(principal == Agentum::Agent::\"550e8400...\", action == Agentum::Action::\"http.delete\", resource == Agentum::Resource::\"production-db.internal\");"
  }'
```

---

### `POST /policies/reload` — Hot-Reload All Policies

Force all running gateway instances and local PDP sidecars to reload their policy sets from disk.

**Required role:** `admin`

**Request:** Empty body

**Response — 200 OK:**
```json
{
  "reloaded": true,
  "policies_loaded": 15,
  "reload_at": "2025-01-15T10:05:00Z"
}
```

**When to use:** After bulk policy updates or when you need immediate propagation without waiting for the sync cycle.

---

## Policy Storage

Policies are stored as Cedar text files:

```
policies/
├── example.cedar          # Example policy template
└── cedar/
    ├── 550e8400-e29b-41d4-a716-446655440000.cedar
    ├── f47ac10b-58cc-4372-a567-0e02b2c3d479.cedar
    └── ...one file per agent UUID
```

**File format:** Plain Cedar text, UTF-8 encoded. Can contain multiple policy statements.

---

## Policy Hash

Every policy has a **SHA-256 hash** computed from its text content. This hash:
- Detects when a policy has actually changed (prevents no-op reloads)
- Is returned in every authorization decision (for audit trail and debugging)
- Is checked by local PDP sidecars to determine if a sync is needed

---

## Best Practices

1. **Start restrictive.** Begin with `forbid(principal, action, resource);` and add explicit permits.

2. **Use agent-specific policies.** Always include `principal == Agentum::Agent::"<uuid>"` to scope policies to a single agent.

3. **Test before deploying.** Use `/policies/simulate` to verify behavior before saving.

4. **Pin resources.** For production agents, specify exact `resource` targets rather than allowing all resources.

5. **Avoid permit-all in production:**
   ```cedar
   // ❌ Never do this in production
   permit(principal, action, resource);

   // ✅ Instead, be explicit
   permit(
     principal == Agentum::Agent::"your-agent-uuid",
     action in [Agentum::Action::"http.get"],
     resource == Agentum::Resource::"api.example.com"
   );
   ```

6. **Use forbid for sensitive operations:**
   ```cedar
   // Even if other permits exist, this always wins
   forbid(
     principal,
     action == Agentum::Action::"http.delete",
     resource == Agentum::Resource::"production-db.internal"
   );
   ```
