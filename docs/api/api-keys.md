# API Keys

Agentum supports API keys as an alternative to JWT tokens for programmatic access to the REST API. API keys are designed for CI/CD pipelines, `agentum-shield` shield enrollment, and operator tooling.

---

## Security Model

- **Argon2 PHC-hashed** — key values are hashed on creation; the plaintext is never stored
- **Value shown once** — copy the key immediately at creation; it cannot be retrieved afterward
- **LRU cached** — verified keys are cached for 60 seconds (avoids Argon2 compute on every request)
- **Soft-delete** — revoked keys are marked with `deleted_at`, not physically deleted (audit trail preserved)
- **Tenant-scoped** — keys belong to a specific tenant and inherit the creating operator's role

---

## Endpoints

### List API Keys

```
GET /api/v1/api-keys
```

Returns all active (non-deleted) API keys for the current tenant. Key values are **never returned**.

**Response:**
```json
[
  {
    "key_id": "550e8400-e29b-41d4-a716-446655440000",
    "name": "ci-pipeline-prod",
    "created_by": "ops@company.com",
    "created_at": "2025-01-01T00:00:00Z",
    "last_used_at": "2025-01-15T10:23:00Z",
    "deleted_at": null
  }
]
```

---

### Create API Key

```
POST /api/v1/api-keys
```

**Request body:**
```json
{
  "name": "ci-pipeline-prod"
}
```

**Response (201 Created):**
```json
{
  "key_id": "550e8400-e29b-41d4-a716-446655440000",
  "name": "ci-pipeline-prod",
  "key": "agentum_key_8f7d3a2b1c...",
  "created_at": "2025-01-01T00:00:00Z"
}
```

> **Copy the `key` value now.** It will not be returned again.

---

### Delete (Revoke) API Key

```
DELETE /api/v1/api-keys/:key_id
```

Soft-deletes the key. Existing requests using this key will be rejected immediately (LRU cache has 60s TTL — revocation takes effect within 60 seconds).

**Response:** `204 No Content`

---

## Using API Keys

Pass the key in the `X-Agentum-Api-Key` header or as a Bearer token:

```bash
# As a custom header
curl -H "X-Agentum-Api-Key: agentum_key_..." http://localhost:7071/api/v1/agents

# As a Bearer token (also accepted)
curl -H "Authorization: Bearer agentum_key_..." http://localhost:7071/api/v1/agents
```

In `agentum-shield`:
```bash
export AGENTUM_API_KEY="agentum_key_..."
agentum-shield run --agent-id <uuid> -- my-agent
```

---

## Dashboard

Manage API keys at `/api-keys` in the dashboard. The key value is shown once in a dialog with a copy button. After closing the dialog, the key cannot be recovered — create a new one if needed.

---

## Rate Limits

| Action | Default |
|--------|---------|
| Create key | 10 per hour per tenant |
| API requests using key | Inherits operator rate limits |
