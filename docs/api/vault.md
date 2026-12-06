# Vault API

The vault manages encrypted secrets for AI agents. It supports storing long-lived credentials and issuing short-lived **ephemeral leases** — TTL-bound access grants that automatically expire.

---

## Design Principles

- **Encryption at rest:** All credential values are AES-256-GCM encrypted with the `AGENTUM_ENCRYPTION_KEY_HEX` key before storage
- **Ephemeral access:** Agents access credentials via time-limited leases, not by reading raw values
- **Revocable:** Leases can be revoked instantly before they expire
- **Audited:** Every lease issuance and revocation is written to the audit trail

---

## Credential Types

| Type | Description | Example Service |
|---|---|---|
| `api_key` | API authentication key | OpenAI, Anthropic, Stripe |
| `database_password` | Database connection password | PostgreSQL, MySQL |
| `oauth_token` | OAuth 2.0 access or refresh token | GitHub, Slack |
| `tls_cert` | TLS certificate + private key | mTLS services |
| `signing_key` | Cryptographic signing key | JWT, webhooks |

---

## Endpoints

### `GET /vault/credentials` — List Credentials

List all stored credentials for the tenant.

**Required role:** `admin`

**Query parameters:**

| Parameter | Type | Description |
|---|---|---|
| `agent_id` | UUID | Filter by agent |
| `cred_type` | string | Filter by credential type |

**Response — 200 OK:**
```json
{
  "items": [
    {
      "credential_id": "cred-uuid-here",
      "agent_id": "agent-uuid-here",
      "cred_type": "api_key",
      "service_name": "openai",
      "created_at": "2025-01-15T10:00:00Z",
      "rotated_at": null
    }
  ],
  "total": 5
}
```

> Note: The `encrypted_value` is **never returned** in list or get responses. Agents access values via leases only.

---

### `POST /vault/credentials` — Store Credential

Store an encrypted credential for an agent.

**Required role:** `admin`

**Request:**
```json
{
  "agent_id": "550e8400-e29b-41d4-a716-446655440000",
  "cred_type": "api_key",
  "service_name": "openai",
  "value": "sk-proj-abcdef1234567890..."
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `agent_id` | UUID | Yes | Agent that owns this credential |
| `cred_type` | string | Yes | Type: `api_key`, `database_password`, `oauth_token`, `tls_cert`, `signing_key` |
| `service_name` | string | Yes | Human-readable service name (alphanumeric, `.`, `_`, `-` only) |
| `value` | string | Yes | Plaintext credential value (encrypted before storage) |

**Response — 201 Created:**
```json
{
  "credential_id": "cred-uuid-here",
  "agent_id": "550e8400-e29b-41d4-a716-446655440000",
  "cred_type": "api_key",
  "service_name": "openai",
  "created_at": "2025-01-15T10:00:00Z"
}
```

The plaintext `value` is not returned — it's encrypted immediately on receipt.

---

### `POST /vault/leases` — Issue Credential Lease

Issue a TTL-bound ephemeral access grant for a credential. The lease contains the plaintext credential value, decrypted on-the-fly.

**Required role:** `operator`

**Request:**
```json
{
  "credential_id": "cred-uuid-here",
  "agent_id": "550e8400-e29b-41d4-a716-446655440000",
  "ttl_seconds": 3600
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `credential_id` | UUID | Yes | The credential to lease |
| `agent_id` | UUID | Yes | Agent requesting the lease |
| `ttl_seconds` | integer | Yes | Lease duration in seconds |

**Response — 201 Created:**
```json
{
  "lease_id": "lease-uuid-here",
  "credential_id": "cred-uuid-here",
  "agent_id": "550e8400-e29b-41d4-a716-446655440000",
  "cred_type": "api_key",
  "service_name": "openai",
  "value": "sk-proj-abcdef1234567890...",
  "issued_at": "2025-01-15T10:00:00Z",
  "expires_at": "2025-01-15T11:00:00Z",
  "status": "active"
}
```

> **Important:** The plaintext `value` is only returned **once** at lease issuance. It is not stored in plaintext and cannot be retrieved again. The agent must use it or store it locally before the lease expires.

---

### `POST /vault/leases/{lease_id}/revoke` — Revoke Lease

Immediately revoke an active lease before it expires. The agent can no longer use the credential after revocation.

**Required role:** `operator`

**Request:** Empty body or `{}`

**Response — 200 OK:**
```json
{
  "lease_id": "lease-uuid-here",
  "status": "revoked",
  "revoked_at": "2025-01-15T10:30:00Z"
}
```

---

## Usage Pattern

### For Agents (Recommended Flow)

1. **At startup:** Request a lease for each needed credential
2. **Use the value** from the lease response in your API calls
3. **Before expiry:** Request a new lease (implement refresh logic)
4. **On shutdown:** Optionally revoke unused leases

```python
# Python example: get and use a lease
import requests

# Request lease (via your application server, not directly from agent)
lease_response = admin_api.post("/vault/leases", json={
    "credential_id": "cred-uuid",
    "agent_id": "agent-uuid",
    "ttl_seconds": 3600
})
api_key = lease_response["value"]

# Use the API key
openai_client = OpenAI(api_key=api_key)

# Refresh before expiry (implement in background thread)
def refresh_lease():
    # Request new lease ~5 minutes before expiry
    ...
```

---

## Vault Backends

The vault supports multiple secret backends:

| Backend | Status | Description |
|---|---|---|
| `static` (default) | ✅ Stable | Encrypted values stored in PostgreSQL |
| `aws` | ⚠️ Stub | AWS Secrets Manager |
| `azure` | ⚠️ Stub | Azure Key Vault |
| `hashicorp` | ⚠️ Stub | HashiCorp Vault |

See [Vault Backends](../components/vault-backends.md) for backend configuration details.

---

## Audit Trail

All vault operations create audit events:

| Event | Description |
|---|---|
| `vault.credential_stored` | New credential encrypted and saved |
| `vault.lease_issued` | Ephemeral lease granted (includes lease_id, agent_id, ttl) |
| `vault.lease_revoked` | Lease revoked before expiry |
| `vault.lease_expired` | Lease expired naturally (background cleanup job) |

These events are visible in the Audit page and in `GET /audit?event_type=vault.*`.
