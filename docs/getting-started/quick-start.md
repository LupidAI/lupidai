# Quick Start

Get from zero to a running authorization decision in 5 minutes using Docker Compose.

---

## 1. Clone and Configure

```bash
git clone https://github.com/your-org/agentum.git
cd agentum

# Generate secrets
make gen-secrets
# → Copy the three output keys

# Configure environment
cp .env.example .env
# Edit .env: paste the three generated keys

cp frontend/.env.local.example frontend/.env.local
# Edit frontend/.env.local: paste AGENTUM_OPERATOR_SECRET (same as backend)
```

## 2. Start the Stack

```bash
make rebuild
```

Wait ~5 minutes on first run (Rust compiles from source). You'll see:

```
✓ postgres    healthy
✓ redis       healthy
✓ clickhouse  healthy
✓ scylla      healthy
✓ zitadel     healthy
✓ agentum     healthy
✓ frontend    healthy
```

## 3. Open the Dashboard

Navigate to **http://localhost:3000**

Log in with your configured operator credentials. You'll land on the **Overview** page showing live system status.

---

## 4. Register Your First Agent

### Via Dashboard

1. Click **Agents** in the sidebar
2. Click **Register Agent**
3. Fill in: Name, Owner Email, Trust Level
4. Click **Register**
5. Copy the returned `agent_id` — you'll need it

### Via API

```bash
# Get an operator session token first
TOKEN=$(curl -s -X POST http://localhost:7071/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@example.com","password":"your_password"}' \
  | jq -r '.token')

# Register an agent
curl -X POST http://localhost:7071/api/v1/agents \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "my-first-agent",
    "owner_email": "dev@example.com",
    "trust_level": "medium"
  }'
```

Response:
```json
{
  "agent_id": "550e8400-e29b-41d4-a716-446655440000",
  "name": "my-first-agent",
  "status": "active",
  "trust_level": "medium",
  "public_key_pem": "-----BEGIN PUBLIC KEY-----\n...",
  "created_at": "2025-01-15T10:00:00Z"
}
```

---

## 5. Write Your First Cedar Policy

Policies are written in **AWS Cedar** — a formally verifiable authorization language.

### Via Dashboard

1. Click **Policies** in the sidebar
2. Select your agent from the dropdown
3. Paste the policy below
4. Click **Save**

### Via API

```bash
# Allow the agent to call any HTTP GET endpoint
curl -X PUT http://localhost:7071/api/v1/policies/550e8400-e29b-41d4-a716-446655440000 \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "policy": "permit(principal == Agentum::Agent::\"550e8400-e29b-41d4-a716-446655440000\", action == Agentum::Action::\"http.get\", resource);"
  }'
```

### Sample Cedar Policies

**Allow everything (development only):**
```cedar
permit(principal, action, resource);
```

**Allow specific actions:**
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

**Deny all (lockdown):**
```cedar
forbid(principal, action, resource);
```

**Allow with resource constraint:**
```cedar
permit(
  principal == Agentum::Agent::"550e8400-e29b-41d4-a716-446655440000",
  action == Agentum::Action::"http.get",
  resource == Agentum::Resource::"api.openai.com"
);
```

---

## 6. Test an Authorization Decision

### Simulate via Dashboard

1. Go to **Policies**
2. Click **Simulate**
3. Fill in: Principal (agent ID), Action (`http.get`), Resource (`api.openai.com`)
4. Click **Evaluate** — see allow/deny with rule ID

### Simulate via API

```bash
curl -X POST http://localhost:7071/api/v1/policies/simulate \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "principal": "550e8400-e29b-41d4-a716-446655440000",
    "action": "http.get",
    "resource": "api.openai.com"
  }'
```

Response:
```json
{
  "decision": "allow",
  "rule_id": "policy20250115abc",
  "reason": null,
  "policy_hash": "a1b2c3d4...",
  "evaluated_locally": false
}
```

---

## 7. Route Agent Traffic Through the Gateway

The **HTTPS Gateway** (`:7070`) acts as a MITM proxy that automatically enforces policies on all agent HTTP traffic.

### Configure Your Agent to Use the Gateway

Tell your agent to use `http://localhost:7070` as its HTTP proxy:

```python
# Python (requests)
import requests
import os

session = requests.Session()
session.proxies = {
    "http": "http://localhost:7070",
    "https": "http://localhost:7070",
}
session.verify = False  # For local dev with self-signed cert

# All requests now go through Agentum
response = session.get("https://api.openai.com/v1/models",
    headers={"Authorization": f"Bearer {os.environ['OPENAI_KEY']}"}
)
```

```typescript
// TypeScript (node-fetch / axios)
import axios from 'axios';
import { HttpsProxyAgent } from 'https-proxy-agent';

const agent = new HttpsProxyAgent('http://localhost:7070');
const response = await axios.get('https://api.openai.com/v1/models', {
    httpsAgent: agent,
    headers: { Authorization: `Bearer ${process.env.OPENAI_KEY}` }
});
```

### What Happens on Each Request

```
Agent HTTP request
    ↓
Gateway :7070 (MITM proxy)
    ├─ Verify JWT session token (Ed25519 or HMAC)
    ├─ Evaluate Cedar policy: allow or deny
    ├─ Scan for PII/PHI (Aho-Corasick, redact if found)
    ├─ Log to audit trail (async, no latency impact)
    └─ Forward to upstream OR return 403 Forbidden
```

---

## 8. View Audit Events

Every decision is logged immutably.

### Via Dashboard

1. Click **Audit** in the sidebar
2. Filter by agent, event type, or time range
3. Click any event to see full detail (risk score, resource, outcome)

### Via API

```bash
curl "http://localhost:7071/api/v1/audit?agent_id=550e8400-e29b-41d4-a716-446655440000&limit=20" \
  -H "Authorization: Bearer $TOKEN"
```

---

## 9. Use the Local PDP Sidecar (Optional)

For agents that need **sub-millisecond** authorization without network latency, run the local PDP sidecar:

```bash
# Run the PDP sidecar alongside your agent
./target/release/agentum-pdp \
  --agent-id 550e8400-e29b-41d4-a716-446655440000 \
  --operator-email admin@example.com \
  --operator-secret <your-64-hex-key> \
  --gateway-url http://localhost:7071
```

Then query it locally:
```bash
curl -X POST http://localhost:7080/v1/authorize \
  -H "Content-Type: application/json" \
  -d '{"action":"http.get","resource":"api.openai.com"}'

# Response in ~50ns (cache hit) or ~2µs (cache miss):
# {"decision":"allow","rule_id":"p1","policy_hash":"a1b2...","latency_us":48}
```

---

## 10. Next Steps

| Task | Document |
|---|---|
| Understand the full architecture | [Architecture Overview](../architecture/overview.md) |
| Configure all environment variables | [Configuration](configuration.md) |
| Learn Cedar policy language | [Policies API](../api/policies.md) |
| Set up delegation chains (agent → agent) | [Sessions & Delegation](../api/sessions.md) |
| Integrate the Rust or Python SDK | [SDK Overview](../sdk/overview.md) |
| Set up production deployment | [Production Deployment](../deployment/production.md) |
| Configure human approval gates | [Alerts & HITL](../api/alerts.md) |
| Generate compliance reports | [Compliance](../api/compliance.md) |
