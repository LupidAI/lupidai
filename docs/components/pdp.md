# Local PDP Sidecar

The **Local PDP (Policy Decision Point) Sidecar** (`agentum-pdp`) is an optional lightweight binary that runs alongside an AI agent on the same host. It evaluates Cedar authorization decisions locally — without a network round-trip — achieving **~50ns cache hit latency** and **~2–5µs cache miss latency**.

---

## When to Use the Local PDP

| Use Case | Gateway | Local PDP |
|---|---|---|
| Traffic interception (MITM) | ✅ Required | ❌ Not applicable |
| Authorization-only queries | ⚠️ Network round-trip | ✅ In-process |
| Sub-millisecond decisions | ❌ Network overhead | ✅ ~50ns cache hit |
| Works without network | ❌ Requires gateway | ✅ Uses last synced policy |
| PII scanning | ✅ Yes | ❌ No |
| Audit logging | ✅ Yes | ❌ No (decisions returned only) |
| Batch authorization | ✅ Via API | ✅ Up to 100 items |

**Best fit for:** Agents that need to make thousands of authorization decisions per second without sending each through the full gateway pipeline. Example: a LangChain agent checking tool permissions before invoking each tool.

---

## How It Works

```
┌────────────────────────────────────────────┐
│           Local PDP Sidecar :7080           │
│                                             │
│  ┌──────────────────────────────────────┐  │
│  │         LocalEngine                  │  │
│  │                                      │  │
│  │  policy: ArcSwap<Option<PolicySet>>  │  │
│  │  cache:  papaya::HashMap<u64, Desc>  │  │
│  │  gen:    AtomicU64                   │  │
│  └──────────────────────────────────────┘  │
│                                             │
│  Background sync loop (every 60s):          │
│  GET /api/v1/policies/{agent_id}            │
│  ├─ If policy changed: bump gen + swap      │
│  └─ If unchanged: skip (SHA-256 check)      │
└────────────────────────────────────────────┘
```

### Decision Caching

The PDP uses a **generation-stamped decision cache**:

```
gen=0, policy=A:
  authorize("alice", "read", "doc1") → Cedar eval → allow
  cache: { hash("alice","read","doc1") → (allow, gen=0) }

  authorize("alice", "read", "doc1") again → cache hit (gen=0) → allow [~50ns]

Policy sync loads policy=B:
  gen bumped to 1 (BEFORE policy swap, using Release ordering)
  policy swapped atomically

  authorize("alice", "read", "doc1") again → cache miss (gen=0 ≠ gen=1) → re-eval with B
```

This invalidation strategy requires no cache clearing — old entries simply become cache misses because their generation stamp doesn't match.

---

## Installation

### From Binary

```bash
# Build from source
cargo build --release --bin agentum-pdp
# → target/release/agentum-pdp

```

### Docker

```dockerfile
# Add to your agent's Docker Compose service
agentum-pdp:
  image: agentum/pdp:latest
  environment:
    AGENTUM_AGENT_ID: "550e8400-e29b-41d4-a716-446655440000"
    AGENTUM_OPERATOR_EMAIL: "service@example.com"
    AGENTUM_OPERATOR_SECRET: "${AGENTUM_OPERATOR_SECRET_HEX}"
    AGENTUM_URL: "http://agentum:7071"
    PDP_SYNC_INTERVAL: "30"
  ports:
    - "7080:7080"
```

---

## Running the PDP

```bash
agentum-pdp \
  --agent-id "550e8400-e29b-41d4-a716-446655440000" \
  --operator-email "service@example.com" \
  --operator-secret "a3f1b2c3d4e5f6..." \
  --gateway-url "http://localhost:7071" \
  --sync-interval 30 \
  --port 7080 \
  --bind 127.0.0.1
```

On startup:
1. Immediately fetches the agent's policy from the gateway (before HTTP server starts)
2. Starts the HTTP server
3. Begins background sync loop (every `sync-interval` seconds)

---

## HTTP API

### `POST /v1/authorize` — Single Authorization

```bash
curl -X POST http://localhost:7080/v1/authorize \
  -H "Content-Type: application/json" \
  -d '{"action": "http.get", "resource": "api.openai.com"}'
```

**Request:**
```json
{
  "principal": "550e8400-e29b-41d4-a716-446655440000",  // optional, defaults to configured agent_id
  "action": "http.get",
  "resource": "api.openai.com"
}
```

**Response:**
```json
{
  "decision": "allow",
  "rule_id": "p1",
  "reason": null,
  "policy_hash": "a1b2c3d4e5f6...",
  "evaluated_locally": true,
  "latency_us": 48
}
```

> HTTP status is always `200`. The `decision` field carries the authorization outcome. The gateway never returns 403 for denied decisions — it returns 200 with `"decision": "deny"` so the caller can handle it programmatically.

---

### `POST /v1/authorize/batch` — Batch Authorization

Evaluate up to **100 authorization requests** in a single call.

```bash
curl -X POST http://localhost:7080/v1/authorize/batch \
  -H "Content-Type: application/json" \
  -d '{
    "requests": [
      {"id": "r1", "action": "http.get",    "resource": "api.openai.com"},
      {"id": "r2", "action": "http.delete", "resource": "production-db.internal"},
      {"id": "r3", "action": "http.post",   "resource": "api.stripe.com"}
    ]
  }'
```

**Response:**
```json
{
  "results": [
    {"id": "r1", "decision": "allow", "rule_id": "p1",  "latency_us": 42},
    {"id": "r2", "decision": "deny",  "reason": "No permit policy", "latency_us": 38},
    {"id": "r3", "decision": "allow", "rule_id": "p2",  "latency_us": 41}
  ]
}
```

Batch size over 100 returns `422 Unprocessable Entity`.

---

### `GET /v1/health` — Health & Readiness

```bash
curl http://localhost:7080/v1/health
```

**Response (policy loaded — 200 OK):**
```json
{
  "status": "ok",
  "agent_id": "550e8400-e29b-41d4-a716-446655440000",
  "policy_hash": "a1b2c3d4...",
  "synced_at": "2025-01-15T10:00:00Z",
  "uptime_secs": 3600
}
```

**Response (no policy yet — 503 Service Unavailable):**
```json
{
  "status": "degraded",
  "agent_id": "550e8400-e29b-41d4-a716-446655440000",
  "policy_hash": null,
  "synced_at": null,
  "uptime_secs": 5
}
```

Use 503 as a Kubernetes **readiness probe** — Kubernetes won't send traffic to the sidecar until the first policy sync completes.

---

### `POST /v1/sync` — Manual Policy Refresh

Force an immediate policy sync without waiting for the next interval.

```bash
curl -X POST http://localhost:7080/v1/sync
```

**Response:**
```json
{
  "synced": true,
  "policy_hash": "new_hash_after_sync..."
}
```

---

## Kubernetes Deployment

```yaml
# In your agent's Pod spec, add the PDP as a sidecar container
apiVersion: apps/v1
kind: Deployment
metadata:
  name: my-agent
spec:
  template:
    spec:
      containers:
      - name: my-agent
        image: my-agent:latest
        env:
        - name: PDP_URL
          value: http://localhost:7080

      - name: agentum-pdp
        image: agentum/pdp:latest
        env:
        - name: AGENTUM_AGENT_ID
          valueFrom:
            secretKeyRef:
              name: agentum-secrets
              key: agent-id
        - name: AGENTUM_OPERATOR_SECRET
          valueFrom:
            secretKeyRef:
              name: agentum-secrets
              key: operator-secret
        - name: AGENTUM_OPERATOR_EMAIL
          value: "service@example.com"
        - name: AGENTUM_URL
          value: "http://agentum-api:7071"
        - name: PDP_SYNC_INTERVAL
          value: "30"
        ports:
        - containerPort: 7080
          name: pdp
        readinessProbe:
          httpGet:
            path: /v1/health
            port: 7080
          initialDelaySeconds: 5
          periodSeconds: 10
        livenessProbe:
          httpGet:
            path: /v1/health
            port: 7080
          initialDelaySeconds: 30
          periodSeconds: 30
        resources:
          requests:
            memory: 32Mi
            cpu: 50m
          limits:
            memory: 128Mi
            cpu: 200m
```

---

## Failure Behavior

| Scenario | PDP Response |
|---|---|
| No policy loaded yet | `deny` with `reason: "no policy loaded"` |
| Policy text is invalid Cedar | Previous policy kept; error logged; sync retried |
| Gateway unreachable | Last synced policy continues serving; sync retried in background |
| Cache eviction | Entry re-evaluated on next request (cache miss path) |
| All requests match cache | No gateway communication needed |

The PDP **never panics or crashes** on policy errors — it fails safe by keeping the last known good policy.

---

## Configuration Reference

| Flag / Env Var | Default | Description |
|---|---|---|
| `--agent-id` / `AGENTUM_AGENT_ID` | — | **Required.** Agent UUID |
| `--operator-email` / `AGENTUM_OPERATOR_EMAIL` | — | **Required.** Operator email for HMAC auth |
| `--operator-secret` / `AGENTUM_OPERATOR_SECRET` | — | **Required.** 64 hex chars |
| `--gateway-url` / `AGENTUM_URL` | `http://localhost:7071` | Agentum API URL |
| `--operator-role` / `AGENTUM_OPERATOR_ROLE` | `viewer` | Operator role for HMAC header |
| `--operator-tenant` / `AGENTUM_OPERATOR_TENANT` | `00000000-...-000001` | Tenant UUID |
| `--port` / `PDP_PORT` | `7080` | HTTP server port |
| `--bind` / `PDP_BIND` | `127.0.0.1` | Bind address (localhost only by default) |
| `--sync-interval` / `PDP_SYNC_INTERVAL` | `60` | Policy sync interval in seconds |

---

## Resource Usage

Typical resource consumption for a single-agent PDP:

| Resource | Typical | Maximum (full cache) |
|---|---|---|
| Memory | 32–64 MB | 128 MB |
| CPU (idle) | <1% | — |
| CPU (100k req/s) | 5–15% of 1 core | — |
| Cache size | 4096 entries | Fixed |
| Binary size | ~15 MB | — |
