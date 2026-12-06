# agentum-pdp — Local Policy Decision Point

`agentum-pdp` is a standalone sidecar binary that runs on the same host as your AI agent.
It syncs Cedar policies from the Agentum gateway once every `PDP_SYNC_INTERVAL` seconds and
evaluates every authorization request in-process — no network round-trip, no TLS handshake,
no dependency on gateway availability.

```
Your Agent  ──POST /v1/authorize──►  agentum-pdp (localhost:7080)
                                            │
                                    cache hit? → ~50 ns
                                    cache miss? → Cedar eval ~2–5 µs
                                            │
                              (background every 60 s)
                                            │
                              agentum-pdp  ──►  Agentum Gateway
                                          GET /api/v1/policies/{id}
```

---

## Why run a local PDP?

| Without local PDP | With local PDP |
|-------------------|----------------|
| Every auth check → network round-trip (5–50 ms) | Every auth check → localhost (~50 ns–5 µs) |
| Gateway unavailability = no decisions | Last synced policy serves all decisions |
| TLS + DNS on every call | Zero overhead — loopback socket only |
| Gateway load scales with agent traffic | Gateway only hit once per sync interval |

---

## Getting started

### Option 1 — Cargo (development)

```bash
cargo build -p agentum-pdp --release

AGENTUM_URL=http://localhost:7071 \
AGENTUM_AGENT_ID=550e8400-e29b-41d4-a716-446655440000 \
AGENTUM_OPERATOR_EMAIL=ops@company.com \
AGENTUM_OPERATOR_SECRET=<64-hex-chars> \
./target/release/agentum-pdp
```

### Option 2 — Docker

Build from the **workspace root** (the Dockerfile copies workspace manifests for layer caching):

```bash
docker build -f crates/agentum-pdp/Dockerfile -t agentum-pdp .
```

Run:

```bash
docker run --rm \
  -p 7080:7080 \
  -e AGENTUM_URL=https://your-gateway.example.com \
  -e AGENTUM_AGENT_ID=550e8400-e29b-41d4-a716-446655440000 \
  -e AGENTUM_OPERATOR_EMAIL=ops@company.com \
  -e AGENTUM_OPERATOR_SECRET=<64-hex-chars> \
  agentum-pdp
```

### Option 3 — Docker Compose sidecar

Add this to your existing `docker-compose.yml` alongside the agent container:

```yaml
services:
  agentum-pdp:
    image: agentum-pdp:latest
    ports:
      - "7080:7080"
    environment:
      AGENTUM_URL: http://agentum-api:7071
      AGENTUM_AGENT_ID: ${AGENT_ID}
      AGENTUM_OPERATOR_EMAIL: ${OPERATOR_EMAIL}
      AGENTUM_OPERATOR_SECRET: ${AGENTUM_OPERATOR_SECRET_HEX}
    restart: unless-stopped
    healthcheck:
      test: ["CMD", "curl", "-sf", "http://localhost:7080/v1/health"]
      interval: 15s
      timeout: 3s
      start_period: 10s
```

---

## Configuration

All options are available as CLI flags and environment variables. Environment variables take
precedence in containerised deployments.

| Flag | Env var | Default | Description |
|------|---------|---------|-------------|
| `--gateway-url` | `AGENTUM_URL` | `http://localhost:7071` | Agentum gateway base URL |
| `--agent-id` | `AGENTUM_AGENT_ID` | *(required)* | Agent UUID to fetch and evaluate policies for |
| `--operator-email` | `AGENTUM_OPERATOR_EMAIL` | *(required)* | Email embedded in the HMAC auth header |
| `--operator-role` | `AGENTUM_OPERATOR_ROLE` | `viewer` | Role embedded in the HMAC auth header |
| `--operator-tenant` | `AGENTUM_OPERATOR_TENANT` | `00000000-0000-0000-0000-000000000001` | Tenant UUID embedded in the HMAC auth header |
| `--operator-secret` | `AGENTUM_OPERATOR_SECRET` | *(required)* | 64-hex-char HMAC-SHA256 key (32 bytes) for signing gateway requests |
| `--port` | `PDP_PORT` | `7080` | TCP port the HTTP server listens on |
| `--bind` | `PDP_BIND` | `127.0.0.1` | Bind address (`0.0.0.0` for Docker/remote access) |
| `--sync-interval` | `PDP_SYNC_INTERVAL` | `60` | Seconds between background policy refreshes |

> **Secret format:** `AGENTUM_OPERATOR_SECRET` must be exactly 64 lowercase hex characters
> (32 bytes). Generate one with `openssl rand -hex 32`. This must match the
> `AGENTUM_OPERATOR_SECRET_HEX` value in the gateway's `.env`.

---

## HTTP API

All endpoints are served on `http://localhost:7080` by default.
All responses are JSON. The HTTP status code is always `200` for authorization responses —
the `decision` field carries the outcome.

### `POST /v1/authorize`

Evaluate a single authorization request.

**Request:**

```json
{
  "action": "http.get",
  "resource": "https://api.stripe.com/v1/charges",
  "principal": "550e8400-e29b-41d4-a716-446655440000"
}
```

> `principal` is optional — omitting it defaults to the configured `AGENTUM_AGENT_ID`.

**Response:**

```json
{
  "decision": "allow",
  "rule_id": "policy0",
  "reason": null,
  "policy_hash": "a3f1...",
  "evaluated_locally": true,
  "latency_us": 48
}
```

| Field | Type | Description |
|-------|------|-------------|
| `decision` | `"allow"` \| `"deny"` | Authorization outcome |
| `rule_id` | `string \| null` | ID of the Cedar policy that granted the allow, if any |
| `reason` | `string \| null` | Human-readable reason for denial (e.g. `"no policy loaded"`) |
| `policy_hash` | `string` | SHA-256 hex of the policy text used for this decision |
| `evaluated_locally` | `bool` | Always `true` — confirms no gateway round-trip was made |
| `latency_us` | `number` | Microseconds from request receipt to decision |

---

### `POST /v1/authorize/batch`

Evaluate up to 100 requests in a single call. Each item carries its own `id` that is echoed
back in the response so results can be correlated when order is not preserved.

**Request:**

```json
{
  "requests": [
    { "id": "r1", "action": "http.get",  "resource": "https://api.stripe.com/v1/charges" },
    { "id": "r2", "action": "http.post", "resource": "https://api.stripe.com/v1/charges" },
    { "id": "r3", "action": "mcp.tool.call", "resource": "send_email", "principal": "other-agent" }
  ]
}
```

**Response:**

```json
{
  "results": [
    { "id": "r1", "decision": "allow", "rule_id": "policy0", "reason": null, "policy_hash": "a3f1...", "evaluated_locally": true, "latency_us": 45 },
    { "id": "r2", "decision": "deny",  "rule_id": null,       "reason": null, "policy_hash": "a3f1...", "evaluated_locally": true, "latency_us": 12 },
    { "id": "r3", "decision": "deny",  "rule_id": null,       "reason": null, "policy_hash": "a3f1...", "evaluated_locally": true, "latency_us": 11 }
  ]
}
```

Returns `422 Unprocessable Entity` if the batch contains more than 100 items.

---

### `GET /v1/health`

Liveness and readiness probe.

**Response — policy loaded (`200 OK`):**

```json
{
  "status": "ok",
  "agent_id": "550e8400-e29b-41d4-a716-446655440000",
  "policy_hash": "a3f1...",
  "synced_at": "2026-04-05T10:32:14.123Z",
  "uptime_secs": 3720
}
```

**Response — no policy yet (`503 Service Unavailable`):**

```json
{
  "status": "degraded",
  "agent_id": "550e8400-e29b-41d4-a716-446655440000",
  "policy_hash": null,
  "synced_at": null,
  "uptime_secs": 2
}
```

> Use this endpoint in Kubernetes readiness probes and Docker healthchecks.
> The sidecar reports `degraded` until the first successful policy sync — it still
> responds to requests during this period, but every decision will be `deny`.

---

### `POST /v1/sync`

Force an immediate policy refresh from the gateway. Useful after deploying a new policy
and not wanting to wait for the next background sync interval.

**Response — policy fetched and loaded:**

```json
{ "synced": true, "policy_hash": "a3f1..." }
```

**Response — gateway has no policy for this agent:**

```json
{ "synced": false, "policy_hash": "" }
```

Returns `502 Bad Gateway` if the gateway is unreachable.
Returns `500 Internal Server Error` if the fetched policy fails to parse.

---

## Cedar policy format

Policies use [AWS Cedar](https://www.cedarpolicy.com/) with the following entity namespaces:

| Cedar type | Maps to |
|------------|---------|
| `Agentum::Agent` | The agent making the request (`principal`) |
| `Agentum::Action` | The action being attempted |
| `Agentum::Resource` | The resource being accessed |

**Example — allow `http.get` only:**

```cedar
permit(
  principal == Agentum::Agent::"550e8400-e29b-41d4-a716-446655440000",
  action    == Agentum::Action::"http.get",
  resource
);
```

**Example — allow specific MCP tool calls, forbid a destructive one:**

```cedar
// Allow web_search and read_file MCP tools
permit(principal, action == Agentum::Action::"mcp.tool.call",
  resource in [
    Agentum::Resource::"web_search",
    Agentum::Resource::"read_file"
  ]
);

// Allow all HTTP GET requests
permit(principal, action == Agentum::Action::"http.get", resource);

// Forbid a specific destructive tool
forbid(principal, action == Agentum::Action::"mcp.tool.call",
  resource == Agentum::Resource::"delete_file"
);
```

Policies are managed in the Agentum dashboard under **Agents → \<agent\> → Policy**.
The PDP syncs the policy automatically; no restart is required after a policy change.

---

## Performance internals

| Path | Typical latency | Mechanism |
|------|----------------|-----------|
| Cache hit | ~50 ns | AHash lookup in `papaya::HashMap` (lock-free, epoch-based) |
| Cache miss | ~2–5 µs | Cedar evaluation against in-memory `PolicySet` |
| Policy sync | ~5–50 ms | One HTTPS request to the gateway per interval |

**How the cache works:**

- Key: `u64` AHash of `(principal, action, resource)` with length-prefixed fields to prevent collisions.
- Value: `(allow, rule_id, policy_hash, generation)`.
- Invalidation: every `load()` that installs a new policy atomically bumps an `AtomicU64` generation counter. Cached entries carrying an older generation are treated as misses on the next lookup — no map clear needed, no lock contention.
- Capacity: 4 096 entries. On eviction, stale-generation entries are preferred; if all entries are current, the oldest found is removed.

**Why `papaya::HashMap`:**

`papaya` uses epoch-based memory reclamation (similar to crossbeam's epoch). Readers never block writers and never acquire locks — critical for a hot authorization path where many goroutines/tasks call `authorize()` concurrently. The trade-off vs `DashMap` is slightly higher write latency (acceptable since writes only happen on cache miss and policy change).

---

## Deployment patterns

### Kubernetes — sidecar injection

Add `agentum-pdp` as a sidecar container in the same pod as the agent:

```yaml
spec:
  containers:
    - name: my-agent
      image: my-agent:latest
      # ...

    - name: agentum-pdp
      image: agentum-pdp:latest
      ports:
        - containerPort: 7080
      env:
        - name: AGENTUM_URL
          value: "http://agentum-api.agentum.svc.cluster.local:7071"
        - name: AGENTUM_AGENT_ID
          valueFrom:
            fieldRef:
              fieldPath: metadata.annotations['agentum.io/agent-id']
        - name: AGENTUM_OPERATOR_EMAIL
          valueFrom:
            secretKeyRef:
              name: agentum-operator
              key: email
        - name: AGENTUM_OPERATOR_SECRET
          valueFrom:
            secretKeyRef:
              name: agentum-operator
              key: secret
      readinessProbe:
        httpGet:
          path: /v1/health
          port: 7080
        initialDelaySeconds: 5
        periodSeconds: 10
      resources:
        requests:
          memory: "32Mi"
          cpu: "10m"
        limits:
          memory: "64Mi"
          cpu: "100m"
```

### AWS EC2 / Auto Scaling Groups

Use Packer to bake the binary into a golden AMI. On instance launch, inject config
from EC2 Instance Metadata / Secrets Manager via a systemd `EnvironmentFile`:

```ini
# /etc/systemd/system/agentum-pdp.service
[Unit]
Description=Agentum Local PDP Sidecar
After=network-online.target
Wants=network-online.target

[Service]
User=agentum-pdp
EnvironmentFile=/etc/agentum/pdp.env
ExecStart=/usr/local/bin/agentum-pdp
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

### AWS Lambda Extension

Package the binary as a Lambda Extension Layer. The function calls `localhost:7080` — the
extension process starts before the function handler and shares the execution environment.

---

## Security notes

- **`PDP_BIND` defaults to `127.0.0.1`** — the PDP is not accessible outside the host unless
  you explicitly bind to `0.0.0.0`. Never expose port 7080 publicly.
- **The operator secret is a symmetric HMAC key** — treat it like a password. Store it in
  Secrets Manager / Vault, inject via environment variable, never bake into images.
- **Deny-by-default** — if no policy has been synced yet, every authorization request returns
  `deny`. The sidecar is safe to query immediately on startup.
- **Policy integrity** — the SHA-256 hash returned in every response lets callers verify they
  are seeing the expected policy version. Monitor `policy_hash` drift in your observability stack.

---

## Testing

```bash
# All tests (unit + integration)
cargo test -p agentum-pdp

# Unit tests only
cargo test -p agentum-pdp --lib

# Integration tests only (binds real TCP ports, starts a mock gateway)
cargo test -p agentum-pdp --test integration
```

83 tests total: 60 unit tests covering the engine, sync, config, and server layers;
23 real-TCP integration tests with a `MockGateway` that verifies HMAC headers,
policy hot-swap, concurrent requests, and graceful degradation.
