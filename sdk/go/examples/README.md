# Agentum Go SDK — Framework Examples

Runnable examples for the Sprint 1.5.5 framework adapters
(`agentum/frameworks` package). Each example mirrors the Python
`fastapi_webapp.py` pattern: a tiny order API with two routes, a stub
user resolver, and a `policies/order-api.cedar` policy that gates
`http.get` and `http.delete`.

```
sdk/go/examples
├── go.mod                # shared module; replaces ../agentum-go in-tree
├── policies/
│   └── order-api.cedar
├── gin_webapp/main.go    # Gin (router.Use + Guard middleware)
├── chi_webapp/main.go    # chi  (r.Use + r.With(ChiGuard))
└── echo_webapp/main.go   # Echo (e.Use + per-route EchoGuard)
```

## Prerequisites

The examples talk to a running Agentum server. Start one separately and
register the policy:

```sh
# In the agentum repo root
docker compose up -d agentum

# Register the agent + policy via the dashboard or:
curl -X PUT http://localhost:7070/api/v1/policies/ag-webapp \
  -H "Authorization: Bearer $AGENTUM_API_KEY" \
  -H "Content-Type: application/json" \
  --data-binary "@./policies/order-api.cedar"
```

## Run

Each example reads three env vars:

| Var               | Default                    |
|-------------------|----------------------------|
| `AGENTUM_BASE_URL`| `http://localhost:7070`    |
| `AGENTUM_API_KEY` | (required)                 |
| `AGENTUM_AGENT_ID`| `ag-webapp`                |

```sh
export AGENTUM_API_KEY=sk-...
go run ./gin_webapp   # port 3001
go run ./chi_webapp   # port 3002
go run ./echo_webapp  # port 3003
```

## Try it

```sh
# alice (verified) is allowed to list orders
curl -H 'x-user-id: alice@corp' http://localhost:3001/api/orders

# bob (trusted) is denied DELETE — Cedar policy requires verified
curl -H 'x-user-id: bob@corp' -X DELETE http://localhost:3001/api/orders/42
```

## What this demonstrates

- Mint/reuse an Agentum session per (`agentum.UserBinding`, agent, tenant).
- Cedar gate per route via `Guard` / `ChiGuard` / `EchoGuard`.
- Audit emission on every policy evaluation (`policy_allow` /
  `policy_deny` / `auth_failed`).
- Decision cache, circuit breaker, and health-monitor resilience
  (defaults are sensible; override via `*Options` fields on the config).
