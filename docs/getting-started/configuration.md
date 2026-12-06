# Configuration Reference

Complete reference for all environment variables and configuration options.

---

## Backend Environment Variables

Set in `.env` (Docker Compose) or as system environment variables (bare metal).

### Required — Database

| Variable | Default | Description |
|---|---|---|
| `AGENTUM__DATABASE_URL` | — | PostgreSQL connection string. **Required.** |

```env
AGENTUM__DATABASE_URL=postgres://agentum:secret@localhost:5432/agentum
```

### Required — Cryptographic Secrets

All three are **required** and must be exactly 64 hexadecimal characters (32 bytes).

| Variable | Description |
|---|---|
| `AGENTUM_ENCRYPTION_KEY_HEX` | AES-256-GCM key for encrypting agent private keys and credentials at rest |
| `AGENTUM_CAPABILITY_SECRET_HEX` | HMAC-SHA256 key for signing capability tokens (scoped access grants) |
| `AGENTUM_OPERATOR_SECRET_HEX` | HMAC-SHA256 key for authenticating dashboard → API requests. **Must match frontend** |

```env
AGENTUM_ENCRYPTION_KEY_HEX=a3f1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6789abcdef0
AGENTUM_CAPABILITY_SECRET_HEX=<another 64 hex chars>
AGENTUM_OPERATOR_SECRET_HEX=<another 64 hex chars>
```

### Optional — Additional Databases

| Variable | Default | Description |
|---|---|---|
| `AGENTUM__CLICKHOUSE_URL` | — | ClickHouse HTTP endpoint for high-volume audit events. If omitted, audit falls back to PostgreSQL. |
| `AGENTUM__REDIS_URL` | — | Redis URL for L2 JWT cache + revocation blocklist sync. If omitted, only in-memory cache is used. |
| `AGENTUM__SCYLLA_NODES` | — | JSON array of ScyllaDB CQL nodes for hot-path session/lease lookups. |

```env
AGENTUM__CLICKHOUSE_URL=http://agentum:secret@clickhouse:8123
AGENTUM__REDIS_URL=redis://redis:6379
AGENTUM__SCYLLA_NODES=["scylla:9042"]
```

### Optional — Ports and Binding

| Variable | Default | Description |
|---|---|---|
| `AGENTUM_API_PORT` | `7071` | REST API server port |
| `AGENTUM_GATEWAY_PORT` | `7070` | HTTPS MITM Gateway port |
| `AGENTUM_MCP_PORT` | `7072` | MCP Gateway port |
| `AGENTUM_BIND` | `0.0.0.0` | Bind address for all servers |

### Optional — CORS

| Variable | Default | Description |
|---|---|---|
| `AGENTUM_CORS_ORIGIN` | `http://localhost:3000` | Allowed CORS origin for the dashboard |

### Optional — Rate Limiting

| Variable | Default | Description |
|---|---|---|
| `AGENTUM_RATE_LIMIT_RPM` | `600` | Requests per minute per IP for API endpoints |

### Optional — Logging and Observability

| Variable | Default | Description |
|---|---|---|
| `RUST_LOG` | `info` | Log level filter. Use `debug` for verbose output, `trace` for request-level detail. |
| `RUST_LOG_FORMAT` | `json` | Log format: `json` (structured) or `pretty` (human-readable for development) |

```env
# Development
RUST_LOG=agentum=debug,tower_http=debug
RUST_LOG_FORMAT=pretty

# Production
RUST_LOG=info
RUST_LOG_FORMAT=json
```

### Optional — Zitadel (SSO)

| Variable | Default | Description |
|---|---|---|
| `ZITADEL_ISSUER` | — | Zitadel OIDC issuer URL. Required only for SSO login. |
| `ZITADEL_CLIENT_ID` | — | OIDC client ID from Zitadel |
| `ZITADEL_CLIENT_SECRET` | — | OIDC client secret |

---

## Frontend Environment Variables

Set in `frontend/.env.local`.

### Required

| Variable | Description |
|---|---|
| `NEXT_PUBLIC_API_BASE` | Base URL of the Rust API (visible to browser). Use Docker service name when running in Docker. |
| `AGENTUM_OPERATOR_SECRET` | Must match `AGENTUM_OPERATOR_SECRET_HEX` in backend. Used by the BFF proxy to sign operator headers. |
| `NEXTAUTH_SECRET` | Random string ≥ 32 characters for session cookie signing. |
| `NEXTAUTH_URL` | Full URL of the Next.js frontend. Used for OAuth redirect URIs. |

```env
# Docker Compose (frontend inside Docker, API inside Docker)
NEXT_PUBLIC_API_BASE=http://agentum:7071

# Local dev (frontend on host, API in Docker or on host)
NEXT_PUBLIC_API_BASE=http://localhost:7071

AGENTUM_OPERATOR_SECRET=a3f1b2c3d4e5f6g7...   # Same 64 hex as backend
NEXTAUTH_SECRET=any-random-string-at-least-32-chars
NEXTAUTH_URL=http://localhost:3000
```

### Optional — Zitadel SSO

| Variable | Description |
|---|---|
| `ZITADEL_ISSUER` | Zitadel OIDC issuer URL (e.g. `http://localhost:8080`) |
| `ZITADEL_CLIENT_ID` | Zitadel application client ID |
| `ZITADEL_CLIENT_SECRET` | Zitadel application client secret |

---

## Local PDP Sidecar Variables

The `agentum-pdp` sidecar binary accepts configuration via CLI flags or environment variables.

| CLI Flag | Env Variable | Default | Required | Description |
|---|---|---|---|---|
| `--gateway-url` | `AGENTUM_URL` | `http://localhost:7071` | No | URL of the Agentum API |
| `--agent-id` | `AGENTUM_AGENT_ID` | — | **Yes** | UUID of the agent this sidecar serves |
| `--operator-email` | `AGENTUM_OPERATOR_EMAIL` | — | **Yes** | Operator email for HMAC header |
| `--operator-role` | `AGENTUM_OPERATOR_ROLE` | `viewer` | No | Operator role |
| `--operator-tenant` | `AGENTUM_OPERATOR_TENANT` | `00000000-...` | No | Tenant UUID |
| `--operator-secret` | `AGENTUM_OPERATOR_SECRET` | — | **Yes** | 64 hex chars, same as backend |
| `--port` | `PDP_PORT` | `7080` | No | PDP HTTP server port |
| `--bind` | `PDP_BIND` | `127.0.0.1` | No | Bind address (localhost by default for security) |
| `--sync-interval` | `PDP_SYNC_INTERVAL` | `60` | No | Policy sync interval in seconds |

```bash
# Run the PDP sidecar
agentum-pdp \
  --agent-id "550e8400-e29b-41d4-a716-446655440000" \
  --operator-email "admin@example.com" \
  --operator-secret "a3f1b2c3..." \
  --sync-interval 30
```

Or with environment variables:
```bash
export AGENTUM_AGENT_ID="550e8400-e29b-41d4-a716-446655440000"
export AGENTUM_OPERATOR_EMAIL="admin@example.com"
export AGENTUM_OPERATOR_SECRET="a3f1b2c3..."
export PDP_SYNC_INTERVAL=30

agentum-pdp
```

---

## `agentum.yaml` File (Binary Config)

Alternatively to environment variables, configure the backend via `agentum.yaml`:

```yaml
# Database connections
database_url: "${AGENTUM__DATABASE_URL}"
clickhouse_url: "${AGENTUM__CLICKHOUSE_URL}"    # optional
redis_url: "${AGENTUM__REDIS_URL}"              # optional
scylla_nodes:                                   # optional
  - "scylla:9042"

# Server ports
api_port: 7071
gateway_port: 7070
mcp_port: 7072
bind: "0.0.0.0"

# Secrets (use env vars in production, never hardcode)
encryption_key_hex: "${AGENTUM_ENCRYPTION_KEY_HEX}"
capability_secret_hex: "${AGENTUM_CAPABILITY_SECRET_HEX}"
operator_secret_hex: "${AGENTUM_OPERATOR_SECRET_HEX}"

# Feature flags
cors_origin: "http://localhost:3000"
rate_limit_rpm: 600

# Zitadel (optional)
zitadel_issuer: "${ZITADEL_ISSUER}"
zitadel_client_id: "${ZITADEL_CLIENT_ID}"
zitadel_client_secret: "${ZITADEL_CLIENT_SECRET}"
```

---

## Docker Compose Service Configuration

The `docker-compose.yml` services and their key settings:

### `agentum` (Rust backend)

```yaml
agentum:
  build: .
  ports:
    - "7070:7070"   # Gateway
    - "7071:7071"   # API
    - "7072:7072"   # MCP
  environment:
    AGENTUM__DATABASE_URL: postgres://agentum:secret@postgres:5432/agentum
    AGENTUM__REDIS_URL: redis://redis:6379
    AGENTUM__CLICKHOUSE_URL: http://agentum:secret@clickhouse:8123
    AGENTUM_ENCRYPTION_KEY_HEX: ${AGENTUM_ENCRYPTION_KEY_HEX}
    AGENTUM_CAPABILITY_SECRET_HEX: ${AGENTUM_CAPABILITY_SECRET_HEX}
    AGENTUM_OPERATOR_SECRET_HEX: ${AGENTUM_OPERATOR_SECRET_HEX}
    RUST_LOG: info
  depends_on:
    postgres: { condition: service_healthy }
    redis: { condition: service_healthy }
```

### `postgres`

```yaml
postgres:
  image: postgres:15-alpine
  environment:
    POSTGRES_DB: agentum
    POSTGRES_USER: agentum
    POSTGRES_PASSWORD: secret
  volumes:
    - pgdata:/var/lib/postgresql/data
  healthcheck:
    test: ["CMD", "pg_isready", "-U", "agentum"]
```

### `clickhouse`

```yaml
clickhouse:
  image: clickhouse/clickhouse-server:23-alpine
  environment:
    CLICKHOUSE_DB: agentum
    CLICKHOUSE_USER: agentum
    CLICKHOUSE_PASSWORD: secret
```

### `redis`

```yaml
redis:
  image: redis:7-alpine
  command: redis-server --appendonly yes
```

### `scylla`

```yaml
scylla:
  image: scylladb/scylla:5.4
  command: --developer-mode=1 --smp=1 --memory=512M
```

---

## Security Best Practices for Configuration

1. **Never commit secrets** — Use `.gitignore` to exclude `.env` and `frontend/.env.local`
2. **Use secret managers in production** — AWS Secrets Manager, HashiCorp Vault, or Kubernetes Secrets
3. **Rotate secrets regularly** — `make gen-secrets` generates new keys; update backend + frontend simultaneously
4. **Set strong `NEXTAUTH_SECRET`** — Minimum 32 chars, generated with `openssl rand -base64 32`
5. **Restrict `AGENTUM_BIND`** — Use `127.0.0.1` in production if behind a load balancer; never expose directly
6. **Use TLS in production** — Place Nginx or Caddy in front; see [Production Deployment](../deployment/production.md)

---

## Generating Secrets

```bash
# Generate all three backend secrets at once
make gen-secrets

# Or generate individually
openssl rand -hex 32   # Encryption key
openssl rand -hex 32   # Capability secret
openssl rand -hex 32   # Operator secret

# Generate NEXTAUTH_SECRET (different format)
openssl rand -base64 32
```
