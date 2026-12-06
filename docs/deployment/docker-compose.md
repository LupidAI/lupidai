# Docker Compose Deployment

Agentum's Docker Compose configuration runs the full 8-service stack: frontend, backend, and all four database tiers.

---

## Services

| Service | Image | Ports | Required |
|---|---|---|---|
| `postgres` | postgres:15-alpine | 5432 | **Yes** |
| `redis` | redis:7-alpine | 6379 | No (recommended) |
| `clickhouse` | clickhouse/clickhouse-server:23-alpine | 8123 | No |
| `scylla` | scylladb/scylla:5.4 | 9042 | No |
| `zitadel` | ghcr.io/zitadel/zitadel:latest | 8080 | No (for SSO) |
| `zitadel-setup` | python:3.11-slim | — | No (one-shot) |
| `agentum` | (built from Dockerfile) | 7070, 7071, 7072 | **Yes** |
| `frontend` | (built from frontend/Dockerfile) | 3000 | **Yes** |

---

## Starting the Stack

### Full Stack (All Services)

```bash
# First run — build everything
make rebuild

# Subsequent runs — start without rebuild
docker compose up -d

# View logs
docker compose logs -f agentum
docker compose logs -f frontend
```

### Minimal Stack (PostgreSQL Only)

```bash
# Start only required services
docker compose up -d postgres agentum frontend

# Add Redis for better performance
docker compose up -d postgres redis agentum frontend
```

---

## Service Health Checks

All services have Docker health checks. Check status:

```bash
docker compose ps

# Expected all green:
# NAME          STATUS
# postgres      healthy
# redis         healthy
# clickhouse    healthy
# scylla        healthy
# zitadel       healthy
# agentum       healthy
# frontend      healthy
```

### PostgreSQL Health Check
```bash
docker compose exec postgres pg_isready -U agentum
```

### Agentum Health Check
```bash
curl http://localhost:7071/api/v1/health
```

### Frontend Health Check
```bash
curl http://localhost:3000/api/health
```

---

## Data Persistence

All stateful services use named Docker volumes:

```yaml
volumes:
  pgdata:       # PostgreSQL data
  clickhouse:   # ClickHouse data
  redisdata:    # Redis AOF journal
  scylladata:   # ScyllaDB data
```

Volumes survive `docker compose down` but are removed by `docker compose down --volumes` (used in `make rebuild`).

**Backup PostgreSQL:**
```bash
docker compose exec postgres pg_dump -U agentum agentum > backup.sql
```

**Restore:**
```bash
docker compose exec -T postgres psql -U agentum agentum < backup.sql
```

---

## Scaling

### Multiple Agentum Instances (Read Scaling)

```yaml
# docker-compose.override.yml
agentum:
  deploy:
    replicas: 3

nginx:
  image: nginx:alpine
  ports:
    - "7071:7071"
  volumes:
    - ./nginx.conf:/etc/nginx/nginx.conf
```

Agentum is stateless for read operations (all state is in PostgreSQL/Redis/ScyllaDB). Multiple instances can share a single PostgreSQL primary + Redis.

### Redis for Kill Switch Propagation

When running multiple gateway instances, Redis pub/sub is **required** for kill switch propagation to reach all instances:

```env
AGENTUM__REDIS_URL=redis://redis:6379
```

Without Redis, a kill switch command reaches only the instance that processed the API request.

---

## Updating the Stack

```bash
# Pull latest code
git pull

# Rebuild and restart with new code
make rebuild

# Or if only frontend changed:
docker compose build frontend
docker compose up -d frontend

# Or if only backend changed:
docker compose build agentum
docker compose up -d agentum
```

---

## Environment-Specific Overrides

Use `docker-compose.override.yml` for environment-specific settings:

```yaml
# docker-compose.override.yml (development)
services:
  agentum:
    environment:
      RUST_LOG: "agentum=debug,tower_http=debug"
      RUST_LOG_FORMAT: "pretty"

  frontend:
    environment:
      NODE_ENV: development
```

```yaml
# docker-compose.prod.yml (production)
services:
  agentum:
    environment:
      RUST_LOG: "info"
    restart: unless-stopped
    deploy:
      resources:
        limits:
          memory: 2G
          cpus: '2'
```

```bash
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d
```

---

## Networking

All services are on the `agentum-net` bridge network. Services communicate by service name:

```
postgres:5432     (accessible to agentum only, not to host)
redis:6379        (accessible to agentum only)
clickhouse:8123   (accessible to agentum only)
scylla:9042       (accessible to agentum only)
agentum:7071      (accessible to frontend only)
```

Only the frontend (`:3000`), agentum gateway (`:7070`), API (`:7071`), and MCP gateway (`:7072`) are exposed to the host.

---

## Zitadel Setup

Zitadel (OIDC provider) requires one-time setup after first start:

```bash
# The zitadel-setup container runs automatically on first start
# It runs: scripts/docker-zitadel-setup.py

# If setup fails, restart it:
docker compose restart zitadel-setup

# View setup logs:
docker compose logs zitadel-setup
```

The setup script:
1. Waits for Zitadel to be healthy
2. Creates the Agentum OIDC application in Zitadel
3. Writes client ID/secret to a shared config file
4. Frontend picks up the config on next start
