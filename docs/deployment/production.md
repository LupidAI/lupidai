# Production Deployment

Guide for deploying Agentum in a production environment — hardened configuration, TLS termination, Kubernetes, and operational considerations.

---

## Pre-Deployment Checklist

- [ ] All secrets generated with `make gen-secrets` (unique, 64 hex chars each)
- [ ] Secrets stored in a secrets manager (AWS Secrets Manager, HashiCorp Vault, Kubernetes Secrets)
- [ ] PostgreSQL on managed service (RDS, Cloud SQL) with automated backups
- [ ] Redis with persistence enabled (`appendonly yes`)
- [ ] TLS certificates configured on load balancer
- [ ] `AGENTUM_CORS_ORIGIN` set to your actual frontend domain
- [ ] `PDP_BIND=127.0.0.1` on all PDP sidecars (or internal network only)
- [ ] Log aggregation configured (CloudWatch, Datadog, etc.)
- [ ] Prometheus metrics scraping configured

---

## TLS and Reverse Proxy

Never expose Agentum services directly to the internet. Place them behind a reverse proxy that handles TLS termination:

### Nginx Configuration

```nginx
# /etc/nginx/sites-available/agentum

# Frontend dashboard
server {
    listen 443 ssl http2;
    server_name dashboard.agentum.yourdomain.com;

    ssl_certificate     /etc/ssl/certs/agentum.crt;
    ssl_certificate_key /etc/ssl/private/agentum.key;

    location / {
        proxy_pass http://localhost:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}

# REST API
server {
    listen 443 ssl http2;
    server_name api.agentum.yourdomain.com;

    ssl_certificate     /etc/ssl/certs/agentum.crt;
    ssl_certificate_key /etc/ssl/private/agentum.key;

    location / {
        proxy_pass http://localhost:7071;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
```

### Caddy (Automatic HTTPS)

```caddyfile
dashboard.agentum.yourdomain.com {
    reverse_proxy localhost:3000
}

api.agentum.yourdomain.com {
    reverse_proxy localhost:7071
}
```

---

## Kubernetes Deployment

### Namespace and Secrets

```yaml
# namespace.yaml
apiVersion: v1
kind: Namespace
metadata:
  name: agentum
---
# secrets.yaml (use sealed-secrets or external-secrets in production)
apiVersion: v1
kind: Secret
metadata:
  name: agentum-secrets
  namespace: agentum
type: Opaque
stringData:
  encryption-key: "<64 hex chars>"
  capability-secret: "<64 hex chars>"
  operator-secret: "<64 hex chars>"
  database-url: "postgres://agentum:password@postgres-service:5432/agentum"
```

### Agentum Deployment

```yaml
# agentum-deployment.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: agentum
  namespace: agentum
spec:
  replicas: 3
  selector:
    matchLabels:
      app: agentum
  template:
    metadata:
      labels:
        app: agentum
    spec:
      containers:
      - name: agentum
        image: ghcr.io/your-org/agentum:latest
        ports:
        - containerPort: 7070
          name: gateway
        - containerPort: 7071
          name: api
        - containerPort: 7072
          name: mcp
        env:
        - name: AGENTUM__DATABASE_URL
          valueFrom:
            secretKeyRef:
              name: agentum-secrets
              key: database-url
        - name: AGENTUM_ENCRYPTION_KEY_HEX
          valueFrom:
            secretKeyRef:
              name: agentum-secrets
              key: encryption-key
        - name: AGENTUM_CAPABILITY_SECRET_HEX
          valueFrom:
            secretKeyRef:
              name: agentum-secrets
              key: capability-secret
        - name: AGENTUM_OPERATOR_SECRET_HEX
          valueFrom:
            secretKeyRef:
              name: agentum-secrets
              key: operator-secret
        - name: RUST_LOG
          value: "info"
        resources:
          requests:
            memory: "512Mi"
            cpu: "500m"
          limits:
            memory: "2Gi"
            cpu: "2000m"
        livenessProbe:
          httpGet:
            path: /api/v1/health
            port: 7071
          initialDelaySeconds: 30
          periodSeconds: 30
        readinessProbe:
          httpGet:
            path: /api/v1/health
            port: 7071
          initialDelaySeconds: 10
          periodSeconds: 10
---
apiVersion: v1
kind: Service
metadata:
  name: agentum
  namespace: agentum
spec:
  selector:
    app: agentum
  ports:
  - port: 7071
    targetPort: 7071
    name: api
  - port: 7070
    targetPort: 7070
    name: gateway
```

### PDP Sidecar in Kubernetes

Add the PDP as a sidecar to each agent pod:

```yaml
# In your agent's pod spec
initContainers:
- name: wait-for-pdp-ready
  image: curlimages/curl:latest
  command: ['sh', '-c', 'until curl -sf http://localhost:7080/v1/health; do sleep 2; done']

containers:
- name: my-agent
  image: my-agent:latest

- name: agentum-pdp
  image: ghcr.io/your-org/agentum-pdp:latest
  env:
  - name: AGENTUM_AGENT_ID
    valueFrom:
      configMapKeyRef:
        name: agent-config
        key: agent-id
  - name: AGENTUM_OPERATOR_SECRET
    valueFrom:
      secretKeyRef:
        name: agentum-secrets
        key: operator-secret
  - name: AGENTUM_OPERATOR_EMAIL
    value: "service@yourdomain.com"
  - name: AGENTUM_URL
    value: "http://agentum.agentum.svc.cluster.local:7071"
  readinessProbe:
    httpGet:
      path: /v1/health
      port: 7080
```

---

## Database Production Settings

### PostgreSQL (Managed RDS / Cloud SQL)

```env
# Connection pooling — increase for production load
AGENTUM__DATABASE_URL=postgres://agentum:password@db.region.rds.amazonaws.com/agentum?pool_size=20&connection_timeout=5
```

Enable these PostgreSQL settings:
```sql
-- Enable connection pooling (PgBouncer recommended for high traffic)
-- Enable WAL archiving for point-in-time recovery
-- Set log_min_duration_statement = 1000 (log slow queries)
```

### Redis (Managed ElastiCache / Redis Cloud)

```env
# Redis Cluster or Sentinel for HA
AGENTUM__REDIS_URL=redis://username:password@redis-cluster.region.cache.amazonaws.com:6379
```

Ensure `appendonly yes` for persistence (revocation blocklist must survive restarts).

---

## Secrets Management

### AWS Secrets Manager

```bash
# Store secrets in AWS Secrets Manager
aws secretsmanager create-secret \
  --name agentum/production/encryption-key \
  --secret-string "$(openssl rand -hex 32)"

# Use in Kubernetes via external-secrets
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: agentum-secrets
spec:
  secretStoreRef:
    name: aws-secrets-store
  target:
    name: agentum-secrets
  data:
  - secretKey: encryption-key
    remoteRef:
      key: agentum/production/encryption-key
```

---

## Security Hardening

### 1. Restrict API Access

In production, the REST API (`:7071`) should only be accessible from:
- The frontend (internal network)
- CI/CD systems (with IP allowlist)
- Not directly from the internet

```nginx
# Allow only internal network + specific IPs
location / {
    allow 10.0.0.0/8;
    allow 172.16.0.0/12;
    allow <your-office-ip>;
    deny all;
    proxy_pass http://localhost:7071;
}
```

### 2. Gateway Rate Limiting

```env
# Stricter rate limits in production
AGENTUM_RATE_LIMIT_RPM=120  # 2 req/s per IP for API
```

### 3. Audit Log Retention

Set ClickHouse TTL for compliance:
```sql
ALTER TABLE audit_events MODIFY TTL ts + INTERVAL 365 DAY;  -- 1 year
```

### 4. Log Sanitization

Ensure `RUST_LOG` is not set to `trace` in production — trace logs include request headers which may contain JWTs:

```env
RUST_LOG=info  # Production minimum
```

---

## Monitoring

### Prometheus Scraping

```yaml
# prometheus.yml
scrape_configs:
  - job_name: 'agentum'
    static_configs:
      - targets: ['agentum:7071']
    metrics_path: /metrics
    scrape_interval: 15s
```

### Key Metrics to Alert On

| Metric | Alert Condition |
|---|---|
| `agentum_http_requests_total{status="5xx"}` | Rate > 1% of requests |
| `agentum_gateway_upstream_errors_total` | Any increase |
| `agentum_audit_dlq_size` | > 0 (failed audit writes) |
| `agentum_agents_total{status="quarantined"}` | Any increase |
| Policy sync lag (PDP sidecars) | `policy_age_secs` > 300 |

### Grafana Dashboard

Import the Agentum Grafana dashboard from `scripts/grafana-dashboard.json` (if available) or build panels from the Prometheus metrics above.

---

## Backup and Recovery

### Database Backup

```bash
# PostgreSQL daily backup
pg_dump -h db.region.rds.amazonaws.com -U agentum agentum | \
  gzip | \
  aws s3 cp - s3://your-backups/agentum/$(date +%Y-%m-%d).sql.gz

# Restore
aws s3 cp s3://your-backups/agentum/2025-01-15.sql.gz - | \
  gunzip | \
  psql -h db.region.rds.amazonaws.com -U agentum agentum
```

### Cedar Policy Backup

Cedar policies are stored in `policies/cedar/`. Back them up alongside the database:

```bash
# Backup policies directory
tar czf policies-backup-$(date +%Y-%m-%d).tar.gz policies/
aws s3 cp policies-backup-*.tar.gz s3://your-backups/policies/
```

---

## Incident Response

### Kill Switch

Terminate a compromised agent in <3 seconds:
```bash
curl -X POST https://api.agentum.yourdomain.com/api/v1/agents/{agent_id}/kill \
  -H "X-Agentum-Operator: <admin-signed-header>"
```

### Rotate All Secrets

If `AGENTUM_OPERATOR_SECRET_HEX` is compromised:
1. Generate new secret: `openssl rand -hex 32`
2. Update backend `.env` and restart `agentum`
3. Update frontend `.env.local` and restart `frontend`
4. All existing operator HMAC headers are immediately invalid (new ones needed)

### Database Rollback

```bash
# Roll back last migration
cargo sqlx migrate revert --source migrations/ --database-url $DATABASE_URL
```
