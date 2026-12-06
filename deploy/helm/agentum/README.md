# Agentum Helm chart

Helm chart for running the Agentum control plane on Kubernetes.

## Quick start (local kind cluster)

```bash
# 1. Install prerequisites (PostgreSQL, ClickHouse, Redis, ScyllaDB) — this
#    chart does NOT bundle them. Use the Bitnami charts or managed services.
#    Example (dev-only, single-replica):
helm install pg      oci://registry-1.docker.io/bitnamicharts/postgresql      --set auth.database=agentum,auth.username=agentum,auth.password=agentum_secret
helm install redis   oci://registry-1.docker.io/bitnamicharts/redis           --set auth.enabled=false
# ClickHouse + ScyllaDB: bring up separately (beyond this chart's scope).

# 2. Generate hex secrets.
ENCRYPTION_KEY=$(openssl rand -hex 32)
CAPABILITY_SECRET=$(openssl rand -hex 32)
OPERATOR_SECRET=$(openssl rand -hex 32)

# 3. Install the chart.
helm install agentum deploy/helm/agentum \
  --set secrets.encryptionKeyHex=$ENCRYPTION_KEY \
  --set secrets.capabilitySecretHex=$CAPABILITY_SECRET \
  --set secrets.operatorSecretHex=$OPERATOR_SECRET \
  --set externalDatabases.postgresUrl="postgres://agentum:agentum_secret@pg-postgresql:5432/agentum" \
  --set externalDatabases.redisUrl="redis://redis-master:6379" \
  --set externalDatabases.clickhouseUrl="http://agentum:agentum_secret@clickhouse:8123" \
  --set externalDatabases.scyllaNodes="scylla:9042"

# 4. Wait for the Pod and test.
kubectl rollout status deployment/agentum
kubectl port-forward svc/agentum 7071:7071 &
curl -sf http://localhost:7071/health
```

## Production deployment

Prefer `existingSecret` over passing hex values through `--set`:

```bash
kubectl create secret generic agentum-secrets \
  --from-literal=AGENTUM__ENCRYPTION_KEY_HEX=$ENCRYPTION_KEY \
  --from-literal=AGENTUM__CAPABILITY_SECRET_HEX=$CAPABILITY_SECRET \
  --from-literal=AGENTUM__OPERATOR_SECRET_HEX=$OPERATOR_SECRET \
  --from-literal=AGENTUM__DATABASE_URL="postgres://..." \
  --from-literal=DATABASE_URL="postgres://..." \
  --from-literal=AGENTUM__CLICKHOUSE_URL="http://..." \
  --from-literal=AGENTUM__REDIS_URL="redis://..."

helm install agentum deploy/helm/agentum \
  --set secrets.existingSecret=agentum-secrets \
  --set replicaCount=2 \
  --set ingress.enabled=true \
  --set ingress.className=nginx \
  --set ingress.hosts[0].host=agentum.example.com \
  --set ingress.hosts[0].paths[0].path=/ \
  --set ingress.hosts[0].paths[0].pathType=Prefix
```

For GitOps: pair with external-secrets-operator or sealed-secrets so no
plaintext secret material lives in the Helm values file.

## Scaling to multiple replicas

- Set `replicaCount: 2` (or more).
- All replicas point at the same PostgreSQL/Redis/ClickHouse/ScyllaDB.
- Sprint 2.2 (PG LISTEN/NOTIFY + Redis pubsub fanout) makes cross-replica
  revocations consistent within ~1 s.

## What the chart does NOT do

- **Does not bundle sub-charts** for PostgreSQL, ClickHouse, Redis, ScyllaDB.
  This is intentional: production deployments use managed services (RDS,
  ClickHouse Cloud, ElastiCache, ScyllaDB Cloud) or existing cluster
  installations.
- **Does not configure TLS.** Terminate TLS at the Ingress or service mesh.
- **Does not manage the agent registry.** Bootstrap agents with
  `agentum admin bootstrap` or via the SDK after install.

## Values reference

See `values.yaml` for the full list of tunables. Common overrides:

| Key | Default | Notes |
|---|---|---|
| `replicaCount` | `1` | Set to 2+ for HA. |
| `image.tag` | `0.1.0` | Matches the workspace `appVersion`. |
| `service.apiPort` | `7071` | REST API. |
| `service.mcpPort` | `7072` | MCP Identity Gateway. |
| `service.mitmPort` | `7070` | HTTPS MITM (Pattern C only). |
| `config.gatewayMode` | `"enforce"` | `"observe"` for dry-run. |
| `persistence.size` | `2Gi` | Cedar policies + MITM CA. |
| `secrets.existingSecret` | `""` | Prefer this over inline hex values. |
| `ingress.enabled` | `false` | Turn on after wiring TLS + DNS. |

## Validate locally

```bash
helm lint deploy/helm/agentum
helm template deploy/helm/agentum \
  --set secrets.encryptionKeyHex=$(openssl rand -hex 32) \
  --set secrets.capabilitySecretHex=$(openssl rand -hex 32) \
  --set secrets.operatorSecretHex=$(openssl rand -hex 32) | \
  kubectl apply --dry-run=client -f -
```
