# Agentum on AWS ECS Fargate

This directory provides a production-grade ECS task definition for running the
Agentum control plane (API, HTTPS MITM gateway, MCP gateway) as a single
Fargate task.

## What's here

- `task-definition.json` — parameterised ECS Fargate task definition.

## Prerequisites

Agentum requires four external data stores — provision these **before**
registering the task definition:

| Tier | Required | Typical AWS choice |
|---|---|---|
| PostgreSQL 14+ | yes | Amazon RDS for PostgreSQL |
| ClickHouse 23+ | yes | ClickHouse Cloud, or self-hosted on EC2/EKS |
| Redis 6+ | yes | Amazon ElastiCache for Redis |
| ScyllaDB 5+ | yes | ScyllaDB Cloud, or self-hosted on EC2/EKS |

Also required:

- An ECR repository with the Agentum image pushed (see the root `Dockerfile`).
- **Two IAM roles:**
  - **Execution role** — pulls the image from ECR, reads secrets from Secrets
    Manager, writes CloudWatch logs. Typical managed policy:
    `AmazonECSTaskExecutionRolePolicy` plus an inline grant for the specific
    Secrets Manager ARNs below.
  - **Task role** — what the running container assumes. Minimal permissions
    unless you opt into KMS-encrypted secrets, in which case grant `kms:Decrypt`
    on the CMK.
- **Eight Secrets Manager secrets** (one per `secrets[*].valueFrom` ARN):
  `agentum/database-url`, `agentum/clickhouse-url`, `agentum/redis-url`,
  `agentum/scylla-nodes`, `agentum/encryption-key-hex`,
  `agentum/capability-secret-hex`, `agentum/operator-secret-hex`.
  Generate hex secrets with `openssl rand -hex 32`.
- **An EFS file system** with two access points for `/agentum/policies` and
  `/agentum/certs`. Agentum persists Cedar policy files and MITM CA material
  here — a Fargate task without a persistent volume loses all authored policy
  on restart.

## Placeholder substitution

Before `aws ecs register-task-definition`, replace these placeholders:

| Placeholder | Meaning |
|---|---|
| `<ACCOUNT_ID>` | AWS account ID (12-digit). |
| `<REGION>` | AWS region (e.g. `us-east-1`). |
| `<EFS_FILE_SYSTEM_ID>` | EFS file system ID (e.g. `fs-0123abcd`). |

Example with `sed`:

```bash
sed \
  -e 's/<ACCOUNT_ID>/123456789012/g' \
  -e 's/<REGION>/us-east-1/g' \
  -e 's/<EFS_FILE_SYSTEM_ID>/fs-01234567abcdef/g' \
  deploy/ecs/task-definition.json > /tmp/task-definition.rendered.json

aws ecs register-task-definition \
  --cli-input-json file:///tmp/task-definition.rendered.json
```

## Service deployment

After `register-task-definition` returns a new revision, wire the task into
a service:

```bash
aws ecs create-service \
  --cluster agentum \
  --service-name agentum \
  --task-definition agentum \
  --desired-count 1 \
  --launch-type FARGATE \
  --network-configuration "awsvpcConfiguration={
      subnets=[subnet-xxxx,subnet-yyyy],
      securityGroups=[sg-agentum-api],
      assignPublicIp=DISABLED
    }" \
  --load-balancers \
      "targetGroupArn=<TG_API_ARN>,containerName=agentum,containerPort=7071" \
      "targetGroupArn=<TG_MCP_ARN>,containerName=agentum,containerPort=7072"
```

Place the task in private subnets and front it with an ALB / NLB. The built-in
health check hits `GET /health` on port 7071 every 15 s.

## Notes on the single-container design

The Agentum binary (`agentum start`) listens on three ports from one process:

- `7071` — REST API (+ Swagger UI + dashboard backend)
- `7072` — MCP Identity Gateway
- `7070` — HTTPS MITM proxy (opt-in; only needed for Pattern-C deployments)

A single container is deliberate: sharing a process keeps the audit pipeline,
revocation cache, and Cedar evaluator coherent without cross-container IPC.

If you do not use the HTTPS MITM proxy (Pattern C), you can safely close
`7070` at the security-group layer — the port will still bind but nothing will
reach it.

## Scaling

- `replicaCount > 1` is supported at the service level. Sprint 2.2 adds
  cross-node revocation fanout via PG LISTEN/NOTIFY + Redis pubsub so a revoke
  on replica A reaches replica B within ~1 s.
- Run multiple tasks behind an ALB with target-group-level health checks.

## Logging & observability

`awslogs-create-group: true` creates `/ecs/agentum` on first deploy. Stream
into your log aggregator of choice (CloudWatch Logs Insights, Datadog,
OpenTelemetry). Phase 3.3 wires first-class OTel exporters.

## Validation

After rendering placeholders, validate the JSON:

```bash
python3 -m json.tool < /tmp/task-definition.rendered.json >/dev/null
```

And dry-run against the ECS API:

```bash
aws ecs register-task-definition \
  --cli-input-json file:///tmp/task-definition.rendered.json \
  --generate-cli-skeleton input   # local dry-run of the shape
```
