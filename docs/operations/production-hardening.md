# Production hardening checklist

> Sprint 3.2 — delivered alongside KMS integration, AAD-bound ciphertexts, and
> TLS overlays for every data tier.

This doc is a checklist. Work top to bottom before a deployment is considered
production-ready. Each section explains WHAT to enable, WHY it matters, and
HOW to verify it end-to-end.

- [1. Encryption at rest (AAD + ciphertext versioning)](#1-encryption-at-rest-aad--ciphertext-versioning)
- [2. KMS-backed root key](#2-kms-backed-root-key)
- [3. Rekey migration](#3-rekey-migration)
- [4. Inter-service TLS (data-tier edges)](#4-inter-service-tls-data-tier-edges)
- [5. TLS at the Kubernetes/ECS edge](#5-tls-at-the-kubernetesecs-edge)
- [6. Post-deploy verification](#6-post-deploy-verification)

---

## 1. Encryption at rest (AAD + ciphertext versioning)

As of Sprint 3.2 every secret column in Postgres is encrypted with
AES-256-GCM and bound to a column-specific AAD:

| Table / column                                    | AAD convention                                   |
|---------------------------------------------------|--------------------------------------------------|
| `agents.private_key_enc`                          | `agent:{agent_id}:private_key`                   |
| `mcp_servers.api_key_enc`                         | `mcp_server:{server_id}:api_key`                 |
| `mcp_servers.oauth_client_secret_enc`             | `mcp_server:{server_id}:oauth_client_secret`     |
| `mcp_servers.oauth_access_token_enc`              | `mcp_server:{server_id}:oauth_access_token`      |
| `tenant_audit_keys.dek_enc` (wrapped DEK)         | `tenant_audit_dek:{tenant_id}`                   |
| `siem_config.auth_token_encrypted`                | `siem:{tenant_id}:auth_token`                    |
| `credentials.encrypted_value`                     | `vault:{agent_id}:{service_name}`                |

**Why it matters.** Before 3.2 the encryptor used no AAD: an attacker who
could write a database row could swap one ciphertext into another column
(e.g. dump `api_key_enc` from a high-trust MCP server into the
`oauth_client_secret_enc` column of another) and the backend would decrypt
the value and inject it into the wrong protocol slot. Column-bound AAD fails
AEAD verification on any swap, turning silent leakage into a loud 503 +
`mcp_token_refresh_failed` audit event.

**Wire format.** New ciphertexts are prefixed `v2:`; pre-3.2 rows have no
prefix. `CredentialEncryptor::decrypt_with_aad` dispatches on the prefix —
v2 blobs go through the AAD-bound path; v1 blobs go through the legacy path
(AAD ignored). See [`CIPHERTEXT_V2_PREFIX`][cipher-v2] for the exact token.

[cipher-v2]: ../../crates/agentum-identity/src/crypto.rs

### How to verify

```bash
# Inspect a running cluster: every freshly-encrypted secret should be v2.
psql "$AGENTUM__DATABASE_URL" -c "
  SELECT server_id, left(api_key_enc, 3) AS version
    FROM mcp_servers
   WHERE api_key_enc != ''
   ORDER BY updated_at DESC
   LIMIT 5;"
```

Expected:
```
              server_id               | version
--------------------------------------+---------
 3f8a... | v2:
 c201... | v2:
```

---

## 2. KMS-backed root key

Sprint 3.2 adds a `KmsProvider` abstraction so the 32-byte root key can come
from a cloud KMS instead of the `AGENTUM__ENCRYPTION_KEY_HEX` environment
variable. FedRAMP and other high-trust deployments need this to meet their
"root key never exists as plaintext on disk" requirement.

### Supported backends

| `kms_provider` | Status            | Notes                                                        |
|----------------|-------------------|--------------------------------------------------------------|
| `local`        | Default           | Reads `encryption_key_hex`. Zero-ops; no KMS round-trip.     |
| `aws`          | Production-ready  | Calls `kms:Decrypt` via SigV4 on a wrapped data key at boot. |
| `azure`        | Scaffold          | Trait impl returns a clear `not yet implemented` error.      |
| `gcp`          | Scaffold          | Same as Azure.                                               |

### AWS enrolment (one-time, out of band)

```bash
# 1. Generate a fresh 32-byte root key
openssl rand 32 > /tmp/root.key

# 2. Wrap with a KMS CMK (create one in the AWS console if you haven't).
aws kms encrypt \
    --key-id alias/agentum-root \
    --plaintext fileb:///tmp/root.key \
    --query CiphertextBlob --output text > /tmp/root.key.enc.b64

# 3. DESTROY the plaintext copy — the KMS CMK is now the sole unwrap key.
shred -u /tmp/root.key
```

### Config fields

All prefixed with `AGENTUM__`. From `agentum.yaml`:

```yaml
kms_provider: aws
kms_aws_region: us-east-1
kms_aws_access_key_id: <ROLE_CREDS_OR_IAM_USER>
kms_aws_secret_access_key: <PAIRED_SECRET>
# Only set for STS / instance-metadata (EC2/ECS/EKS); empty for long-lived IAM keys.
kms_aws_session_token: ""
# Paste the base64 output from step 2 above.
kms_encrypted_data_key_b64: "AQIC....=="
```

In Helm (`values.yaml`):

```yaml
kms:
  provider: aws
  aws:
    region: us-east-1
    accessKeyId: ""              # prefer existingSecret below
    secretAccessKey: ""
    sessionToken: ""
    encryptedDataKeyB64: "AQIC...=="
```

Resolution happens **once at startup**; the unwrapped bytes feed
`CredentialEncryptor::from_bytes` and never hit disk. Hot-path encrypt /
decrypt calls do not touch KMS.

### How to verify

`tracing` emits one structured log line at boot:

```json
{"target":"agentum_api::state","level":"INFO","message":"resolving root encryption key","backend":"aws"}
```

A startup with `kms_provider=aws` and a missing/revoked CMK surfaces the
error at the `AppState::from_config` call and fails the boot — the process
refuses to start with an ambiguous encryption key.

---

## 3. Rekey migration

Existing deployments have rows encrypted without AAD. The migration runs
**once at startup** (opt-out via `rekey_on_startup: false`), walks every
encrypted column, and re-encrypts any row lacking the `v2:` prefix under
its column-bound AAD.

- Safe on every boot: already-v2 rows short-circuit on the prefix check.
- Runs in a background `tokio::spawn`; does not block listener startup.
- Per-row failures are logged + counted in `failures`, never propagate.
- Tables walked: `agents`, `mcp_servers` (three columns), `tenant_audit_keys`,
  `siem_config`, `credentials`.

### How to verify

```bash
# Tail structured logs and grep the migration summary.
journalctl -u agentum | jq 'select(.fields.message == "rekey migration finished")'
```

Expected on a clean v2 cluster:

```json
{"agents":0,"mcp_api_key":0,"mcp_oauth_secret":0,"mcp_oauth_token":0,
 "audit_dek":0,"siem_auth":0,"credentials":0,"failures":0,
 "message":"rekey migration finished"}
```

Expected on a first-boot-after-upgrade:

```json
{"agents":42,"mcp_api_key":17,"mcp_oauth_secret":5,"mcp_oauth_token":3,
 "audit_dek":12,"siem_auth":1,"credentials":88,"failures":0,
 "message":"rekey migration finished"}
```

After the first successful run, every subsequent boot reports zeros and the
DoD for Sprint 3.2 holds unconditionally: swapping two rows now surfaces as
a decryption failure.

---

## 4. Inter-service TLS (data-tier edges)

Agentum talks to four data tiers. In dev they're unencrypted over the Docker
bridge network. In production every edge **must** be TLS.

### Topology

```
┌──────────┐  TLS          ┌─────────────┐
│ Agentum  │──────────────▶│ PostgreSQL  │  sslmode=verify-ca
│  API +   │  TLS          ├─────────────┤
│ gateway  │──────────────▶│ ClickHouse  │  HTTPS on 8443
│          │  rediss://    ├─────────────┤
│          │──────────────▶│   Redis     │  TLS on 6380
│          │  C2N          ├─────────────┤
│          │──────────────▶│  ScyllaDB   │  client-to-node
└──────────┘               └─────────────┘
```

### 4.1 PostgreSQL

Append to the connection URL:

```
postgres://agentum:secret@pg:5432/agentum?sslmode=verify-ca&sslrootcert=/etc/agentum/certs/pg-ca.pem
```

On the server side (containerised):

```yaml
command:
  - postgres
  - -c
  - ssl=on
  - -c
  - ssl_cert_file=/etc/postgresql/certs/postgres.pem
  - -c
  - ssl_key_file=/etc/postgresql/certs/postgres.key
  - -c
  - ssl_ca_file=/etc/postgresql/certs/ca.pem
```

Use `sslmode=verify-full` once the server cert's Subject Alternative Name
matches the hostname your clients connect to. `verify-ca` only checks that
the cert chains to the CA, which is fine when the network path is already
segmented.

### 4.2 ClickHouse

ClickHouse uses a separate HTTPS port (8443 by convention). Drop a
`config.d/tls.xml` alongside the server config:

```xml
<clickhouse>
  <https_port>8443</https_port>
  <openSSL>
    <server>
      <certificateFile>/etc/clickhouse-server/certs/clickhouse.pem</certificateFile>
      <privateKeyFile>/etc/clickhouse-server/certs/clickhouse.key</privateKeyFile>
      <caConfig>/etc/clickhouse-server/certs/ca.pem</caConfig>
      <verificationMode>relaxed</verificationMode>
    </server>
  </openSSL>
</clickhouse>
```

Agentum URL:

```
AGENTUM__CLICKHOUSE_URL=https://agentum:secret@ch:8443
```

The Rust `clickhouse` crate auto-negotiates rustls when the URL uses the
`https` scheme — no code change required.

### 4.3 Redis

Use the `rediss://` scheme and run redis-server with `--tls-port 6380`:

```
redis-server \
  --port 0 \
  --tls-port 6380 \
  --tls-cert-file /etc/redis/certs/redis.pem \
  --tls-key-file /etc/redis/certs/redis.key \
  --tls-ca-cert-file /etc/redis/certs/ca.pem \
  --tls-auth-clients yes
```

Agentum URL: `AGENTUM__REDIS_URL=rediss://redis:6380`. The `fred` crate
(used by the cache layer) selects TLS transparently on the `rediss` scheme.

### 4.4 ScyllaDB

Enable `client_encryption_options` in `scylla.yaml`:

```yaml
client_encryption_options:
  enabled: true
  keyfile: /etc/scylla/certs/scylla.key
  certificate: /etc/scylla/certs/scylla.pem
  truststore: /etc/scylla/certs/ca.pem
  require_client_auth: false
```

CQL native transport listens on 9142 when TLS is enabled. Point Agentum at
`AGENTUM__SCYLLA_NODES=scylla:9142` and export
`SSL_CERT_FILE=/app/certs/tls/ca.pem` so `rustls` can verify the server cert.

### Turn-it-on overlay

For docker-compose deployments the full TLS overlay ships as
`deploy/docker-compose.tls.yml`:

```bash
docker compose -f docker-compose.yml -f deploy/docker-compose.tls.yml up -d
```

See the file header for the expected layout of `./certs/tls/`.

For Helm, `values.yaml` exposes a `tlsCerts:` block that mounts a Secret
containing the four CA bundles at `/etc/agentum/certs/`.

---

## 5. TLS at the Kubernetes/ECS edge

Data-tier TLS (§4) protects east-west traffic. North-south (client → Agentum)
is terminated at the ingress layer — this chart intentionally does not listen
on HTTPS itself.

- **Kubernetes** — use `ingress.tls:` in `values.yaml` plus
  cert-manager + Let's Encrypt:
  ```yaml
  ingress:
    enabled: true
    className: nginx
    annotations:
      cert-manager.io/cluster-issuer: letsencrypt-prod
    hosts:
      - host: agentum.example.com
        paths:
          - path: /
            pathType: Prefix
    tls:
      - secretName: agentum-tls
        hosts: [agentum.example.com]
  ```
- **ECS Fargate** — put an ALB in front of the task definition. The task
  listens on HTTP (7071); the ALB terminates TLS and forwards over the
  VPC's private network.

---

## 6. Post-deploy verification

After rolling production, run each of these manually:

### 6.1 Root-key backend

```bash
journalctl -u agentum --since "5 min ago" \
  | jq -r 'select(.fields.message == "resolving root encryption key") | .fields.backend'
# Expect: "aws"  (or "local" for on-prem single-tenant)
```

### 6.2 All ciphertext is v2

```sql
SELECT
  SUM(CASE WHEN api_key_enc LIKE 'v2:%' THEN 1 ELSE 0 END)              AS v2,
  SUM(CASE WHEN api_key_enc != '' AND api_key_enc NOT LIKE 'v2:%' THEN 1 ELSE 0 END) AS legacy
FROM mcp_servers;
```

Expect `legacy = 0`. If not, re-run the rekey migration (`rekey_on_startup: true`).

### 6.3 Column-swap detection is live

A read-only smoke test:

```bash
# Fetch the compiled swap-detection integration test — proves the
# AAD binding fails decryption on tampered rows.
cargo test -p agentum-api --lib -- aad_binding_detects_api_key_column_swap
```

### 6.4 Data-tier TLS

```bash
openssl s_client -connect pg:5432 -starttls postgres </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -issuer
openssl s_client -connect clickhouse:8443 </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -issuer
redis-cli -h redis -p 6380 --tls --cacert /etc/agentum/certs/redis-ca.pem ping
# Scylla: nodetool status on the server; no client-side handshake tool.
```

Each command should return a valid cert subject/issuer and not "connection
refused / SSL handshake failed".

---

## Related docs

- [`../compliance/shared-responsibility-matrix.yaml`](../compliance/shared-responsibility-matrix.yaml) — the mapping of NIST / HIPAA / SOC 2 controls that this checklist backs.
- [`gitops-mode.md`](gitops-mode.md) — locking policy + MCP onboarding to a git bundle; complementary to TLS for the overall "production posture".
