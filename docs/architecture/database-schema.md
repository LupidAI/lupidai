# Database Schema

Agentum uses a **four-tier database architecture**. This document covers all 21 PostgreSQL tables (the required tier), the ClickHouse schema for audit analytics, and the Redis/ScyllaDB hot-path stores.

---

## PostgreSQL (Required)

All tables use row-level `tenant_id` isolation. The system tenant UUID `00000000-0000-0000-0000-000000000001` is the default for single-tenant deployments.

### Entity Relationship Overview

```
tenants ──→ tenant_idp_config (per-tenant OIDC)
  │      └→ siem_config ──→ siem_dead_letter_queue
  │
  ├──→ operators (users of dashboard, RBAC roles)
  │
  ├──→ api_keys (Argon2-hashed, soft-delete)
  │
  ├──→ devices ──→ device_tool_policies
  │
  ├──→ agents
  │       │
  │       ├──→ sessions ──→ audit_events
  │       │
  │       ├──→ credentials ──→ credential_leases
  │       │
  │       ├──→ alerts
  │       │
  │       ├──→ approval_requests
  │       │
  │       ├──→ mcp_sessions ──→ mcp_server_access
  │       │                           │
  │       │                    mcp_servers
  │       │
  │       └──→ mcp_access_requests
  │
  ├──→ shadow_agents (detected, not yet registered)
  │
  └──→ revocation_blocklist (global, no tenant_id)
```

---

### `tenants`

Organizational units. Each tenant is isolated at the row level.

```sql
CREATE TABLE tenants (
    tenant_id  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name       TEXT NOT NULL UNIQUE,
    tier       TEXT NOT NULL DEFAULT 'free',  -- free | starter | pro | enterprise
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
```

**Tiers:** `free` → `starter` → `pro` → `enterprise`. Tier controls feature access and rate limits.

---

### `agents`

Core agent registry. One row per registered AI agent.

```sql
CREATE TABLE agents (
    agent_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(tenant_id),
    name            TEXT NOT NULL,
    owner_email     TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'active',
    trust_level     TEXT NOT NULL DEFAULT 'medium',
    public_key_pem  TEXT,                          -- Ed25519 public key (PEM)
    private_key_enc TEXT,                          -- AES-256-GCM encrypted private key
    version         INTEGER NOT NULL DEFAULT 1,    -- Incremented on rotation
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Unique constraint: name is unique within a tenant
CREATE UNIQUE INDEX agents_tenant_name_idx ON agents(tenant_id, name);

-- Composite covering indexes for common query patterns
CREATE INDEX agents_tenant_status_idx ON agents(tenant_id, status);
CREATE INDEX agents_owner_idx ON agents(owner_email);
```

**Status values:**
- `provisioning` — just created, not yet fully set up
- `active` — normal operation, all requests allowed
- `suspended` — temporarily blocked (can be re-activated)
- `quarantined` — under investigation, limited access
- `decommissioned` — permanently terminated

**Trust levels:** `low`, `medium`, `high`, `critical` — influences policy decisions and monitoring sensitivity.

---

### `sessions`

JWT session tracking. One row per active session.

```sql
CREATE TABLE sessions (
    session_id  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    agent_id    UUID NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
    tenant_id   UUID NOT NULL REFERENCES tenants(tenant_id),
    jwt_jti     TEXT NOT NULL UNIQUE,    -- JWT unique identifier (for revocation)
    started_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    ended_at    TIMESTAMPTZ,             -- NULL = still active
    status      TEXT NOT NULL DEFAULT 'active',  -- active | ended | revoked
    network_ctx JSONB                    -- IP, user agent, etc. at session start
);

CREATE INDEX sessions_agent_idx ON sessions(agent_id, status);
CREATE INDEX sessions_tenant_idx ON sessions(tenant_id, status);
CREATE INDEX sessions_jti_idx ON sessions(jwt_jti);  -- Fast revocation lookup
```

---

### `audit_events`

Append-only log of all authorization decisions. **Never updated or deleted** (immutability guarantee).

```sql
CREATE TABLE audit_events (
    event_id    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL REFERENCES tenants(tenant_id),
    agent_id    UUID REFERENCES agents(agent_id),
    session_id  UUID REFERENCES sessions(session_id),
    event_type  TEXT NOT NULL,     -- auth.allow | auth.deny | agent.kill | policy.update | etc.
    ts          TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor       TEXT,              -- Who performed the action (agent_id or operator email)
    tool        TEXT,              -- Tool/action name
    resource    TEXT,              -- Target resource
    outcome     TEXT,              -- allow | deny | error
    risk_score  SMALLINT,          -- 0-100 risk assessment
    data_classes TEXT[],           -- PII/PHI types detected (if any)
    detail      JSONB              -- Full decision context (headers, body hash, policy hash)
);

-- Optimized for time-range queries per tenant
CREATE INDEX audit_tenant_ts_idx ON audit_events(tenant_id, ts DESC);
CREATE INDEX audit_agent_ts_idx  ON audit_events(agent_id, ts DESC);
CREATE INDEX audit_type_idx      ON audit_events(event_type, ts DESC);
-- Partial index for denied events (most common compliance query)
CREATE INDEX audit_deny_idx      ON audit_events(tenant_id, ts DESC)
    WHERE outcome = 'deny';
```

**Event types:**
| Type | Description |
|---|---|
| `auth.allow` | Request authorized |
| `auth.deny` | Request denied by policy |
| `auth.error` | Authentication failed (bad JWT) |
| `agent.registered` | New agent created |
| `agent.kill` | Kill switch engaged |
| `agent.suspended` | Agent suspended |
| `agent.rotated` | Credentials rotated |
| `policy.updated` | Cedar policy changed |
| `hitl.requested` | Human approval requested |
| `hitl.decided` | Approval decision made |
| `vault.lease_issued` | Credential lease created |
| `vault.lease_revoked` | Credential lease revoked |

---

### `credentials`

Encrypted agent secrets managed through the vault.

```sql
CREATE TABLE credentials (
    credential_id   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(tenant_id),
    agent_id        UUID NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
    cred_type       TEXT NOT NULL,    -- api_key | database_password | oauth_token | etc.
    service_name    TEXT NOT NULL,    -- e.g. "openai", "postgres-prod"
    encrypted_value TEXT NOT NULL,    -- AES-256-GCM encrypted
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    rotated_at      TIMESTAMPTZ
);

CREATE INDEX creds_agent_idx ON credentials(agent_id, tenant_id);
```

**Credential types:** `api_key`, `database_password`, `oauth_token`, `tls_cert`, `signing_key`

---

### `credential_leases`

Ephemeral, TTL-bound access grants for credentials.

```sql
CREATE TABLE credential_leases (
    lease_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(tenant_id),
    credential_id   UUID NOT NULL REFERENCES credentials(credential_id) ON DELETE CASCADE,
    agent_id        UUID NOT NULL REFERENCES agents(agent_id),
    issued_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at      TIMESTAMPTZ NOT NULL,
    status          TEXT NOT NULL DEFAULT 'active',  -- active | revoked | expired
    revoked_at      TIMESTAMPTZ,
    revoked_by      TEXT                             -- operator email
);

CREATE INDEX leases_credential_idx ON credential_leases(credential_id, status);
CREATE INDEX leases_agent_idx      ON credential_leases(agent_id, tenant_id);
CREATE INDEX leases_expires_idx    ON credential_leases(expires_at)
    WHERE status = 'active';   -- Partial index for expiry cleanup job
```

---

### `shadow_agents`

Agents detected by the gateway that are not in the registry.

```sql
CREATE TABLE shadow_agents (
    shadow_id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id          UUID NOT NULL REFERENCES tenants(tenant_id),
    source_ip          TEXT NOT NULL,
    detected_framework TEXT,             -- langchain | crewai | autogen | unknown
    fingerprint        TEXT NOT NULL,    -- Network fingerprint hash
    first_seen         TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen          TIMESTAMPTZ NOT NULL DEFAULT now(),
    request_count      INTEGER NOT NULL DEFAULT 1,
    promoted           BOOLEAN NOT NULL DEFAULT false,  -- true = promoted to registry
    promoted_agent_id  UUID REFERENCES agents(agent_id)
);

CREATE INDEX shadow_tenant_idx ON shadow_agents(tenant_id, promoted);
CREATE INDEX shadow_ip_idx     ON shadow_agents(source_ip);
```

---

### `alerts`

Security and operational alerts generated by the system.

```sql
CREATE TABLE alerts (
    alert_id    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL REFERENCES tenants(tenant_id),
    agent_id    UUID REFERENCES agents(agent_id),
    alert_type  TEXT NOT NULL,    -- policy_violation | shadow_agent | kill_switch | orphan_detected | etc.
    severity    TEXT NOT NULL,    -- critical | high | medium | low | info
    title       TEXT NOT NULL,
    detail      JSONB,            -- Structured alert context
    acked       BOOLEAN NOT NULL DEFAULT false,
    acked_by    TEXT,             -- operator email who acknowledged
    ts          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX alerts_tenant_ts_idx  ON alerts(tenant_id, ts DESC);
CREATE INDEX alerts_unacked_idx    ON alerts(tenant_id, severity)
    WHERE acked = false;          -- Fast unacknowledged alert count
```

---

### `approval_requests`

Human-in-the-loop approval queue for high-risk agent actions.

```sql
CREATE TABLE approval_requests (
    request_id   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    UUID NOT NULL REFERENCES tenants(tenant_id),
    agent_id     UUID NOT NULL REFERENCES agents(agent_id),
    action       TEXT NOT NULL,       -- Cedar action string
    resource     TEXT NOT NULL,       -- Target resource
    context      JSONB,               -- Full request context for operator
    status       TEXT NOT NULL DEFAULT 'pending',  -- pending | approved | denied | expired
    requested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at   TIMESTAMPTZ,         -- Auto-deny after this time
    decided_at   TIMESTAMPTZ,
    decided_by   TEXT,                -- Operator email
    reason       TEXT                 -- Operator-provided reason for decision
);

CREATE INDEX hitl_tenant_status_idx ON approval_requests(tenant_id, status, requested_at DESC);
CREATE INDEX hitl_agent_idx         ON approval_requests(agent_id, status);
```

---

### `revocation_blocklist`

Revoked JWT JTI values. **No tenant_id** — JTIs are globally unique.

```sql
CREATE TABLE revocation_blocklist (
    jti        TEXT PRIMARY KEY,
    revoked_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
```

> **Note:** At startup, all JTIs from this table are loaded into an in-memory **XOR8 bloom filter** for O(1) revocation checks without database hits. Redis pub/sub is used to propagate new revocations across gateway instances.

---

### `mcp_servers`

Registered MCP (Model Context Protocol) servers.

```sql
CREATE TABLE mcp_servers (
    server_id   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL REFERENCES tenants(tenant_id),
    name        TEXT NOT NULL,
    endpoint    TEXT NOT NULL,    -- HTTP URL for JSON-RPC
    description TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX mcp_servers_tenant_name_idx ON mcp_servers(tenant_id, name);
```

---

### `mcp_sessions`

Active MCP sessions (agent ↔ MCP server).

```sql
CREATE TABLE mcp_sessions (
    session_id  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL REFERENCES tenants(tenant_id),
    agent_id    UUID NOT NULL REFERENCES agents(agent_id),
    server_id   UUID NOT NULL REFERENCES mcp_servers(server_id),
    status      TEXT NOT NULL DEFAULT 'active',  -- active | terminated
    started_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    ended_at    TIMESTAMPTZ
);

CREATE INDEX mcp_sessions_agent_idx  ON mcp_sessions(agent_id, status);
CREATE INDEX mcp_sessions_server_idx ON mcp_sessions(server_id, status);
```

---

### `mcp_server_access`

Per-agent, per-tool access grants for MCP servers.

```sql
CREATE TABLE mcp_server_access (
    access_id     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     UUID NOT NULL REFERENCES tenants(tenant_id),
    agent_id      UUID NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
    server_id     UUID NOT NULL REFERENCES mcp_servers(server_id) ON DELETE CASCADE,
    allowed_tools JSONB NOT NULL DEFAULT '[]',  -- ["tool_name_1", "tool_name_2"]
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Unique: one grant record per (agent, server) pair
CREATE UNIQUE INDEX mcp_access_agent_server_idx ON mcp_server_access(agent_id, server_id);
```

---

### `operators`

Dashboard user accounts with RBAC roles.

```sql
CREATE TABLE operators (
    operator_id   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     UUID NOT NULL REFERENCES tenants(tenant_id),
    email         TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,       -- bcrypt hash
    full_name     TEXT,
    role          TEXT NOT NULL DEFAULT 'viewer',  -- viewer | operator | admin | superadmin
    is_active     BOOLEAN NOT NULL DEFAULT true,
    created_by    TEXT,                -- Email of operator who created this account
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX operators_tenant_idx ON operators(tenant_id, is_active);
```

**RBAC Roles:**
| Role | Capabilities |
|---|---|
| `viewer` | Read-only: view agents, audit, alerts |
| `operator` | All viewer + act on agents (kill, suspend, rotate) + manage HITL |
| `admin` | All operator + manage operators, policies, vault |
| `superadmin` | All admin + manage tenants, delete data |

---

## New Tables (Migrations 029–036)

### `api_keys`

API keys for programmatic access. Values are Argon2 PHC-hashed on creation (value never stored in plaintext). Soft-deleted via `deleted_at`.

```sql
CREATE TABLE api_keys (
    key_id      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL REFERENCES tenants(tenant_id),
    name        TEXT NOT NULL,
    key_hash    TEXT NOT NULL,       -- Argon2 PHC hash
    created_by  TEXT NOT NULL,       -- Operator email
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ,
    deleted_at  TIMESTAMPTZ          -- NULL = active; set = soft-deleted
);

CREATE INDEX api_keys_tenant_idx ON api_keys(tenant_id) WHERE deleted_at IS NULL;
```

> **Hot path:** Verified keys are cached in an LRU cache (60s TTL) — avoids per-request Argon2 computation.

---

### `devices`

Registered endpoint devices (developer laptops, CI runners, Kubernetes nodes) managed by `agentum-shield shield`.

```sql
CREATE TABLE devices (
    device_id   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL REFERENCES tenants(tenant_id),
    name        TEXT NOT NULL,
    platform    TEXT NOT NULL,       -- linux | macos | windows
    os_version  TEXT,
    hostname    TEXT,
    enrolled_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen   TIMESTAMPTZ,
    status      TEXT NOT NULL DEFAULT 'active'  -- active | deregistered
);

CREATE INDEX devices_tenant_idx ON devices(tenant_id, status);
```

---

### `device_tool_policies`

Per-device Cedar tool policy overrides. Allows restricting which tools an agent may use on a specific device, independent of the global per-agent policy.

```sql
CREATE TABLE device_tool_policies (
    policy_id   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    device_id   UUID NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    tenant_id   UUID NOT NULL REFERENCES tenants(tenant_id),
    allowed_tools JSONB NOT NULL DEFAULT '["*"]',  -- tool name list (supports wildcards)
    cedar_policy  TEXT,                             -- optional Cedar policy override
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX device_policy_device_idx ON device_tool_policies(device_id);
```

---

### `mcp_access_requests`

Tracks agent requests for access to new MCP servers. Operators approve or deny via the dashboard or API.

```sql
CREATE TABLE mcp_access_requests (
    request_id  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL REFERENCES tenants(tenant_id),
    agent_id    UUID NOT NULL REFERENCES agents(agent_id),
    server_id   UUID NOT NULL REFERENCES mcp_servers(server_id),
    requested_tools JSONB NOT NULL DEFAULT '[]',
    reason      TEXT,
    status      TEXT NOT NULL DEFAULT 'pending',  -- pending | approved | denied
    requested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_at  TIMESTAMPTZ,
    decided_by  TEXT
);

CREATE INDEX mcp_access_req_tenant_idx ON mcp_access_requests(tenant_id, status);
CREATE INDEX mcp_access_req_agent_idx  ON mcp_access_requests(agent_id, status);
```

---

### `siem_config`

Per-tenant SIEM export configuration. Credentials are AES-256-GCM encrypted at rest.

```sql
CREATE TABLE siem_config (
    config_id   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL UNIQUE REFERENCES tenants(tenant_id),
    format      TEXT NOT NULL,           -- cef | splunk | json
    endpoint    TEXT NOT NULL,           -- HTTPS URL for delivery
    credentials TEXT,                    -- AES-256-GCM encrypted JSON (token, username, etc.)
    enabled     BOOLEAN NOT NULL DEFAULT true,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
```

---

### `siem_dead_letter_queue`

Failed SIEM deliveries that could not be delivered after all retries. Visible in the dashboard at `/settings/siem`.

```sql
CREATE TABLE siem_dead_letter_queue (
    dlq_id      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL REFERENCES tenants(tenant_id),
    event_id    UUID NOT NULL,           -- Original audit event UUID
    payload     TEXT NOT NULL,           -- Serialized CEF / JSON / HEC payload
    error       TEXT NOT NULL,           -- Last error message
    retry_count INTEGER NOT NULL DEFAULT 0,
    first_failed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_failed_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX siem_dlq_tenant_idx ON siem_dead_letter_queue(tenant_id, last_failed_at DESC);
```

---

### `tenant_idp_config`

Per-tenant custom OIDC identity provider for verified-mode SDK enrollment. Allows enterprise tenants to use their own Okta, Microsoft Entra ID, or Google Workspace as the IdP.

```sql
CREATE TABLE tenant_idp_config (
    config_id     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     UUID NOT NULL UNIQUE REFERENCES tenants(tenant_id),
    issuer        TEXT NOT NULL,           -- OIDC issuer URL
    client_id     TEXT NOT NULL,
    client_secret TEXT NOT NULL,           -- AES-256-GCM encrypted
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
```

---

## Migrations

36 SQL migration files in `migrations/`. Managed by **SQLx** — checksums are stored in `_sqlx_migrations` to prevent modification of existing files.

| Migration | Description |
|---|---|
| `001_agents.sql` | Core agents table |
| `002_sessions.sql` | JWT session tracking |
| `003_audit_events.sql` | Append-only audit log |
| `004_credentials.sql` | Encrypted secrets store |
| `005_shadow_agents.sql` | Detected unregistered agents |
| `006_alerts.sql` | Security alerts |
| `007_approval_requests.sql` | HITL queue |
| `008_revocation_blocklist.sql` | JWT JTI blocklist |
| `009–019` | Composite indexes, covering indexes, partial indexes |
| `020_multi_tenant.sql` | Multi-tenancy: add tenant_id + foreign keys |
| `021_operators.sql` | Operator accounts + bcrypt |
| `022–028` | Performance indexes, check constraints, cascading deletes |
| `029–031` | MCP server access, circuit breaker state, compliance reports |
| `032_launcher_endpoint_fields.sql` | `api_keys` table (Argon2 hashed) |
| `033_devices.sql` | `devices` + `device_tool_policies` tables |
| `034_mcp_access_requests.sql` | `mcp_access_requests` table |
| `035_siem_integration.sql` | `siem_config` + `siem_dead_letter_queue` tables |
| `036_tenant_idp_config.sql` | `tenant_idp_config` table |

---

## ClickHouse (Optional — Audit Analytics)

When `AGENTUM__CLICKHOUSE_URL` is set, audit events are written to ClickHouse in parallel with PostgreSQL for high-volume analytics queries.

```sql
-- ClickHouse schema
CREATE TABLE audit_events (
    event_id    UUID,
    tenant_id   UUID,
    agent_id    Nullable(UUID),
    session_id  Nullable(UUID),
    event_type  LowCardinality(String),   -- Compressed (high repetition)
    ts          DateTime64(3, 'UTC'),
    actor       Nullable(String),
    tool        LowCardinality(String),   -- Compressed
    resource    String,
    outcome     LowCardinality(String),   -- Compressed: allow | deny | error
    risk_score  UInt8,
    detail      String   -- JSON string
)
ENGINE = MergeTree()
PARTITION BY toYYYYMM(ts)          -- Monthly partitions
ORDER BY (tenant_id, ts)           -- Optimal for time-range queries per tenant
TTL ts + INTERVAL 365 DAY          -- Auto-purge after 1 year
SETTINGS index_granularity = 8192;
```

**Why ClickHouse for audit?**
- Columnar storage: scanning 1M audit events for a specific agent is 10-100× faster than PostgreSQL
- `LowCardinality` compression on `event_type`, `outcome`, `tool` reduces storage by ~5×
- Partition-level TTL auto-purges old data without manual cleanup
- ClickHouse can handle 100K+ audit inserts/second vs PostgreSQL's ~10K

---

## Redis (Optional — L2 Cache)

Redis stores:

| Key Pattern | TTL | Description |
|---|---|---|
| `jwt:cache:{jti}` | JWT expiry | Cached JWT verification result |
| `agent:cache:{id}` | 60s | Agent metadata (status, public key) |
| `revoke:pubsub` | N/A | Pub/sub channel for kill switch propagation |
| `route:cache:{hash}` | 5s | Cached route handler responses |

---

## ScyllaDB (Optional — Hot-Path Stores)

ScyllaDB stores data with extremely low read latency for the gateway hot path:

| Table | TTL | Description |
|---|---|---|
| `sessions` | 24h | Active session lookups by JTI |
| `credential_leases` | Lease expiry | Active lease lookups by lease_id |
| `agent_cache` | 60s | Agent status/key cache for gateway |

ScyllaDB uses CQL (Cassandra Query Language). The `agentum-scylla` crate manages the connection pool and schema initialization.
