# Multi-Tenancy

Agentum supports multi-tenant deployments where multiple organizations share a single Agentum instance with complete data isolation between tenants.

---

## Isolation Strategy

Agentum uses **shared database with row-level isolation** (not schema-per-tenant or database-per-tenant).

Every table (except `revocation_blocklist`) has a `tenant_id UUID` column with a foreign key to the `tenants` table. All SQL queries add a `WHERE tenant_id = $N` clause automatically at the application layer.

```sql
-- Every query is scoped to the requesting operator's tenant
SELECT * FROM agents
WHERE tenant_id = $1     -- injected from operator JWT context
AND status = 'active'
ORDER BY created_at DESC;
```

### Why Row-Level Isolation?

| Approach | Pros | Cons |
|---|---|---|
| Schema-per-tenant | Complete SQL isolation | Schema management complexity, migration headaches |
| Database-per-tenant | Maximum isolation | Expensive, complex connection pooling |
| **Row-level (Agentum)** | Simple, fast, single migration | Relies on correct app-level WHERE clauses |

Agentum uses PostgreSQL's native **Row Level Security (RLS)** as a defense-in-depth layer, with the primary gate being app-level `tenant_id` filtering.

---

## Tenant Lifecycle

### System Tenant

The UUID `00000000-0000-0000-0000-000000000001` is the **system tenant** — it's the default for all pre-existing rows before multi-tenancy was added (migration 020). Single-tenant deployments use only the system tenant.

### Creating a Tenant

```bash
# Via API (requires superadmin role)
curl -X POST http://localhost:7071/api/v1/tenants \
  -H "X-Agentum-Operator: <superadmin-signed-header>" \
  -H "Content-Type: application/json" \
  -d '{"name": "AcmeCorp", "tier": "pro"}'

# Response:
{
  "tenant_id": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
  "name": "AcmeCorp",
  "tier": "pro",
  "created_at": "2025-01-15T10:00:00Z"
}
```

### Tenant Tiers

| Tier | Description | Typical Limits |
|---|---|---|
| `free` | Individual developers | 5 agents, 1 operator, 7-day audit retention |
| `starter` | Small teams | 20 agents, 5 operators, 30-day audit retention |
| `pro` | Growing organizations | 100 agents, 20 operators, 90-day audit retention |
| `enterprise` | Large orgs | Unlimited agents/operators, 365-day audit + ClickHouse |

---

## RBAC Within a Tenant

Each tenant has independent operator accounts with role-based access:

```
superadmin  ←  manages tenants, can do anything
    │
    ▼
  admin     ←  manages operators within tenant, full agent/policy/vault access
    │
    ▼
operator    ←  acts on agents (kill, suspend, rotate), manages HITL
    │
    ▼
  viewer    ←  read-only: view agents, audit, alerts, compliance
```

### Creating an Operator

```bash
# Only admins and superadmins can create operators
curl -X POST http://localhost:7071/api/v1/operators \
  -H "X-Agentum-Operator: <admin-signed-header>" \
  -H "Content-Type: application/json" \
  -d '{
    "email": "alice@acmecorp.com",
    "password": "secure-password-123",
    "full_name": "Alice Smith",
    "role": "operator"
  }'
```

---

## How Tenant Context Flows

### Dashboard → API

The Next.js BFF proxy embeds the operator's `tenant_id` in the HMAC-signed `X-Agentum-Operator` header:

```
Header format:
  X-Agentum-Operator: {email}|{role}|{tenant_id}|{window}.{hmac_hex}

Example:
  alice@acmecorp.com|operator|f47ac10b-58cc-4372-a567-0e02b2c3d479|6752142.a3f1b2...
```

The Rust API middleware extracts and verifies this header, then makes `tenant_id` available to every route handler via `OperatorContext`.

### API → Database

Route handlers access `tenant_id` from the verified `OperatorContext` and inject it into all queries:

```rust
// Example from agents.rs route handler
async fn list_agents(
    State(state): State<AppState>,
    Extension(ctx): Extension<OperatorContext>,  // Contains tenant_id
    Query(params): Query<ListAgentsParams>,
) -> impl IntoResponse {
    let agents = sqlx::query_as!(
        Agent,
        "SELECT * FROM agents WHERE tenant_id = $1 AND status = $2",
        ctx.tenant_id,  // ← Always scoped to requesting tenant
        params.status.unwrap_or("active".to_string()),
    )
    .fetch_all(&state.db)
    .await?;

    Json(agents)
}
```

---

## Tenant Data Isolation Guarantees

1. **Query scoping:** Every database query includes `WHERE tenant_id = $N`
2. **HMAC verification:** The `tenant_id` in the header is cryptographically bound (HMAC-SHA256) — it cannot be forged without the operator secret
3. **Role enforcement:** RBAC checks are applied after tenant verification
4. **Cascade deletes:** Deleting a tenant cascades to all agents, sessions, audit events, credentials, etc.
5. **Revocation blocklist exception:** JTIs are globally unique by design — the `revocation_blocklist` has no `tenant_id` to avoid the chicken-and-egg problem of verifying a revoked token's tenant

---

## Superadmin Operations

A `superadmin` role has cross-tenant visibility:

```bash
# List all tenants
GET /api/v1/tenants

# Get any tenant
GET /api/v1/tenants/{tenant_id}

# Update tier
PUT /api/v1/tenants/{tenant_id}
  {"tier": "enterprise"}

# Delete tenant (cascades all data)
DELETE /api/v1/tenants/{tenant_id}
```

Superadmin endpoints are protected by an additional check: the role must be `superadmin` in the HMAC header, not just `admin`.

---

## Single-Tenant Deployments

For organizations running their own Agentum instance, multi-tenancy is transparent. All data is automatically scoped to the system tenant `00000000-0000-0000-0000-000000000001`. No tenant management UI is shown unless the operator has `superadmin` role.

---

## Index Strategy for Multi-Tenancy

All performance-critical tables have composite indexes with `tenant_id` as the **leading column**:

```sql
-- Agents: filter by status within tenant
CREATE INDEX agents_tenant_status_idx ON agents(tenant_id, status);

-- Audit: time-range queries within tenant
CREATE INDEX audit_tenant_ts_idx ON audit_events(tenant_id, ts DESC);

-- Alerts: find unacknowledged alerts by severity
CREATE INDEX alerts_unacked_idx ON alerts(tenant_id, severity)
    WHERE acked = false;
```

Because PostgreSQL B-tree indexes support prefix scans, `WHERE tenant_id = $1 AND status = $2` uses the composite index optimally — it's a single index range scan, not a full table scan.
