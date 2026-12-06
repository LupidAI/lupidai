# API Overview

The Agentum REST API runs on port **7071**. All endpoints are under `/api/v1/`. An interactive Swagger UI is available at `http://localhost:7071/swagger-ui`.

---

## Base URL

```
http://localhost:7071/api/v1
```

In production, replace with your domain:
```
https://api.agentum.yourdomain.com/api/v1
```

---

## Authentication

### Operator API Authentication (Dashboard → API)

All API requests from the dashboard (and any direct operator API calls) use a **HMAC-SHA256 signed header**. This header proves the caller knows the shared `AGENTUM_OPERATOR_SECRET` without exposing it.

```
X-Agentum-Operator: {email}|{role}|{tenant_id}|{window}.{hmac_hex}
```

**Fields:**
| Field | Description |
|---|---|
| `email` | Operator's email address |
| `role` | RBAC role: `viewer`, `operator`, `admin`, `superadmin` |
| `tenant_id` | Operator's tenant UUID |
| `window` | 5-minute time window: `floor(unix_timestamp / 300)` |
| `hmac_hex` | HMAC-SHA256(payload, secret) as 64 hex chars |

**Computing the header (Python):**
```python
import hmac, hashlib, time

secret = bytes.fromhex("your_64_hex_secret")
window = int(time.time()) // 300
payload = f"admin@example.com|admin|00000000-0000-0000-0000-000000000001|{window}"
sig = hmac.new(secret, payload.encode(), hashlib.sha256).hexdigest()
header_value = f"{payload}.{sig}"
```

**Computing the header (TypeScript):**
```typescript
import { createHmac } from 'crypto';

const secret = Buffer.from(process.env.AGENTUM_OPERATOR_SECRET!, 'hex');
const window = Math.floor(Date.now() / 1000 / 300);
const payload = `admin@example.com|admin|00000000-0000-0000-0000-000000000001|${window}`;
const sig = createHmac('sha256', secret).update(payload).digest('hex');
const headerValue = `${payload}.${sig}`;
```

**Replay protection:** The server accepts headers where the window is `current ± 1` (10-minute total window). This tolerates clock skew without allowing indefinite replay attacks.

> The Next.js frontend computes this header automatically in `frontend/lib/proxy.ts` for every API call. You only need to compute it manually for direct API access.

### Login (Email + Password)

Operators can also authenticate with email/password via the login endpoint:

```bash
curl -X POST http://localhost:7071/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email": "admin@example.com", "password": "your_password"}'
```

Response:
```json
{
  "token": "eyJhbGci...",
  "expires_at": "2025-01-16T10:00:00Z"
}
```

Use the returned JWT as `Authorization: Bearer <token>` on subsequent requests (alternative to HMAC header).

---

## Request Format

All request bodies use **JSON** with `Content-Type: application/json`.

```bash
curl -X POST http://localhost:7071/api/v1/agents \
  -H "X-Agentum-Operator: <signed-header>" \
  -H "Content-Type: application/json" \
  -d '{"name": "my-agent", "owner_email": "dev@example.com"}'
```

---

## Response Format

### Success

HTTP `200 OK` (or `201 Created` for new resources):

```json
{
  "agent_id": "550e8400-e29b-41d4-a716-446655440000",
  "name": "my-agent",
  "status": "active",
  "created_at": "2025-01-15T10:00:00Z"
}
```

### Paginated Lists

```json
{
  "items": [...],
  "total": 42,
  "page": 1,
  "per_page": 20
}
```

### Error

HTTP `4xx` or `5xx`:

```json
{
  "error": "agent not found",
  "code": "AGENT_NOT_FOUND",
  "request_id": "req_01abc..."
}
```

**Common error codes:**

| HTTP Status | Code | Description |
|---|---|---|
| 400 | `INVALID_REQUEST` | Malformed JSON or validation error |
| 401 | `UNAUTHORIZED` | Missing or invalid HMAC header |
| 403 | `FORBIDDEN` | RBAC role insufficient |
| 404 | `NOT_FOUND` | Resource doesn't exist |
| 409 | `CONFLICT` | Duplicate resource (e.g. agent name taken) |
| 422 | `UNPROCESSABLE` | Request semantically invalid |
| 429 | `RATE_LIMITED` | Exceeded rate limit (default: 600 req/min) |
| 500 | `INTERNAL_ERROR` | Server error |
| 502 | `UPSTREAM_ERROR` | Upstream service unavailable |

---

## Pagination

List endpoints support:

| Parameter | Type | Default | Description |
|---|---|---|---|
| `page` | integer | 1 | Page number (1-indexed) |
| `per_page` | integer | 20 | Items per page (max: 100) |

```bash
# Page 2, 50 items per page
GET /api/v1/agents?page=2&per_page=50
```

---

## Filtering

Most list endpoints support filtering via query parameters:

```bash
# Filter agents by status
GET /api/v1/agents?status=active

# Filter audit events by agent and time range
GET /api/v1/audit?agent_id=550e8400...&from=2025-01-01T00:00:00Z&to=2025-01-31T23:59:59Z

# Full-text search
GET /api/v1/agents?search=my-agent
```

---

## RBAC Enforcement

Each endpoint enforces minimum RBAC role:

| Role | Access Level |
|---|---|
| `viewer` | Read-only (GET endpoints) |
| `operator` | Read + agent actions (kill, suspend, rotate, HITL decisions) |
| `admin` | All operator + user management, policy management, vault |
| `superadmin` | All admin + tenant management |

If your role is insufficient, the API returns HTTP 403:
```json
{"error": "insufficient role: requires operator, got viewer"}
```

---

## Rate Limiting

Default: **600 requests per minute per IP**. Configure with `AGENTUM_RATE_LIMIT_RPM`.

When exceeded:
```
HTTP 429 Too Many Requests
Retry-After: 30
```

---

## Prometheus Metrics

```bash
GET http://localhost:7071/metrics
```

Returns Prometheus text format with:
- `agentum_http_requests_total{method, path, status}` — request counters
- `agentum_http_duration_seconds{method, path, quantile}` — latency histograms
- `agentum_agents_total{status}` — agent count by status
- `agentum_audit_events_total{outcome}` — authorization decision counts

---

## Health Check

```bash
GET http://localhost:7071/api/v1/health
```

```json
{
  "status": "ok",
  "version": "0.1.0",
  "uptime_secs": 3600,
  "database": "ok",
  "redis": "ok",
  "clickhouse": "ok"
}
```

---

## Swagger UI

Interactive documentation with try-it-out for all 58 endpoints:

```
http://localhost:7071/swagger-ui
```

All request/response schemas are documented. You can paste your HMAC header directly in the Authorize section.

---

## API Versioning

All endpoints are under `/api/v1/`. Future breaking changes will use `/api/v2/` with a deprecation period for v1.

Non-breaking additive changes (new optional fields, new endpoints) are deployed without version bumps.
