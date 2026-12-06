# Audit Log API

The audit log is an **append-only, immutable** record of every authorization decision Agentum makes. It cannot be modified or deleted through the API (only pruned by authorized operators for compliance with data retention policies).

---

## Audit Event Structure

```typescript
interface AuditEvent {
  event_id:     string;          // UUID
  tenant_id:    string;          // UUID
  agent_id:     string | null;   // UUID of the agent (if applicable)
  session_id:   string | null;   // UUID of the session (if applicable)
  event_type:   string;          // See event types below
  ts:           string;          // ISO 8601 timestamp
  actor:        string | null;   // Agent UUID or operator email
  tool:         string | null;   // Action/tool name
  resource:     string | null;   // Target resource
  outcome:      "allow" | "deny" | "error" | null;
  risk_score:   number;          // 0-100 risk assessment
  data_classes: string[];        // PII/PHI types detected (if any)
  detail:       object;          // Full context (headers, body hash, policy hash, etc.)
}
```

---

## Event Types

| Event Type | Description | Triggered By |
|---|---|---|
| `auth.allow` | Request authorized by Cedar policy | Gateway / PDP |
| `auth.deny` | Request denied by Cedar policy | Gateway / PDP |
| `auth.error` | Authentication failed (bad JWT, expired token) | Gateway |
| `auth.hitl_gate` | Request held pending human approval | Gateway |
| `agent.registered` | New agent created | API |
| `agent.updated` | Agent metadata changed | API |
| `agent.kill` | Kill switch engaged | API |
| `agent.suspended` | Agent suspended | API |
| `agent.activated` | Agent re-activated | API |
| `agent.quarantined` | Agent quarantined | API |
| `agent.rotated` | Credentials rotated | API |
| `policy.updated` | Cedar policy changed | API |
| `policy.reloaded` | Policy hot-reload triggered | API |
| `hitl.requested` | Human approval requested | Gateway |
| `hitl.approved` | Human approved request | API |
| `hitl.denied` | Human denied request | API |
| `hitl.expired` | Approval timed out (auto-deny) | Background |
| `vault.stored` | Credential encrypted and stored | API |
| `vault.lease_issued` | Ephemeral lease granted | API |
| `vault.lease_revoked` | Lease revoked | API |
| `shadow.detected` | Unknown agent fingerprinted | Gateway |
| `shadow.promoted` | Shadow agent promoted to registry | API |
| `session.started` | JWT session created | Gateway |
| `session.ended` | Session terminated | API |
| `session.revoked` | Session revoked (kill switch or manual) | API/Background |

---

## Endpoints

### `GET /audit` — Query Audit Log

**Required role:** `viewer`

**Query parameters:**

| Parameter | Type | Description |
|---|---|---|
| `agent_id` | UUID | Filter by agent |
| `session_id` | UUID | Filter by session |
| `event_type` | string | Filter by event type (exact or prefix: `auth.*`) |
| `outcome` | string | `allow`, `deny`, `error` |
| `from` | ISO 8601 | Start of time range |
| `to` | ISO 8601 | End of time range |
| `min_risk_score` | integer | Minimum risk score (0-100) |
| `resource` | string | Filter by target resource (partial match) |
| `page` | integer | Page (default: 1) |
| `per_page` | integer | Items per page (default: 20, max: 100) |

```bash
# All denials in the last 24 hours
GET /api/v1/audit?outcome=deny&from=2025-01-14T00:00:00Z&to=2025-01-15T00:00:00Z

# High-risk events (score ≥ 80) for a specific agent
GET /api/v1/audit?agent_id=550e8400...&min_risk_score=80

# All auth events for a specific resource
GET /api/v1/audit?event_type=auth.*&resource=api.openai.com
```

**Response — 200 OK:**
```json
{
  "items": [
    {
      "event_id": "evt-uuid",
      "event_type": "auth.deny",
      "ts": "2025-01-15T10:05:00Z",
      "agent_id": "550e8400-...",
      "session_id": "sess-uuid",
      "actor": "550e8400-...",
      "tool": "http.delete",
      "resource": "production-db.internal",
      "outcome": "deny",
      "risk_score": 85,
      "data_classes": [],
      "detail": {
        "reason": "No matching permit policy",
        "policy_hash": "a1b2c3...",
        "rule_id": null
      }
    }
  ],
  "total": 142,
  "page": 1,
  "per_page": 20
}
```

---

### `GET /audit/{agent_id}` — Agent Audit History

Shorthand for `GET /audit?agent_id={agent_id}`. Returns the full audit trail for a specific agent.

**Required role:** `viewer`

---

### `POST /audit/prune` — Prune Old Events

Delete audit events older than a specified number of days. Use for compliance with data retention policies (e.g., GDPR right to erasure).

**Required role:** `superadmin`

**Request:**
```json
{
  "older_than_days": 365,
  "confirm": true
}
```

> The `confirm: true` field is required as a safety check to prevent accidental data deletion.

**Response:**
```json
{
  "deleted_count": 15420,
  "oldest_remaining": "2024-01-16T00:00:00Z"
}
```

> **Note:** This deletes from PostgreSQL. ClickHouse has automatic TTL-based purge (default: 365 days) and does not use this endpoint.

---

## Audit in the Dashboard

The **Audit** page in the dashboard provides:
- Full-text search across all fields
- Time range picker
- Filter by event type, outcome, agent, risk score
- CSV export for compliance reporting
- Click any event to see full `detail` JSON

---

## Risk Scoring

Each event gets a `risk_score` from 0 to 100:

| Score Range | Risk Level | Example |
|---|---|---|
| 0–20 | Low | Routine GET requests |
| 21–40 | Medium | POST/PUT requests |
| 41–60 | Elevated | Cross-resource access |
| 61–80 | High | DELETE requests, PII detected |
| 81–100 | Critical | Kill switch, policy bypass attempt |

Risk scores drive alert generation — events above the configured threshold create entries in the `alerts` table.

---

## PII/PHI Detection in Audit

When the gateway scans response bodies and detects PII/PHI, the `data_classes` field records what was found:

| Data Class | Pattern |
|---|---|
| `SSN` | Social Security Number (US) |
| `CREDIT_CARD` | 13-16 digit Luhn-valid number |
| `EMAIL` | RFC 5322 email address |
| `PHONE_US` | US phone number |
| `API_KEY` | Common API key patterns (sk-, pk_, etc.) |
| `AWS_KEY` | AWS access key format |
| `IP_ADDRESS` | IPv4/IPv6 addresses |

Example event with PII:
```json
{
  "event_type": "auth.allow",
  "outcome": "allow",
  "data_classes": ["EMAIL", "CREDIT_CARD"],
  "risk_score": 72,
  "detail": {
    "pii_redacted": true,
    "redacted_count": 3
  }
}
```

---

## Compliance Exports

For SOC 2, PCI-DSS, and HIPAA compliance reports, see the [Compliance API](compliance.md).
