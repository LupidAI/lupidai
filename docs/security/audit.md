# Audit Trail

Agentum's audit trail is an **append-only, immutable** record of every authorization decision. It's designed for compliance, forensics, and operational monitoring.

---

## Design Principles

1. **Zero latency impact:** The audit write path is fully asynchronous — decisions are queued and written in background batches
2. **Dual sink:** Every event goes to both PostgreSQL (required) and ClickHouse (optional)
3. **Immutability:** No UPDATE or DELETE operations on `audit_events` (enforced at application layer; use PostgreSQL RLS for database-level enforcement)
4. **Completeness:** Every gateway decision is logged — including allow, deny, and error outcomes

---

## Flight Recorder Architecture

```
Gateway / API handler
    │
    │  flight_recorder.record(event)  ← ~50ns, non-blocking
    ▼
tokio::sync::mpsc::channel (capacity: 10,000 events)
    │
    │ Background worker (separate Tokio task)
    ▼
Batch accumulator (up to 500 events or 1 second, whichever comes first)
    │
    ├─→ PostgreSQL: INSERT INTO audit_events (batch)
    └─→ ClickHouse: INSERT INTO audit_events (batch)  (if configured)
```

**On buffer full (10,000 events):** New events are dropped (with a warning log). This only happens under extreme sustained load. Size is configurable via `AGENTUM_AUDIT_BUFFER_SIZE`.

**On write failure:**
1. Retry 3 times with exponential backoff
2. On persistent failure: route to dead-letter queue (visible in dashboard `/alerts/dlq`)
3. Keep serving requests (audit failure never blocks authorization)

---

## Event Retention

### PostgreSQL
Default: no automatic purge. Use `POST /audit/prune?older_than_days=365` manually or schedule it via cron.

### ClickHouse
Default: 365-day TTL (`TTL ts + INTERVAL 365 DAY`). Auto-purges old partitions. Change via:
```sql
ALTER TABLE audit_events MODIFY TTL ts + INTERVAL 730 DAY;  -- 2 years
```

---

## Compliance Evidence Mapping

### SOC 2 Type II

| Control | Audit Evidence |
|---|---|
| CC6.1 Logical Access | `auth.*` events show every access decision |
| CC6.3 Access Removal | `agent.kill`, `session.revoked` events |
| CC7.2 System Monitoring | Alert acknowledgement timeline |
| CC7.3 Incident Response | Kill switch timing in `agent.kill` events |
| CC8.1 Change Management | `policy.updated` events with before/after hashes |

### HIPAA Security Rule

| Requirement | Audit Evidence |
|---|---|
| §164.312(a)(1) Access Control | Cedar policy decisions for PHI resources |
| §164.312(b) Audit Controls | Complete `audit_events` table |
| §164.308(a)(6) Security Incidents | `alert.*` events + HITL decisions |
| Minimum Necessary Access | `resource` field in `auth.*` events |

### PCI-DSS v4.0

| Requirement | Audit Evidence |
|---|---|
| Req 7 Access Control | Cedar policy evaluation per request |
| Req 8 Authentication | `session.*` events + JWT verification logs |
| Req 10 Audit Logs | Complete `audit_events` with timestamps |
| Req 10.5 Log Review | Alert acknowledgement records |
| Req 11.5 Change Detection | `policy.updated` with policy hash comparison |

---

## Querying the Audit Trail

### Common Queries

```bash
# All denials in the last hour
GET /api/v1/audit?outcome=deny&from=2025-01-15T09:00:00Z&to=2025-01-15T10:00:00Z

# High-risk events (score ≥ 80)
GET /api/v1/audit?min_risk_score=80&per_page=100

# All events for a specific agent (forensics)
GET /api/v1/audit?agent_id=550e8400-...&per_page=100

# Events involving PII detection
GET /api/v1/audit?min_risk_score=60&event_type=auth.allow

# Policy change history
GET /api/v1/audit?event_type=policy.updated
```

### ClickHouse Analytics Queries

For high-volume analytics, query ClickHouse directly:

```sql
-- Authorization denial rate per agent over last 7 days
SELECT
    agent_id,
    countIf(outcome = 'deny') AS denials,
    countIf(outcome = 'allow') AS allows,
    denials / (denials + allows) AS denial_rate
FROM audit_events
WHERE ts >= now() - INTERVAL 7 DAY
  AND tenant_id = 'your-tenant-uuid'
GROUP BY agent_id
ORDER BY denial_rate DESC
LIMIT 20;

-- Top denied resources
SELECT
    resource,
    count() AS denial_count
FROM audit_events
WHERE outcome = 'deny'
  AND ts >= now() - INTERVAL 24 HOUR
GROUP BY resource
ORDER BY denial_count DESC
LIMIT 10;

-- PII detection events by type
SELECT
    arrayJoin(data_classes) AS class,
    count() AS detections
FROM audit_events
WHERE length(data_classes) > 0
  AND ts >= now() - INTERVAL 30 DAY
GROUP BY class
ORDER BY detections DESC;
```

---

## Tamper Evidence

While Agentum doesn't currently implement cryptographic chaining (like a blockchain), the following properties provide tamper evidence:

1. **Append-only:** No UPDATE or DELETE in `audit_events`
2. **Immutable `event_id`:** UUIDs are generated at event time, not on write
3. **Timestamp integrity:** `ts` is set by the server at event creation, not by the caller
4. **Policy hash in every decision:** Links each decision to the exact policy version that was evaluated
5. **Dual sink:** Cross-reference PostgreSQL vs ClickHouse to detect discrepancies

For higher assurance environments, consider:
- PostgreSQL audit extension (`pgaudit`) to log all `audit_events` writes
- Write-once S3/GCS bucket for ClickHouse export
- Cryptographic hash chaining (planned future feature)

---

## SIEM Export

Agentum ships audit events to your SIEM in near-real-time. Configure via the dashboard at `/settings/siem` or via `PUT /api/v1/siem/config`.

### Supported Formats

| Format | Protocol | Use Case |
|--------|----------|---------|
| **CEF** (Common Event Format) | HTTPS POST | ArcSight, Splunk, IBM QRadar, any CEF-aware SIEM |
| **Splunk HEC** (HTTP Event Collector) | HTTPS POST with token auth | Splunk Enterprise, Splunk Cloud |
| **JSON** | HTTPS POST | Elastic SIEM, Datadog SIEM, Microsoft Sentinel, custom endpoints |

### CEF Event Format

```
CEF:0|Agentum|AgentumIAM|1.0|auth.deny|Authorization Denied|7|
  cs1=agent-uuid cs1Label=AgentId
  cs2=tool:stripe.charges.create cs2Label=Action
  cs3=api.stripe.com cs3Label=Resource
  cs4=deny cs4Label=Outcome
  cs5=p1 cs5Label=PolicyRuleId
  cs6=75 cs6Label=RiskScore
  dhost=api.stripe.com
  shost=agent-expense-processor
  rt=1704067200000
```

### Splunk HEC Example

```json
{
  "time": 1704067200.000,
  "host": "agentum-gateway",
  "sourcetype": "agentum:audit",
  "event": {
    "event_id": "550e8400-...",
    "event_type": "auth.deny",
    "agent_id": "...",
    "action": "tool:stripe.charges.create",
    "resource": "api.stripe.com",
    "outcome": "deny",
    "risk_score": 75
  }
}
```

### Dead-Letter Queue

When SIEM delivery fails (network error, auth failure, rate limit), the event is:
1. Retried 3 times with exponential backoff (1s, 4s, 16s)
2. On persistent failure: written to `siem_dead_letter_queue` in PostgreSQL
3. Visible in dashboard at `/settings/siem` → Dead Letter Queue tab
4. Retry or discard from the dashboard

Failed events do **not** block the audit pipeline or affect authorization performance.

---

## Behavioral Anomaly Detection

The `agentum-lifecycle` crate monitors per-agent behavior and generates alerts on anomalies:

| Alert Type | Trigger |
|-----------|---------|
| `TimeAnomalyAlert` | Agent active outside its normal hourly window (e.g., 3 AM when always 9 AM–5 PM) |
| `NewToolAlert` | Agent uses a tool it has never used before |
| `ToolVolumeAnomaly` | Tool call rate exceeds 3σ above the historical mean for that agent |

**Metrics tracked per agent (rolling 30-day window):**
- `HourlyCount` — request count per hour of day (detects off-hours activity)
- `ToolUsage` — per-tool call counts (detects new or unusual tools)
- Baseline updated every 24 hours

Anomaly alerts appear in `/alerts` with `alert_type = "behavioral_anomaly"` and include the specific metric that triggered the alert.
