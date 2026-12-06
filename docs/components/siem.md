# SIEM Integration

Agentum ships audit events to your Security Information and Event Management (SIEM) system in near-real-time. The integration is implemented in the `agentum-lifecycle` crate and supports three output formats: CEF, Splunk HEC, and JSON.

---

## Architecture

```
Gateway / API (audit events)
    │
    ▼
agentum-lifecycle::SiemExporter
    │
    ├─ SiemConfig (pulled from DB / ArcSwap hot-reload)
    │
    ├─ CefFormatter  ──→  HTTPS POST to ArcSight / Splunk / QRadar
    │
    ├─ SplunkFormatter ──→  HTTPS POST to Splunk HEC endpoint
    │
    └─ JsonFormatter  ──→  HTTPS POST to Elastic / Datadog / custom

    │  On failure (network error, 4xx, 5xx)
    ▼
Exponential backoff (1s, 4s, 16s)
    │
    │  On persistent failure
    ▼
siem_dead_letter_queue (PostgreSQL)
    │
    └─→ Dashboard /settings/siem → Dead Letter Queue tab
```

---

## Configuration

### Via Dashboard

1. Open the dashboard at `http://localhost:3000`
2. Navigate to **Settings → SIEM**
3. Choose format, enter endpoint URL and credentials
4. Click **Test** to send a test event
5. Click **Save**

### Via API

```bash
curl -X PUT http://localhost:7071/api/v1/siem/config \
  -H "X-Agentum-Operator: <hmac-header>" \
  -H "Content-Type: application/json" \
  -d '{
    "format": "splunk",
    "endpoint": "https://splunk.corp.com:8088/services/collector",
    "credentials": {
      "token": "Splunk abc123..."
    },
    "enabled": true
  }'
```

### Via Environment Variable (for Docker/Kubernetes)

```bash
AGENTUM_SIEM_FORMAT=cef
AGENTUM_SIEM_ENDPOINT=https://siem.corp.com:9000/cef
AGENTUM_SIEM_TOKEN=...
```

---

## Output Formats

### CEF (Common Event Format)

Compatible with ArcSight, IBM QRadar, Splunk (via syslog/CEF), LogRhythm, and any RFC-5424-based SIEM.

**CEF header format:**
```
CEF:0|<Vendor>|<Product>|<Version>|<DeviceEventClassId>|<Name>|<Severity>|<Extension>
```

**Example — authorization denial:**
```
CEF:0|Agentum|AgentumIAM|1.0|auth.deny|Authorization Denied|7|
  cs1=550e8400-e29b-41d4-a716-446655440000 cs1Label=AgentId
  cs2=expense-processor cs2Label=AgentName
  cs3=tool:stripe.charges.create cs3Label=Action
  cs4=api.stripe.com cs4Label=Resource
  cs5=deny cs5Label=Outcome
  cs6=p1 cs6Label=PolicyRuleId
  cn1=75 cn1Label=RiskScore
  dhost=api.stripe.com
  shost=expense-processor
  rt=1704067200000
  msg=Cedar policy denied tool call
```

**Example — HITL approval:**
```
CEF:0|Agentum|AgentumIAM|1.0|hitl.decided|HITL Decision|5|
  cs1=... cs1Label=AgentId
  cs3=http:delete cs3Label=Action
  cs4=production-database cs4Label=Resource
  cs5=approved cs5Label=Outcome
  cs7=ops@company.com cs7Label=DecidedBy
  rt=1704067260000
  msg=Human operator approved high-risk action
```

**CEF Severity Mapping:**

| Agentum Risk Score | CEF Severity | Label |
|-------------------|-------------|-------|
| 0–20 | 1 | Low |
| 21–40 | 3 | Medium-Low |
| 41–60 | 5 | Medium |
| 61–80 | 7 | High |
| 81–100 | 10 | Very High |

---

### Splunk HEC (HTTP Event Collector)

Sends events directly to Splunk's HTTP Event Collector endpoint. Recommended for Splunk Enterprise and Splunk Cloud.

**Request format:**
```
POST https://splunk.corp.com:8088/services/collector
Authorization: Splunk <token>
Content-Type: application/json

{
  "time": 1704067200.123,
  "host": "agentum-gateway",
  "source": "agentum:iam",
  "sourcetype": "agentum:audit",
  "index": "security",
  "event": {
    "event_id": "550e8400-e29b-41d4-a716-446655440000",
    "tenant_id": "00000000-0000-0000-0000-000000000001",
    "event_type": "auth.deny",
    "ts": "2025-01-01T00:00:00.123Z",
    "agent_id": "550e8400-...",
    "agent_name": "expense-processor",
    "session_id": "...",
    "actor": "expense-processor",
    "action": "tool:stripe.charges.create",
    "resource": "api.stripe.com",
    "outcome": "deny",
    "rule_id": "p1",
    "risk_score": 75,
    "detail": {}
  }
}
```

**Batching:** Events are batched (up to 100 events or 5 seconds, whichever comes first) and sent as newline-delimited JSON to reduce HTTP overhead.

---

### JSON (Generic HTTP)

Generic JSON over HTTPS. Compatible with Elastic SIEM, Datadog SIEM, Microsoft Sentinel (via Azure Event Hub), Sumo Logic, and any custom HTTP endpoint.

```json
{
  "event_id": "550e8400-...",
  "tenant_id": "00000000-...",
  "event_type": "LlmToolCallBlocked",
  "ts": "2025-01-01T00:00:00.123Z",
  "agent_id": "550e8400-...",
  "session_id": "...",
  "actor": "expense-processor",
  "tool": "stripe.charges.create",
  "resource": "api.stripe.com",
  "outcome": "block",
  "rule_id": "gate1_declared_tools",
  "risk_score": 85,
  "detail": {
    "provider": "anthropic",
    "mode": "enforce",
    "reason": "tool_not_in_declared_tools"
  }
}
```

**Authentication options:**
- Bearer token: `Authorization: Bearer <token>`
- Basic auth: `Authorization: Basic <base64(user:pass)>`
- Custom header: any header name + value

---

### Elastic ECS (native)

Backend ID: `elastic_ecs`. Emits Elastic Common Schema dotted-field events directly. No mapping pipeline required on the Elastic side.

```json
{
  "@timestamp": "2026-05-19T12:34:56Z",
  "event.kind": "alert",
  "event.action": "LlmToolCallBlocked",
  "event.category": ["iam", "configuration"],
  "event.outcome": "failure",
  "event.severity": 70,
  "event.risk_score": 0.75,
  "agent.id": "550e8400-e29b-41d4-a716-446655440000",
  "organization.id": "00000000-0000-0000-0000-000000000001",
  "agentum.signature_id": "policy_deny",
  "agentum.payload": { "...": "trigger-specific fields" }
}
```

**Trigger → ECS mapping:**

| Agentum trigger | `event.category` | `event.outcome` | `event.severity` |
|---|---|---|---|
| `policy_deny` | `["iam", "configuration"]` | `failure` | 70 |
| `risk_threshold` | `["threat"]` | `failure` | scaled `risk_score × 100` |
| `lifecycle` | `["iam"]` | `success` | 30 |
| `compliance_critical` | `["iam", "configuration"]` | `failure` | 90 |

Configure with `backend = "elastic_ecs"` (and optionally `json_shape = "ecs"` for a generic-JSON endpoint that wants ECS shape without committing to the Elastic-only backend).

---

### Microsoft Sentinel — Direct (DCR / Logs Ingestion API)

Backend ID: `sentinel_dcr`. Posts directly to a Data Collection Rule via the Logs Ingestion API. AAD `client_credentials` exchange is cached on the engine (≤55 min) and re-issued automatically; a 401 from the data POST invalidates the cache and retries once.

**Required configuration columns:**

| Column | Source |
|---|---|
| `sentinel_dce_host` | DCE hostname, e.g. `mydce-abcd.eastus-1.ingest.monitor.azure.com` |
| `sentinel_dcr_immutable_id` | DCR immutable ID, e.g. `dcr-1234abcd...` |
| `sentinel_stream_name` | Custom stream name, e.g. `Custom-AgentumAudit_CL` |
| `sentinel_aad_tenant_id` | Entra ID tenant ID |
| `sentinel_aad_client_id` | App-registration client ID |
| `sentinel_aad_client_secret` | App-registration secret (AES-GCM-encrypted with AAD `siem:{tenant_id}:sentinel_aad_client_secret`) |

**Wire format:**

```
POST https://{dce_host}/dataCollectionRules/{dcr_id}/streams/{stream}?api-version=2023-01-01
Authorization: Bearer <AAD token, scope https://monitor.azure.com/.default>
Content-Type: application/json

[
  {
    "TimeGenerated": "2026-05-19T12:34:56Z",
    "TenantId":      "00000000-...",
    "AgentId":       "550e8400-...",
    "SessionId":     "...",
    "Severity":      "high",
    "EventType":     "policy_deny",
    "SignatureId":   "policy_deny",
    "Name":          "Policy denied tool call",
    "Payload":       "<stringified JSON>"
  }
]
```

`endpoint_url` is ignored for this backend (the URL is built from DCE host + DCR id + stream).

---

## Dead-Letter Queue

When SIEM delivery fails after all retries, the event is written to the `siem_dead_letter_queue` table:

```
Dashboard: /settings/siem → Dead Letter Queue tab

┌──────────────────┬─────────────────┬────────┬──────────────────────────┐
│ Event ID         │ Last Failed     │ Retry# │ Error                    │
├──────────────────┼─────────────────┼────────┼──────────────────────────┤
│ 550e8400-...     │ 2025-01-01 ...  │ 3      │ Connection refused        │
│ 660e8400-...     │ 2025-01-01 ...  │ 3      │ 401 Unauthorized         │
└──────────────────┴─────────────────┴────────┴──────────────────────────┘
                                              [Retry All]  [Discard All]
```

**Retry behavior:**
- Attempt 1: immediate
- Attempt 2: 1s delay
- Attempt 3: 4s delay
- Persistent failure: → dead-letter queue

**DLQ API:**
```bash
# List failed deliveries
GET /api/v1/siem/dlq

# Retry one delivery immediately
POST /api/v1/siem/dlq/:id/retry

# Discard (acknowledge as undeliverable)
DELETE /api/v1/siem/dlq/:id
```

---

## Behavioral Anomaly Detection

The `agentum-lifecycle` crate also runs behavioral anomaly detection per agent. This is separate from SIEM export but produces audit events that SIEM receives.

### How It Works

```
Per-agent behavioral baseline (rolling 30-day window)
    │
    ├─ HourlyCount[24] — request count per hour of day
    └─ ToolUsage{name: count} — per-tool call counts

Every 24h: update baseline
Every request: compare against baseline

Anomalies → agentum-audit::FlightRecorder → PostgreSQL + ClickHouse + SIEM
```

### Alert Types

| Alert Type | Trigger Condition | Risk Score |
|-----------|------------------|-----------|
| `TimeAnomalyAlert` | Agent active in an hour with zero historical activity | 70 |
| `NewToolAlert` | Agent uses a tool never seen in its 30-day history | 60 |
| `ToolVolumeAnomaly` | Tool call rate > 3σ above historical mean | 80 |

### Example SIEM Event for Anomaly

```json
{
  "event_type": "behavioral_anomaly",
  "agent_id": "...",
  "detail": {
    "anomaly_type": "TimeAnomalyAlert",
    "hour_of_day": 3,
    "historical_mean_at_hour": 0.0,
    "current_count": 47,
    "message": "Agent active at 03:00 — zero historical activity at this hour"
  },
  "risk_score": 70,
  "outcome": "alert"
}
```

---

## Event Types Reference

All Agentum audit events are exported to SIEM:

| Event Type | Category | Description |
|-----------|---------|-------------|
| `auth.allow` | AuthZ | Request authorized by Cedar policy |
| `auth.deny` | AuthZ | Request denied by Cedar policy |
| `auth.error` | AuthZ | Authentication failed (bad JWT / API key) |
| `agent.registered` | Identity | New agent created |
| `agent.kill` | Identity | Kill switch engaged |
| `agent.suspended` | Lifecycle | Agent suspended |
| `agent.rotated` | Lifecycle | Credentials rotated |
| `policy.updated` | Policy | Cedar policy changed |
| `hitl.requested` | HITL | Human approval requested |
| `hitl.decided` | HITL | Approval decision made |
| `vault.lease_issued` | Vault | Credential lease created |
| `vault.lease_revoked` | Vault | Credential lease revoked |
| `LlmToolCallAllowed` | LLM | Tool call forwarded to agent |
| `LlmToolCallBlocked` | LLM | Tool call stripped from response |
| `LlmRequestScanned` | LLM | Request PII scan completed |
| `prompt_injection_detected` | Security | Prompt injection attempt detected |
| `behavioral_anomaly` | Security | Behavioral baseline deviation |
| `shadow_agent_detected` | Security | Unregistered agent fingerprinted |

---

## Integration Examples

### Splunk (via Splunk Add-on for Agentum)

```
index=security sourcetype="agentum:audit"
| stats count by event_type, outcome
| sort -count
```

### Elastic SIEM (ECS-compatible JSON)

Use the JSON format with an Elastic endpoint. Map fields:
- `agent_id` → `user.id`
- `event_type` → `event.action`
- `outcome` → `event.outcome`
- `risk_score` → `event.risk_score`

### Microsoft Sentinel

Two paths, in order of preference:

1. **Direct ingestion** via the `sentinel_dcr` backend (Logs Ingestion API + Data Collection Rule). See the "Microsoft Sentinel — Direct (DCR / Logs Ingestion API)" section above.
2. **Event Hub indirection** using the generic `structured_json` backend pointed at an Event Hub endpoint, then the built-in Sentinel connector. Use this only when the DCR path is unavailable for compliance reasons.

### Wazuh (`wazuh`)

Backend ID: `wazuh`. Emits a flat JSON object with a stable `agentum.*` namespace shaped for Wazuh's built-in JSON decoder. Wazuh's rule engine assigns its own `rule.id` / `rule.level` via the operator-supplied `local_rules.xml` — the source MUST NOT emit `rule.*` keys.

Wazuh does **not** have a native HTTP listener (`wazuh-integratord` is outbound-only). Inbound paths into Wazuh are syslog, `<localfile>` JSON, or direct writes to the Wazuh indexer (which bypass the rule engine). The `wazuh` backend POSTs over HTTP to a small customer-side **file-bridge** that appends each request body as one NDJSON line to a file Wazuh's `<localfile>` tails.

The existing `syslog_rfc5424` backend also reaches Wazuh and needs no bridge — pick `syslog_rfc5424` for low-volume / small-payload deployments, and `wazuh` when you need TLS, payloads > 8 KB, or the shared retry / DLQ / HMAC-signing machinery.

See [`docs/integrations/wazuh.md`](../integrations/wazuh.md) for the bridge recipe, `ossec.conf` snippet, and copy-pasteable `local_rules.xml`.

---

## Files

| File | Purpose |
|------|---------|
| `crates/agentum-lifecycle/src/siem/mod.rs` | SiemExporter — main export loop, config hot-reload |
| `crates/agentum-lifecycle/src/siem/cef.rs` | CEF formatter (ArcSight standard) |
| `crates/agentum-lifecycle/src/siem/splunk.rs` | Splunk HEC formatter + batching |
| `crates/agentum-lifecycle/src/siem/json.rs` | Generic JSON formatter (v1 + ECS shape) |
| `crates/agentum-lifecycle/src/siem/sentinel_dcr.rs` | Sentinel DCR formatter + AAD token cache |
| `crates/agentum-lifecycle/src/siem/wazuh.rs` | Wazuh-native flat JSON formatter (`agentum.*` namespace) |
| `crates/agentum-lifecycle/src/siem/delivery.rs` | HTTP delivery + exponential backoff + per-tenant metrics |
| `crates/agentum-lifecycle/src/siem/config.rs` | SiemConfig struct + DB load |
| `crates/agentum-lifecycle/src/behavioral.rs` | BehavioralMetrics + anomaly detection |
