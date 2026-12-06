# Splunk integration

Wire Agentum audit events into Splunk Enterprise or Splunk Cloud via the HTTP Event Collector (HEC).

## 1. Create a HEC token in Splunk

1. **Settings → Data Inputs → HTTP Event Collector → New Token**
2. Source type: `_json` (or your own custom sourcetype, e.g. `agentum:audit`)
3. Index: `security` (recommended) or `main`
4. Save and copy the token (a UUID).

## 2. Configure Agentum

```bash
curl -X PUT https://<your-agentum-host>/api/v1/siem/config \
  -H "X-Agentum-Operator: <hmac-header>" \
  -H "Content-Type: application/json" \
  -d '{
    "backend": "splunk_hec",
    "endpoint_url": "https://<splunk-host>:8088/services/collector",
    "auth_token": "<HEC token>",
    "enabled_triggers": ["policy_deny","risk_threshold","lifecycle","compliance_critical"],
    "risk_threshold": 0.7,
    "max_retries": 3,
    "enabled": true
  }'
```

Or through the dashboard at `/platform/siem`.

## 3. Smoke-test

```bash
curl -X POST https://<your-agentum-host>/api/v1/siem/test \
  -H "X-Agentum-Operator: <hmac-header>"
```

A successful response is `{ "status": "ok", "engine": "active", ... }`. The test goes through the same delivery engine as production traffic — retries, DLQ, and HMAC signing all apply.

In Splunk search:

```
index=security sourcetype="agentum:audit" event.action=LlmToolCallBlocked
```

## 4. Saved searches to bootstrap

Paste these into **Settings → Searches, Reports, and Alerts → New Report**.

**Tool calls denied in the last hour**
```
index=security sourcetype="agentum:audit" outcome=deny
| timechart count by tool
```

**Top agents by risk score**
```
index=security sourcetype="agentum:audit"
| stats avg(risk_score) AS avg_risk, count BY agent_name
| sort -avg_risk
```

**HITL approvals pending > 5 minutes** *(requires HITL routing)*
```
index=security sourcetype="agentum:audit" event_type=hitl.requested
| transaction event_id maxspan=10m endswith="event_type=hitl.decided"
| where duration > 300
```

## 5. Field reference

The Splunk HEC formatter emits the canonical Agentum audit shape — see [`docs/components/siem.md`](../components/siem.md#splunk-hec-http-event-collector) for the full field list.

## 6. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `Test` returns `status: error` with `401` | HEC token invalid | Regenerate token in Splunk, paste into `auth_token` |
| Events stop arriving but Test succeeds | Token disabled or index rotated | Check Splunk **Settings → Data Inputs → HEC** for token state |
| DLQ filling with `connection refused` | HEC port not reachable from Agentum | Open firewall on Splunk 8088 (or your custom HEC port) |
| Missing recent events | Your `enabled_triggers` filter is too strict | Adjust `enabled_triggers` and/or lower `risk_threshold` |

DLQ inspection: `GET /api/v1/siem/dlq` or dashboard **Settings → SIEM → Dead Letter Queue**.
