# Datadog integration

Wire Agentum audit events into Datadog Logs (or Datadog Cloud SIEM) using the generic JSON backend.

## 1. Create a Datadog API key

**Organization Settings → API Keys → New**. Copy the key.

## 2. Configure Agentum

```bash
curl -X PUT https://<your-agentum-host>/api/v1/siem/config \
  -H "X-Agentum-Operator: <hmac-header>" \
  -H "Content-Type: application/json" \
  -d '{
    "backend": "structured_json",
    "endpoint_url": "https://http-intake.logs.datadoghq.com/api/v2/logs",
    "auth_token": "<datadog api key>",
    "enabled_triggers": ["policy_deny","risk_threshold","lifecycle","compliance_critical"],
    "risk_threshold": 0.7,
    "max_retries": 3,
    "enabled": true
  }'
```

For EU-hosted Datadog use `https://http-intake.logs.datadoghq.eu/api/v2/logs`. For US3 / US5 / AP1, see Datadog's regional endpoint list.

The Datadog Logs intake accepts the API key in the `DD-API-KEY` header. Agentum sends it as `Authorization: <auth_token>`; either configure your Datadog tenant to accept that, or use the optional intake proxy below to translate headers.

### Header-translation proxy (only if needed)

If your Datadog tenant rejects `Authorization`, run a 4-line Cloudflare Worker / NGINX route that rewrites:

```nginx
proxy_set_header DD-API-KEY $http_authorization;
```

…and point `endpoint_url` at the proxy.

## 3. Smoke-test

```bash
curl -X POST https://<your-agentum-host>/api/v1/siem/test \
  -H "X-Agentum-Operator: <hmac-header>"
```

In Datadog **Logs → Live Tail**, filter by `source:agentum`. A test event should appear within 30 seconds.

## 4. Datadog Cloud SIEM bootstrap

If you have Cloud SIEM enabled, these rule fragments cover the basics. Open **Security → Detection Rules → New Rule → Log Detection** and paste:

**Repeated tool denials**

```
source:agentum @event_type:LlmToolCallBlocked
```
Grouping: `@agent_id`. Threshold: 10 / 5min.

**High-risk LLM action**

```
source:agentum @risk_score:>=85
```

**HITL approval pending past SLA**

```
source:agentum @event_type:hitl.requested -@event_type:hitl.decided
```

## 5. Field mapping

Agentum's generic JSON shape uses these top-level keys (see [`docs/components/siem.md`](../components/siem.md#json-generic-http) for full reference). The Datadog log pipeline auto-extracts most of them, but for cleaner facets define a **Log Pipeline → Grok Parser**:

| Agentum field | Suggested Datadog facet |
|---|---|
| `event_type` | `@event_type` |
| `agent_id` | `@agent_id` |
| `agent_name` | `@agent_name` |
| `risk_score` | `@risk_score` (numeric) |
| `outcome` | `@outcome` |
| `tool` | `@tool` |

## 6. Datadog Logs ≠ Datadog SIEM

Datadog has two relevant SKUs:

- **Logs** — ingestion + storage + search. The generic JSON backend works directly.
- **Cloud SIEM** — adds detection rules + signals. The same ingestion path; you only need to enable Cloud SIEM in your Datadog org.

The Slack/Teams/PagerDuty alerting flow is **separate** from SIEM (tracked in spec D13). Don't conflate them.

## 7. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `Test` returns 403 | API key wrong region | Point at the right intake host (`datadoghq.eu`, `us3`, etc.) |
| `Test` returns 200 but no event in Datadog | Auth header form mismatch | Either rewrite header at the proxy or contact Datadog support |
| Events show up but `@risk_score` is a string | Pipeline parser missing | Add a Datadog log pipeline that casts `risk_score` to number |
| DLQ filling with 429 | Datadog rate limit (per-key) | Use a higher-tier key or pre-aggregate at the proxy |
