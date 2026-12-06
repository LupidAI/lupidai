# Elastic SIEM integration

Wire Agentum audit events into Elastic SIEM (Elastic Cloud or self-managed) using the native ECS-shaped output.

## 1. Choose an ingest path

Pick whichever your Elastic deployment exposes:

- **Elastic Cloud / Stack**: an index template + a `bulk` endpoint (`/_bulk`), or a Logstash HTTP input on port 5044/8080, or Fleet/Agent HTTP input.
- **Self-managed**: same options, plus a custom ingest pipeline.

Agentum POSTs ECS-compliant JSON. Any HTTPS endpoint that accepts NDJSON or single-doc JSON will work.

## 2. Configure Agentum

```bash
curl -X PUT https://<your-agentum-host>/api/v1/siem/config \
  -H "X-Agentum-Operator: <hmac-header>" \
  -H "Content-Type: application/json" \
  -d '{
    "backend": "elastic_ecs",
    "endpoint_url": "https://<elastic-host>:9200/agentum-audit/_doc",
    "auth_token": "ApiKey <base64-encoded-api-key>",
    "enabled_triggers": ["policy_deny","risk_threshold","lifecycle","compliance_critical"],
    "risk_threshold": 0.7,
    "max_retries": 3,
    "enabled": true
  }'
```

For Elasticsearch API keys: generate via `POST /_security/api_key` and base64-encode `id:api_key`. The full string goes into `auth_token` including the `ApiKey ` prefix.

## 3. ECS shape Agentum emits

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
  "agentum.payload": { ... }
}
```

`event.severity` is `0..=100`. `event.risk_score` is `0.0..=1.0`. `event.category` follows the ECS allowlist.

| Agentum trigger | `event.category` | `event.outcome` | `event.severity` |
|---|---|---|---|
| `policy_deny` | `["iam", "configuration"]` | `failure` | `70` |
| `risk_threshold` | `["threat"]` | `failure` | `risk_score × 100` |
| `lifecycle` | `["iam"]` | `success` | `30` |
| `compliance_critical` | `["iam", "configuration"]` | `failure` | `90` |

## 4. Index template (optional but recommended)

```json
PUT _index_template/agentum-audit
{
  "index_patterns": ["agentum-audit*"],
  "template": {
    "mappings": {
      "properties": {
        "@timestamp": { "type": "date" },
        "event": {
          "properties": {
            "kind":       { "type": "keyword" },
            "action":     { "type": "keyword" },
            "category":   { "type": "keyword" },
            "outcome":    { "type": "keyword" },
            "severity":   { "type": "long" },
            "risk_score": { "type": "double" }
          }
        },
        "agent":        { "properties": { "id": { "type": "keyword" } } },
        "organization": { "properties": { "id": { "type": "keyword" } } },
        "agentum": {
          "properties": {
            "signature_id": { "type": "keyword" },
            "payload":      { "type": "object", "enabled": false }
          }
        }
      }
    }
  }
}
```

## 5. Detection rules to bootstrap

**Tool call denial spike** (Kibana → Security → Rules → Create new rule):

```
event.action:LlmToolCallBlocked AND event.outcome:failure
```
Threshold: 10 events / 5 minutes / `agent.id`.

**High-risk action** (Kibana saved query):

```
event.risk_score >= 0.9
```

## 6. Smoke-test

```bash
curl -X POST https://<your-agentum-host>/api/v1/siem/test \
  -H "X-Agentum-Operator: <hmac-header>"
```

Then in Kibana Discover, search `event.action:LifecycleAlert` to confirm the test event arrived.

## 7. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `Test` returns 401 / 403 | API key missing index privileges | Grant `create_doc` on `agentum-audit*` |
| Mapping conflicts in Elastic | Pre-existing index has different field types | Roll the index or use the template above |
| `event.risk_score` indexed as `string` | No template + first doc had risk_score 0 | Apply the template and reindex |
| DLQ filling | Endpoint unreachable or 5xx | `GET /api/v1/siem/dlq` and inspect per-event error |
