# Microsoft Sentinel integration

Wire Agentum audit events directly into Microsoft Sentinel via the Logs Ingestion API + a Data Collection Rule (DCR). Token exchange is automatic and cached.

## 1. Prepare Azure

Two paths — pick the one your security team already uses.

### Path A — Direct (recommended): Logs Ingestion API + DCR

1. **Create a Log Analytics workspace** (or use existing).
2. **Create a Data Collection Endpoint (DCE)** in the same region as your workspace. Note the `logsIngestion` hostname (e.g. `mydce-abcd.eastus-1.ingest.monitor.azure.com`).
3. **Create a custom table** in the workspace (e.g. `AgentumAudit_CL`) with these columns:
   - `TimeGenerated: datetime`
   - `TenantId: string`
   - `AgentId: string`
   - `SessionId: string`
   - `Severity: string`
   - `EventType: string`
   - `SignatureId: string`
   - `Name: string`
   - `Payload: string`
4. **Create a Data Collection Rule (DCR)** that:
   - Has a custom stream named `Custom-AgentumAudit_CL` matching the table schema.
   - Routes to your workspace + table.
   - References the DCE.
   - Note the DCR `immutableId` (starts with `dcr-`).
5. **App registration**:
   - Microsoft Entra ID → App registrations → New.
   - Add a client secret (and write it down once).
   - **Permissions**: grant the app the `Monitoring Metrics Publisher` role on the DCR resource.

### Path B — Indirect: Event Hub

If your security policy disallows DCR ingestion, route Agentum's `structured_json` backend at an Event Hub HTTP send endpoint and rely on the built-in Sentinel Event Hub connector. This loses the schema mapping benefits of Path A; we don't recommend it unless required.

## 2. Configure Agentum (Path A)

```bash
curl -X PUT https://<your-agentum-host>/api/v1/siem/config \
  -H "X-Agentum-Operator: <hmac-header>" \
  -H "Content-Type: application/json" \
  -d '{
    "backend": "sentinel_dcr",
    "endpoint_url": "",
    "auth_token": "",
    "enabled_triggers": ["policy_deny","risk_threshold","lifecycle","compliance_critical"],
    "risk_threshold": 0.7,
    "max_retries": 3,
    "enabled": true,
    "sentinel_dce_host": "mydce-abcd.eastus-1.ingest.monitor.azure.com",
    "sentinel_dcr_immutable_id": "dcr-0123456789abcdef...",
    "sentinel_stream_name": "Custom-AgentumAudit_CL",
    "sentinel_aad_tenant_id": "<entra tenant guid>",
    "sentinel_aad_client_id": "<app registration client id>",
    "sentinel_aad_client_secret": "<app registration secret>"
  }'
```

The secret is encrypted at rest with AES-GCM bound to AAD `siem:{tenant_id}:sentinel_aad_client_secret`. `endpoint_url` is ignored for this backend (the ingest URL is built from `dce_host` + `dcr_immutable_id` + `stream_name`).

## 3. What gets sent

```
POST https://{dce_host}/dataCollectionRules/{dcr_id}/streams/Custom-AgentumAudit_CL?api-version=2023-01-01
Authorization: Bearer <AAD token, scope https://monitor.azure.com/.default>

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

Token caching: the engine caches the Bearer token for ~55 minutes. On a 401 from the data POST the cache is invalidated and one retry is made automatically.

## 4. Smoke-test

```bash
curl -X POST https://<your-agentum-host>/api/v1/siem/test \
  -H "X-Agentum-Operator: <hmac-header>"
```

In Sentinel, run:

```kql
AgentumAudit_CL
| where TimeGenerated > ago(5m)
| order by TimeGenerated desc
```

Sentinel custom-table ingestion can lag 1–3 minutes — give it a moment.

## 5. Detection rules to bootstrap

**Policy denials by agent**

```kql
AgentumAudit_CL
| where EventType == "policy_deny"
| summarize denials = count() by AgentId, bin(TimeGenerated, 1h)
| order by denials desc
```

**Compliance-critical alerts**

```kql
AgentumAudit_CL
| where Severity == "critical"
| project TimeGenerated, AgentId, SignatureId, Name, Payload
```

## 6. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `Test` returns 401 from AAD | Client secret expired or wrong tenant | Rotate the secret, update `sentinel_aad_client_secret` |
| `Test` returns 403 from DCE | App lacks `Monitoring Metrics Publisher` on the DCR | Grant the role at the DCR scope |
| Events accepted but never appear in custom table | DCR transform mismatch with table schema | Verify `Custom-<TableName>` stream + column names align |
| DLQ filling with 5xx | DCE regional outage | Retries happen automatically; Sentinel team should confirm regional status |
