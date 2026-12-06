# Wazuh SIEM integration

Wire Agentum audit events into Wazuh so they surface as actionable alerts in the Wazuh app UI (not just raw rows in the indexer).

## Why this is different from Elastic

Wazuh **looks** like ELK (its indexer is OpenSearch), but the Wazuh app UI does not surface arbitrary documents — it surfaces alerts produced by Wazuh's own rule engine. That means an external source can't just write ECS-shaped docs and expect them to appear as alerts. The supported inbound path is:

1. **Source emits flat JSON** the customer's Wazuh decoder can read.
2. **Wazuh's `json` decoder** flattens it into dotted fields (`agentum.category`, `agentum.signature_id`, …).
3. **Custom rules in `local_rules.xml`** match those fields and assign Wazuh's own `rule.id` + `rule.level`.

The `wazuh` backend emits step-1 shape. Steps 2 and 3 are operator-side, documented below.

> `wazuh-integratord` is **outbound-only** (Wazuh → Slack / PagerDuty / VirusTotal). You cannot POST directly to Wazuh — there is no native HTTP listener. Agentum POSTs to a small file-bridge you run; the bridge appends each event as one NDJSON line that Wazuh's agent tails. The recipe below is ~20 lines of Python.

## 1. Decide on a transport

Two options reach Wazuh today:

| Backend          | Transport               | Best for                                                  |
|------------------|-------------------------|-----------------------------------------------------------|
| `syslog_rfc5424` | UDP/TCP/TLS syslog      | Low-volume, small payloads, no operator bridge required.   |
| `wazuh`          | HTTPS POST → bridge → file | TLS by default, no payload size cap, retry/DLQ/HMAC signing. |

Pick `syslog_rfc5424` if Wazuh is already listening on syslog and your payloads stay under ~8 KB. Pick `wazuh` if you want TLS by default, large prompt-body events, or guaranteed delivery via the shared retry/DLQ pipeline.

The rest of this doc covers the `wazuh` backend. (For syslog, point `endpoint_url` at the Wazuh manager's syslog port — Wazuh's `<remote><connection>syslog</connection></remote>` accepts RFC 5424 directly. The `local_rules.xml` snippet below still applies once the JSON-in-syslog body is decoded.)

## 2. Run the file-bridge

The bridge is a single-purpose HTTP receiver that writes each POST body to a file Wazuh's agent monitors. Drop this as `/opt/agentum-wazuh-bridge/bridge.py` on the host running the Wazuh agent:

```python
#!/usr/bin/env python3
"""Minimal Agentum → Wazuh file-bridge. POST JSON in, NDJSON file out."""
import hmac, hashlib, json, os, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

LOG_PATH = "/var/log/agentum/events.json"
SECRET   = os.environ.get("AGENTUM_WAZUH_HMAC", "").encode()  # share with siem_config.webhook_secret

os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if SECRET:
            sig = self.headers.get("X-Agentum-Signature", "")
            expected = "sha256=" + hmac.new(SECRET, body, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig, expected):
                self.send_response(401); self.end_headers(); return
        try:
            json.loads(body)  # validate JSON; raises ValueError if malformed
        except ValueError:
            self.send_response(400); self.end_headers(); return
        with open(LOG_PATH, "ab") as f:
            f.write(body.rstrip() + b"\n")
        self.send_response(204); self.end_headers()

    def log_message(self, *a, **kw): pass  # silence access log

if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8801), Handler).serve_forever()
```

Behind a reverse-proxy that terminates TLS, then point Agentum at `https://wazuh-bridge.internal/`. If you set `AGENTUM_WAZUH_HMAC` and the matching `webhook_secret` on `siem_config`, every event is HMAC-validated before it lands in the file.

## 3. Wire the Wazuh agent to tail the file

In the Wazuh agent's `ossec.conf`:

```xml
<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/agentum/events.json</location>
  </localfile>
</ossec_config>
```

Restart the agent: `systemctl restart wazuh-agent`. The agent now ships each NDJSON line to the manager.

## 4. Drop in the rules

Wazuh's JSON decoder flattens the Agentum payload into `agentum.category`, `agentum.signature_id`, `agentum.severity`, `integration`, etc. Add the matching rules to `/var/ossec/etc/rules/local_rules.xml` on the **Wazuh manager**:

```xml
<group name="agentum,">
  <rule id="100100" level="10">
    <decoded_as>json</decoded_as>
    <field name="integration">^agentum$</field>
    <field name="agentum.category">^policy_deny$</field>
    <description>Agentum: $(agentum.name) — $(agentum.signature_id)</description>
    <group>agentum_policy_deny,</group>
  </rule>

  <rule id="100101" level="13">
    <decoded_as>json</decoded_as>
    <field name="integration">^agentum$</field>
    <field name="agentum.category">^risk_threshold$</field>
    <field name="agentum.severity">^critical$</field>
    <description>Agentum: $(agentum.name) (critical risk)</description>
    <group>agentum_risk,</group>
  </rule>

  <rule id="100102" level="10">
    <decoded_as>json</decoded_as>
    <field name="integration">^agentum$</field>
    <field name="agentum.category">^risk_threshold$</field>
    <description>Agentum: $(agentum.name)</description>
    <group>agentum_risk,</group>
  </rule>

  <rule id="100103" level="5">
    <decoded_as>json</decoded_as>
    <field name="integration">^agentum$</field>
    <field name="agentum.category">^lifecycle$</field>
    <description>Agentum: $(agentum.name)</description>
    <group>agentum_lifecycle,</group>
  </rule>

  <rule id="100104" level="13">
    <decoded_as>json</decoded_as>
    <field name="integration">^agentum$</field>
    <field name="agentum.category">^compliance_critical$</field>
    <description>Agentum: $(agentum.name)</description>
    <group>agentum_compliance,</group>
  </rule>
</group>
```

Rule IDs land in Wazuh's documented user-defined range (100000+). Levels follow the published 0–15 scale: 5 = user-generated low-importance, 10 = serious repeated errors, 13 = unusual high-importance, 15 = severe attack. Remap IDs / levels freely — the rule engine matches by your `local_rules.xml`, not by anything in the source payload.

Restart the manager: `systemctl restart wazuh-manager`.

## 5. Configure Agentum

```bash
curl -X PUT https://<your-agentum-host>/api/v1/siem/config \
  -H "X-Agentum-Operator: <hmac-header>" \
  -H "Content-Type: application/json" \
  -d '{
    "backend": "wazuh",
    "endpoint_url": "https://wazuh-bridge.internal/",
    "webhook_secret": "<shared-secret-matching-AGENTUM_WAZUH_HMAC>",
    "enabled_triggers": ["policy_deny","risk_threshold","lifecycle","compliance_critical"],
    "risk_threshold": 0.7,
    "max_retries": 5,
    "enabled": true
  }'
```

`auth_token` is unused for the Wazuh backend (HMAC over `webhook_secret` is the signature path). `endpoint_url` points at the bridge, not at Wazuh.

## 6. The exact shape Agentum emits

```json
{
  "@timestamp": "2026-05-19T12:34:56.789Z",
  "integration": "agentum",
  "agentum": {
    "category": "policy_deny",
    "severity": "high",
    "signature_id": "AG-DENY-001",
    "name": "Cedar Policy Deny",
    "tenant_id": "00000000-0000-0000-0000-000000000001",
    "agent_id": "550e8400-e29b-41d4-a716-446655440000",
    "session_id": "sess-1",
    "trigger": {
      "trigger_type": "policy_deny",
      "tenant_id": "00000000-0000-0000-0000-000000000001",
      "agent_id": "550e8400-e29b-41d4-a716-446655440000",
      "session_id": "sess-1",
      "action": "http.post",
      "resource": "api.openai.com",
      "request_host": "api.openai.com",
      "timestamp": "2026-05-19T12:34:56Z",
      "request_summary": "POST /v1/completions"
    }
  }
}
```

After Wazuh's JSON decoder flattens this, the rules above can match on `integration`, `agentum.category`, `agentum.severity`, `agentum.signature_id`, `agentum.tenant_id`, `agentum.agent_id`, and so on. The full original trigger lives under `agentum.trigger.*` for forensics.

`agentum.category` enum:

| Value                 | Triggered by                                          |
|-----------------------|-------------------------------------------------------|
| `policy_deny`         | Cedar policy deny on a tool / network egress request. |
| `risk_threshold`      | Risk-score breach (`risk_score` exceeds threshold).   |
| `lifecycle`           | Agent suspended / decommissioned / quarantined.       |
| `compliance_critical` | Approval Denied, Emergency Revocation, Audit Accessed, Prompt Injection, MFA Disabled, etc. |

## 7. Smoke-test

```bash
curl -X POST https://<your-agentum-host>/api/v1/siem/test \
  -H "X-Agentum-Operator: <hmac-header>"
```

Expected flow:
1. Agentum POSTs a synthetic `LifecycleAlert` to the bridge.
2. Bridge HMAC-validates and appends to `/var/log/agentum/events.json`.
3. Wazuh agent ships the line to the manager.
4. `local_rules.xml` rule 100103 matches and fires an alert.
5. Alert appears in Wazuh Dashboard → Threat Hunting with `rule.id == 100103`, `rule.groups` containing `agentum_lifecycle`.

KQL in the Wazuh app:

```
rule.groups: "agentum_policy_deny"
```

## 8. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Bridge returns 401 on every POST | HMAC secret mismatch | Verify `webhook_secret` in `siem_config` equals `AGENTUM_WAZUH_HMAC` in the bridge env |
| Lines reach the file but no alert in Wazuh | `local_rules.xml` not loaded / level too low | Restart `wazuh-manager`; confirm with `/var/ossec/bin/wazuh-logtest` against a sample line |
| `decoded_as` field doesn't match | Wazuh's JSON decoder didn't fire | Confirm `<log_format>json</log_format>` in the agent config; verify each line is a single valid JSON object (no array, no NDJSON wrapper) |
| `agentum.trigger.*` fields not flat | Trigger contains an array of objects | Wazuh's JSON decoder cannot flatten arrays of objects. Current Agentum triggers are flat structs — file an issue if this changes |
| Agentum DLQ filling up | Bridge unreachable, returning non-2xx | `GET /api/v1/siem/dlq`, inspect last error |

## 9. Alternative: skip the bridge and use syslog

If you'd rather not run the bridge, point Agentum at the Wazuh manager's syslog listener:

```json
{
  "backend": "syslog_rfc5424",
  "endpoint_url": "tcp://wazuh-manager.internal:514"
}
```

Add `<remote><connection>syslog</connection><allowed-ips>…</allowed-ips></remote>` to `ossec.conf` and the same `local_rules.xml` snippet still applies. Trade-off: ~8 KB practical payload cap, no HMAC, no built-in retry/DLQ.
