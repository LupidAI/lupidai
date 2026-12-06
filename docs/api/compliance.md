# Compliance API

Generate compliance reports from the audit trail for common regulatory frameworks.

---

## Supported Frameworks

| Framework | Description | Key Controls |
|---|---|---|
| **SOC 2** | Service Organization Control 2 | Access controls, monitoring, audit trail completeness |
| **PCI-DSS** | Payment Card Industry Data Security Standard | Card data protection, access logging, incident response |
| **HIPAA** | Health Insurance Portability and Accountability Act | PHI access logging, minimum necessary access |

---

## Endpoints

### `GET /compliance` — Generate Compliance Report

**Required role:** `admin`

**Query parameters:**

| Parameter | Type | Description |
|---|---|---|
| `framework` | string | `soc2`, `pci_dss`, `hipaa` |
| `from` | ISO 8601 | Report period start |
| `to` | ISO 8601 | Report period end |
| `format` | string | `json` (default) or `pdf` |

```bash
# SOC 2 report for Q4 2024
GET /api/v1/compliance?framework=soc2&from=2024-10-01T00:00:00Z&to=2024-12-31T23:59:59Z

# HIPAA report as PDF
GET /api/v1/compliance?framework=hipaa&from=2024-01-01T00:00:00Z&to=2024-12-31T23:59:59Z&format=pdf
```

**Response (JSON format):**
```json
{
  "framework": "soc2",
  "period": {
    "from": "2024-10-01T00:00:00Z",
    "to": "2024-12-31T23:59:59Z"
  },
  "generated_at": "2025-01-15T10:00:00Z",
  "summary": {
    "total_events": 1250000,
    "allow_rate": 0.94,
    "deny_rate": 0.06,
    "agents_active": 45,
    "agents_terminated": 3,
    "hitl_requests": 28,
    "hitl_approved": 25,
    "hitl_denied": 3,
    "pii_detections": 12
  },
  "controls": [
    {
      "control_id": "CC6.1",
      "title": "Logical Access Security",
      "status": "compliant",
      "evidence": {
        "auth_events": 1250000,
        "policy_violations_investigated": 15,
        "policy_updates": 8
      }
    },
    {
      "control_id": "CC7.2",
      "title": "Monitor System Components",
      "status": "compliant",
      "evidence": {
        "alerts_generated": 23,
        "alerts_acknowledged": 23,
        "mean_ack_time_minutes": 14.5
      }
    }
  ],
  "incidents": [],
  "policy_changes": [
    {
      "ts": "2024-10-15T14:00:00Z",
      "agent_id": "...",
      "changed_by": "admin@example.com",
      "policy_hash_before": "a1b2...",
      "policy_hash_after": "c3d4..."
    }
  ]
}
```

---

## What Each Report Contains

### SOC 2

Maps to the Trust Services Criteria:
- **CC6 (Logical and Physical Access):** Agent authentication events, policy decisions, session management
- **CC7 (System Operations):** Alerts, anomaly detection, incident response times
- **CC8 (Change Management):** Policy changes, agent lifecycle events
- **CC9 (Risk Mitigation):** HITL approval stats, denial rates by agent

### PCI-DSS

Maps to PCI-DSS v4.0 requirements:
- **Req 7 (Access Control):** Least-privilege policy enforcement evidence
- **Req 8 (Authentication):** Session management, JWT revocation events
- **Req 10 (Logging):** Complete audit trail with timestamps, outcomes
- **Req 10.6 (Log Review):** Alert acknowledgement records
- **Req 11.5 (Change Detection):** Policy change log with before/after hashes

### HIPAA

Maps to HIPAA Security Rule:
- **§164.312(a)(1) — Access Control:** Cedar policy evaluation evidence
- **§164.312(b) — Audit Controls:** Audit event completeness
- **§164.312(d) — Person Authentication:** Session JWT verification logs
- **§164.308(a)(3) — Workforce Training:** N/A (manual control)
- **PHI access log:** All events where `data_classes` includes PHI indicators

---

## Compliance Best Practices

1. **Enable ClickHouse** for long-term audit storage — PostgreSQL audit pruning should be set longer than your retention requirement (e.g., 395 days for a 1-year requirement with buffer)

2. **Acknowledge all alerts** — Compliance reports flag unacknowledged alerts as findings. Review and ack alerts regularly.

3. **Document HITL decisions** — Always provide a `reason` when approving/denying HITL requests. This populates the compliance report evidence.

4. **Review orphans quarterly** — Decommission inactive agents to demonstrate least-privilege compliance.

5. **Lock down viewer accounts** — Use `viewer` role for auditors so they can pull compliance reports without modifying data.
