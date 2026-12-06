#!/usr/bin/env python3
"""
Agentum Demo Data Seeder
========================
Registers dummy agents via the API (so keys are properly generated + encrypted),
then directly inserts sessions, audit events, alerts, and shadow agents into
PostgreSQL.

Usage:
    python scripts/seed_demo_data.py

Requirements: requests, psycopg2-binary
    pip install requests psycopg2-binary
"""

import hashlib
import hmac
import json
import os
import time
import uuid
from datetime import datetime, timezone, timedelta

import requests

try:
    import psycopg2
    import psycopg2.extras
except ImportError:
    raise SystemExit(
        "psycopg2-binary is required: pip install psycopg2-binary"
    )

# ── Config ────────────────────────────────────────────────────────────────────
API_BASE        = os.getenv("API_BASE", "http://localhost:7071")
DATABASE_URL    = os.getenv(
    "DATABASE_URL",
    "postgres://agentum:agentum_secret@localhost:5432/agentum",
)
_operator_secret_hex = os.getenv("AGENTUM_OPERATOR_SECRET_HEX") or os.getenv("OPERATOR_SECRET_HEX")
if not _operator_secret_hex:
    raise SystemExit(
        "AGENTUM_OPERATOR_SECRET_HEX (or OPERATOR_SECRET_HEX) must be set — "
        "read the value from your backend .env before running the seeder."
    )
OPERATOR_SECRET = bytes.fromhex(_operator_secret_hex)
OPERATOR_EMAIL  = "admin@agentum.dev"
OPERATOR_ROLE   = "admin"


# ── HMAC operator header ──────────────────────────────────────────────────────
def make_operator_header() -> str:
    """Build a signed X-Agentum-Operator header valid for the current 5-min window."""
    window  = int(time.time()) // 300
    payload = f"{OPERATOR_EMAIL}|{OPERATOR_ROLE}|{window}"
    sig     = hmac.new(OPERATOR_SECRET, payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


SESSION = requests.Session()
SESSION.headers.update({
    "Content-Type":       "application/json",
    "X-Agentum-Operator": make_operator_header(),
})


def api(method: str, path: str, **kwargs):
    url  = f"{API_BASE}/api/v1/{path.lstrip('/')}"
    resp = SESSION.request(method, url, timeout=15, **kwargs)
    try:
        resp.raise_for_status()
    except requests.HTTPError:
        print(f"  ✗ {method} {path} → {resp.status_code}: {resp.text[:200]}")
        raise
    return resp.json()


def now_iso(offset_hours: float = 0) -> str:
    dt = datetime.now(timezone.utc) + timedelta(hours=offset_hours)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


# ── Agent definitions ─────────────────────────────────────────────────────────
AGENTS = [
    {
        "name": "data-ingestion-bot",
        "owner_email": "platform@acme.corp",
        "owner_team": "data-platform",
        "purpose": "Ingests raw events from Kafka, transforms, and writes to the data warehouse",
        "framework": "langchain",
        "declared_tools": ["kafka.consume", "bigquery.write", "http.get"],
        "data_classes": ["pii", "financial"],
        "trust_level": "high",
    },
    {
        "name": "customer-support-agent",
        "owner_email": "cx-eng@acme.corp",
        "owner_team": "customer-experience",
        "purpose": "Handles tier-1 customer queries, lookups order history and escalates complex issues",
        "framework": "autogen",
        "declared_tools": ["crm.lookup", "email.send", "ticket.create"],
        "data_classes": ["pii"],
        "trust_level": "medium",
    },
    {
        "name": "code-review-assistant",
        "owner_email": "dx@acme.corp",
        "owner_team": "developer-experience",
        "purpose": "Reviews pull requests for security issues, coding standards and test coverage",
        "framework": "langchain",
        "declared_tools": ["github.pr.read", "github.pr.comment", "sast.scan"],
        "data_classes": ["source-code"],
        "trust_level": "medium",
    },
    {
        "name": "finance-reconciliation-bot",
        "owner_email": "finops@acme.corp",
        "owner_team": "finance",
        "purpose": "Reconciles daily transactions between Stripe and internal ledger, flags discrepancies",
        "framework": "crewai",
        "declared_tools": ["stripe.charges.list", "ledger.read", "slack.alert"],
        "data_classes": ["financial", "pci"],
        "trust_level": "high",
    },
    {
        "name": "hr-onboarding-bot",
        "owner_email": "hr-tech@acme.corp",
        "owner_team": "hr",
        "purpose": "Automates new-hire onboarding: provisioning accounts, scheduling intro meetings",
        "framework": "custom",
        "declared_tools": ["okta.provision", "gsuite.calendar", "slack.invite"],
        "data_classes": ["pii", "hr-data"],
        "trust_level": "medium",
    },
    {
        "name": "security-scanner",
        "owner_email": "security@acme.corp",
        "owner_team": "security",
        "purpose": "Runs nightly vulnerability scans, correlates CVEs with deployed services",
        "framework": "custom",
        "declared_tools": ["nmap.scan", "nvd.lookup", "jira.create"],
        "data_classes": ["infra-config"],
        "trust_level": "high",
    },
    {
        "name": "marketing-content-bot",
        "owner_email": "growth@acme.corp",
        "owner_team": "marketing",
        "purpose": "Drafts blog posts and social content from product changelog entries",
        "framework": "langchain",
        "declared_tools": ["cms.write", "twitter.post", "linkedin.post"],
        "data_classes": [],
        "trust_level": "low",
    },
    {
        "name": "infra-cost-optimizer",
        "owner_email": "sre@acme.corp",
        "owner_team": "sre",
        "purpose": "Analyses AWS cost explorer data and right-sizes underutilised EC2 instances",
        "framework": "autogen",
        "declared_tools": ["aws.costexplorer", "aws.ec2.describe", "aws.ec2.modify"],
        "data_classes": ["infra-config"],
        "trust_level": "high",
    },
]


# ── Register agents ───────────────────────────────────────────────────────────
def register_agents() -> dict:
    """Register all dummy agents via the API. Returns {name: agent_info}."""
    registered = {}
    print("\n📋 Registering agents...")
    for a in AGENTS:
        try:
            result = api("POST", "agents", json=a)
            registered[a["name"]] = result
            status = result.get("status", "?")
            print(f"  ✓ {a['name']} → {result.get('agent_id','?')[:8]}... [{status}]")
        except Exception as e:
            print(f"  ✗ {a['name']} — skipped ({e})")
    return registered


# ── PostgreSQL seeding helpers ────────────────────────────────────────────────
def seed_sessions(cur, registered: dict):
    """Insert realistic session records for each agent."""
    print("\n💬 Seeding sessions...")
    sessions = []
    source_ips = ["10.0.1.10", "10.0.2.20", "192.168.1.50", "172.16.0.5", None]
    for i, (name, info) in enumerate(registered.items()):
        agent_id = info.get("agent_id")
        if not agent_id:
            continue
        for j in range(3):
            offset_h = -(i * 8 + j * 2)
            sess_id  = str(uuid.uuid4())
            jti      = str(uuid.uuid4())
            started  = now_iso(offset_h)
            ended    = now_iso(offset_h + 1) if j < 2 else None
            status   = "ended" if j < 2 else "active"
            src_ip   = source_ips[i % len(source_ips)]
            sessions.append((sess_id, agent_id, started, ended))
            cur.execute(
                """INSERT INTO sessions
                   (session_id, agent_id, jwt_jti, source_ip, started_at, ended_at, status)
                   VALUES (%s,%s,%s,%s,%s,%s,%s)
                   ON CONFLICT DO NOTHING""",
                (sess_id, agent_id, jti, src_ip, started, ended, status),
            )
    print(f"  ✓ {len(sessions)} sessions inserted")
    return sessions


def seed_audit_events(cur, registered: dict, sessions: list):
    """Insert a rich set of audit events covering all event types."""
    print("\n📜 Seeding audit events...")

    event_templates = [
        ("tool_call",         "http.get",          "https://api.stripe.com/v1/charges",  "allow",  0.1),
        ("tool_call",         "bigquery.write",     "dataset/events",                      "allow",  0.2),
        ("tool_call",         "kafka.consume",      "topic/raw-events",                    "allow",  0.05),
        ("tool_call",         "email.send",         "customer@example.com",                "allow",  0.15),
        ("policy_check",      "http.post",          "https://internal.api.corp/admin",     "deny",   0.9),
        ("policy_check",      "aws.ec2.terminate",  "i-0deadbeef1234",                     "deny",   0.95),
        ("tool_call",         "github.pr.read",     "org/repo/pulls/42",                   "allow",  0.1),
        ("tool_call",         "slack.alert",        "#security-alerts",                    "allow",  0.05),
        ("policy_check",      "stripe.refund.post", "ch_xyz_9999",                         "deny",   0.85),
        ("tool_call",         "jira.create",        "PROJ/issues",                         "allow",  0.1),
        ("session_start",     "",                   "",                                    "ok",     0.0),
        ("session_end",       "",                   "",                                    "ok",     0.0),
        ("llm_call",          "gpt-4o",             "prompt:user-query",                   "allow",  0.1),
        ("credential_issued", "stripe-api",         "vault/stripe",                        "allow",  0.2),
        ("credential_revoked","stripe-api",         "vault/stripe",                        "allow",  0.0),
    ]

    count = 0
    agent_ids  = [v["agent_id"] for v in registered.values() if "agent_id" in v]
    sess_pairs = [(s[0], s[1]) for s in sessions]

    for i in range(120):
        tmpl                              = event_templates[i % len(event_templates)]
        event_type, tool, resource, outcome, risk = tmpl
        agent_id = agent_ids[i % len(agent_ids)]
        sess_id  = sess_pairs[i % len(sess_pairs)][0] if sess_pairs else None
        event_id = str(uuid.uuid4())
        offset_h = -(i * 0.5)
        ts       = now_iso(offset_h)
        detail   = json.dumps({"framework": "langchain", "latency_ms": 120 + i * 3})

        cur.execute(
            """INSERT INTO audit_events
               (event_id, event_type, ts, agent_id, session_id, actor, tool, resource, outcome, risk_score, detail)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
               ON CONFLICT DO NOTHING""",
            (event_id, event_type, ts, agent_id, sess_id,
             f"agent:{agent_id[:8]}", tool or None, resource or None,
             outcome, risk, detail),
        )
        count += 1

    print(f"  ✓ {count} audit events inserted")


def seed_alerts(cur, registered: dict):
    """Insert sample security alerts."""
    print("\n🚨 Seeding alerts...")
    agent_ids = [v["agent_id"] for v in registered.values() if "agent_id" in v]

    alerts = [
        ("policy_violation",   "high",     0,    "Unauthorised stripe.refund.post attempt blocked",                         0, -2),
        ("anomaly_detected",   "medium",   1,    "API call spike: 3,400 req/5min vs baseline 200/hr",                      0, -5),
        ("credential_abuse",   "critical", 3,    "Credential issued to unregistered service 'internal-ledger-v2'",          0, -8),
        ("shadow_agent_found", "medium",   None, "Unregistered LangChain agent at 10.0.0.42:8080",                         1, -24),
        ("policy_violation",   "low",      6,    "Marketing bot posted outside permitted hours window (UTC 22:00)",         1, -48),
        ("orphan_agent",       "medium",   4,    "Agent inactive 14 days — ownership review required",                      0, -72),
        ("policy_violation",   "high",     2,    "Code-review agent attempted sast.scan on external repo without approval", 0, -10),
        ("anomaly_detected",   "low",      7,    "Infra-cost-optimizer queried 847 EC2 instances — unusual breadth",        0, -30),
    ]

    for i, (alert_type, severity, agent_idx, title, acked, offset_h) in enumerate(alerts):
        alert_id = str(uuid.uuid4())
        ts       = now_iso(offset_h)
        agent_id = agent_ids[agent_idx] if agent_idx is not None and agent_idx < len(agent_ids) else None
        detail   = json.dumps({"rule": f"RULE-{1000+i}", "mitre": "TA0006", "count": 1})
        cur.execute(
            """INSERT INTO alerts
               (alert_id, ts, agent_id, alert_type, severity, title, detail, acked)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
               ON CONFLICT DO NOTHING""",
            (alert_id, ts, agent_id, alert_type, severity, title, detail, acked),
        )

    print(f"  ✓ {len(alerts)} alerts inserted")


def seed_shadow_agents(cur):
    """Insert unregistered/shadow agent detections."""
    print("\n👻 Seeding shadow agents...")
    shadows = [
        ("10.0.1.15",  "langchain", "/api/chat",      -36, 87,   0),
        ("10.0.2.33",  "autogen",   "/agent/run",      -12, 412,  0),
        ("172.16.0.9", "custom",    "/v1/completions",  -5, 23,   0),
        ("10.0.5.100", "crewai",    "/crew/execute",    -2, 8,    0),
        ("10.0.1.44",  "langchain", "/chat",           -48, 1204, 1),  # promoted
    ]
    for ip, framework, endpoint, offset_first, req_count, promoted in shadows:
        sid   = str(uuid.uuid4())
        first = now_iso(offset_first - 1)
        last  = now_iso(offset_first)
        cur.execute(
            """INSERT INTO shadow_agents
               (shadow_id, source_ip, detected_framework, endpoint, first_seen, last_seen, request_count, promoted)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
               ON CONFLICT DO NOTHING""",
            (sid, ip, framework, endpoint, first, last, req_count, promoted),
        )
    print(f"  ✓ {len(shadows)} shadow agents inserted")


def seed_mcp_servers(cur):
    """Insert sample MCP server registrations."""
    print("\n🔌 Seeding MCP servers...")
    servers = [
        ("stripe-mcp",   "Stripe payment operations — charges, refunds, customers",
         "https://mcp.stripe.internal:9090", "bearer", "active"),
        ("github-mcp",   "GitHub PR/issue/repo operations for CI/CD pipelines",
         "https://mcp.github.internal:9091", "bearer", "active"),
        ("bigquery-mcp", "Google BigQuery read/write for data platform agents",
         "https://mcp.bq.internal:9092",    "bearer", "active"),
        ("slack-mcp",    "Slack messaging — channels, DMs, alerts",
         "https://mcp.slack.internal:9093",  "bearer", "active"),
        ("aws-mcp",      "AWS infrastructure — EC2, S3, Cost Explorer",
         "https://mcp.aws.internal:9094",    "bearer", "disabled"),
    ]
    ts = now_iso(-24)
    for name, desc, url, auth_type, status in servers:
        sid = str(uuid.uuid4())
        cur.execute(
            """INSERT INTO mcp_servers
               (server_id, name, description, url, auth_type, status, created_at, updated_at)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
               ON CONFLICT DO NOTHING""",
            (sid, name, desc, url, auth_type, status, ts, ts),
        )
    print(f"  ✓ {len(servers)} MCP servers inserted")


# ── Main ──────────────────────────────────────────────────────────────────────
def main():
    print("🌱 Agentum Demo Data Seeder")
    print(f"   API: {API_BASE}")
    print(f"   DB:  {DATABASE_URL.split('@')[-1]}")  # hide credentials in output

    # 1. Register agents via API
    registered = register_agents()
    if not registered:
        print("\n⚠  No agents registered — is the server running at", API_BASE)
        return

    # 2. Seed PostgreSQL tables directly
    conn = psycopg2.connect(DATABASE_URL)
    conn.autocommit = False
    try:
        with conn.cursor() as cur:
            sessions = seed_sessions(cur, registered)
            seed_audit_events(cur, registered, sessions)
            seed_alerts(cur, registered)
            seed_shadow_agents(cur)
            seed_mcp_servers(cur)
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    print("\n✅ Seed complete!")
    print(f"   {len(registered)} agents registered")
    print("   Open the dashboard at http://localhost:3000 to explore the data.")


if __name__ == "__main__":
    main()
