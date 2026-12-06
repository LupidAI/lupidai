#!/usr/bin/env python3
"""R11 (issue #11 / WS6) — central-side helper for scripts/e2e/engine-lifecycle.sh.

Talks to a running central with the operator HMAC (AGENTUM_OPERATOR_SECRET_HEX)
and a tenant created in Postgres. Sub-commands print JSON on stdout:

  setup                 tenant + TenantOwner grant + workspace + ENDPOINT project
                        (→ the create-time lpe1 enrol token) + a published,
                        signed policy manifest (so engines can pin the key)
  device  <state.json>  the enrolled device row (version, flags, last heartbeat)
  policy  <state.json> <target> [auto]   set the project's engine policy

Stdlib only (runs on any CI runner).
"""
import hashlib
import hmac
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid

BASE = os.environ.get("CENTRAL", "http://127.0.0.1:7071")
PG = os.environ.get("DATABASE_URL", "postgres://agentum:agentum_secret@localhost:5432/agentum")
SECRET = bytes.fromhex(os.environ["AGENTUM_OPERATOR_SECRET_HEX"])
EMAIL = "e2e-owner@example.com"


def header(tenant):
    payload = f"{EMAIL}|admin|{tenant}|{int(time.time()) // 300}"
    return payload + "." + hmac.new(SECRET, payload.encode(), hashlib.sha256).hexdigest()


def call(method, path, tenant, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    req.add_header("X-Agentum-Operator", header(tenant))
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read().decode(errors="replace")
        sys.exit(f"{method} {path} -> {e.code}: {raw}")


def psql(sql):
    subprocess.run(["psql", PG, "-v", "ON_ERROR_STOP=1", "-qtAc", sql], check=True)


def setup():
    tenant = str(uuid.uuid4())
    psql(f"INSERT INTO tenants (tenant_id, name, tier) VALUES ('{tenant}', 'e2e', 'enterprise')")
    psql(
        "INSERT INTO role_grants (tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id, "
        f"granted_by_email) VALUES ('{tenant}', 'operator', '{EMAIL}', 'TenantOwner', 'tenant', "
        f"'{tenant}', 'e2e')"
    )
    _, ws = call("POST", "/api/v1/workspaces", tenant, {"name": "e2e", "slug": f"e2e-{tenant[:8]}"})
    ws_id = ws.get("workspace_id") or ws.get("id")
    _, proj = call(
        "POST",
        f"/api/v1/workspaces/{ws_id}/projects",
        tenant,
        {
            "name": "e2e-endpoint",
            "kind": "endpoint",
            "target_platforms": ["linux"],
            "linux_tier_preference": "auto",
            "agent": {"name": f"e2e-{tenant[:8]}", "purpose": "engine lifecycle e2e"},
        },
    )
    token = ((proj or {}).get("enrol_token") or {}).get("token")
    if not token or not token.startswith("lpe1."):
        sys.exit(f"project create returned no lpe1 enrol token: {proj}")
    # A signed manifest must exist for the engine's policy puller to TOFU-pin
    # the publisher key (the key that also signs upgrade targets).
    call("POST", "/api/v1/policy/publish_process_rules", tenant)
    print(json.dumps({
        "tenant_id": tenant,
        "workspace_id": ws_id,
        "project_id": proj["project_id"],
        "token": token,
    }))


def device(state):
    s = json.load(open(state))
    _, d = call("GET", f"/api/v1/devices?workspace_id={s['workspace_id']}&project_id={s['project_id']}",
                s["tenant_id"])
    rows = (d or {}).get("devices", [])
    print(json.dumps(rows[0] if rows else {}))


def policy(state, target, auto):
    s = json.load(open(state))
    _, r = call("PUT", f"/api/v1/workspaces/{s['workspace_id']}/projects/{s['project_id']}/engine-policy",
                s["tenant_id"], {"target_version": target, "auto_upgrade": auto == "auto"})
    print(json.dumps(r))


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "setup":
        setup()
    elif cmd == "device":
        device(sys.argv[2])
    elif cmd == "policy":
        policy(sys.argv[2], sys.argv[3], sys.argv[4] if len(sys.argv) > 4 else "")
    else:
        sys.exit(__doc__)
