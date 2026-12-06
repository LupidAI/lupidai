#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
#  Seed the "block bash pwd" Gate-3 rule for one device.
#
#  Uses direct SQL against the postgres container instead of
#  PUT /api/v1/devices/:id/policy because that route requires an
#  HMAC-signed X-Agentum-Operator header; constructing it in bash is
#  fragile. The INSERT below writes the same columns the API handler
#  writes (see crates/agentum-api/src/routes/device.rs: update_device_policy).
#
#  Schema reference:
#    device_tool_policies(policy_id, device_id, policy_version,
#                         allowed_tools, blocked_tools, allowed_providers,
#                         allowed_mcp_servers, argument_blocklist,
#                         force_non_streaming, created_at, updated_at)
#    devices.policy_version gets bumped so the gateway heartbeat sync
#    picks up the change.
#
#  The `argument_blocklist` column is a JSON array whose elements are
#  JSON-encoded ArgumentBlockRule objects (per the loader in
#  crates/agentum-gateway/src/device_policy_loader.rs, around line 69).
#
#  Usage:
#    e2e-seed-policy.sh <device_id>
#
#  Env:
#    AGENTUM_POSTGRES_CONTAINER  default: discovered via docker compose
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

DEVICE_ID="${1:-}"
[[ -n "$DEVICE_ID" ]] || { echo "usage: $0 <device_id>" >&2; exit 2; }

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# shellcheck source=scripts/lib/detect-compose.sh
source "$REPO_ROOT/scripts/lib/detect-compose.sh"

PG_CID="${AGENTUM_POSTGRES_CONTAINER:-$($COMPOSE ps -q postgres 2>/dev/null | head -1)}"
[[ -n "$PG_CID" ]] || { echo "postgres container not running — '$COMPOSE up -d postgres' first" >&2; exit 2; }

POLICY_ID=$(uuidgen 2>/dev/null || python3 -c 'import uuid;print(uuid.uuid4())')

# Gate-3 rules matching `pwd` across every common shell-tool name that
# real agents emit. Codex v0.121 uses `shell`/`local_shell`; Claude
# Code uses `bash`; other agents use `execute`, `run_command`, `cmd`.
# `\bpwd\b` anchors on word boundaries so longer words (e.g. "passwd")
# are not caught.
#
# The DB column stores a JSON array of JSON-encoded strings (each
# string is a serialized ArgumentBlockRule). Build the array of
# encoded strings explicitly.
ARG_BLOCKLIST_JSON=$(jq -c -n '
  [
    {tool_name:"bash",        pattern:"\\bpwd\\b", severity:"block"},
    {tool_name:"shell",       pattern:"\\bpwd\\b", severity:"block"},
    {tool_name:"local_shell", pattern:"\\bpwd\\b", severity:"block"},
    {tool_name:"execute",     pattern:"\\bpwd\\b", severity:"block"},
    {tool_name:"run_command", pattern:"\\bpwd\\b", severity:"block"},
    {tool_name:"cmd",         pattern:"\\bpwd\\b", severity:"block"}
  ] | map(tojson)
')

# Read current policy_version; if row missing, abort with a clear message.
CURRENT_VERSION=$(docker exec -i "$PG_CID" \
  psql -U agentum -d agentum -tA \
  -c "SELECT policy_version FROM devices WHERE device_id = '$DEVICE_ID';" \
  | tr -d '[:space:]')
[[ -n "$CURRENT_VERSION" ]] || { echo "no devices row for device_id=$DEVICE_ID — enroll it first" >&2; exit 2; }

NEXT_NUM=$(( ${CURRENT_VERSION#v} + 1 ))
NEXT_VERSION="v${NEXT_NUM}"
NOW=$(date -u +"%Y-%m-%dT%H:%M:%S.%3NZ")

echo "seeding policy for device=$DEVICE_ID  ${CURRENT_VERSION} → ${NEXT_VERSION}"

# Build a parameter-style SQL script fed over stdin to avoid quoting hell.
docker exec -i "$PG_CID" psql -U agentum -d agentum -v ON_ERROR_STOP=1 <<SQL
INSERT INTO device_tool_policies (
  policy_id, device_id, policy_version,
  allowed_tools, blocked_tools, allowed_providers, allowed_mcp_servers,
  argument_blocklist, force_non_streaming, created_at, updated_at
) VALUES (
  '$POLICY_ID', '$DEVICE_ID', '$NEXT_VERSION',
  '["*"]', '[]',
  '["openai","anthropic","google"]', '[]',
  \$json\$$ARG_BLOCKLIST_JSON\$json\$,
  0, '$NOW', '$NOW'
);

UPDATE devices
   SET policy_version = '$NEXT_VERSION',
       updated_at     = '$NOW'
 WHERE device_id = '$DEVICE_ID';
SQL

echo "  policy row inserted (policy_id=$POLICY_ID)"
echo "  devices.policy_version → ${NEXT_VERSION}"
echo "  the gateway's heartbeat sync will pick this up within ~30s"
