#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
#  V.2c — Seed the canonical V.2b process-exec rule (block `bash pwd`) into
#  device_process_rules for one device, then publish the signed policy
#  manifest so the endpoint's policy puller swaps the rule into its live
#  ArcSwap<Vec<ProcessRule>> on the next tick.
#
#  This is the V.2c counterpart to scripts/e2e-seed-policy.sh (Gate-3
#  argument_blocklist). Same direct-SQL approach — the admin API
#  `/api/v1/devices/:id/policy` path requires an HMAC-signed
#  X-Agentum-Operator header that's fragile to construct in bash.
#
#  Schema reference (see migrations/037_device_process_rules.sql):
#    device_process_rules(rule_id, device_id, exe_pattern, argv_pattern,
#                         mode, alert_label, created_at, updated_at)
#
#  After the INSERT, the script POSTs to
#  /api/v1/policy/publish_process_rules (admin router) so the signed
#  manifest picks up the new DB rows on the NEXT manifest fetch. The
#  endpoint's heartbeat-detected version bump triggers the puller's
#  tick + ArcSwap swap within ~15-30s.
#
#  Usage:
#    e2e-seed-process-rule.sh <device_id>
#
#  Env:
#    AGENTUM_POSTGRES_CONTAINER  default: discovered via docker compose
#    CENTRAL_URL                 default: http://localhost:7070
#    DEV_API_KEY                 admin API key for /policy/publish_process_rules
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

CENTRAL_URL="${CENTRAL_URL:-http://localhost:7070}"

# V.2c canonical seed: block `bash pwd` across the two most common shell
# exe paths the canonical demo exercises. Word-boundary regex avoids
# false positives on `passwd` / `rootpwd`.
RULE_ID_BASH=$(uuidgen 2>/dev/null || python3 -c 'import uuid;print(uuid.uuid4())')
RULE_ID_SH=$(uuidgen 2>/dev/null || python3 -c 'import uuid;print(uuid.uuid4())')
NOW=$(date -u +"%Y-%m-%dT%H:%M:%S.%3NZ")

# Confirm the device row exists — identical guard to e2e-seed-policy.sh.
CURRENT_VERSION=$(docker exec -i "$PG_CID" \
  psql -U agentum -d agentum -tA \
  -c "SELECT policy_version FROM devices WHERE device_id = '$DEVICE_ID';" \
  | tr -d '[:space:]')
[[ -n "$CURRENT_VERSION" ]] || {
  echo "no devices row for device_id=$DEVICE_ID — enroll it first" >&2
  exit 2
}

NEXT_NUM=$(( ${CURRENT_VERSION#v} + 1 ))
NEXT_VERSION="v${NEXT_NUM}"

echo "V.2c seeding process rules for device=$DEVICE_ID  ${CURRENT_VERSION} → ${NEXT_VERSION}"

docker exec -i "$PG_CID" psql -U agentum -d agentum -v ON_ERROR_STOP=1 <<SQL
INSERT INTO device_process_rules
  (rule_id, device_id, exe_pattern, argv_pattern, mode, alert_label,
   created_at, updated_at)
VALUES
  ('$RULE_ID_BASH', '$DEVICE_ID', '*/bash', '\\bpwd\\b', 'block',
   'codex_shell_pwd', '$NOW', '$NOW'),
  ('$RULE_ID_SH',   '$DEVICE_ID', '*/sh',   '\\bpwd\\b', 'block',
   'codex_shell_pwd', '$NOW', '$NOW');

-- Bump devices.policy_version so the heartbeat detects the change +
-- triggers the endpoint's policy-puller tick. Same mechanism
-- scripts/e2e-seed-policy.sh uses for Gate-3 rules.
UPDATE devices
   SET policy_version = '$NEXT_VERSION',
       updated_at     = '$NOW'
 WHERE device_id = '$DEVICE_ID';
SQL

echo "  rows inserted: rule_id=$RULE_ID_BASH + rule_id=$RULE_ID_SH"
echo "  devices.policy_version → ${NEXT_VERSION}"

# V.2c — publish the signed manifest carrying the new rules. The
# policy_distribution admin router drains `device_process_rules` into
# a PolicyBundleBody, JSON-encodes, and signs through the existing
# ed25519 pipeline. Endpoint picks it up on next manifest tick.
if [[ -n "${DEV_API_KEY:-}" ]]; then
  echo "  publishing signed manifest via ${CENTRAL_URL}/api/v1/policy/publish_process_rules"
  if curl -fsS -X POST \
       -H "X-Api-Key: ${DEV_API_KEY}" \
       -H "Content-Type: application/json" \
       "${CENTRAL_URL}/api/v1/policy/publish_process_rules" > /tmp/v2c-publish.json; then
    echo "  published: $(cat /tmp/v2c-publish.json)"
  else
    echo "  WARN: publish_process_rules returned non-2xx — check central logs" >&2
  fi
else
  echo "  DEV_API_KEY unset — skipping manifest publish; endpoint will pick up on next scheduled poll"
fi

echo "  endpoint will swap rules into ArcSwap within ~5-30s (poll interval)"
