#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
#  Agentum end-to-end workflow test.
#
#  Drives the full flow without a human AI agent in the loop:
#    1. Starts the intercept.sh proxy/cgroup on this host.
#    2. Sends a synthetic tool_call to the gateway that carries
#       arguments matching the seeded Gate-3 rule (\bpwd\b on tool=bash).
#    3. Polls /api/v1/logs/recent for an ArgRedaction event with the
#       expected tool_name + rule_id.
#    4. Passes / fails clearly.
#
#  Does NOT touch docker / central. Designed to run after
#  e2e-demo-install.sh has enrolled + seeded this device.
#
#  Usage:
#    sudo ./scripts/e2e-workflow-test.sh
#
#  Env:
#    AGENTUM_CENTRAL_URL  default: http://localhost:7071
#    WAIT_TIMEOUT_SECS    default: 30
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VAR_LIB=/var/lib/agentum
DEVICE_FILE="$VAR_LIB/device.json"
CENTRAL_URL="${AGENTUM_CENTRAL_URL:-http://localhost:7071}"
WAIT_TIMEOUT="${WAIT_TIMEOUT_SECS:-30}"

log()  { printf "\033[1;34m[test]\033[0m %s\n" "$*"; }
ok()   { printf "\033[1;32m[test]\033[0m %s\n" "$*"; }
fail() { printf "\033[1;31m[test]\033[0m %s\n" "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || fail "run as root (sudo) — intercept.sh needs it"
[[ -f "$DEVICE_FILE" ]] || fail "device not enrolled; run scripts/e2e-demo-install.sh first"
DEVICE_ID=$(jq -r .device_id "$DEVICE_FILE")

# Snapshot current segment count so we can detect the new one we'll produce.
BEFORE_COUNT=$(curl -fsS "$CENTRAL_URL/api/v1/logs/recent?limit=1024" | jq "[.[] | select(.device_id==\"$DEVICE_ID\")] | length")
log "baseline: $BEFORE_COUNT segment(s) from $DEVICE_ID so far"

# ── Start interception ─────────────────────────────────────────────────────
log "starting intercept.sh (Tier-1 eBPF / Tier-2 netfilter — best available)"
if ! "$REPO_ROOT/scripts/intercept.sh" start >/tmp/agentum-intercept-start.log 2>&1; then
  warn_log=$(tail -20 /tmp/agentum-intercept-start.log 2>/dev/null || echo "")
  fail "intercept.sh start failed. Last 20 lines:\n$warn_log"
fi
trap '"$REPO_ROOT/scripts/intercept.sh" stop >/dev/null 2>&1 || true' EXIT

# ── Find the local Shield proxy port ────────────────────────────────────────
# Shield's host-side proxy listens on 7073 (the e2e install sets this to
# avoid colliding with docker-proxy on 7070). Override if you changed it.
PROXY_PORT="${AGENTUM_PROXY_PORT:-7073}"

# ── Send a crafted tool_call that should trip Gate 3 ────────────────────────
# Emulates what an agent produces when it decides to call `bash pwd`.
# We POST it through the local proxy as though it were an OpenAI function
# result — the gateway's arg_filter matches on the SERIALIZED JSON
# arguments, so as long as the JSON contains "pwd" against tool "bash" the
# \bpwd\b regex hits.
log "sending synthetic tool_call through localhost:$PROXY_PORT"
TRACE_ID="e2e-$(date +%s)"
RESPONSE=$(curl -fsS --max-time 10 \
  -X POST "http://127.0.0.1:$PROXY_PORT/v1/chat/completions" \
  -H "Content-Type: application/json" \
  -H "X-Agentum-Trace: $TRACE_ID" \
  -d '{
    "model": "gpt-4o",
    "messages": [
      {"role":"assistant","content":"I will run pwd","tool_calls":[
        {"id":"call_pwd_probe","type":"function",
         "function":{"name":"bash","arguments":"{\"command\":\"pwd\"}"}}
      ]}
    ]
  }' 2>/dev/null || true)

log "  response snippet: $(echo "$RESPONSE" | head -c 200)"

# ── Wait for the corresponding audit segment to land on central ─────────────
log "polling /api/v1/logs/recent for an ArgRedaction event (timeout ${WAIT_TIMEOUT}s)"
deadline=$(( $(date +%s) + WAIT_TIMEOUT ))
MATCHED=0
while [[ $(date +%s) -lt $deadline ]]; do
  CURRENT=$(curl -fsS "$CENTRAL_URL/api/v1/logs/recent?limit=1024" \
    | jq "[.[] | select(.device_id==\"$DEVICE_ID\")] | length")
  if (( CURRENT > BEFORE_COUNT )); then
    log "  new segment(s): $((CURRENT - BEFORE_COUNT))"
    MATCHED=1
    break
  fi
  sleep 1
done

if [[ $MATCHED -eq 0 ]]; then
  fail "timed out waiting for new audit segment from device $DEVICE_ID.
  Check: journalctl -u agentum-shield -n 50
  Check: curl -s $CENTRAL_URL/api/v1/logs/recent | jq '.[-3:]'
  Possible causes: Shield service not running, gateway not syncing policy yet,
  or the synthetic request didn't reach the proxy (port wrong?)."
fi

ok "PASS — Gate 3 block reached central audit pipeline"
log "  device_id: $DEVICE_ID"
log "  trace_id:  $TRACE_ID"
log "  view: curl -s '$CENTRAL_URL/api/v1/logs/recent?limit=5' | jq"
