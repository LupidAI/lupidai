#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
#  e2e-v2c-test.sh — end-to-end V.2c process-rule distribution test.
#
#  Flow:
#    1. kill any prior shield + clear stale policy state
#    2. mint enrollment key
#    3. launch shield (enforce mode) — it enrolls + starts PolicyPuller
#    4. wait for enrollment + extract agent_id from the log
#    5. seed `bash pwd` rule into device_process_rules + publish manifest
#    6. wait for endpoint puller to apply the manifest
#    7. run `bash -c 'pwd'` and assert exit=137 (SIGKILL)
#
#  Usage:
#    sudo ./scripts/e2e-v2c-test.sh
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SHIELD_BIN="$REPO_ROOT/target/release/agentum-shield"
LOG="/tmp/agentum-shield.log"
CENTRAL="${AGENTUM_CENTRAL_URL:-http://localhost:7071}"
POLICY_DIR="/var/lib/agentum/policy"
WAIT_ENROLL_SECS=20
WAIT_APPLY_SECS=45

log() { printf "\033[1;34m[v2c-test]\033[0m %s\n" "$*"; }
die() { printf "\033[1;31m[v2c-test]\033[0m %s\n" "$*" >&2; exit 1; }

[[ $(id -u) -eq 0 ]] || die "run with sudo (shield needs CAP_BPF)"
[[ -x "$SHIELD_BIN" ]] || die "$SHIELD_BIN not found — run scripts/build-shield-artifacts.sh first"

log "step 1: stop any running shield + clear stale policy state"
pkill -f 'agentum-shield shield' 2>/dev/null || true
sleep 2
rm -rf "$POLICY_DIR" 2>/dev/null || true
# Remove any YAML fallback from previous runs so we verify the central path.
rm -f /etc/agentum/process-rules.yaml

log "step 2: mint enrollment API key via $CENTRAL"
REAL_USER="${SUDO_USER:-$(logname 2>/dev/null || echo "$USER")}"
KEY=$(sudo -u "$REAL_USER" "$REPO_ROOT/scripts/dev-register-agent.sh" --raw)
[[ -n "$KEY" ]] || die "failed to mint API key"
log "✓ minted key (${#KEY} chars)"

log "step 3: launch shield in enforce mode (log → $LOG)"
rm -f "$LOG"
touch "$LOG"
chmod 0666 "$LOG"
nohup env \
    AGENTUM_CENTRAL_URL="$CENTRAL" \
    AGENTUM_SHIELD_MODE=enforce \
    AGENTUM_POLICY_POLL_SECS=10 \
    "$SHIELD_BIN" shield \
        --gateway "$CENTRAL" \
        --api-key "$KEY" \
        --proxy-port 7073 \
        --mcp-port 7072 \
        --no-intercept \
    >> "$LOG" 2>&1 &
SHIELD_PID=$!
disown
log "✓ shield pid=$SHIELD_PID"

log "step 4: wait for device enrollment (up to ${WAIT_ENROLL_SECS}s)"
AGENT_ID=""
for _ in $(seq 1 "$WAIT_ENROLL_SECS"); do
    if ! pgrep -f 'agentum-shield shield' >/dev/null 2>&1; then
        tail -40 "$LOG" >&2; die "shield died during enrollment"
    fi
    # Read the log directly (no pipe, no pipefail chain) — assign the
    # match via bash's =~. No subshell for extraction means BASH_REMATCH
    # survives; no command-substitution means no errexit interference.
    while IFS= read -r _line || [[ -n $_line ]]; do
        if [[ $_line =~ agent_id=([0-9a-fA-F-]+) ]]; then
            AGENT_ID="${BASH_REMATCH[1]}"
            break
        fi
    done < "$LOG"
    [[ -n "$AGENT_ID" ]] && break
    sleep 1
done
[[ -n "$AGENT_ID" ]] || {
    log "no agent_id extracted — log tail:"
    tail -40 "$LOG" >&2
    die "enrollment never completed"
}
log "✓ enrolled: agent_id=$AGENT_ID"

log "step 5: seed process rule + publish manifest (device=$AGENT_ID)"
DEV_API_KEY="$KEY" sudo -u "$REAL_USER" env DEV_API_KEY="$KEY" \
    "$REPO_ROOT/scripts/e2e-seed-process-rule.sh" "$AGENT_ID"

log "step 6: wait for puller to apply manifest (up to ${WAIT_APPLY_SECS}s)"
deadline=$(( $(date +%s) + WAIT_APPLY_SECS ))
applied=0
while (( $(date +%s) < deadline )); do
    if ! kill -0 "$SHIELD_PID" 2>/dev/null; then
        tail -60 "$LOG" >&2; die "shield died waiting for manifest"
    fi
    if grep -q 'V.2c.1: policy applied\|process rules swapped from manifest' "$LOG"; then
        applied=1
        break
    fi
    sleep 2
done
(( applied == 1 )) || { tail -60 "$LOG" >&2; die "manifest never applied after ${WAIT_APPLY_SECS}s"; }
log "✓ manifest applied + rules swapped into ArcSwap"

log "step 7: run bash -c 'pwd' (expect SIGKILL, exit=137)"
set +e
bash -c 'pwd'
ec=$?
set -e
log "→ exit=$ec"

if [[ $ec -eq 137 ]]; then
    log "🟢 V.2c BLOCKED — central-seeded process rule SIGKILLed bash (exit=137)"
    exit 0
else
    log "🔴 NOT BLOCKED — expected exit=137, got $ec"
    grep -E 'exec_consumer|process.rule|SIGKILL|policy.puller|V\.2' "$LOG" | tail -30 >&2 || true
    exit 1
fi
