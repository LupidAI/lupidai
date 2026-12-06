#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
#  R11 (issue #11 / WS6) — endpoint engine lifecycle end to end, on a REAL
#  root + systemd Linux host (CI runner VM or a lab box):
#
#    install (one command, token only) → enrol → restart (no re-enrol) →
#    upgrade V1 → V2 with HTTPS probed throughout → uninstall (nothing left)
#
#  Preconditions (the CI workflow sets these up):
#    * central running at $CENTRAL, with AGENTUM_ENGINE_DIST_DIR holding the
#      V1 and V2 bundles for this host's arch, AGENTUM_PUBLIC_API_URL=$CENTRAL
#      and a persisted AGENTUM_POLICY_PUBLISHER_KEY_HEX;
#    * AGENTUM_OPERATOR_SECRET_HEX = central's operator secret; psql can reach
#      central's Postgres ($DATABASE_URL);
#    * V1 < V2 (engine version order), run as root.
#
#  Exits non-zero when any check fails; prints a PASS/FAIL line per check.
# ─────────────────────────────────────────────────────────────────────────────
set -uo pipefail

CENTRAL="${CENTRAL:-http://127.0.0.1:7071}"
V1="${V1:?set V1 (installed first)}"
V2="${V2:?set V2 (upgrade target, newer than V1)}"
PROBE_URL="${PROBE_URL:-https://example.com/}"
PROBE_USER="${PROBE_USER:-nobody}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
API="python3 $HERE/engine_lifecycle_api.py"
WORK="$(mktemp -d)"
STATE="$WORK/state.json"
FAILS=0

pass() { echo "PASS $*"; }
fail() { echo "FAIL $*"; FAILS=$((FAILS + 1)); }
check() { local msg="$1"; shift; if "$@"; then pass "$msg"; else fail "$msg"; fi; }
section() { echo; echo "=== $*"; }

[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 2; }
export CENTRAL

probe_https() {  # → HTTP status from a NON-root process (REDIRECT scope)
    runuser -u "$PROBE_USER" -- curl -s -m 8 -o /dev/null -w '%{http_code}' "$PROBE_URL" 2>/dev/null || echo 000
}

wait_for() {  # secs cmd... — poll until cmd succeeds
    local secs="$1"; shift
    local end=$((SECONDS + secs))
    while ((SECONDS < end)); do "$@" && return 0; sleep 2; done
    return 1
}

device_field() { $API device "$STATE" | python3 -c "import json,sys; print(json.load(sys.stdin).get('$1') or '')"; }
device_version_is() { [[ "$(device_field engine_version)" == "$1" ]]; }

section "central setup (tenant, endpoint project → lpe1 token, signed manifest)"
$API setup > "$STATE" || { echo "setup failed" >&2; exit 1; }
TOKEN="$(python3 -c "import json; print(json.load(open('$STATE'))['token'])")"
check "project create returned an lpe1 token" test "${TOKEN:0:5}" = "lpe1."

section "baseline HTTPS (no engine)"
BASE_CODE="$(probe_https)"
check "baseline HTTPS works ($BASE_CODE)" test "$BASE_CODE" = 200

section "install $V1 with ONLY the token"
curl -fsSL "$CENTRAL/engine/install.sh" -o "$WORK/install.sh"
check "installer refuses plain http without --insecure-http" \
    bash -c "! sh '$WORK/install.sh' --token '$TOKEN' >/dev/null 2>&1"
sh "$WORK/install.sh" --token "$TOKEN" --insecure-http --version "$V1" > "$WORK/install.log" 2>&1
check "one-command install exits 0" test $? -eq 0 || tail -30 "$WORK/install.log"
check "service active" wait_for 60 systemctl is-active --quiet agentum-shield
check "device enrolled and reporting $V1" wait_for 180 device_version_is "$V1"
check "no shared service secret on the host" bash -c "! grep -q SERVICE_SECRET /etc/default/agentum-shield"
check "per-device key persisted 0600" bash -c '[[ "$(stat -c %a /var/lib/agentum/.agentum/device_key.json)" == 600 ]]'
check "Tier 2 REDIRECT table installed" bash -c "nft list table inet agentum_shield >/dev/null 2>&1 || iptables -t nat -S 2>/dev/null | grep -q AGENTUM"
check "data plane listening on :7073" wait_for 60 bash -c "exec 3<>/dev/tcp/127.0.0.1/7073"
if journalctl -u agentum-shield --no-pager | grep -q "Tier 1 active"; then
    pass "Tier 1 eBPF redirect attached"
else
    echo "NOTE Tier 1 not active on this host:"; journalctl -u agentum-shield --no-pager | grep -E "Tier 1|tier1_blocker" | tail -5
fi
CODE="$(probe_https)"
check "HTTPS through the engine works ($CODE)" test "$CODE" = 200

section "restart: resumes from the device key, never re-enrols"
SINCE="$(date '+%Y-%m-%d %H:%M:%S')"
systemctl restart agentum-shield
check "service active after restart" wait_for 60 systemctl is-active --quiet agentum-shield
sleep 10
check "restart resumed from the device key" \
    bash -c "journalctl -u agentum-shield --since '$SINCE' --no-pager | grep -q 'resumed from the device key'"
check "no ENROLLMENT FAILED after restart" \
    bash -c "! journalctl -u agentum-shield --since '$SINCE' --no-pager | grep -q 'ENROLLMENT FAILED'"
CODE="$(probe_https)"
check "HTTPS works after restart ($CODE)" test "$CODE" = 200

section "upgrade $V1 → $V2 with HTTPS probed every 0.5 s"
$API policy "$STATE" "$V2" > /dev/null
( while :; do echo "$(date +%s.%N) $(probe_https)"; sleep 0.5; done ) > "$WORK/probe.log" 2>&1 &
PROBE_PID=$!
UP_OUT="$(agentum-shield upgrade --insecure-http 2>&1)"; UP_RC=$?
sleep 15
kill "$PROBE_PID" 2>/dev/null; wait "$PROBE_PID" 2>/dev/null
echo "$UP_OUT" | tail -3
if [[ $UP_RC -eq 0 ]] && grep -q '^upgraded:' <<<"$UP_OUT"; then
    pass "upgrade reported success"
else
    fail "upgrade reported success (rc=$UP_RC)"
fi
check "device now reports $V2" wait_for 180 device_version_is "$V2"
TOTAL="$(wc -l < "$WORK/probe.log")"
BAD="$(awk '$2 != 200' "$WORK/probe.log" | wc -l)"
echo "probe: $TOTAL requests, $BAD not 200 during the upgrade window"
check "HTTPS never left broken: last probes OK" bash -c "tail -n 3 '$WORK/probe.log' | awk '\$2 != 200 {bad=1} END {exit bad}'"
check "HTTPS disruption bounded (≤ 20 failed probes ≈ 10 s)" test "$BAD" -le 20
check "REDIRECT rules survived the upgrade" bash -c "nft list table inet agentum_shield >/dev/null 2>&1 || iptables -t nat -S 2>/dev/null | grep -q AGENTUM"
check "upgrade did not re-enrol" \
    bash -c "! journalctl -u agentum-shield --since '$SINCE' --no-pager | grep -q 'ENROLLMENT FAILED'"

section "uninstall --purge leaves nothing behind"
bash /usr/local/share/agentum/install-shield.sh --uninstall --purge > "$WORK/uninstall.log" 2>&1
check "uninstall exits 0" test $? -eq 0
check "unit removed" test ! -e /etc/systemd/system/agentum-shield.service
check "binaries removed" bash -c "! ls /usr/local/bin/agentum-shield* >/dev/null 2>&1"
check "lib + share removed" bash -c "[[ ! -e /usr/local/lib/agentum && ! -e /usr/local/share/agentum ]]"
check "state + env file purged" bash -c "[[ ! -e /var/lib/agentum && ! -e /etc/default/agentum-shield ]]"
check "nft table removed" bash -c "! nft list table inet agentum_shield >/dev/null 2>&1"
check "no iptables AGENTUM chains left" bash -c "! iptables -t nat -S 2>/dev/null | grep -q AGENTUM"
CODE="$(probe_https)"
check "HTTPS works after uninstall ($CODE)" test "$CODE" = 200

echo
if ((FAILS > 0)); then
    echo "ENGINE LIFECYCLE: $FAILS check(s) FAILED"
    journalctl -u agentum-shield --no-pager | tail -60 || true
    exit 1
fi
echo "ENGINE LIFECYCLE: all checks passed"
