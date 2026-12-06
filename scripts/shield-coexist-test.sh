#!/usr/bin/env bash
# shield-coexist-test.sh — automated peer-coexistence integration test.
#
# Shield's Phase B.6 promise is that its netfilter rules live in their
# own namespace (`table inet agentum_shield` for nft; `AGENTUM_SHIELD`
# chain for iptables-legacy) and never touch peer products' state.
# This script proves that end-to-end by:
#
#   1. Simulating a peer product. For nft: create
#      `table inet fake_peer_edr` with a sentinel rule. For iptables-
#      legacy: create chain FAKE_PEER_EDR with a sentinel rule.
#   2. Installing Shield's Tier 2 rules via
#      `agentum-shield netfilter install`.
#   3. Asserting the peer's rules are still present and byte-identical
#      to their pre-install state.
#   4. Uninstalling Shield.
#   5. Asserting the peer is still present AND Shield's table/chain is
#      gone.
#   6. Cleaning up the peer fixture.
#
# Exit codes:
#   0  — coexistence verified (peer untouched across install+uninstall)
#   1  — Shield's install or uninstall failed
#   2  — peer rules were mutated by Shield (coexistence failure)
#   3  — preflight missing; host can't run the test
#
# Usage:
#   sudo ./scripts/shield-coexist-test.sh [nft|iptables|auto]
#
# Runs against whichever backend preflight picks when called with `auto`
# (the default). Forcing a backend is useful in CI to exercise each
# path on the same host.

set -uo pipefail

if [[ -t 1 ]]; then
    G='\033[0;32m'; R='\033[0;31m'; Y='\033[1;33m'; C='\033[0;36m'; B='\033[1m'; N='\033[0m'
else
    G=''; R=''; Y=''; C=''; B=''; N=''
fi

section() { printf "\n${B}── %s ──${N}\n" "$1"; }
pass() { printf "  ${G}✓${N} %s\n" "$1"; }
fail() { printf "  ${R}✗${N} %s\n" "$1"; EXIT_CODE=2; }
info() { printf "  ${C}·${N} %s\n" "$1"; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ $EUID -ne 0 ]]; then
    echo "error: run as root (sudo)" >&2
    exit 3
fi

LAUNCHER_BIN=""
if [[ -x "$ROOT_DIR/target/debug/agentum-shield" ]]; then
    LAUNCHER_BIN="$ROOT_DIR/target/debug/agentum-shield"
elif [[ -x "$ROOT_DIR/target/release/agentum-shield" ]]; then
    LAUNCHER_BIN="$ROOT_DIR/target/release/agentum-shield"
else
    echo "error: agentum-shield binary not found; cargo build first" >&2
    exit 3
fi

REQUESTED="${1:-auto}"

# ── Discover which backend Shield would use ────────────────────────────────
section "preflight"
BACKEND_LINE="$("$LAUNCHER_BIN" netfilter status 2>/dev/null | head -1)"
case "$BACKEND_LINE" in
    *"nft"*) DETECTED="nft" ;;
    *"iptables-legacy"*) DETECTED="iptables" ;;
    *) DETECTED="none" ;;
esac

case "$REQUESTED" in
    auto) BACKEND="$DETECTED" ;;
    nft|iptables) BACKEND="$REQUESTED" ;;
    *) echo "error: first arg must be one of: auto, nft, iptables" >&2; exit 3 ;;
esac

if [[ "$BACKEND" == "none" ]]; then
    echo "error: no netfilter backend available on this host" >&2
    exit 3
fi

info "preflight detected: $DETECTED"
info "test will run against: $BACKEND"

EXIT_CODE=0
STATE_FILE="/tmp/shield-coexist-state.json"

# ── Cleanup on any exit so the host is never left with fixture state ───────
cleanup() {
    "$LAUNCHER_BIN" netfilter uninstall \
        --backend "$BACKEND" \
        --state-file "$STATE_FILE" 2>/dev/null || true
    rm -f "$STATE_FILE"
    # Remove the peer fixture we created (idempotent; ignored if absent)
    if [[ "$BACKEND" == "nft" ]]; then
        nft delete table inet fake_peer_edr 2>/dev/null || true
    else
        iptables -D OUTPUT -j FAKE_PEER_EDR 2>/dev/null || true
        iptables -F FAKE_PEER_EDR 2>/dev/null || true
        iptables -X FAKE_PEER_EDR 2>/dev/null || true
    fi
}
trap cleanup EXIT

# ── Phase 1: install the peer fixture ─────────────────────────────────────
section "phase 1: install peer-product fixture"
if [[ "$BACKEND" == "nft" ]]; then
    # Minimal nft table with one filter chain + sentinel rule that
    # matches an impossible port so it has no real effect on host traffic.
    nft -f - <<'EOF'
table inet fake_peer_edr {
    chain edr_output {
        type filter hook output priority filter; policy accept;
        meta mark 0xdeadbeef drop
    }
}
EOF
    if nft list table inet fake_peer_edr 2>/dev/null | grep -q "0xdeadbeef"; then
        pass "peer nft table installed"
    else
        echo "failed to install peer fixture" >&2
        exit 1
    fi
    # Capture a hash of the peer's rules so we can compare byte-exactly later.
    PEER_BEFORE="$(nft list table inet fake_peer_edr 2>/dev/null | sha256sum | awk '{print $1}')"
else
    iptables -N FAKE_PEER_EDR 2>/dev/null || true
    iptables -F FAKE_PEER_EDR
    iptables -A FAKE_PEER_EDR -m mark --mark 0xdeadbeef -j DROP
    iptables -A OUTPUT -j FAKE_PEER_EDR
    if iptables -L FAKE_PEER_EDR -n 2>/dev/null | grep -q "0xdeadbeef"; then
        pass "peer iptables chain installed"
    else
        echo "failed to install peer fixture" >&2
        exit 1
    fi
    PEER_BEFORE="$(iptables-save -t filter 2>/dev/null \
                   | grep -E 'FAKE_PEER_EDR' | sort | sha256sum | awk '{print $1}')"
fi
info "peer hash (before Shield install): $PEER_BEFORE"

# ── Phase 2: install Shield ───────────────────────────────────────────────
section "phase 2: install Shield Tier 2 rules"
if ! "$LAUNCHER_BIN" netfilter install \
        --proxy-port 7073 \
        --agent-uid 1000 \
        --backend "$BACKEND" \
        --state-file "$STATE_FILE" 2>&1 | tail -3; then
    echo "Shield install failed" >&2
    EXIT_CODE=1
fi

# ── Phase 3: verify peer unchanged ───────────────────────────────────────
section "phase 3: verify peer untouched after Shield install"
if [[ "$BACKEND" == "nft" ]]; then
    PEER_AFTER="$(nft list table inet fake_peer_edr 2>/dev/null | sha256sum | awk '{print $1}')"
else
    PEER_AFTER="$(iptables-save -t filter 2>/dev/null \
                  | grep -E 'FAKE_PEER_EDR' | sort | sha256sum | awk '{print $1}')"
fi

if [[ "$PEER_BEFORE" == "$PEER_AFTER" ]]; then
    pass "peer hash unchanged after Shield install ($PEER_AFTER)"
else
    fail "peer was mutated by Shield install — coexistence FAILURE"
    info "  before: $PEER_BEFORE"
    info "  after:  $PEER_AFTER"
fi

# Also verify Shield's own rules ARE present (install actually worked).
if [[ "$BACKEND" == "nft" ]]; then
    if nft list table inet agentum_shield 2>/dev/null | grep -q 'dport 443'; then
        pass "Shield nft table is present and populated"
    else
        fail "Shield install claimed success but table inet agentum_shield is missing"
    fi
else
    if iptables -L AGENTUM_SHIELD -n 2>/dev/null | grep -q '443'; then
        pass "Shield AGENTUM_SHIELD chain is present and populated"
    else
        fail "Shield install claimed success but AGENTUM_SHIELD chain is missing"
    fi
fi

# ── Phase 4: uninstall Shield ────────────────────────────────────────────
section "phase 4: uninstall Shield"
if ! "$LAUNCHER_BIN" netfilter uninstall \
        --backend "$BACKEND" \
        --state-file "$STATE_FILE" 2>&1 | tail -3; then
    echo "Shield uninstall failed" >&2
    EXIT_CODE=1
fi

# ── Phase 5: verify peer STILL untouched + Shield's rules gone ──────────
section "phase 5: verify peer untouched AND Shield gone"
if [[ "$BACKEND" == "nft" ]]; then
    PEER_FINAL="$(nft list table inet fake_peer_edr 2>/dev/null | sha256sum | awk '{print $1}')"
else
    PEER_FINAL="$(iptables-save -t filter 2>/dev/null \
                  | grep -E 'FAKE_PEER_EDR' | sort | sha256sum | awk '{print $1}')"
fi
if [[ "$PEER_BEFORE" == "$PEER_FINAL" ]]; then
    pass "peer hash still unchanged after Shield uninstall"
else
    fail "peer was mutated by Shield uninstall — coexistence FAILURE"
fi

if [[ "$BACKEND" == "nft" ]]; then
    if nft list table inet agentum_shield 2>/dev/null | grep -q '.'; then
        fail "Shield nft table persisted after uninstall"
    else
        pass "Shield nft table fully removed"
    fi
else
    if iptables -L AGENTUM_SHIELD -n 2>/dev/null | grep -q '.'; then
        fail "Shield AGENTUM_SHIELD chain persisted after uninstall"
    else
        pass "Shield AGENTUM_SHIELD chain fully removed"
    fi
fi

# ── summary ─────────────────────────────────────────────────────────────
section "summary"
if (( EXIT_CODE == 0 )); then
    printf "  ${G}${B}COEXISTENCE VERIFIED${N} — peer product state byte-identical before, during, and after Shield.\n"
else
    printf "  ${R}${B}COEXISTENCE FAILURE${N} — see failures above.\n"
fi
exit $EXIT_CODE
