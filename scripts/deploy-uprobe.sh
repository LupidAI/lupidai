#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
#  Agentum P.2a uprobe deployment.
#
#  Assumes the build artifacts are ALREADY PRESENT — the deployment
#  target doesn't need a Rust toolchain or internet. This script only
#  verifies the kernel can host the BPF programs, stages the artifacts,
#  starts the service, and smoke-tests the pipeline.
#
#  Build artifacts are produced separately (on a build machine or
#  dev host) via:
#
#    ./scripts/build-shield-artifacts.sh
#
#  which compiles:
#    - crates/agentum-ebpf-uprobe/target/bpfel-unknown-none/release/agentum-ebpf-uprobe
#    - target/release/agentum-shield
#
#  Steps:
#    1. Artifact preflight — both files present + non-empty?
#    2. Kernel preflight — BTF, /sys/fs/bpf mount, cgroup v2
#    3. systemd unit present? (skip install if yes)
#    4. Start the service (systemctl) OR run the binary directly
#    5. Poll for "uprobe pipeline active" in the log (≤ 30s)
#    6. Smoke test — python3 urlopen; verify a `uprobe decision` logged
#
#  Idempotent. Does NOT install Rust, cargo, rustup, or bpf-linker.
#  Does NOT install the CA or systemd unit; those live in
#  scripts/e2e-demo-install.sh + crates/agentum-shield/service/install-shield.sh.
#
#  Usage:
#    sudo ./scripts/deploy-uprobe.sh              # full deploy
#    sudo ./scripts/deploy-uprobe.sh --no-smoke   # skip smoke test
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BPF_ELF="$REPO_ROOT/crates/agentum-ebpf-uprobe/target/bpfel-unknown-none/release/agentum-ebpf-uprobe"
SHIELD_BIN="$REPO_ROOT/target/release/agentum-shield"
SYSTEMD_UNIT="/etc/systemd/system/agentum-shield.service"
# Production staged BPF ELF location — must be readable under systemd's
# ProtectHome=yes + ProtectSystem=strict sandbox. Same convention as
# /usr/local/lib/agentum/agentum-ebpf.o (TC + cgroup program).
STAGED_BPF_ELF="/usr/local/lib/agentum/agentum-ebpf-uprobe"

SKIP_SMOKE=0
for arg in "$@"; do
    case "$arg" in
        --no-smoke) SKIP_SMOKE=1 ;;
        -h|--help)
            sed -n '2,32p' "$0" | sed 's|^#||; s|^ ||'
            exit 0
            ;;
        *) echo "unknown arg: $arg" >&2; exit 2 ;;
    esac
done

log()  { printf "\033[1;34m[deploy]\033[0m %s\n" "$*"; }
warn() { printf "\033[1;33m[deploy]\033[0m %s\n" "$*" >&2; }
die()  { printf "\033[1;31m[deploy]\033[0m %s\n" "$*" >&2; exit 1; }

[[ $(id -u) -eq 0 ]] || die "Run with sudo — starting Shield needs root."

# ── Step 1: artifact preflight ───────────────────────────────────────────────
log "[1/6] Artifact preflight..."
missing=0
if [[ ! -s "$BPF_ELF" ]]; then
    warn "  ✗ BPF ELF missing: $BPF_ELF"
    missing=1
else
    elf_size=$(stat -c %s "$BPF_ELF")
    log "  ✓ BPF ELF present ($elf_size bytes)"
    # Stage into the sandbox-readable production location. The daemon's
    # uprobe_boot prefers this path; falls back to the build output if
    # absent (dev direct-run mode).
    install -d -m 0755 "$(dirname "$STAGED_BPF_ELF")"
    install -m 0644 "$BPF_ELF" "$STAGED_BPF_ELF"
    log "  staged BPF ELF -> $STAGED_BPF_ELF"
fi
if [[ ! -x "$SHIELD_BIN" ]]; then
    warn "  ✗ shield binary missing or not executable: $SHIELD_BIN"
    missing=1
else
    bin_size=$(stat -c %s "$SHIELD_BIN")
    log "  ✓ shield binary present ($bin_size bytes)"
fi
if [[ $missing -eq 1 ]]; then
    cat >&2 <<EOF

  Deployment target is missing build artifacts. Build them on a
  dev/CI machine first, then copy them into place on this target:

    ./scripts/build-shield-artifacts.sh

  (or rsync them from your build host into
   crates/agentum-ebpf-uprobe/target/bpfel-unknown-none/release/ and
   target/release/ respectively.)

EOF
    exit 3
fi

# ── Step 2: kernel preflight ─────────────────────────────────────────────────
log "[2/6] Kernel preflight..."
uname_r=$(uname -r)
log "  kernel $uname_r"

[[ -e /sys/kernel/btf/vmlinux ]] \
    || die "BTF missing at /sys/kernel/btf/vmlinux — kernel must be ≥ 5.10 with CONFIG_DEBUG_INFO_BTF=y"

[[ -e /sys/fs/bpf ]] || {
    log "  /sys/fs/bpf not mounted; mounting..."
    mount -t bpf none /sys/fs/bpf
}

# cgroup v2 is where Shield attaches its governed subtree (B.7).
if [[ ! -e /sys/fs/cgroup/cgroup.controllers ]]; then
    die "cgroup v2 not mounted — kernel must boot with systemd.unified_cgroup_hierarchy=1 (default on modern distros)"
fi

ubpf=$(cat /proc/sys/kernel/unprivileged_bpf_disabled 2>/dev/null || echo 0)
log "  unprivileged_bpf_disabled=$ubpf (root bypasses; sudo is sufficient)"

# ── Step 3: systemd unit check + stage fresh binary ──────────────────────────
log "[3/6] systemd unit check + stage fresh binary..."
USE_SYSTEMD=0
if [[ -f "$SYSTEMD_UNIT" ]]; then
    log "  ✓ $SYSTEMD_UNIT installed"
    USE_SYSTEMD=1

    # The unit's ExecStart= typically points at /usr/local/bin/agentum-shield.
    # Parse the actual path so we work whatever install-shield.sh chose.
    INSTALLED_BIN=$(grep -oE '^ExecStart=\S+' "$SYSTEMD_UNIT" \
        | head -1 | sed 's|^ExecStart=||')
    if [[ -n "$INSTALLED_BIN" && -f "$INSTALLED_BIN" ]]; then
        if [[ "$INSTALLED_BIN" != "$SHIELD_BIN" ]]; then
            # Stage the freshly-built binary to the unit's ExecStart path
            # so systemctl restart picks up our new code. Stop the service
            # first (binary may be held by a running pid).
            if systemctl is-active --quiet agentum-shield.service; then
                systemctl stop agentum-shield.service || true
            fi
            install -m 0755 "$SHIELD_BIN" "$INSTALLED_BIN"
            log "  staged $SHIELD_BIN -> $INSTALLED_BIN ($(stat -c %s "$INSTALLED_BIN") bytes)"
        else
            log "  ExecStart path already points at $SHIELD_BIN; no stage needed"
        fi
    else
        warn "  could not parse ExecStart from $SYSTEMD_UNIT; skipping binary stage"
    fi
else
    warn "  systemd unit not installed — deploy will run the binary directly."
    warn "  For production deployment install the unit via:"
    warn "    crates/agentum-shield/service/install-shield.sh"
fi

# ── Step 4: start the service ────────────────────────────────────────────────
log "[4/6] Starting agentum-shield..."
if [[ $USE_SYSTEMD -eq 1 ]]; then
    if systemctl is-active --quiet agentum-shield.service 2>/dev/null; then
        log "  service already active; restarting to pick up any artifact rebuild"
        systemctl restart agentum-shield.service
    else
        systemctl daemon-reload
        systemctl enable --now agentum-shield.service
    fi
    LOG_SOURCE="journalctl -u agentum-shield.service -n 200 --no-pager"
else
    # Direct-run fallback: background the binary, capture its log.
    # Defaults:
    #   --auto-proxy=false  — DON'T set system-wide HTTPS_PROXY. The
    #                          uprobe path doesn't need redirection;
    #                          it hooks plaintext inside the target
    #                          process. Setting HTTPS_PROXY breaks
    #                          bundled-rustls agents (Codex) because
    #                          they'd route through shield-proxy and
    #                          reject our CA.
    #   --no-intercept      — skip the shield-proxy CA-MITM supervisor.
    #                          Uprobe coverage is agent-agnostic; we
    #                          don't need intercept.sh running.
    #
    # Override with AGENTUM_AUTO_PROXY=true + AGENTUM_ENABLE_INTERCEPT=1
    # if you explicitly want the CA-MITM path too (dual-cover system-CA
    # agents via both CA-MITM AND uprobes — adds proxy latency).
    rm -f /tmp/agentum-shield.log
    gw="${AGENTUM_GATEWAY:-http://localhost:7071}"
    key="${AGENTUM_API_KEY:-agentum-demo-key}"
    proxy_port="${AGENTUM_PROXY_PORT:-7073}"
    mcp_port="${AGENTUM_MCP_PORT:-7072}"

    auto_proxy_flag="--auto-proxy=false"
    [[ "${AGENTUM_AUTO_PROXY:-false}" == "true" ]] && auto_proxy_flag="--auto-proxy=true"

    intercept_flag="--no-intercept"
    [[ "${AGENTUM_ENABLE_INTERCEPT:-0}" == "1" ]] && intercept_flag=""

    log "  direct-run args: --gateway $gw --proxy-port $proxy_port --mcp-port $mcp_port $auto_proxy_flag $intercept_flag"
    nohup sh -c "exec $SHIELD_BIN shield --gateway '$gw' --api-key '$key' --proxy-port $proxy_port --mcp-port $mcp_port $auto_proxy_flag $intercept_flag >> /tmp/agentum-shield.log 2>&1" \
        </dev/null >/dev/null 2>&1 &
    AGENTUM_PID=$!
    log "  launched directly, pid=$AGENTUM_PID, log=/tmp/agentum-shield.log"
    LOG_SOURCE="cat /tmp/agentum-shield.log"
fi

# ── Step 5: wait for "uprobe pipeline active" ────────────────────────────────
log "[5/6] Waiting for uprobe pipeline to come live (≤ 30s)..."
DEADLINE=$(($(date +%s) + 30))
found=0
while [[ $(date +%s) -lt $DEADLINE ]]; do
    if $LOG_SOURCE 2>/dev/null | grep -q "uprobe pipeline active"; then
        log "  ✓ uprobe pipeline active"
        found=1
        break
    fi
    if $LOG_SOURCE 2>/dev/null | grep -q "P.2a uprobe pipeline disabled"; then
        reason=$($LOG_SOURCE 2>/dev/null | grep "P.2a uprobe pipeline disabled" | tail -1)
        warn "  pipeline disabled: $reason"
        warn "  Typical causes: CAP_BPF missing, kernel rejected BPF (verifier error), ELF built on a different kernel"
        found=0
        break
    fi
    sleep 1
done

if [[ $found -eq 0 ]]; then
    warn "  30s timeout reached without 'uprobe pipeline active' OR 'disabled' message."
    warn "  Check logs: $LOG_SOURCE | head -200"
fi

# ── Step 6: smoke test ───────────────────────────────────────────────────────
if [[ $SKIP_SMOKE -eq 1 ]]; then
    log "[6/6] --no-smoke: skipping smoke test"
else
    log "[6/6] Smoke test — python3 HTTPS call..."
    if ! command -v python3 >/dev/null 2>&1; then
        warn "  python3 not installed on this target; skipping smoke"
    else
        python3 -c 'import ssl, urllib.request; urllib.request.urlopen("https://example.com/", context=ssl.create_default_context(), timeout=5).read()' \
            2>/dev/null || warn "  urlopen failed — network may be offline; smoke inconclusive"
        sleep 2
        if $LOG_SOURCE 2>/dev/null | tail -200 | grep -qE 'uprobe decision'; then
            log "  ✓ uprobe decision observed — pipeline end-to-end verified"
        else
            warn "  no 'uprobe decision' in last 200 lines — if the pipeline is 'active' but no"
            warn "  decisions appear, the python3 process may not have hit the governed cgroup"
        fi
    fi
fi

log ""
log "Deployment complete."
log ""
log "Next steps:"
if [[ $USE_SYSTEMD -eq 1 ]]; then
    log "  - Tail logs:     journalctl -u agentum-shield.service -f"
else
    log "  - Tail logs:     tail -f /tmp/agentum-shield.log"
fi
log "  - Verify attach: sudo bpftool prog show | grep -E 'ssl_(write|read)'"
log "  - Verify maps:   sudo bpftool map show | grep -E 'EVENTS|SSL_READ_SCRATCH'"
log "  - Uninstall:     sudo ./scripts/uninstall-uprobe.sh"
