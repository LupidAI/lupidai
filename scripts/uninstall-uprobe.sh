#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
#  Agentum P.2a uprobe uninstall — clean teardown.
#
#  Reverses what deploy-uprobe.sh did:
#
#    1. Stop systemd service (or kill direct-run pid)
#    2. Detach any lingering BPF uprobe programs via bpftool
#    3. Unpin any BPF maps under /sys/fs/bpf/agentum/
#    4. Remove build artifacts (optional, --clean-build)
#    5. Remove /tmp/agentum-shield.log
#
#  Does NOT touch:
#    - /etc/environment CA env-vars (use e2e-demo-uninstall.sh for full CA
#      reversal + systemd unit removal + /var/lib/agentum cleanup)
#    - The Agentum CA in system trust anchors
#    - The systemd unit file itself
#    - Your central stack
#
#  Usage:
#    sudo ./scripts/uninstall-uprobe.sh                # stop + detach probes
#    sudo ./scripts/uninstall-uprobe.sh --clean-build  # also wipe target/
#    sudo ./scripts/uninstall-uprobe.sh --full         # run e2e-demo-uninstall.sh too
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

CLEAN_BUILD=0
FULL=0
for arg in "$@"; do
    case "$arg" in
        --clean-build) CLEAN_BUILD=1 ;;
        --full)        FULL=1 ;;
        -h|--help)
            sed -n '2,20p' "$0" | sed 's|^#||; s|^ ||'
            exit 0
            ;;
        *) echo "unknown arg: $arg" >&2; exit 2 ;;
    esac
done

log()  { printf "\033[1;34m[uninstall]\033[0m %s\n" "$*"; }
warn() { printf "\033[1;33m[uninstall]\033[0m %s\n" "$*" >&2; }
die()  { printf "\033[1;31m[uninstall]\033[0m %s\n" "$*" >&2; exit 1; }

[[ $(id -u) -eq 0 ]] || die "Run with sudo — detaching BPF programs requires root."

# ── Step 1: stop + disable the daemon ────────────────────────────────────────
log "[1/5] Stopping + disabling agentum-shield..."
if systemctl is-active --quiet agentum-shield.service 2>/dev/null; then
    systemctl stop agentum-shield.service
    log "  systemd service stopped"
elif pgrep -f '/target/release/agentum-shield start' >/dev/null 2>&1; then
    pids=$(pgrep -f '/target/release/agentum-shield start' || true)
    for pid in $pids; do
        log "  killing direct-run agentum-shield pid $pid (SIGTERM; 5s grace)"
        kill "$pid" 2>/dev/null || true
    done
    # 5s grace
    sleep 5
    for pid in $pids; do
        if kill -0 "$pid" 2>/dev/null; then
            warn "  pid $pid didn't exit on SIGTERM; SIGKILLing"
            kill -9 "$pid" 2>/dev/null || true
        fi
    done
else
    log "  nothing running"
fi

# Disable so systemd doesn't auto-restart on next boot / on failure loop.
if systemctl is-enabled --quiet agentum-shield.service 2>/dev/null; then
    systemctl disable agentum-shield.service 2>&1 | sed 's/^/  /' || true
    log "  systemd service disabled"
fi

# Reset the restart counter so a later re-enable starts clean.
systemctl reset-failed agentum-shield.service 2>/dev/null || true

# ── Step 2: detach lingering BPF uprobes ─────────────────────────────────────
log "[2/5] Detaching lingering BPF uprobe programs..."
if command -v bpftool >/dev/null 2>&1; then
    # Find any kprobe-type programs named ssl_* (uprobes register as
    # kprobes in the kernel); detach each.
    # bpftool prints one program per "N: kprobe..." line.
    pids_to_detach=$(bpftool prog show 2>/dev/null \
        | awk '/kprobe.*name ssl_(write|read)(_ex)?_(enter|exit)/ {for(i=1;i<=NF;i++) if($i~/name/) print prev; prev=$1 } {prev=$1}' \
        | sed 's/://g' | sort -u || true)
    if [[ -z "$pids_to_detach" ]]; then
        log "  no SSL_* uprobes registered"
    else
        for pid in $pids_to_detach; do
            # Dropping the program via bpftool requires newer bpftool;
            # the more portable approach is to kill any process holding
            # the link. For Shield-owned programs this is already done
            # by the systemd/direct-run stop above; log any strays.
            warn "  stray BPF program id=$pid — owner likely exited; will be GC'd on kernel GC pass"
        done
    fi
else
    warn "  bpftool not found; skipping BPF detach check (programs auto-GC when owner exits)"
fi

# ── Step 3: unpin any Agentum BPF maps ───────────────────────────────────────
log "[3/5] Unpinning any Agentum BPF maps..."
if [[ -d /sys/fs/bpf/agentum ]]; then
    rm -rf /sys/fs/bpf/agentum
    log "  removed /sys/fs/bpf/agentum"
else
    log "  no pinned maps under /sys/fs/bpf/agentum"
fi

# Remove the staged BPF ELF that deploy-uprobe.sh put in place.
STAGED_BPF_ELF="/usr/local/lib/agentum/agentum-ebpf-uprobe"
if [[ -f "$STAGED_BPF_ELF" ]]; then
    rm -f "$STAGED_BPF_ELF"
    log "  removed $STAGED_BPF_ELF"
fi

# ── Step 4: optional build cleanup ───────────────────────────────────────────
if [[ $CLEAN_BUILD -eq 1 ]]; then
    log "[4/5] --clean-build: removing BPF + shield build artifacts..."
    rm -rf "$REPO_ROOT/crates/agentum-ebpf-uprobe/target" 2>/dev/null || true
    rm -rf "$REPO_ROOT/target/release/agentum-shield" 2>/dev/null || true
    rm -rf "$REPO_ROOT/target/release/agentum-shield.d" 2>/dev/null || true
    log "  removed build outputs"
else
    log "[4/5] (skipping build-artifact cleanup; use --clean-build)"
fi

# ── Step 5: remove direct-run log ────────────────────────────────────────────
log "[5/5] Removing /tmp/agentum-shield.log..."
rm -f /tmp/agentum-shield.log
log "  done"

if [[ $FULL -eq 1 ]]; then
    log ""
    log "--full: also running e2e-demo-uninstall.sh for full CA + state reversal..."
    if [[ -x "$REPO_ROOT/scripts/e2e-demo-uninstall.sh" ]]; then
        "$REPO_ROOT/scripts/e2e-demo-uninstall.sh" --yes
    else
        warn "  scripts/e2e-demo-uninstall.sh not found or not executable"
    fi
fi

log ""
log "Uprobe pipeline uninstalled."
log ""
log "What's still present:"
log "  - /etc/environment CA env vars (use e2e-demo-uninstall.sh to remove)"
log "  - Agentum CA in system trust anchors (same)"
log "  - systemd unit file at /etc/systemd/system/agentum-shield.service"
log "  - /var/lib/agentum/ state dir"
log ""
log "For full teardown: sudo $0 --full"
