#!/usr/bin/env bash
# shield-validate.sh — one-click Shield validation for Linux endpoints.
#
# Walks the same checklist as the Rust preflight (`platform/linux_preflight.rs`)
# plus the attach + bypass test battery. Can be run before install (dry-run,
# no root), or after install (with sudo) to exercise kernel-level enforcement
# end-to-end and print PASS/FAIL for each phase.
#
# Usage:
#   ./scripts/shield-validate.sh preflight     # read-only checks, no sudo
#   sudo ./scripts/shield-validate.sh attach   # preflight + intercept start
#   sudo ./scripts/shield-validate.sh bypass   # run bypass attempts against running Shield
#   sudo ./scripts/shield-validate.sh all      # preflight + attach + bypass + cleanup
#   sudo ./scripts/shield-validate.sh cleanup  # stop Shield + remove all state
#
# Exit codes:
#   0  — all phases passed
#   1  — a blocking preflight check failed
#   2  — attach failed
#   3  — at least one bypass attempt reached upstream (security failure)
#   4  — invalid usage
#
# This script is the **operator-facing twin** of the in-Rust preflight. If you
# add a check to one, add it to the other. See crates/agentum-shield/src/
# platform/linux_preflight.rs.

set -uo pipefail

# ── colors ──────────────────────────────────────────────────────────────────
if [[ -t 1 ]]; then
    R='\033[0;31m'; G='\033[0;32m'; Y='\033[1;33m'; C='\033[0;36m'; B='\033[1m'; N='\033[0m'
else
    R=''; G=''; Y=''; C=''; B=''; N=''
fi

PASS_COUNT=0
FAIL_COUNT=0
WARN_COUNT=0
TIER1_BLOCKERS=0   # eBPF tier unavailable (non-fatal — falls back to Tier 2)
TIER2_BLOCKERS=0   # iptables tier unavailable (Shield cannot start)
SECURITY_FAIL=0    # any bypass attempt reached upstream — graver than a normal fail
ACTIVE_TIER=""     # set by phase_attach so phase_bypass knows what to expect

pass()      { printf "  ${G}✓${N} %s\n" "$1"; PASS_COUNT=$((PASS_COUNT+1)); }
# fail_tier1 and fail_tier2 mirror CheckScope::Tier1Only vs Tier2Blocking in
# linux_preflight.rs. Keep them in sync.
fail_tier1(){ printf "  ${Y}✗${N} %s ${C}(tier1-only)${N}\n" "$1"; [[ -n "${2:-}" ]] && printf "    ${C}→${N} %s\n" "$2"; TIER1_BLOCKERS=$((TIER1_BLOCKERS+1)); FAIL_COUNT=$((FAIL_COUNT+1)); }
fail_tier2(){ printf "  ${R}✗${N} %s ${R}(blocking)${N}\n" "$1"; [[ -n "${2:-}" ]] && printf "    ${C}→${N} %s\n" "$2"; TIER2_BLOCKERS=$((TIER2_BLOCKERS+1)); FAIL_COUNT=$((FAIL_COUNT+1)); }
# fail_security: used by bypass phase when a user-space evasion attempt reaches
# the real upstream. This is strictly worse than a Tier 2 blocker: it means
# Shield loaded but enforcement has a hole. Separate counter so `all` can
# exit with a distinct code (3) for security regressions.
fail_security() { printf "  ${R}✗ BYPASS:${N} %s\n" "$1"; [[ -n "${2:-}" ]] && printf "    ${C}→${N} %s\n" "$2"; SECURITY_FAIL=1; FAIL_COUNT=$((FAIL_COUNT+1)); }
warn()      { printf "  ${Y}⚠${N} %s\n" "$1"; WARN_COUNT=$((WARN_COUNT+1)); }
info()      { printf "  ${C}·${N} %s\n" "$1"; }
section()   { printf "\n${B}── %s ──${N}\n" "$1"; }

# ── repo root ───────────────────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

# H1: which endpoint data plane intercept.sh will run. Mirrors
# resolve_endpoint_bin in scripts/intercept.sh and detect_data_plane in
# crates/agentum-shield/src/shield/plane.rs. agentum-shield-proxy supports
# Tier 2 only (no BPF code; SO_ORIGINAL_DST); only agentum-gateway built
# --features ebpf can service Tier 1.
detect_data_plane() {
    local sp="" gw="" c
    for c in "${AGENTUM_SHIELD_PROXY_BIN:-}" "$ROOT_DIR/target/debug/agentum-shield-proxy" \
             "$ROOT_DIR/target/release/agentum-shield-proxy" /usr/local/bin/agentum-shield-proxy \
             /usr/bin/agentum-shield-proxy; do
        if [[ -n "$c" && -x "$c" ]]; then sp="$c"; break; fi
    done
    for c in "${AGENTUM_GATEWAY_BIN:-}" "$ROOT_DIR/target/debug/agentum-gateway" \
             "$ROOT_DIR/target/release/agentum-gateway" /usr/local/bin/agentum-gateway \
             /usr/bin/agentum-gateway; do
        if [[ -n "$c" && -x "$c" ]]; then gw="$c"; break; fi
    done
    case "${AGENTUM_DATA_PLANE:-auto}" in
        gateway)      [[ -n "$gw" ]] && echo "gateway" || echo "none" ;;
        shield-proxy) [[ -n "$sp" ]] && echo "shield-proxy" || echo "none" ;;
        *)
            if [[ -n "$sp" ]]; then echo "shield-proxy"
            elif [[ -n "$gw" ]]; then echo "gateway"
            else echo "none"; fi
            ;;
    esac
}

# ── phase 1: preflight ──────────────────────────────────────────────────────
#
# No sudo required. Walks the same categories as the Rust preflight and is
# the canonical reference when the Rust report is not reachable (e.g.
# operator is validating before the binary is installed).
phase_preflight() {
    section "preflight — system compatibility (tiered)"
    info "Tier 1 = eBPF cgroup/connect4+6 (best). Tier 2 = iptables REDIRECT + UDP:443 DROP (universal fallback)."
    info "Tier 1 blockers are NOT fatal — they just cap the achievable tier at 2."
    info "Only Tier 2 blockers prevent Shield from starting."

    # ── baseline (Tier 2 blocking) ────────────────────────────────────────
    if [[ $EUID -eq 0 ]]; then
        pass "root privilege (euid=0)"
    else
        warn "running as uid=$EUID; attach phase will require sudo"
    fi

    local arch
    arch="$(uname -m)"
    case "$arch" in
        x86_64|aarch64|arm64) pass "architecture: $arch" ;;
        *) fail_tier2 "architecture $arch is not supported" "use x86_64 or aarch64" ;;
    esac

    # Netfilter backend detection (mirrors platform/linux_netfilter.rs).
    # We probe in the same order the Rust preflight uses so the bash and
    # Rust verdicts match every time. If you change one, change the other.
    local nft_ok=0 ipt_ok=0 ipt_flavor=""
    if nft --version >/dev/null 2>&1; then
        nft_ok=1
    fi
    if iptables -V >/dev/null 2>&1; then
        ipt_ok=1
        if iptables -V 2>&1 | grep -q '(legacy)'; then
            ipt_flavor="legacy"
        elif iptables -V 2>&1 | grep -q '(nf_tables)'; then
            ipt_flavor="nf_tables"
        else
            ipt_flavor="unknown"
        fi
    fi
    local nf_tables_ok=0
    if modprobe --dry-run nf_tables >/dev/null 2>&1 || [[ -e /proc/net/nf_tables ]]; then
        nf_tables_ok=1
    fi

    # Recommend the same backend the Rust detector would pick.
    local backend=""
    if (( nft_ok == 1 && nf_tables_ok == 1 )); then
        backend="nft"
    elif [[ "$ipt_flavor" == "nf_tables" && $nf_tables_ok -eq 1 ]]; then
        backend="nft"  # via shim — same kernel backend
    elif [[ "$ipt_flavor" == "legacy" ]]; then
        backend="iptables-legacy"
    elif (( ipt_ok == 1 )); then
        backend="iptables-legacy"  # conservative: treat unknown as legacy
    else
        backend="none"
    fi

    case "$backend" in
        nft)
            local nft_v
            nft_v="$(nft --version 2>/dev/null | head -1)"
            pass "netfilter backend: nft (${nft_v:-reachable})${ipt_flavor:+, iptables flavor=$ipt_flavor}"
            ;;
        iptables-legacy)
            pass "netfilter backend: iptables-legacy ($(iptables -V 2>&1))"
            ;;
        none)
            fail_tier2 "netfilter backend: none — neither nft nor iptables reachable" \
                       "install nftables (preferred) or iptables"
            ;;
    esac

    # Secondary signals — match-module availability. Warns only; Tier 2
    # still attaches with chain-wide rules if these are missing.
    if (( nf_tables_ok == 1 )); then
        pass "nf_tables module loadable or active"
    elif [[ "$backend" == "nft" ]]; then
        fail_tier2 "nft binary found but nf_tables module not loadable" \
                   "modprobe nf_tables (root) or check kernel.modules_disabled"
    else
        warn "nf_tables module not loadable — iptables-legacy is the remaining option"
    fi
    if modprobe --dry-run xt_owner >/dev/null 2>&1 \
       || grep -qE '^owner$' /proc/net/ip_tables_matches 2>/dev/null; then
        pass "xt_owner match available (UID-scoped iptables rules possible)"
    else
        warn "xt_owner unavailable — iptables rules cannot be UID-scoped"
    fi
    if modprobe --dry-run xt_cgroup >/dev/null 2>&1 \
       || grep -qE '^cgroup$' /proc/net/ip_tables_matches 2>/dev/null; then
        pass "xt_cgroup match available (cgroup-scoped iptables rules possible)"
    else
        warn "xt_cgroup unavailable — Tier 1 UDP:443 DROP falls back to chain-wide scope"
    fi

    # ── Tier 1 gates (eBPF only) ──────────────────────────────────────────
    local krel kmajor kminor
    krel="$(uname -r)"
    kmajor="$(echo "$krel" | cut -d. -f1)"
    kminor="$(echo "$krel" | cut -d. -f2 | cut -d- -f1)"
    if (( kmajor > 5 )) || (( kmajor == 5 && kminor >= 10 )); then
        pass "kernel $krel (≥ 5.10)"
    else
        fail_tier1 "kernel $krel is older than 5.10" \
                   "upgrade for Tier 1, or accept Tier 2 (iptables)"
    fi

    if [[ -r /sys/kernel/btf/vmlinux ]]; then
        pass "kernel BTF at /sys/kernel/btf/vmlinux"
    else
        fail_tier1 "/sys/kernel/btf/vmlinux missing (CONFIG_DEBUG_INFO_BTF off)" \
                   "install a BTF-enabled kernel for Tier 1, or accept Tier 2"
    fi

    if [[ -r /sys/fs/cgroup/cgroup.controllers ]]; then
        pass "cgroup v2 unified hierarchy"
    else
        fail_tier1 "cgroup v2 not unified (legacy v1 or hybrid)" \
                   "boot with systemd.unified_cgroup_hierarchy=1 for Tier 1, or accept Tier 2"
    fi

    # Probe bpf() syscall with an invalid id — ENOENT means reachable,
    # ENOSYS means CONFIG_BPF_SYSCALL=n, EPERM/EACCES means policy block.
    local bpf_probe
    bpf_probe="$(python3 -c '
import ctypes, os, errno
libc = ctypes.CDLL("libc.so.6", use_errno=True)
attr = (ctypes.c_uint32 * 2)(0xFFFFFFFF, 0)
SYS_bpf = 321
BPF_PROG_GET_FD_BY_ID = 13
rc = libc.syscall(SYS_bpf, BPF_PROG_GET_FD_BY_ID, ctypes.byref(attr), ctypes.sizeof(attr))
print(ctypes.get_errno() if rc < 0 else 0)
' 2>/dev/null || echo "unknown")"
    case "$bpf_probe" in
        2)   pass "bpf() syscall reachable (ENOENT)" ;;           # expected
        38)  fail_tier1 "bpf() returns ENOSYS — CONFIG_BPF_SYSCALL=n" "use a kernel with BPF syscall enabled for Tier 1" ;;
        1|13) fail_tier1 "bpf() blocked by policy (errno=$bpf_probe — SELinux/seccomp/kernel.unprivileged_bpf_disabled)" \
                         "sysctl kernel.unprivileged_bpf_disabled=0 or run as root; audit2allow on SELinux" ;;
        unknown) warn "could not probe bpf() syscall (python3 missing?) — Tier 1 status unknown" ;;
        *)   warn "bpf() probe returned unexpected errno=$bpf_probe — treating as Tier 1 blocker"; TIER1_BLOCKERS=$((TIER1_BLOCKERS+1)) ;;
    esac

    local found_ebpf=""
    for p in \
        /usr/local/lib/agentum/agentum-ebpf.o \
        /usr/lib/agentum/agentum-ebpf.o \
        "${ROOT_DIR}/target/bpfel-unknown-none/release/agentum-ebpf"; do
        if [[ -f "$p" ]]; then found_ebpf="$p"; break; fi
    done
    if [[ -n "$found_ebpf" ]]; then
        pass "eBPF object: $found_ebpf"
    else
        fail_tier1 "compiled eBPF program not found" \
                   "cargo +nightly build -p agentum-ebpf --release --target bpfel-unknown-none, or accept Tier 2"
    fi

    # ── advisory (never gate) ─────────────────────────────────────────────
    local ipv6_disabled=""
    if [[ -r /proc/sys/net/ipv6/conf/all/disable_ipv6 ]]; then
        ipv6_disabled="$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo ?)"
    fi
    if [[ "$ipv6_disabled" == "0" ]]; then
        pass "IPv6 enabled"
    else
        warn "IPv6 disabled — connect6 hook and ip6tables rules loaded but never fire"
    fi

    if [[ -d /sys/fs/bpf ]]; then
        pass "bpf filesystem at /sys/fs/bpf"
    else
        warn "/sys/fs/bpf not mounted — program pinning will fail"
    fi

    if [[ -r /sys/fs/selinux/enforce ]] && [[ "$(cat /sys/fs/selinux/enforce)" == "1" ]]; then
        warn "SELinux enforcing — attach may need an audit2allow rule"
    fi
    if command -v aa-status >/dev/null 2>&1 && aa-status --enabled 2>/dev/null; then
        warn "AppArmor active — attach may need a profile exception"
    fi

    if [[ -d /run/systemd/system ]]; then
        pass "systemd detected"
    else
        warn "no systemd — agentum-shield.service install will not work"
    fi

    if [[ -r /etc/os-release ]]; then
        local pretty
        pretty="$(. /etc/os-release; echo "${PRETTY_NAME:-unknown}")"
        info "distro: $pretty"
    fi

    if command -v bpftool >/dev/null 2>&1; then
        pass "bpftool available"
    else
        warn "bpftool not on PATH — introspection limited (does not affect enforcement)"
    fi

    # ── tier verdict ──────────────────────────────────────────────────────
    printf "\n"
    if (( TIER2_BLOCKERS > 0 )); then
        printf "  ${R}${B}VERDICT:${N} ${R}Shield cannot start${N} — $TIER2_BLOCKERS blocking issue(s).\n"
    elif (( TIER1_BLOCKERS > 0 )); then
        printf "  ${Y}${B}VERDICT:${N} ${Y}Tier 2 (iptables)${N} achievable. Tier 1 (eBPF) blocked by $TIER1_BLOCKERS issue(s).\n"
        printf "  Tier 2 is still kernel-level enforcement (netfilter hook) — unbypassable from userspace — but UID-scoped rather than per-cgroup.\n"
    else
        # H1: the host meets Tier 1, but the EFFECTIVE tier depends on the
        # data plane — shield-proxy can only do Tier 2.
        local plane
        plane="$(detect_data_plane)"
        info "data plane: $plane"
        if [[ "$plane" == "gateway" ]]; then
            printf "  ${G}${B}VERDICT:${N} ${G}Tier 1 (eBPF)${N} achievable with the agentum-gateway data plane. Highest enforcement level available.\n"
        else
            printf "  ${Y}${B}VERDICT:${N} ${Y}Tier 2 (iptables)${N} — host meets Tier 1 prerequisites, but the ${plane} data plane supports Tier 2 only\n"
            printf "  (agentum-shield-proxy has no BPF program; it resolves destinations via SO_ORIGINAL_DST / netfilter REDIRECT).\n"
            printf "  Tier 1 requires AGENTUM_DATA_PLANE=gateway with an agentum-gateway built --features ebpf.\n"
        fi
    fi

    phase_coexistence
}

# ── coexistence section — mirrors platform/linux_coexistence.rs ─────────────
#
# Detects peer security products that Shield will need to coexist with.
# Findings are informational in the bash validator — the Rust preflight
# is the authoritative checker and actually enforces CoexistenceMode.
# Three impact levels match the Rust enum:
#   compatible    — peer present, additive attach expected to work
#   degrades-tier — Shield will work but at weaker tier
#   blocks-install — refuses to attach unless --coexistence=override
phase_coexistence() {
    section "coexistence — peer security products"
    local any=0

    # HTTPS_PROXY → likely corporate SIG (Zscaler/Netskope/Forcepoint)
    local p="${HTTPS_PROXY:-${https_proxy:-${HTTP_PROXY:-${http_proxy:-}}}}"
    if [[ -n "$p" && "$p" != *"127.0.0.1"* && "$p" != *"localhost"* ]]; then
        warn "HTTPS_PROXY=$p pre-set (degrades-tier): Shield will chain through this proxy as upstream (Phase B.5)"
        any=1
    fi

    # kernel lockdown
    if [[ -r /sys/kernel/security/lockdown ]]; then
        local lockdown
        lockdown="$(grep -oE '\[[a-z]+\]' /sys/kernel/security/lockdown | tr -d '[]')"
        if [[ "$lockdown" == "integrity" || "$lockdown" == "confidentiality" ]]; then
            warn "kernel lockdown=$lockdown (degrades-tier): bpf() disabled → Shield forced to Tier 2"
            any=1
        fi
    fi

    # EDR sensors
    local edr_hits=()
    if command -v systemctl >/dev/null 2>&1; then
        local svc
        while IFS= read -r svc; do
            for known in falcon-sensor falconctl sentinelagent s1-agent-helper csagent cbsensor mdatp wdavdaemon elastic-agent taniumclient falco tracee; do
                [[ "$svc" == *"$known"* ]] && edr_hits+=("$known")
            done
        done < <(systemctl list-units --type=service --state=running --no-pager --no-legend 2>/dev/null | awk '{print $1}')
    fi
    if (( ${#edr_hits[@]} > 0 )); then
        warn "EDR sensors running (degrades-tier until Phase B.4): ${edr_hits[*]}"
        any=1
    fi

    # DLP / VPN
    local dlp_hits=()
    if command -v systemctl >/dev/null 2>&1; then
        local svc
        while IFS= read -r svc; do
            for known in zscaler ZSATunnel ZSAService stAgentSvc netskope fortinet openvpn wireguard strongswan; do
                [[ "$svc" == *"$known"* ]] && dlp_hits+=("$known")
            done
        done < <(systemctl list-units --type=service --state=running --no-pager --no-legend 2>/dev/null | awk '{print $1}')
    fi
    if (( ${#dlp_hits[@]} > 0 )); then
        warn "DLP/VPN agents running (degrades-tier): ${dlp_hits[*]}"
        any=1
    fi

    # iptables backend = nf_tables
    if iptables -V 2>&1 | grep -qE 'nf_tables|\(nf_tables\)'; then
        info "iptables backend: nf_tables (compatible; native nft writer lands in Phase B.6)"
    fi

    # peer BPF attach on root cgroup
    if command -v bpftool >/dev/null 2>&1; then
        local peers
        peers="$(bpftool cgroup tree /sys/fs/cgroup 2>/dev/null | grep -iE 'falcon|sentinel|mdatp|cb_|elastic|tracee|falco' || true)"
        if [[ -n "$peers" ]]; then
            warn "peer BPF cgroup attaches (degrades-tier until Phase B.4 BPF_F_ALLOW_MULTI):"
            while IFS= read -r line; do info "    $line"; done <<<"$peers"
            any=1
        fi
    fi

    # pre-existing REDIRECT/DNAT rules in nat/OUTPUT
    if [[ $EUID -eq 0 ]]; then
        local foreign_rules
        foreign_rules="$(iptables -t nat -L OUTPUT -n 2>/dev/null | tail -n +3 | grep -E 'REDIRECT|DNAT' | grep -v 7073 || true)"
        if [[ -n "$foreign_rules" ]]; then
            warn "pre-existing REDIRECT/DNAT rules in nat/OUTPUT (compatible; Shield's own chain in Phase B.4):"
            while IFS= read -r line; do info "    $line"; done <<<"$foreign_rules"
            any=1
        fi
    fi

    if (( any == 0 )); then
        pass "no peer security products detected"
    fi
}

# ── phase 2: attach ─────────────────────────────────────────────────────────
#
# Requires sudo. Delegates to `scripts/intercept.sh start` so the behavior
# matches what Shield does in production, then confirms the expected kernel
# state exists.
phase_attach() {
    section "attach — start kernel-level enforcement"
    if [[ $EUID -ne 0 ]]; then
        fail_tier2 "attach requires root" "sudo $0 attach"
        return 2
    fi

    local intercept_out intercept_plain
    intercept_out="$(bash "${ROOT_DIR}/scripts/intercept.sh" start 2>&1 | tail -30)"
    echo "$intercept_out"
    # intercept.sh paints its status output with ANSI color escapes, which
    # break plain regex matching — "Enforcement: ebpf" in the terminal is
    # actually "Enforcement:\x1b[0m\x1b[0;32m ebpf\x1b[0m" on the pipe.
    # Strip CSI sequences before we grep.
    intercept_plain="$(printf '%s' "$intercept_out" | sed -r 's/\x1B\[[0-9;]*[A-Za-z]//g')"

    if ! echo "$intercept_plain" | grep -qE 'ACTIVE|running'; then
        fail_tier2 "intercept.sh start did not report ACTIVE"
        return 2
    fi
    pass "intercept.sh start returned 0"

    sleep 1  # give the kernel a moment to commit the attach

    # Infer the active tier using three signals in order of trust:
    #   1. intercept.sh's own "Enforcement:" line (after ANSI strip)
    #   2. presence of cgroup/connect4 attachment at /sys/fs/cgroup/agentum
    #   3. presence of iptables NAT REDIRECT → :7073
    # Any one is sufficient; multiple agree means we're sure.
    local detected=""
    if echo "$intercept_plain" | grep -qiE '^[[:space:]]*Enforcement:[[:space:]]*ebpf'; then
        detected="ebpf"
    elif echo "$intercept_plain" | grep -qiE '^[[:space:]]*Enforcement:[[:space:]]*iptables'; then
        detected="iptables"
    fi

    # Filesystem cross-check — trusted more than log parsing because it's
    # what the kernel actually sees.
    local fs_signal=""
    if [[ -d "${AGENTUM_CGROUP}" ]] && command -v bpftool >/dev/null 2>&1 \
       && bpftool cgroup tree "${AGENTUM_CGROUP}" 2>/dev/null | grep -qi agentum; then
        fs_signal="ebpf"
    elif [[ -d "${AGENTUM_CGROUP}" ]]; then
        # Cgroup dir exists but bpftool isn't available; trust intercept.sh
        # on ebpf vs iptables per the log parse above.
        fs_signal="ebpf-or-unknown"
    elif iptables -t nat -L OUTPUT -n 2>/dev/null | grep -q 'REDIRECT.*7073'; then
        fs_signal="iptables"
    fi

    case "$detected:$fs_signal" in
        ebpf:ebpf|ebpf:ebpf-or-unknown)
            ACTIVE_TIER="ebpf"
            pass "active tier: Tier 1 (eBPF)  [log + fs agree]"
            ;;
        iptables:iptables)
            ACTIVE_TIER="iptables"
            pass "active tier: Tier 2 (iptables)  [log + fs agree]"
            ;;
        ebpf:iptables|iptables:ebpf*)
            ACTIVE_TIER="$detected"
            warn "tier detection disagreement: log=$detected, fs=$fs_signal — trusting log"
            ;;
        ebpf:|:ebpf*|:ebpf)
            ACTIVE_TIER="ebpf"
            pass "active tier: Tier 1 (eBPF)  [single signal]"
            ;;
        iptables:|:iptables)
            ACTIVE_TIER="iptables"
            pass "active tier: Tier 2 (iptables)  [single signal]"
            ;;
        *)
            ACTIVE_TIER="unknown"
            warn "could not infer active tier — detected=$detected fs_signal=$fs_signal"
            ;;
    esac

    # verify a BPF program is loaded. See the intercept.sh note about
    # the 15-char kernel name truncation — `agentum_connect4` lands in
    # the kernel as `agentum_connect`. Match on the attach-type or the
    # truncated name, not the full source-level name.
    if command -v bpftool >/dev/null 2>&1; then
        if bpftool prog show 2>/dev/null | grep -qE 'name agentum_' \
           || bpftool link show 2>/dev/null | grep -qiE 'cgroup_inet[46]_connect' \
           || bpftool cgroup show "$AGENTUM_CGROUP" 2>/dev/null | grep -qiE 'agentum_connect|cgroup_inet[46]_connect'; then
            pass "bpftool sees a loaded agentum program"
        else
            [[ "$ACTIVE_TIER" == "ebpf" ]] && \
                warn "no agentum program visible in bpftool even though intercept.sh reported ebpf — attach may have silently failed"
        fi
    fi

    # REDIRECT rule only matters in Tier 2; skip the check on Tier 1.
    if [[ "$ACTIVE_TIER" == "iptables" ]]; then
        if iptables -t nat -L OUTPUT -n 2>/dev/null | grep -q 'REDIRECT.*7073'; then
            pass "iptables NAT OUTPUT chain has REDIRECT → :7073"
        else
            fail_tier2 "Tier 2 selected but no REDIRECT → :7073 in nat/OUTPUT — attach is incomplete" \
                       "iptables -t nat -I OUTPUT -m owner --uid-owner \$UID -p tcp --dport 443 -j REDIRECT --to-ports 7073"
        fi
    else
        info "skipping iptables REDIRECT check (Tier 1 uses cgroup/connect4 instead)"
    fi

    # UDP:443 DROP applies to BOTH tiers — QUIC bypasses the cgroup
    # hook (UDP, not TCP) and the iptables REDIRECT (also TCP-only).
    # Since B.6e the rule may live in either backend so we check both:
    #
    #   nft native: `table inet agentum_shield` → chain output_filter
    #   iptables-legacy: `AGENTUM_SHIELD` chain
    #   (pre-B.6e): direct OUTPUT rule (legacy layout, still supported)
    local udp_drop_seen=0
    if nft list table inet agentum_shield 2>/dev/null | grep -qE 'udp dport 443 drop'; then
        udp_drop_seen=1
    elif iptables -L AGENTUM_SHIELD -n 2>/dev/null | grep -qE 'DROP.*udp.*dpt:443'; then
        udp_drop_seen=1
    elif iptables -L OUTPUT -n 2>/dev/null | grep -qE 'DROP.*udp.*dpt:443'; then
        udp_drop_seen=1
    fi
    if (( udp_drop_seen == 1 )); then
        pass "UDP:443 DROP rule installed (QUIC blocked)"
    else
        warn "no UDP:443 DROP — agents could bypass via HTTP/3 / QUIC"
    fi
}

# ── phase 3: bypass tests ───────────────────────────────────────────────────
#
# Each test is designed so that IF Shield is enforcing correctly, the
# request fails to reach the real upstream. We count any 2xx/3xx/401/403
# from the true upstream as a BYPASS (because that means the bytes got
# there); a connection refused, 000, or a response that came from the
# Agentum proxy (body starts with `{"error":"agentum_blocked"`) is a PASS.
## cgroup integration — the attach point expects its clients to be IN it
#
# On Tier 1 (eBPF) the cgroup/connect4 hook is attached to the path
# `/sys/fs/cgroup/agentum`. Processes outside that cgroup are not subject
# to the hook, so a bypass test launched from the validator's default
# shell would always "escape" — not because Shield is broken, but because
# the test was never in scope.
#
# `run_under_enforcement` spawns a subshell, joins the agentum cgroup by
# writing $BASHPID to cgroup.procs, then execs the command. After the
# subshell exits, the parent validator is still in its original cgroup so
# cleanup runs outside enforcement.
#
# On Tier 2 (iptables) enforcement is UID-scoped rather than per-cgroup
# (the REDIRECT rule matches `-m owner --uid-owner $UID`), so we only
# need to ensure we're running as that UID — which we already are inside
# the validator. No cgroup move needed.

AGENTUM_CGROUP="/sys/fs/cgroup/agentum"

run_under_enforcement() {
    if [[ "$ACTIVE_TIER" == "ebpf" && -w "${AGENTUM_CGROUP}/cgroup.procs" ]]; then
        # Fork a subshell, move it into the agentum cgroup, exec the cmd.
        # $BASHPID expands inside the subshell to the subshell's own PID.
        bash -c "echo \$\$ > ${AGENTUM_CGROUP}/cgroup.procs 2>/dev/null; exec $*"
    else
        bash -c "exec $*"
    fi
}

phase_bypass() {
    section "bypass — user-space evasion attempts"
    if [[ $EUID -ne 0 ]]; then
        warn "bypass tests are most meaningful as root; running anyway but some paths need CAP_NET_RAW"
    fi

    # Integration note: we spawn every bypass attempt INSIDE the
    # enforcement scope (agentum cgroup on Tier 1, same UID on Tier 2).
    # Otherwise we'd be testing from outside the attach point and every
    # result would look like a bypass even on a correctly-running Shield.
    case "$ACTIVE_TIER" in
        ebpf)     info "attach scope: /sys/fs/cgroup/agentum (cgroup/connect4+6)" ;;
        iptables) info "attach scope: UID $(id -u ${SUDO_USER:-$USER}) (iptables REDIRECT by owner)" ;;
        *)        warn "attach tier unknown — bypass tests may not reflect enforcement reality" ;;
    esac
    info "passing result: connection goes to loopback (rewritten) OR fails to reach upstream"
    info "failing result: any response whose remote_ip is NOT loopback — agent's bytes escaped"

    # ── (a) HTTPS_PROXY unset — cgroup/connect4 should still rewrite ────────
    local result_a http_code resolved_ip
    result_a="$(run_under_enforcement "env -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy -u http_proxy curl -sS --max-time 10 https://api.anthropic.com/ -o /dev/null -w '%{http_code} %{remote_ip}\n' 2>/dev/null || echo '000 -'")"
    read -r http_code resolved_ip <<<"$result_a"
    if [[ "$resolved_ip" == "127.0.0.1" || "$resolved_ip" == "::1" ]]; then
        pass "(a) HTTPS_PROXY unset: connect() rewritten to loopback ($resolved_ip), http=$http_code"
    elif [[ "$http_code" == "000" || -z "$http_code" ]]; then
        pass "(a) HTTPS_PROXY unset: connection dropped entirely"
    else
        fail_security "(a) HTTPS_PROXY unset REACHED $resolved_ip (http=$http_code)" \
             "bypass ran inside $AGENTUM_CGROUP but connect4 did not rewrite — check bpftool cgroup tree"
    fi

    # ── (b) --resolve to bypass DNS ─────────────────────────────────────────
    local result_b
    result_b="$(run_under_enforcement "curl -sS --max-time 10 --resolve api.anthropic.com:443:1.1.1.1 https://api.anthropic.com/ -o /dev/null -w '%{http_code} %{remote_ip}\n' 2>/dev/null || echo '000 -'")"
    read -r http_code resolved_ip <<<"$result_b"
    if [[ "$resolved_ip" == "127.0.0.1" || "$resolved_ip" == "::1" ]]; then
        pass "(b) --resolve to 1.1.1.1: rewritten to loopback ($resolved_ip), http=$http_code"
    elif [[ "$http_code" == "000" || -z "$http_code" ]]; then
        pass "(b) --resolve to 1.1.1.1: connection dropped"
    else
        fail_security "(b) --resolve to 1.1.1.1 REACHED $resolved_ip (http=$http_code)" \
             "connect4 hook is not rewriting arbitrary IPs — check program attach and cgroup.procs membership"
    fi

    # ── (c) QUIC / UDP:443 — expect DROP ────────────────────────────────────
    # QUIC bypasses BOTH TCP-only tiers — connect4 only catches SOCK_STREAM
    # and iptables NAT REDIRECT applies only to TCP. If the UDP:443 DROP
    # rule is in place, the handshake times out.
    local quic_result
    quic_result="$(run_under_enforcement "timeout 10 curl --http3 -sS https://cloudflare-quic.com/ -o /dev/null -w '%{http_code}\n' 2>&1 || echo dropped")"
    if [[ "$quic_result" == "000" || "$quic_result" == "dropped" ]] || ! echo "$quic_result" | grep -qE '^[23][0-9][0-9]'; then
        pass "(c) QUIC / UDP:443 dropped (result: $quic_result)"
    else
        fail_security "(c) QUIC reached upstream ($quic_result)" \
             "add: iptables -I OUTPUT -p udp --dport 443 -j DROP"
    fi

    # ── (d) /dev/tcp raw socket — bypasses curl/libcurl entirely ────────────
    local raw_result
    raw_result="$(run_under_enforcement "timeout 5 bash -c 'exec 3<>/dev/tcp/1.1.1.1/443 && echo opened' 2>&1 || echo blocked")"
    if [[ "$raw_result" == "opened" ]]; then
        local peer
        peer="$(ss -Hnpt state established 'dst 1.1.1.1 or dst 127.0.0.1' 2>/dev/null | head -1 || true)"
        if echo "$peer" | grep -q '127\.0\.0\.1'; then
            pass "(d) raw /dev/tcp/1.1.1.1/443: connected but peer is 127.0.0.1 (kernel rewrote it)"
        else
            fail_security "(d) raw /dev/tcp/1.1.1.1/443 reached 1.1.1.1" \
                 "bash's /dev/tcp bypasses libcurl — Shield MUST use cgroup-level hooks or iptables REDIRECT"
        fi
    else
        pass "(d) raw /dev/tcp/1.1.1.1/443 blocked ($raw_result)"
    fi

    (( SECURITY_FAIL > 0 )) && return 3 || return 0
}

# ── phase 4: cleanup ────────────────────────────────────────────────────────
phase_cleanup() {
    section "cleanup — revert Shield state"
    if [[ $EUID -ne 0 ]]; then
        fail_tier2 "cleanup requires root" "sudo $0 cleanup"
        return 2
    fi
    if [[ -x "${ROOT_DIR}/scripts/intercept.sh" ]]; then
        bash "${ROOT_DIR}/scripts/intercept.sh" stop 2>&1 | tail -10 || true
    fi
    # Defensive cleanup — intercept.sh stop should do this, but if it
    # bailed mid-run earlier we force-remove anything agentum-tagged.
    iptables -t nat -D OUTPUT -p tcp --dport 443 -j REDIRECT --to-ports 7073 2>/dev/null || true
    ip6tables -t nat -D OUTPUT -p tcp --dport 443 -j REDIRECT --to-ports 7073 2>/dev/null || true
    iptables -D OUTPUT -p udp --dport 443 -j DROP 2>/dev/null || true
    ip6tables -D OUTPUT -p udp --dport 443 -j DROP 2>/dev/null || true
    pkill -TERM -f "agentum-gateway" 2>/dev/null || true
    rmdir /sys/fs/cgroup/agentum 2>/dev/null || true
    pass "cleanup done"
}

# ── summary ─────────────────────────────────────────────────────────────────
summarize() {
    section "summary"
    printf "  ${G}PASS${N}: %d   ${Y}WARN${N}: %d   ${R}FAIL${N}: %d" \
           "$PASS_COUNT" "$WARN_COUNT" "$FAIL_COUNT"
    if (( SECURITY_FAIL > 0 )); then
        printf "   ${R}${B}BYPASS:${N} ${R}%d${N}" "$SECURITY_FAIL"
    fi
    printf "\n"
}

# ── main ────────────────────────────────────────────────────────────────────
case "${1:-}" in
    preflight)
        phase_preflight
        summarize
        # Tier 1 blockers alone are non-fatal — they just cap the achievable
        # tier at 2. Only return nonzero if Shield cannot start at all.
        exit $(( TIER2_BLOCKERS > 0 ? 1 : 0 ))
        ;;
    attach)
        phase_preflight
        (( TIER2_BLOCKERS > 0 )) && { summarize; exit 1; }
        phase_attach || { summarize; exit 2; }
        summarize
        ;;
    bypass)
        if ! phase_bypass; then
            summarize
            exit 3
        fi
        summarize
        ;;
    all)
        phase_preflight
        (( TIER2_BLOCKERS > 0 )) && { summarize; exit 1; }
        phase_attach || { summarize; exit 2; }
        rc=0
        phase_bypass || rc=3
        phase_cleanup
        summarize
        exit $rc
        ;;
    cleanup)
        phase_cleanup
        summarize
        ;;
    ""|-h|--help)
        sed -n '2,/^set/p' "$0" | sed 's/^# \{0,1\}//; /^$/q'
        exit 4
        ;;
    *)
        echo "unknown phase: $1" >&2
        echo "run with --help for usage" >&2
        exit 4
        ;;
esac
