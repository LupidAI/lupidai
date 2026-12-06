#!/usr/bin/env bash
# shield-diagnose.sh — single-command honest probe of the live Shield state.
#
# Run this AFTER `sudo ./scripts/shield-validate.sh attach` (or a manual
# `sudo bash scripts/intercept.sh start`) to see what the kernel actually
# sees, not what we guess from log parsing. It is deliberately read-only:
# it observes, never modifies.
#
# The output is structured so each section answers ONE hypothesis:
#
#   H1 — the BPF programs are loaded and attached to the right cgroup
#   H2 — a test process written into cgroup.procs actually stays there
#   H3 — connect() syscalls from a cgroup member get rewritten
#   H4 — the rewrite reaches the local proxy and routes upstream
#   H5 — IPv6 behavior matches (connect6 attached vs IPv6 disabled)
#   H6 — QUIC / UDP:443 DROP scope (per-UID vs all-UID)
#
# Usage:
#   sudo ./scripts/shield-diagnose.sh
#
# If anything in this output is not what you expected, the guess-loop
# ends — read the answer off the output and we know what to fix.

set -uo pipefail

if [[ -t 1 ]]; then
    G='\033[0;32m'; Y='\033[1;33m'; R='\033[0;31m'; C='\033[0;36m'; B='\033[1m'; N='\033[0m'
else
    G=''; Y=''; R=''; C=''; B=''; N=''
fi

section() { printf "\n${B}── %s ──${N}\n" "$1"; }
note()    { printf "  ${C}%s${N}\n" "$1"; }
cmd()     { printf "  ${Y}\$${N} %s\n" "$1"; }
out()     { sed 's/^/    /' ; }

if [[ $EUID -ne 0 ]]; then
    echo "error: run as root (sudo)" >&2
    exit 1
fi

AGENTUM_CGROUP="/sys/fs/cgroup/agentum"

# ── H1: BPF program attachment ──────────────────────────────────────────────
section "H1 — BPF programs loaded and attached to /sys/fs/cgroup/agentum"

if command -v bpftool >/dev/null 2>&1; then
    note "all loaded BPF programs (connect4/6 filtered):"
    cmd "bpftool prog show | grep -iE 'connect|cgroup_sock_addr|agentum'"
    bpftool prog show 2>&1 | grep -iE 'connect|cgroup_sock_addr|agentum' 2>&1 | out || echo "    (none — BPF programs not loaded)"

    note "BPF links (modern aya attaches via links, not direct cgroup attach):"
    cmd "bpftool link show"
    bpftool link show 2>&1 | head -20 | out

    note "attachments on /sys/fs/cgroup/agentum (legacy direct attach view):"
    cmd "bpftool cgroup show $AGENTUM_CGROUP"
    bpftool cgroup show "$AGENTUM_CGROUP" 2>&1 | out || echo "    (cgroup does not exist or nothing attached directly)"

    note "attachments on cgroup-v2 root (to catch misrouted attaches):"
    cmd "bpftool cgroup show /sys/fs/cgroup"
    bpftool cgroup show /sys/fs/cgroup 2>&1 | out

    note "tree view (shows descendants Shield may have attached to):"
    cmd "bpftool cgroup tree $AGENTUM_CGROUP"
    bpftool cgroup tree "$AGENTUM_CGROUP" 2>&1 | out
else
    echo "    bpftool missing — install 'bpf' package for this section."
    echo "    Fallback: inspecting /sys/fs/bpf and /proc/$$/status"
    ls -la /sys/fs/bpf 2>&1 | out
fi

# ── H2: cgroup membership ───────────────────────────────────────────────────
section "H2 — test process joins /sys/fs/cgroup/agentum and stays there"

if [[ ! -d "$AGENTUM_CGROUP" ]]; then
    printf "  ${R}✗${N} %s does not exist — was shield started?\n" "$AGENTUM_CGROUP"
    exit 2
fi

note "agentum cgroup directory contents:"
cmd "ls -la $AGENTUM_CGROUP"
ls -la "$AGENTUM_CGROUP" 2>&1 | head -20 | out

note "current members of agentum cgroup:"
cmd "cat $AGENTUM_CGROUP/cgroup.procs"
cat "$AGENTUM_CGROUP/cgroup.procs" 2>&1 | out
echo

note "fork a subshell, move it in, show its cgroup line from /proc:"
bash -c '
    echo $$ > '"$AGENTUM_CGROUP"'/cgroup.procs 2>&1
    rc=$?
    if (( rc != 0 )); then
        echo "    FAILED to write PID to cgroup.procs (rc=$rc)"
        exit 0
    fi
    echo "    wrote PID $$ to cgroup.procs"
    echo "    /proc/self/cgroup: $(cat /proc/self/cgroup)"
    # If we are truly in /agentum the path should end with /agentum.
    grep -q "/agentum$" /proc/self/cgroup && \
        printf "    '"${G}"'✓'"${N}"' /proc/self/cgroup shows /agentum — membership confirmed\n" || \
        printf "    '"${R}"'✗'"${N}"' /proc/self/cgroup does NOT end with /agentum — move silently failed\n"
'

# ── H3: connect() syscall flow under enforcement ────────────────────────────
section "H3 — connect() from cgroup member is rewritten by the kernel"

note "inside the cgroup, invoke curl to 1.1.1.1:443 and observe the SYSCALL"
note "(strace shows the kernel-level destination BEFORE any address rewrite"
note "is invisible to curl — so 'connect(fd, 1.1.1.1)' with result = loopback"
note "means cgroup/connect4 did its job):"
cmd "bash -c 'echo \$\$ > $AGENTUM_CGROUP/cgroup.procs; ...'"

bash -c '
    echo $$ > '"$AGENTUM_CGROUP"'/cgroup.procs 2>/dev/null
    # We run curl without TLS verification and with very short timeout; we
    # do NOT care about the HTTP response, only about the connect() syscall
    # and the TCP peer it ends up talking to.
    #
    # ss sampling runs in a background helper every 100 ms while curl is
    # live so we catch the established connection before curl exits.
    (
        sleep 0.3
        for i in 1 2 3 4 5; do
            ss -Hnpt 2>/dev/null | awk "/ESTAB/ && /(:443|:7073)/ {print \"    ss: \" \$0}" | head -5
            sleep 0.2
        done
    ) &
    SS_PID=$!

    timeout 6 strace -e trace=socket,connect -f -s 256 -- \
        curl -sS --max-time 5 --resolve api.anthropic.com:443:1.1.1.1 \
             https://api.anthropic.com/ -o /dev/null \
             -w "    curl final: http=%{http_code} remote=%{remote_ip}:%{remote_port}\n" 2>&1 \
        | grep -E "connect\(|curl final|socket\(" | sed -E "s/.*(connect\([0-9]+, \{[^}]+\})/    connect: \1/" | head -20
    wait $SS_PID 2>/dev/null
'

# ── H4: does the rewritten connection actually reach the local proxy? ──────
section "H4 — local proxy at 127.0.0.1:7073 is reachable and listening"

cmd "ss -Hnlpt sport = :7073"
ss -Hnlpt sport = :7073 2>&1 | out
if ss -Hnlpt sport = :7073 2>&1 | grep -q LISTEN; then
    printf "  ${G}✓${N} someone is listening on 127.0.0.1:7073\n"
else
    printf "  ${R}✗${N} nothing listening on 127.0.0.1:7073 — rewrites would go to a closed port!\n"
fi

# ── H5: IPv6 posture ────────────────────────────────────────────────────────
section "H5 — IPv6: attached hooks vs actual routing"

note "disable_ipv6 sysctl (1 = disabled at stack level):"
for f in /proc/sys/net/ipv6/conf/all/disable_ipv6 \
         /proc/sys/net/ipv6/conf/default/disable_ipv6 \
         /proc/sys/net/ipv6/conf/lo/disable_ipv6 ; do
    printf "    %s = %s\n" "$f" "$(cat "$f" 2>/dev/null || echo ?)"
done

note "connect6 hook attached (if bpftool available):"
if command -v bpftool >/dev/null 2>&1; then
    bpftool cgroup show "$AGENTUM_CGROUP" 2>&1 | grep -i connect6 | out || echo "    (no connect6 attach)"
fi

note "quick IPv6 reachability from the cgroup:"
bash -c '
    echo $$ > '"$AGENTUM_CGROUP"'/cgroup.procs 2>/dev/null
    timeout 3 curl -sS -6 --max-time 2 https://[2606:4700:4700::1111]/ -o /dev/null \
        -w "    IPv6 direct: http=%{http_code} remote=%{remote_ip}\n" 2>&1 | head -3
'

# ── H6: UDP:443 DROP scope ──────────────────────────────────────────────────
section "H6 — UDP:443 DROP rule scope (per-UID vs all-UID)"

cmd "iptables -L OUTPUT -n -v"
iptables -L OUTPUT -n -v 2>&1 | grep -E 'udp|443|pkts bytes' | head -10 | out
note "if the DROP rule has '-m owner --uid-owner <N>' it only blocks UID N."
note "sudo-run tests run as root (uid=0) and bypass the rule."
note "look for a rule WITHOUT --uid-owner for universal QUIC block."

# ── summary ─────────────────────────────────────────────────────────────────
section "summary"
note "read the sections above top-to-bottom. the first mismatch is the bug."
note "common outcomes:"
note "  • H1 shows no attach → intercept.sh failed to load the BPF programs."
note "  • H2 shows the subshell outside /agentum → cgroup.procs write blocked by cgroup delegation."
note "  • H3 shows connect(1.1.1.1) but curl final remote=1.1.1.1 → connect4 attached to wrong cgroup path."
note "  • H4 shows nothing listening → proxy died or uses a different port."
note "  • H5 shows IPv6 reachable and no connect6 → IPv6 is the escape vector."
note "  • H6 shows --uid-owner in the DROP rule → sudo-run tests bypass by design."
