#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────────
# Agentum Local Agent — Enterprise-grade transparent interception
#
# Usage:
#   sudo bash scripts/intercept.sh start          # auto tier (see below)
#   sudo bash scripts/intercept.sh start ebpf     # Force eBPF mode (legacy gateway data plane only)
#   sudo bash scripts/intercept.sh start iptables # Force iptables mode
#   sudo bash scripts/intercept.sh stop           # Stop and clean up
#   sudo bash scripts/intercept.sh status         # Show what's intercepted
#
# Enforcement tiers (auto-selected):
#   Tier 1: eBPF cgroup/connect4+connect6 — no DLP/EDR conflict, covers root.
#           With the default agentum-shield-proxy data plane the SHIELD DAEMON
#           attaches it (crates/agentum-shield/src/shield/tier1.rs, from
#           /usr/local/lib/agentum/agentum-ebpf.o) ON TOP of the Tier 2 rules
#           this script installs; this script itself never loads BPF for
#           shield-proxy, so a forced `ebpf` here is refused (H1). The legacy
#           agentum-gateway data plane (--features ebpf) loads its own.
#   Tier 2: nft/iptables REDIRECT  — universal Linux fallback, always installed
#   Both:   UDP:443 DROP (blocks QUIC/HTTP3 bypass)
#
# Data plane selection: agentum-shield-proxy preferred, agentum-gateway
# fallback. Override with AGENTUM_DATA_PLANE=shield-proxy|gateway, or pin a
# binary with AGENTUM_SHIELD_PROXY_BIN / AGENTUM_GATEWAY_BIN.
#
# Works with: CrowdStrike, SentinelOne, Carbon Black, Zscaler, Netskope,
#             Palo Alto, Microsoft Defender, any EDR/DLP
#
# On stop: removes ALL rules, kills proxy, removes CA cert — zero traces
#
# Persona: this script is the **Linux dev/demo** entry point. It does NOT
# install a persistent service or survive reboot. For production endpoint
# rollout — including macOS and Windows — use the Shield daemon installer:
#
#   crates/agentum-shield/service/install-shield.sh   (macOS launchd, Linux systemd)
#   crates/agentum-shield/service/install-shield.ps1  (Windows service)
#
# Shield uses system-level proxy + CA trust + MCP auto-config (no iptables/eBPF
# required) and works on every supported OS. This script is faster for local
# tinkering on Linux because it gives you unbypassable kernel-level enforcement
# without writing a service file.
# ──────────────────────────────────────────────────────────────────────────────
set -euo pipefail

# R23: AGENTUM_CENTRAL_URL is the daemon's job. When `agentum-shield`
# spawns this script via GatewaySupervisor it sets the var from its
# `--gateway` CLI flag. Operators running this script by hand for
# debugging must export the var themselves. Silent localhost fallback
# is gone — it routed audit segments to the VM's own loopback (where
# nothing listens) and silently disabled endpoint audit.
#
# The check fires only on `start`/restart sub-commands so `stop`,
# `status`, and other lifecycle commands still work without it.
if [[ "${1:-}" == "start" ]] && [[ -z "${AGENTUM_CENTRAL_URL:-}" ]]; then
    echo "fatal: AGENTUM_CENTRAL_URL is required (set by agentum-shield daemon, or export it explicitly for manual runs)" >&2
    exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# M6: two layouts.
#   repo checkout : <repo>/scripts/intercept.sh  → ROOT_DIR=<repo> (has Cargo.toml,
#                   target/, certs/, policies/, .env)
#   release       : /usr/local/share/agentum/intercept.sh → ROOT_DIR is the
#                   script's own dir (/usr/local/share/agentum — the path the
#                   systemd unit's ReadWritePaths grants). Binaries live in
#                   /usr/local/bin, the eBPF object in /usr/local/lib/agentum.
# AGENTUM_ROOT_DIR overrides both.
if [[ -n "${AGENTUM_ROOT_DIR:-}" ]]; then
    ROOT_DIR="$AGENTUM_ROOT_DIR"
elif [[ -f "${SCRIPT_DIR}/../Cargo.toml" ]]; then
    ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
else
    ROOT_DIR="$SCRIPT_DIR"
fi
IS_REPO=0
[[ -f "$ROOT_DIR/Cargo.toml" ]] && IS_REPO=1
# The daemon passes AGENTUM__SHIELD_PROXY_PORT (its DATA_PLANE_PORT) so both
# sides agree on the listener port.
PROXY_PORT="${AGENTUM__SHIELD_PROXY_PORT:-7073}"
# Paths are overridable via env so a systemd unit with PrivateTmp=yes
# (which isolates /tmp per service — making /tmp/agentum-intercept.log
# invisible to operators running commands outside the namespace) can
# point them at /var/lib/agentum where ReadWritePaths grants access
# and where they remain readable for debugging.
PID_FILE="${AGENTUM_INTERCEPT_PID:-/tmp/agentum-intercept.pid}"
# Under systemd (INVOCATION_ID set) the data plane logs to the journal,
# which rotates and rate-limits it; a plain file here grew without bound
# and vanished with the unit's PrivateTmp. AGENTUM_INTERCEPT_LOG=<path>
# forces a file; interactive runs keep the /tmp file.
if [[ -n "${AGENTUM_INTERCEPT_LOG:-}" ]]; then
    LOG_FILE="$AGENTUM_INTERCEPT_LOG"
elif [[ -n "${INVOCATION_ID:-}" ]]; then
    LOG_FILE="journal"
else
    LOG_FILE="/tmp/agentum-intercept.log"
fi
# Open fd 3 as the data-plane log sink (truncating a file sink per start).
open_log_sink() {
    if [[ "$LOG_FILE" == "journal" ]]; then
        exec 3>&1
    else
        exec 3>"$LOG_FILE"
    fi
}
log_file_rm() {
    [[ "$LOG_FILE" == "journal" ]] || rm -f "$LOG_FILE"
}
# Under systemd the service environment has neither USER nor SUDO_USER set, so
# the AGENT_UID resolution below would trip `set -u` ("USER: unbound variable").
# Default USER to the effective user (root under the daemon) so the daemon-spawned
# `intercept.sh start` resolves cleanly; interactive sudo runs still prefer SUDO_USER.
: "${USER:=$(id -un)}"
AGENT_UID="${AGENTUM_AGENT_UID:-$(id -u "${SUDO_USER:-$USER}")}"

# Cgroup path resolution — mirrors platform::linux::shield_cgroup_path().
# Precedence:
#   1. AGENTUM__CGROUP_PATH env override (operator explicit)
#   2. systemd-delegated path when Shield is installed as a unit
#      (Phase B.7 — the unit file sets Delegate=yes so systemd owns
#      this subtree and lets us write cgroup.procs inside it)
#   3. legacy /sys/fs/cgroup/agentum for non-systemd hosts and dev
if [[ -n "${AGENTUM__CGROUP_PATH:-}" ]]; then
    CGROUP_PATH="$AGENTUM__CGROUP_PATH"
elif [[ -d /sys/fs/cgroup/system.slice/agentum-shield.service ]]; then
    CGROUP_PATH="/sys/fs/cgroup/system.slice/agentum-shield.service"
else
    CGROUP_PATH="/sys/fs/cgroup/agentum"
fi
# eBPF object (Tier 1, gateway data plane only). Installed locations first,
# then the repo build output.
EBPF_BINARY=""
for cand in \
    "${AGENTUM_EBPF_OBJ:-}" \
    "/usr/local/lib/agentum/agentum-ebpf.o" \
    "/usr/lib/agentum/agentum-ebpf.o" \
    "$ROOT_DIR/target/bpfel-unknown-none/release/agentum-ebpf"; do
    if [[ -n "$cand" && -f "$cand" ]]; then
        EBPF_BINARY="$cand"
        break
    fi
done

R='\033[0;31m'; G='\033[0;32m'; Y='\033[1;33m'; C='\033[0;36m'; N='\033[0m'

cmd="${1:-help}"
mode="${2:-auto}"  # auto, ebpf, iptables

# ── Resolve the endpoint data plane binary ───────────────────────────────────
# P.1a preference order: agentum-shield-proxy (endpoint-dedicated, SNI-first,
# no DB) first, agentum-gateway (cloud gateway MITM path) as fallback.
# AGENTUM_DATA_PLANE=shield-proxy|gateway forces one; AGENTUM_SHIELD_PROXY_BIN
# / AGENTUM_GATEWAY_BIN pin a path. Installed locations (/usr/local/bin,
# /usr/bin, and this script's sibling bin dir) are searched as well as the
# repo target/ dirs (M6). Sets ENDPOINT_BIN + ENDPOINT_KIND.
ENDPOINT_BIN=""
ENDPOINT_KIND=""  # "shield-proxy" | "gateway"
_find_bin() {  # $1 = binary name, $2 = env override value
    local cand
    for cand in \
        "${2:-}" \
        "$ROOT_DIR/target/debug/$1" \
        "$ROOT_DIR/target/release/$1" \
        "/usr/local/bin/$1" \
        "/usr/bin/$1"; do
        if [[ -n "$cand" && -x "$cand" ]]; then
            echo "$cand"
            return 0
        fi
    done
    return 1
}
resolve_endpoint_bin() {
    local sp="" gw=""
    sp="$(_find_bin agentum-shield-proxy "${AGENTUM_SHIELD_PROXY_BIN:-}")" || sp=""
    gw="$(_find_bin agentum-gateway "${AGENTUM_GATEWAY_BIN:-}")" || gw=""
    case "${AGENTUM_DATA_PLANE:-auto}" in
        gateway)
            [[ -n "$gw" ]] && { ENDPOINT_BIN="$gw"; ENDPOINT_KIND="gateway"; } ;;
        shield-proxy)
            [[ -n "$sp" ]] && { ENDPOINT_BIN="$sp"; ENDPOINT_KIND="shield-proxy"; } ;;
        *)
            if [[ -n "$sp" ]]; then
                ENDPOINT_BIN="$sp"; ENDPOINT_KIND="shield-proxy"
            elif [[ -n "$gw" ]]; then
                ENDPOINT_BIN="$gw"; ENDPOINT_KIND="gateway"
            fi
            ;;
    esac
}

# ── Detect best enforcement tier ─────────────────────────────────────────────
# H1: mirrors `select_tier` in crates/agentum-shield/src/shield/plane.rs.
#   * shield-proxy data plane → Tier 2 only (no BPF code; SO_ORIGINAL_DST).
#     A forced `ebpf` is refused by the caller (never half-start).
#   * gateway data plane      → Tier 1 when the eBPF object + cgroup v2 exist.
detect_tier() {
    if [[ "$mode" == "ebpf" ]]; then
        echo "ebpf"; return
    fi
    if [[ "$mode" == "iptables" ]]; then
        echo "iptables"; return
    fi
    if [[ "$ENDPOINT_KIND" == "gateway" ]] && \
       [[ -n "$EBPF_BINARY" && -f "$EBPF_BINARY" ]] && \
       [[ -d /sys/fs/cgroup ]] && \
       grep -q "cgroup2" /proc/filesystems 2>/dev/null; then
        echo "ebpf"
    else
        echo "iptables"
    fi
}

remove_netfilter_rules() {
    # R90: EXPLICIT teardown only (operator `intercept.sh stop`). `start`
    # never calls this any more — `netfilter install` atomically replaces a
    # previous run's ruleset — and the daemon's own shutdown sets
    # AGENTUM_INTERCEPT_KEEP_NETFILTER=1 so a restart fails CLOSED.
    #
    # Delegated to `agentum-shield netfilter uninstall` which reads
    # the state journal at /var/lib/agentum/shield-state.json and
    # LIFO-rolls-back every rule install() recorded. Falls back to the
    # backend's direct uninstall when the state file is absent (e.g.
    # this is a recovery run after the operator manually deleted it),
    # so the script is always safe to call.
    #
    # Pre-B.6e intercept.sh accumulated per-form -D's here covering the
    # several scope patterns we'd historically inserted. That's no
    # longer correct: under B.6b/c rules live in our own namespace
    # (`table inet agentum_shield` / named `AGENTUM_SHIELD` chain) so
    # removing them is ONE command per backend — the state file tells
    # us which backend it was.
    local launcher_bin=""
    for cand in \
        "${AGENTUM_SHIELD_BIN:-}" \
        "$ROOT_DIR/target/debug/agentum-shield" \
        "$ROOT_DIR/target/release/agentum-shield" \
        "/usr/local/bin/agentum-shield" \
        "/usr/bin/agentum-shield"; do
        if [[ -n "$cand" && -x "$cand" ]]; then
            launcher_bin="$cand"
            break
        fi
    done
    if [[ -n "$launcher_bin" ]]; then
        "$launcher_bin" netfilter uninstall 2>/dev/null | tail -3 || true
    fi
}

sweep_legacy_output_rules() {
    # Belt-and-suspenders: in case someone ran a pre-B.6e intercept.sh
    # that wrote the old-style direct OUTPUT rules AND lost the state
    # file, sweep those forms too so migration across versions is
    # never stuck. Each -D fails harmlessly when the rule isn't
    # present.
    for bin in iptables ip6tables; do
        $bin -t nat -D OUTPUT -m owner --uid-owner "$AGENT_UID" -p tcp --dport 443 -j REDIRECT --to-ports "$PROXY_PORT" 2>/dev/null || true
        $bin -D OUTPUT -m owner --uid-owner "$AGENT_UID" -p udp --dport 443 -j DROP 2>/dev/null || true
        $bin -D OUTPUT -m cgroup --path "${CGROUP_PATH#/sys/fs/cgroup/}" -p udp --dport 443 -j DROP 2>/dev/null || true
        $bin -D OUTPUT -p udp --dport 443 -j DROP 2>/dev/null || true
    done
}

cleanup_ebpf_cgroup() {
    # Remove agent processes from the cgroup (move back to root)
    if [[ -f "$CGROUP_PATH/cgroup.procs" ]]; then
        while read pid; do
            echo "$pid" > /sys/fs/cgroup/cgroup.procs 2>/dev/null || true
        done < "$CGROUP_PATH/cgroup.procs" 2>/dev/null
    fi
    rmdir "$CGROUP_PATH" 2>/dev/null || true
}

case "$cmd" in
# ═══════════════════════════════════════════════════════════════════════════════
start)
    if [[ $EUID -ne 0 ]]; then
        echo -e "${R}ERROR: needs sudo${N}"; echo "  sudo bash $0 start"; exit 1
    fi

    resolve_endpoint_bin
    case "$mode" in
        auto|ebpf|iptables) ;;
        *) echo -e "${R}ERROR: unknown tier '$mode' (expected auto|ebpf|iptables)${N}" >&2; exit 2 ;;
    esac
    TIER=$(detect_tier)

    # H1: refuse the impossible combination BEFORE touching anything.
    if [[ "$TIER" == "ebpf" && "$ENDPOINT_KIND" == "shield-proxy" ]]; then
        echo -e "${R}ERROR: Tier 1 (eBPF) is impossible with the agentum-shield-proxy data plane.${N}" >&2
        echo -e "  shield-proxy carries no BPF program and resolves the original destination" >&2
        echo -e "  only via SO_ORIGINAL_DST (netfilter REDIRECT)." >&2
        echo -e "  Use: start auto|iptables  (Tier 2), or AGENTUM_DATA_PLANE=gateway with an" >&2
        echo -e "  agentum-gateway built --features ebpf for Tier 1." >&2
        exit 3
    fi

    echo -e "${C}╔═══════════════════════════════════════════════╗${N}"
    echo -e "${C}║   Agentum Local Agent — Enterprise Intercept  ║${N}"
    echo -e "${C}╚═══════════════════════════════════════════════╝${N}"
    echo ""
    echo -e "  Enforcement: ${G}${TIER}${N}"
    echo ""

    # ── Kill any previous instance ────────────────────────────────────────
    # P.1a: we may have spawned either the cloud gateway (legacy) or the
    # endpoint shield-proxy, so sweep both names so a mode flip between
    # `start` invocations never leaves an orphan listener on :$PROXY_PORT.
    pkill -9 -f "agentum-gateway" 2>/dev/null || true
    pkill -9 -f "agentum-shield-proxy" 2>/dev/null || true
    # R90: do NOT remove the agentum_shield table / AGENTUM_SHIELD chain
    # here — that opened a fail-OPEN window (non-root HTTPS direct to the
    # LLM) for the whole proxy (re)start. The install below replaces the
    # ruleset atomically; while the proxy is down, redirected :443 is
    # refused (fail-closed). Only pre-B.6e direct OUTPUT rules are swept.
    sweep_legacy_output_rules
    rm -f "$PID_FILE"; log_file_rm
    sleep 1

    # ── Build if needed ───────────────────────────────────────────────────
    #
    # Honesty contract: when tier == ebpf, the binary at $GATEWAY MUST have
    # been compiled with --features ebpf. Without that feature the
    # ebpf_cache module compiles to a no-op stub (see
    # crates/agentum-gateway/src/ebpf_cache.rs:45) — the binary runs and
    # silently doesn't attach anything, while this script prints "eBPF
    # cgroup hooks loaded". That lie is exactly what a production-grade
    # security product must not do. We detect the feature state via a
    # string tag embedded at build time (the `ebpf` feature pulls in the
    # `aya` crate; its symbols appear in the binary's strtab).
    # Search order for an existing gateway binary. When run from the repo,
    # the dev-mode `target/...` paths win; when run from an installed layout
    # (systemd-supervised under /usr/local/share/agentum/) the build step
    # can't run unattended (no $SUDO_USER cargo env) so we also accept a
    # production-installed copy at /usr/local/bin or $AGENTUM_GATEWAY_BIN.
    #
    # P.1a: endpoint data plane preference order.
    #
    # Primary: `agentum-shield-proxy` — the endpoint-dedicated data plane
    # (SNI-first validate-then-passthrough). Small (~8 MB), no DB, no
    # authn, no JWT verifier. This is the right binary for Shield-on-
    # endpoint deployments.
    #
    # Fallback: `agentum-gateway` — the cloud/SDK gateway, kept as a
    # fallback so the legacy full-MITM path keeps working on hosts that
    # opt into it (CA install + Node/Python/OpenSSL agents). Also what
    # you get in a dev checkout that hasn't rebuilt shield-proxy yet.
    #
    # The env override split-knobs make the selection explicit:
    #   • AGENTUM_SHIELD_PROXY_BIN — force-pick the endpoint data plane
    #   • AGENTUM_GATEWAY_BIN       — force-pick the cloud gateway
    # First hit wins.
    # ENDPOINT_BIN / ENDPOINT_KIND were resolved by resolve_endpoint_bin above.
    # Back-compat alias: downstream blocks still refer to $GATEWAY.
    GATEWAY="$ENDPOINT_BIN"
    rebuild_reason=""
    if [[ -z "$GATEWAY" && $IS_REPO -eq 0 ]]; then
        # Release layout: there is no cargo workspace to build from.
        echo -e "${R}No endpoint data plane binary found.${N}" >&2
        echo -e "  Looked for agentum-shield-proxy / agentum-gateway in /usr/local/bin, /usr/bin" >&2
        echo -e "  (or set AGENTUM_SHIELD_PROXY_BIN / AGENTUM_GATEWAY_BIN). Re-run the release install.sh." >&2
        exit 1
    elif [[ -z "$GATEWAY" ]]; then
        # No endpoint binary found anywhere — fall back to the debug
        # build path for agentum-gateway, which is what dev checkouts
        # expect, and let the cargo step below materialise it.
        GATEWAY="$ROOT_DIR/target/debug/agentum-gateway"
        ENDPOINT_BIN="$GATEWAY"
        ENDPOINT_KIND="gateway"
        rebuild_reason="binary missing"
    elif [[ "$ENDPOINT_KIND" == "gateway" && "$TIER" == "ebpf" && $IS_REPO -eq 1 ]]; then
        # Gateway-only probe: the `ebpf` feature statically links aya,
        # whose public types leave "aya::Ebpf" / "cgroup_sock_addr"
        # symbols in the binary. If neither appears, the feature wasn't
        # active and we must rebuild. `agentum-shield-proxy` does not
        # carry eBPF itself (Shield does, see `agentum-shield netfilter
        # install`), so skip the probe when the chosen endpoint binary
        # is shield-proxy.
        if ! strings "$GATEWAY" 2>/dev/null | grep -qE 'cgroup_sock_addr|aya::Ebpf'; then
            rebuild_reason="existing binary built without --features ebpf (would silently skip BPF attach)"
        fi
    fi

    if [[ -n "$rebuild_reason" ]]; then
        echo -e "  ${Y}Building gateway... (${rebuild_reason})${N}"
        # cargo is installed into $HOME/.cargo/bin by rustup, but that path
        # is only added to PATH by the user's login-shell rc files
        # (~/.bashrc, ~/.zshrc, ~/.profile). A plain `sudo -u $USER bash -c`
        # inherits root's PATH, which does NOT contain $USER's ~/.cargo/bin
        # — so we must either use a login shell or locate cargo explicitly.
        # We do both: resolve the path via $SUDO_USER's HOME first (works on
        # every rustup install) and fall back to a login shell if that file
        # doesn't exist (system-package rustc, nix, etc.).
        SUDO_HOME="$(getent passwd "${SUDO_USER:-$USER}" | cut -d: -f6)"
        CARGO_BIN=""
        if [[ -x "$SUDO_HOME/.cargo/bin/cargo" ]]; then
            CARGO_BIN="$SUDO_HOME/.cargo/bin/cargo"
        fi

        build_cmd() {
            if [[ -n "$CARGO_BIN" ]]; then
                # Direct path — no login-shell dance needed.
                sudo -u "${SUDO_USER:-$USER}" \
                    env HOME="$SUDO_HOME" PATH="$SUDO_HOME/.cargo/bin:/usr/local/bin:/usr/bin:/bin" \
                    "$CARGO_BIN" "$@"
            else
                # Login shell fallback — sources user rc files so rustup-less
                # installs (distro rustc, nix, asdf) can still resolve cargo.
                sudo -u "${SUDO_USER:-$USER}" -i bash -c "cd '$ROOT_DIR' && cargo $*"
            fi
        }

        if [[ -z "$CARGO_BIN" ]] && ! sudo -u "${SUDO_USER:-$USER}" -i bash -c 'command -v cargo' >/dev/null 2>&1; then
            echo -e "${R}cargo not found for user ${SUDO_USER:-$USER}.${N}"
            echo -e "  Tried: ${SUDO_HOME}/.cargo/bin/cargo (rustup) and login-shell PATH."
            echo -e "  Fix options:"
            echo -e "    1) Build manually: cargo build -p agentum-gateway --features ebpf"
            echo -e "       (run without sudo; intercept.sh will pick up the binary on next start)"
            echo -e "    2) Install rustup: https://rustup.rs"
            exit 1
        fi

        if [[ "$TIER" == "ebpf" ]]; then
            (cd "$ROOT_DIR" && build_cmd build -p agentum-gateway --features ebpf 2>&1 | tail -10)
        else
            (cd "$ROOT_DIR" && build_cmd build -p agentum-gateway 2>&1 | tail -10)
        fi
        if [[ ! -x "$GATEWAY" ]]; then
            echo -e "${R}Gateway build failed — refusing to start.${N}"
            exit 1
        fi
    fi

    # ── Install CA cert ───────────────────────────────────────────────────
    # Probe canonical locations in order. Shield's daemon writes to
    # /var/lib/agentum/certs/ca.crt on first start (ReadWritePaths covers it),
    # so that's the primary location under the systemd unit. Fall back to the
    # repo's certs/ for dev/demo checkouts.
    CA_CERT=""
    for candidate in \
        "${AGENTUM__CERTS_DIR:-}/ca.crt" \
        "/var/lib/agentum/certs/ca.crt" \
        "$ROOT_DIR/certs/ca.crt"
    do
        if [[ -n "$candidate" && -f "$candidate" ]]; then
            CA_CERT="$candidate"
            break
        fi
    done
    if [[ -n "$CA_CERT" && -f "$CA_CERT" ]]; then
        if [[ -d /etc/ca-certificates/trust-source/anchors ]]; then
            cp "$CA_CERT" /etc/ca-certificates/trust-source/anchors/agentum-local-ca.crt
            update-ca-trust 2>/dev/null && echo -e "  ${G}CA cert installed (Arch)${N}"
        elif [[ -d /usr/local/share/ca-certificates ]]; then
            cp "$CA_CERT" /usr/local/share/ca-certificates/agentum-local-ca.crt
            update-ca-certificates 2>/dev/null && echo -e "  ${G}CA cert installed (Debian)${N}"
        elif [[ -d /etc/pki/ca-trust/source/anchors ]]; then
            cp "$CA_CERT" /etc/pki/ca-trust/source/anchors/agentum-local-ca.crt
            update-ca-trust 2>/dev/null && echo -e "  ${G}CA cert installed (RHEL)${N}"
        fi

        # Node.js (Claude Code, Cursor, Codex, vercel-ai SDK, …) does NOT honor
        # the system trust store on its own — it requires NODE_EXTRA_CA_CERTS to
        # be set in the agent's environment. Export here so any child shell
        # `source /tmp/agentum-intercept.env`-style users can pick it up; we
        # also write it into the marker file for tooling discovery.
        export NODE_EXTRA_CA_CERTS="$CA_CERT"
        echo -e "  ${G}NODE_EXTRA_CA_CERTS=$CA_CERT${N}  (export this in agent shells)"
        echo "NODE_EXTRA_CA_CERTS=$CA_CERT" > /tmp/agentum-intercept.env
    else
        echo -e "  ${Y}No CA cert found at any of:${N}"
        echo -e "  ${Y}  \$AGENTUM__CERTS_DIR/ca.crt, /var/lib/agentum/certs/ca.crt, $ROOT_DIR/certs/ca.crt${N}"
        echo -e "  ${Y}Shield should write it on first start — check journalctl -u agentum-shield.${N}"
    fi

    # ── Create system user ────────────────────────────────────────────────
    if ! id -u agentum >/dev/null 2>&1; then
        useradd -r -s /usr/sbin/nologin -d /nonexistent agentum 2>/dev/null || true
        echo -e "  ${G}Created system user 'agentum'${N}"
    fi

    if [[ $IS_REPO -eq 1 ]]; then
        # Dev checkout only: the repo .env + world-readable certs/policies for
        # the legacy gateway data plane. A release install has neither.
        source "$ROOT_DIR/.env" 2>/dev/null || true
        chmod -R o+r "$ROOT_DIR/certs" "$ROOT_DIR/policies" 2>/dev/null || true
        chmod o+rx "$ROOT_DIR" "$ROOT_DIR/certs" "$ROOT_DIR/policies" "$ROOT_DIR/policies/cedar" 2>/dev/null || true
        chmod o+rx "$GATEWAY" 2>/dev/null || true
    fi

    # ── Start the endpoint data plane ─────────────────────────────────────
    echo -e "  ${G}Starting ${ENDPOINT_KIND} on :${PROXY_PORT} (${ENDPOINT_BIN})${N}"

    EXTRA_ENV=""
    if [[ "$TIER" == "ebpf" ]]; then
        mkdir -p "$CGROUP_PATH" 2>/dev/null || true
        EXTRA_ENV="AGENTUM__CGROUP_PATH=$CGROUP_PATH"
    fi

    # Phase D.1a — local-PDP mode: when Shield is doing device-level
    # interception, the gateway should NOT require per-request auth.
    # It's already the PDP (owns the machine, has the policy cached
    # locally) and unenrolled AI agents like Claude Code / Codex
    # /Cursor / Cline / Aider / … can't supply a proxy_token anyway.
    # Synthesising a device identity lets Cedar + Gate 3 + data
    # classifier + audit all run unchanged against `device:<id>`.
    DEVICE_ID="${AGENTUM__DEVICE_ID:-$(cat /etc/machine-id 2>/dev/null | tr -d '\n')}"
    DEVICE_ID="${DEVICE_ID:-unknown-device}"
    EXTRA_ENV="$EXTRA_ENV \
        AGENTUM__ENFORCER_IDENTITY_MODE=local_device \
        AGENTUM__DEVICE_ID=$DEVICE_ID \
        AGENTUM__DEVICE_TENANT_ID=${AGENTUM__DEVICE_TENANT_ID:-00000000-0000-0000-0000-000000000001} \
        AGENTUM__DEVICE_TRUST_LEVEL=${AGENTUM__DEVICE_TRUST_LEVEL:-medium}"

    # Upstream corporate proxy passthrough (Phase B.5).
    #
    # Hosts steered by Zscaler / Netskope / Forcepoint / corporate VPNs
    # already have HTTPS_PROXY set in the environment. Overwriting it
    # with our loopback proxy would break the corporate SIG; the
    # gateway supports AGENTUM__UPSTREAM_PROXY so it chains through
    # whatever upstream proxy the host provides. `env` below wipes the
    # inherited env, so we have to capture the value now and pass it
    # explicitly to the gateway. Precedence:
    #   1. AGENTUM__UPSTREAM_PROXY — operator explicit override
    #   2. HTTPS_PROXY / https_proxy — de-facto corporate standard
    #   3. unset — gateway dials upstream directly
    # We deliberately IGNORE values pointing at our own data-plane ports
    # (a stale self-pointing env proxy would loop). A loopback corporate
    # helper (cntlm / px on 127.0.0.1:3128) is legitimate and kept.
    UPSTREAM_PROXY_VAR=""
    UPSTREAM_PROXY_URL=""
    for cand in \
        "${AGENTUM__UPSTREAM_PROXY:-}" \
        "${HTTPS_PROXY:-}" "${https_proxy:-}" \
        "${HTTP_PROXY:-}" "${http_proxy:-}"
    do
        if [[ -n "$cand" \
              && "$cand" != *":$PROXY_PORT"* \
              && "$cand" != *":7070"* \
              && "$cand" != *":17070"* ]]; then
            UPSTREAM_PROXY_VAR="AGENTUM__UPSTREAM_PROXY=$cand"
            UPSTREAM_PROXY_URL="$cand"
            echo -e "  ${G}Upstream proxy detected — chaining through ${cand##*@} (credentials redacted)${N}"
            break
        fi
    done
    UPSTREAM_NO_PROXY="${AGENTUM__UPSTREAM_NO_PROXY:-${NO_PROXY:-${no_proxy:-}}}"

    # R02: REDIRECT apps' connections to the corporate proxy endpoint into
    # shield-proxy too, so traffic that CONNECTs through it is governed.
    # The proxy host is resolved now; re-run `start` (daemon restart) if its
    # addresses change.
    REDIRECT_DEST_ARGS=()
    if [[ -n "$UPSTREAM_PROXY_URL" ]]; then
        _hp="${UPSTREAM_PROXY_URL#*://}"; _hp="${_hp##*@}"; _hp="${_hp%%/*}"
        if [[ "$_hp" == \[* ]]; then
            _ph="${_hp%%]*}"; _ph="${_ph#[}"; _pp="${_hp##*]:}"; [[ "$_pp" == "$_hp" ]] && _pp=8080
        elif [[ "$_hp" == *:* ]]; then
            _ph="${_hp%:*}"; _pp="${_hp##*:}"
        else
            _ph="$_hp"; _pp=8080
        fi
        if [[ "$_pp" =~ ^[0-9]+$ && "$_pp" != "443" ]]; then
            while read -r _ip; do
                [[ -z "$_ip" ]] && continue
                if [[ "$_ip" == *:* ]]; then
                    REDIRECT_DEST_ARGS+=(--redirect-dest "[$_ip]:$_pp")
                else
                    REDIRECT_DEST_ARGS+=(--redirect-dest "$_ip:$_pp")
                fi
            done < <(getent ahosts "$_ph" 2>/dev/null | awk '{print $1}' | sort -u)
            if [[ ${#REDIRECT_DEST_ARGS[@]} -eq 0 ]]; then
                echo -e "  ${Y}Could not resolve upstream proxy host '$_ph' — apps that CONNECT through it will NOT be governed${N}"
            fi
        fi
    fi

    # Tier 1 (eBPF) needs CAP_BPF + CAP_SYS_ADMIN + CAP_NET_ADMIN to
    # create maps and attach cgroup_sock_addr programs. The earlier
    # `sudo -u agentum` privilege drop was defense-in-depth intent but
    # breaks Tier 1 — the resulting EPERM on map creation is the
    # MapError(CreateError ... Os { code: 1 }) we caught in the log.
    #
    # On Tier 2 (iptables) we only need CAP_NET_ADMIN, which the
    # 'agentum' user does NOT have either, so we run as root there too
    # for now. A future commit can re-introduce the privilege drop via
    # `setpriv --ambient-caps cap_bpf,cap_sys_admin,cap_net_admin --reuid agentum`
    # once we add the tooling check + post-attach drop properly.
    open_log_sink
    GATEWAY_RUNNER=()
    if [[ "$TIER" == "ebpf" || "$TIER" == "iptables" ]]; then
        GATEWAY_RUNNER=()  # run as root (the script's own context)
    else
        GATEWAY_RUNNER=(sudo -u agentum)
    fi

    if [[ "$ENDPOINT_KIND" == "shield-proxy" ]]; then
        # Endpoint-dedicated data plane — tiny env. agentum-shield-proxy
        # is SNI-first passthrough today (Tier-1 from P.1). No DB, no
        # Cedar, no JWT verifier, no capability hex. Opt-in MITM scope
        # is controlled by AGENTUM__INSPECTION_MITM_HOSTS; default is
        # pure passthrough with destination-level audit.
        #
        # R18: never pass AGENTUM__DEVICE_ID="" — shell ${VAR:-} expands
        # to an empty string when unset, which the central API rejects
        # ("framing: events carry empty device_id") and traps the
        # shipper in 4xx-Permanent quarantine. When the operator hasn't
        # set it, omit the var entirely so the Rust fallback fires
        # (/etc/machine-id → "unknown-device" warn).
        DEVICE_ID_ENV=()
        if [[ -n "${AGENTUM__DEVICE_ID:-}" ]]; then
            DEVICE_ID_ENV=(AGENTUM__DEVICE_ID="$AGENTUM__DEVICE_ID")
        fi
        # R22: Drop AGENTUM__INSPECTION_MODE / AGENTUM__INSPECTION_MITM_HOSTS
        # defaults. The library's `InspectionPolicy::from_env()` now seeds
        # the LLM-catalog allowlist by default (api.openai.com,
        # api.anthropic.com, etc.) — the previous explicit
        # `passthrough` / empty pair silently overrode that source-of-truth.
        # Operators who need to disable MITM continue to export the env
        # vars themselves; `AGENTUM__INSPECTION_MITM_HOSTS=__none__` is the
        # documented escape hatch for "no catalog".
        #
        # R23: AGENTUM_CENTRAL_URL is now required (top-of-script guard).
        # No silent `localhost:7071` fallback.
        # H11: forward shield-proxy's Cedar policy-sync configuration when the
        # daemon supplied it. shield-proxy only starts its sync loop when both
        # AGENTUM__GATEWAY_URL and AGENTUM__API_KEY are set, and binds to
        # AGENTUM__AGENT_ID (the project-bound device agent) when present —
        # otherwise it keeps the device-keyed bundle route. Array form so an
        # unset var is omitted entirely (never passed as "").
        #
        # R06 (issue #5 WS1): secrets never go on the `env` argv (visible in
        # /proc/<pid>/cmdline). With a per-device key the daemon passes only
        # AGENTUM__DEVICE_KEY_FILE (a path) and no shared secret at all. When
        # the proxy runs in this script's own (root) context it inherits
        # AGENTUM__API_KEY / AGENTUM_SERVICE_SECRET_HEX from the environment;
        # only the privilege-dropping `sudo -u` runner (which resets the
        # environment) still needs them listed explicitly.
        POLICY_SYNC_ENV=()
        SECRET_ENV=()
        [[ -n "${AGENTUM__GATEWAY_URL:-}" ]] && POLICY_SYNC_ENV+=(AGENTUM__GATEWAY_URL="$AGENTUM__GATEWAY_URL")
        [[ -n "${AGENTUM__AGENT_ID:-}" ]] && POLICY_SYNC_ENV+=(AGENTUM__AGENT_ID="$AGENTUM__AGENT_ID")
        [[ -n "${AGENTUM__DEVICE_KEY_FILE:-}" ]] && POLICY_SYNC_ENV+=(AGENTUM__DEVICE_KEY_FILE="$AGENTUM__DEVICE_KEY_FILE")
        if [[ ${#GATEWAY_RUNNER[@]} -gt 0 ]]; then
            [[ -n "${AGENTUM__API_KEY:-}" ]] && SECRET_ENV+=(AGENTUM__API_KEY="$AGENTUM__API_KEY")
            [[ -n "${AGENTUM_SERVICE_SECRET_HEX:-}" ]] && SECRET_ENV+=(AGENTUM_SERVICE_SECRET_HEX="$AGENTUM_SERVICE_SECRET_HEX")
        fi
        "${GATEWAY_RUNNER[@]}" env \
            AGENTUM__SHIELD_PROXY_LISTEN="127.0.0.1:${PROXY_PORT},[::1]:${PROXY_PORT}" \
            AGENTUM__LLM_DOMAINS_EXTRA="${AGENTUM__LLM_DOMAINS_EXTRA:-}" \
            "${DEVICE_ID_ENV[@]}" \
            "${POLICY_SYNC_ENV[@]}" \
            "${SECRET_ENV[@]}" \
            AGENTUM__DEVICE_TENANT_ID="${AGENTUM__DEVICE_TENANT_ID:-tenant-demo}" \
            AGENTUM_CENTRAL_URL="$AGENTUM_CENTRAL_URL" \
            ${AGENTUM__INSPECTION_MODE:+AGENTUM__INSPECTION_MODE="$AGENTUM__INSPECTION_MODE"} \
            ${AGENTUM__INSPECTION_MITM_HOSTS:+AGENTUM__INSPECTION_MITM_HOSTS="$AGENTUM__INSPECTION_MITM_HOSTS"} \
            ${UPSTREAM_PROXY_VAR:+"$UPSTREAM_PROXY_VAR"} \
            ${UPSTREAM_NO_PROXY:+AGENTUM__UPSTREAM_NO_PROXY="$UPSTREAM_NO_PROXY"} \
            RUST_LOG="${RUST_LOG:-agentum_shield_proxy=info}" \
            "$GATEWAY" >&3 2>&1 &
    else
        # Cloud gateway in endpoint-supervised mode — full env (DB, Cedar,
        # capability hex, etc). This is the pre-P.1a path and stays
        # untouched so operators still on agentum-gateway as the
        # endpoint data plane are not affected.
        # R18: only pass AGENTUM__DEVICE_ID when set + non-empty
        # (see shield-proxy branch above for rationale).
        DEVICE_ID_ENV=()
        if [[ -n "${AGENTUM__DEVICE_ID:-}" ]]; then
            DEVICE_ID_ENV=(AGENTUM__DEVICE_ID="$AGENTUM__DEVICE_ID")
        fi
        "${GATEWAY_RUNNER[@]}" env \
            AGENTUM__GATEWAY_PORT=17070 \
            AGENTUM__MCP_GATEWAY_PORT="${AGENTUM__MCP_GATEWAY_PORT:-7072}" \
            AGENTUM__API_PORT="${AGENTUM__API_PORT:-7071}" \
            AGENTUM__HITL_TIMEOUT_SECONDS="${AGENTUM__HITL_TIMEOUT_SECONDS:-300}" \
            AGENTUM__ACCESS_REVIEW_DAYS="${AGENTUM__ACCESS_REVIEW_DAYS:-90}" \
            AGENTUM__TRANSPARENT_PROXY_PORT=$PROXY_PORT \
            AGENTUM__GATEWAY_MODE="${AGENTUM__GATEWAY_MODE:-observe}" \
            AGENTUM__DATABASE_URL="postgres://agentum:agentum_secret@localhost:5432/agentum" \
            AGENTUM__POSTGRES_URL="postgres://agentum:agentum_secret@localhost:5432/agentum" \
            AGENTUM__CLICKHOUSE_URL="http://agentum:agentum_secret@localhost:8123" \
            AGENTUM__CLICKHOUSE_DATABASE="agentum" \
            AGENTUM__SCYLLA_NODES='["127.0.0.1:9042"]' \
            AGENTUM__POLICIES_DIR="${AGENTUM__POLICIES_DIR:-$ROOT_DIR/policies/cedar}" \
            AGENTUM__CERTS_DIR="${AGENTUM__CERTS_DIR:-$ROOT_DIR/certs}" \
            AGENTUM__LOG_LEVEL="${AGENTUM__LOG_LEVEL:-info}" \
            AGENTUM__ENCRYPTION_KEY_HEX="${AGENTUM_ENCRYPTION_KEY_HEX}" \
            AGENTUM__CAPABILITY_SECRET_HEX="${AGENTUM_CAPABILITY_SECRET_HEX}" \
            AGENTUM__OPERATOR_SECRET_HEX="${AGENTUM_OPERATOR_SECRET_HEX}" \
            AGENTUM_CENTRAL_URL="$AGENTUM_CENTRAL_URL" \
            ${AGENTUM_SERVICE_SECRET_HEX:+AGENTUM_SERVICE_SECRET_HEX="$AGENTUM_SERVICE_SECRET_HEX"} \
            "${DEVICE_ID_ENV[@]}" \
            AGENTUM__DEVICE_TENANT_ID="${AGENTUM__DEVICE_TENANT_ID:-tenant-demo}" \
            ${UPSTREAM_PROXY_VAR} \
            ${EXTRA_ENV} \
            "$GATEWAY" >&3 2>&1 &
    fi

    echo $! > "$PID_FILE"
    sleep 3

    GW_PID="$(cat "$PID_FILE" 2>/dev/null)"
    if [[ -z "$GW_PID" ]] || ! kill -0 "$GW_PID" 2>/dev/null; then
        if [[ "$LOG_FILE" == "journal" ]]; then
            echo -e "${R}Gateway failed to start. See: journalctl -u agentum-shield${N}"
        else
            echo -e "${R}Gateway failed to start. Check $LOG_FILE${N}"
            tail -10 "$LOG_FILE"
        fi
        exit 1
    fi

    # ── Set up enforcement ────────────────────────────────────────────────
    if [[ "$TIER" == "ebpf" ]]; then
        # Verify — don't claim. The gateway's attach is async and can
        # fail for reasons userspace already committed to: missing CO-RE
        # relocations against this kernel's BTF, SELinux bpf perms, a
        # cgroup path that didn't exist when aya called cgroup_sock_addr
        # attach. Without verifying here we'd repeat the exact bug
        # shield-validate.sh caught: print "hooks loaded" and silently be
        # lying.
        bpf_ok=0
        if command -v bpftool >/dev/null 2>&1; then
            # Allow up to 3 s for the gateway's attach syscall to complete.
            #
            # IMPORTANT NAMING QUIRK: the kernel truncates BPF program
            # names to 15 characters (BPF_OBJ_NAME_LEN=16 including NUL).
            # Our `agentum_connect4` (16 chars) and `agentum_connect6`
            # (16 chars) both land in the kernel as `agentum_connect` —
            # the trailing digit is lost, and we cannot distinguish
            # connect4 vs connect6 by NAME alone. The attach-type field
            # (cgroup_inet4_connect / cgroup_inet6_connect) is the
            # reliable signal. Match either field.
            for i in 1 2 3 4 5 6; do
                if bpftool cgroup show "$CGROUP_PATH" 2>/dev/null \
                       | grep -qiE 'cgroup_inet[46]_connect|agentum_connect'; then
                    bpf_ok=1
                    break
                fi
                if bpftool link show 2>/dev/null \
                       | grep -qiE 'cgroup_inet[46]_connect'; then
                    bpf_ok=1
                    break
                fi
                if bpftool prog show 2>/dev/null \
                       | grep -qE 'name agentum_connect\b'; then
                    bpf_ok=1
                    break
                fi
                sleep 0.5
            done
        else
            # No bpftool — fall back to a best-effort check against the
            # global prog list. Weaker but catches the "no programs
            # loaded at all" failure mode.
            if grep -q 'cgroup_sock_addr' /proc/*/fdinfo/* 2>/dev/null; then
                bpf_ok=1
            fi
        fi
        if (( bpf_ok == 0 )); then
            echo -e "${R}✗ eBPF attach verification failed.${N}"
            echo -e "  The gateway reported success but bpftool sees no connect4/connect6 program"
            echo -e "  attached to ${CGROUP_PATH}. This usually means the gateway was built"
            echo -e "  without --features ebpf, or the attach was denied by SELinux / seccomp."
            echo -e "  Check ${LOG_FILE} for the real error, then: rm ${GATEWAY}; re-run start."
            # Best-effort clean up the gateway we just spawned so we
            # don't leave a half-running shield behind.
            kill -TERM "$(cat "$PID_FILE" 2>/dev/null)" 2>/dev/null || true
            rm -f "$PID_FILE"
            exit 2
        fi
        echo -e "  ${G}eBPF cgroup hooks attached and verified (bpftool cgroup show)${N}"
        echo -e "  ${G}Cgroup: $CGROUP_PATH${N}"
        echo -e "  ${Y}To intercept a process:${N}"
        echo -e "    echo \$PID | sudo tee $CGROUP_PATH/cgroup.procs"
    fi

    # Install Tier 2 rules (REDIRECT TCP:443 + DROP UDP:443) via the
    # agentum-shield netfilter subcommand. Single code path regardless
    # of tier — the Rust side auto-detects nft vs iptables-legacy and
    # records every rule in the state file so intercept.sh stop (which
    # calls `netfilter uninstall`) rolls back cleanly. Rules live in our
    # own namespace (inet agentum_shield / AGENTUM_SHIELD chain) and
    # cannot collide with kube-proxy, Docker, EDR products, or corporate
    # SIG agents.
    #
    # Scope:
    #   Tier 1 (ebpf):    cgroup path scope when the backend supports it
    #                     (nft native: socket cgroupv2; iptables-legacy:
    #                     falls through to chain-wide because xt_cgroup
    #                     only matches v1 IDs)
    #   Tier 2 (iptables): UID scope when no cgroup was created
    # Resolve the agentum-shield binary (search order mirrors the
    # gateway-binary search above: explicit env override, then repo-mode
    # target/ paths, then the installed system copy).
    LAUNCHER_BIN=""
    for cand in \
        "${AGENTUM_SHIELD_BIN:-}" \
        "$ROOT_DIR/target/debug/agentum-shield" \
        "$ROOT_DIR/target/release/agentum-shield" \
        "/usr/local/bin/agentum-shield" \
        "/usr/bin/agentum-shield"; do
        if [[ -n "$cand" && -x "$cand" ]]; then
            LAUNCHER_BIN="$cand"
            break
        fi
    done
    if [[ -z "$LAUNCHER_BIN" ]]; then
        echo -e "${R}agentum-shield binary missing${N}"
        echo -e "  Looked under: $ROOT_DIR/target/{debug,release}, /usr/local/bin, /usr/bin"
        echo -e "  Build: cargo build --bin agentum-shield (or set AGENTUM_SHIELD_BIN=/path)"
        kill -TERM "$(cat "$PID_FILE" 2>/dev/null)" 2>/dev/null || true
        rm -f "$PID_FILE"
        exit 2
    fi
    netfilter_args=(netfilter install --proxy-port "$PROXY_PORT" ${REDIRECT_DEST_ARGS[@]+"${REDIRECT_DEST_ARGS[@]}"})
    if [[ "$TIER" == "ebpf" ]]; then
        netfilter_args+=(--cgroup-path "$CGROUP_PATH")
    else
        # F4 scope selection:
        #   AGENTUM_SHIELD_INTERCEPT_MODE=exclude (default under systemd) →
        #     `meta skuid != <proxy-uid>`: cover every userland process,
        #     let shield-proxy's own outbound bypass to avoid a self-loop.
        #   AGENTUM_SHIELD_INTERCEPT_MODE=agent  → legacy dev semantic:
        #     only intercept $AGENT_UID. Use when targeting one known user.
        # Default is "exclude" because the legacy behaviour silently let
        # every non-root userland app bypass the proxy (F4 ship-blocker).
        # Dev users who invoke `intercept.sh start` by hand in a terminal
        # probably want the legacy behaviour — detect via TTY+no SUDO.
        if [[ -z "${AGENTUM_SHIELD_INTERCEPT_MODE:-}" ]]; then
            if [[ -n "${INVOCATION_ID:-}" || -n "${AGENTUM_INTERCEPT_FOREGROUND:-}" ]]; then
                AGENTUM_SHIELD_INTERCEPT_MODE="exclude"   # systemd / supervisor
            else
                AGENTUM_SHIELD_INTERCEPT_MODE="agent"     # interactive dev
            fi
        fi
        case "$AGENTUM_SHIELD_INTERCEPT_MODE" in
            exclude)
                # EXCLUDE the uid of the proxy itself (whoever it runs as,
                # typically 0 under systemd). If $GW_PID isn't yet a proxy,
                # fall back to this process's uid.
                proxy_uid=$(stat -c%u /proc/"$GW_PID" 2>/dev/null || id -u)
                netfilter_args+=(--exclude-uid "$proxy_uid")
                echo -e "  ${G}Intercept scope: all UIDs except shield-proxy (uid=$proxy_uid)${N}"
                ;;
            agent|*)
                netfilter_args+=(--agent-uid "$AGENT_UID")
                echo -e "  ${Y}Intercept scope: only uid=$AGENT_UID — non-$AGENT_UID traffic bypasses${N}"
                ;;
        esac
    fi
    if ! "$LAUNCHER_BIN" "${netfilter_args[@]}" 2>&1 | tail -5; then
        echo -e "${R}netfilter install failed — see error above.${N}"
        kill -TERM "$(cat "$PID_FILE" 2>/dev/null)" 2>/dev/null || true
        rm -f "$PID_FILE"
        exit 2
    fi
    echo -e "  ${G}Tier 2 rules installed via agentum-shield netfilter${N}"

    echo ""
    echo -e "  ${G}ACTIVE${N} — Interception running"
    echo ""
    echo -e "  Enforcement:  ${G}$TIER${N}"
    echo -e "  Proxy:        127.0.0.1:${PROXY_PORT}, [::1]:${PROXY_PORT} (loopback only)"
    echo -e "  PID:          $(cat $PID_FILE)"
    echo -e "  UID:          $AGENT_UID"
    if [[ "$ENDPOINT_KIND" == "shield-proxy" ]]; then
        echo -e "  Mode:         enforce (shield-proxy always enforces policy)"
    else
        echo -e "  Mode:         ${AGENTUM__GATEWAY_MODE:-observe}"
    fi
    echo -e "  Log:          $LOG_FILE"
    echo ""
    if [[ "$LOG_FILE" == "journal" ]]; then
        echo -e "  ${C}journalctl -u agentum-shield -f${N}"
    else
        echo -e "  ${C}tail -f $LOG_FILE${N}"
    fi
    echo -e "  ${C}sudo bash $0 stop${N}"

    # F1: When invoked under the Rust gateway_supervisor (which watches this
    # script's own PID), we must NOT exit while the proxy child is still
    # alive — otherwise the supervisor sees "child not alive" and respawns
    # us every ~10 s, tearing down nft rules and restarting shield-proxy
    # in a loop. Block until the proxy exits, then let our natural exit
    # code propagate to the supervisor so it can restart us IF needed.
    #
    # Detect supervised mode via AGENTUM_INTERCEPT_FOREGROUND=1; the Rust
    # supervisor sets this, interactive users don't — so the dev flow of
    # `sudo bash intercept.sh start` still exits after printing ACTIVE.
    if [[ "${AGENTUM_INTERCEPT_FOREGROUND:-0}" == "1" ]]; then
        # Propagate SIGTERM/SIGINT to the proxy child so systemd's
        # graceful-shutdown path (ExecStop / timeout) actually reaches it.
        trap 'kill -TERM "$GW_PID" 2>/dev/null; wait "$GW_PID" 2>/dev/null; exit 0' TERM INT
        wait "$GW_PID"
        rc=$?
        echo -e "  ${Y}shield-proxy exited with code $rc — letting supervisor decide next${N}"
        exit "$rc"
    fi
    ;;

# ═══════════════════════════════════════════════════════════════════════════════
stop)
    if [[ $EUID -ne 0 ]]; then echo "ERROR: needs sudo"; exit 1; fi

    echo -e "${Y}Stopping Agentum...${N}"

    if [[ "${AGENTUM_INTERCEPT_KEEP_NETFILTER:-0}" == "1" ]]; then
        # R90: daemon shutdown (restart / upgrade / crash-recovery). Keep
        # the REDIRECT + QUIC-DROP rules (and the cgroup they may match)
        # so traffic fails CLOSED until the data plane is back. To remove
        # governance: `sudo agentum-shield netfilter uninstall` or
        # `install-shield.sh --uninstall`.
        echo -e "  ${Y}netfilter rules KEPT (fail-closed until restart)${N}"
    else
        remove_netfilter_rules
        sweep_legacy_output_rules
        echo -e "  ${G}iptables rules removed${N}"

        cleanup_ebpf_cgroup
        echo -e "  ${G}eBPF cgroup cleaned${N}"
    fi

    rm -f /etc/ca-certificates/trust-source/anchors/agentum-local-ca.crt 2>/dev/null
    rm -f /usr/local/share/ca-certificates/agentum-local-ca.crt 2>/dev/null
    rm -f /etc/pki/ca-trust/source/anchors/agentum-local-ca.crt 2>/dev/null
    update-ca-trust 2>/dev/null || update-ca-certificates 2>/dev/null || true
    echo -e "  ${G}CA cert removed${N}"

    pkill -9 -f "agentum-gateway" 2>/dev/null || true
    pkill -9 -f "agentum-shield-proxy" 2>/dev/null || true
    rm -f "$PID_FILE" /tmp/agentum-intercept.env; log_file_rm
    echo -e "  ${G}Endpoint data plane stopped${N}"
    echo -e "  ${G}Clean. No traces left.${N}"
    ;;

# ═══════════════════════════════════════════════════════════════════════════════
status)
    echo -e "${C}=== Agentum Local Agent Status ===${N}"
    echo ""

    STATUS_PID="$(cat "$PID_FILE" 2>/dev/null)"
    if [[ -n "$STATUS_PID" ]] && kill -0 "$STATUS_PID" 2>/dev/null; then
        echo -e "  Gateway: ${G}RUNNING${N} (PID $STATUS_PID)"
    else
        echo -e "  Gateway: ${R}STOPPED${N}"
    fi

    echo ""
    echo "  Enforcement:"

    # eBPF
    if [[ -d "$CGROUP_PATH" ]]; then
        PROCS=$(cat "$CGROUP_PATH/cgroup.procs" 2>/dev/null | wc -l)
        echo -e "    eBPF cgroup: ${G}$CGROUP_PATH ($PROCS processes)${N}"
    else
        echo -e "    eBPF cgroup: ${Y}not active${N}"
    fi

    # iptables
    IPT=$(iptables -t nat -L OUTPUT -n 2>/dev/null | grep -c "$PROXY_PORT" || echo "0")
    if [[ "$IPT" -gt 0 ]]; then
        echo -e "    iptables:    ${G}$IPT REDIRECT rules active${N}"
    else
        echo -e "    iptables:    ${Y}no rules${N}"
    fi

    # QUIC
    QUIC=$(iptables -L OUTPUT -n 2>/dev/null | grep -c "udp dpt:443" || echo "0")
    if [[ "$QUIC" -gt 0 ]]; then
        echo -e "    QUIC block:  ${G}active${N}"
    else
        echo -e "    QUIC block:  ${Y}not active${N}"
    fi

    echo ""
    echo "  Connections:"
    ss -tnp 2>/dev/null | grep ":$PROXY_PORT" | head -5 || echo "    (none)"
    ;;

# ═══════════════════════════════════════════════════════════════════════════════
*)
    echo "Usage: sudo bash $0 {start|stop|status} [ebpf|iptables]"
    echo ""
    echo "  start            Auto-detect enforcement (shield-proxy: iptables; gateway: eBPF > iptables)"
    echo "  start ebpf       Force eBPF cgroup hooks (agentum-gateway data plane only)"
    echo "  start iptables   Force iptables REDIRECT"
    echo "  stop             Remove all rules, kill proxy, clean up"
    echo "                   (AGENTUM_INTERCEPT_KEEP_NETFILTER=1: keep rules — fail-closed)"
    echo "  status           Show enforcement status"
    echo ""
    echo "  Environment:"
    echo "    AGENTUM__GATEWAY_MODE=observe|enforce"
    echo "    AGENTUM__LOG_LEVEL=info|debug"
    echo "    AGENTUM_AGENT_UID=<uid>  (default: current user)"
    ;;
esac
