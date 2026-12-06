#!/usr/bin/env bash
set -euo pipefail

# R08 (issue #8): the installer runs as root (the one-command bootstrap and
# the bundle's install.sh both require it), and minimal hosts often have no
# `sudo` package at all. As root, run the command directly; otherwise defer
# to the real sudo. Works the same on every distro.
sudo() {
    if [[ $EUID -eq 0 ]]; then
        "$@"
    else
        command sudo "$@"
    fi
}

# install-shield.sh — Install or uninstall Agentum Shield as a system service
# (macOS launchd / Linux systemd). Templates `com.agentum.shield.plist` and
# `agentum-shield.service` (in this directory) are the single source of truth
# for the unit definition; this script substitutes the @PLACEHOLDER@ tokens
# at install time.
#
# Usage:
#   ./install-shield.sh --gateway <url> --api-key <key> [options]
#   ./install-shield.sh --uninstall
#
# On --uninstall, this script reverses the install: stops + removes the
# service unit, removes the Agentum CA cert from the system trust store,
# and reverts system_proxy via `agentum-shield` if available (best-effort).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Defaults
BINARY_PATH=""
GATEWAY_URL=""
API_KEY=""
API_KEY_FILE=""
ENROL_TOKEN=""
ENROL_TOKEN_FILE=""
SERVICE_SECRET="${AGENTUM_SERVICE_SECRET_HEX:-}"
SERVICE_SECRET_FILE=""
SECRET_ON_ARGV=""
PROJECT_ID=""
WORKSPACE_ID=""
PROXY_PORT=7070
MCP_PORT=7072
UPSTREAM_PROXY="${AGENTUM__UPSTREAM_PROXY:-}"
EXTRA_NO_PROXY=""
INSPECTION_MODE=""
MITM_HOSTS=""
ACTION="install"
PURGE=0

usage() {
    cat <<EOF
Install or uninstall Agentum Shield as a system service.

Usage:
  $0 --token-file <path> [options]               # install (project token only)
  $0 --gateway <url> --api-key-file <path> [options]   # install (legacy)
  $0 --uninstall                                 # uninstall

Required for install (one of):
  --token-file <path>   File holding the project enrolment token from the
                        console (lpe1.<gateway>.<key>; first line, "-" reads
                        stdin). The gateway URL and enrol key both come from
                        it — no IDs or shared secrets needed. (R06)
  --token <token>       Same, on the command line (visible in ps while the
                        installer runs; prefer --token-file).
  --gateway <url>       Agentum gateway API URL (e.g. http://agentum.internal:7071).
                        Optional with an lpe1 token; must match it if given.
  --api-key-file <path> File holding the API key for device enrollment
                        (first line; "-" reads it from stdin). Preferred:
                        the value never appears in the process list.
                        Either this or --api-key is required on first install.

Options:
  --api-key <key>       DEPRECATED: the key is visible in ps /
                        /proc/<pid>/cmdline while the installer runs.
                        Use --api-key-file instead.
  --service-secret-file <path>
                        File holding central's AGENTUM_SERVICE_SECRET_HEX
                        (first line; "-" reads stdin). When both file
                        options are "-", stdin line 1 is the API key and
                        line 2 the service secret.
  --binary <path>       Path to agentum-shield binary (default: auto-detect)
  --service-secret <64-hex>
                        DEPRECATED on the command line (visible in ps);
                        prefer --service-secret-file.
                        Service-principal secret (AGENTUM_SERVICE_SECRET_HEX,
                        same value as central's). Also read from the
                        AGENTUM_SERVICE_SECRET_HEX environment variable, and
                        preserved from an existing /etc/default/agentum-shield
                        on re-runs. Without it, audit shipping to central
                        (/api/v1/logs) and the service-authenticated policy
                        pull are UNAVAILABLE (a WARNING is printed).
  --project-id <uuid>   Enrol the device into this endpoint project
  --workspace-id <uuid> Workspace owning --project-id (optional; resolved
                        from the project when omitted)
  --proxy-port <port>   Legacy explicit-proxy port (default: 7070; the data
                        plane itself listens on 7073)
  --mcp-port <port>     MCP gateway port (default: 7072)
  --upstream-proxy <url>
                        Corporate egress proxy, http://[user:pass@]host:port
                        (also AGENTUM__UPSTREAM_PROXY). shield-proxy tunnels
                        upstream connections through it with CONNECT, apps
                        that CONNECT through it are governed too, and the
                        daemon's calls to central honour it. Use "none" to
                        remove a previously configured proxy.
  --no-proxy <list>     Comma-separated hosts/domains/CIDRs that bypass the
                        upstream proxy (central's host belongs here when it
                        is internal). Loopback is always added.
  --inspection-mode <mitm|optin_mitm|passthrough>
                        Which TLS connections shield-proxy decrypts (default
                        mitm = every hostname SNI). optin_mitm decrypts only
                        --mitm-hosts and splices the rest.
  --mitm-hosts <list>   Comma-separated host suffixes always decrypted
                        (required with optin_mitm, e.g. openai.com,anthropic.com)

Re-running the installer without --gateway / --api-key / --project-id /
--workspace-id reuses the values of the existing installation, so the same
command upgrades an endpoint after ./install.sh has replaced the binaries.
  --uninstall           Stop + remove the service, revert system_proxy, remove CA
  --purge               With --uninstall: also remove /var/lib/agentum (CA key,
                        enrollment cache, audit spool) and /etc/default/agentum-shield
  -h, --help            Show this help

Examples:
  $0 --gateway https://agentum.corp.internal:7071 --api-key-file /root/agentum-enrol.key \\
     --service-secret-file /root/agentum-service-secret.hex
  printf '%s\\n%s\\n' "\$KEY" "\$SECRET" | $0 --gateway https://agentum.corp.internal:7071 \\
     --api-key-file - --service-secret-file -
  $0 --gateway http://localhost:7071 --api-key agentum-dev-key-2026   # dev only (key in ps)
  $0 --gateway https://agentum.corp.internal:7071 --api-key-file <file> --binary /opt/agentum/agentum-shield
  $0 --gateway https://agentum.corp.internal:7071 --api-key-file <file> --project-id <uuid> --workspace-id <uuid>
  $0 --gateway https://agentum.corp.internal:7071 --api-key-file <file> --service-secret-file <file> \\
     --upstream-proxy http://proxy.corp.internal:3128 --no-proxy .corp.internal,10.0.0.0/8
  # Note: "sudo AGENTUM_SERVICE_SECRET_HEX=<hex> $0 ..." puts the secret on sudo's
  # argv; export it in a root shell or use --service-secret-file instead.
  $0 --uninstall
EOF
    exit 0
}

# Parse arguments
while [[ $# -gt 0 ]]; do
    case "$1" in
        --gateway)     GATEWAY_URL="$2"; shift 2 ;;
        --api-key)     API_KEY="$2"; SECRET_ON_ARGV="${SECRET_ON_ARGV} --api-key"; shift 2 ;;
        --api-key-file) API_KEY_FILE="$2"; shift 2 ;;
        --token)       ENROL_TOKEN="$2"; SECRET_ON_ARGV="${SECRET_ON_ARGV} --token"; shift 2 ;;
        --token-file)  ENROL_TOKEN_FILE="$2"; shift 2 ;;
        --service-secret-file) SERVICE_SECRET_FILE="$2"; shift 2 ;;
        --binary)      BINARY_PATH="$2"; shift 2 ;;
        --service-secret) SERVICE_SECRET="$2"; SECRET_ON_ARGV="${SECRET_ON_ARGV} --service-secret"; shift 2 ;;
        --project-id)  PROJECT_ID="$2"; shift 2 ;;
        --workspace-id) WORKSPACE_ID="$2"; shift 2 ;;
        --proxy-port)  PROXY_PORT="$2"; shift 2 ;;
        --mcp-port)    MCP_PORT="$2"; shift 2 ;;
        --upstream-proxy) UPSTREAM_PROXY="$2"; shift 2 ;;
        --no-proxy)    EXTRA_NO_PROXY="$2"; shift 2 ;;
        --inspection-mode) INSPECTION_MODE="$2"; shift 2 ;;
        --mitm-hosts)  MITM_HOSTS="$2"; shift 2 ;;
        --uninstall)   ACTION="uninstall"; shift ;;
        --purge)       PURGE=1; shift ;;
        -h|--help)     usage ;;
        *)             echo "Unknown option: $1" >&2; exit 1 ;;
    esac
done

# ── Secret inputs ────────────────────────────────────────────────────────────
# Secrets are read with the `read` builtin (no child process, so they never
# reach any argv) and are only ever written into /etc/default/agentum-shield
# (0600 root) below — never re-passed as arguments to another command.
read_secret_from() {
    # $1 = path or "-" (stdin); sets REPLY_SECRET to the first line, trimmed.
    local src="$1" line=""
    if [[ "$src" == "-" ]]; then
        IFS= read -r line || [[ -n "$line" ]] || true
    else
        if [[ ! -r "$src" ]]; then
            echo "Error: cannot read secret file $src" >&2
            exit 1
        fi
        IFS= read -r line < "$src" || [[ -n "$line" ]] || true
    fi
    line="${line//[[:space:]]/}"
    REPLY_SECRET="$line"
}
if [[ -n "$API_KEY_FILE" ]]; then
    [[ -n "$API_KEY" ]] && { echo "Error: give either --api-key or --api-key-file, not both" >&2; exit 1; }
    read_secret_from "$API_KEY_FILE"; API_KEY="$REPLY_SECRET"
    [[ -z "$API_KEY" ]] && { echo "Error: --api-key-file $API_KEY_FILE is empty" >&2; exit 1; }
fi
if [[ -n "$SERVICE_SECRET_FILE" ]]; then
    # Task M #7: --service-secret and --service-secret-file are mutually
    # exclusive (an AGENTUM_SERVICE_SECRET_HEX from the environment is
    # overridden by the file, like any other flag).
    if [[ "$SECRET_ON_ARGV" == *"--service-secret"* ]]; then
        echo "Error: give either --service-secret or --service-secret-file, not both" >&2
        exit 1
    fi
    read_secret_from "$SERVICE_SECRET_FILE"; SERVICE_SECRET="$REPLY_SECRET"
    [[ -z "$SERVICE_SECRET" ]] && { echo "Error: --service-secret-file $SERVICE_SECRET_FILE is empty" >&2; exit 1; }
fi
# R06 (issue #5 WS1): the project enrolment token. An lpe1 token carries the
# gateway URL (base64url) plus the enrol key; the daemon re-checks that the
# unit's --gateway matches the token, so a mismatch fails closed at start.
if [[ -n "$ENROL_TOKEN_FILE" ]]; then
    [[ -n "$ENROL_TOKEN" ]] && { echo "Error: give either --token or --token-file, not both" >&2; exit 1; }
    read_secret_from "$ENROL_TOKEN_FILE"; ENROL_TOKEN="$REPLY_SECRET"
    [[ -z "$ENROL_TOKEN" ]] && { echo "Error: --token-file $ENROL_TOKEN_FILE is empty" >&2; exit 1; }
fi
if [[ -n "$ENROL_TOKEN" ]]; then
    if [[ -n "$API_KEY" ]]; then
        echo "Error: give either --token(-file) or --api-key(-file), not both" >&2
        exit 1
    fi
    API_KEY="$ENROL_TOKEN"
    if [[ "$ENROL_TOKEN" == lpe1.* ]]; then
        gw_b64="${ENROL_TOKEN#lpe1.}"; gw_b64="${gw_b64%%.*}"
        gw_b64="${gw_b64//-/+}"; gw_b64="${gw_b64//_//}"
        while (( ${#gw_b64} % 4 )); do gw_b64="${gw_b64}="; done
        TOKEN_GATEWAY="$(printf '%s' "$gw_b64" | base64 -d 2>/dev/null || true)"
        unset gw_b64
        if [[ ! "$TOKEN_GATEWAY" =~ ^https?://[^[:space:]]+$ ]]; then
            echo "Error: the enrolment token is malformed (bad gateway segment)" >&2
            exit 1
        fi
        TOKEN_GATEWAY="${TOKEN_GATEWAY%/}"
        if [[ -z "$GATEWAY_URL" ]]; then
            GATEWAY_URL="$TOKEN_GATEWAY"
        elif [[ "${GATEWAY_URL%/}" != "$TOKEN_GATEWAY" ]]; then
            echo "Error: --gateway $GATEWAY_URL does not match the token's gateway ($TOKEN_GATEWAY)" >&2
            exit 1
        fi
    fi
fi
unset REPLY_SECRET ENROL_TOKEN
if [[ -n "$SECRET_ON_ARGV" ]]; then
    echo "WARNING:${SECRET_ON_ARGV} passed on the command line is DEPRECATED — the value is visible" >&2
    echo "         in the process list (ps, /proc/<pid>/cmdline) and shell history." >&2
    echo "         Use --token-file / --api-key-file / --service-secret-file (or \"-\" for stdin) instead." >&2
fi

# ── Helpers ──────────────────────────────────────────────────────────────────

# >>> env-file quoting helpers (Task M #7)
# Values written to /etc/default/agentum-shield are double-quoted for the
# systemd EnvironmentFile parser, which inside double quotes turns \\ \" \$
# and \` into the literal character. Escaping those four keeps any value
# (e.g. a KEK passphrase or proxy URL containing `"`, `\` or `$`) intact and
# stops it from being reinterpreted. Newlines / CRs cannot be represented on
# one line and are rejected (fail-closed).
env_line() {
    # $1 = key, $2 = value; prints KEY="escaped-value".
    local key="$1" v="$2"
    if [[ "$v" == *$'\n'* || "$v" == *$'\r'* ]]; then
        echo "Error: env-file value for $key must not contain newlines" >&2
        exit 1
    fi
    v="${v//\\/\\\\}"
    v="${v//\"/\\\"}"
    v="${v//\$/\\\$}"
    v="${v//\`/\\\`}"
    printf '%s="%s"\n' "$key" "$v"
}
env_unquote() {
    # Reverse of env_line's quoting for a value read back from the env file.
    # A legacy unquoted value (older installer) is returned unchanged.
    local v="$1" out="" c i
    if [[ ${#v} -ge 2 && "$v" == \"*\" ]]; then
        v="${v:1:${#v}-2}"
        for ((i = 0; i < ${#v}; i++)); do
            c="${v:i:1}"
            if [[ "$c" == "\\" && $((i + 1)) -lt ${#v} ]]; then
                case "${v:i+1:1}" in
                    \\|\"|\$|\`) i=$((i + 1)); c="${v:i:1}" ;;
                esac
            fi
            out+="$c"
        done
        v="$out"
    fi
    printf '%s' "$v"
}
# <<< env-file quoting helpers

# Render a template file with @TOKEN@ → value substitutions. Uses sed with a
# delimiter unlikely to appear in URLs or paths so we don't have to escape.
# The systemd unit no longer contains @AGENTUM_API_KEY@ (the key lives in
# /etc/default/agentum-shield); the substitution remains for the macOS
# launchd plist, which has no EnvironmentFile equivalent.
#
# Pure-bash substitution (no sed): passing the API key to `sed -e` would put
# it on sed's argv, visible in `ps` for the lifetime of the call.
render_template() {
    local template="$1" content
    content="$(<"$template")"
    content="${content//@AGENTUM_BINARY@/$BINARY_PATH}"
    content="${content//@AGENTUM_GATEWAY@/$GATEWAY_URL}"
    content="${content//@AGENTUM_API_KEY@/$API_KEY}"
    content="${content//@AGENTUM_PROXY_PORT@/$PROXY_PORT}"
    content="${content//@AGENTUM_MCP_PORT@/$MCP_PORT}"
    printf '%s\n' "$content"
}

# Remove the Agentum CA from the system trust store. Best-effort; tries every
# distro path in turn so a misconfigured trust dir doesn't block uninstall.
# Mirrors the install paths used by `agentum-shield::ca_install`.
remove_system_ca() {
    local removed=0
    # Both anchor names: `agentum-ca.crt` is what the daemon installs today
    # (platform/linux/ca.rs CA_ANCHOR_FILENAME); `agentum-local-ca.crt` is the
    # legacy name. Missing either left the MITM CA trusted after uninstall.
    for dir in \
        /etc/ca-certificates/trust-source/anchors \
        /usr/local/share/ca-certificates \
        /etc/pki/ca-trust/source/anchors
    do
        for name in agentum-ca.crt agentum-local-ca.crt; do
            if [[ -f "$dir/$name" ]]; then
                sudo rm -f "$dir/$name"
                removed=1
            fi
        done
    done
    # The daemon also publishes the CA through /etc/environment
    # (NODE_EXTRA_CA_CERTS, SSL_CERT_FILE, …); drop only those lines.
    if [[ -f /etc/environment ]] && grep -qE '^(NODE_EXTRA_CA_CERTS|SSL_CERT_FILE|SSL_CERT_DIR|REQUESTS_CA_BUNDLE|CURL_CA_BUNDLE|HTTPX_CA_BUNDLE)=.*agentum' /etc/environment; then
        sudo sed -i -E '/^(NODE_EXTRA_CA_CERTS|SSL_CERT_FILE|SSL_CERT_DIR|REQUESTS_CA_BUNDLE|CURL_CA_BUNDLE|HTTPX_CA_BUNDLE)=.*agentum/d' /etc/environment
        echo "  Agentum CA env vars removed from /etc/environment"
    fi
    # ALWAYS refresh: the daemon's SIGTERM rollback (and `intercept.sh stop`)
    # usually delete the anchor files before we get here, which left the
    # /etc/ssl/certs symlinks and the bundled copy behind because the refresh
    # was gated on us having deleted a file ourselves.
    sudo update-ca-trust 2>/dev/null || sudo update-ca-certificates 2>/dev/null || true
    # Belt-and-braces: prune any dangling agentum symlinks the refresh missed.
    sudo find /etc/ssl/certs -maxdepth 1 -xtype l -name 'agentum*' -delete 2>/dev/null || true
    if [[ $removed -eq 1 ]]; then
        echo "  CA cert removed from system trust store"
    else
        echo "  System trust store refreshed (CA anchor already removed by the daemon)"
    fi

    # macOS: drop from System keychain (matches `security add-trusted-cert`
    # used by ca_install on darwin). Best-effort — if the cert was never
    # added (e.g. install ran without --gateway/--api-key) the delete is a no-op.
    if [[ "$(uname -s)" == "Darwin" ]]; then
        sudo security delete-certificate -c "Agentum Local CA" \
            /Library/Keychains/System.keychain 2>/dev/null || true
    fi
}

# R90: remove the Tier-2 REDIRECT / QUIC-DROP rules. The daemon KEEPS them
# on stop/restart (fail-closed: a restarting Shield must never let non-root
# HTTPS go direct), so uninstall is where governance is actually switched
# off. `agentum-shield netfilter uninstall` rolls back the journal and
# deletes our own table/chain; the direct commands below cover a missing
# binary. Both only ever touch Agentum's own namespace.
remove_netfilter_rules() {
    if [[ -n "${BINARY_PATH:-}" && -x "${BINARY_PATH}" ]]; then
        sudo "$BINARY_PATH" netfilter uninstall >/dev/null 2>&1 || true
    fi
    if command -v nft &>/dev/null; then
        sudo nft delete table inet agentum_shield 2>/dev/null || true
    fi
    if command -v iptables &>/dev/null; then
        sudo iptables -t nat -D OUTPUT -j AGENTUM_SHIELD 2>/dev/null || true
        sudo iptables -D OUTPUT -j AGENTUM_SHIELD 2>/dev/null || true
        sudo iptables -t nat -F AGENTUM_SHIELD 2>/dev/null || true
        sudo iptables -F AGENTUM_SHIELD 2>/dev/null || true
        sudo iptables -t nat -X AGENTUM_SHIELD 2>/dev/null || true
        sudo iptables -X AGENTUM_SHIELD 2>/dev/null || true
    fi
    echo "  Tier 2 netfilter rules removed (inet agentum_shield / AGENTUM_SHIELD)"
}

# Best-effort revert of system HTTPS_PROXY config. We invoke
# `agentum-shield` if available since it owns the canonical platform-specific
# logic (networksetup on macOS, gsettings on GNOME, env files elsewhere); if
# unavailable we leave the system as-is rather than guess.
revert_system_proxy() {
    if [[ -n "${BINARY_PATH:-}" && -x "${BINARY_PATH}" ]]; then
        # No public CLI for revert today; the daemon does it on shutdown. Stopping
        # the service via systemctl/launchctl above already triggered SIGTERM, so
        # the daemon should have run system_proxy::remove_system_proxy() in its
        # own cleanup path. This block is here to make that intent explicit and
        # to add a future hook if we add `agentum-shield shield-revert`.
        echo "  System proxy revert handled by the daemon's SIGTERM cleanup hook"
    fi
}

# ── Resolve binary path (needed for both install and uninstall paths) ───────
if [[ -z "$BINARY_PATH" ]]; then
    if command -v agentum-shield &>/dev/null; then
        BINARY_PATH="$(command -v agentum-shield)"
    elif [[ -f /usr/local/bin/agentum-shield ]]; then
        BINARY_PATH="/usr/local/bin/agentum-shield"
    elif [[ -f "$SCRIPT_DIR/../../bin/agentum-shield" ]]; then
        # Release layout: /usr/local/share/agentum/install-shield.sh ->
        # /usr/local/bin/agentum-shield.
        BINARY_PATH="$(cd "$SCRIPT_DIR/../../bin" && pwd)/agentum-shield"
    elif [[ -f "$SCRIPT_DIR/../../../target/release/agentum-shield" ]]; then
        BINARY_PATH="$(cd "$SCRIPT_DIR/../../../target/release" && pwd)/agentum-shield"
    fi
fi

OS="$(uname -s)"

# ── Uninstall path ───────────────────────────────────────────────────────────
uninstall_macos() {
    local PLIST_NAME="com.agentum.shield"
    local PLIST_DEST="/Library/LaunchDaemons/${PLIST_NAME}.plist"

    if launchctl list "$PLIST_NAME" &>/dev/null; then
        echo "Stopping $PLIST_NAME..."
        sudo launchctl unload "$PLIST_DEST" 2>/dev/null || true
    fi
    if [[ -f "$PLIST_DEST" ]]; then
        sudo rm -f "$PLIST_DEST"
        echo "  Removed $PLIST_DEST"
    fi
    revert_system_proxy
    remove_system_ca
    echo ""
    echo "Agentum Shield uninstalled (macOS)."
}

uninstall_linux() {
    local SERVICE_NAME="agentum-shield"
    local SERVICE_DEST="/etc/systemd/system/${SERVICE_NAME}.service"

    if systemctl is-active "$SERVICE_NAME" &>/dev/null; then
        echo "Stopping $SERVICE_NAME..."
        sudo systemctl stop "$SERVICE_NAME"
    fi
    if systemctl is-enabled "$SERVICE_NAME" &>/dev/null; then
        sudo systemctl disable "$SERVICE_NAME"
    fi
    if [[ -f "$SERVICE_DEST" ]]; then
        sudo rm -f "$SERVICE_DEST"
        sudo systemctl daemon-reload
        echo "  Removed $SERVICE_DEST"
    fi
    remove_netfilter_rules
    revert_system_proxy
    remove_system_ca
    # R08 (issue #8): ONE uninstall removes everything the bundle installed —
    # previously this left the binaries, and uninstall-shield.sh left the
    # nft/iptables REDIRECT rules (refusing outbound HTTPS afterwards).
    local f
    for f in /usr/local/bin/agentum-shield /usr/local/bin/agentum-shield-proxy \
             /usr/local/bin/agentum-gateway; do
        if [[ -e "$f" || -L "$f" ]]; then
            sudo rm -f "$f"
            echo "  Removed $f"
        fi
    done
    for f in /usr/local/lib/agentum /usr/local/share/agentum; do
        if [[ -d "$f" ]]; then
            sudo rm -rf "$f"
            echo "  Removed $f"
        fi
    done
    # Local state: the CA private key, enrollment cache, signing keys and any
    # unshipped audit segments live under /var/lib/agentum; the API key + KEK
    # live in /etc/default/agentum-shield. Kept by default so a reinstall
    # resumes the same device identity and no queued audit is lost; --purge
    # removes them (decommissioning a host).
    if [[ "${PURGE:-0}" -eq 1 ]]; then
        sudo rm -rf /var/lib/agentum
        sudo rm -f /etc/default/agentum-shield
        echo "  Purged /var/lib/agentum and /etc/default/agentum-shield"
    else
        echo "  Kept /var/lib/agentum (CA key, enrollment cache, audit spool) and"
        echo "  /etc/default/agentum-shield (API key, KEK, service secret). Re-run with"
        echo "  --uninstall --purge to remove them when decommissioning this host."
    fi
    echo ""
    echo "Agentum Shield uninstalled (Linux)."
}

if [[ "$ACTION" == "uninstall" ]]; then
    case "$OS" in
        Darwin) uninstall_macos ;;
        Linux)  uninstall_linux ;;
        *)      echo "Unsupported OS for uninstall: $OS" >&2; exit 1 ;;
    esac
    exit 0
fi

# ── Re-run / upgrade: reuse the existing installation's settings ────────────
# Fleet tools re-run the installer after replacing binaries; requiring the
# (single-use, already burned) enrolment token again would make upgrades
# impossible, and dropping an omitted --project-id would silently unbind the
# device. Values given on the command line always win.
EXISTING_UNIT=/etc/systemd/system/agentum-shield.service
EXISTING_ENV=/etc/default/agentum-shield
existing_env_value() {
    sudo test -f "$EXISTING_ENV" || return 0
    env_unquote "$(sudo sed -n "s/^$1=//p" "$EXISTING_ENV" | head -1)"
}
if [[ "$OS" == "Linux" ]]; then
    if [[ -z "$GATEWAY_URL" && -f "$EXISTING_UNIT" ]]; then
        GATEWAY_URL="$(sed -n 's/^[[:space:]]*--gateway[[:space:]]\{1,\}\([^[:space:]]\{1,\}\).*/\1/p' "$EXISTING_UNIT" | head -1)"
        [[ -n "$GATEWAY_URL" ]] && echo "  reusing gateway from the existing unit: $GATEWAY_URL"
    fi
    if [[ -z "$API_KEY" ]]; then
        API_KEY="$(existing_env_value AGENTUM_API_KEY)"
        [[ -n "$API_KEY" ]] && echo "  reusing the API key from $EXISTING_ENV"
    fi
    if [[ -z "$PROJECT_ID" ]]; then
        PROJECT_ID="$(existing_env_value AGENTUM__PROJECT_ID)"
        [[ -n "$PROJECT_ID" ]] && echo "  reusing project id $PROJECT_ID"
    fi
    if [[ -z "$WORKSPACE_ID" ]]; then
        WORKSPACE_ID="$(existing_env_value AGENTUM__WORKSPACE_ID)"
    fi
fi

# ── Install path: validate required args ────────────────────────────────────
if [[ -z "$GATEWAY_URL" ]]; then
    echo "Error: --gateway is required (or pass an lpe1 --token-file, which carries it)" >&2
    exit 1
fi
if [[ -z "$API_KEY" ]]; then
    echo "Error: --token-file (or --api-key-file) is required" >&2
    exit 1
fi
# N11: the service secret is the 32-byte HMAC key shared with central
# (AGENTUM_SERVICE_SECRET_HEX). When given, it must be exactly 64 hex chars;
# a malformed value is rejected here rather than silently ignored by the
# daemon at runtime.
if [[ -n "$SERVICE_SECRET" && ! "$SERVICE_SECRET" =~ ^[0-9a-fA-F]{64}$ ]]; then
    echo "Error: --service-secret / AGENTUM_SERVICE_SECRET_HEX must be exactly 64 hex characters (32 bytes)" >&2
    exit 1
fi

# R02: corporate egress proxy. Only plain http:// proxies (CONNECT over TCP).
if [[ -n "$UPSTREAM_PROXY" && "$UPSTREAM_PROXY" != "none" ]]; then
    if [[ "$UPSTREAM_PROXY" == https://* ]]; then
        echo "Error: --upstream-proxy must be an http:// proxy URL (TLS to the proxy is not supported)" >&2
        exit 1
    fi
    if [[ "$UPSTREAM_PROXY" == *[[:space:]]* ]]; then
        echo "Error: --upstream-proxy must not contain whitespace" >&2
        exit 1
    fi
    [[ "$UPSTREAM_PROXY" == *://* ]] || UPSTREAM_PROXY="http://$UPSTREAM_PROXY"
fi
case "$INSPECTION_MODE" in
    ""|mitm|passthrough) ;;
    optin_mitm)
        if [[ -z "$MITM_HOSTS" ]]; then
            echo "Error: --inspection-mode optin_mitm needs --mitm-hosts (otherwise nothing is governed)" >&2
            exit 1
        fi ;;
    *) echo "Error: --inspection-mode must be mitm, optin_mitm or passthrough" >&2; exit 1 ;;
esac
if [[ "$MITM_HOSTS" == *[[:space:]]* ]]; then
    MITM_HOSTS="$(printf '%s' "$MITM_HOSTS" | tr -d '[:space:]')"
fi
if [[ "$EXTRA_NO_PROXY" == *[[:space:]]* ]]; then
    EXTRA_NO_PROXY="$(printf '%s' "$EXTRA_NO_PROXY" | tr -d '[:space:]')"
fi

if [[ -z "$BINARY_PATH" ]]; then
    echo "Error: agentum-shield not found. Specify --binary or install it to /usr/local/bin/" >&2
    exit 1
fi

if [[ ! -x "$BINARY_PATH" ]]; then
    echo "Error: $BINARY_PATH is not executable" >&2
    exit 1
fi

echo "Agentum Shield Installer"
echo "========================"
echo "  Binary:     $BINARY_PATH"
echo "  Gateway:    $GATEWAY_URL"
if [[ -n "$PROJECT_ID" ]]; then echo "  Project:    $PROJECT_ID"; fi
if [[ -n "$WORKSPACE_ID" ]]; then echo "  Workspace:  $WORKSPACE_ID"; fi
echo "  Proxy Port: $PROXY_PORT"
echo "  MCP Port:   $MCP_PORT"
echo ""

install_macos() {
    local PLIST_NAME="com.agentum.shield"
    local PLIST_DEST="/Library/LaunchDaemons/${PLIST_NAME}.plist"
    local TEMPLATE="$SCRIPT_DIR/${PLIST_NAME}.plist"

    if [[ ! -f "$TEMPLATE" ]]; then
        echo "Error: template not found at $TEMPLATE" >&2
        exit 1
    fi

    # Idempotent reinstall: unload existing service before overwriting unit file.
    # `launchctl unload` returns non-zero if the service isn't loaded, so we
    # || true through it. Stopping cleanly here lets the daemon revert
    # system_proxy via its SIGTERM hook before the new instance comes up.
    if launchctl list "$PLIST_NAME" &>/dev/null; then
        echo "Existing service found — unloading for reinstall..."
        sudo launchctl unload "$PLIST_DEST" 2>/dev/null || true
    fi

    echo "Rendering launchd plist from template..."
    render_template "$TEMPLATE" | sudo tee "$PLIST_DEST" > /dev/null
    sudo chmod 644 "$PLIST_DEST"
    sudo chown root:wheel "$PLIST_DEST"

    echo "Loading service..."
    sudo launchctl load "$PLIST_DEST"

    echo ""
    echo "Agentum Shield installed successfully."
    echo ""
    echo "  Status:     sudo launchctl list $PLIST_NAME"
    echo "  Logs:       tail -f /var/log/agentum-shield.log"
    echo "  Uninstall:  sudo $0 --uninstall"
}

install_linux() {
    local SERVICE_NAME="agentum-shield"
    local SERVICE_DEST="/etc/systemd/system/${SERVICE_NAME}.service"
    local TEMPLATE="$SCRIPT_DIR/${SERVICE_NAME}.service"
    local STATE_DIR="/var/lib/agentum"

    if [[ ! -f "$TEMPLATE" ]]; then
        echo "Error: template not found at $TEMPLATE" >&2
        exit 1
    fi

    # Idempotent reinstall: stop existing instance before rewriting unit file.
    if systemctl is-active "$SERVICE_NAME" &>/dev/null; then
        echo "Existing service running — stopping for reinstall..."
        sudo systemctl stop "$SERVICE_NAME"
    fi

    # Provision the state directory. The systemd unit has
    # ReadWritePaths=/var/lib/agentum so Shield can write the rollback
    # journal under it; if the directory doesn't exist at service
    # start, Shield will create it — but pre-creating makes permissions
    # explicit and avoids a narrow race where a backup tool snapshots
    # the host before Shield first flushes.
    #
    # F20: mode 0755 (not 0750) so unprivileged agent processes can
    # traverse in to read the Agentum CA at /var/lib/agentum/certs/ca.crt
    # (mode 0644) and /var/lib/agentum/.agentum/ca.pem. File-level
    # permissions still protect sensitive contents — see shield-state.json
    # and keys/*.seed which stay 0600. 0750 locked non-root agents out
    # of traversing the dir and they couldn't load the MITM CA.
    sudo install -d -m 0755 -o root -g root "$STATE_DIR"

    # M1 + R07A: provision /etc/default/agentum-shield (0600) with the API key
    # (AGENTUM_API_KEY — clap reads it via `env`, so it never appears on the
    # ExecStart command line / in `ps` / `systemctl show`), optional
    # AGENTUM__PROJECT_ID / AGENTUM__WORKSPACE_ID, and AGENTUM_KEK_PASSPHRASE
    # so the at-rest segment encryption key is stable across daemon restarts.
    # The systemd unit declares `EnvironmentFile=-/etc/default/agentum-shield`,
    # so this file is the ONLY supported channel for the secret (it never
    # appears in `systemctl show` or journal metadata).
    #
    # Idempotency rules:
    #   1. If $AGENTUM_KEK_PASSPHRASE is set in the installer's environment,
    #      use that (operator brought their own).
    #   2. Else if the env file already exists and contains an
    #      AGENTUM_KEK_PASSPHRASE=, KEEP THAT VALUE. Rotating the KEK after
    #      segments have been sealed would render existing at-rest audit
    #      data unreadable — operators must use the dedicated R07B rotation
    #      path for that, never a reinstall.
    #   3. Else mint a fresh 32-byte base64 passphrase.
    #
    # N11: AGENTUM_SERVICE_SECRET_HEX follows rules 1–2 (flag/env → existing
    # file value) but is NEVER minted here — it must equal central's secret.
    # R06: it is optional — the per-device key from enrolment authenticates
    # /api/v1/logs and the bundle pull; the secret is only a fallback for a
    # pre-R06 central.
    provision_env_file() {
        local ENV_FILE=/etc/default/agentum-shield
        local KEK=""
        if [[ -z "$SERVICE_SECRET" ]] && sudo test -f "$ENV_FILE" && \
           sudo grep -q '^AGENTUM_SERVICE_SECRET_HEX=' "$ENV_FILE"; then
            SERVICE_SECRET="$(env_unquote "$(sudo sed -n 's/^AGENTUM_SERVICE_SECRET_HEX=//p' "$ENV_FILE" | head -1)")"
            if [[ "$SERVICE_SECRET" =~ ^[0-9a-fA-F]{64}$ ]]; then
                echo "  preserving existing AGENTUM_SERVICE_SECRET_HEX in $ENV_FILE"
            else
                echo "  WARNING: existing AGENTUM_SERVICE_SECRET_HEX in $ENV_FILE is not 64 hex chars; dropping it" >&2
                SERVICE_SECRET=""
            fi
        fi
        if [[ -n "${AGENTUM_KEK_PASSPHRASE:-}" ]]; then
            KEK="$AGENTUM_KEK_PASSPHRASE"
        elif sudo test -f "$ENV_FILE" && \
             sudo grep -q '^AGENTUM_KEK_PASSPHRASE=' "$ENV_FILE"; then
            KEK="$(env_unquote "$(sudo sed -n 's/^AGENTUM_KEK_PASSPHRASE=//p' "$ENV_FILE" | head -1)")"
            echo "  preserving existing AGENTUM_KEK_PASSPHRASE in $ENV_FILE"
        else
            KEK="$(openssl rand -base64 32 2>/dev/null \
                   || head -c 32 /dev/urandom | base64)"
            echo "  generated new AGENTUM_KEK_PASSPHRASE for at-rest audit encryption"
        fi
        # Values must be single-line (systemd EnvironmentFile format).
        local v
        for v in "$API_KEY" "$PROJECT_ID" "$WORKSPACE_ID" "$KEK" "$SERVICE_SECRET" \
                 "$INSPECTION_MODE" "$MITM_HOSTS" "$UPSTREAM_PROXY" "$EXTRA_NO_PROXY"; do
            if [[ "$v" == *$'\n'* || "$v" == *$'\r'* ]]; then
                echo "Error: env-file values must not contain newlines" >&2
                exit 1
            fi
        done
        # Preserve operator-added lines (e.g. AGENTUM_INTERCEPT_PID);
        # rewrite only the keys we manage.
        # R02: proxy keys are managed only when --upstream-proxy was given
        # (or "none" to drop them); otherwise an existing setting survives.
        local PROXY_KEYS_RE=""
        local NO_PROXY_VALUE=""
        if [[ -n "$UPSTREAM_PROXY" ]]; then
            PROXY_KEYS_RE="|AGENTUM__UPSTREAM_PROXY|AGENTUM__UPSTREAM_NO_PROXY|HTTPS_PROXY|HTTP_PROXY|NO_PROXY"
            NO_PROXY_VALUE="localhost,127.0.0.1,::1${EXTRA_NO_PROXY:+,$EXTRA_NO_PROXY}"
        fi
        if [[ -n "$INSPECTION_MODE" || -n "$MITM_HOSTS" ]]; then
            PROXY_KEYS_RE="${PROXY_KEYS_RE}|AGENTUM__INSPECTION_MODE|AGENTUM__INSPECTION_MITM_HOSTS"
        fi
        local preserved=""
        if sudo test -f "$ENV_FILE"; then
            preserved="$(sudo grep -vE "^(AGENTUM_KEK_PASSPHRASE|AGENTUM_API_KEY|AGENTUM_SERVICE_SECRET_HEX|AGENTUM__PROJECT_ID|AGENTUM__WORKSPACE_ID${PROXY_KEYS_RE})="'|^# Managed by install-shield.sh|^# via EnvironmentFile=|^# Mode 0600 root:root' "$ENV_FILE" || true)"
        fi
        local tmp
        tmp="$(umask 077 && mktemp)"
        {
            echo "# Managed by install-shield.sh. Sourced by the systemd unit"
            echo "# via EnvironmentFile=-/etc/default/agentum-shield."
            echo "# Mode 0600 root:root — values must not leak to journalctl or systemctl show."
            env_line AGENTUM_KEK_PASSPHRASE "$KEK"
            env_line AGENTUM_API_KEY "$API_KEY"
            if [[ -n "$SERVICE_SECRET" ]]; then env_line AGENTUM_SERVICE_SECRET_HEX "$SERVICE_SECRET"; fi
            if [[ -n "$PROJECT_ID" ]]; then env_line AGENTUM__PROJECT_ID "$PROJECT_ID"; fi
            if [[ -n "$WORKSPACE_ID" ]]; then env_line AGENTUM__WORKSPACE_ID "$WORKSPACE_ID"; fi
            if [[ -n "$INSPECTION_MODE" ]]; then env_line AGENTUM__INSPECTION_MODE "$INSPECTION_MODE"; fi
            if [[ -n "$MITM_HOSTS" ]]; then env_line AGENTUM__INSPECTION_MITM_HOSTS "$MITM_HOSTS"; fi
            if [[ -n "$UPSTREAM_PROXY" && "$UPSTREAM_PROXY" != "none" ]]; then
                env_line AGENTUM__UPSTREAM_PROXY "$UPSTREAM_PROXY"
                env_line AGENTUM__UPSTREAM_NO_PROXY "$NO_PROXY_VALUE"
                env_line HTTPS_PROXY "$UPSTREAM_PROXY"
                env_line HTTP_PROXY "$UPSTREAM_PROXY"
                env_line NO_PROXY "$NO_PROXY_VALUE"
            fi
            if [[ -n "$preserved" ]]; then printf '%s\n' "$preserved"; fi
        } > "$tmp"
        sudo install -m 0600 -o root -g root "$tmp" "$ENV_FILE"
        rm -f "$tmp"
        echo "  wrote $ENV_FILE (0600): AGENTUM_KEK_PASSPHRASE, AGENTUM_API_KEY${SERVICE_SECRET:+, AGENTUM_SERVICE_SECRET_HEX}${PROJECT_ID:+, AGENTUM__PROJECT_ID}${WORKSPACE_ID:+, AGENTUM__WORKSPACE_ID}"
        if [[ -n "$UPSTREAM_PROXY" && "$UPSTREAM_PROXY" != "none" ]]; then
            echo "  upstream proxy: ${UPSTREAM_PROXY##*@} (no_proxy: $NO_PROXY_VALUE)"
        elif [[ "$UPSTREAM_PROXY" == "none" ]]; then
            echo "  upstream proxy: removed"
        fi
        if [[ -z "$SERVICE_SECRET" ]]; then
            # R06 (issue #5 WS1): not an error any more. After enrolment the
            # daemon authenticates audit shipping and the policy pull with its
            # own per-device key (/var/lib/agentum/.agentum/device_key.json),
            # so no shared secret is needed on the device. A central older
            # than R06 still needs --service-secret-file.
            echo "  no AGENTUM_SERVICE_SECRET_HEX on this device (expected): audit + policy pull use the per-device key"
        fi
    }
    provision_env_file

    echo "Rendering systemd unit from template..."
    render_template "$TEMPLATE" | sudo tee "$SERVICE_DEST" > /dev/null
    sudo chmod 644 "$SERVICE_DEST"

    sudo systemctl daemon-reload
    sudo systemctl enable "$SERVICE_NAME"
    sudo systemctl start "$SERVICE_NAME"

    # Post-install sanity: a few seconds after start, check that the
    # unit is actually active. If it flapped on boot due to a
    # preflight failure the operator wants to see that immediately,
    # not next time they remember to `systemctl status`.
    sleep 2
    if ! systemctl is-active --quiet "$SERVICE_NAME"; then
        echo "Warning: $SERVICE_NAME did not stay active. Check logs:"
        echo "  sudo journalctl -u $SERVICE_NAME --no-pager -n 50"
    fi

    # Print the systemd-analyze security score. Low exposure = low
    # number; our unit is sized for ≤ 2.5 (very low / safe). Anything
    # higher means some hardening directive got dropped during edit.
    if command -v systemd-analyze >/dev/null 2>&1; then
        local score
        # Cosmetic only — never let a missing/reformatted score line abort the
        # installer under `set -e -o pipefail` (it did: exit 1 right after
        # `systemctl start`, with the success banner never printed).
        score="$(systemd-analyze security "$SERVICE_NAME" 2>/dev/null \
                 | grep -oE '→ [0-9]+\.[0-9]+' | head -1 | tr -d '→ ' || true)"
        if [[ -n "$score" ]]; then
            echo "  systemd-analyze security score: $score (lower = safer)"
        fi
    fi

    echo ""
    echo "Agentum Shield installed and started."
    echo ""
    echo "  Status:     sudo systemctl status $SERVICE_NAME"
    echo "  Logs:       sudo journalctl -u $SERVICE_NAME -f"
    echo "  Uninstall:  sudo $0 --uninstall"
}

case "$OS" in
    Darwin) install_macos ;;
    Linux)  install_linux ;;
    *)
        echo "Unsupported OS: $OS" >&2
        echo "Use install-shield.ps1 for Windows." >&2
        exit 1
        ;;
esac
