#!/usr/bin/env bash
# uninstall-shield.sh — Remove Agentum Shield from a Linux/macOS host.
#
# By default this preserves the device's enrolled auth token
# (`/var/lib/agentum/device.json`) so a subsequent re-install can resume
# the same identity without re-enrolling against the gateway. Pass
# `--purge` to remove EVERYTHING under /var/lib/agentum, including the
# token and on-disk policies.
#
# What this script reverses:
#   1. systemd unit (Linux) / launchd plist (macOS) — stop, disable, rm
#   2. Binaries:    /usr/local/bin/agentum-shield, agentum-shield-proxy,
#                   agentum-gateway
#   3. Helpers:     /usr/local/share/agentum/intercept.sh
#   4. Env file:    /etc/default/agentum-shield
#   5. Trust store: /usr/local/share/ca-certificates/agentum-local-ca.crt
#                   (and equivalents on Arch / RHEL)
#   6. State dir:   /var/lib/agentum/  (preserved unless --purge)
#
# Re-installing with the preserved token: just re-run install-shield.sh —
# the daemon detects the existing device.json and skips enrollment.
#
# Exit code is 0 on success, non-zero only on a fatal error. Missing
# files / inactive units are NOT fatal — uninstall is idempotent.

set -euo pipefail

usage() {
    cat <<EOF
Usage: $0 [--purge] [--dry-run]

Uninstall Agentum Shield from this host.

Options:
  --purge      Also delete /var/lib/agentum (token, certs, state). Default
               is to preserve the auth token so a future install can
               resume the same identity.
  --dry-run    Print what would be removed without removing anything.
  -h, --help   This message.

Examples:
  sudo $0                # remove install, keep token
  sudo $0 --purge        # remove install AND token
  sudo $0 --dry-run      # preview only
EOF
}

PURGE=0
DRY_RUN=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --purge)   PURGE=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

OS="$(uname -s)"
SERVICE_NAME="agentum-shield"
STATE_DIR="/var/lib/agentum"

# ── helpers ─────────────────────────────────────────────────────────────────

# Run a destructive command, or echo it under --dry-run.
do_run() {
    if [[ $DRY_RUN -eq 1 ]]; then
        echo "  [dry-run] $*"
    else
        "$@"
    fi
}

# Privileged variant. Adds `sudo` automatically when not running as root.
do_sudo() {
    if [[ $DRY_RUN -eq 1 ]]; then
        echo "  [dry-run] sudo $*"
        return 0
    fi
    if [[ "$(id -u)" -eq 0 ]]; then
        "$@"
    else
        sudo "$@"
    fi
}

# Stop + disable + remove the systemd unit. Idempotent.
stop_systemd_unit() {
    if ! command -v systemctl >/dev/null 2>&1; then
        return 0
    fi
    if systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then
        echo "  Stopping ${SERVICE_NAME}.service"
        do_sudo systemctl stop "$SERVICE_NAME" || true
    fi
    if systemctl is-enabled --quiet "$SERVICE_NAME" 2>/dev/null; then
        echo "  Disabling ${SERVICE_NAME}.service"
        do_sudo systemctl disable "$SERVICE_NAME" || true
    fi
    local unit="/etc/systemd/system/${SERVICE_NAME}.service"
    if [[ -f "$unit" ]]; then
        echo "  Removing $unit"
        do_sudo rm -f "$unit"
        do_sudo systemctl daemon-reload || true
    fi
}

# Stop launchd job + remove plist. macOS only. Idempotent.
stop_launchd_job() {
    local label="com.agentum.shield"
    local plist="/Library/LaunchDaemons/${label}.plist"
    if [[ -f "$plist" ]]; then
        echo "  Unloading $label"
        do_sudo launchctl bootout system "$plist" 2>/dev/null \
            || do_sudo launchctl unload "$plist" 2>/dev/null || true
        echo "  Removing $plist"
        do_sudo rm -f "$plist"
    fi
}

# Drop the trust-anchor we installed. Three paths are tried — Debian/
# Ubuntu, Arch, and RHEL — so a single script works across distros.
remove_system_ca() {
    local removed=0
    local p
    for p in \
        /usr/local/share/ca-certificates/agentum-local-ca.crt \
        /etc/ca-certificates/trust-source/anchors/agentum-local-ca.crt \
        /etc/pki/ca-trust/source/anchors/agentum-local-ca.crt
    do
        if [[ -f "$p" ]]; then
            echo "  Removing $p"
            do_sudo rm -f "$p"
            removed=1
        fi
    done
    if [[ $removed -eq 1 ]]; then
        do_sudo update-ca-certificates 2>/dev/null \
            || do_sudo update-ca-trust 2>/dev/null || true
    fi

    if [[ "$OS" == "Darwin" ]]; then
        # Best-effort — install used `security add-trusted-cert` so undo
        # is `security delete-certificate -c "Agentum Local CA"`.
        do_sudo security delete-certificate -c "Agentum Local CA" \
            /Library/Keychains/System.keychain 2>/dev/null || true
    fi
}

# Remove tracked binaries and shared helpers. Untracked files (e.g. an
# operator-installed agentum-cli for unrelated tooling) are NOT touched.
remove_binaries() {
    local f
    for f in /usr/local/bin/agentum-shield \
             /usr/local/bin/agentum-shield-proxy \
             /usr/local/bin/agentum-gateway
    do
        if [[ -f "$f" || -L "$f" ]]; then
            echo "  Removing $f"
            do_sudo rm -f "$f"
        fi
    done
    if [[ -d /usr/local/share/agentum ]]; then
        echo "  Removing /usr/local/share/agentum"
        do_sudo rm -rf /usr/local/share/agentum
    fi
}

# Remove the env file installed by the launcher. The contents may
# include the operator API key + gateway URL — drop a 0600 backup
# alongside the token tarball so an operator who customised it can
# recover their values.
ENV_FILE_BACKUP=""
remove_env_file() {
    local env="/etc/default/${SERVICE_NAME}"
    if [[ -f "$env" ]]; then
        local ts; ts="$(date -u +%Y%m%dT%H%M%SZ)"
        ENV_FILE_BACKUP="/var/agentum-env-backup-${ts}"
        echo "  Backing up $env to ${ENV_FILE_BACKUP}"
        if [[ $DRY_RUN -eq 0 ]]; then
            do_sudo cp -p "$env" "${ENV_FILE_BACKUP}"
            do_sudo chmod 0600 "${ENV_FILE_BACKUP}"
        fi
        echo "  Removing $env"
        do_sudo rm -f "$env"
    fi
}

# Drop the state directory. Token-preserving by default — backs up
# device.json + the keys/ subdir into a tarball under /var/lib/agentum
# *before* removing the rest, then keeps that tarball even when the
# parent dir goes away (relocates to /var/agentum-token-backup-<ts>.tgz
# so a `--purge` later still finds it).
remove_state_dir() {
    if [[ ! -d "$STATE_DIR" ]]; then
        return 0
    fi

    if [[ $PURGE -eq 1 ]]; then
        echo "  Removing $STATE_DIR (--purge)"
        do_sudo rm -rf "$STATE_DIR"
        return 0
    fi

    # Default: token-preserving uninstall.
    local ts; ts="$(date -u +%Y%m%dT%H%M%SZ)"
    local out="/var/agentum-token-backup-${ts}.tgz"
    if [[ ! -f "${STATE_DIR}/device.json" ]]; then
        # Nothing to preserve. Just leave the state dir alone — re-install
        # will reuse it as-is.
        echo "  No device.json found; leaving $STATE_DIR untouched"
        return 0
    fi
    local files=("device.json")
    [[ -d "${STATE_DIR}/keys" ]] && files+=("keys")
    if [[ $DRY_RUN -eq 1 ]]; then
        echo "  [dry-run] sudo tar -czf $out -C $STATE_DIR ${files[*]}"
        echo "  [dry-run] sudo chmod 0600 $out"
    else
        echo "  Archiving auth token + keys to $out"
        # tar -C so the archive is rooted at /var/lib/agentum/ and
        # restoring is a `tar xf $out -C /var/lib/agentum` one-liner.
        do_sudo tar -czf "$out" -C "$STATE_DIR" "${files[@]}"
        do_sudo chmod 0600 "$out"
    fi
    echo "  Removing $STATE_DIR (token preserved at $out)"
    do_sudo rm -rf "$STATE_DIR"
    TOKEN_BACKUP_PATH="$out"
}
TOKEN_BACKUP_PATH=""

# ── main ────────────────────────────────────────────────────────────────────

# R08 (issue #8): on Linux there is ONE uninstall — install-shield.sh
# --uninstall — which also removes the nft/iptables REDIRECT rules. (This
# script used to skip them, leaving outbound HTTPS refused after uninstall.)
# State under /var/lib/agentum is kept unless --purge, as there.
if [[ "$OS" == "Linux" && $DRY_RUN -eq 0 ]]; then
    for s in "$(dirname "${BASH_SOURCE[0]}")/install-shield.sh" \
             /usr/local/share/agentum/install-shield.sh; do
        if [[ -f "$s" ]]; then
            args=(--uninstall)
            [[ $PURGE -eq 1 ]] && args+=(--purge)
            exec bash "$s" "${args[@]}"
        fi
    done
    echo "install-shield.sh not found next to this script or under /usr/local/share/agentum;" >&2
    echo "falling back to the legacy removal (netfilter rules are NOT removed by it)." >&2
fi

echo "Uninstalling Agentum Shield..."
[[ $PURGE   -eq 1 ]] && echo "  mode: PURGE (auth token will be deleted)"
[[ $DRY_RUN -eq 1 ]] && echo "  mode: DRY-RUN (nothing will be modified)"

case "$OS" in
    Linux)  stop_systemd_unit ;;
    Darwin) stop_launchd_job ;;
    *) echo "Unsupported OS: $OS — service stop step skipped" >&2 ;;
esac

remove_binaries
remove_env_file
remove_system_ca
remove_state_dir

echo ""
echo "Agentum Shield uninstalled."
if [[ $PURGE -eq 0 && $DRY_RUN -eq 0 ]]; then
    if [[ -n "$TOKEN_BACKUP_PATH" ]]; then
        echo ""
        echo "Auth token preserved at:"
        echo "  $TOKEN_BACKUP_PATH"
        echo ""
        echo "To re-install and resume the same device identity:"
        echo "  sudo install -d -m 0755 /var/lib/agentum"
        echo "  sudo tar xzf $TOKEN_BACKUP_PATH -C /var/lib/agentum"
        echo "  # then re-run install-shield.sh as before"
    fi
    if [[ -n "$ENV_FILE_BACKUP" ]]; then
        echo ""
        echo "Env file backed up at: $ENV_FILE_BACKUP"
    fi
fi
