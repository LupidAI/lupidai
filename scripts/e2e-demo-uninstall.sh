#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
#  Agentum e2e demo uninstaller — ENDPOINT ONLY.
#
#  Does NOT touch docker / central. Your docker stack keeps running.
#  Reverses only what e2e-demo-install.sh installed on this host:
#    1. systemd unit + system_proxy revert + CA removal (install-shield.sh --uninstall).
#    2. Tier-2 netfilter rollback via `agentum-shield netfilter uninstall`.
#    3. /var/lib/agentum/  (prompts unless --yes).
#
#  The device's row in central's DB is left as-is so you can re-enroll
#  without going through a full teardown. To clear that, drop the row by
#  hand or reset the DB.
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VAR_LIB=/var/lib/agentum
ASSUME_YES=0
[[ "${1:-}" == "--yes" ]] && ASSUME_YES=1

log()  { printf "\033[1;34m[uninstall]\033[0m %s\n" "$*"; }
warn() { printf "\033[1;33m[uninstall]\033[0m %s\n" "$*" >&2; }
die()  { printf "\033[1;31m[uninstall]\033[0m %s\n" "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run as root (sudo)"
cd "$REPO_ROOT"

# We don't touch docker in this script; compose detection is only here in
# case a future step wants it. No fatal error if compose isn't found.
# shellcheck source=scripts/lib/detect-compose.sh
source "$REPO_ROOT/scripts/lib/detect-compose.sh" 2>/dev/null || true

# ── 1. systemd unit ─────────────────────────────────────────────────────────
INSTALL_SH="$REPO_ROOT/crates/agentum-shield/service/install-shield.sh"
if [[ -x "$INSTALL_SH" ]]; then
  log "removing systemd unit (+ system_proxy revert + CA uninstall)"
  "$INSTALL_SH" --uninstall || warn "install-shield.sh --uninstall returned nonzero (continuing)"
else
  warn "install-shield.sh not found; skipping"
fi

# ── 2. Tier-2 netfilter rollback ────────────────────────────────────────────
# Prefer the installed copy (outside $HOME) — the repo-relative path may
# be owned by a different user and unreadable under strict sudo.
BINARY=""
for cand in /usr/local/bin/agentum-shield "$REPO_ROOT/target/release/agentum-shield"; do
  [[ -x "$cand" ]] && { BINARY="$cand"; break; }
done
if [[ -n "$BINARY" ]]; then
  log "rolling back netfilter rules ($BINARY netfilter uninstall)"
  "$BINARY" netfilter uninstall || warn "netfilter uninstall returned nonzero (continuing)"
else
  warn "agentum-shield binary not found; trying intercept.sh stop"
  [[ -x "$REPO_ROOT/scripts/intercept.sh" ]] && "$REPO_ROOT/scripts/intercept.sh" stop || true
fi
# Remove the installed copies.
[[ -f /usr/local/bin/agentum-shield ]] && rm -f /usr/local/bin/agentum-shield
[[ -f /usr/local/bin/agentum-gateway ]] && rm -f /usr/local/bin/agentum-gateway
[[ -f /usr/local/lib/agentum/agentum-ebpf.o ]] && rm -f /usr/local/lib/agentum/agentum-ebpf.o
[[ -f /usr/local/share/agentum/intercept.sh ]] && rm -f /usr/local/share/agentum/intercept.sh
[[ -d /usr/local/share/agentum/policies ]] && rm -rf /usr/local/share/agentum/policies
[[ -d /usr/local/share/agentum/certs ]] && rm -rf /usr/local/share/agentum/certs
# (new location): staged policies/certs under /var/lib/agentum get removed
# by the `rm -rf /var/lib/agentum` below — no separate entry needed.
[[ -f /etc/default/agentum-shield ]] && rm -f /etc/default/agentum-shield

# Remove the Agentum CA from the system trust store + the profile.d snippet
# written by e2e-demo-install.sh.
for p in \
  /etc/ca-certificates/trust-source/anchors/agentum.crt \
  /etc/pki/ca-trust/source/anchors/agentum.crt \
  /usr/local/share/ca-certificates/agentum.crt; do
  [[ -f "$p" ]] && { rm -f "$p"; log "removed $p"; }
done
# Refresh whichever trust store is in use so the removal takes effect.
trust extract-compat 2>/dev/null || update-ca-trust extract 2>/dev/null || update-ca-certificates 2>/dev/null || true
[[ -f /etc/profile.d/agentum-ca.sh ]] && rm -f /etc/profile.d/agentum-ca.sh
[[ -d /usr/local/lib/agentum ]] && rmdir --ignore-fail-on-non-empty /usr/local/lib/agentum 2>/dev/null || true
[[ -d /usr/local/share/agentum ]] && rmdir --ignore-fail-on-non-empty /usr/local/share/agentum 2>/dev/null || true

# ── 3. Endpoint state ───────────────────────────────────────────────────────
if [[ -d "$VAR_LIB" ]]; then
  if [[ $ASSUME_YES -eq 0 ]]; then
    printf "\n%s contains:\n" "$VAR_LIB"
    ls -la "$VAR_LIB" 2>/dev/null || true
    printf "\nDelete everything above? [y/N] "
    read -r reply
    if [[ ! "$reply" =~ ^[Yy]$ ]]; then
      log "keeping $VAR_LIB — re-run with --yes to force"
      exit 0
    fi
  fi
  log "removing $VAR_LIB"
  rm -rf "$VAR_LIB"
fi

log "done. Docker stack left running."
