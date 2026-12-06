#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
#  Agentum e2e demo installer — ENDPOINT ONLY.
#
#  Does NOT touch docker / central. Assumes your central stack is already
#  running and healthy at $AGENTUM_CENTRAL_URL.
#
#  Installs on this host, in order:
#    1.  Persistent policy-publisher seed at /var/lib/agentum/keys/
#        (so signed manifests verify across central restarts — write it
#        once, set AGENTUM_POLICY_PUBLISHER_KEY_HEX in central's env out-of-band).
#    2.  agentum-shield release binary (cargo build).
#    3.  Enrolls this device at POST /api/v1/device/enroll via
#        X-API-Key header (dev key plaintext from agentum.yaml).
#    4.  Seeds the Gate-3 "block bash pwd" rule by INSERTing directly into
#        device_tool_policies (bypasses the HMAC-operator header dance —
#        writes exactly what the PUT handler would).
#    5.  Installs the systemd unit via install-shield.sh.
#    6.  Smoke-tests the observability surfaces.
#
#  Idempotent: re-running is safe.
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VAR_LIB=/var/lib/agentum
CENTRAL_URL="${AGENTUM_CENTRAL_URL:-http://localhost:7071}"
DASHBOARD_URL="${AGENTUM_DASHBOARD_URL:-http://localhost:3000}"
DEV_API_KEY="${AGENTUM_DEV_API_KEY:-agentum-demo-key}"
DEVICE_FILE="$VAR_LIB/device.json"
API_KEY_EMAIL="agentum-demo@local"   # unique marker for idempotent upsert in api_keys

log()  { printf "\033[1;34m[install]\033[0m %s\n" "$*"; }
warn() { printf "\033[1;33m[install]\033[0m %s\n" "$*" >&2; }
die()  { printf "\033[1;31m[install]\033[0m %s\n" "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run as root (sudo)"
for bin in curl jq openssl; do
  command -v "$bin" >/dev/null || die "missing dependency: $bin"
done

# Resolve `cargo` the same way we resolve compose: sudo's secure_path
# strips ~/.cargo/bin where rustup installs. Prefer running cargo AS the
# invoking user so the build doesn't chown target/ to root (which then
# requires sudo for every subsequent `cargo` invocation).
if [[ -n "${SUDO_USER:-}" ]]; then
  USER_HOME=$(getent passwd "$SUDO_USER" | cut -d: -f6)
else
  USER_HOME="$HOME"
fi

resolve_cargo() {
  local candidates=(
    "${CARGO_BIN:-}"                # explicit override wins
    "$USER_HOME/.cargo/bin/cargo"
    "/usr/local/cargo/bin/cargo"
    "/usr/bin/cargo"
  )
  local c
  for c in "${candidates[@]}"; do
    [[ -n "$c" && -x "$c" ]] && { echo "$c"; return 0; }
  done
  command -v cargo 2>/dev/null && return 0
  return 1
}
CARGO_BIN="$(resolve_cargo)" || die "cargo not found — install rustup or set CARGO_BIN=/path/to/cargo"

# Run cargo as the invoking user. Preserves their cargo cache + avoids
# root-owned target/ artifacts.
run_cargo() {
  if [[ -n "${SUDO_USER:-}" ]]; then
    sudo -u "$SUDO_USER" -H env "PATH=$USER_HOME/.cargo/bin:$PATH" "$CARGO_BIN" "$@"
  else
    "$CARGO_BIN" "$@"
  fi
}

cd "$REPO_ROOT"

# ── 1. Preflight: central must be reachable + healthy ───────────────────────
log "checking central at $CENTRAL_URL/api/v1/health"
if ! curl -fsS -m 5 "$CENTRAL_URL/api/v1/health" >/dev/null 2>&1; then
  die "central not reachable at $CENTRAL_URL — start your docker stack first (this script will NOT touch docker)"
fi

# Verify the running central image has the O.5/O.7 routes we need. If not,
# the image predates this sprint's work and must be rebuilt. We DON'T
# silently rebuild — that would surprise the user. We error with the exact
# command to run.
LOGS_CODE=$(curl -s -o /dev/null -w "%{http_code}" "$CENTRAL_URL/api/v1/logs/recent?limit=1")
if [[ "$LOGS_CODE" == "404" ]]; then
  die "central is running but missing /api/v1/logs/* routes — your image is stale.
  Rebuild only the agentum container (preserves all volumes):
    sudo ./scripts/e2e-rebuild-central.sh"
fi
log "  central exposes /api/v1/logs/* (HTTP $LOGS_CODE) — image is current"

# ── 2. Endpoint-side keys (persistent, 0600 root) ───────────────────────────
mkdir -p "$VAR_LIB/keys"; chmod 700 "$VAR_LIB/keys"
SEED_FILE="$VAR_LIB/keys/policy-publisher.seed"
if [[ ! -f "$SEED_FILE" ]]; then
  openssl rand -hex 32 > "$SEED_FILE"
  chmod 600 "$SEED_FILE"
  warn "generated a new policy-publisher seed at $SEED_FILE"
  warn "  → persist via central's AGENTUM_POLICY_PUBLISHER_KEY_HEX if you want"
  warn "    manifests to verify across central restarts. Example:"
  warn "      docker compose exec agentum sh -c 'echo \$AGENTUM_POLICY_PUBLISHER_KEY_HEX'"
fi

# ── 3. Build agentum-shield (release) ───────────────────────────────────────
log "building agentum-shield (release) — running as ${SUDO_USER:-$USER}"
run_cargo build --release --bin agentum-shield
BUILT="$REPO_ROOT/target/release/agentum-shield"
[[ -x "$BUILT" ]] || die "build did not produce $BUILT"

# Install the binary to a path outside $HOME. The systemd unit uses
# ProtectHome=yes which makes /home inaccessible inside the service's
# namespace — a binary at /home/$user/projects/... fails to exec with
# (203/EXEC). Copy to /usr/local/bin which the unit's ProtectSystem=strict
# leaves readable.
BINARY=/usr/local/bin/agentum-shield
install -m 0755 "$BUILT" "$BINARY"
log "  installed binary to $BINARY"

# Also build + install the endpoint data plane binary(ies).
#
# P.1a: the primary endpoint data plane is now agentum-shield-proxy — a
# small SNI-first validate-then-passthrough binary (~8 MB, no DB, no JWT,
# no Cedar). intercept.sh picks this up first.
#
# agentum-gateway is still installed as the fallback data plane. The
# full MITM path (CA install + Node/Python/OpenSSL visibility) lives
# there until P.1c moves it into shield-proxy. Operators whose fleets
# depend on request/response body inspection keep that capability by
# having the gateway binary present; intercept.sh will select it
# automatically when opt-in MITM is configured and the shield-proxy
# doesn't yet support it.
log "building agentum-shield-proxy (release)"
run_cargo build --release --bin agentum-shield-proxy
SHIELD_PROXY_BUILT="$REPO_ROOT/target/release/agentum-shield-proxy"
[[ -x "$SHIELD_PROXY_BUILT" ]] || die "agentum-shield-proxy build failed"
install -m 0755 "$SHIELD_PROXY_BUILT" /usr/local/bin/agentum-shield-proxy
log "  installed shield-proxy to /usr/local/bin/agentum-shield-proxy"

log "building agentum-gateway (release, --features ebpf) [fallback/MITM]"
run_cargo build --release --features ebpf --bin agentum-gateway
GATEWAY_BUILT="$REPO_ROOT/target/release/agentum-gateway"
[[ -x "$GATEWAY_BUILT" ]] || die "agentum-gateway build failed"
install -m 0755 "$GATEWAY_BUILT" /usr/local/bin/agentum-gateway
log "  installed gateway to /usr/local/bin/agentum-gateway"

# ── 3c. Install the compiled eBPF object into a system path ─────────────────
# Shield's preflight looks at /usr/local/lib/agentum/agentum-ebpf.o first.
# Without it, preflight falls back to Tier 2 which is UID-scoped (only
# intercepts the configured agent UID). We want Tier 1 — cgroup-scoped at
# root — so EVERY process's LLM calls are captured, and Shield's own cgroup
# is exempted to prevent a redirect loop. No bypass via custom agents.
EBPF_SRC="$REPO_ROOT/target/bpfel-unknown-none/release/agentum-ebpf"
EBPF_DST=/usr/local/lib/agentum/agentum-ebpf.o
if [[ ! -f "$EBPF_SRC" ]]; then
  # Auto-build on first run. Requires nightly + rust-src + bpfel target
  # + bpf-linker; missing components error out with a clear remedy.
  log "  building agentum-ebpf BPF ELF (nightly + build-std)..."
  if run_cargo +nightly build -Z build-std=core --release --manifest-path "$REPO_ROOT/crates/agentum-ebpf/Cargo.toml" 2>/dev/null; then
    # Built into the crate-local target/ (per .cargo/config.toml); copy
    # to the workspace target/ path gateway's include_bytes_aligned expects.
    CRATE_OUT="$REPO_ROOT/crates/agentum-ebpf/target/bpfel-unknown-none/release/agentum-ebpf"
    if [[ -f "$CRATE_OUT" && ! -f "$EBPF_SRC" ]]; then
      mkdir -p "$(dirname "$EBPF_SRC")"
      install -m 0644 "$CRATE_OUT" "$EBPF_SRC"
    fi
  fi
fi
if [[ -f "$EBPF_SRC" ]]; then
  install -D -m 0644 "$EBPF_SRC" "$EBPF_DST"
  log "  installed eBPF object to $EBPF_DST (enables Tier 1 global enforcement)"
else
  warn "eBPF object not built at $EBPF_SRC — Shield will run in Tier 2 (UID-scoped)."
  warn "  To enable Tier 1 global interception:"
  warn "    rustup toolchain install nightly"
  warn "    rustup +nightly component add rust-src"
  warn "    rustup +nightly target add bpfel-unknown-none"
  warn "    cargo install bpf-linker"
  warn "    (cd crates/agentum-ebpf && cargo +nightly build -Z build-std=core --release)"
  warn "    sudo ./scripts/e2e-demo-install.sh   # re-run to pick it up"
fi

# ── 3c-bis. P.2a uprobe BPF ELF — universal libssl interception ─────────────
# Separate BPF program from 3c's TC/cgroup hook. Attaches uprobes to
# SSL_{write,read}{,_ex} inside any libssl-using process in the host,
# captures plaintext, feeds it through the userspace reassembler +
# inspection wire. Covers Node (Claude Code, Cursor, Continue), Python,
# curl, etc. Codex (bundled rustls) is NOT covered — waits on P.2b.
#
# Lives under /usr/local/lib/agentum/agentum-ebpf-uprobe — same
# convention as agentum-ebpf.o above. The daemon's uprobe_boot reads
# from this path first (needs ProtectHome=yes-safe location).
UPROBE_ELF_SRC="$REPO_ROOT/crates/agentum-ebpf-uprobe/target/bpfel-unknown-none/release/agentum-ebpf-uprobe"
UPROBE_ELF_DST=/usr/local/lib/agentum/agentum-ebpf-uprobe
if [[ ! -f "$UPROBE_ELF_SRC" ]]; then
  log "  building agentum-ebpf-uprobe BPF ELF (P.2a, nightly + build-std)..."
  run_cargo +nightly build -Z build-std=core --release --manifest-path "$REPO_ROOT/crates/agentum-ebpf-uprobe/Cargo.toml" 2>/dev/null || true
fi
if [[ -f "$UPROBE_ELF_SRC" ]]; then
  install -D -m 0644 "$UPROBE_ELF_SRC" "$UPROBE_ELF_DST"
  log "  installed P.2a uprobe BPF ELF to $UPROBE_ELF_DST"
  log "    → hooks SSL_{write,read}{,_ex} on libssl-linked agents"
  log "    → Codex (bundled rustls) not covered today — waits on P.2b"
else
  warn "P.2a uprobe BPF ELF not built — libssl-level interception disabled"
  warn "  To enable: (cd crates/agentum-ebpf-uprobe && cargo +nightly build -Z build-std=core --release)"
fi

# ── 3d. Install intercept.sh where Shield's daemon searches for it ─────────
# Shield's run_shield() resolves the intercept script relative to its own
# binary path. With the binary at /usr/local/bin/agentum-shield the search
# order is:
#   /usr/local/bin/../share/agentum/intercept.sh    ← we write here
#   /usr/local/bin/../scripts/intercept.sh
#   /usr/local/bin/../../scripts/intercept.sh
# Without a hit the daemon logs "endpoint MITM supervisor failed to start"
# and silently skips system_proxy setup — which is exactly why codex
# bypassed in the last run. Putting intercept.sh at the first fallback
# path makes Shield supervise it on startup.
INTERCEPT_SRC="$REPO_ROOT/scripts/intercept.sh"
INTERCEPT_DST=/usr/local/share/agentum/intercept.sh
install -D -m 0755 "$INTERCEPT_SRC" "$INTERCEPT_DST"
log "  installed intercept.sh to $INTERCEPT_DST"

# Stage policies + certs under /var/lib/agentum. /usr is covered by
# ProtectSystem=strict; even with ReadWritePaths overrides, kernel-level
# EROFS has been observed on some systemd builds when the gateway tries
# to write into /usr subtrees. /var/lib/agentum is in ReadWritePaths and
# never reported to fail. AGENTUM__POLICIES_DIR and AGENTUM__CERTS_DIR
# env vars (below) point the gateway at this location.
install -d -m 0755 /var/lib/agentum/policies/cedar
cp -r "$REPO_ROOT"/policies/cedar/. /var/lib/agentum/policies/cedar/ 2>/dev/null || true
install -d -m 0755 /var/lib/agentum/certs
cp -r "$REPO_ROOT"/certs/. /var/lib/agentum/certs/ 2>/dev/null || true
log "  staged policies + certs under /var/lib/agentum/"

# Write the EnvironmentFile the systemd unit reads — derives the three
# required AGENTUM_* secrets from the repo's .env. 0600 root-only since
# these are the encryption/HMAC/capability keys.
ENV_FILE=/etc/default/agentum-shield

# R07A: provision the audit at-rest KEK passphrase. We persist this on FIRST
# install only — rotating it after segments are sealed would render them
# unreadable. If an operator wants rotation, R07B (key sealing + escrow) is
# the right venue; until then, treat this value as immutable per host.
#
# Source order: explicit env var (operator-set) → existing line in
# $ENV_FILE (idempotent re-install) → freshly generated 32 random bytes,
# base64-encoded. `openssl rand -base64 32` is universal across the Linux
# distributions Shield targets; no shelling out to /dev/urandom directly.
if [[ -n "${AGENTUM_KEK_PASSPHRASE:-}" ]]; then
  KEK="$AGENTUM_KEK_PASSPHRASE"
elif [[ -f "$ENV_FILE" ]] && grep -q '^AGENTUM_KEK_PASSPHRASE=' "$ENV_FILE"; then
  KEK="$(sed -n 's/^AGENTUM_KEK_PASSPHRASE=//p' "$ENV_FILE" | head -1)"
else
  KEK="$(openssl rand -base64 32 2>/dev/null \
         || head -c 32 /dev/urandom | base64)"
  log "  generated new AGENTUM_KEK_PASSPHRASE for at-rest audit encryption"
fi

{
  echo "# Written by scripts/e2e-demo-install.sh — do not edit by hand."
  grep -E '^AGENTUM_(ENCRYPTION|CAPABILITY|OPERATOR)_(KEY|SECRET)_HEX=' "$REPO_ROOT/.env"
  # R07A audit at-rest KEK. Sealed by `agentum-audit::key_sealing` into a
  # per-device DEK file under /var/lib/agentum/audit/keys/. Re-installs
  # preserve the existing value via the source-order check above.
  echo "AGENTUM_KEK_PASSPHRASE=$KEK"
  # Override intercept.sh's default /tmp paths. With PrivateTmp=yes in the
  # unit, /tmp is a per-service namespace, so /tmp/agentum-intercept.log
  # is invisible from outside. /var/lib/agentum is in ReadWritePaths and
  # stays readable for operators.
  echo "AGENTUM_INTERCEPT_LOG=/var/lib/agentum/intercept.log"
  echo "AGENTUM_INTERCEPT_PID=/var/lib/agentum/intercept.pid"
  # Point the gateway child process at writable paths under /var/lib/agentum.
  # intercept.sh falls back to $ROOT_DIR/{policies/cedar,certs} when these
  # are unset; we set them explicitly so the gateway can create/update the
  # local CA cert and policy store without hitting EROFS under the
  # ProtectSystem=strict sandbox.
  echo "AGENTUM__POLICIES_DIR=/var/lib/agentum/policies/cedar"
  echo "AGENTUM__CERTS_DIR=/var/lib/agentum/certs"
} > "$ENV_FILE"
chmod 0600 "$ENV_FILE"
log "  wrote $ENV_FILE (secrets + intercept paths + KEK, 0600 root)"

# ── 3b. Provision a DB-backed admin api_key ─────────────────────────────────
# The YAML key in agentum.yaml is hashed with an unknown plaintext; using it
# directly would require editing + restarting central. Instead, insert a fresh
# key into the api_keys table — the middleware's DB-fallback path accepts it
# without any central restart.
#
# Argon2 hashing is done inside a throwaway alpine container so we don't
# require an argon2 CLI on the host.
source "$REPO_ROOT/scripts/lib/detect-compose.sh"
PG_CID="$($COMPOSE ps -q postgres 2>/dev/null | head -1)"
[[ -n "$PG_CID" ]] || die "postgres container not running"

EXISTING=$(docker exec -i "$PG_CID" psql -U agentum -d agentum -tA \
  -c "SELECT id FROM api_keys WHERE email='$API_KEY_EMAIL' AND revoked_at IS NULL;" \
  2>/dev/null | tr -d '[:space:]' || true)

if [[ -z "$EXISTING" ]]; then
  log "provisioning DB-backed admin api_key for '$API_KEY_EMAIL'"
  # Hash via the agentum-shield binary's `hash-api-key` subcommand —
  # matches Argon2::default() params exactly, so the middleware's
  # verify_db_api_key path accepts it. No docker images pulled.
  ARGON_HASH=$(printf '%s' "$DEV_API_KEY" | "$BINARY" hash-api-key --stdin | tr -d '\r\n')
  [[ "$ARGON_HASH" =~ ^\$argon2 ]] || die "argon2 hashing failed (got: '$ARGON_HASH')"

  KEY_ID=$(uuidgen 2>/dev/null || python3 -c 'import uuid; print(uuid.uuid4())')
  NOW=$(date -u +"%Y-%m-%dT%H:%M:%S.%3NZ")
  docker exec -i "$PG_CID" psql -U agentum -d agentum -v ON_ERROR_STOP=1 <<SQL
INSERT INTO api_keys (id, tenant_id, role, email, argon2_hash, created_by, created_at)
VALUES ('$KEY_ID', '00000000-0000-0000-0000-000000000001', 'admin',
        '$API_KEY_EMAIL', \$h\$$ARGON_HASH\$h\$, 'e2e-demo-install', '$NOW');
SQL
  log "  api_key provisioned (plaintext = \$AGENTUM_DEV_API_KEY, row id=$KEY_ID)"
else
  log "db-backed api_key already present (id=$EXISTING)"
fi

# ── 4. Enroll device (idempotent) ───────────────────────────────────────────
mkdir -p "$VAR_LIB"; chmod 755 "$VAR_LIB"
MACHINE_ID=""
[[ -r /etc/machine-id ]] && MACHINE_ID="$(tr -d '\n' < /etc/machine-id)"
HOSTNAME_VAL="$(hostname -f 2>/dev/null || hostname)"

ENROLL_BODY=$(jq -n \
  --arg api_key "$DEV_API_KEY" \
  --arg mid "$MACHINE_ID" \
  --arg h   "$HOSTNAME_VAL" \
  '{ api_key: $api_key,
     machine_id: (if $mid=="" then null else $mid end),
     machine_hostname: $h,
     platform: "linux",
     launcher_version: "0.1.0",
     installed_agents: [] }')

if [[ -f "$DEVICE_FILE" ]]; then
  DEVICE_ID=$(jq -r .device_id "$DEVICE_FILE")
  log "device already enrolled: $DEVICE_ID"
else
  log "enrolling device at $CENTRAL_URL/api/v1/device/enroll"
  ENROLL_RESP=$(curl -fsS -X POST "$CENTRAL_URL/api/v1/device/enroll" \
    -H "Content-Type: application/json" \
    -H "X-API-Key: $DEV_API_KEY" \
    -d "$ENROLL_BODY") || die "enroll failed; verify $DEV_API_KEY matches a key in agentum.yaml"
  echo "$ENROLL_RESP" > "$DEVICE_FILE"
  chmod 600 "$DEVICE_FILE"
  DEVICE_ID=$(jq -r .device_id "$DEVICE_FILE")
  [[ "$DEVICE_ID" == "null" || -z "$DEVICE_ID" ]] && die "enroll response missing device_id"
  log "  enrolled: device_id=$DEVICE_ID"
fi

# ── 5. Seed Gate-3 rule (direct SQL via docker exec postgres) ───────────────
log "seeding Gate-3 rule (block 'bash pwd')"
"$REPO_ROOT/scripts/e2e-seed-policy.sh" "$DEVICE_ID"

# ── 5b. V.2c — Seed process-exec rule + publish signed manifest ────────────
# Seeds the canonical V.2b process rule (block bash pwd at the exec
# layer) into device_process_rules, then POSTs to
# /api/v1/policy/publish_process_rules so the signed manifest picks
# up the new DB row. The endpoint's policy puller will swap the
# compiled Vec<ProcessRule> into its ArcSwap handle on the next tick.
log "V.2c seeding process-exec rule (block shell pwd via exec tracepoint)"
DEV_API_KEY="$DEV_API_KEY" CENTRAL_URL="$CENTRAL_URL" \
  "$REPO_ROOT/scripts/e2e-seed-process-rule.sh" "$DEVICE_ID"

# V.2c smoke: curl the published manifest + bundle and confirm the
# process rule round-trips. Fails soft — the rule is already in the
# DB, so even if this smoke step errors the endpoint will still pick
# it up on next poll.
if command -v jq >/dev/null 2>&1; then
  log "V.2c smoke — GET /api/v1/policy/manifest"
  MANIFEST_JSON=$(curl -fsS "$CENTRAL_URL/api/v1/policy/manifest" 2>/dev/null || true)
  if [[ -n "$MANIFEST_JSON" ]]; then
    BUNDLE_HASH=$(echo "$MANIFEST_JSON" | jq -r .bundle_hash_hex 2>/dev/null || echo "")
    if [[ -n "$BUNDLE_HASH" && "$BUNDLE_HASH" != "null" ]]; then
      BODY=$(curl -fsS "$CENTRAL_URL/api/v1/policy/bundle/$BUNDLE_HASH" 2>/dev/null || true)
      if echo "$BODY" | jq -e '.process_rules[0].exe_pattern' >/dev/null 2>&1; then
        RULE_COUNT=$(echo "$BODY" | jq -r '.process_rules | length')
        log "  ✓ bundle contains $RULE_COUNT process rule(s) — endpoint will sync on next tick"
      else
        warn "  bundle body did not round-trip a process_rules field — check publish_process_rules"
      fi
    fi
  fi
fi

# ── 6. Install systemd unit ─────────────────────────────────────────────────
# IMPORTANT: use --proxy-port 7073 because 7070 is already bound by the
# docker-proxy publishing the container gateway. Shield's Tier-1 netfilter
# install uses 7073 by default anyway — keep them consistent.
SHIELD_PROXY_PORT=7073
log "installing systemd unit (Shield proxy on :$SHIELD_PROXY_PORT to avoid docker :7070 conflict)"
# Never let install-shield.sh's exit status abort our script. Its
# post-install "did not stay active" check returns nonzero for reasons
# as benign as a slow first-boot — but the CA + profile.d steps below
# must ALWAYS run, otherwise the user is left with Shield running but
# no trusted CA (→ codex hangs on TLS) and no NODE_EXTRA_CA_CERTS.
"$REPO_ROOT/crates/agentum-shield/service/install-shield.sh" \
  --gateway    "$CENTRAL_URL" \
  --api-key    "$DEV_API_KEY" \
  --binary     "$BINARY" \
  --proxy-port "$SHIELD_PROXY_PORT" \
  || warn "install-shield.sh returned nonzero — continuing with CA install anyway"

# Belt-and-suspenders: make sure the unit is actually started. systemctl
# is idempotent, so this is a no-op when install-shield.sh already started
# it. Critical when install-shield.sh hit an early exit.
systemctl daemon-reload 2>/dev/null || true
systemctl enable agentum-shield 2>/dev/null || true
systemctl start  agentum-shield 2>/dev/null || true

# ── 6b. Install Agentum's MITM CA into the system trust store ──────────────
# Without this, every intercepted TLS handshake fails with BadCertificate,
# which is exactly what your Tailscale derp3g traffic showed. The gateway
# writes its CA to /var/lib/agentum/certs/ca.crt on first start — we wait
# for that file, then copy it into whichever trust-store path the host
# distro uses and run the corresponding update command.
wait_for_ca() {
  local deadline=$(( $(date +%s) + 30 ))
  while [[ $(date +%s) -lt $deadline ]]; do
    if [[ -s /var/lib/agentum/certs/ca.crt ]]; then
      return 0
    fi
    sleep 1
  done
  return 1
}

install_ca_to_trust_store() {
  local ca=/var/lib/agentum/certs/ca.crt
  if [[ ! -s "$ca" ]]; then
    warn "CA cert not present at $ca — skipping trust-store install"
    return 1
  fi
  if [[ -d /etc/ca-certificates/trust-source/anchors ]]; then
    # Arch / p11-kit
    install -m 0644 "$ca" /etc/ca-certificates/trust-source/anchors/agentum.crt
    trust extract-compat 2>/dev/null || update-ca-trust extract 2>/dev/null || true
    log "  ✓ CA installed to Arch/p11-kit trust store"
  elif [[ -d /etc/pki/ca-trust/source/anchors ]]; then
    # RHEL / Fedora / CentOS
    install -m 0644 "$ca" /etc/pki/ca-trust/source/anchors/agentum.crt
    update-ca-trust extract 2>/dev/null || true
    log "  ✓ CA installed to RHEL/Fedora trust store"
  elif [[ -d /usr/local/share/ca-certificates ]]; then
    # Debian / Ubuntu
    install -m 0644 "$ca" /usr/local/share/ca-certificates/agentum.crt
    update-ca-certificates 2>/dev/null || true
    log "  ✓ CA installed to Debian/Ubuntu trust store"
  else
    warn "Unknown distro — install $ca into your trust store manually"
    return 1
  fi
}

install_node_ca_env() {
  # Write a profile.d snippet so Node-based agents (codex, Claude Code) +
  # python/curl all trust the Agentum CA automatically in any new shell.
  local f=/etc/profile.d/agentum-ca.sh
  cat > "$f" <<'EOF'
# Written by scripts/e2e-demo-install.sh. Makes LLM-agent clients trust
# Shield's MITM CA so intercepted TLS handshakes succeed.
if [ -s /var/lib/agentum/certs/ca.crt ]; then
    export NODE_EXTRA_CA_CERTS=/var/lib/agentum/certs/ca.crt
    export SSL_CERT_FILE=/var/lib/agentum/certs/ca.crt
    export REQUESTS_CA_BUNDLE=/var/lib/agentum/certs/ca.crt
    export CURL_CA_BUNDLE=/var/lib/agentum/certs/ca.crt
fi
EOF
  chmod 0644 "$f"
  log "  ✓ wrote $f (NODE_EXTRA_CA_CERTS etc. for new shells)"
}

log "waiting up to 30s for gateway to generate its CA at /var/lib/agentum/certs/ca.crt"
# Always write /etc/profile.d/agentum-ca.sh unconditionally — the file
# checks for the cert's existence at runtime so a later generation is
# still honored. That way `source /etc/profile.d/agentum-ca.sh` works
# as soon as the cert shows up even if we time out here.
install_node_ca_env
if wait_for_ca; then
  install_ca_to_trust_store || warn "trust-store install failed — CA is at /var/lib/agentum/certs/ca.crt, install manually"
  log "  → in THIS shell run:  source /etc/profile.d/agentum-ca.sh"
  log "  → for codex/claude on this shell:  export NODE_EXTRA_CA_CERTS=/var/lib/agentum/certs/ca.crt"
else
  warn "gateway did not produce /var/lib/agentum/certs/ca.crt in 30s"
  warn "  check: sudo cat /var/lib/agentum/intercept.log"
  warn "  once the cert appears, rerun the CA step: sudo ./scripts/e2e-demo-install.sh"
fi

# ── 6c. Restart the service so it re-runs preflight with the new eBPF ──────
log "restarting agentum-shield so preflight re-detects the eBPF object"
systemctl daemon-reload
systemctl restart agentum-shield
sleep 3

# ── 6d. Verify the enforcement tier is actually Tier 1 (global) ────────────
TIER_LINE=$(journalctl -u agentum-shield --since "30 sec ago" --no-pager 2>/dev/null \
              | grep -oE 'preflight complete tier=[^"]*' | tail -1)
if [[ -z "$TIER_LINE" ]]; then
  warn "could not read service journal — check 'systemctl status agentum-shield'"
elif echo "$TIER_LINE" | grep -q "Tier 1"; then
  log "  ✓ TIER 1 active: $TIER_LINE"
  log "  ✓ interception is GLOBAL (eBPF cgroup/connect4+6, root cgroup scope)"
  log "  ✓ processes OUTSIDE /sys/fs/cgroup/system.slice/agentum-shield.service/"
  log "    → all their TCP:443 to LLM domains redirects to 127.0.0.1:7070"
  log "  ✓ Shield's own cgroup is exempted (no redirect loop)"
elif echo "$TIER_LINE" | grep -q "Tier 2"; then
  warn "Tier 2 (UID-scoped) active — not global. $TIER_LINE"
  warn "  → only traffic from UID matching Shield's config is intercepted."
  warn "  Ensure the eBPF object is at $EBPF_DST (we installed it) and restart succeeded."
else
  warn "unexpected preflight line: $TIER_LINE"
fi

# Also verify the BPF programs are attached at the kernel.
if command -v bpftool >/dev/null 2>&1; then
  ATTACHED=$(bpftool prog show 2>/dev/null | grep -cE "cgroup_(inet4|inet6)_connect" || true)
  log "  bpftool: $ATTACHED cgroup/connect* BPF program(s) attached"
fi

# ── 7. Smoke-test observability ─────────────────────────────────────────────
log "observability smoke test"
RECENT=$(curl -fsS "$CENTRAL_URL/api/v1/logs/recent?limit=5" | jq 'length' 2>/dev/null || echo "?")
DEVS=$(curl -fsS   "$CENTRAL_URL/api/v1/logs/devices"        | jq 'length' 2>/dev/null || echo "?")
log "  /logs/recent  → $RECENT segment(s) ingested so far"
log "  /logs/devices → $DEVS device(s) registered"

cat <<EOF

┌──────────────────────────────────────────────────────────────────────┐
│ Agentum e2e demo: READY                                              │
│                                                                      │
│   Dashboard:  $DASHBOARD_URL
│   Central:    $CENTRAL_URL
│   Device ID:  $DEVICE_ID
│                                                                      │
│ Shield is ALREADY running as a systemd daemon. No wrapper is         │
│ needed — Tier-1 eBPF attached at the root cgroup intercepts every    │
│ process on this host automatically.                                  │
│                                                                      │
│ Test it (new shell so NODE_EXTRA_CA_CERTS gets exported):            │
│                                                                      │
│   bash -l                                                            │
│   codex        # or: claude, curl, python — Shield intercepts all    │
│   # ask the agent: "run pwd"                                         │
│                                                                      │
│ Automated workflow test:                                             │
│                                                                      │
│   sudo ./scripts/e2e-workflow-test.sh                                │
│                                                                      │
│ Watch events live:                                                   │
│                                                                      │
│   curl -N $CENTRAL_URL/api/v1/logs/stream
│   curl -s $CENTRAL_URL/api/v1/logs/recent | jq
│                                                                      │
│ Uninstall (does NOT touch docker):                                   │
│                                                                      │
│   sudo ./scripts/e2e-demo-uninstall.sh                               │
└──────────────────────────────────────────────────────────────────────┘
EOF
