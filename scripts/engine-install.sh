#!/bin/sh
# ─────────────────────────────────────────────────────────────────────────────
#  Agentum endpoint engine — the ONE install / upgrade / uninstall entry point
#  (R08, issue #8 / WS3).
#
#  Central serves this script at  GET <central>/engine/install.sh  with
#  @AGENTUM_CENTRAL@ replaced by its public URL, so an operator runs:
#
#    curl -fsSL https://central.example/engine/install.sh \
#      | sudo sh -s -- --token 'lpe1.…'
#
#  The token is the one the console shows when the endpoint project is
#  created. Nothing else is needed: the central URL comes from the token (or
#  this script), workspace / project / tenant come from the token server-side,
#  and the device gets its own per-device key at enrolment (no shared secret).
#
#  What it does:
#    1. picks the bundle for this host (linux-x86_64 / linux-aarch64),
#    2. downloads it from central (or --bundle-url / --bundle-file),
#    3. verifies its SHA-256 against what central advertises,
#    4. runs the bundle's install.sh, which installs the files and the
#       systemd unit and enrols with the token.
#  Re-running it on an installed host is an in-place upgrade: the device
#  keeps its identity and key, and no token is needed.
#
#  Options:
#    --token <lpe1…>        project enrolment token (visible in ps briefly)
#    --token-file <path|->  read the token from a file / stdin (preferred)
#    --gateway <url>        central URL (default: from the token / this script)
#    --version <v>          install this version instead of central's target
#    --bundle-url <url>     download the bundle from here instead of central
#    --bundle-file <path>   install a local bundle (air-gapped hosts)
#    --sha256 <hex>         expected bundle SHA-256 (with --bundle-url/-file)
#    --uninstall [--purge]  remove the engine (rules, unit, files [, state])
#    --insecure-http        allow http:// for central / the bundle (LABS ONLY:
#                           without TLS a network attacker can replace both the
#                           bundle and its checksum — root code execution)
#  POSIX sh on purpose: it must run under `curl … | sh` on every distro.
# ─────────────────────────────────────────────────────────────────────────────
set -eu

CENTRAL_DEFAULT='@AGENTUM_CENTRAL@'
TOKEN=""
TOKEN_FILE=""
GATEWAY=""
VERSION=""
BUNDLE_URL=""
BUNDLE_FILE=""
SHA256=""
ACTION="install"
PURGE=""
INSECURE_HTTP=0

die() { echo "engine-install: $*" >&2; exit 1; }
log() { echo "→ $*"; }

while [ $# -gt 0 ]; do
    case "$1" in
        --token)       TOKEN="${2:-}"; shift 2 ;;
        --token-file)  TOKEN_FILE="${2:-}"; shift 2 ;;
        --gateway)     GATEWAY="${2:-}"; shift 2 ;;
        --version)     VERSION="${2:-}"; shift 2 ;;
        --bundle-url)  BUNDLE_URL="${2:-}"; shift 2 ;;
        --bundle-file) BUNDLE_FILE="${2:-}"; shift 2 ;;
        --sha256)      SHA256="${2:-}"; shift 2 ;;
        --uninstall)   ACTION="uninstall"; shift ;;
        --purge)       PURGE="--purge"; shift ;;
        --insecure-http) INSECURE_HTTP=1; shift ;;
        -h|--help)     sed -n '2,40p' "$0" 2>/dev/null || true; exit 0 ;;
        *)             die "unknown option: $1" ;;
    esac
done

[ "$(id -u)" -eq 0 ] || die "run as root (sudo sh -s -- …)"
[ "$(uname -s)" = "Linux" ] || die "only Linux is supported by this installer"

if [ "$ACTION" = "uninstall" ]; then
    for s in /usr/local/share/agentum/install-shield.sh; do
        if [ -x "$s" ]; then
            exec bash "$s" --uninstall $PURGE
        fi
    done
    die "no installed engine found (/usr/local/share/agentum/install-shield.sh missing)"
fi

# ── Token + central URL ─────────────────────────────────────────────────────
if [ -n "$TOKEN_FILE" ]; then
    [ -z "$TOKEN" ] || die "give either --token or --token-file, not both"
    if [ "$TOKEN_FILE" = "-" ]; then
        IFS= read -r TOKEN || [ -n "$TOKEN" ] || true
    else
        [ -r "$TOKEN_FILE" ] || die "cannot read $TOKEN_FILE"
        IFS= read -r TOKEN < "$TOKEN_FILE" || [ -n "$TOKEN" ] || true
    fi
    TOKEN=$(printf '%s' "$TOKEN" | tr -d '[:space:]')
fi

b64url_decode() {
    # base64url (no padding) → bytes, POSIX tools only.
    s=$(printf '%s' "$1" | tr '_-' '/+')
    while [ $(( ${#s} % 4 )) -ne 0 ]; do s="$s="; done
    printf '%s' "$s" | base64 -d 2>/dev/null
}

TOKEN_GW=""
case "$TOKEN" in
    lpe1.*)
        seg=${TOKEN#lpe1.}; seg=${seg%%.*}
        TOKEN_GW=$(b64url_decode "$seg" || true)
        case "$TOKEN_GW" in
            http://*|https://*) TOKEN_GW=${TOKEN_GW%/} ;;
            *) die "the enrolment token is malformed (bad gateway segment)" ;;
        esac
        ;;
esac
if [ -n "$GATEWAY" ]; then
    GATEWAY=${GATEWAY%/}
    if [ -n "$TOKEN_GW" ] && [ "$GATEWAY" != "$TOKEN_GW" ]; then
        die "--gateway $GATEWAY does not match the token's gateway ($TOKEN_GW)"
    fi
elif [ -n "$TOKEN_GW" ]; then
    GATEWAY=$TOKEN_GW
else
    case "$CENTRAL_DEFAULT" in
        @*) GATEWAY="" ;;
        *)  GATEWAY=${CENTRAL_DEFAULT%/} ;;
    esac
fi

# The checksum is fetched over the same channel as the bundle, so the channel
# itself must be authenticated: https only, unless explicitly overridden.
require_https() {  # what url
    case "$2" in
        https://*) return 0 ;;
        http://*)
            [ "$INSECURE_HTTP" -eq 1 ] && {
                echo "WARNING: $1 uses plain http ($2) — integrity is NOT protected (--insecure-http)" >&2
                return 0
            }
            die "$1 must be https:// ($2); pass --insecure-http only on an isolated lab network" ;;
        *) die "$1 is not an http(s) URL: $2" ;;
    esac
}
[ -z "$GATEWAY" ] || require_https "central URL" "$GATEWAY"

# ── Which bundle ────────────────────────────────────────────────────────────
case "$(uname -m)" in
    x86_64|amd64)   ARCH=x86_64 ;;
    aarch64|arm64)  ARCH=aarch64 ;;
    *) die "unsupported CPU architecture $(uname -m) (supported: x86_64, aarch64)" ;;
esac
PLATFORM="linux-$ARCH"

fetch() {  # url dest
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --retry 3 -o "$2" "$1"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$2" "$1"
    else
        die "need curl or wget to download the bundle"
    fi
}

WORK=$(mktemp -d /tmp/agentum-engine.XXXXXX)
trap 'rm -rf "$WORK"' EXIT INT TERM

if [ -z "$BUNDLE_FILE" ] && [ -z "$BUNDLE_URL" ]; then
    [ -n "$GATEWAY" ] || die "no central URL: pass --token (lpe1) or --gateway"
    q=""
    [ -n "$VERSION" ] && q="?version=$VERSION"
    log "asking $GATEWAY for the $PLATFORM engine release"
    fetch "$GATEWAY/engine/releases/latest/$PLATFORM$q" "$WORK/release.txt" \
        || die "central has no $PLATFORM engine release (GET /engine/releases/latest/$PLATFORM)"
    # Plain key=value lines: version, file, sha256 (, url).
    rel() { sed -n "s/^$1=//p" "$WORK/release.txt" | head -n 1; }
    VERSION=$(rel version)
    SHA256=$(rel sha256)
    BUNDLE_URL=$(rel url)
    [ -n "$BUNDLE_URL" ] || BUNDLE_URL="$GATEWAY/engine/releases/$VERSION/$(rel file)"
    [ -n "$VERSION" ] && [ -n "$SHA256" ] || die "central returned an incomplete release record"
fi

if [ -n "$BUNDLE_URL" ]; then
    require_https "bundle URL" "$BUNDLE_URL"
    log "downloading $BUNDLE_URL"
    fetch "$BUNDLE_URL" "$WORK/bundle.tar.gz" || die "download failed: $BUNDLE_URL"
    BUNDLE_FILE="$WORK/bundle.tar.gz"
fi
[ -r "$BUNDLE_FILE" ] || die "bundle not found: $BUNDLE_FILE"

if [ -n "$SHA256" ]; then
    got=$(sha256sum "$BUNDLE_FILE" | cut -d' ' -f1)
    [ "$got" = "$SHA256" ] || die "bundle SHA-256 mismatch (expected $SHA256, got $got) — refusing to install"
    log "bundle SHA-256 verified"
else
    echo "WARNING: no expected SHA-256 given; the bundle's own SHA256SUMS is still checked" >&2
fi

mkdir -p "$WORK/x"
tar -xzf "$BUNDLE_FILE" -C "$WORK/x"
ROOT=$(find "$WORK/x" -maxdepth 2 -name install.sh -type f | head -n 1)
[ -n "$ROOT" ] || die "bundle has no install.sh"
ROOT=$(dirname "$ROOT")

# Hand over to the bundle's installer. The token goes over stdin (never argv
# again). An upgrade (engine already installed) needs no token.
set -- "$ROOT/install.sh"
[ -n "$GATEWAY" ] && set -- "$@" --gateway "$GATEWAY"
if [ -n "$TOKEN" ]; then
    printf '%s\n' "$TOKEN" | bash "$@" --token-file -
else
    bash "$@"
fi
