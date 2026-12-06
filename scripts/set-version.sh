#!/usr/bin/env bash
#
# Repo-wide version setter — single source of truth is the root VERSION file.
#
# The whole product (Rust platform + agentum-engine + the JS SDKs + frontend)
# shares ONE version. Rust crates inherit it via `version.workspace = true`
# from `[workspace.package]` in the root Cargo.toml; this script keeps the
# workspace version, the two out-of-workspace eBPF crates, and the JS
# package.json files in lock-step with VERSION.
#
# Usage:
#   scripts/set-version.sh 2.1.0     # set a new version everywhere (+ VERSION)
#   scripts/set-version.sh           # re-sync every manifest to the current VERSION
#   scripts/set-version.sh --check   # verify everything already matches VERSION (CI gate)
#
set -euo pipefail
cd "$(dirname "$0")/.."

CHECK=0
ARG="${1:-}"
if [ "$ARG" = "--check" ]; then CHECK=1; ARG=""; fi
NEW="${ARG:-$(cat VERSION)}"

if ! printf '%s' "$NEW" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+([-.+][0-9A-Za-z.-]+)?$'; then
  echo "set-version: '$NEW' is not a valid semver" >&2; exit 2
fi

# Files that carry the version directly (the workspace root carries it once for
# all 36 inheriting crates; the two eBPF crates are out-of-workspace).
CARGO_DIRECT=(Cargo.toml crates/agentum-ebpf/Cargo.toml crates/agentum-ebpf-uprobe/Cargo.toml)
PKG_JSON=(sdk/typescript/package.json sdk/react/package.json frontend/package.json)

if [ "$CHECK" = "1" ]; then
  fail=0
  # workspace.package version
  grep -qE "^version = \"$NEW\"$" Cargo.toml || { echo "MISMATCH: Cargo.toml [workspace.package]"; fail=1; }
  for f in "${CARGO_DIRECT[@]:1}"; do grep -qE "^version = \"$NEW\"$" "$f" || { echo "MISMATCH: $f"; fail=1; }; done
  for f in "${PKG_JSON[@]}"; do grep -qE "\"version\": \"$NEW\"" "$f" || { echo "MISMATCH: $f"; fail=1; }; done
  [ "$fail" = "0" ] && echo "version OK — all manifests at $NEW" || exit 1
  exit 0
fi

echo "$NEW" > VERSION
# Rust: workspace.package version (only top-level `version = "..."` in root Cargo.toml)
# and the two out-of-workspace eBPF crates.
for f in "${CARGO_DIRECT[@]}"; do
  perl -0pi -e 's/^version = "[0-9][^"]*"/version = "'"$NEW"'"/m' "$f"
done
# JS: the package's own "version" (first occurrence, before dependencies).
for f in "${PKG_JSON[@]}"; do
  perl -0pi -e 's/("version":\s*)"[0-9][^"]*"/${1}"'"$NEW"'"/' "$f"
done

echo "set version $NEW across: VERSION, Cargo workspace (36 crates inherit), 2 eBPF crates, ${#PKG_JSON[@]} package.json"
