#!/usr/bin/env bash
# Y09 — fail fast when `pii-patterns/default.yaml` and the TS-embedded
# copy at `sdk/typescript/src/pii/pii-patterns-embedded.ts` drift.
#
# The TS generator (`sdk/typescript/scripts/generate-pii-patterns.mjs`)
# emits a `yamlSourceHash = "<sha256>"` constant carrying the sha256 of
# the raw YAML bytes it consumed. If a contributor edits the YAML but
# forgets to re-run `npm run prebuild`, the two hashes diverge and this
# script (run in CI by `.github/workflows/pii-parity.yml`, and locally
# by anyone touching the pack) fails before the parity tests do.
#
# Exit codes:
#   0 — hashes match
#   1 — drift detected (or one side missing)
#   2 — environment / tooling problem (no `shasum`, files not present)
#
# Cross-platform note: macOS and Ubuntu both ship `shasum`. Linux distros
# without `shasum` can fall back to `sha256sum`; we try `shasum` first.

set -u

# Resolve repo root from this script's location so `cd`-ing into a
# subdir before invocation still works.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

YAML_FILE="${REPO_ROOT}/pii-patterns/default.yaml"
EMBED_FILE="${REPO_ROOT}/sdk/typescript/src/pii/pii-patterns-embedded.ts"

if [ ! -f "${YAML_FILE}" ]; then
  echo "check-pii-yaml-hash: missing ${YAML_FILE}" >&2
  exit 2
fi
if [ ! -f "${EMBED_FILE}" ]; then
  echo "check-pii-yaml-hash: missing ${EMBED_FILE}" >&2
  echo "  Run: (cd sdk/typescript && npm run prebuild)" >&2
  exit 2
fi

# Prefer `shasum -a 256` (macOS + Ubuntu); fall back to `sha256sum`.
hash_file() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d ' ' -f 1
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d ' ' -f 1
  else
    echo "check-pii-yaml-hash: need shasum or sha256sum on PATH" >&2
    exit 2
  fi
}

yaml_hash="$(hash_file "${YAML_FILE}")"
if [ -z "${yaml_hash}" ]; then
  echo "check-pii-yaml-hash: failed to hash ${YAML_FILE}" >&2
  exit 2
fi

# Extract the value of `yamlSourceHash = "..."` from the generated TS.
# Grep without `-P` so this runs on macOS BSD grep too.
embed_hash="$(grep -o 'yamlSourceHash = "[0-9a-f]\{64\}"' "${EMBED_FILE}" \
  | head -n 1 \
  | cut -d '"' -f 2)"

if [ -z "${embed_hash}" ]; then
  echo "check-pii-yaml-hash: yamlSourceHash constant missing from ${EMBED_FILE}" >&2
  echo "  The Y04 generator must emit a 'yamlSourceHash = \"<sha256>\"' line." >&2
  echo "  Run: (cd sdk/typescript && npm run prebuild)" >&2
  exit 1
fi

if [ "${yaml_hash}" != "${embed_hash}" ]; then
  echo "check-pii-yaml-hash: PII YAML drift detected" >&2
  echo "  pii-patterns/default.yaml:           ${yaml_hash}" >&2
  echo "  pii-patterns-embedded.ts (yamlSourceHash): ${embed_hash}" >&2
  echo "  Run: (cd sdk/typescript && npm run prebuild) and commit the result." >&2
  exit 1
fi

echo "check-pii-yaml-hash: ok (sha256 ${yaml_hash})"
exit 0
