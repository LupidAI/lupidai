# shellcheck shell=bash
# ─────────────────────────────────────────────────────────────────────────────
#  Shared helper: resolve `$COMPOSE` to a docker-compose / `docker compose`
#  invocation that works even under `sudo` with a restricted secure_path.
#
#  Source this file; it exports COMPOSE. Exits 1 with a clear message if no
#  working compose front-end can be found.
#
#  Search order:
#    1. `docker-compose` on PATH
#    2. Common absolute paths (handles sudo secure_path stripping $HOME/.local)
#    3. `docker compose` plugin on PATH
# ─────────────────────────────────────────────────────────────────────────────

__detect_compose() {
  # 1. classic docker-compose on PATH
  if command -v docker-compose >/dev/null 2>&1; then
    echo "docker-compose"
    return 0
  fi

  # 2. common user-install locations that sudo's secure_path strips
  local candidates=(
    "/usr/local/bin/docker-compose"
    "/usr/bin/docker-compose"
    "/opt/homebrew/bin/docker-compose"
  )
  # If invoked via sudo, also check the invoking user's ~/.local/bin.
  if [[ -n "${SUDO_USER:-}" ]]; then
    local user_home
    user_home=$(getent passwd "$SUDO_USER" | cut -d: -f6)
    [[ -n "$user_home" ]] && candidates+=("$user_home/.local/bin/docker-compose")
  fi
  local c
  for c in "${candidates[@]}"; do
    if [[ -x "$c" ]]; then
      echo "$c"
      return 0
    fi
  done

  # 3. `docker compose` plugin
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    echo "docker compose"
    return 0
  fi

  return 1
}

if ! COMPOSE="$(__detect_compose)"; then
  printf "\033[1;31m[compose]\033[0m could not find docker-compose or 'docker compose' plugin.\n" >&2
  printf "Install one of:\n  - pip install docker-compose\n  - docker compose plugin\n" >&2
  printf "Or re-run with an explicit COMPOSE= override, e.g.:\n" >&2
  printf "  COMPOSE=/usr/local/bin/docker-compose sudo -E ./scripts/e2e-rebuild-central.sh\n" >&2
  exit 1
fi
export COMPOSE
unset -f __detect_compose
