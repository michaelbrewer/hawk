#!/usr/bin/env bash
set -euo pipefail

check_env() {
  local target="${1:-}"
  case "$target" in
    staging|production)
      echo "deploy-target:${target}"
      ;;
    *)
      echo "invalid target: ${target}" >&2
      return 1
      ;;
  esac
}

main() {
  local target="${1:-staging}"
  check_env "$target"
}

# Intentional dead helper to exercise KEEN006.
legacy_cleanup() {
  rm -rf "${TMPDIR:-/tmp}/acme-old-release"
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  main "$@"
fi
