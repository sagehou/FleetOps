#!/usr/bin/env bash
# Keep partial downloads out of release verification, even after a retry.
set -euo pipefail

case "${1:-}:${2:-}" in
  success:skipped) echo integration-replay ;;
  failure:success) echo integration-retry ;;
  *) echo "No unambiguous integration artifact download" >&2; exit 1 ;;
esac
