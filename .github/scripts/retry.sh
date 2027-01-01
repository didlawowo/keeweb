#!/usr/bin/env bash
# Run a download command up to three times. Downloads on the internal runner can
# hang without ever failing, so callers must wrap the command in `timeout`.
# Usage: retry.sh <command> [args...]
set -uo pipefail

for attempt in 1 2 3; do
  "$@" && exit 0
  status=$?
  echo "Attempt $attempt/3 failed with exit code $status: $*" >&2
  sleep $((attempt * 5))
done
exit "$status"
