#!/usr/bin/env bash
#
# start.sh — thin convenience wrapper. The interactive menu is now built into
# wave-scanner itself: running `wave-scanner` with no arguments on a terminal
# launches it. This wrapper just forwards to that native command (preferring the
# project's .venv). It has no menu logic of its own and installs nothing.
#
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -x "$SCRIPT_DIR/.venv/bin/wave-scanner" ]]; then
  exec "$SCRIPT_DIR/.venv/bin/wave-scanner" "$@"
elif command -v wave-scanner >/dev/null 2>&1; then
  exec wave-scanner "$@"
elif [[ -x "$SCRIPT_DIR/.venv/bin/python" ]]; then
  exec "$SCRIPT_DIR/.venv/bin/python" -m wavescan "$@"
else
  exec python3 -m wavescan "$@"
fi
