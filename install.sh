#!/usr/bin/env bash
#
# install.sh — optional convenience installer for wave-scanner.
#
# A shortcut for the manual steps in the README (create a venv, then
# `pip install -e .`), nothing more. It never uses sudo, never invokes a system
# package manager, and never touches anything outside this project directory and
# its own .venv. Safe to run more than once.
#
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"

# 1. Require Python 3.11+ (do not install or modify any system Python).
if ! command -v python3 >/dev/null 2>&1; then
    echo "error: python3 was not found on your PATH." >&2
    echo "       Install Python 3.11 or newer and re-run ./install.sh" >&2
    exit 1
fi

py_version="$(python3 -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])')"
if ! python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'; then
    echo "error: Python 3.11+ is required, but python3 is ${py_version}." >&2
    echo "       Install a newer Python (this script will not touch system packages) and re-run." >&2
    exit 1
fi
echo "> using python3 ${py_version}"

# 2. Create the virtualenv if it does not exist yet (idempotent).
if [ ! -d "$HERE/.venv" ]; then
    echo "> creating virtualenv at ./.venv"
    python3 -m venv "$HERE/.venv"
else
    echo "> reusing existing ./.venv"
fi

# 3. Activate it. Guard 'nounset' only around the source: some activate scripts
#    read optional variables that may be unset.
set +u
# shellcheck source=/dev/null
. "$HERE/.venv/bin/activate"
set -u

# 4. Upgrade pip, then install the project. Dependencies come from pyproject.toml
#    (via the editable install) — this script never hardcodes a package list.
echo "> upgrading pip"
python -m pip install --upgrade pip >/dev/null
echo "> installing wave-scanner (editable, with its dependencies)"
python -m pip install -e .

# 5. Tell the user how to use it.
cat <<'EOF'

wave-scanner is installed. To use it in a new shell:

    source .venv/bin/activate
    wave-scanner --help

Reminder: authorized security testing only. Every scan requires an explicit
--scope allowlist and --i-have-authorization.
EOF
