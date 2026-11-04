#!/usr/bin/env bash
set -euo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# Select an installed Hermes with the documented PluginContext APIs.
if [[ -n "${HERMES_SOURCE:-}" ]]; then
  export PYTHONPATH="$HERMES_SOURCE${PYTHONPATH:+:$PYTHONPATH}"
  PYTHON="${HERMES_PYTHON:-$HERMES_SOURCE/.venv/bin/python}"
else
  PYTHON="${HERMES_PYTHON:-python3}"
fi
exec "$PYTHON" "$HERE/demo.py"
