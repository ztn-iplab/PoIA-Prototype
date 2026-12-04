#!/usr/bin/env bash
# One-time setup for scripts/run_root_isolation_harness.py (Linux, run as root).
#
# Creates four unprivileged system users and an interpreter they can all execute:
#   poia_rp        the relying party (Root A and the gate)
#   poia_rootb     independent root B
#   poia_rootc     independent root C
#   poia_attacker  a process impersonating a root with its own key
# The harness itself creates every data directory, key and journal per run.
set -euo pipefail

if [[ $(id -u) -ne 0 ]]; then
  echo "run as root" >&2
  exit 1
fi

REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
PY_VERSION=${PY_VERSION:-3.10.20}
PY_DIR=/opt/poia-python
VENV=/opt/poia-isolation-venv

for user in poia_rp poia_rootb poia_rootc poia_attacker; do
  id -u "$user" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "$user"
done

# Copy an installed CPython somewhere every user can execute (the default uv
# location is under root's home, which the other users cannot enter).
SOURCE_PY=$(uv python find "$PY_VERSION")
SOURCE_DIR=$(dirname "$(dirname "$(readlink -f "$SOURCE_PY")")")
rm -rf "$PY_DIR" "$VENV"
cp -a "$SOURCE_DIR" "$PY_DIR"
PYTHON=$PY_DIR/bin/python3
uv venv --python "$PYTHON" "$VENV"
uv pip install --python "$VENV/bin/python" --link-mode=copy -r "$REPO_ROOT/requirements.txt"
chmod -R a+rX "$PY_DIR" "$VENV"

echo "interpreter: $VENV/bin/python ($("$VENV/bin/python" -V))"
