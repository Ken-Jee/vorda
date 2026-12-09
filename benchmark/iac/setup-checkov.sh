#!/usr/bin/env bash
# Installs Checkov 3.4.11 into $BENCH_HOME/tools/checkov from checkov-requirements.txt, every
# package checked by SHA-256 (pip --require-hashes). Needs Python 3.12. Nothing is installed
# system-wide; remove $BENCH_HOME/tools/checkov to uninstall.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${BENCH_HOME:?set BENCH_HOME to a scratch folder}"
python=${PYTHON:-python3.12}
"$python" -m venv "$BENCH_HOME/tools/checkov"
"$BENCH_HOME/tools/checkov/bin/pip" install --quiet --require-hashes --no-deps -r "$here/checkov-requirements.txt"
"$BENCH_HOME/tools/checkov/bin/checkov" --version
