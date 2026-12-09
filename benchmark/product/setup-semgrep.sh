#!/usr/bin/env bash
# Install Semgrep CE (the open-source engine, no login) into $BENCH_HOME/tools/semgrep.
set -euo pipefail
: "${BENCH_HOME:?set BENCH_HOME to a scratch folder}"
version=${SEMGREP_VERSION:-1.187.0}
python=${PYTHON:-python3}
"$python" -m venv "$BENCH_HOME/tools/semgrep"
"$BENCH_HOME/tools/semgrep/bin/pip" install --quiet "semgrep==$version"
"$BENCH_HOME/tools/semgrep/bin/semgrep" --version
