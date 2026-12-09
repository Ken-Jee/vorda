#!/usr/bin/env bash
# One command: install the pinned tools if missing, fetch the pinned sources, run every tool and
# write the scorecard to results/DATE.md and results/DATE.json in this folder.
#
#   BENCH_HOME=/scratch/vorda-bench ./bench.sh            # builds Vorda from this checkout
#   BENCH_HOME=... VORDA_BIN=/path/to/vorda ./bench.sh    # or tests a given executable
#
# Needs Linux, git, curl, bc, python3 (with venv) and, unless VORDA_BIN is set, cargo.
# Peaks near 6 GB under BENCH_HOME (tools, sources, Trivy database, raw outputs).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${BENCH_HOME:?set BENCH_HOME to a scratch folder outside any git checkout}"
BENCH_HOME=$(realpath -m "$BENCH_HOME")
export BENCH_HOME
export PRODUCT_SRC=${PRODUCT_SRC:-$BENCH_HOME/product/src}
tools=$BENCH_HOME/tools
[ -x "$tools/zizmor" ] || "$here/../setup-tools.sh"
[ -x "$tools/checkov/bin/checkov" ] || "$here/../iac/setup-checkov.sh"
[ -x "$tools/semgrep/bin/semgrep" ] || "$here/setup-semgrep.sh"
if [ -z "${VORDA_BIN:-}" ]; then
  cargo build --release --locked --manifest-path "$here/../../rust/Cargo.toml"
  VORDA_BIN=$here/../../rust/target/release/vorda
fi
export VORDA_BIN
"$here/fetch.sh"
stamp=$(date -u +%Y-%m-%dT%H%M%SZ)
export OUT=$BENCH_HOME/product/out-$stamp
"$here/run.sh"
mkdir -p "$here/results"
day=$(date -u +%F)
python3 -I "$here/score.py" "$OUT" "$here/results/$day.json" "$here/results/$day.md"
echo "scorecard: $here/results/$day.md (raw outputs in $OUT)"
