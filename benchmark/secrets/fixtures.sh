#!/usr/bin/env bash
# Gitleaks' own rule tests as a benchmark: fetches Gitleaks v8.30.1's source (MIT) into $BENCH_HOME,
# dumps every rule's true- and false-positive samples with fixtures.py, runs Vorda and Gitleaks on
# them and prints counts only. The samples stay in $BENCH_HOME and are never copied out.
# Needs: BENCH_HOME, VORDA_BIN, GO (a Go toolchain), and gitleaks from setup-tools.sh. Optional ENCODING
# (base64, hex, percent or unicode) writes each sample encoded whole, for the decode layer.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${BENCH_HOME:?set BENCH_HOME to a scratch folder outside any git checkout}"
: "${VORDA_BIN:?set VORDA_BIN to the vorda executable to test}"
: "${GO:?set GO to a go executable}"
gitleaks=${GITLEAKS_BIN:-$BENCH_HOME/tools/gitleaks}
src=$BENCH_HOME/gitleaks-src-8.30.1
if [ ! -d "$src" ]; then
  git clone -q --depth 1 --branch v8.30.1 https://github.com/gitleaks/gitleaks.git "$src"
fi
out=$BENCH_HOME/fixtures-$(date +%Y%m%d-%H%M%S)
mkdir -p "$out"
python3 -I "$here/fixtures.py" dump "$src" "$GO" "$out/samples.jsonl" >/dev/null
python3 -I "$here/fixtures.py" build "$out/samples.jsonl" "$out/tree" ${ENCODING:+"$ENCODING"}
"$VORDA_BIN" secrets "$out/tree" --json > "$out/vorda.json" || [ $? -eq 3 ]
"$gitleaks" dir --no-banner --log-level error --report-format json --report-path "$out/gitleaks.json" \
  "$out/tree" || [ $? -eq 1 ]
"$VORDA_BIN" --version
"$gitleaks" version
python3 -I "$here/fixtures.py" score "$out/samples.jsonl" "$out/tree" "$out/vorda.json" "$out/gitleaks.json"
