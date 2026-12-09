#!/usr/bin/env bash
# Secrets head-to-head: build the synthetic corpus under $BENCH_HOME, run Vorda and Gitleaks on it, and
# print the scored table (counts only). Raw reports stay in $BENCH_HOME and are never copied out.
# Needs: BENCH_HOME, VORDA_BIN (a vorda with the secrets command), and gitleaks from setup-tools.sh.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${BENCH_HOME:?set BENCH_HOME to a scratch folder outside any git checkout}"
: "${VORDA_BIN:?set VORDA_BIN to the vorda executable to test}"
gitleaks=${GITLEAKS_BIN:-$BENCH_HOME/tools/gitleaks}
out=$BENCH_HOME/secrets-$(date +%Y%m%d-%H%M%S)
python3 -I "$here/build.py" "$out" || exit 2
tree=$out/tree

run() { # NAME REPORT COMMAND...: runs offline when unshare allows it, records exit and seconds
  local name=$1 report=$2; shift 2
  local start end code
  start=$(date +%s%N)
  if unshare -rn true 2>/dev/null; then unshare -rn "$@"; else "$@"; fi
  code=$?
  end=$(date +%s%N)
  local ms=$(( (end - start) / 1000000 ))
  echo "$name=$report:$code:$((ms / 1000)).$(( (ms % 1000) / 100 ))"
}

specs=()
specs+=("$(run vorda "$out/vorda.json" sh -c '"$1" secrets "$2" --json > "$3"' _ "$VORDA_BIN" "$tree" "$out/vorda.json")")
specs+=("$(run gitleaks "$out/gitleaks.json" "$gitleaks" dir --no-banner --log-level error --report-format json --report-path "$out/gitleaks.json" "$tree")")
"$VORDA_BIN" --version
"$gitleaks" version
python3 -I "$here/score.py" "$out" "${specs[@]}"

repo=$out/repo
specs=()
specs+=("$(run vorda "$out/vorda-staged.json" sh -c 'cd "$2" && "$1" secrets --staged --json > "$3"' _ "$VORDA_BIN" "$repo" "$out/vorda-staged.json")")
specs+=("$(run gitleaks "$out/gitleaks-staged.json" "$gitleaks" git --pre-commit --staged --no-banner --log-level error --report-format json --report-path "$out/gitleaks-staged.json" "$repo")")
echo
echo "Staged (--staged):"
python3 -I "$here/score.py" "$out" --staged "${specs[@]}"

history=$out/history
specs=()
specs+=("$(run vorda "$out/vorda-history.json" sh -c 'cd "$2" && "$1" secrets --history --json > "$3"' _ "$VORDA_BIN" "$history" "$out/vorda-history.json")")
specs+=("$(run gitleaks "$out/gitleaks-history.json" "$gitleaks" git --no-banner --log-level error --report-format json --report-path "$out/gitleaks-history.json" "$history")")
echo
echo "History (--history):"
python3 -I "$here/score.py" "$out" --history "${specs[@]}"

# Reviewed baseline: each tool writes its baseline from the tree as it was, then the changes in
# baseline-after are copied in and the tree is scanned again with that baseline.
base=$out/baseline
"$VORDA_BIN" secrets "$base" --write-baseline "$out/vorda-baseline-file.json" >/dev/null 2>&1
python3 -I -c 'import json, sys
path = sys.argv[1]
data = json.load(open(path))
for entry in data["accepted"]:
    entry["reason"] = "reviewed for the benchmark"
json.dump(data, open(path, "w"))' "$out/vorda-baseline-file.json"
"$gitleaks" dir --no-banner --log-level error --report-format json --report-path "$out/gitleaks-baseline-file.json" "$base"
"$gitleaks" dir --no-banner --log-level error --redact --report-format json --report-path "$out/gitleaks-redact-baseline-file.json" "$base"
cp -R "$out/baseline-after/." "$base/"
specs=()
specs+=("$(run vorda "$out/vorda-baseline.json" sh -c '"$1" secrets "$2" --baseline "$3" --json > "$4"' _ "$VORDA_BIN" "$base" "$out/vorda-baseline-file.json" "$out/vorda-baseline.json")")
specs+=("$(run gitleaks "$out/gitleaks-baseline.json" "$gitleaks" dir --no-banner --log-level error --baseline-path "$out/gitleaks-baseline-file.json" --report-format json --report-path "$out/gitleaks-baseline.json" "$base")")
specs+=("$(run gitleaks-redact "$out/gitleaks-redact-baseline.json" "$gitleaks" dir --no-banner --log-level error --redact --baseline-path "$out/gitleaks-redact-baseline-file.json" --report-format json --report-path "$out/gitleaks-redact-baseline.json" "$base")")
echo
echo "Baseline (--baseline; gitleaks --baseline-path, also with --redact):"
python3 -I "$here/score.py" "$out" --baseline "${specs[@]}"
