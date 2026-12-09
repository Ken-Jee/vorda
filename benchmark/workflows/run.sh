#!/usr/bin/env bash
# Workflow-checks head-to-head: makes the labelled cases live under $BENCH_HOME, runs Vorda and zizmor
# (default and auditor personas) on them, and prints the scored table.
# Needs: BENCH_HOME (outside any git checkout), VORDA_BIN (a vorda with the workflows command), and
# zizmor from setup-tools.sh (or ZIZMOR_BIN).
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${BENCH_HOME:?set BENCH_HOME to a scratch folder outside any git checkout}"
: "${VORDA_BIN:?set VORDA_BIN to the vorda executable to test}"
zizmor=${ZIZMOR_BIN:-$BENCH_HOME/tools/zizmor}
out=$BENCH_HOME/workflows-$(date +%Y%m%d-%H%M%S)
python3 -I "$here/build.py" "$out" >/dev/null || exit 2
cases=$out/cases
# zizmor gets no config file, honours no ignore comments, and sees no token or zizmor setting.
unset GH_TOKEN GITHUB_TOKEN ZIZMOR_GITHUB_TOKEN ZIZMOR_OFFLINE ZIZMOR_NO_ONLINE_AUDITS ZIZMOR_CONFIG GH_HOST
isolated=no
if unshare -rn true 2>/dev/null; then isolated=yes; fi

run() { # NAME GROUP REPORT COMMAND...: runs offline when unshare allows, records exit and seconds
  local name=$1 group=$2 report=$3; shift 3
  local start end code
  start=$(date +%s%N)
  if [ "$isolated" = yes ]; then unshare -rn "$@" > "$report" 2>> "$out/stderr.log"; else "$@" > "$report" 2>> "$out/stderr.log"; fi
  code=$?
  end=$(date +%s%N)
  echo "$name $group $code $(( (end - start) / 1000000 ))" >> "$out/runs.txt"
}

run vorda all "$out/vorda.json" "$VORDA_BIN" workflows "$cases" --json
# zizmor stops on the first file it cannot model, so each group is its own run.
for group in "$cases"/*/; do
  g=$(basename "$group")
  for persona in regular auditor; do
    run "zizmor-$persona" "$g" "$out/zizmor-$persona-$g.json" \
      "$zizmor" --offline --no-config --no-ignores --persona "$persona" --format json --no-progress "$group"
  done
done
"$VORDA_BIN" --version
"$zizmor" --version
echo "network isolation (unshare -rn): $isolated"
python3 -I "$here/score.py" "$here/labels.json" "$out"

# Optional unlabelled pass over real workflows fetched by fetch-real.py (one folder per repository).
if [ -n "${REAL_DIR:-}" ]; then
  run vorda real "$out/real-vorda.json" "$VORDA_BIN" workflows "$REAL_DIR" --json
  for repo in "$REAL_DIR"/*/; do
    run zizmor-regular real "$out/real-zizmor-$(basename "$repo").json" \
      "$zizmor" --offline --no-config --no-ignores --format json --no-progress "$repo"
  done
  echo
  python3 -I "$here/compare-real.py" "$out"
fi
