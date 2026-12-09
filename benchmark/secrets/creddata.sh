#!/usr/bin/env bash
# Samsung CredData as a benchmark: fetches the dataset (pinned commit) into $BENCH_HOME, with
# creddata_fetch.py taking only the labelled files from its 297 source repositories (minutes, where
# the dataset's own download script clones every repository whole, hours), runs Vorda and Gitleaks on its data
# folder and prints counts only. Nothing from the dataset is copied out of $BENCH_HOME.
# Needs: BENCH_HOME, VORDA_BIN, python3 with venv, and gitleaks from setup-tools.sh.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${BENCH_HOME:?set BENCH_HOME to a scratch folder outside any git checkout}"
: "${VORDA_BIN:?set VORDA_BIN to the vorda executable to test}"
gitleaks=${GITLEAKS_BIN:-$BENCH_HOME/tools/gitleaks}
commit=9301fa6ea3efd7f2e6cab4ba679e6d580f3fd408
cd_dir=${CREDDATA_DIR:-$BENCH_HOME/CredData}
# Written only after the fetch and CredData's own completeness check succeed, so a fetch that stopped
# midway is never scored as if whole.
fetched=$cd_dir/.vorda-fetch-complete
if [ ! -e "$fetched" ]; then
  [ ! -e "$cd_dir" ] || { echo "$cd_dir holds an unfinished CredData fetch; remove it and run again" >&2; exit 2; }
  git clone -q https://github.com/Samsung/CredData.git "$cd_dir"
  git -C "$cd_dir" checkout -q "$commit"
  python3 -m venv "$BENCH_HOME/creddata-venv"
  "$BENCH_HOME/creddata-venv/bin/pip" -q install -r "$cd_dir/requirements.txt"
  (cd "$cd_dir" && "$BENCH_HOME/creddata-venv/bin/python" "$here/creddata_fetch.py" --jobs 6)
  touch "$fetched"
fi
[ "$(git -C "$cd_dir" rev-parse HEAD)" = "$commit" ] || { echo "CredData is not at $commit" >&2; exit 2; }
out=$BENCH_HOME/creddata-$(date +%Y%m%d-%H%M%S)
mkdir -p "$out"
cd "$cd_dir"
start=$(date +%s)
"$VORDA_BIN" secrets data --json > "$out/vorda.json" || [ $? -eq 3 ]
mid=$(date +%s)
"$gitleaks" dir --no-banner --log-level error --report-format json --report-path "$out/gitleaks.json" data || [ $? -eq 1 ]
end=$(date +%s)
"$VORDA_BIN" --version
"$gitleaks" version
echo "seconds: vorda $((mid - start)), gitleaks $((end - mid))"
python3 -I "$here/creddata.py" "$cd_dir" "$out/vorda.json" "$out/gitleaks.json"
