#!/usr/bin/env bash
# Scan the projects in repos.txt with one Vorda build and print the count of each finding kind, so
# two builds can be compared with diff: BENCH_HOME=/scratch VORDA_BIN=./vorda ./run.sh > new.txt
# Clones each project at its pinned commit into $BENCH_HOME/fresh. The scans are offline; no
# project code is installed, built or run. Vorda's exit codes 2 and 3 are expected here.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${BENCH_HOME:?set BENCH_HOME to a scratch folder}" "${VORDA_BIN:?set VORDA_BIN}"
VORDA_BIN=$(realpath "$VORDA_BIN")
mkdir -p "$BENCH_HOME/fresh"
cd "$BENCH_HOME/fresh"
grep -v '^#' "$here/repos.txt" | while read -r repo commit; do
  name=${repo##*/}
  if [ "$(git -C "$name" rev-parse --verify -q HEAD 2>/dev/null)" != "$commit" ]; then
    git init -q "$name"
    git -C "$name" fetch -q --depth 1 "https://github.com/$repo" "$commit"
    git -C "$name" -c core.hooksPath=/dev/null checkout -q --detach FETCH_HEAD
  fi
  for scan in scan-code secrets workflows iac; do
    { "$VORDA_BIN" "$scan" "$name" --json || [ $? -le 3 ]; } | python3 -I -c '
import collections, json, sys
result = json.load(sys.stdin)
kinds = collections.Counter(f.get("rule") or f["kind"] for f in result["findings"])
kinds["(files scanned)"] = result["files_scanned"]
kinds["(errors)"] = len(result["errors"])
for kind, count in sorted(kinds.items()):
    print(*sys.argv[1:], kind, count, sep="\t")
' "$name" "$scan"
  done
done
