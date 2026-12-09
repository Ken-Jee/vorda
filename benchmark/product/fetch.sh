#!/usr/bin/env bash
# Clone every source in sources.json at its pinned commit into $BENCH_HOME/product/src/NAME (or $PRODUCT_SRC/NAME).
# Shallow fetch of the exact commit; no package manager, build or hook runs.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${BENCH_HOME:?set BENCH_HOME to a scratch folder outside any git checkout}"
src=${PRODUCT_SRC:-$BENCH_HOME/product/src}   # PRODUCT_SRC puts sources on a faster disk
mkdir -p "$src"
python3 -I -c '
import json, sys
for name, s in json.load(open(sys.argv[1]))["sources"].items():
    print(name, s["repo"], s["commit"])
' "$here/sources.json" | while read -r name repo commit; do
  dir="$src/$name"
  if [ "$(git -C "$dir" rev-parse HEAD 2>/dev/null)" = "$commit" ]; then echo "ok $name (cached)"; continue; fi
  rm -rf "$dir"; mkdir -p "$dir"
  git -C "$dir" init -q
  git -C "$dir" -c core.hooksPath=/dev/null fetch -q --depth 1 "https://github.com/$repo" "$commit"
  git -C "$dir" -c core.hooksPath=/dev/null -c advice.detachedHead=false checkout -q FETCH_HEAD
  echo "ok $name $commit"
done
