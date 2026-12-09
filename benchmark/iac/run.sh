#!/usr/bin/env bash
# Dockerfile, Kubernetes and Terraform checks head-to-head: makes the labelled cases live under
# $BENCH_HOME, runs Vorda, Trivy (config, and fs with the misconfig and secret scanners) and Checkov
# (every framework, all default checks) on them with no network, and prints the scored tables.
# Needs: BENCH_HOME (outside any git checkout), VORDA_BIN (a vorda with the iac command), trivy from
# benchmark/setup-tools.sh (or TRIVY_BIN), checkov from setup-checkov.sh (or CHECKOV_BIN), and
# unshare -rn (the run refuses to go on with network access). Set REAL_DIR to a folder filled by
# fetch-real.py for the unlabelled pass over real Dockerfiles, and KUBE_REAL_DIR to a folder filled by
# fetch-real.py --kubernetes for real manifests, and TF_REAL_DIR to a folder filled by fetch-real.py
# --terraform from terraform/repos.txt for real Terraform. The Kubernetes and Terraform cases are scored
# on their own (kubernetes/ and terraform/ each hold a taxonomy.json, labels.json and families.json).
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${BENCH_HOME:?set BENCH_HOME to a scratch folder outside any git checkout}"
: "${VORDA_BIN:?set VORDA_BIN to the vorda executable to test}"
trivy=${TRIVY_BIN:-$BENCH_HOME/tools/trivy}
checkov=${CHECKOV_BIN:-$BENCH_HOME/tools/checkov/bin/checkov}
unshare -rn true 2>/dev/null || { echo "unshare -rn is not available; refusing to run the tools with network access" >&2; exit 2; }
out=$BENCH_HOME/iac-$(date +%Y%m%d-%H%M%S)
python3 -I "$here/build.py" "$out" >/dev/null || exit 2
# No tool sees a config file, ignore file or token: they run from $out, which holds none.
unset GH_TOKEN GITHUB_TOKEN BC_API_KEY PRISMA_API_URL CKV_FRAMEWORK CKV_SKIP_CHECK CKV_CHECK
unset TRIVY_CONFIG TRIVY_IGNOREFILE TRIVY_SKIP_DIRS TRIVY_SKIP_FILES
cd "$out" || exit 2
cache=$BENCH_HOME/trivy-cache

run() { # NAME SET REPORT COMMAND...: runs with no network, records exit and milliseconds
  local name=$1 set=$2 report=$3; shift 3
  local start end code
  start=$(date +%s%N)
  unshare -rn "$@" > "$report" 2>> "$out/stderr.log"
  code=$?
  end=$(date +%s%N)
  echo "$name $set $code $(( (end - start) / 1000000 ))" >> "$out/runs.txt"
}

scan() { # SET DIR: every tool over DIR, reports named TOOL-SET.json
  local set=$1 dir=$2
  run vorda "$set" "$out/vorda-$set.json" "$VORDA_BIN" iac "$dir" --json
  run trivy-config "$set" "$out/trivy-config-$set.json" \
    "$trivy" config --skip-check-update --cache-dir "$cache" --format json --quiet "$dir"
  run trivy-fs "$set" "$out/trivy-fs-$set.json" \
    "$trivy" fs --scanners misconfig,secret --skip-check-update --skip-db-update --cache-dir "$cache" --format json --quiet "$dir"
  run checkov "$set" "$out/checkov-$set.json" \
    "$checkov" -d "$dir" -o json --quiet --skip-download
}

scan cases "$out/cases/dockerfile"
scan kube "$out/cases/kubernetes"
scan tf "$out/cases/terraform"
"$VORDA_BIN" --version
"$trivy" --version | head -1
"$checkov" --version
echo "network isolation (unshare -rn): yes"
python3 -I "$here/score.py" "$here" "$out"
echo
python3 -I "$here/score.py" "$here/kubernetes" "$out"
echo
python3 -I "$here/score.py" "$here/terraform" "$out"

if [ -n "${REAL_DIR:-}" ]; then
  scan real "$REAL_DIR"
  echo
  python3 -I "$here/score.py" "$here" "$out" "$REAL_DIR"
fi
if [ -n "${KUBE_REAL_DIR:-}" ]; then
  scan kubereal "$KUBE_REAL_DIR"
  echo
  python3 -I "$here/score.py" "$here/kubernetes" "$out" "$KUBE_REAL_DIR"
fi
if [ -n "${TF_REAL_DIR:-}" ]; then
  scan tfreal "$TF_REAL_DIR"
  echo
  python3 -I "$here/score.py" "$here/terraform" "$out" "$TF_REAL_DIR"
fi
echo "reports: $out"
