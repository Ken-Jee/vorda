#!/usr/bin/env bash
# Product benchmark: runs Vorda and the rival stack over the pinned public sources and writes
# raw outputs under $OUT. score.py turns them into the scorecard.
#
# Needs: BENCH_HOME (tools from ../setup-tools.sh and ../iac/setup-checkov.sh, plus a Semgrep CE
# venv at $BENCH_HOME/tools/semgrep from setup-semgrep.sh), PRODUCT_SRC (sources from fetch.sh,
# default $BENCH_HOME/product/src), VORDA_BIN, and OUT (a fresh folder).
# Network: Semgrep fetches its p/default rules, Vorda/Trivy/osv-scanner fetch advisory databases,
# and the dependency labels query OSV.dev. Every other scan reads files only.
set -euo pipefail
export LC_ALL=C
here=$(cd "$(dirname "$0")" && pwd)
: "${BENCH_HOME:?set BENCH_HOME}" "${VORDA_BIN:?set VORDA_BIN to the vorda executable to test}" "${OUT:?set OUT}"
src=${PRODUCT_SRC:-$BENCH_HOME/product/src}
VORDA_BIN=$(realpath "$VORDA_BIN")
# Absolute paths: score.py matches tools' absolute uris against these roots.
BENCH_HOME=$(realpath -m "$BENCH_HOME"); OUT=$(realpath -m "$OUT"); src=$(realpath -m "$src")
real_home=$HOME
# shellcheck source=../env.sh
. "$here/../env.sh"
mkdir -p "$OUT" "$TMPDIR" "$HOME"
if [[ -n $(ls -A "$OUT") ]]; then
  echo "benchmark output folder must be empty: $OUT" >&2
  exit 1
fi
tools=$BENCH_HOME/tools
semgrep=${SEMGREP_BIN:-$tools/semgrep/bin/semgrep}
checkov=${CHECKOV_BIN:-$tools/checkov/bin/checkov}
meta=$OUT/runs.tsv
: > "$meta"

# run NAME OUTFILE CMD...: stdout to OUTFILE (unless the tool writes it itself), exit and seconds to runs.tsv.
run() {
  local name=$1 outfile=$2; shift 2
  local start end rc=0
  mkdir -p "$(dirname "$outfile")"
  start=$(date +%s.%N)
  "$@" > "$outfile.stdout" 2> "$outfile.stderr" || rc=$?
  end=$(date +%s.%N)
  [ -s "$outfile" ] || cp "$outfile.stdout" "$outfile"
  printf '%s\t%s\t%s\t%s\n' "$name" "${outfile#"$OUT/"}" "$rc" "$(awk -v a="$start" -v b="$end" 'BEGIN {print b - a}')" >> "$meta"
  last_exit=$rc
  echo "$name rc=$rc"
}

python3 -I "$here/truth.py" "$src" "$OUT/truth.json"
printf '{"src": "%s"}\n' "$src" > "$OUT/src.json"
cases=$OUT/cases
python3 -I "$here/materialize.py" "$OUT/truth.json" "$src" "$cases"

{
  "$VORDA_BIN" --version; echo "trivy $("$tools/trivy" --version | head -1 | awk '{print $2}')"
  echo "gitleaks $("$tools/gitleaks" version)"; "$tools/zizmor" --version
  echo "osv-scanner $("$tools/osv-scanner" --version | head -1 | awk '{print $NF}')"
  echo "checkov $("$checkov" --version)"; echo "semgrep-ce $(SEMGREP_ENABLE_VERSION_CHECK=0 "$semgrep" --version)"
} > "$OUT/versions.txt" 2>&1

# 1. Own code: OWASP Benchmark (Java) and Juice Shop (TypeScript).
run vorda "$OUT/own-benchmark-java-vorda.sarif" "$VORDA_BIN" scan-code "$src/benchmark-java" --sarif
run vorda "$OUT/own-juice-shop-vorda.sarif" "$VORDA_BIN" scan-code "$src/juice-shop" --sarif
for t in benchmark-java juice-shop; do
  run semgrep "$OUT/own-$t-semgrep.sarif" "$semgrep" scan --config p/default --metrics off --sarif \
    --output "$OUT/own-$t-semgrep.sarif" --quiet "$src/$t"
done

# 2. Secrets: WrongSecrets. Each tool runs with no config; the repo's own ignore files are hidden.
sec=$cases/secrets/wrongsecrets
run vorda "$OUT/sec-vorda.sarif" "$VORDA_BIN" secrets "$sec" --sarif
run gitleaks "$OUT/sec-gitleaks.sarif" "$tools/gitleaks" dir "$sec" --no-banner --exit-code 0 \
  --report-format sarif --report-path "$OUT/sec-gitleaks.sarif"
# --offline-scan: with no flag Trivy also resolves Maven poms here and is rate limited by Maven Central.
run trivy "$OUT/sec-trivy.sarif" "$tools/trivy" fs --scanners secret --offline-scan --format sarif --quiet \
  --output "$OUT/sec-trivy.sarif" "$sec"

# 3. CI workflows: zizmor's own test inputs and the KICS GitHub Actions cases, one file at a time.
find "$cases/workflows" -type f \( -name '*.yml' -o -name '*.yaml' \) -print0 | sort -z > "$OUT/workflows.list"
mapfile -d '' -t wf < "$OUT/workflows.list"
(( ${#wf[@]} > 0 ))
run vorda "$OUT/wf-vorda.sarif" "$VORDA_BIN" workflows "${wf[@]}" --sarif
mkdir -p "$OUT/wf-zizmor"
for f in "${wf[@]}"; do
  rel=${f#"$cases/workflows/"}
  run zizmor "$OUT/wf-zizmor/$rel.sarif" "$tools/zizmor" \
    --offline --no-config --no-ignores --format sarif --no-progress "$f"
done
run checkov "$OUT/wf-checkov.sarif" "$checkov" -d "$cases/workflows" --framework github_actions \
  -o sarif --output-file-path "$OUT/wf-checkov-dir" --quiet --compact --skip-download
[ -f "$OUT/wf-checkov-dir/results_sarif.sarif" ] && cp "$OUT/wf-checkov-dir/results_sarif.sarif" "$OUT/wf-checkov.sarif"

# 4. Dockerfile, Kubernetes and Terraform: every KICS positive test file, each in its own folder.
iac=$cases/iac
run vorda "$OUT/iac-vorda.sarif" "$VORDA_BIN" iac "$iac" --sarif
# Retry a failed batch one case at a time. runs.tsv records each attempt.
mkdir -p "$OUT/iac-trivy"
trivy_iac() {  # trivy_iac OUTNAME DIR...: scan the case folders through one symlink-free temp root
  local name=$1 batch=$TMPDIR/trivy-batch/$1 rel; shift
  for d in "$@"; do
    rel=${d#"$iac/"}
    mkdir -p "$batch/$(dirname "$rel")"
    cp -r "$d" "$batch/$rel"
  done
  run trivy "$OUT/iac-trivy/$name.sarif" "$tools/trivy" config --format sarif --quiet \
    --output "$OUT/iac-trivy/$name.sarif" "$batch"
  rm -r "$batch"
}
find "$iac" -mindepth 2 -maxdepth 2 -type d -print0 | sort -z > "$OUT/iac.list"
mapfile -d '' -t iac_cases < "$OUT/iac.list"
for ((i = 0; i < ${#iac_cases[@]}; i += 100)); do
  chunk=("${iac_cases[@]:i:100}")
  trivy_iac "batch-$i" "${chunk[@]}"
  if (( last_exit == 0 )); then continue; fi
  for d in "${chunk[@]}"; do
    one=${d#"$iac/"}
    trivy_iac "${one//\//__}" "$d"
  done
done
run checkov "$OUT/iac-checkov.sarif" "$checkov" -d "$iac" --framework dockerfile kubernetes terraform \
  -o sarif --output-file-path "$OUT/iac-checkov-dir" --quiet --compact --skip-download
[ -f "$OUT/iac-checkov-dir/results_sarif.sarif" ] && cp "$OUT/iac-checkov-dir/results_sarif.sarif" "$OUT/iac-checkov.sarif"

# 5. Dependencies: deliberately vulnerable apps' lockfiles and manifests.
run vorda "$OUT/vorda-db.log" "$VORDA_BIN" db update
for t in juice-shop nodegoat nodejs-goof pygoat railsgoat webgoat; do
  run vorda "$OUT/dep-$t-vorda.json" "$VORDA_BIN" scan "$src/$t" --offline-db --json
  run vorda-online "$OUT/dep-$t-vorda-online.json" "$VORDA_BIN" scan "$src/$t" --online --json
  run osv-scanner "$OUT/dep-$t-osv-scanner.json" "$tools/osv-scanner" scan source -r "$src/$t" \
    --all-packages --format json
  run trivy "$OUT/dep-$t-trivy.json" "$tools/trivy" fs --scanners vuln --list-all-pkgs --format json \
    --quiet "$src/$t"
done
HOME=$real_home python3 -I "$here/label_deps.py" "$OUT"
echo "done: $OUT"
