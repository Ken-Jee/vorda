#!/usr/bin/env bash
# Product benchmark: runs Vorda and the rival stack over the pinned public sources and writes
# raw outputs under $OUT. score.py turns them into the scorecard.
#
# Needs: BENCH_HOME (tools from ../setup-tools.sh and ../iac/setup-checkov.sh, plus a Semgrep CE
# venv at $BENCH_HOME/tools/semgrep from setup-semgrep.sh), PRODUCT_SRC (sources from fetch.sh,
# default $BENCH_HOME/product/src), VORDA_BIN, and OUT (a fresh folder).
# Network: Semgrep fetches its p/default rules, Vorda/Trivy/osv-scanner fetch advisory databases,
# and the dependency labels query OSV.dev. Every other scan reads files only.
set -uo pipefail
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
tools=$BENCH_HOME/tools
semgrep=${SEMGREP_BIN:-$tools/semgrep/bin/semgrep}
checkov=${CHECKOV_BIN:-$tools/checkov/bin/checkov}
meta=$OUT/runs.tsv
: > "$meta"

# run NAME OUTFILE CMD...: stdout to OUTFILE (unless the tool writes it itself), exit and seconds to runs.tsv.
run() {
  local name=$1 outfile=$2; shift 2
  local start end rc
  start=$(date +%s.%N)
  "$@" > "$outfile.stdout" 2> "$outfile.stderr"; rc=$?
  end=$(date +%s.%N)
  [ -s "$outfile" ] || cp "$outfile.stdout" "$outfile"
  printf '%s\t%s\t%s\t%s\n' "$name" "$(basename "$outfile")" "$rc" "$(echo "$end - $start" | bc)" >> "$meta"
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
  echo "checkov $("$checkov" --version)"; echo "semgrep-ce $("$semgrep" --version)"
} > "$OUT/versions.txt" 2>&1

# 1. Own code: OWASP Benchmark (Java) and Juice Shop (TypeScript).
run vorda "$OUT/own-benchmark-java-vorda.sarif" "$VORDA_BIN" scan-code "$src/benchmark-java" --sarif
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
mapfile -t wf < <(find "$cases/workflows" -type f \( -name '*.yml' -o -name '*.yaml' \) | sort)
run vorda "$OUT/wf-vorda.sarif" "$VORDA_BIN" workflows "${wf[@]}" --sarif
mkdir -p "$OUT/wf-zizmor"
for f in "${wf[@]}"; do
  rel=${f#"$cases/workflows/"}
  "$tools/zizmor" --offline --no-config --no-ignores --format sarif --no-progress "$f" \
    > "$OUT/wf-zizmor/${rel//\//__}.sarif" 2>> "$OUT/wf-zizmor.stderr"
done
printf 'zizmor\twf-zizmor\t0\t0\n' >> "$meta"
run checkov "$OUT/wf-checkov.sarif" "$checkov" -d "$cases/workflows" --framework github_actions \
  -o sarif --output-file-path "$OUT/wf-checkov-dir" --quiet --compact --skip-download
[ -f "$OUT/wf-checkov-dir/results_sarif.sarif" ] && cp "$OUT/wf-checkov-dir/results_sarif.sarif" "$OUT/wf-checkov.sarif"

# 4. Dockerfile, Kubernetes and Terraform: every KICS positive test file, each in its own folder.
iac=$cases/iac
run vorda "$OUT/iac-vorda.sarif" "$VORDA_BIN" iac "$iac" --sarif
# Trivy stops on a panic in some cases, so it runs on batches of 100 case folders and a batch
# that fails is rerun one case at a time; cases it still cannot read are listed in iac-trivy.failed.
mkdir -p "$OUT/iac-trivy"
: > "$OUT/iac-trivy.failed"
trivy_iac() {  # trivy_iac OUTNAME DIR...: scan the case folders through one symlink-free temp root
  local name=$1 batch=$TMPDIR/trivy-batch/$1 rel; shift
  for d in "$@"; do
    rel=${d#"$iac/"}
    mkdir -p "$batch/$(dirname "$rel")"
    cp -r "$d" "$batch/$rel"
  done
  "$tools/trivy" config --format sarif --quiet --output "$OUT/iac-trivy/$name.sarif" "$batch" \
    2>> "$OUT/iac-trivy.stderr"
  local rc=$?
  rm -r "$batch"
  return $rc
}
start=$(date +%s.%N)
mapfile -t iac_cases < <(find "$iac" -mindepth 2 -maxdepth 2 -type d | sort)
for ((i = 0; i < ${#iac_cases[@]}; i += 100)); do
  chunk=("${iac_cases[@]:i:100}")
  trivy_iac "batch-$i" "${chunk[@]}" && continue
  rm -f "$OUT/iac-trivy/batch-$i.sarif"
  for d in "${chunk[@]}"; do
    one=${d#"$iac/"}
    trivy_iac "${one//\//__}" "$d" || { echo "$one" >> "$OUT/iac-trivy.failed"; rm -f "$OUT/iac-trivy/${one//\//__}.sarif"; }
  done
done
printf 'trivy\tiac-trivy\t0\t%s\n' "$(echo "$(date +%s.%N) - $start" | bc)" >> "$meta"
run checkov "$OUT/iac-checkov.sarif" "$checkov" -d "$iac" --framework dockerfile kubernetes terraform \
  -o sarif --output-file-path "$OUT/iac-checkov-dir" --quiet --compact --skip-download
[ -f "$OUT/iac-checkov-dir/results_sarif.sarif" ] && cp "$OUT/iac-checkov-dir/results_sarif.sarif" "$OUT/iac-checkov.sarif"

# 5. Dependencies: deliberately vulnerable apps' lockfiles and manifests.
"$VORDA_BIN" db update > "$OUT/vorda-db.log" 2>&1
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
