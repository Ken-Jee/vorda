#!/usr/bin/env python3
"""Measure a release build of Vorda against the pinned BenchmarkJava checkout."""

import argparse
import json
from pathlib import Path
import statistics
import subprocess
import sys

from score import benchmark_java_score, sarif
from truth import benchmark_java

HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("vorda", type=Path, help="path to the release binary")
    parser.add_argument("corpus", type=Path, help="path to the benchmark-java checkout")
    parser.add_argument("out", type=Path, help="folder for SARIF, timing and score JSON")
    parser.add_argument("--runs", type=int, default=3)
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    corpus = args.corpus.resolve()
    if corpus.name != "benchmark-java":
        parser.error("the pinned checkout must be named benchmark-java")
    vorda = args.vorda.resolve(strict=True)
    out = args.out.resolve()
    if out.is_relative_to(corpus):
        parser.error("output must be outside the benchmark checkout")

    pinned = json.loads((HERE / "sources.json").read_text())["sources"]["benchmark-java"]
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=corpus, text=True).strip()
    dirty = subprocess.check_output(["git", "status", "--porcelain"], cwd=corpus, text=True)
    if head != pinned["commit"] or dirty:
        parser.error(f"expected a clean BenchmarkJava checkout at {pinned['commit']}")
    cases = benchmark_java(corpus.parent)
    if len(cases) != 2740 or len({case["category"] for case in cases}) != 11:
        parser.error("the pinned answer key must have 2,740 cases across 11 categories")
    out.mkdir(parents=True, exist_ok=True)
    times = []
    result = None
    for run in range(1, args.runs + 1):
        log = out / f"run-{run}.sarif"
        timing = out / f"run-{run}.time"
        stderr = out / f"run-{run}.stderr"
        with log.open("w") as stdout, stderr.open("w") as errors:
            run_code = subprocess.run(
                ["timeout", "--kill-after=2s", "120s", "/usr/bin/time", "-q", "-f", "%e %M",
                 "-o", str(timing), str(vorda), "scan-code", ".", "--sarif"],
                cwd=corpus, stdout=stdout, stderr=errors, check=False,
            ).returncode
        if run_code not in (2, 3):
            raise RuntimeError(f"run {run} exited {run_code}; see {stderr}")
        elapsed, rss = timing.read_text().split()
        times.append({"wall_seconds": float(elapsed), "peak_rss_kib": int(rss)})
        hits = sarif(log, corpus)
        if hits is None:
            raise RuntimeError(f"invalid SARIF in {log}")
        document = json.loads(log.read_text())["runs"][0]
        coverage = document["properties"]
        notifications = document["invocations"][0]["toolExecutionNotifications"]
        if coverage["filesScanned"] < len(cases):
            raise RuntimeError(f"only {coverage['filesScanned']} Java files scanned")
        current = {
            "exact": benchmark_java_score(cases, hits),
            "historical_alias": benchmark_java_score(cases, hits, historical_alias=True),
            "java_files_scanned": coverage["filesScanned"],
            "coverage": coverage["coverage"],
            "scan_notifications": notifications,
            "findings": len(hits),
        }
        if result is not None and result != current:
            raise RuntimeError("scanner results changed across runs")
        result = current
    result.update({
        "commit": head,
        "labelled_cases": len(cases),
        "workers": 1,
        "runs": times,
        "median_wall_seconds": statistics.median(row["wall_seconds"] for row in times),
        "max_peak_rss_kib": max(row["peak_rss_kib"] for row in times),
        "target_met": not result["scan_notifications"]
        and result["exact"]["score"] >= 35
        and result["exact"]["fpr"] <= 25,
    })
    formatted = json.dumps(result, indent=2) + "\n"
    (out / "score.json").write_text(formatted)
    sys.stdout.write(formatted)


if __name__ == "__main__":
    main()
