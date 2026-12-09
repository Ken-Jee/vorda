"""Build the answer key from the pinned sources' own published findings.

    python3 -I truth.py SRC_DIR OUT.json

SRC_DIR holds the sources fetched by fetch.sh. Every entry comes from the project itself:
Juice Shop's vuln-code-snippet markers, OWASP Benchmark's expectedresults CSV, KICS's
positive_expected_result.json files, zizmor's inline test snapshots (default persona) and
the WrongSecrets table in wrongsecrets.json (one line per challenge, located in the
challenge's own code). Nothing here reads any scanner's output.
KICS expectations whose file cannot be told apart (no fileName and several positive files)
are listed by query under kics_skipped and not scored.
"""
import csv
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
KICS_PLATFORMS = ("dockerfile", "k8s", "terraform", "cicd")
KICS_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM"}


def juice_shop(src):
    root = src / "juice-shop"
    marker = re.compile(r"vuln-code-snippet vuln-line ([A-Za-z0-9 ]+)")
    out = []
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if not path.is_file() or any(p in rel for p in ("node_modules/", "codefixes/", "test/", ".git/")):
            continue
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except (UnicodeDecodeError, OSError):
            continue
        for n, line in enumerate(lines, 1):
            m = marker.search(line)
            if m:
                out.append({"file": rel, "line": n, "challenges": m.group(1).split()})
    return out


def benchmark_java(src):
    root = src / "benchmark-java"
    rows = []
    with open(root / "expectedresults-1.2.csv", newline="") as fh:
        for row in csv.reader(fh):
            if not row or row[0].startswith("#"):
                continue
            name, category, real, cwe = row[:4]
            rows.append({"test": name, "category": category, "real": real == "true", "cwe": int(cwe),
                         "file": f"src/main/java/org/owasp/benchmark/testcode/{name}.java"})
    return rows


def kics(src):
    """(expectations, skipped): skipped lists the query of each expectation whose file is ambiguous."""
    root = src / "kics" / "assets" / "queries"
    out, skipped = [], []
    for platform in KICS_PLATFORMS:
        for expected in sorted((root / platform).rglob("test/positive_expected_result.json")):
            qdir = expected.parent.parent
            meta = json.loads((qdir / "metadata.json").read_text())
            for item in json.loads(expected.read_text()):
                if item.get("severity", "").upper() not in KICS_SEVERITIES:
                    continue
                fname = item.get("fileName")
                if not fname:  # KICS leaves fileName out when the test folder has one positive file
                    positives = [f for f in expected.parent.glob("positive*") if f.suffix != ".json"]
                    if len(positives) != 1:
                        skipped.append(qdir.relative_to(root).as_posix())
                        continue
                    fname = positives[0].name
                case = expected.parent / fname
                if not case.is_file():
                    skipped.append(qdir.relative_to(root).as_posix())
                    continue
                out.append({"platform": platform, "query": qdir.relative_to(root).as_posix(),
                            "query_id": meta.get("id"), "title": meta.get("queryName"),
                            "severity": item["severity"].upper(), "case": case.relative_to(src / "kics").as_posix(),
                            "line": int(item["line"])})
    return out, skipped


TEST_FN = re.compile(r"#\[test\]\s*fn\s+(\w+)\s*\([^)]*\)[^{]*\{(.*?)\n\}", re.S)
SNAPSHOT = re.compile(r'@(?:r#*)?"')  # insta inline snapshot: @"...", @r"..." or @r#"..."#
IGNORE = re.compile(r"zizmor:\s*ignore\[([^\]]+)\]")
FINDING = re.compile(r"^\s*(?:error|warning|help|info|note)\[([a-z0-9-]+)\]:.*?\n\s*-->\s*@@INPUT@@([^\s:]*):(\d+):", re.M | re.S)


def zizmor(src):
    """Expected findings for test inputs run with no persona, config or online-only flag."""
    base = src / "zizmor" / "crates" / "zizmor" / "tests" / "integration"
    out = []
    for rs in sorted((base / "audit").glob("*.rs")):
        for name, body in TEST_FN.findall(rs.read_text()):
            inputs = re.findall(r'input_under_test\("([^"]+)"\)', body)
            start = SNAPSHOT.search(body)
            if len(inputs) != 1 or ".args(" in body or ".config(" in body or not start:
                continue
            target = base / "test-data" / inputs[0]
            if not target.is_file():
                continue
            snap = body[start.end():]
            online = "AssertOnline" in body
            for audit, suffix, line in FINDING.findall(snap):
                if suffix:
                    continue
                out.append({"file": f"crates/zizmor/tests/integration/test-data/{inputs[0]}", "audit": audit,
                            "line": int(line), "test": f"{rs.stem}::{name}", "online": online})
            if not FINDING.search(snap):
                out.append({"file": f"crates/zizmor/tests/integration/test-data/{inputs[0]}", "audit": None,
                            "line": None, "test": f"{rs.stem}::{name}", "online": online})
    uniq = {(e["file"], e["audit"], e["line"]): e for e in out}
    return sorted(uniq.values(), key=lambda e: (e["file"], e["audit"] or "", e["line"] or 0))


def zizmor_ignored(src, rows):
    """Lines in the key's input files that carry a `zizmor: ignore[...]` comment. zizmor's snapshots
    honour these, so no tool is counted as making an extra flag there."""
    out = []
    for f in sorted({r["file"] for r in rows}):
        for n, line in enumerate((src / "zizmor" / f).read_text().splitlines(), 1):
            m = IGNORE.search(line)
            if m:
                out.append({"file": f, "line": n, "audits": [a.strip() for a in m.group(1).split(",")]})
    return out


def wrongsecrets(src):
    root = src / "wrongsecrets"
    spec = json.loads((HERE / "wrongsecrets.json").read_text())
    out = []
    for ch in spec["challenges"]:
        lines = (root / ch["file"]).read_text(encoding="utf-8").splitlines()
        hits = [n for n, line in enumerate(lines, 1) if re.search(ch["match"], line)]
        if not hits:
            sys.exit(f"wrongsecrets challenge {ch['id']}: pattern not found in {ch['file']}")
        out.append({"challenge": ch["id"], "tier": ch["tier"], "file": ch["file"], "line": hits[0]})
    return out


def main():
    src, dest = Path(sys.argv[1]), Path(sys.argv[2])
    kics_rows, kics_skipped = kics(src)
    zrows = zizmor(src)
    truth = {"schema": "vorda-product-truth/v1", "juice_shop": juice_shop(src),
             "benchmark_java": benchmark_java(src), "kics": kics_rows, "kics_skipped": kics_skipped,
             "zizmor": zrows, "zizmor_ignored": zizmor_ignored(src, zrows), "wrongsecrets": wrongsecrets(src)}
    dest.write_text(json.dumps(truth, indent=1) + "\n")
    for key, rows in truth.items():
        if isinstance(rows, list):
            print(f"{key}: {len(rows)}")


if __name__ == "__main__":
    main()
