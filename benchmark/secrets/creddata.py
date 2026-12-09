"""Scores Vorda and Gitleaks on Samsung CredData: real code from public repositories with lines
labelled true (T, a credential) or false (F, looks like one, is not), values obfuscated by the
dataset (Apache-2.0 metadata; each file keeps its project's licence). A tool finds a labelled line
when it reports a finding in that file on a line from LineStart to LineEnd. Prints counts only,
never a value. Lines labelled X (the dataset leaves them undecided, such as templates) and
unlabelled lines are not judged; the X count is printed.

Usage: creddata.py CREDDATA_DIR VORDA.json GITLEAKS.json
"""

import collections
import csv
import json
import pathlib
import sys


def labels(root):
    out = []
    for meta in sorted((root / "meta").glob("*.csv")):
        with open(meta, newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                out.append((row["FilePath"], int(row["LineStart"]), int(row["LineEnd"]),
                            row["GroundTruth"], row["Category"]))
    return out


def reported(tool, report, root):
    data = json.loads(pathlib.Path(report).read_text() or "[]")
    rows = ([(f["path"], f["line"]) for f in data["findings"]] if tool == "vorda"
            else [(f["File"], f["StartLine"]) for f in data])
    found = collections.defaultdict(set)
    for path, line in rows:
        p = pathlib.PurePosixPath(path.replace("\\", "/"))
        try:
            p = p.relative_to(root)
        except ValueError:
            pass
        found[str(p)].add(line)
    return found


def main():
    root = pathlib.Path(sys.argv[1]).resolve()
    tools = {"vorda": reported("vorda", sys.argv[2], str(root)),
             "gitleaks": reported("gitleaks", sys.argv[3], str(root))}
    by = collections.defaultdict(collections.Counter)
    undecided = 0
    for path, start, end, truth, category in labels(root):
        # One labelled line may carry several categories (`Password:Token`); the first names it.
        cat = category.split(":")[0] or "(none)"
        if truth not in ("T", "F"):
            undecided += 1
            continue
        key = truth
        for c in (cat, "all"):
            by[c][key] += 1
            for tool, found in tools.items():
                lines = found.get(path, ())
                if any(start <= line <= end for line in lines):
                    by[c][f"{tool}-{key}"] += 1

    def pct(a, b):
        return f"{100 * a / b:.1f}%" if b else "-"

    print("| category | true lines | Vorda finds | Gitleaks finds | false lines | Vorda flags | Gitleaks flags | Vorda precision | Gitleaks precision |")
    print("|---|---|---|---|---|---|---|---|---|")
    cats = sorted((c for c in by if c != "all"), key=lambda c: -by[c]["T"]) + ["all"]
    for c in cats:
        r = by[c]
        print(f"| {c} | {r['T']} | {r['vorda-T']} | {r['gitleaks-T']} | {r['F']} | {r['vorda-F']} | "
              f"{r['gitleaks-F']} | {pct(r['vorda-T'], r['vorda-T'] + r['vorda-F'])} | "
              f"{pct(r['gitleaks-T'], r['gitleaks-T'] + r['gitleaks-F'])} |")
    print(f"\nLines labelled X (undecided, not judged): {undecided}")


if __name__ == "__main__":
    main()
