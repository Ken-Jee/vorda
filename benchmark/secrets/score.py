#!/usr/bin/env python3
"""Score secrets-scanner reports against the labels: score.py OUT_DIR [--staged|--history|--baseline] TOOL=REPORT[:EXIT[:SECONDS]] ...

TOOL is `vorda` (vorda secrets --json) or `gitleaks` (gitleaks dir --report-format json). With --staged
the labels are labels-staged.json for OUT_DIR/repo (vorda secrets --staged, gitleaks git --staged); with
--history they are labels-history.json for OUT_DIR/history (vorda secrets --history, gitleaks git). With
--baseline they are labels-baseline.json for OUT_DIR/baseline, scanned with each tool's own baseline:
only findings it does not accept count, and OUT_DIR/TOOL-baseline-file.json, the baseline that tool
wrote, is checked for leaks too.
Gitleaks is scored with all its rules, as a user sees it; a second line scores only its rules for the
families Vorda checks. Cases in the `policy`, `pattern` and `outside` groups are counted on their own lines, apart
from the main count. Prints counts
only, never a matched value, as Markdown on stdout. A report "leaks" when it holds any synthetic token
from tokens.json whole or its 36-character body.
"""
import collections, json, pathlib, sys

# Gitleaks' rules for the families Vorda checks (GitHub, npm, GitLab, Azure), for the second line.
GITLEAKS_FAMILIES = ("github-", "npm-", "gitlab-", "azure-")
# Groups counted on their own lines, apart from the main count.
APART = ("known-miss", "policy", "pattern", "outside")


def hits(tool, report, tree, families_only=False):
    data = json.loads(report.read_text() or "[]")
    if tool == "vorda":
        # A finding a baseline accepts is listed but does not count.
        # A token in a commit message is labelled `(commit message)`; its path is the commit id.
        rows = [("(commit message)" if f.get("found_in") == "commit-message" else f["path"], f["line"])
                for f in data["findings"] if f.get("accepted") is not True]
    else:
        rows = [(f["File"], f["StartLine"]) for f in data
                if not families_only or f["RuleID"].startswith(GITLEAKS_FAMILIES)]
    out = []
    for path, line in rows:
        p = pathlib.PurePosixPath(path.replace("\\", "/"))
        try:
            p = p.relative_to(tree)
        except ValueError:
            pass
        out.append((str(p), line))
    return out


def leaked(report, tokens):
    text = report.read_text(errors="replace")
    return sum(1 for t in tokens if t in text or t[4:] in text)


def score(labels, found):
    """Match each hit to a label on the same path and line; expected labels are used once."""
    by_place = collections.defaultdict(list)
    for label in labels:
        by_place[(label["path"], label["line"])].append(label)
    rows = {label["case"]: "missed" if label["expected"] else "quiet" for label in labels}
    extra = duplicates = 0
    for path, line in found:
        place = by_place.get((path, line), [])
        if not place and path.startswith("names/"):
            # Vorda prints a token-named file redacted; there is one such file.
            place = [x for x in labels if x["group"] == "name"]
        open_ = [x for x in place if x["expected"] and rows[x["case"]] == "missed"]
        if open_:
            rows[open_[0]["case"]] = "found"
        elif place and not place[0]["expected"]:
            rows[place[0]["case"]] = "false alarm"
        elif place:
            # A second hit on a token already counted (for example a decoded copy of the same line).
            duplicates += 1
        else:
            extra += 1
    return rows, extra, duplicates


def main():
    out, args = pathlib.Path(sys.argv[1]), sys.argv[2:]
    mode = args[0] if args[:1] in (["--staged"], ["--history"], ["--baseline"]) else None
    labels_file, folder = {"--staged": ("labels-staged.json", "repo"),
                           "--history": ("labels-history.json", "history"),
                           "--baseline": ("labels-baseline.json", "baseline")}.get(mode, ("labels.json", "tree"))
    meta = json.loads((out / labels_file).read_text())
    labels = meta["labels"]
    tokens = json.loads((out / "tokens.json").read_text())
    tree = pathlib.PurePosixPath(str((out / folder).resolve()))
    results = {}
    for arg in args[mode is not None:]:
        tool, rest = arg.split("=", 1)
        report, *info = rest.split(":")
        report = pathlib.Path(report)
        rows, extra, duplicates = score(labels, hits(tool, report, tree))
        family_rows = score(labels, hits(tool, report, tree, True))[0]
        stored = out / f"{tool}-baseline-file.json"
        results[tool] = (rows, extra, leaked(report, tokens), info, duplicates,
                         leaked(stored, tokens) if mode == "--baseline" else None, family_rows)

    tools = list(results)
    print("| group | case | expected | " + " | ".join(tools) + " |")
    print("|---|---|---|" + "---|" * len(tools))
    for label in labels:
        cells = [results[t][0][label["case"]] for t in tools]
        print(f"| {label['group']} | {label['case']} | {'found' if label['expected'] else 'not found'} | " + " | ".join(cells) + " |")
    print()
    print("| | " + " | ".join(tools) + " |")
    print("|---|" + "---|" * len(tools))
    main_count = lambda x: x["group"] not in APART
    scored = [x for x in labels if main_count(x)]
    def count(tool, want, group_filter, rows=0):
        rows = results[tool][6] if rows else results[tool][0]
        return sum(1 for x in labels if group_filter(x) and rows[x["case"]] == want)
    positives = sum(1 for x in scored if x["expected"])
    group = lambda name: lambda x: x["group"] == name
    size = lambda name: sum(1 for x in labels if x["group"] == name)
    expected = lambda name: sum(1 for x in labels if x["group"] == name and x["expected"])
    lines = [
        ("found (of %d expected, all rules, excluding known misses, policy, pattern and outside)" % positives,
         lambda t: count(t, "found", main_count)),
        ("found (GitHub, npm, GitLab and Azure rules only)", lambda t: count(t, "found", main_count, 1)),
        ("false alarms on labelled lines (all rules)", lambda t: count(t, "false alarm", lambda x: True)),
        ("false alarms on labelled lines (GitHub, npm, GitLab and Azure rules only)",
         lambda t: count(t, "false alarm", lambda x: True, 1)),
        ("second hits on a token already found", lambda t: results[t][4]),
        ("unlabelled extra hits", lambda t: results[t][1]),
        *([("policy cases found (of %d)" % size("policy"), lambda t: count(t, "found", group("policy")))]
          if size("policy") else []),
        *([("pattern tier found (of %d expected)" % expected("pattern"),
             lambda t: count(t, "found", group("pattern"))),
            ("pattern tier false alarms (of %d look-alikes)" % (size("pattern") - expected("pattern")),
             lambda t: count(t, "false alarm", group("pattern")))]
          if size("pattern") else []),
        *([("outside Vorda's families found (of %d)" % size("outside"), lambda t: count(t, "found", group("outside")))]
          if size("outside") else []),
        ("known misses found (of %d)" % size("known-miss"), lambda t: count(t, "found", group("known-miss"))),
        ("synthetic values printed whole in the report", lambda t: results[t][2]),
        *([("synthetic values held whole in the baseline file", lambda t: results[t][5])]
          if mode == "--baseline" else []),
        ("exit code", lambda t: results[t][3][0] if results[t][3] else "-"),
        ("seconds", lambda t: results[t][3][1] if len(results[t][3]) > 1 else "-"),
    ]
    for name, fn in lines:
        print(f"| {name} | " + " | ".join(str(fn(t)) for t in tools) + " |")


if __name__ == "__main__":
    main()
