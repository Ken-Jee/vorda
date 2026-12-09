#!/usr/bin/env python3
"""Score workflow-check reports against the labels: score.py LABELS OUT_DIR

Reads OUT_DIR/runs.txt (tool, group, exit, milliseconds per run), OUT_DIR/vorda.json (vorda workflows
--json over OUT_DIR/cases) and OUT_DIR/zizmor-PERSONA-GROUP.json (zizmor --format json per group).
Each rule family is scored on its own table, only in the case groups that have labels for it: pinning
(`unpinned-uses` and `unpinned-images`, matched to each other, since zizmor and Vorda file a Docker
action's image under different ids), `dangerous-triggers`, `excessive-permissions`, `template-injection`,
`bot-conditions`, `unsound-condition`, `unsound-contains`, `unsound-ternary`, `github-env`, `artipacked`, `cache-poisoning`, `dangerous-checkout` (zizmor's id is `unsafe-checkout`),
`secrets-inherit`, `overprovisioned-secrets`, `secrets-outside-env` and `insecure-commands`. A finding matches a label when
it is in the same file and the label's line falls inside the finding's line span. Labels with
`expect: true` are hits or misses, `false` are false alarms when matched, and `unknown` values (not
knowable offline) are counted on their own line. Findings of these rules that match no label are
false alarms too. Prints Markdown on stdout.
"""
import collections, json, pathlib, sys

FAMILIES = {
    "unpinned-uses": "pinning",
    "unpinned-images": "pinning",
    "dangerous-triggers": "dangerous-triggers",
    "excessive-permissions": "excessive-permissions",
    "template-injection": "template-injection",
    "bot-conditions": "bot-conditions",
    "unsound-condition": "unsound-condition",
    "unsound-contains": "unsound-contains",
    "unsound-ternary": "unsound-ternary",
    "github-env": "github-env",
    "artipacked": "artipacked",
    "cache-poisoning": "cache-poisoning",
    "dangerous-checkout": "dangerous-checkout",
    "unsafe-checkout": "dangerous-checkout",
    "secrets-inherit": "secrets-inherit",
    "overprovisioned-secrets": "overprovisioned-secrets",
    "secrets-outside-env": "secrets-outside-env",
    "insecure-commands": "insecure-commands",
}


def rel(path, cases):
    p = pathlib.PurePosixPath(path.replace("\\", "/"))
    for base in (pathlib.PurePosixPath(cases), pathlib.PurePosixPath(cases.name)):
        try:
            p = p.relative_to(base)
            break
        except ValueError:
            continue
    parts = p.parts
    if parts and parts[0] == "cases":
        parts = parts[1:]
    return parts[0], str(pathlib.PurePosixPath(*parts[1:]))


def vorda(out, cases):
    data = json.loads((out / "vorda.json").read_text())
    rows = []
    for f in data["findings"]:
        if f["rule"] in FAMILIES:
            group, file = rel(f["path"], cases)
            rows.append((FAMILIES[f["rule"]], group, file, f["line"], f["line"]))
    return rows


def zizmor(out, cases, persona):
    rows = []
    for report in sorted(out.glob(f"zizmor-{persona}-*.json")):
        text = report.read_text().strip()
        for f in json.loads(text) if text else []:
            if f["ident"] not in FAMILIES:
                continue
            found = []
            for loc in f["locations"]:
                # zizmor puts secrets-inherit on the job's `uses:` line and marks `secrets:` as related;
                # the two count as one finding spanning both lines.
                related = f["ident"] == "secrets-inherit" and loc["symbolic"]["kind"] == "Related"
                if loc["symbolic"]["kind"] != "Primary" and not related:
                    continue
                group, file = rel(loc["symbolic"]["key"]["Local"]["verbatim_path"], cases)
                span = loc["concrete"]["location"]
                found.append((FAMILIES[f["ident"]], group, file, span["start_point"]["row"] + 1, span["end_point"]["row"] + 1))
            if f["ident"] == "secrets-inherit" and found:
                found = [found[0][:3] + (min(r[3] for r in found), max(r[4] for r in found))]
            rows.extend(found)
    return rows


def score(labels, rows):
    s = collections.Counter()
    misses, alarms = [], []
    used = set()
    for label in labels:
        match = [i for i, (g, f, start, end) in enumerate(rows)
                 if (g, f) == (label["group"], label["file"]) and start <= label["line"] <= end]
        used.update(match)
        key = {True: ("hit", "miss"), False: ("false alarm", "correct pass"), "unknown": ("unknown reported", "unknown not reported")}[label["expect"]]
        s[key[0] if match else key[1]] += 1
        if label["expect"] is True and not match:
            misses.append(label)
        if label["expect"] is False and match:
            alarms.append(label)
    extra = [r for i, r in enumerate(rows) if i not in used]
    s["unlabelled finding"] = len(extra)
    return s, misses, alarms, extra


def main():
    all_labels = json.loads(pathlib.Path(sys.argv[1]).read_text())["labels"]
    out = pathlib.Path(sys.argv[2])
    cases = out / "cases"
    runs = collections.defaultdict(list)
    for line in (out / "runs.txt").read_text().split("\n"):
        if line:
            tool, group, code, ms = line.split()
            runs[tool].append((group, int(code), int(ms)))
    tools = [("vorda", vorda(out, cases))] + [(f"zizmor-{p}", zizmor(out, cases, p)) for p in ("regular", "auditor")]
    for family in dict.fromkeys(FAMILIES.values()):
        labels = [l for l in all_labels if FAMILIES[l["rule"]] == family]
        groups = {l["group"] for l in labels}
        print(f"## {family} (groups: {', '.join(sorted(groups))})\n")
        table(labels, [(name, [r[1:] for r in rows if r[0] == family and r[1] in groups]) for name, rows in tools], runs)


def table(labels, tools, runs):
    expected = sum(1 for l in labels if l["expect"] is True)
    print(f"Labels: {len(labels)} ({expected} to report, {sum(1 for l in labels if l['expect'] is False)} not to report, "
          f"{sum(1 for l in labels if l['expect'] == 'unknown')} not knowable offline)\n")
    print("| Tool | Hits | Misses | False alarms | Recall | Unknown reported | Refused groups | Seconds |")
    print("|---|---|---|---|---|---|---|---|")
    details = []
    for name, rows in tools:
        s, misses, alarms, extra = score(labels, rows)
        refused = sorted(g for g, code, _ in runs[name] if code == 1)
        seconds = sum(ms for _, _, ms in runs[name]) / 1000
        alarms_total = s["false alarm"] + s["unlabelled finding"]
        print(f"| {name} | {s['hit']} | {s['miss']} | {alarms_total} | {s['hit'] / expected:.0%} | "
              f"{s['unknown reported']} | {', '.join(refused) or 'none'} | {seconds:.1f} |")
        details.append((name, misses, alarms, extra))
    for name, misses, alarms, extra in details:
        if misses or alarms or extra:
            print(f"\n{name}:")
        for l in misses:
            print(f"- miss: {l['group']}/{l['file']}:{l['line']} ({l['note']})")
        for l in alarms:
            print(f"- false alarm: {l['group']}/{l['file']}:{l['line']} ({l['note']})")
        for g, f, start, end in extra:
            print(f"- unlabelled finding: {g}/{f}:{start}")
    print()


main()
