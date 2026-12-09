#!/usr/bin/env python3
"""Compare Vorda and zizmor on real, unlabelled workflows: compare-real.py OUT_DIR

Reads OUT_DIR/real-vorda.json (vorda workflows --json over REAL_DIR) and OUT_DIR/real-zizmor-REPO.json
(zizmor --format json per repository folder). For each rule family (pinning, dangerous-triggers,
excessive-permissions, template-injection, each guard rule, github-env, artipacked and cache-poisoning), prints how many places each tool reported and every place only one of them
reported (file and line), for hand review.
A place is a file and line; a zizmor span counts for every line it covers.
"""
import collections, json, pathlib, sys

FAMILIES = {
    "pinning": {"unpinned-uses", "unpinned-images"},
    "dangerous-triggers": {"dangerous-triggers"},
    "excessive-permissions": {"excessive-permissions"},
    "template-injection": {"template-injection"},
    "bot-conditions": {"bot-conditions"},
    "unsound-condition": {"unsound-condition"},
    "unsound-contains": {"unsound-contains"},
    "unsound-ternary": {"unsound-ternary"},
    "github-env": {"github-env"},
    "artipacked": {"artipacked"},
    "cache-poisoning": {"cache-poisoning"},
    "dangerous-checkout": {"dangerous-checkout", "unsafe-checkout"},
    "secrets-inherit": {"secrets-inherit"},
    "github-app": {"github-app"},
    "overprovisioned-secrets": {"overprovisioned-secrets"},
    "unredacted-secrets": {"unredacted-secrets"},
    "archived-uses": {"archived-uses"},
    "typosquat-uses": {"typosquat-uses"},
    "unpinned-tools": {"unpinned-tools"},
}
out = pathlib.Path(sys.argv[1])


def key(path):
    parts = pathlib.PurePosixPath(path.replace("\\", "/")).parts
    i = max(i for i, p in enumerate(parts) if "__" in p)
    return "/".join(parts[i:])


def kind(f):
    """What sort of place a Vorda finding is, for the only-Vorda counts."""
    if f["rule"] == "template-injection":
        return f"{f['severity']} {f['context'].split('.')[0]}"
    if f["rule"] in FAMILIES["bot-conditions"] | FAMILIES["unsound-condition"] | FAMILIES["unsound-contains"] | FAMILIES["unsound-ternary"]:
        return f["severity"]
    if f["rule"] == "github-env":
        return f"{f['severity']} {f['file']}"
    if f["rule"] == "unredacted-secrets":
        return f["severity"]
    if f["rule"] == "archived-uses":
        return f["uses"].split("@")[0].lower()
    if f["rule"] == "typosquat-uses":
        return f["resembles"]
    if f["rule"] == "unpinned-tools":
        return f["input"]
    if f["rule"] == "artipacked":
        return f"{f['severity']} upload"
    if f["rule"] == "github-app":
        return f"{f['severity']} {f['input'].split(':')[0]}"
    if f["rule"] == "cache-poisoning":
        return f"{f['severity']} {f.get('trigger') or f['release']}"
    return f.get("ref_kind") or ("checkout" if f.get("checkout") else f.get("permission") or "trigger")


vorda = json.loads((out / "real-vorda.json").read_text())
zizmor = []
for report in sorted(out.glob("real-zizmor-*.json")):
    text = report.read_text().strip()
    zizmor.extend(json.loads(text) if text else [])
print(f"Files checked by Vorda: {vorda['files_scanned']}; errors: {len(vorda['errors'])}; unchecked: {len(vorda['unchecked'])}")
for family, rules in FAMILIES.items():
    v = {(key(f["path"]), f["line"]) for f in vorda["findings"] if f["rule"] in rules}
    z_spans = []
    for f in zizmor:
        if f["ident"] in rules:
            found = []
            for loc in f["locations"]:
                # zizmor puts secrets-inherit on the job's `uses:` line and marks `secrets:` as related;
                # the two count as one place spanning both lines.
                related = f["ident"] == "secrets-inherit" and loc["symbolic"]["kind"] == "Related"
                if loc["symbolic"]["kind"] == "Primary" or related:
                    span = loc["concrete"]["location"]
                    found.append((key(loc["symbolic"]["key"]["Local"]["verbatim_path"]),
                                  span["start_point"]["row"] + 1, span["end_point"]["row"] + 1))
            if f["ident"] == "secrets-inherit" and found:
                found = [(found[0][0], min(a for _, a, _ in found), max(b for _, _, b in found))]
            z_spans.extend(found)
    z_lines = {(f, l) for f, a, b in z_spans for l in range(a, b + 1)}
    only_v = sorted(p for p in v if p not in z_lines)
    only_z = sorted({(f, a) for f, a, b in z_spans if not any((f, l) in v for l in range(a, b + 1))})
    print(f"\n## {family}\n")
    print(f"Places reported: Vorda {len(v)}, zizmor {len({(f, a) for f, a, _ in z_spans})}; "
          f"only Vorda {len(only_v)}, only zizmor {len(only_z)}")
    kinds = collections.Counter(kind(f) for f in vorda["findings"]
                                if f["rule"] in rules and (key(f["path"]), f["line"]) in set(only_v))
    print("Only-Vorda places by kind:", dict(sorted(kinds.items())))
    for f, l in only_v:
        print(f"- only vorda: {f}:{l}")
    for f, l in only_z:
        print(f"- only zizmor: {f}:{l}")
