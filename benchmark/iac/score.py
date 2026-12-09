#!/usr/bin/env python3
"""Score Dockerfile- or manifest-check reports: score.py BENCH_DIR OUT_DIR [REAL_DIR]

BENCH_DIR holds labels.json, families.json and taxonomy.json. OUT_DIR holds runs.txt (tool, set,
exit, milliseconds), the live cases and each tool's report (TOOL-SET.json, from run.sh). Every
tool rule id is mapped to a taxonomy family by families.json; ids with no family are listed, not
scored. A finding matches a label by the family's granularity: `line` (the label's line inside the
finding's line span), `stage` (the finding's span meets the stage starting at the label's FROM line)
`object` (the finding's span meets the YAML document, between `---` lines, holding the label's
line), `block` (the finding's span meets the Terraform block whose header is the label's line, or a
block named by its `alt_lines` or, in another file of the case, by its `alt` entries) or `file`
(any finding in the file); a `line` label covers its whole instruction
(continuation lines and heredoc body). taxonomy.json's `format` names the cases folder
(default dockerfile) and its `set` the report names (default cases, and real). A finding with no line covers its whole file. `expect: true` labels are
hits or misses, `false` labels are false alarms when matched, `unknown` labels are counted on their
own; findings of a scored family that match no label (outside the discovery group) are false
alarms too. The `discovery` family counts a file as read when the tool reports anything in it. With REAL_DIR,
prints per-family counts for the unlabelled real files instead. Prints Markdown on stdout.
"""
import collections, json, pathlib, re, sys

TOOLS = ("vorda", "trivy-config", "trivy-fs", "checkov")
FROM = re.compile(r"\s*from\s", re.I)
HEREDOC = re.compile(r"<<-?['\"]?(\w+)")
TF_HEADER = re.compile(r"(resource|data|provider|module|variable|locals|output|terraform|moved|import|check)\b")


def rel(path, base):
    p = pathlib.PurePosixPath(str(path).replace("\\", "/").lstrip("/"))
    parts = p.parts
    base_parts = pathlib.PurePosixPath(str(base).lstrip("/")).parts
    # Tools print paths absolute, relative to the scan root or to the working folder: strip the
    # longest tail of the scan root found in the path.
    for k in range(len(base_parts), 0, -1):
        for i in range(len(parts) - k + 1):
            if parts[i:i + k] == base_parts[-k:]:
                return "/".join(parts[i + k:])
    return "/".join(parts)


def load(path):
    text = path.read_text().strip() if path.exists() else ""
    return json.loads(text) if text else None


def findings(tool, out, set_name, base):
    """(rule id, file relative to base, start, end) for each failed check in one report."""
    data = load(out / f"{tool}-{set_name}.json")
    rows = []
    if data is None:
        return rows
    if tool == "vorda":
        for f in data.get("findings", []):
            rows.append((f["rule"], rel(f["path"], base), f.get("line") or 0, f.get("end_line") or f.get("line") or 0))
    elif tool.startswith("trivy"):
        for result in data.get("Results") or []:
            target = rel(result["Target"], base)
            for m in result.get("Misconfigurations") or []:
                if m.get("Status") == "FAIL":
                    cause = m.get("CauseMetadata") or {}
                    rows.append((m["ID"], target, cause.get("StartLine") or 0, cause.get("EndLine") or 0))
            for s in result.get("Secrets") or []:
                rows.append(("secret:" + s["RuleID"], target, s.get("StartLine") or 0, s.get("EndLine") or 0))
    else:
        for report in data if isinstance(data, list) else [data]:
            for f in (report.get("results") or {}).get("failed_checks", []):
                start, end = (f.get("file_line_range") or [0, 0])[:2]
                rows.append((f["check_id"], rel(f.get("repo_file_path") or f["file_path"], base), start, end))
    return rows


def suppressions(real_dir):
    """Inline ignore comments for Trivy (`trivy:ignore`, and `tfsec:ignore` in Terraform) and Checkov (`checkov:skip`) in the real files."""
    text = "\n".join(p.read_text(errors="replace") for p in real_dir.rglob("*") if p.is_file())
    return text.count("trivy:ignore") + text.count("tfsec:ignore"), text.count("checkov:skip")


def family_of(families, tool, rule):
    table = families["vorda" if tool == "vorda" else tool.split("-")[0]]
    if rule in table:
        return table[rule]
    for prefix, family in table.items():
        if prefix.endswith("*") and rule.startswith(prefix[:-1]):
            return family
    return None


def stage_end(cases, label):
    lines = (cases / label["group"] / label["file"]).read_text().splitlines()
    for n in range(label["line"], len(lines)):
        if FROM.match(lines[n]):
            return n
    return len(lines)


def instruction_end(cases, label):
    """Last line of the instruction starting at the label's line: follows `\\` or backtick
    continuations and a heredoc to its closing word."""
    lines = (cases / label["group"] / label["file"]).read_text().splitlines()
    n = label["line"] - 1
    heredoc = HEREDOC.search(lines[n]) if n < len(lines) else None
    if heredoc:
        while n + 1 < len(lines) and lines[n + 1].strip() != heredoc.group(1):
            n += 1
        return n + 2
    while n + 1 < len(lines) and lines[n].rstrip().endswith(("\\", "`")):
        n += 1
    return n + 1


def document(cases, label):
    """First and last line of the YAML document holding the label's line."""
    lines = (cases / label["group"] / label["file"]).read_text().splitlines()
    n = label["line"] - 1
    start = n
    while start > 0 and not lines[start - 1].startswith("---"):
        start -= 1
    end = n
    while end + 1 < len(lines) and not lines[end + 1].startswith("---"):
        end += 1
    # An indented kind: line is an item of a kind: List; the item is the object.
    line = lines[n]
    body = line.lstrip(" -")
    indent = len(line) - len(body)
    if indent > 0:
        item = n
        while item > start and not lines[item].lstrip(" ").startswith("- "):
            item -= 1
        last = n
        while last < end and (not lines[last + 1].strip()
                              or len(lines[last + 1]) - len(lines[last + 1].lstrip(" ")) >= indent):
            last += 1
        return item + 1, last + 1
    return start + 1, end + 1


def block_end(lines, n):
    """Last line (1-based) of the block opening on line n (0-based): in JSON by matching braces outside
    strings; in HCL the first `}` at column 0 outside a heredoc, or the line before the next top-level
    header, so a heredoc body ending in a column-0 `}` does not end the block."""
    if lines[n].lstrip().startswith('"'):
        depth, quoted, escaped = 0, False, False
        for i in range(n, len(lines)):
            for c in lines[i]:
                if quoted:
                    quoted, escaped = (quoted, False) if escaped else (c != '"', c == "\\")
                elif c == '"':
                    quoted = True
                elif c in "{[":
                    depth += 1
                elif c in "}]":
                    depth -= 1
                    if depth == 0:
                        return i + 1
        return len(lines)
    if lines[n].rstrip().endswith("}"):
        return n + 1
    heredoc = None
    for i in range(n + 1, len(lines)):
        line = lines[i]
        if heredoc:
            heredoc = None if line.strip() == heredoc else heredoc
            continue
        if line.startswith("}"):
            return i + 1
        if TF_HEADER.match(line):
            return i
        opened = HEREDOC.search(line)
        heredoc = opened.group(1) if opened else None
    return len(lines)


def blocks(cases, label):
    """(file, first line, last line) of the label's block and of each alt block."""
    places = [(label["file"], label["line"])] + [(label["file"], n) for n in label.get("alt_lines", [])]
    places += [(a["file"], a["line"]) for a in label.get("alt", [])]
    spans = []
    for file, n in places:
        lines = (cases / label["group"] / file).read_text().splitlines()
        spans.append((f"{label['group']}/{file}", n, block_end(lines, n - 1) if n else len(lines)))
    return spans


def matches(label, row, granularity, cases):
    _, file, start, end = row
    if granularity == "block":
        return any(file == f and (not start or (start <= last and (end or start) >= first))
                   for f, first, last in blocks(cases, label))
    if file != f"{label['group']}/{label['file']}":
        return False
    if granularity == "file" or not start:
        return True
    end = end or start
    if granularity == "object":
        first, last = document(cases, label)
        return start <= last and end >= first
    if granularity == "stage":
        return start <= stage_end(cases, label) and end >= label["line"]
    return start <= instruction_end(cases, label) and end >= label["line"]


def score(labels, rows, granularity, cases):
    s = collections.Counter()
    notes = []
    used = set()
    for label in labels:
        hit = [i for i, row in enumerate(rows) if matches(label, row, granularity, cases)]
        used.update(hit)
        expect = label["expect"]
        if expect is True:
            s[("hit" if hit else "miss", label["tier"])] += 1
            if not hit:
                notes.append(f"miss: {label['group']}/{label['file']}:{label['line']} ({label['note']})")
        elif expect is False:
            if hit:
                s[("false alarm", label["tier"])] += 1
                notes.append(f"false alarm: {label['group']}/{label['file']}:{label['line']} ({label['note']})")
        else:
            s[("unknown reported" if hit else "unknown not reported", "")] += 1
    extra = [row for i, row in enumerate(rows) if i not in used]
    for rule, file, start, _ in extra:
        notes.append(f"unlabelled finding: {file}:{start} ({rule})")
    s[("unlabelled", "")] = len(extra)
    return s, notes


def total(s, key):
    return sum(v for (k, _), v in s.items() if k == key)


def labelled(bench, out):
    # A file counts as read when a tool reports anything in it, so discovery is scored on the
    # discovery group alone (a clean file elsewhere would read as unread).
    labels = [l for l in json.loads((bench / "labels.json").read_text())["labels"]
              if l["family"] != "discovery" or l["group"] == "discovery"]
    families = json.loads((bench / "families.json").read_text())
    meta = json.loads((bench / "taxonomy.json").read_text())
    taxonomy = meta["families"]
    cases = out / "cases" / meta.get("format", "dockerfile")
    set_name = meta.get("set", "cases")
    rows = {tool: findings(tool, out, set_name, cases) for tool in TOOLS}
    tokens = list(json.loads((out / "tokens.json").read_text()).values())
    tiers = {tool: collections.Counter() for tool in TOOLS}
    for family, spec in taxonomy.items():
        fam_labels = [l for l in labels if l["family"] == family]
        if not fam_labels:
            continue
        # Findings in the discovery group count for a family only when it labels that group.
        in_discovery = any(l["group"] == "discovery" for l in fam_labels)
        if family == "discovery":
            tool_rows = {t: [r for r in rows[t] if r[1].startswith("discovery/")] for t in TOOLS}
        else:
            tool_rows = {t: [r for r in rows[t] if family_of(families, t, r[0]) == family
                             and (in_discovery or not r[1].startswith("discovery/"))]
                         for t in TOOLS}
        expected = sum(1 for l in fam_labels if l["expect"] is True)
        print(f"## {family} ({spec['granularity']}; {expected} to report, "
              f"{sum(1 for l in fam_labels if l['expect'] is False)} not to report, "
              f"{sum(1 for l in fam_labels if l['expect'] == 'unknown')} unknown)\n")
        print("| Tool | Hits | Misses | False alarms | Unknown reported |")
        print("|---|---|---|---|---|")
        details = []
        for tool in TOOLS:
            s, notes = score(fam_labels, tool_rows[tool], "file" if family == "discovery" else spec["granularity"], cases)
            if family == "discovery":
                s[("unlabelled", "")] = 0
                notes = [n for n in notes if not n.startswith("unlabelled")]
            alarms = total(s, "false alarm") + s[("unlabelled", "")]
            print(f"| {tool} | {total(s, 'hit')} | {total(s, 'miss')} | {alarms} | {s[('unknown reported', '')]} |")
            tiers[tool].update(s)
            details.append((tool, notes))
        for tool, notes in details:
            if notes:
                print(f"\n{tool}:")
                for n in notes:
                    print(f"- {n}")
        print()
    print("## By strength tier (all scored families)\n")
    print("| Tool | must-report hits | debatable hits | hygiene hits | False alarms on labels | Unlabelled findings |")
    print("|---|---|---|---|---|---|")
    want = collections.Counter(l["tier"] for l in labels if l["expect"] is True)
    for tool in TOOLS:
        s = tiers[tool]
        cells = [f"{s[('hit', t)]} of {want[t]}" for t in ("must-report", "debatable", "hygiene")]
        print(f"| {tool} | {' | '.join(cells)} | {total(s, 'false alarm')} | {s[('unlabelled', '')]} |")
    print("\n## Rules with no taxonomy family (not scored)\n")
    for tool in TOOLS:
        other = collections.Counter(r[0] for r in rows[tool] if family_of(families, tool, r[0]) is None)
        print(f"- {tool}: " + (", ".join(f"{k} {v}" for k, v in sorted(other.items())) or "none"))
    print("\n## Runs and leaks\n")
    runs(out, set_name)
    for tool in TOOLS:
        report = out / f"{tool}-{set_name}.json"
        text = report.read_text() if report.exists() else ""
        print(f"- {tool}: planted credential values printed {sum(text.count(t) for t in tokens)} times")


def runs(out, set_name):
    for line in (out / "runs.txt").read_text().splitlines():
        tool, s, code, _ = line.split()
        if s == set_name:
            print(f"- {tool}: exit {code}")


def real(bench, out, real_dir):
    families = json.loads((bench / "families.json").read_text())
    set_name = json.loads((bench / "taxonomy.json").read_text()).get("set", "cases").replace("cases", "") + "real"
    rows = {tool: findings(tool, out, set_name, real_dir) for tool in TOOLS}
    files = {tool: {r[1] for r in rows[tool]} for tool in TOOLS}
    print("## Real files (unlabelled)\n")
    print(f"Files with any finding: " + ", ".join(f"{t} {len(files[t])}" for t in TOOLS) + "\n")
    fams = sorted({family_of(families, t, r[0]) or "(no family)" for t in TOOLS for r in rows[t]})
    print("| Family | " + " | ".join(TOOLS) + " |")
    print("|---|" + "---|" * len(TOOLS))
    for fam in fams:
        cells = [sum(1 for r in rows[t] if (family_of(families, t, r[0]) or "(no family)") == fam) for t in TOOLS]
        print(f"| {fam} | " + " | ".join(map(str, cells)) + " |")
    taxonomy = json.loads((bench / "taxonomy.json").read_text())["families"]

    def place(tool, row):
        family = family_of(families, tool, row[0])
        return (family, row[1], row[2] if taxonomy[family]["granularity"] == "line" else 0)

    print("\nPlaces found by one tool and by neither other tool's rules of that family (a place is a file and\n"
          "line for `line` families, a file for `stage`, `object`, `block` and `file` families):\n")
    for t in ("vorda", "trivy-fs", "checkov"):
        mine = {place(t, r) for r in rows[t] if family_of(families, t, r[0])}
        others = {place(o, r) for o in ("vorda", "trivy-fs", "checkov") if o != t
                  for r in rows[o] if family_of(families, o, r[0])}
        only = collections.Counter(f for f, _, _ in mine - others)
        print(f"- only {t}: " + (", ".join(f"{k} {v}" for k, v in sorted(only.items())) or "none"))
    trivy_ignores, checkov_skips = suppressions(real_dir)
    print(f"\nInline ignore comments in the real files: trivy:ignore {trivy_ignores}, checkov:skip {checkov_skips}")
    data = load(out / f"vorda-{set_name}.json") or {}
    print(f"Vorda errors: {len(data.get('errors', []))}, skipped files: {len(data.get('skipped', []))}, "
          f"unchecked values: {len(data.get('unchecked', []))}")
    runs(out, set_name)


if len(sys.argv) > 3:
    real(pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]))
else:
    labelled(pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]))
