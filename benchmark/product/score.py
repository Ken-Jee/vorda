"""Score the raw outputs from run.sh against the answer key.

    python3 -I score.py OUT RESULT.json TABLES.md

Every check-type tool is read through its SARIF log (file, line span, rule id), so one reader
covers Vorda, Semgrep, Gitleaks, Trivy, zizmor and Checkov. Matching rules, per area:
  own code     OWASP Benchmark: a test case is flagged when a finding in its file carries the
               case's CWE; score = true-positive rate minus false-positive rate (the project's
               own scorecard metric). Juice Shop: a marked line is found when a finding's span
               covers it (or starts within 2 lines of it).
  secrets      a WrongSecrets challenge is found when a finding's span covers its line.
  workflows    a zizmor expectation is found when a finding with the same audit name covers its
               line (Vorda uses zizmor's audit names); Checkov has other names, so it gets credit
               for any finding covering the line. Flags on lines zizmor's tests expect nothing
               of that audit are counted as extras.
  iac          a KICS expectation is found when any finding in that case file covers its line
               (strict: starts within one line of it). A file the tool failed on counts as missed,
               and its row is marked incomplete.
  dependencies an OSV advisory is found when the tool reports any of its ids or aliases on the
               same package and version.
"""
import collections
import json
import pathlib
import re
import sys
import urllib.parse

sys.path[:0] = [str(pathlib.Path(__file__).resolve().parent), str(pathlib.Path(__file__).resolve().parent.parent)]
import normalize as nz  # noqa: E402
from label_deps import EXITS as DEP_EXITS, TARGETS as DEP_TARGETS, TOOLS as DEP_TOOLS, load as dep_load, runs as dep_runs, ver  # noqa: E402

CWE = re.compile(r"CWE-(\d+)")
# Semgrep tags weak ciphers CWE-326 where the Benchmark expects 327 (broken crypto); counted as the same.
CWE_ALSO = {327: {326}}
KICS_INJECTION_KEYS = {
    "cicd/github/run_block_injection": "run",
    "cicd/github/script_block_injection": "script",
}


def sarif(path, root, *, min_files=None, allow_file_notifications=False, unplaced=None):
    """[(relpath, start, end, rule, cwes)] for one SARIF log; paths relative to root. A result that
    names no file makes the log unreadable, or with an unplaced list is left out and its rule added there."""
    try:
        doc = json.loads(pathlib.Path(path).read_text())
        if doc["version"] != "2.1.0" or not isinstance(doc["runs"], list) or not doc["runs"]:
            return None
        if min_files is not None:
            count = doc["runs"][0]["properties"]["filesScanned"]
            if type(count) is not int or count < min_files:
                return None
        return read_runs(doc["runs"], root, allow_file_notifications=allow_file_notifications, unplaced=unplaced)
    except (OSError, ValueError, AttributeError, TypeError, KeyError, IndexError):
        return None


def read_runs(runs, root, *, allow_file_notifications=False, unplaced=None):
    out = []
    for run in runs:
        if not isinstance(run["results"], list) or not isinstance(run["tool"]["driver"], dict):
            return None
        for inv in run.get("invocations", []):
            if inv.get("executionSuccessful") is not True:
                notes = inv.get("toolExecutionNotifications")
                if not (allow_file_notifications and isinstance(notes, list) and notes):
                    return None
        rules = {}
        for r in run["tool"]["driver"].get("rules", []) or []:
            props = r.get("properties", {}) or {}
            text = " ".join(map(str, (props.get("tags") or []) + [props.get("cwe", "")]))
            rules[r.get("id")] = {int(c) for c in CWE.findall(text)}
        base = {k: v.get("uri", "") for k, v in (run.get("originalUriBaseIds") or {}).items()}
        for res in run["results"]:
            rule = res["ruleId"]
            # SARIF permits locationless results, but these file/line comparisons
            # cannot score them. Keep the report unavailable instead of losing a hit.
            phys = res["locations"][0]["physicalLocation"]
            art = phys["artifactLocation"]
            uri = art["uri"]
            if not isinstance(uri, str) or not isinstance(rule, str) or not rule:
                return None
            if not uri.strip():
                if unplaced is None:
                    return None
                unplaced.append(rule.split("/")[-1])
                continue
            # Trivy's base is the temp batch folder; its relative uri already matches root.
            if art.get("uriBaseId") in base and not (pathlib.Path(root) / uri).exists():
                uri = base[art["uriBaseId"]].rstrip("/") + "/" + uri
            reg = phys.get("region", {})
            start = reg.get("startLine", 1)
            end = reg.get("endLine", start)
            if type(start) is not int or type(end) is not int or not 1 <= start <= end:
                return None
            out.append((relpath(uri, root), start, end, rule.split("/")[-1], rules.get(rule, set())))
    return out


def reports(out, meta, tool, names, root, *, min_files=None, allow_file_notifications=False, unplaced=None):
    """Every expected invocation must succeed. Missing data is distinct from an empty log."""
    # zizmor in SARIF mode and Gitleaks with --exit-code 0 return zero for findings.
    # scan-code always reports preview coverage. A clean run returns 2,
    # and still has to account for every expected file and report no crash.
    clean_exit, findings_exit = exits(tool, min_files)
    if not names:
        return None
    combined = []
    for name in names:
        run = meta.get(name, {})
        if run.get("tool") != tool or run.get("exit") not in (clean_exit, findings_exit):
            return None
        found = sarif(
            out / name,
            root,
            min_files=min_files,
            allow_file_notifications=allow_file_notifications,
            unplaced=unplaced,
        )
        if found is None or (run["exit"] != clean_exit and not found):
            return None
        combined.extend(found)
    return combined


def exits(tool, min_files=None):
    """(exit code of a clean run, exit code of a run with findings)."""
    return 2 if min_files is not None else 0, {"vorda": 3, "checkov": 1}.get(tool, 0)


def unavailable(meta, tool, names, allowed):
    """The row of a tool whose reports cannot be scored, with the reason."""
    runs = [meta.get(name, {}) for name in names]
    failed = [run["exit"] for run in runs if run.get("tool") == tool and run["exit"] not in allowed]
    absent = sum(run.get("tool") != tool for run in runs)
    why = f"exit {failed[0]}" if failed else "no run recorded" if absent else "report not usable"
    if len(runs) > 1 and (failed or absent):
        why += f" on {len(failed) or absent} of {len(runs)} runs"
    return {"error": True, "why": why}


def relpath(uri, root):
    p = urllib.parse.unquote(uri.removeprefix("file://"))
    root = str(root).rstrip("/")
    for r in (root, root.lstrip("/")):  # Checkov drops the leading slash
        if p.startswith(r + "/"):
            return p[len(r) + 1:]
    p = p.removeprefix("./")
    below = re.sub(r"^(\.\./)+", "", p)
    parts = root.split("/")
    for i in range(len(parts)):  # or writes the path relative to the folder it ran in
        tail = "/".join(parts[i:]) + "/"
        if below.startswith(tail):
            return below[len(tail):]
    return p


def covers(f, line, slack=0):
    return f[1] - slack <= line <= max(f[2], f[1]) + slack


def near(f, line):
    """Strict match: the finding starts within one line of the expected line. Tools that report a
    whole resource or file as the span (Checkov does both) get credit only under covers()."""
    return abs(f[1] - line) <= 1


def by_file(findings):
    d = collections.defaultdict(list)
    for f in findings or []:
        d[f[0]].append(f)
    return d


def kics_injection_end(path, line, key):
    """Last source line of the YAML block scalar whose key KICS labels."""
    if path is None:
        return line
    lines = path.read_text().splitlines()
    if not 1 <= line <= len(lines):
        return line
    header = re.fullmatch(rf" *(?:- +)?(?P<key>{key}): +[|>][+-]? *(?:#.*)?", lines[line - 1])
    if header is None:
        return line
    for i in range(line, len(lines)):
        text = lines[i]
        if text.strip() and len(text) - len(text.lstrip(" ")) <= header.start("key"):
            return i
    return len(lines)


def pct(a, b):
    return round(100 * a / b, 1) if b else None


def benchmark_java_score(cases, findings, *, historical_alias=False):
    found = by_file(findings)
    cats = collections.defaultdict(collections.Counter)
    for case in cases:
        want = {case["cwe"]}
        if historical_alias:
            want.update(CWE_ALSO.get(case["cwe"], ()))
        flagged = any(want & f[4] for f in found.get(case["file"], []))
        key = ("tp" if flagged else "fn") if case["real"] else ("fp" if flagged else "tn")
        cats[case["category"]][key] += 1
    per_cat = {}
    for c, n in sorted(cats.items()):
        tpr, fpr = n["tp"] / (n["tp"] + n["fn"]), n["fp"] / (n["fp"] + n["tn"])
        per_cat[c] = {**n, "tpr": round(100 * tpr, 1), "fpr": round(100 * fpr, 1), "score": round(100 * (tpr - fpr), 1)}
    avg = lambda k: round(sum(v[k] for v in per_cat.values()) / len(per_cat), 1)  # noqa: E731
    return {"categories": per_cat, "tpr": avg("tpr"), "fpr": avg("fpr"), "score": avg("score")}


def juice_shop_score(cases, findings):
    js = by_file(findings)
    hits = [t for t in cases if any(covers(f, t["line"], 2) for f in js.get(t["file"], []))]
    strict = [t for t in cases if any(near(f, t["line"]) for f in js.get(t["file"], []))]
    return {
        "found": len(hits),
        "found_strict": len(strict),
        "findings": sum(map(len, js.values())),
        "found_challenges": sorted({c for t in hits for c in t["challenges"]}),
    }


def own_code(out, truth, src):
    res = {}
    cases = truth["benchmark_java"]
    meta = dep_runs(out)
    findings = reports(out, meta, "semgrep", ["own-benchmark-java-semgrep.sarif"], src / "benchmark-java")
    native = reports(out, meta, "vorda", ["own-benchmark-java-vorda.sarif"], src / "benchmark-java",
                     min_files=len(cases))
    no_semgrep = unavailable(meta, "semgrep", ["own-benchmark-java-semgrep.sarif"], exits("semgrep"))
    res["benchmark_java"] = {
        "semgrep": no_semgrep if findings is None else benchmark_java_score(cases, findings, historical_alias=True),
        "semgrep_exact": no_semgrep if findings is None else benchmark_java_score(cases, findings),
        "vorda": {"offered": False, **unavailable(meta, "vorda", ["own-benchmark-java-vorda.sarif"], exits("vorda", 1))} if native is None
                 else {"offered": True, **benchmark_java_score(cases, native)},
    }
    js_cases = truth["juice_shop"]
    js_ts_files = {
        t["file"] for t in js_cases
        if t["file"].endswith((".ts", ".tsx", ".js", ".jsx", ".mts", ".cts", ".mjs", ".cjs"))
    }
    found = reports(out, meta, "semgrep", ["own-juice-shop-semgrep.sarif"], src / "juice-shop")
    js_native = reports(
        out,
        meta,
        "vorda",
        ["own-juice-shop-vorda.sarif"],
        src / "juice-shop",
        min_files=max(1, len(js_ts_files)),
        allow_file_notifications=True,
    )
    res["juice_shop"] = {
        "total": len(js_cases),
        "semgrep": unavailable(meta, "semgrep", ["own-juice-shop-semgrep.sarif"], exits("semgrep")) if found is None
                   else juice_shop_score(js_cases, found),
        "vorda": {"offered": False, **unavailable(meta, "vorda", ["own-juice-shop-vorda.sarif"], exits("vorda", 1))} if js_native is None
                 else {"offered": True, **juice_shop_score(js_cases, js_native)},
    }
    return res


def secrets(out, truth, cases):
    root = cases / "secrets" / "wrongsecrets"
    res = {"total": collections.Counter(t["tier"] for t in truth["wrongsecrets"])}
    meta = dep_runs(out)
    for tool in ("vorda", "gitleaks", "trivy"):
        found = reports(out, meta, tool, [f"sec-{tool}.sarif"], root)
        if found is None:
            res[tool] = unavailable(meta, tool, [f"sec-{tool}.sarif"], exits(tool))
            continue
        f = by_file(found)
        hit = [t for t in truth["wrongsecrets"] if any(covers(x, t["line"]) for x in f.get(t["file"], []))]
        strict = [t for t in truth["wrongsecrets"] if any(near(x, t["line"]) for x in f.get(t["file"], []))]
        res[tool] = {"found": collections.Counter(t["tier"] for t in hit), "challenges": sorted(t["challenge"] for t in hit),
                     "found_strict": len(strict), "found_lenient": len(hit) + sum(t not in hit for t in strict),
                     "findings": len(found), "files_flagged": len(f)}
    return res


def workflows(out, truth, cases):
    mapping = json.loads((cases / "map.json").read_text())
    back = {k.removeprefix("workflows/"): v.removeprefix("zizmor/") for k, v in mapping.items() if k.startswith("workflows/")}
    root = cases / "workflows"
    meta = dep_runs(out)
    inputs = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file() and p.suffix in (".yaml", ".yml")}
    sources = {t["file"] for t in truth["zizmor"]}
    sources.update("kics/" + t["case"] for t in truth["kics"] if t["platform"] == "cicd")
    complete = inputs and inputs == set(back) and sources.issubset(back.values())
    logs = {tool: reports(out, meta, tool, [f"wf-{tool}.sarif"], root) if complete else None
            for tool in ("vorda", "checkov")}
    expected_logs = {f"wf-zizmor/{path}.sarif" for path in back}
    actual = {p.relative_to(out).as_posix() for p in (out / "wf-zizmor").rglob("*.sarif")}
    recorded = {name for name in meta if name.startswith("wf-zizmor/")}
    logs["zizmor"] = (reports(out, meta, "zizmor", expected_logs, root)
                      if complete and expected_logs == actual == recorded else None)
    for k, v in logs.items():
        if v is not None:
            logs[k] = by_file([(back.get(f[0], f[0]),) + f[1:] for f in v])
    vorda_rules = {f[3] for fs in (logs["vorda"] or {}).values() for f in fs}
    expected = [t for t in truth["zizmor"] if t["audit"]]
    in_scope = [t for t in expected if t["audit"] in vorda_rules or t["audit"] in VORDA_WORKFLOW_RULES]
    ignored = {(i["file"], i["line"], a) for i in truth["zizmor_ignored"] for a in i["audits"]}
    paths = {name: root / path for path, name in back.items()}
    kics = []
    for t in truth["kics"]:
        if t["platform"] != "cicd":
            continue
        name = f"kics/{t['case']}"
        line = t["line"]
        key = KICS_INJECTION_KEYS.get(t["query"])
        end = kics_injection_end(paths.get(name), line, key) if key else line
        kics.append((name, line, end, key))
    res = {"zizmor_expectations": len(expected), "in_vorda_scope": len(in_scope),
           "online_only": sum(1 for t in expected if t["online"])}
    for tool, f in logs.items():
        if f is None:
            names = sorted(expected_logs) if tool == "zizmor" else [f"wf-{tool}.sarif"]
            res[tool] = {**unavailable(meta, tool, names, exits(tool)), "kics_total": len(kics)}
            continue
        same = lambda t: any(x[3] == t["audit"] and covers(x, t["line"]) for x in f.get(t["file"], []))  # noqa: E731
        anyr = lambda t: any(covers(x, t["line"]) for x in f.get(t["file"], []))  # noqa: E731
        hit = same if tool != "checkov" else anyr
        exp = {(t["file"], t["audit"], t["line"]) for t in expected}
        extras = [x for file, xs in f.items() if file.startswith("crates/zizmor/") for x in xs
                  if x[3] in VORDA_WORKFLOW_RULES and (file, x[1], x[3]) not in ignored
                  and not any((file, x[3], ln) in exp for ln in range(x[1], max(x[2], x[1]) + 1))]
        kics_found = kics_strict = 0
        for name, line, end, key in kics:
            if key and tool != "checkov":
                hits = [x for x in f.get(name, []) if x[3] == "template-injection" and line <= x[1] <= end]
            else:
                hits = [x for x in f.get(name, []) if covers(x, line) or near(x, line)]
            kics_found += bool(hits)
            kics_strict += any(near(x, line) for x in hits)
        res[tool] = {"found_all": sum(map(hit, expected)), "found_in_scope": sum(map(hit, in_scope)),
                     "by_audit": dict(collections.Counter(t["audit"] for t in expected if hit(t))),
                     "extras_vs_zizmor_tests": len(extras) if tool != "checkov" else None,
                     "kics_found": kics_found, "kics_found_strict": kics_strict,
                     "kics_total": len(kics)}
    return res


VORDA_WORKFLOW_RULES = {"adhoc-packages", "obfuscation", "use-trusted-publishing", "artipacked", "bot-conditions", "cache-poisoning", "dangerous-triggers", "excessive-permissions", "github-app",
                        "github-env", "unredacted-secrets", "archived-uses", "typosquat-uses", "unpinned-tools", "insecure-commands", "template-injection", "unpinned-images", "unpinned-uses", "unsound-condition",
                        "unsound-contains", "unsound-ternary"}


def case_logs(meta, folders, tool):
    """{case folder: the log that should hold its findings}. Trivy runs in batches of 100, and a
    failed batch is retried one folder at a time."""
    if tool != "trivy":
        return dict.fromkeys(folders, f"iac-{tool}.sarif")
    logs = {}
    for i in range(0, len(folders), 100):
        batch = f"iac-trivy/batch-{i}.sarif"
        run = meta.get(batch, {})
        retry = run.get("tool") == "trivy" and run.get("exit", 0) != 0
        for folder in folders[i:i + 100]:
            logs[folder] = "iac-trivy/" + folder.replace("/", "__") + ".sarif" if retry else batch
    return logs


def failed_folders(path, folders):
    """Case folders the error notifications of a failed run name; None when one names no case folder
    or is malformed."""
    failed = set()
    try:
        for run in json.loads(path.read_text())["runs"]:
            for inv in run.get("invocations", []):
                if inv["executionSuccessful"] is True:
                    continue
                for note in inv["toolExecutionNotifications"]:
                    hit = {f for f in folders if f"/{f}/" in note["message"]["text"]}
                    if not hit:
                        return None
                    failed |= hit
    except (AttributeError, KeyError, TypeError):
        return None
    return failed


def readable(out, meta, tool, logs, root, files):
    """(findings, unread case folders, rules of the results that match no case file). Unlike reports(), a
    failure costs only the folders it touched, and a result with no file, or in a file that is no
    case (Trivy reports the modules it downloads), only itself. None when a failure cannot be tied to a folder."""
    found, unread, unplaced = [], set(), []
    for name in sorted(set(logs.values())):
        folders = {f for f, log in logs.items() if log == name}
        got = reports(out, meta, tool, [name], root, allow_file_notifications=True, unplaced=unplaced)
        if got is None:
            unread |= folders
            continue
        failed = failed_folders(out / name, folders)
        if failed is None:
            return None
        unread |= failed
        found += got
    unplaced += [f[3] for f in found if f[0] not in files]
    return [f for f in found if f[0] in files and f[0].rsplit("/", 1)[0] not in unread], unread, unplaced


def iac(out, truth, cases):
    mapping = json.loads((cases / "map.json").read_text())
    back = {k.removeprefix("iac/"): v.removeprefix("kics/") for k, v in mapping.items() if k.startswith("iac/")}
    res = {}
    groups = collections.defaultdict(list)
    for t in truth["kics"]:
        if t["platform"] != "cicd":
            groups[t["platform"]].append(t)
    meta = dep_runs(out)
    folders = sorted({path.rsplit("/", 1)[0] for path in back})
    complete = (folders and all((cases / "iac" / path).is_file() for path in back)
                and {t["case"] for group in groups.values() for t in group}.issubset(back.values()))
    for tool in ("vorda", "trivy", "checkov"):
        logs = case_logs(meta, folders, tool)
        res[tool] = {}
        for platform, items in sorted(groups.items()):
            own = {f: log for f, log in logs.items() if f.split("/", 1)[0] == platform}
            # Only Trivy has logs of its own for a platform; the other tools' one log covers them all.
            read = readable(out, meta, tool, own if tool == "trivy" else logs, cases / "iac", set(back)) if complete else None
            # A platform is unavailable only when none of its files was read.
            if read is None or read[1] >= set(own):
                res[tool][platform] = unavailable(meta, tool, sorted(set(own.values())), exits(tool))
                continue
            found, unread, unplaced = read
            lost = {source for path, source in back.items() if path.rsplit("/", 1)[0] in unread}
            f = by_file([(back.get(x[0], x[0]),) + x[1:] for x in found])
            hit = [t for t in items if any(covers(x, t["line"]) or near(x, t["line"]) for x in f.get(t["case"], []))]
            strict = [t for t in items if any(near(x, t["line"]) for x in f.get(t["case"], []))]
            queries = {t["query"] for t in items}
            res[tool][platform] = {"total": len(items), "found": len(hit), "found_strict": len(strict),
                                   "queries": len(queries), "files_flagged": sum(1 for t in {t["case"] for t in items} if f.get(t)),
                                   "queries_found": len({t["query"] for t in hit}),
                                   "high_total": sum(t["severity"] in ("HIGH", "CRITICAL") for t in items),
                                   "high_found": sum(t["severity"] in ("HIGH", "CRITICAL") for t in hit),
                                   "unread": len(unread & set(own)),
                                   "unread_expected": sum(t["case"] in lost for t in items),
                                   "unplaced": dict(collections.Counter(sorted(unplaced)))}
    return res


def incomplete(row):
    """What is wrong with an incomplete row, or an empty string."""
    return "; ".join(f"{text}: {n}" for text, n in (("files not read", row.get("unread", 0)),
                     ("results that match no test file", sum(row.get("unplaced", {}).values()))) if n)


LINE = "start line"  # the finding starts within one line of the expected line, see near()


def gaps(r):
    """Areas ordered by how many more expected findings Vorda misses than the best other tool, by
    strict matching. Lenient misses are kept beside them and never rank; an area with one way to
    match has none, and its measure says which. A tool without a usable row is named with the reason.
    Vorda's lead is unknown, so behind is None instead of zero or below, while a tool is missing or an
    incomplete one could overtake the best other tool with the expected findings in its unread files."""
    def tool(row, total, key, lenient=None):
        count = lambda k: total - (sum(row[k].values()) if isinstance(row[k], dict) else row[k])  # noqa: E731
        if key not in row:
            failed = "error" in row or row.get("status") == "unavailable"
            return {"unavailable": row.get("why", "no usable report" if failed else "no strict count")}
        return {"missed": count(key), "missed_lenient": count(lenient) if lenient else None,
                "incomplete": incomplete(row), "unread_expected": row.get("unread_expected", 0)}

    java, js, sec, w = r["own_code"]["benchmark_java"], r["own_code"]["juice_shop"], r["secrets"], r["workflows"]

    def flaws(row):  # Java: every category's real flaws, found or not
        n = collections.Counter()
        for c in row.get("categories", {}).values():
            n.update({k: c.get(k, 0) for k in ("tp", "fn")})
        return tool({**row, "tp": n["tp"]} if "categories" in row else row, n["tp"] + n["fn"], "tp")

    areas = [
        ("Java code (OWASP Benchmark)", "exact CWE in the file",
         {n: flaws(java.get(k, {})) for n, k in (("Vorda", "vorda"), ("Semgrep CE", "semgrep_exact"))}),
        ("TypeScript code (Juice Shop)", LINE,
         {n: tool(js[k], js["total"], "found_strict", "found") for n, k in (("Vorda", "vorda"), ("Semgrep CE", "semgrep"))}),
        ("Secrets (WrongSecrets)", LINE,
         {n: tool(sec[n.lower()], sum(sec["total"].values()), "found_strict", "found_lenient")
          for n in ("Vorda", "Gitleaks", "Trivy")}),
        ("CI workflows (zizmor tests)", "same audit covers the line; Checkov has other audit names and is not compared",
         {n: tool(w[n.lower()], w["zizmor_expectations"], "found_all") for n in ("Vorda", "zizmor")}),
        ("CI workflows (KICS)", LINE,
         {n: tool(w[n.lower()], w[n.lower()].get("kics_total", 0), "kics_found_strict", "kics_found")
          for n in ("Vorda", "zizmor", "Checkov")})]
    for platform, area in (("dockerfile", "Dockerfile"), ("k8s", "Kubernetes"), ("terraform", "Terraform")):
        rows = {n: r["iac"][n.lower()].get(platform, {}) for n in ("Vorda", "Trivy", "Checkov")}
        areas.append((area, LINE, {n: tool(t, t.get("total", 0), "found_strict", "found") for n, t in rows.items()}))
    for target in DEP_TARGETS:
        t = r["deps"][target]
        for mode, k in (("offline", "vorda"), ("online", "vorda-online")) if t["labelled"] else ():
            areas.append((f"Dependencies ({target}, {mode})", "advisory id on the package version",
                          {n: tool(t[k], t["labelled"], "found")
                           for n, k in (("Vorda", k), ("osv-scanner", "osv-scanner"), ("Trivy", "trivy"))}))
    ranked, unscored = [], []
    for area, measure, rows in areas:
        missing = {n: t["unavailable"] for n, t in rows.items() if "unavailable" in t}
        others = {n: t for n, t in rows.items() if n != "Vorda" and n not in missing}
        if "Vorda" in missing or not others:
            unscored.append({"area": area, "missing": missing})
            continue
        ours = rows["Vorda"]

        def against(key):
            best = min(others, key=lambda n: others[n][key])
            behind = ours[key] - others[best][key]
            overtaken = any(t[key] - t["unread_expected"] < others[best][key] for n, t in others.items() if n != best)
            return best, None if (missing or overtaken) and behind <= 0 else behind
        best, behind = against("missed")
        lenient, lenient_behind = against("missed_lenient") if ours["missed_lenient"] is not None else (None, None)
        ranked.append({"area": area, "measure": measure, "behind": behind, "vorda": ours, "best_other": best,
                       "other": others[best], "lenient_behind": lenient_behind, "lenient_best_other": lenient,
                       "missing": missing, "incomplete": {n: t["incomplete"] for n, t in others.items() if t["incomplete"]}})
    ranked.sort(key=lambda g: (g["behind"] is None, -(g["behind"] or 0), -g["vorda"]["missed"], g["area"]))
    return {"ranked": ranked, "unscored": unscored}


def deps(out):
    labels = json.loads((out / "deps-labels.json").read_text())
    meta = dep_runs(out)
    res = {"fetched_at": labels["fetched_at"]}
    for target in DEP_TARGETS:
        pk = labels["targets"].get(target, [])
        truth = {}
        for p in pk:
            for a in p["advisories"]:
                truth[(nz.eco_base(p["ecosystem"]), nz.key(p["ecosystem"], p["name"]), ver(p["version"], p["ecosystem"]), a["id"])] = set(a["aliases"])
        row = {"labelled": len(truth), "packages": len(pk)}
        for tool in DEP_TOOLS:
            n = dep_load(out, meta, target, tool)
            if not n["ok"]:
                bad = unavailable(meta, tool, [f"dep-{target}-{tool}.json"], DEP_EXITS[tool])
                row[tool] = {"status": "unavailable", "why": bad["why"]}
                continue
            got = collections.defaultdict(set)
            for f in n["findings"]:
                got[(nz.eco_base(f["eco"] or ""), nz.key(f["eco"] or "", f["name"] or ""), ver(f["version"], f["eco"] or ""))] |= set(f["ids"])
            hits = sum(1 for (e, k, v, _), al in truth.items() if got.get((e, k, v), set()) & al)
            ecos = collections.Counter(nz.eco_base(p[0] or "") for p in n["packages"])
            row[tool] = {"found": hits, "status": n["status"], "packages_seen": len(n["packages"]),
                         "ecosystems": dict(ecos), "seconds": meta.get(f"dep-{target}-{tool}.json", {}).get("seconds")}
        res[target] = row
    return res


def gap_table(g):
    L = ["", "### Where Vorda stands against the best other tool", "",
          "Ordered by strict misses: Vorda's minus the best other tool's, so a negative number is a lead. Where findings are matched "
          "by start line, strict means the finding starts within one line of the expected line, and lenient misses stand in brackets "
          "and do not rank. The other areas have the one measure named in the row. A tool that is unavailable is named with the "
          "reason; Vorda's lead is then not known, and a gap is at least the number shown. An asterisk marks an incomplete tool, and "
          "every incomplete other tool is named with what is missing. If one that is not shown as the best could overtake it by finding "
          "everything in its unread files, Vorda's lead is not known either. If the best other tool is itself incomplete, a lead may be "
          "smaller than shown; with any incomplete other tool, a gap may be larger. Wrong findings are not counted here. The Secrets table above counts only findings that cover the line, so its counts differ.", "",
          "| # | area | matched by | behind by | Vorda missed | best other | its missed | best other, lenient |",
          "|---|---|---|---|---|---|---|---|"]
    named = lambda x: "; ".join([f"{n} unavailable: {why}" for n, why in x["missing"].items()]  # noqa: E731
                                + [f"{n} incomplete, {why}" for n, why in x.get("incomplete", {}).items()])
    missed = lambda t: (f"{t['missed']}{'*' if t['incomplete'] else ''}"  # noqa: E731
                        + (f" ({t['missed_lenient']})" if t["missed_lenient"] is not None else ""))
    gap = lambda x, n: "not known" if n is None else f"at least {n}" if x["missing"] else str(n)  # noqa: E731
    for i, x in enumerate(g["ranked"], 1):
        lenient = x["lenient_best_other"]
        behind = gap(x, x["behind"]) + (f" ({gap(x, x['lenient_behind'])})" if lenient else "")
        best = x["best_other"] + (f" ({named(x)})" if named(x) else "")
        L.append(f"| {i} | {x['area']} | {x['measure']} | {behind} | {missed(x['vorda'])} | {best} | "
                 f"{missed(x['other'])} | {lenient or '-'} |")
    if g["unscored"]:
        L += ["", "Not ranked, because Vorda or every other tool was unavailable: "
              + ", ".join(f"{x['area']} ({named(x)})" for x in g["unscored"]) + "."]
    return L


def tables(r):
    sources = json.loads((pathlib.Path(__file__).resolve().parent / "sources.json").read_text())["sources"]
    L = ["### Inputs", "", "Tools: " + "; ".join(v for v in r["versions"] if v.strip()), "",
         "| source | commit | answer key |", "|---|---|---|"]
    L += [f"| {s['repo']} | {s['commit'][:12]} | {s['truth']} |" for s in sources.values()]
    L.append("")
    oc = r["own_code"]
    java = oc["benchmark_java"]
    native = java["vorda"]
    s = java.get("semgrep_exact", java["semgrep"])
    match = "exact CWE" if "semgrep_exact" in java else "historical CWE alias"
    vorda_java = f"{native['score']} (TPR {native['tpr']}, FPR {native['fpr']})" if native["offered"] else "unavailable"
    semgrep_java = "unavailable" if s.get("error") else f"{s['score']} (TPR {s['tpr']}, FPR {s['fpr']})"
    js_v = oc["juice_shop"]["vorda"]
    js_s = oc["juice_shop"]["semgrep"]
    vorda_js = f"{js_v['found']} (strict {js_v['found_strict']})" if js_v.get("offered") else "unavailable"
    semgrep_js = (
        "unavailable" if js_s.get("error")
        else f"{js_s['found']} (strict {js_s['found_strict']})" if "found_strict" in js_s
        else str(js_s["found"])
    )
    L += ["### Own code", "", "| set | Vorda | Semgrep CE |", "|---|---|---|",
          f"| OWASP Benchmark Java (score = TPR - FPR, {match}, avg of 11 categories) | {vorda_java} | {semgrep_java} |",
          f"| Juice Shop coding-challenge lines ({oc['juice_shop']['total']}) | {vorda_js} | {semgrep_js} |", ""]
    sec = r["secrets"]
    tot = sec["total"]
    L += ["### Secrets (WrongSecrets challenges)", "", "| tool | plain found | encoded found | findings | files flagged |", "|---|---|---|---|---|"]
    for tool in ("vorda", "gitleaks", "trivy"):
        t = sec[tool]
        if t.get("error"):
            L.append(f"| {tool} | unavailable | | | |")
            continue
        L.append(f"| {tool} | {t['found'].get('plain', 0)}/{tot['plain']} | {t['found'].get('encoded', 0)}/{tot['encoded']} | {t['findings']} | {t['files_flagged']} |")
    w = r["workflows"]
    L += ["", "### CI workflows", "", f"zizmor's own test expectations: {w['zizmor_expectations']} ({w['in_vorda_scope']} in audits Vorda implements; {w['online_only']} from tests zizmor runs online, so offline zizmor misses them too); KICS GitHub Actions cases: {w['vorda']['kics_total']}. Extras leave out lines with a zizmor ignore comment.", "",
          "| tool | all expectations | in Vorda's audits | extras vs zizmor tests | KICS cases |", "|---|---|---|---|---|"]
    for tool in ("vorda", "zizmor", "checkov"):
        t = w[tool]
        if t.get("error"):
            L.append(f"| {tool} | unavailable | | | |")
            continue
        L.append(f"| {tool} | {t['found_all']}/{w['zizmor_expectations']} | {t['found_in_scope']}/{w['in_vorda_scope']} | {t['extras_vs_zizmor_tests'] if t['extras_vs_zizmor_tests'] is not None else 'n/a'} | {t['kics_found']}/{t['kics_total']} |")
    L += ["", "### Dockerfile, Kubernetes, Terraform (KICS test suite, medium and above)", "",
          "found = a finding covers the expected line or starts within one line of it; strict = starts within one line. "
          "Checkov reports a Kubernetes finding on the first line of the whole object, so its strict count there says little; compare found. "
          "In a row marked incomplete, a file the tool failed on counts as missed. A result that names no file, or a file outside "
          "the test set such as a module Trivy downloaded, cannot be matched and is only counted beside the tool.",
          f"{len(r['kics_skipped'])} KICS expectations are not scored: their file is not named and the test folder has several positive files.", "",
          "| platform | tool | found | strict | high found | queries with a hit |", "|---|---|---|---|---|---|"]
    for platform in ("dockerfile", "k8s", "terraform"):
        for tool in ("vorda", "trivy", "checkov"):
            t = r["iac"][tool].get(platform)
            if not t or t.get("error"):
                L.append(f"| {platform} | {tool} | unavailable | | | |")
                continue
            why = incomplete(t)
            name = f"{tool} (incomplete, {why})" if why else tool
            L.append(f"| {platform} | {name} | {t['found']}/{t['total']} ({pct(t['found'], t['total'])}%) | {t['found_strict']} ({pct(t['found_strict'], t['total'])}%) | {t['high_found']}/{t['high_total']} | {t['queries_found']}/{t['queries']} |")
    d = r["deps"]
    L += ["", f"### Dependencies (OSV.dev labels fetched {d['fetched_at']})", "",
          "| target | labelled | Vorda (offline db) | Vorda online | osv-scanner | Trivy |", "|---|---|---|---|---|---|"]
    for target in DEP_TARGETS:
        t = d[target]
        cell = lambda k: f"{t[k]['found']} ({t[k]['status']})" if "found" in t[k] else "unavailable"  # noqa: E731
        L.append(f"| {target} | {t['labelled']} | {cell('vorda')} | {cell('vorda-online')} | {cell('osv-scanner')} | {cell('trivy')} |")
    L += gap_table(r["gaps"])
    return "\n".join(L) + "\n"


def main():
    # Absolute paths: tools write absolute uris, and relpath() can only strip a root spelled the same way.
    out, dest, md = (pathlib.Path(a).resolve() for a in sys.argv[1:4])
    truth = json.loads((out / "truth.json").read_text())
    cases = out / "cases"
    src = pathlib.Path(json.loads((out / "src.json").read_text())["src"]).resolve()
    r = {"schema": "vorda-product-score/v1", "versions": (out / "versions.txt").read_text().splitlines(),
         "own_code": own_code(out, truth, src), "secrets": secrets(out, truth, cases),
         "workflows": workflows(out, truth, cases), "iac": iac(out, truth, cases), "deps": deps(out),
         "kics_skipped": truth["kics_skipped"]}
    r["gaps"] = gaps(r)
    dest.write_text(json.dumps(r, indent=1, default=dict) + "\n")
    md.write_text(tables(r))
    print(md.read_text())


if __name__ == "__main__":
    main()
