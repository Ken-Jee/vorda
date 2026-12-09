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
  iac          a KICS expectation is found when any finding in that case file covers its line.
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
from label_deps import TARGETS as DEP_TARGETS, TOOLS as DEP_TOOLS, load as dep_load, runs as dep_runs, ver  # noqa: E402

CWE = re.compile(r"CWE-(\d+)")
# Semgrep tags weak ciphers CWE-326 where the Benchmark expects 327 (broken crypto); counted as the same.
CWE_ALSO = {327: {326}}
NAMES_BY_DIR = {"dockerfile": "Dockerfile", "k8s": "manifest.yaml", "terraform": "main.tf"}  # materialize.py
KICS_INJECTION_KEYS = {
    "cicd/github/run_block_injection": "run",
    "cicd/github/script_block_injection": "script",
}


def sarif(path, root):
    """[(relpath, start, end, rule, cwes)] for one SARIF log; paths relative to root."""
    try:
        doc = json.loads(pathlib.Path(path).read_text())
    except (OSError, ValueError):
        return None
    out = []
    for run in doc.get("runs", []):
        rules = {}
        for r in run.get("tool", {}).get("driver", {}).get("rules", []) or []:
            props = r.get("properties", {}) or {}
            text = " ".join(map(str, (props.get("tags") or []) + [props.get("cwe", "")]))
            rules[r.get("id")] = {int(c) for c in CWE.findall(text)}
        base = {k: v.get("uri", "") for k, v in (run.get("originalUriBaseIds") or {}).items()}
        for res in run.get("results", []) or []:
            rule = res.get("ruleId") or ""
            for loc in (res.get("locations") or [])[:1]:
                phys = loc.get("physicalLocation", {})
                art = phys.get("artifactLocation", {})
                uri = art.get("uri", "")
                # Trivy's base is the temp batch folder; its relative uri already matches root.
                if art.get("uriBaseId") in base and not (pathlib.Path(root) / uri).exists():
                    uri = base[art["uriBaseId"]].rstrip("/") + "/" + uri
                reg = phys.get("region", {}) or {}
                start = reg.get("startLine") or 1
                end = reg.get("endLine") or start
                out.append((relpath(uri, root), start, end, rule.split("/")[-1], rules.get(rule, set())))
    return out


def relpath(uri, root):
    p = urllib.parse.unquote(uri.removeprefix("file://"))
    root = str(root).rstrip("/")
    for r in (root, root.lstrip("/")):  # Checkov drops the leading slash
        if p.startswith(r + "/"):
            return p[len(r) + 1:]
    p = p.removeprefix("./")
    name = pathlib.Path(root).name
    return p[len(name) + 1:] if p.startswith(name + "/") else p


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


def own_code(out, truth, src):
    res = {}
    cases = truth["benchmark_java"]
    findings = sarif(out / "own-benchmark-java-semgrep.sarif", src / "benchmark-java")
    native = sarif(out / "own-benchmark-java-vorda.sarif", src / "benchmark-java")
    res["benchmark_java"] = {
        "semgrep": benchmark_java_score(cases, findings, historical_alias=True),
        "semgrep_exact": benchmark_java_score(cases, findings),
        "vorda": {"offered": False, "score": 0.0} if native is None
                 else {"offered": True, **benchmark_java_score(cases, native)},
    }
    js = by_file(sarif(out / "own-juice-shop-semgrep.sarif", src / "juice-shop"))
    hits = [t for t in truth["juice_shop"] if any(covers(f, t["line"], 2) for f in js.get(t["file"], []))]
    res["juice_shop"] = {"total": len(truth["juice_shop"]),
                         "semgrep": {"found": len(hits), "findings": sum(map(len, js.values())),
                                     "found_challenges": sorted({c for t in hits for c in t["challenges"]})},
                         "vorda": {"offered": False, "found": 0}}
    return res


def secrets(out, truth, cases):
    root = cases / "secrets" / "wrongsecrets"
    res = {"total": collections.Counter(t["tier"] for t in truth["wrongsecrets"])}
    for tool in ("vorda", "gitleaks", "trivy"):
        found = sarif(out / f"sec-{tool}.sarif", root)
        if found is None:
            res[tool] = {"error": True}
            continue
        f = by_file(found)
        hit = [t for t in truth["wrongsecrets"] if any(covers(x, t["line"]) for x in f.get(t["file"], []))]
        res[tool] = {"found": collections.Counter(t["tier"] for t in hit), "challenges": sorted(t["challenge"] for t in hit),
                     "findings": len(found), "files_flagged": len(f)}
    return res


def workflows(out, truth, cases):
    mapping = json.loads((cases / "map.json").read_text())
    back = {k.removeprefix("workflows/"): v.removeprefix("zizmor/") for k, v in mapping.items() if k.startswith("workflows/")}
    root = cases / "workflows"
    logs = {"vorda": sarif(out / "wf-vorda.sarif", root), "checkov": sarif(out / "wf-checkov.sarif", root)}
    z = []
    for p in sorted((out / "wf-zizmor").glob("*.sarif")):
        z += sarif(p, root) or []
    logs["zizmor"] = z
    for k, v in logs.items():
        logs[k] = by_file([(back.get(f[0], f[0]),) + f[1:] for f in v or []])
    vorda_rules = {f[3] for fs in logs["vorda"].values() for f in fs}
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
        same = lambda t: any(x[3] == t["audit"] and covers(x, t["line"]) for x in f.get(t["file"], []))  # noqa: E731
        anyr = lambda t: any(covers(x, t["line"]) for x in f.get(t["file"], []))  # noqa: E731
        hit = same if tool != "checkov" else anyr
        exp = {(t["file"], t["audit"], t["line"]) for t in expected}
        extras = [x for file, xs in f.items() if file.startswith("crates/zizmor/") for x in xs
                  if x[3] in VORDA_WORKFLOW_RULES and (file, x[1], x[3]) not in ignored
                  and not any((file, x[3], ln) in exp for ln in range(x[1], max(x[2], x[1]) + 1))]
        kics_found = 0
        for name, line, end, key in kics:
            if key and tool != "checkov":
                kics_found += any(x[3] == "template-injection" and line <= x[1] <= end
                                  for x in f.get(name, []))
            else:
                kics_found += any(covers(x, line) or near(x, line) for x in f.get(name, []))
        res[tool] = {"found_all": sum(map(hit, expected)), "found_in_scope": sum(map(hit, in_scope)),
                     "by_audit": dict(collections.Counter(t["audit"] for t in expected if hit(t))),
                     "extras_vs_zizmor_tests": len(extras) if tool != "checkov" else None,
                     "kics_found": kics_found,
                     "kics_total": len(kics)}
    return res


VORDA_WORKFLOW_RULES = {"adhoc-packages", "obfuscation", "use-trusted-publishing", "artipacked", "bot-conditions", "cache-poisoning", "dangerous-triggers", "excessive-permissions", "github-app",
                        "github-env", "unredacted-secrets", "archived-uses", "typosquat-uses", "unpinned-tools", "insecure-commands", "template-injection", "unpinned-images", "unpinned-uses", "unsound-condition",
                        "unsound-contains", "unsound-ternary"}


def iac(out, truth, cases):
    mapping = json.loads((cases / "map.json").read_text())
    back = {k.removeprefix("iac/"): v.removeprefix("kics/") for k, v in mapping.items() if k.startswith("iac/")}
    res = {}
    groups = collections.defaultdict(list)
    for t in truth["kics"]:
        if t["platform"] != "cicd":
            groups[t["platform"]].append(t)
    failed_cases = (out / "iac-trivy.failed").read_text().split() if (out / "iac-trivy.failed").exists() else []
    failed = {back.get(f"{c}/{NAMES_BY_DIR[c.split('/')[0]]}", c) for c in failed_cases}
    for tool in ("vorda", "trivy", "checkov"):
        if tool == "trivy":
            logs = [sarif(p, cases / "iac") for p in sorted((out / "iac-trivy").glob("*.sarif"))]
            found = [f for log in logs if log for f in log] if logs else None
        else:
            found = sarif(out / f"iac-{tool}.sarif", cases / "iac")
        if found is None:
            res[tool] = {"error": True}
            continue
        f = by_file([(back.get(x[0], x[0]),) + x[1:] for x in found])
        res[tool] = {}
        for platform, items in sorted(groups.items()):
            hit = [t for t in items if any(covers(x, t["line"]) or near(x, t["line"]) for x in f.get(t["case"], []))]
            strict = [t for t in items if any(near(x, t["line"]) for x in f.get(t["case"], []))]
            queries = {t["query"] for t in items}
            res[tool][platform] = {"total": len(items), "found": len(hit), "found_strict": len(strict),
                                   "unscannable": sum(1 for t in items if t["case"] in failed) if tool == "trivy" else 0,
                                   "queries": len(queries), "files_flagged": sum(1 for t in {t["case"] for t in items} if f.get(t)),
                                   "queries_found": len({t["query"] for t in hit}),
                                   "high_total": sum(t["severity"] in ("HIGH", "CRITICAL") for t in items),
                                   "high_found": sum(t["severity"] in ("HIGH", "CRITICAL") for t in hit)}
    return res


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
            got = collections.defaultdict(set)
            for f in n["findings"]:
                got[(nz.eco_base(f["eco"] or ""), nz.key(f["eco"] or "", f["name"] or ""), ver(f["version"], f["eco"] or ""))] |= set(f["ids"])
            hits = sum(1 for (e, k, v, _), al in truth.items() if got.get((e, k, v), set()) & al)
            ecos = collections.Counter(nz.eco_base(p[0] or "") for p in n["packages"])
            row[tool] = {"found": hits, "status": n["status"], "packages_seen": len(n["packages"]),
                         "ecosystems": dict(ecos), "seconds": meta.get(f"dep-{target}-{tool}.json", {}).get("seconds")}
        res[target] = row
    return res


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
    L += ["### Own code", "", "| set | Vorda | Semgrep CE |", "|---|---|---|",
          f"| OWASP Benchmark Java (score = TPR - FPR, {match}, avg of 11 categories) | {vorda_java} | {s['score']} (TPR {s['tpr']}, FPR {s['fpr']}) |",
          f"| Juice Shop coding-challenge lines ({oc['juice_shop']['total']}) | no check | {oc['juice_shop']['semgrep']['found']} |", ""]
    sec = r["secrets"]
    tot = sec["total"]
    L += ["### Secrets (WrongSecrets challenges)", "", "| tool | plain found | encoded found | findings | files flagged |", "|---|---|---|---|---|"]
    for tool in ("vorda", "gitleaks", "trivy"):
        t = sec[tool]
        if t.get("error"):
            L.append(f"| {tool} | error | | | |")
            continue
        L.append(f"| {tool} | {t['found'].get('plain', 0)}/{tot['plain']} | {t['found'].get('encoded', 0)}/{tot['encoded']} | {t['findings']} | {t['files_flagged']} |")
    w = r["workflows"]
    L += ["", "### CI workflows", "", f"zizmor's own test expectations: {w['zizmor_expectations']} ({w['in_vorda_scope']} in audits Vorda implements; {w['online_only']} from tests zizmor runs online, so offline zizmor misses them too); KICS GitHub Actions cases: {w['vorda']['kics_total']}. Extras leave out lines with a zizmor ignore comment.", "",
          "| tool | all expectations | in Vorda's audits | extras vs zizmor tests | KICS cases |", "|---|---|---|---|---|"]
    for tool in ("vorda", "zizmor", "checkov"):
        t = w[tool]
        L.append(f"| {tool} | {t['found_all']}/{w['zizmor_expectations']} | {t['found_in_scope']}/{w['in_vorda_scope']} | {t['extras_vs_zizmor_tests'] if t['extras_vs_zizmor_tests'] is not None else 'n/a'} | {t['kics_found']}/{t['kics_total']} |")
    L += ["", "### Dockerfile, Kubernetes, Terraform (KICS test suite, medium and above)", "",
          "found = a finding covers the expected line or starts within one line of it; strict = starts within one line.",
          f"{len(r['kics_skipped'])} KICS expectations are not scored: their file is not named and the test folder has several positive files.", "",
          "| platform | tool | found | strict | high found | queries with a hit |", "|---|---|---|---|---|---|"]
    for platform in ("dockerfile", "k8s", "terraform"):
        for tool in ("vorda", "trivy", "checkov"):
            t = r["iac"][tool].get(platform) if not r["iac"][tool].get("error") else None
            if not t:
                L.append(f"| {platform} | {tool} | error | | |")
                continue
            note = f" ({t['unscannable']} in cases it crashed on)" if t.get("unscannable") else ""
            L.append(f"| {platform} | {tool} | {t['found']}/{t['total']} ({pct(t['found'], t['total'])}%){note} | {t['found_strict']} ({pct(t['found_strict'], t['total'])}%) | {t['high_found']}/{t['high_total']} | {t['queries_found']}/{t['queries']} |")
    d = r["deps"]
    L += ["", f"### Dependencies (OSV.dev labels fetched {d['fetched_at']})", "",
          "| target | labelled | Vorda (offline db) | Vorda online | osv-scanner | Trivy |", "|---|---|---|---|---|---|"]
    for target in DEP_TARGETS:
        t = d[target]
        cell = lambda k: f"{t[k]['found']} ({t[k]['status']})"  # noqa: E731
        L.append(f"| {target} | {t['labelled']} | {cell('vorda')} | {cell('vorda-online')} | {cell('osv-scanner')} | {cell('trivy')} |")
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
    dest.write_text(json.dumps(r, indent=1, default=dict) + "\n")
    md.write_text(tables(r))
    print(md.read_text())


if __name__ == "__main__":
    main()
