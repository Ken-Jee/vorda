# Benchmark: Vorda vs osv-scanner on Maven pom.xml (see results/maven-transitive-2026-11-29.md).
# Usage: python3 -I pom-compare.py OSV.json VORDA.json PROJECT_ROOT [MAVEN_LIST]
#   OSV.json:   osv-scanner scan source -r --all-packages --format json PROJECT_ROOT
#   VORDA.json: vorda scan --json --root PROJECT_ROOT  (online, or with --offline-db)
#   MAVEN_LIST: optional `mvn dependency:list` output; packages Maven itself resolves.
# Counts, per pom.xml package@version, osv-scanner advisory groups and Vorda findings, matched by
# any shared id or alias. Only packages read from a pom.xml count (osv-scanner reports the
# transitive ones as a second result for the same pom.xml).
import json
import os
import re
import sys

osv_path, vorda_path, root = sys.argv[1:4]
maven_path = sys.argv[4] if len(sys.argv) > 4 else None
root = os.path.realpath(root)


def rel(path):
    path = path.split(":", 1)[-1] if path.startswith("file:") else path
    return os.path.relpath(os.path.realpath(path), root)


def is_pom(path):
    return os.path.basename(str(path)) == "pom.xml"


osv, osv_packages = {}, set()
for result in json.load(open(osv_path)).get("results", []):
    path = result["source"]["path"]
    if not is_pom(path):
        continue
    for p in result.get("packages", []):
        key = (rel(path), p["package"]["name"], p["package"]["version"])
        osv_packages.add(key)
        ids = {v["id"]: set([v["id"]] + v.get("aliases", [])) for v in p.get("vulnerabilities", [])}
        groups = []
        for g in p.get("groups", []):
            s = set()
            for i in g["ids"]:
                s |= ids.get(i, {i})
            s |= set(g.get("aliases", []))
            groups.append(s)
        osv.setdefault(key, []).extend(g for g in groups if g not in osv.get(key, []))

vorda_doc = json.load(open(vorda_path))
vorda = {}
for f in vorda_doc.get("findings", []):
    p = f["package"]
    if not is_pom(p.get("path", "")):
        continue
    key = (rel(p["path"]), p["name"], p["version"])
    ids = ({f.get("advisory"), f.get("cve")} | set(f.get("aliases") or [])) - {None}
    vorda.setdefault(key, []).append(ids)

vorda_packages = {
    (rel(p["path"]), p["name"], p["version"])
    for p in vorda_doc.get("packages", [])
    if is_pom(p.get("path", ""))
}

both = 0
extra, missed = [], []
for key in sorted(set(osv) | set(vorda)):
    groups = osv.get(key, [])
    found = vorda.get(key, [])
    matched = [g for g in groups if any(g & ids for ids in found)]
    both += len(matched)
    missed += [(key, sorted(g)[:3]) for g in groups if g not in matched]
    extra += [(key, sorted(ids)[:3]) for ids in found if not any(g & ids for g in groups)]

out = {
    "osv_groups": sum(len(g) for g in osv.values()),
    "vorda_findings": sum(len(f) for f in vorda.values()),
    "matched_groups": both,
    "osv_only": len(missed),
    "vorda_only": len(extra),
    "packages_vorda": len(vorda_packages),
    "packages_osv": len(osv_packages),
    "packages_both": len(vorda_packages & osv_packages),
    "vorda_status": vorda_doc.get("status"),
    "missed": missed[:20],
    "extra": extra[:20],
    "packages_only_vorda": sorted(k[1] + "@" + k[2] for k in vorda_packages - osv_packages)[:40],
    "packages_only_osv": sorted(k[1] + "@" + k[2] for k in osv_packages - vorda_packages)[:40],
}
if maven_path:
    # `mvn dependency:list -DoutputFile=` lines: "   group:artifact:type[:classifier]:version:scope"
    line = re.compile(r"^(?:\[INFO\])?\s+([\w.\-]+):([\w.\-]+):[\w.\-]+(?::[\w.\-]+)?:([^:\s]+):(\w+)")
    scopes = {(m[1] + ":" + m[2], m[3]): m[4] for m in map(line.match, open(maven_path)) if m}
    maven = set(scopes)
    names = {(k[1], k[2]) for k in vorda_packages}
    dev = {
        (p["name"], p["version"]): p.get("scope") == "likely-dev-only"
        for p in vorda_doc.get("packages", [])
        if is_pom(p.get("path", ""))
    }
    osv_names = {(k[1], k[2]) for k in osv_packages}
    out["maven"] = {
        "packages": len(maven),
        "vorda_same": len(names & maven),
        "osv_same": len(osv_names & maven),
        "only_maven": sorted(n + "@" + v for n, v in maven - names)[:40],
        "vorda_not_maven": sorted(n + "@" + v for n, v in names - maven)[:40],
        "osv_not_maven": sorted(n + "@" + v for n, v in osv_names - maven)[:40],
        # Vorda marks a package dev-only exactly when Maven puts it in test scope.
        "test_scope_disagree": sorted(
            f"{n}@{v} maven={scopes[n, v]} vorda_dev={dev[n, v]}"
            for n, v in names & maven
            if dev[n, v] != (scopes[n, v] == "test")
        )[:40],
    }
print(json.dumps(out, indent=1))
