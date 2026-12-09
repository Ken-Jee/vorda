# Benchmark: Vorda vs osv-scanner on Gradle lockfiles (see results/gradle-lockfile-2026-11-28.md).
# Usage: python3 -I gradle-compare.py OSV.json VORDA.json PROJECT_ROOT
#   OSV.json:   osv-scanner scan source -r --format json PROJECT_ROOT
#   VORDA.json: vorda scan --json --root PROJECT_ROOT  (online, or with --offline-db)
# Counts, per lockfile package@version, osv-scanner advisory groups and Vorda findings, matched by any
# shared id or alias. Only packages read from gradle.lockfile or buildscript-gradle.lockfile count.
import json
import os
import sys

LOCKS = ("gradle.lockfile", "buildscript-gradle.lockfile")
osv_path, vorda_path, root = sys.argv[1:4]
root = os.path.realpath(root)


def rel(path):
    path = path.split(":", 1)[-1] if path.startswith("file:") else path
    return os.path.relpath(os.path.realpath(path), root)


osv = {}  # (lockfile, name, version) -> list of id sets (one per group)
for result in json.load(open(osv_path)).get("results", []):
    path = result["source"]["path"]
    if not path.endswith(LOCKS):
        continue
    for p in result.get("packages", []):
        key = (rel(path), p["package"]["name"], p["package"]["version"])
        ids = {v["id"]: set([v["id"]] + v.get("aliases", [])) for v in p.get("vulnerabilities", [])}
        groups = []
        for g in p.get("groups", []):
            s = set()
            for i in g["ids"]:
                s |= ids.get(i, {i})
            s |= set(g.get("aliases", []))
            groups.append(s)
        osv.setdefault(key, []).extend(groups)

vorda_doc = json.load(open(vorda_path))
vorda = {}
for f in vorda_doc.get("findings", []):
    p = f["package"]
    if not str(p.get("path", "")).endswith(LOCKS):
        continue
    key = (rel(p["path"]), p["name"], p["version"])
    ids = ({f.get("advisory"), f.get("cve")} | set(f.get("aliases") or [])) - {None}
    vorda.setdefault(key, []).append(ids)

vorda_packages = {
    (rel(p["path"]), p["name"], p["version"])
    for p in vorda_doc.get("packages", [])
    if str(p.get("path", "")).endswith(LOCKS)
}

both = osv_only = vorda_only = 0
extra, missed = [], []
for key in sorted(set(osv) | set(vorda)):
    groups = osv.get(key, [])
    found = vorda.get(key, [])
    matched = [g for g in groups if any(g & ids for ids in found)]
    both += len(matched)
    for g in groups:
        if g not in matched:
            osv_only += 1
            missed.append((key, sorted(g)[:3]))
    for ids in found:
        if not any(g & ids for g in groups):
            vorda_only += 1
            extra.append((key, sorted(ids)[:3]))

print(json.dumps({
    "osv_groups": sum(len(g) for g in osv.values()),
    "vorda_findings": sum(len(f) for f in vorda.values()),
    "matched_groups": both,
    "osv_only": osv_only,
    "vorda_only": vorda_only,
    "vorda_lock_packages": len(vorda_packages),
    "vorda_status": vorda_doc.get("status"),
    "missed": missed[:20],
    "extra": extra[:20],
}, indent=1))
