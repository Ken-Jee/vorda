# Benchmark helper: compare Vorda's packages per pom.xml with `mvn dependency:list -DoutputFile=list.txt`
# written beside each module's pom.xml (see results/maven-transitive-2026-11-29.md).
# Usage: python3 -I pom-maven-modules.py VORDA.json PROJECT_ROOT
import collections
import json
import os
import re
import sys

vorda_path, root = sys.argv[1:3]
line = re.compile(r"^\s+([\w.\-]+):([\w.\-]+):[\w.\-]+(?::[\w.\-]+)?:([^:\s]+):(\w+)")
doc = json.load(open(vorda_path))
by_pom = collections.defaultdict(dict)
for p in doc.get("packages", []):
    if os.path.basename(p["path"]) == "pom.xml":
        by_pom[os.path.realpath(p["path"])][(p["name"], p["version"])] = p["scope"] == "likely-dev-only"
total = collections.Counter()
wrong, scope = [], []
for dirpath, _, files in os.walk(root):
    pom, listing = os.path.join(dirpath, "pom.xml"), os.path.join(dirpath, "list.txt")
    if "pom.xml" not in files or "list.txt" not in files:
        continue
    maven = {(m[1] + ":" + m[2], m[3]): m[4] for m in map(line.match, open(listing)) if m}
    mine = by_pom.get(os.path.realpath(pom), {})
    total["modules"] += 1
    total["maven"] += len(maven)
    total["vorda"] += len(mine)
    total["same"] += len(set(mine) & set(maven))
    wrong += [(os.path.relpath(pom, root), k) for k in set(mine) - set(maven)]
    scope += [(os.path.relpath(pom, root), k) for k in set(mine) & set(maven) if mine[k] != (maven[k] == "test")]
print(json.dumps({**total, "vorda_not_maven": len(wrong), "scope_disagree": len(scope),
                  "examples": sorted(wrong)[:15], "scope_examples": sorted(scope)[:10]}, indent=1))
