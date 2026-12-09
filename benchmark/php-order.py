# Differential oracle for Vorda's Packagist ordering: every version text in the OSV Packagist
# export (affected[].versions and range events), sorted by OSV.dev's own `PackagistVersion`
# (osv.dev osv/ecosystems/packagist.py, the ordering the online lookup uses). Also 20,000
# seeded random texts.
# Usage: python3 -I php-order.py PACKAGIST_PY EXPORT_ZIP OUT_FILE
# OUT_FILE lines: "R\t<text>" for texts Vorda leaves unordered (outside ASCII, or with `#`),
# then "G\t<text>\t<text>..." one line per group of equal versions, in ascending order.
import functools
import json
import random
import re
import sys
import zipfile
from typing import List

osv_py, export, out = sys.argv[1:]
source = open(osv_py, encoding="utf-8").read()
# Only the version class: the rest of the module imports osv.dev's package.
start = source.index("class PackagistVersion")
scope = {"re": re, "List": List}
exec(source[start:source.index("class Packagist(")], scope)
version = scope["PackagistVersion"]


def compare(a, b):
    # osv.dev's sort_key reads "0" as below every version.
    if a == "0" or b == "0":
        return (a != "0") - (b != "0")
    return version.php_version_compare(a, b)


texts = set()
with zipfile.ZipFile(export) as z:
    for name in z.namelist():
        rec = json.loads(z.read(name))
        for a in rec.get("affected") or []:
            # Variants such as Drupal's "Packagist:https://packages.drupal.org/8" count too.
            if (a.get("package") or {}).get("ecosystem", "").split(":")[0] != "Packagist":
                continue
            texts.update(v for v in a.get("versions") or [] if isinstance(v, str))
            for r in a.get("ranges") or []:
                for e in r.get("events") or []:
                    texts.update(v for v in e.values() if isinstance(v, str) and v != "*")
rng = random.Random(20261127)
alphabet = ["0", "1", "2", "9", "0", "1", ".", ".", "-", "_", "+", "v", "a", "b", "p", "pl",
            "dev", "alpha", "beta", "RC", "rc", "x", " ", "#", "é", "٣"]
for _ in range(20_000):
    texts.add("".join(rng.choice(alphabet) for _ in range(rng.randint(1, 8))))
bad = sorted(t for t in texts if not t.isascii() or "#" in t)
good = sorted((t for t in texts if t.isascii() and "#" not in t), key=functools.cmp_to_key(compare))
groups = []
for t in good:
    if groups and compare(groups[-1][0], t) == 0:
        groups[-1].append(t)
    else:
        groups.append([t])
# A sort is only meaningful if the order is consistent: check sampled pairs of groups.
for _ in range(200_000):
    i, j = sorted(rng.sample(range(len(groups)), 2))
    a, b = rng.choice(groups[i]), rng.choice(groups[j])
    assert compare(a, b) == -1 and compare(b, a) == 1, (a, b)
with open(out, "w", encoding="utf-8") as io:
    for t in bad:
        io.write(f"R\t{t}\n")
    for g in groups:
        io.write("\t".join(["G", *sorted(g)]) + "\n")
print(f"{len(good)} ordered in {len(groups)} groups, {len(bad)} unordered", file=sys.stderr)
