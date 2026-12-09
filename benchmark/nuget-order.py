# Differential oracle for Vorda's NuGet ordering: every version text in the OSV NuGet export
# (affected[].versions and range events), sorted by OSV.dev's own NuGet `Version` (osv.dev
# osv/ecosystems/nuget.py with osv/semver_index.py and python-semver 3, the ordering the online
# lookup uses). Also 20,000 seeded random texts.
# Usage: python3 -I nuget-order.py NUGET_PY SEMVER_INDEX_PY EXPORT_ZIP OUT_FILE
# (python-semver must be importable, e.g. from a venv.)
# OUT_FILE lines: "R\t<text>" for texts OSV.dev rejects or Vorda leaves unordered (a number over
# 64 bits, or a character outside printable ASCII), then "G\t<text>\t<text>..." one line per
# group of equal versions, in ascending order.
import functools
import json
import random
import re
import sys
import types
import zipfile

nuget_py, index_py, export, out = sys.argv[1:]
index = types.ModuleType("semver_index")
exec(open(index_py, encoding="utf-8").read(), index.__dict__)
source = open(nuget_py, encoding="utf-8").read()
# Only the version code: the rest of the module imports osv.dev's package.
scope = {"re": re, "functools": functools, "semver_index": index}
exec(source[source.index("def _extract_revision"):source.index("class NuGet(")], scope)
Version = scope["Version"]


def key(text):
    # osv.dev's sort_key reads "0" as below every version; a text it rejects is None here.
    if text == "0":
        return "zero"
    try:
        return Version.from_string(text)
    except ValueError:
        return None


def compare(a, b):
    ka, kb = key(a), key(b)
    if isinstance(ka, str) or isinstance(kb, str):
        return (not isinstance(ka, str)) - (not isinstance(kb, str))
    return (ka > kb) - (ka < kb)


def vorda_can(text):
    return all(0x21 <= ord(c) <= 0x7e for c in text) and all(
        int(n) < 2**64 for n in re.findall(r"[0-9]+", text))


texts = set()
with zipfile.ZipFile(export) as z:
    for name in z.namelist():
        rec = json.loads(z.read(name))
        for a in rec.get("affected") or []:
            if (a.get("package") or {}).get("ecosystem") != "NuGet":
                continue
            texts.update(v for v in a.get("versions") or [] if isinstance(v, str))
            for r in a.get("ranges") or []:
                for e in r.get("events") or []:
                    texts.update(v for v in e.values() if isinstance(v, str) and v != "*")
rng = random.Random(20261127)
alphabet = ["0", "1", "2", "9", "0", "01", ".", ".", ".", "-", "+", "v", "V", "a", "A", "beta",
            "rc", "RC", "x", " ", "-", "18446744073709551616", "٣", "_", "~", "vv", "00", "-0",
            "+0", ".1", "18446744073709551615"]
for _ in range(20_000):
    texts.add("".join(rng.choice(alphabet) for _ in range(rng.randint(1, 9))))
bad = sorted(t for t in texts if key(t) is None or not vorda_can(t))
good = sorted((t for t in texts if key(t) is not None and vorda_can(t)),
              key=functools.cmp_to_key(compare))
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
print(f"{len(good)} ordered in {len(groups)} groups, {len(bad)} rejected or unordered",
      file=sys.stderr)
