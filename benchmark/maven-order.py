# Differential oracle for Vorda's Maven ordering: OSV.dev's own Maven `Version` (osv.dev
# osv/ecosystems/maven.py, the ordering the online lookup uses) over the version texts in the
# OSV Maven export (affected[].versions and range events) and 20,000 seeded random texts.
# Usage: python3 -I maven-order.py MAVEN_PY EXPORT_ZIP OUT_FILE
# OSV.dev's Maven comparison is not a total order on every set of versions (1.0.0.RC1 < 1 < 1-1 <
# 1.0.0.RC1), so the file holds comparisons rather than one sorted list. OUT_FILE lines:
# "R\t<text>" for texts Vorda leaves unordered (empty, a number over 64 bits, or a character
# outside printable ASCII); "P\t<a>\t<b>\t<-1|0|1>" OSV.dev's comparison of a and b, for every
# pair of event versions in one affected entry of the export and for random pairs; and
# "S\t<1|0>\t<text>..." per affected entry, its event versions and up to 30 listed versions,
# 1 when OSV.dev orders them consistently.
import collections
import functools
import json
import random
import re
import sys
import zipfile

maven_py, export, out = sys.argv[1:]
source = open(maven_py, encoding="utf-8").read()
# Only the version code: the rest of the module imports osv.dev's package.
scope = {"re": re, "functools": functools, "collections": collections}
exec(source[source.index("_TO_TRIM = "):source.index("class Maven(")], scope)
Version = scope["Version"]


def key(text):
    # osv.dev's sort_key reads "0" as below every version.
    if text == "0":
        return "zero"
    return Version.from_string(text)


def compare(a, b):
    ka, kb = key(a), key(b)
    if isinstance(ka, str) or isinstance(kb, str):
        return (not isinstance(ka, str)) - (not isinstance(kb, str))
    # Version.__lt__ returns None (falsy) for equal versions.
    return bool(ka > kb) - bool(ka < kb)


def vorda_can(text):
    return text != "" and all(0x21 <= ord(c) <= 0x7e for c in text) and all(
        int(n) < 2**64 for n in re.findall(r"[0-9]+", text))


def consistent(group):
    distinct = []
    for t in sorted(group):
        if all(compare(t, d) != 0 for d in distinct):
            distinct.append(t)
    distinct.sort(key=functools.cmp_to_key(compare))
    return all(compare(a, b) == -1 and compare(b, a) == 1
               for i, a in enumerate(distinct) for b in distinct[i + 1:])


texts, pairs, sets = set(), set(), []
with zipfile.ZipFile(export) as z:
    for name in sorted(z.namelist()):
        rec = json.loads(z.read(name))
        for a in rec.get("affected") or []:
            if (a.get("package") or {}).get("ecosystem") != "Maven":
                continue
            listed = [v for v in a.get("versions") or [] if isinstance(v, str)]
            events = [v for r in a.get("ranges") or [] for e in r.get("events") or []
                      for v in e.values() if isinstance(v, str) and v != "*"]
            texts.update(listed, events)
            ok = sorted({t for t in events if vorda_can(t)})
            pairs.update((x, y) for i, x in enumerate(ok) for y in ok[i + 1:])
            group = sorted(set(ok) | {t for t in listed[:30] if vorda_can(t)})
            if len(group) > 1:
                sets.append((consistent(group), group))
export_texts = len(texts)
rng = random.Random(20261128)
alphabet = ["0", "1", "2", "9", "0", "00", "01", ".", ".", ".", "-", "-", "a", "b", "m", "A",
            "alpha", "beta", "milestone", "rc", "cr", "CR", "snapshot", "SNAPSHOT", "sp", "ga",
            "final", "release", "x", "z", "_", " ", "18446744073709551616", "٣"]
for _ in range(20_000):
    texts.add("".join(rng.choice(alphabet) for _ in range(rng.randint(1, 9))))
bad = sorted(t for t in texts if not vorda_can(t))
good = sorted(t for t in texts if vorda_can(t))
for _ in range(300_000):
    pairs.add(tuple(rng.sample(good, 2)))
with open(out, "w", encoding="utf-8") as io:
    for t in bad:
        io.write(f"R\t{t}\n")
    for a, b in sorted(pairs):
        io.write(f"P\t{a}\t{b}\t{compare(a, b)}\n")
    for flag, group in sets:
        io.write("\t".join(["S", str(int(flag)), *group]) + "\n")
print(f"{export_texts} export texts, {len(bad)} unordered; {len(pairs)} pairs; "
      f"{len(sets)} entries, {sum(not f for f, _ in sets)} not consistent", file=sys.stderr)
