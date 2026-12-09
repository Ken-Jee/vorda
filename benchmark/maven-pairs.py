"""Print every pair of a fixed list of tricky Maven versions with OSV.dev's comparison
("A B -1|0|1" per line), the table rust/src/scanner/maven-pairs.txt that the unit test
maven_pairs_match_osv reads. Usage: python3 -I pairs.py MAVEN_PY"""
import collections, functools, re, sys
src = open(sys.argv[1], encoding="utf-8").read()
scope = {"re": re, "functools": functools, "collections": collections}
exec(src[src.index("_TO_TRIM = "):src.index("class Maven(")], scope)
V = scope["Version"]
def c(a, b):
    if a == "0" or b == "0":
        return (a != "0") - (b != "0")
    ka, kb = V.from_string(a), V.from_string(b)
    return bool(ka > kb) - bool(ka < kb)
texts = ["0", "0.0", "alpha1", "0-1", "0.1", "1", "1-1", "1.1", "1.01", "2", "1.0.0.RC1", "1.0.sp", "1.sp",
         "1-sp", "1.x", "1.!", "1-x", "1-!", "1.0.jre7", "1-final-1", "1.final.1", "1.ga", "1-release",
         "1a1", "1b1", "1m1", "1-a", "1-b", "1-m", "1.0-SNAPSHOT", "1-0-1", "1.0.a", "1.0.zz",
         "1.0.aa", "1.0.0.Final", "1.0.0-cr1", "1.0.0-rc1", "1.0.0-milestone1", "1.0.0-beta1",
         "1.0.0-alpha1", "1..1", "1--1", "-1", ".1", "1.0.z", "1-0.1", "1-alpha-0", "1.alpha.0"]
rows = [f"{a} {b} {c(a, b)}" for i, a in enumerate(texts) for b in texts[i + 1:]]
print(len(rows), file=sys.stderr)
for row in rows:
    print(row)
