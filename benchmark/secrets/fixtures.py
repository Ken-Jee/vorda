"""Gitleaks' own rule tests as a benchmark for both tools.

Gitleaks (MIT licence) tests each of its rules with true-positive and false-positive samples in
`cmd/generate/config/rules/*.go`; most are made at run time from random strings shaped by the
rule's regex. `dump` runs Gitleaks' generator with one small patch that also writes every sample
to a JSON-lines file; `build` writes each sample to a file of its own (encoded whole, for the
decode layer, with ENCODING base64, hex, percent or unicode, which Gitleaks also decodes by
default); `score` counts, for each
Gitleaks rule, how many samples each tool reports. Samples are never copied into this repository
and nothing here prints one: the tables hold counts only.

Usage:
  fixtures.py dump GITLEAKS_SRC GO OUT.jsonl
  fixtures.py build SAMPLES.jsonl TREE [ENCODING]
  fixtures.py score SAMPLES.jsonl TREE VORDA.json GITLEAKS.json
"""

import base64
import collections
import json
import os
import pathlib
import subprocess
import sys

# Gitleaks v8.30.1, the version setup-tools.sh installs.
COMMIT = "83d9cd684c87d95d656c1458ef04895a7f1cbd8e"

# Gitleaks rules whose random samples cannot be real tokens of a family Vorda checks by checksum:
# Vorda rejects them on purpose, so they are counted apart.
CHECKSUM = ("github-pat", "github-oauth", "github-app-token", "github-refresh-token",
            "npm-access-token", "gitlab-pat-routable", "gitlab-runner-authentication-token-routable")

DUMP = '''
func dumpCase(rule, kind, path, value string) {
	f, err := os.OpenFile(os.Getenv("GL_DUMP"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	b, _ := json.Marshal(map[string]string{"rule": rule, "kind": kind, "path": path, "value": value})
	f.Write(append(b, 10))
}
'''


def dump(src, go, out):
    src = pathlib.Path(src)
    head = subprocess.run(["git", "-C", str(src), "rev-parse", "HEAD"], capture_output=True,
                          text=True, check=True).stdout.strip()
    if head != COMMIT:
        sys.exit(f"Gitleaks source is at {head}, want v8.30.1 ({COMMIT})")
    p = src / "cmd/generate/config/utils/validate.go"
    s = p.read_text()
    if "dumpCase" not in s:
        one = ("func Validate(rule config.Rule, truePositives []string, falsePositives []string) "
               "*config.Rule {\n\tr := &rule\n")
        many = ("func ValidateWithPaths(rule config.Rule, truePositives map[string]string, "
                "falsePositives map[string]string) *config.Rule {\n\tr := &rule\n")
        if one not in s or many not in s:
            sys.exit("validate.go is not the expected shape")
        s = s.replace(one, one + '\tfor _, v := range truePositives {\n\t\tdumpCase(r.RuleID, "tp", "", v)\n\t}\n'
                      '\tfor _, v := range falsePositives {\n\t\tdumpCase(r.RuleID, "fp", "", v)\n\t}\n', 1)
        s = s.replace(many, many + '\tfor k, v := range truePositives {\n\t\tdumpCase(r.RuleID, "tp", k, v)\n\t}\n'
                      '\tfor k, v := range falsePositives {\n\t\tdumpCase(r.RuleID, "fp", k, v)\n\t}\n', 1)
        s = s.replace("import (", 'import (\n\t"encoding/json"\n\t"os"', 1) + DUMP
        p.write_text(s)
    out = pathlib.Path(out).resolve()
    out.unlink(missing_ok=True)
    gen = src / "cmd/generate/config"
    subprocess.run([go, "run", ".", str(out.with_suffix(".toml"))], cwd=gen, check=True,
                   env={**os.environ, "GL_DUMP": str(out)})


def samples(path):
    return [json.loads(line) for line in open(path, encoding="utf-8")]


def name(i, case):
    # A sample with a path (Gitleaks tests some rules by file name) keeps its file name.
    base = pathlib.PurePosixPath(case["path"]).name if case["path"] else "sample.txt"
    return f"{case['kind']}-{i:05d}", base


ENCODINGS = {
    "base64": lambda text: base64.b64encode(text.encode()).decode(),
    "hex": lambda text: text.encode().hex(),
    "percent": lambda text: "".join("%%%02X" % b for b in text.encode()),
    "unicode": lambda text: "".join("\\u%04x" % ord(c) if ord(c) < 0x10000 else c for c in text),
}


def build(jsonl, tree, encoding=None):
    tree = pathlib.Path(tree)
    encode = ENCODINGS[encoding] if encoding else lambda text: text
    for i, case in enumerate(samples(jsonl)):
        folder, base = name(i, case)
        d = tree / case["rule"] / folder
        d.mkdir(parents=True, exist_ok=True)
        (d / base).write_text(encode(case["value"]), encoding="utf-8")


def reported(tool, report, tree):
    data = json.loads(pathlib.Path(report).read_text() or "[]")
    paths = [f["path"] for f in data["findings"]] if tool == "vorda" else [f["File"] for f in data]
    folders = set()
    for path in paths:
        p = pathlib.PurePosixPath(path.replace("\\", "/"))
        try:
            p = p.relative_to(tree)
        except ValueError:
            pass
        folders.add(str(p.parent))
    return folders


def score(jsonl, tree, vorda, gitleaks):
    tree = pathlib.Path(tree).resolve()
    found = {"vorda": reported("vorda", vorda, str(tree)), "gitleaks": reported("gitleaks", gitleaks, str(tree))}
    rows = collections.defaultdict(lambda: collections.Counter())
    for i, case in enumerate(samples(jsonl)):
        folder, _ = name(i, case)
        key = f"{case['rule']}/{folder}"
        r = rows[case["rule"]]
        r[case["kind"]] += 1
        for tool in found:
            if key in found[tool]:
                r[f"{tool}-{case['kind']}"] += 1

    def group(rule):
        if rule in CHECKSUM:
            return "checksum"
        if rule.startswith("generic") or rule.startswith("curl"):
            return "generic"
        return "provider"

    totals = collections.defaultdict(collections.Counter)
    for rule, r in rows.items():
        totals[group(rule)].update(r)
    print("| Gitleaks rules | rules | true samples | Vorda finds | Gitleaks finds | false samples | Vorda flags | Gitleaks flags |")
    print("|---|---|---|---|---|---|---|---|")
    for g in ("provider", "generic", "checksum"):
        t = totals[g]
        n = sum(1 for rule in rows if group(rule) == g)
        print(f"| {g} | {n} | {t['tp']} | {t['vorda-tp']} | {t['gitleaks-tp']} | {t['fp']} | {t['vorda-fp']} | {t['gitleaks-fp']} |")
    covered = [rule for rule, r in rows.items() if group(rule) == "provider" and r["vorda-tp"] * 2 >= r["tp"] > 0]
    print()
    print(f"Provider rules where Vorda finds at least half the true samples: {len(covered)} of "
          f"{sum(1 for rule in rows if group(rule) == 'provider')}")
    print()
    print("Per rule (provider rules Vorda finds any of, or flags a false sample of):")
    print()
    print("| Gitleaks rule | true | Vorda | Gitleaks | false | Vorda flags | Gitleaks flags |")
    print("|---|---|---|---|---|---|---|")
    for rule in sorted(rows):
        r = rows[rule]
        if group(rule) == "provider" and (r["vorda-tp"] or r["vorda-fp"]):
            print(f"| {rule} | {r['tp']} | {r['vorda-tp']} | {r['gitleaks-tp']} | {r['fp']} | {r['vorda-fp']} | {r['gitleaks-fp']} |")


def main():
    cmd, args = sys.argv[1], sys.argv[2:]
    {"dump": dump, "build": build, "score": score}[cmd](*args)


if __name__ == "__main__":
    main()
