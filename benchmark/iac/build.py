#!/usr/bin/env python3
"""Make the labelled Dockerfile cases live: build.py OUT_DIR

Copies cases/ to OUT_DIR/cases, dropping the `.case` suffix and restoring `ocker-file` to
`ockerfile` and `ontainer-file` to `ontainerfile`, so the committed copies are never read as this
repository's own build files. Replaces each `@@NAME@@` placeholder with a synthetic credential made
here at run time, so this repository holds none, and writes the values to OUT_DIR/tokens.json (read
only by score.py to check reports for leaks). Refuses an OUT_DIR inside a git checkout.
"""
import json, pathlib, secrets, string, sys, zlib

BASE62 = string.digits + string.ascii_uppercase + string.ascii_lowercase


def pick(alphabet, n):
    return "".join(secrets.choice(alphabet) for _ in range(n))


def github_token():
    body = pick(BASE62, 30)
    n, check = zlib.crc32(body.encode()), ""
    for _ in range(6):
        n, r = divmod(n, 62)
        check = BASE62[r] + check
    return "ghp_" + body + check


TOKENS = {
    "AWS_KEY_ID": "AKIA" + pick(string.ascii_uppercase + "234567", 16),
    "AWS_SECRET": pick(string.ascii_letters + string.digits + "+/", 40),
    "GITHUB_TOKEN": github_token(),
}

out = pathlib.Path(sys.argv[1]).resolve()
for parent in [out, *out.parents]:
    if (parent / ".git").exists():
        sys.exit(f"{out} is inside a git checkout ({parent}); pick a folder outside any repository")
cases = pathlib.Path(__file__).resolve().parent / "cases"
target = out / "cases"
if target.exists():
    sys.exit(f"{target} already exists")
for source in sorted(cases.rglob("*.case")):
    rel = source.relative_to(cases).as_posix()[: -len(".case")]
    rel = rel.replace("ocker-file", "ockerfile").replace("ontainer-file", "ontainerfile")
    text = source.read_text()
    for name, value in TOKENS.items():
        text = text.replace(f"@@{name}@@", value)
    path = target / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
(out / "tokens.json").write_text(json.dumps(TOKENS))
print(target)
