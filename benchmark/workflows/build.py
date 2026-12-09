#!/usr/bin/env python3
"""Make the labelled workflow cases live: build.py OUT_DIR

Copies cases/ to OUT_DIR/cases, renaming each `dot-github` folder to `.github` and dropping the
`.case` suffix, so the committed copies are never read as this repository's own workflows. Each
folder under cases/ is its own repository root. Refuses an OUT_DIR inside a git checkout, since
then every case would sit below another repository's root.
"""
import pathlib, shutil, sys

out = pathlib.Path(sys.argv[1]).resolve()
for parent in [out, *out.parents]:
    if (parent / ".git").exists():
        sys.exit(f"{out} is inside a git checkout ({parent}); pick a folder outside any repository")
cases = pathlib.Path(__file__).resolve().parent / "cases"
target = out / "cases"
if target.exists():
    sys.exit(f"{target} already exists")
shutil.copytree(cases, target)
# Deepest first, so a renamed folder never moves a path still to be visited.
for path in sorted(target.rglob("*"), key=lambda p: len(p.parts), reverse=True):
    if path.name == "dot-github":
        path.rename(path.with_name(".github"))
    elif path.name.endswith(".case"):
        path.rename(path.with_name(path.name[: -len(".case")]))
print(target)
