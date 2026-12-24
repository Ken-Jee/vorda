"""Lay the answer key's cases out as plain files every tool can read.

    python3 -I materialize.py TRUTH.json SRC_DIR CASES_DIR

KICS test files are copied one per folder under a conventional name (Dockerfile, manifest.yaml,
main.tf or main.tf.json, .github/workflows/ci.yml) so each tool's file detection and Terraform module loading see
one case at a time. zizmor's test inputs go one per folder under .github/workflows (or as
action.yml / .github/dependabot.yml when that is what they are). WrongSecrets is copied without
.git and without any scanner ignore or baseline file, so no tool is told what to skip.
CASES_DIR/map.json maps every copied path back to its source path.
"""
import json
import re
import shutil
import sys
from pathlib import Path

NAMES = {"dockerfile": "Dockerfile", "k8s": "manifest.yaml", "terraform": "main.tf"}
HIDDEN = {".git", ".gitleaks.toml", ".gitleaksignore", ".secrets.baseline", ".trivyignore",
          ".trivyignore.yaml", ".vorda", ".semgrepignore", ".checkov.yaml", ".checkov.yml"}


def pathlib_rel(f):
    return Path(f.split("test-data/", 1)[1])


def case_name(platform, source):
    """The conventional name for one test file. Terraform JSON keeps a JSON name: a tool that expects
    HCL in main.tf fails on it, and that failure would cost the tool its whole report."""
    if platform != "terraform" or source.suffix != ".json":
        return NAMES[platform]
    return "plan.json" if "planned_values" in json.loads(source.read_text()) else "main.tf.json"


def main():
    truth = json.loads(Path(sys.argv[1]).read_text())
    src, cases = Path(sys.argv[2]), Path(sys.argv[3])
    if cases.exists():
        sys.exit(f"{cases} exists; use a fresh OUT")
    mapping = {}

    def copy(source, dest):
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, dest)
        mapping[dest.relative_to(cases).as_posix()] = source.relative_to(src).as_posix()

    for i, case in enumerate(sorted({k["case"]: k["platform"] for k in truth["kics"]}.items())):
        path, platform = case
        source = src / "kics" / path
        if platform == "cicd":
            copy(source, cases / "workflows" / "kics" / f"{i:04d}" / ".github" / "workflows" / "ci.yml")
        else:
            copy(source, cases / "iac" / platform / f"{i:04d}" / case_name(platform, source))
    for f in sorted({z["file"] for z in truth["zizmor"]}):
        source = src / "zizmor" / f
        rel = pathlib_rel(f)
        text = source.read_text()
        base = cases / "workflows" / "zizmor" / rel.parent / rel.stem
        if rel.name == ".pre-commit-config.yaml":
            dest = base / rel.name
        elif re.search(r"^runs:", text, re.M):
            dest = base / "action.yml"
        elif re.search(r"^updates:", text, re.M):
            dest = base / ".github" / "dependabot.yml"
        else:  # Checkov reads workflows only under .github/workflows
            dest = base / ".github" / "workflows" / rel.name
        copy(source, dest)

    root = src / "wrongsecrets"
    dest_root = cases / "secrets" / "wrongsecrets"
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if any(part in HIDDEN for part in rel.parts) or not path.is_file() or path.is_symlink():
            continue
        copy(path, dest_root / rel)
    (cases / "map.json").write_text(json.dumps(mapping, indent=0, sort_keys=True) + "\n")
    print(f"cases: {len(mapping)} files")


if __name__ == "__main__":
    main()
