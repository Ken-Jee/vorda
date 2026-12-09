#!/usr/bin/env python3
"""Fetch real workflow files for the unlabelled comparison: fetch-real.py REPOS_FILE OUT_DIR

REPOS_FILE lists `owner/repo COMMIT` per line. For each, downloads every file directly in
`.github/workflows` at that commit (GitHub contents API for the listing, raw files by commit) into
OUT_DIR/owner__repo/.github/workflows/. Needs network; the scanners then run offline on OUT_DIR.
Set GITHUB_TOKEN to raise the API rate limit (60 listings an hour without one).
"""
import json, os, pathlib, sys, urllib.error, urllib.request


def get(url, api=False):
    request = urllib.request.Request(url, headers={"User-Agent": "workflow-benchmark"})
    if api and os.environ.get("GITHUB_TOKEN"):
        request.add_header("Authorization", "Bearer " + os.environ["GITHUB_TOKEN"])
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read()


out = pathlib.Path(sys.argv[2])
for line in pathlib.Path(sys.argv[1]).read_text().splitlines():
    if not line.strip() or line.startswith("#"):
        continue
    repo, commit = line.split()
    folder = out / repo.replace("/", "__") / ".github" / "workflows"
    folder.mkdir(parents=True, exist_ok=True)
    try:
        listing = json.loads(get(f"https://api.github.com/repos/{repo}/contents/.github/workflows?ref={commit}", api=True))
    except urllib.error.HTTPError as error:
        sys.exit(f"{repo}: {error}")
    for entry in listing:
        name = entry["name"]
        if entry["type"] == "file" and name.endswith((".yml", ".yaml")):
            (folder / name).write_bytes(get(f"https://raw.githubusercontent.com/{repo}/{commit}/.github/workflows/{name}"))
    print(repo, commit, len(list(folder.iterdir())))
