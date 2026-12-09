#!/usr/bin/env python3
"""Fetch real Dockerfiles for the unlabelled comparison: fetch-real.py [--kubernetes|--terraform] REPOS_FILE OUT_DIR

REPOS_FILE lists `owner/repo COMMIT [PATH_REGEX]` per line (the regex keeps only matching paths). For each, lists the tree at that commit (GitHub git
trees API) and downloads, by commit, up to 25 build files (evenly spaced over the sorted paths) into
OUT_DIR/owner__repo/, keeping their paths. A build file is named Dockerfile or Containerfile,
starts with `Dockerfile.` or `Containerfile.`, or ends with `.dockerfile` or `.containerfile`
(ignoring case), and does not end in a source, data or template extension. With --kubernetes, a
build file is any .yaml, .yml or .json file instead (the regex picks the manifest folders); with
--terraform, any .tf or .tf.json file.
Only those files are fetched, so no repository config or ignore file comes along. Needs network;
the scanners then run offline on OUT_DIR. Set GITHUB_TOKEN to raise the API rate limit.
"""
import json, os, pathlib, re, sys, urllib.request

LIMIT = 25
NOT_BUILD = (".go", ".py", ".rs", ".js", ".ts", ".md", ".txt", ".json", ".yml", ".yaml", ".sh", ".j2", ".tmpl",
             ".tpl", ".template", ".in", ".erb", ".bak", ".orig")


def build_file(path):
    name = path.rsplit("/", 1)[-1].lower()
    if name.endswith(NOT_BUILD):
        return False
    return (name in ("dockerfile", "containerfile") or name.startswith(("dockerfile.", "containerfile."))
            or name.endswith((".dockerfile", ".containerfile")))


def get(url, api=False):
    request = urllib.request.Request(url, headers={"User-Agent": "iac-benchmark"})
    if api and os.environ.get("GITHUB_TOKEN"):
        request.add_header("Authorization", "Bearer " + os.environ["GITHUB_TOKEN"])
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read()


args = sys.argv[1:]
if args[0] == "--kubernetes":
    args = args[1:]
    build_file = lambda path: path.lower().endswith((".yaml", ".yml", ".json"))
elif args[0] == "--terraform":
    args = args[1:]
    build_file = lambda path: path.lower().endswith((".tf", ".tf.json"))
out = pathlib.Path(args[1])
for line in pathlib.Path(args[0]).read_text().splitlines():
    if not line.strip() or line.startswith("#"):
        continue
    repo, commit, *keep = line.split()
    tree = json.loads(get(f"https://api.github.com/repos/{repo}/git/trees/{commit}?recursive=1", api=True))
    paths = sorted(e["path"] for e in tree["tree"] if e["type"] == "blob" and build_file(e["path"])
                   and (not keep or re.search(keep[0], e["path"])))
    step = max(1, len(paths) / LIMIT)
    for path in [paths[int(i * step)] for i in range(min(len(paths), LIMIT))]:
        target = out / repo.replace("/", "__") / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(get(f"https://raw.githubusercontent.com/{repo}/{commit}/{path}"))
    print(repo, commit, f"{min(len(paths), LIMIT)} of {len(paths)}", "(tree truncated)" if tree.get("truncated") else "")
