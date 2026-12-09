"""Builds CredData's data folder like its own download_data.py, but fetches only the files the
dataset labels (and each repository's licence files) instead of whole repositories: a shallow
fetch without file contents, then a sparse checkout of the labelled paths. Some repositories are
gigabytes (WebKit), and the dataset uses a few files of each. The rest is CredData's own code:
its file ids, folder layout, licence copy, obfuscation, and its check that every labelled file was
found (it stops if any repository's files are missing).

Usage, from the CredData checkout: python creddata_fetch.py [--jobs N] (writes ./data)
"""

import hashlib
import os
import shutil
import subprocess
import sys

sys.path.insert(0, os.getcwd())
import download_data as dd  # noqa: E402  CredData's own script, from the current folder
from meta_row import read_meta  # noqa: E402

LICENCE_PATTERNS = ["/*[Ll][Ii][Cc][Ee][Nn]*", "/*COPYING*", "/docs/mixes/LICENSE"]


def git(repo_dir, *args, capture=False):
    return subprocess.run(["git", *args], cwd=repo_dir, check=True, text=True,
                          capture_output=capture).stdout


def wanted_ids(repo_id):
    meta = f"meta/{dd.get_new_repo_id(repo_id)}.csv"
    return {row.FileID for row in read_meta(meta)} if os.path.exists(meta) else set()


def fetch(repo_data):
    repo_id, repo_url = repo_data
    commit = repo_id[:40]
    repo_dir = os.path.realpath(f"{dd.TMP_DIR}/{repo_id}")
    if os.path.isdir(f"{repo_dir}/.git"):
        try:
            if (git(repo_dir, "rev-parse", "HEAD", capture=True).strip() == commit
                    and not git(repo_dir, "status", "--porcelain", capture=True).strip()):
                return
        except subprocess.CalledProcessError:
            pass
    shutil.rmtree(repo_dir, ignore_errors=True)
    os.makedirs(repo_dir)
    git(repo_dir, "init", "-q")
    git(repo_dir, "config", "advice.detachedHead", "false")
    git(repo_dir, "remote", "add", "origin", repo_url)
    git(repo_dir, "fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", commit)
    ids = wanted_ids(repo_id)
    if ids:
        # The dataset names a file by the first 8 hex digits of its path's SHA-256.
        paths = [p for p in git(repo_dir, "ls-tree", "-r", "-z", "--name-only", commit,
                                capture=True).split("\0")
                 if p and hashlib.sha256(p.encode()).hexdigest()[:8] in ids]
        patterns = LICENCE_PATTERNS + ["/" + p.replace("\\", "\\\\").replace("*", "\\*")
                                       .replace("?", "\\?").replace("[", "\\[") for p in paths]
        subprocess.run(["git", "sparse-checkout", "set", "--no-cone", "--stdin"], cwd=repo_dir,
                       check=True, text=True, input="\n".join(patterns) + "\n")
    git(repo_dir, "checkout", "-q", commit)
    dd.logger.info(f"Fetched {repo_url} {commit}")


def main():
    jobs = int(sys.argv[sys.argv.index("--jobs") + 1]) if "--jobs" in sys.argv else 4
    dd.download_and_check = fetch
    sys.exit(dd.process(dd.Namespace(data_dir="data", jobs=str(jobs), skip_download=None,
                                     clean_data=None, noise=0)))


if __name__ == "__main__":
    main()
