"""Compare saved npm manifest and Node 22 lockfile scans against the npm oracle.

Usage: python3 benchmark/npm-node-compare.py SCAN_DIRECTORY
The directory contains <repository>-manifest.json and <repository>-locked.json.
These are the results of `vorda scan --online --json` on separate copies of a
project with only its manifest, and with its npm-generated lockfile.
"""

import json
import sys
from pathlib import Path


def associations(scan):
    return {
        (package["name"], package["version"], advisory)
        for finding in scan["findings"]
        for package in [finding["package"]]
        for advisory in {*finding["aliases"], finding["advisory"]}
    }


def load(path):
    return json.loads(path.read_text())


def compare(scans):
    oracle = load(Path(__file__).with_name("corpus") / "npm-node-oracle.json")
    for name, repo in oracle["repositories"].items():
        lock = associations(load(scans / f"{name}-locked.json"))
        manifest = load(scans / f"{name}-manifest.json")
        manifest_rows = associations(manifest)
        details = {
            (row["package"], row["version"], row["advisory"]): bool(row["lock_paths"])
            for row in repo["associations"]
        }
        for expected in repo["associations"]:
            row = (expected["package"], expected["version"], expected["advisory"])
            if (row in lock) != details[row]:
                raise ValueError(f"{name}: lockfile scan disagrees with npm oracle for {row}")
            if (row in manifest_rows) != expected["manifest_finding_expected"]:
                raise ValueError(f"{name}: manifest scan disagrees with expected coverage for {row}")
        recovered = sorted(row for row, installed in details.items() if installed and row in manifest_rows)
        invented = sorted(row for row, installed in details.items() if not installed and row in manifest_rows)
        missing = sorted(row for row, installed in details.items() if installed and row not in manifest_rows)
        print(json.dumps(dict(repository=name, recovered=recovered, unconfirmed=missing, invented=invented)))
        if invented:
            raise ValueError(f"{name}: manifest reported versions absent from the npm oracle")


if __name__ == "__main__":
    compare(Path(sys.argv[1]))
