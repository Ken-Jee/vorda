import json
import re
import sys
from collections import defaultdict
from pathlib import Path


def coordinate(package):
    name = re.sub(r"[-_.]+", "-", package["name"].lower())
    version = package["version"].lower()
    if re.fullmatch(r"v?\d+(?:\.\d+)*", version):
        parts = [int(part) for part in version.removeprefix("v").split(".")]
        while len(parts) > 1 and parts[-1] == 0:
            parts.pop()
        version = ".".join(map(str, parts))
    return name, version


def add(groups, ids):
    merged = []
    for prior in groups:
        if ids & prior:
            ids |= prior
        else:
            merged.append(prior)
    merged.append(ids)
    groups[:] = merged


def rival(data):
    packages = set()
    advisories = defaultdict(list)
    for source in data["results"]:
        for item in source["packages"]:
            if item["package"]["ecosystem"] != "PyPI":
                continue
            key = coordinate(item["package"])
            packages.add(key)
            for group in item.get("groups") or []:
                add(advisories[key], set(group["ids"]) | set(group.get("aliases") or []))
    return packages, advisories


def vorda(data):
    packages = {
        coordinate(package) for package in data["packages"] if package["ecosystem"] == "PyPI"
    }
    advisories = defaultdict(list)
    for finding in data["findings"]:
        package = finding["package"]
        if package["ecosystem"] == "PyPI":
            add(
                advisories[coordinate(package)],
                {finding["advisory"]} | set(finding.get("aliases") or []),
            )
    return packages, advisories


def groups_missing(expected, actual):
    return [
        (*key, sorted(group))
        for key, groups in sorted(expected.items())
        for group in groups
        if not any(group & match for match in actual.get(key, []))
    ]


def read(path):
    return json.loads(Path(path).read_text())


expected_packages, expected = rival(read(sys.argv[1]))
base_packages, base = vorda(read(sys.argv[2]))
after = read(sys.argv[3])
patched_packages, patched = vorda(after)
new_advisories = groups_missing(patched, base)
print(json.dumps({
    "unique_packages": [len(base_packages), len(patched_packages), len(expected_packages)],
    "rival_advisory_groups": sum(map(len, expected.values())),
    "rival_groups_missing_before": groups_missing(expected, base),
    "rival_groups_missing_after": groups_missing(expected, patched),
    "inferred": sorted({coordinate(p) for p in after["packages"] if p.get("dependency_source") == "pypi-metadata"}),
    "new_packages": sorted(patched_packages - base_packages),
    "new_packages_beyond_rival": sorted(patched_packages - base_packages - expected_packages),
    "new_advisories": new_advisories,
    "new_advisories_beyond_rival": [
        (name, version, ids)
        for name, version, ids in new_advisories
        if not any(set(ids) & group for group in expected.get((name, version), []))
    ],
}, indent=2))
