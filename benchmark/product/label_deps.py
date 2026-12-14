"""Label the dependency targets from OSV.dev, independent of any tool's advisory answer.

    python3 -I label_deps.py OUT

For each target, the packages any tool listed (name and version) are pooled and looked up in
OSV.dev; withdrawn records are dropped and aliases are grouped (../label.py). Writes
OUT/deps-labels.json. Recall is then measured against everything OSV says affects what the tools
between them saw, so a package no tool parsed is not counted against anyone.
"""
import datetime
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import label  # noqa: E402
import normalize as nz  # noqa: E402

TOOLS = {"vorda": nz.vorda, "vorda-online": nz.vorda, "osv-scanner": nz.osv_scanner, "trivy": nz.trivy}
TARGETS = ("juice-shop", "nodegoat", "nodejs-goof", "pygoat", "railsgoat", "webgoat")


def ver(version, eco):
    """Version key: ../normalize.py's, plus PEP 440 release padding (4.2 == 4.2.0) for PyPI."""
    v = nz.vkey(version, eco)
    if nz.eco_base(eco) == "PyPI":
        while v.endswith(".0") and v.count(".") > 0:
            v = v[:-2]
    return v


def runs(out):
    meta = {}
    try:
        for line in (out / "runs.tsv").read_text().splitlines():
            name, fname, rc, secs = line.split("\t")
            # Repeated output paths cannot be attributed to one invocation.
            meta[fname] = {} if fname in meta else {"tool": name, "exit": int(rc), "seconds": float(secs)}
    except (OSError, ValueError):
        return {}
    return meta


def load(out, meta, target, tool):
    fname = f"dep-{target}-{tool}.json"
    run = meta.get(fname, {})
    unavailable = {"ok": False, "status": "unavailable", "packages": [], "findings": []}
    refresh = meta.get("vorda-db.log", {})
    if tool == "vorda" and (refresh.get("tool") != "vorda" or refresh.get("exit") != 0):
        return unavailable
    exits = {"vorda": (0, 3), "vorda-online": (0, 3), "osv-scanner": (0, 1), "trivy": (0,)}
    if run.get("tool") != tool or run.get("exit") not in exits[tool]:
        return unavailable
    try:
        d = json.loads((out / fname).read_text())
        field = {"osv-scanner": "results", "trivy": "Results"}.get(tool, "packages")
        if not isinstance(d.get(field), list):
            return unavailable
        result = TOOLS[tool](d, run)
        if result["status"] not in ("clean", "vulnerable") or result["errors"]:
            return unavailable
        return result
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        return unavailable


def main():
    out = pathlib.Path(sys.argv[1])
    meta = runs(out)
    rows, owners = [], []
    for target in TARGETS:
        seen = set()
        for tool in TOOLS:
            for eco, name, version in load(out, meta, target, tool)["packages"]:
                if not (eco and name and version):
                    continue
                k = (nz.eco_base(eco), nz.key(eco, name), ver(version, eco))
                if k not in seen:
                    seen.add(k)
                    rows.append((nz.eco_base(eco), name, version))
                    owners.append(target)
    labelled = label.label(rows, use_ghsa=False)
    fetched = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    result = {"fetched_at": fetched, "source": "osv.dev", "targets": {}}
    for target, row in zip(owners, labelled):
        result["targets"].setdefault(target, []).append(row)
    (out / "deps-labels.json").write_text(json.dumps(result, indent=1) + "\n")
    for target, pkgs in result["targets"].items():
        print(target, len(pkgs), "packages", sum(len(p["advisories"]) for p in pkgs), "advisories")


if __name__ == "__main__":
    main()
