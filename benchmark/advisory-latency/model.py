#!/usr/bin/env python3
"""Publish-to-alert time for Vorda, osv-scanner, Trivy and Grype, replayed over a fixture timeline.

One advisory is published upstream at every minute of the timeline, so every offset against
each schedule counts. For each tool setup the model walks the tool's runs in order, works out
which advisory data each run uses, and gives each advisory the first run at or after its
publish time whose data already holds it. The cadence facts come from cadence.json, each with
its source and fetch date. Nothing here touches the network.

usage: model.py [cadence.json] [--days N] [--json]
"""
import bisect
import json
import math
import sys
from pathlib import Path

DAY = 1440


def ceil_to(t, step, offset=0.0):
    """The first instant >= t of the form offset + k*step."""
    return offset + math.ceil((t - offset) / step - 1e-9) * step


def floor_to(t, step, offset=0.0):
    """The last instant <= t of the form offset + k*step."""
    return offset + math.floor((t - offset) / step + 1e-9) * step


def run_times(schedule, end):
    """Run times from 0 to end, in minutes."""
    if schedule["kind"] == "minutes":
        # Fixed minutes past each hour plus a fixed delay (the model's stand-in for jitter).
        delay = schedule.get("delay", 0)
        return [h * 60 + m + delay for h in range(int(end // 60) + 1) for m in schedule["at"]]
    every, offset = schedule["every"], schedule.get("offset", 0)
    return [offset + k * every for k in range(int((end - offset) // every) + 1)]


def ready(source, t):
    """When an advisory published upstream at t is in the data the tool's client reads."""
    upstream = t + source.get("import_lag", 0)
    if "batch_every" in source:
        upstream = ceil_to(upstream, source["batch_every"], source.get("batch_offset", 0))
    return upstream + source.get("publish_lag", 0)


def data_cuts(setup, runs):
    """For each run, the latest ready time its data covers (an advisory ready at or before
    the cut is held). A live source covers everything ready by the run itself; a downloaded
    database covers what was ready when the build it holds was cut."""
    client = setup.get("client")
    if client is None:
        return list(runs)
    every, offset = client["build_every"], client.get("build_offset", 0)
    lag = client.get("build_publish_lag", 0)
    refresh = client["refresh"]
    cuts, built, due = [], None, -math.inf
    for run in runs:
        # Trivy downloads once now >= NextUpdate; Grype's gate needs more than check_every
        # minutes since its last check, so a run exactly check_every later still skips.
        if run > due or (run == due and refresh["rule"] == "next_update"):
            built = floor_to(run - lag, every, offset)
            if refresh["rule"] == "next_update":
                # Trivy: the build stamps NextUpdate = (end of build) + next_update; until
                # then the client does not look for a newer build.
                due = built + refresh["stamped_after_cut"] + refresh["next_update"]
            else:
                # Grype: looks for a newer listing at most every check_every minutes.
                due = run + refresh["check_every"]
        cuts.append(built)
    return cuts


def latencies(setup, days):
    horizon = (days + 9) * DAY
    runs = run_times(setup["schedule"], horizon)
    cuts = data_cuts(setup, runs)
    # Cuts never go back, so the first run that holds an advisory is a binary search.
    out = []
    for minute in range(DAY * 2, DAY * (days + 2)):  # two warm-up days for a steady state
        t = float(minute)
        start = bisect.bisect_left(runs, t)
        need = ready(setup["source"], t)
        lo, hi = start, len(runs)
        while lo < hi:
            mid = (lo + hi) // 2
            if cuts[mid] >= need:
                hi = mid
            else:
                lo = mid + 1
        if lo == len(runs):
            raise SystemExit(f"{setup['tool']} {setup['setup']}: no alert within the horizon")
        out.append(runs[lo] - t)
    return sorted(out)


def model(cadence, days):
    rows = []
    for setup in cadence["setups"]:
        lat = latencies(setup, days)
        rows.append({
            "tool": setup["tool"],
            "setup": setup["setup"],
            "median_min": round(lat[len(lat) // 2], 1),
            "p90_min": round(lat[int(0.9 * (len(lat) - 1))], 1),
            "max_min": round(lat[-1], 1),
        })
    return rows


def human(minutes):
    if minutes < 120:
        return f"{minutes:.0f} min"
    return f"{minutes / 60:.1f} h"


def main(argv):
    path = Path(__file__).with_name("cadence.json")
    days, as_json = 7, False
    args = iter(argv)
    for arg in args:
        if arg == "--days":
            days = int(next(args))
        elif arg == "--json":
            as_json = True
        else:
            path = Path(arg)
    rows = model(json.loads(path.read_text()), days)
    if as_json:
        print(json.dumps(rows, indent=2))
        return 0
    print("| tool | setup | median | 90th percentile | worst |")
    print("|---|---|---|---|---|")
    for r in rows:
        print(f"| {r['tool']} | {r['setup']} | {human(r['median_min'])} | {human(r['p90_min'])} | {human(r['max_min'])} |")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
