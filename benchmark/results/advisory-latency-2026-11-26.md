# Advisory latency benchmark, 2026-11-26

This benchmark measures the time from a reviewed GitHub Security Advisory being published upstream to a scanner raising it on an affected machine. Every tool is modelled on the GitHub Security Advisory path. RustSec, Go vulndb and PyPA records reach OSV through their own repositories, and Trivy reads Rust, PyPI and Go OSV data through vuln-list-update (every 6 hours), so for those records Trivy is later than modelled. (The real runs below used a RustSec record.) The numbers come from `python3 -I benchmark/advisory-latency/model.py` using the cited cadence facts in `benchmark/advisory-latency/cadence.json`, with no network requests.

## Method

One advisory is published upstream at every minute of a 7-day timeline (10,080 advisories), after two warm-up days so downloaded databases are in a steady state. For each setup, the model walks the tool's runs in time order, works out which advisory data each run uses, and gives each advisory the first run at or after its publish time whose data holds it. Latency is that run's time minus the publish time. A 14-day run gives the same table within 0.1 h. The model runs in under a second and makes no network request.

Modelling choices (stated in `cadence.json`):

- The GitHub advisory repository commit arrives 4 min after publish (observed 2 to 6 min).
- The OSV importer and exporter run at :00, :15, :30 and :45, and the export is readable 3.5 min after the run that imported the record.
- Vorda's 0 to 2 min random delay on systemd is modelled as 1 min.
- Trivy cuts its data 10 min after each 6-hour slot, stamps `NextUpdate` when the build ends 71 min after the slot (1 to 4 min before upload in observed runs), and publishes 75 min after the slot (a stated choice inside the observed 68 to 91 min finish range; observed runs start 3 to 9 min after the slot and take 65 to 86 min).
- Grype is assumed to cut its data at its 00:00 UTC sync for the 06:00 UTC build and publish at 07:15 UTC. The database built 2026-11-26 at 06:22 carried a 2026-11-25T17:53 timestamp, so the real cut may be earlier; this is a modelling assumption, not a documented fact.
- A run takes no time.

None of osv-scanner, Trivy or Grype has a built-in scheduler or watch mode, so each is given the schedule a user would add: hourly at :00, or daily at 02:00 UTC. Trivy and Grype also get a daily run at 08:00 UTC because a daily run's time of day decides which build it holds (Grype publishes about 07:15 UTC). Trivy also gets a daily run at 00:00 UTC (cron's @daily) because 02:00 and 08:00 UTC are both 2 hours after a 6-hour build slot, its best case. osv-scanner also gets the weekly GitHub Action from its own docs. Vorda's watch installs its own schedule.

## Results

| tool | setup | median | 90th percentile | worst |
|---|---|---|---|---|
| Vorda | default offline-db watch (new-advisory job every 15 min) | 16 min | 22 min | 23 min |
| Vorda | watch with --advisory-interval 5 | 16 min | 22 min | 23 min |
| Vorda | daily database refresh only (watches before the new-advisory job) | 12.3 h | 21.9 h | 24.3 h |
| osv-scanner | online, run hourly by cron | 34 min | 57 min | 63 min |
| osv-scanner | online, run daily at 02:00 UTC | 12.1 h | 21.6 h | 24.1 h |
| osv-scanner | docs' GitHub Action example (weekly) | 84.1 h | 151.2 h | 168.1 h |
| Trivy | run hourly by cron (auto DB update) | 13.9 h | 23.5 h | 25.9 h |
| Trivy | run daily at 00:00 UTC, cron @daily (auto DB update) | 17.9 h | 27.5 h | 29.9 h |
| Trivy | run daily at 02:00 UTC (auto DB update) | 13.9 h | 23.5 h | 25.9 h |
| Trivy | run daily at 08:00 UTC (auto DB update) | 13.9 h | 23.5 h | 25.9 h |
| Grype | run hourly by cron (auto DB update) | 21.0 h | 30.6 h | 33.0 h |
| Grype | run daily at 02:00 UTC (auto DB update) | 38.0 h | 47.6 h | 50.0 h |
| Grype | run daily at 08:00 UTC (auto DB update) | 20.0 h | 29.6 h | 32.0 h |

## What the numbers mean

- **Vorda:** Default offline-db watch runs `vorda check --new-advisories` at minutes 4, 19, 34 and 49 past each hour, plus up to 2 minutes of random delay on systemd. Each run downloads only OSV's list of changed records and the changed records, applies them to the local database, and matches only those changes against the inventory saved by the hourly full check. It sends no package names. Median latency is 16 minutes and worst case is 23 minutes, close to the floor for any tool reading OSV's 15-minute cycle. Equal numbers for `--advisory-interval 5` and the default follow from the model's fixed 3.5-minute export lag; if an export lands later than the job's run, the 15-minute job slips by 15 minutes and the 5-minute job only by 5. Before the new-advisory job, a watch only refreshed its database daily, at a median 12.3 hours.
- **osv-scanner:** Queries the live OSV API, so its data is as fresh as Vorda's and skips the export step. Run hourly it reaches a median 34 minutes and worst 63 minutes; the gap to Vorda is its run schedule, not its data. Run more often by cron, it comes close to Vorda, at the cost of a full scan and a request with the package list to the OSV API on every run. Its docs' weekly Action example gives a median of 3.5 days.
- **Trivy:** Rebuilds its database every 6 hours (published about 75 minutes after 00:00, 06:00, 12:00 and 18:00 UTC), but each build stamps `NextUpdate` from the clock after all sources are inserted plus 24 hours, and the client does not download a newer build before then. The client refreshes once every 24 hours whatever the schedule. For a daily run, the time of day decides which build it downloads: running 2 hours after a slot (02:00, 08:00, 14:00 or 20:00 UTC) gets a freshly published build, Trivy's best case (median 13.9 hours, 90th percentile 23.5 hours, worst 25.9 hours). A run just before a publish (for example 01:00 or 07:00 UTC) gets the previous build from 6 hours earlier (median 18.9 hours, worst 30.9 hours). A daily run at 00:00 UTC (cron's @daily) gives a median 17.9 hours, 90th percentile 27.5 hours and worst 29.9 hours. Hourly runs also land on the best case (median 13.9 hours), because the first hourly run after `NextUpdate` expires falls just after a fresh build is published; running Trivy more often still does not make it faster than its best daily time. `trivy server` checks hourly through the same 24-hour rule.
- **Grype:** Publishes one database a day (built from 06:00 UTC and published about 07:15 UTC; the model assumes it uses data from the 00:00 UTC sync). Its update check gate is strict: it needs more than 2 hours since the last check, and the check time is written after the check, so an hourly run checks every 3 hours. Hourly runs give a median 21.0 hours, 90th percentile 30.6 hours and worst 33.0 hours. A daily run's time of day decides which build it holds: a daily run at 02:00 UTC holds a database almost a day old (median 38.0 hours, worst 50.0 hours), while a daily run at 08:00 UTC gives a median 20.0 hours (worst 32.0 hours), close to hourly. Grype reads GitHub's API directly, so it is not delayed when the GitHub advisory repository stalls.

## Real runs of the scheduled job

Vorda (debug build) was tested with one real recent advisory (`RUSTSEC-2026-0600`, `kube-client`, published 2026-11-24) removed from the local database so the next delta saw it as new, against a project whose `Cargo.lock` pins `kube-client` 4.2.0 (affected; fixed in 4.2.1). The systemd and cron runs used `--advisory-interval 5` (a 5-minute job at minutes 4, 9, 14 and so on) to keep the throwaway machine's running time short. These runs used the live OSV feed for that one record on a throwaway machine; the benchmark itself never uses the live feed.

- **systemd user timer (throwaway Ubuntu 24.04 machine with a real systemd user manager):** The first run at 20:41:06 UTC was systemd catching up a missed run right after the watch was reinstalled (it started in the same second as the hourly check). It applied 1 changed advisory, matched `kube-client` 4.2.0 and wrote the finding to the mailbox 3 seconds later (20:41:09 UTC). The first regular calendar run at 20:44:35 UTC found 0 changes because the earlier run had already applied and reported the change.
- **cron (same machine, second user with its own database):** The cron entry ran at 20:44:00 UTC on its own schedule and raised the finding in that user's mailbox at 20:44:03 UTC.
- **native Windows:** Running `check --scheduled --offline-db --root DIR --new-advisories` directly raised the same finding in under a second (exit 3). A second run reported no new findings (exit 0). The Windows Task Scheduler entry was not installed, so `schtasks` registration is not verified by a real run.
- **macOS launchd:** Not verified (no Mac was available).

## Limits

- The model uses each tool's documented default cadence and observed run times from one day; real upstream delays vary.
- On the fetch day, the GitHub advisory repository had no commits for about 23 hours, and two reviewed advisories checked by ID (`GHSA-mqg7-fw3f-mhp7` and `GHSA-rj59-9f77-mvg5`), published after the repository's last commit, were missing from both the repository and OSV. OSV, osv-scanner, Trivy and Vorda all read GitHub advisories through that repository and would all be late in such a stall; Grype reads GitHub's API directly and would not.
- The model does not count scan time, network failures or the hourly full check Vorda needs to keep its inventory fresh. An inventory older than 2 hours makes the new-advisory check report unknown, never clean.
- The fast path covers npm, PyPI, crates.io and Go; other ecosystems wait for the daily refresh.
- Trivy's mirror at `mirror.gcr.io` is tried first, and its freshness was not checked.

## Sources

All fetched 2026-11-26 between 20:33 and 21:08 UTC:

- GitHub advisory repository commits and advisory API (repo lag): https://api.github.com/repos/github/advisory-database/commits?per_page=100 and https://api.github.com/advisories/{id} (20:38 UTC)
- OSV importer cron: https://raw.githubusercontent.com/google/osv.dev/master/deployment/clouddeploy/gke-workers/base/core/importer.yaml (20:37 UTC)
- OSV exporter cron: https://raw.githubusercontent.com/google/osv.dev/master/deployment/clouddeploy/gke-workers/base/core/exporter.yaml (20:37 UTC); export freshness from HEAD https://osv-vulnerabilities.storage.googleapis.com/modified_id.csv (20:38 UTC)
- OSV freshness target ("no more than 15 minutes stale, 99.5% of the time"): https://google.github.io/osv.dev/faq/ (20:40 UTC)
- OSV source list: https://raw.githubusercontent.com/google/osv.dev/master/source.yaml (20:37 UTC)
- osv-scanner API use: https://raw.githubusercontent.com/google/osv-scanner/main/README.md (20:37 UTC); Action example: https://raw.githubusercontent.com/google/osv-scanner/main/docs/github-action.md (20:36 UTC)
- Trivy DB build cron: https://raw.githubusercontent.com/aquasecurity/trivy-db/main/.github/workflows/cron.yml (20:33 UTC); observed runs: https://api.github.com/repos/aquasecurity/trivy-db/actions/workflows/cron.yml/runs?event=schedule&per_page=8 (20:39 UTC); step timings for the 4 latest scheduled runs: https://api.github.com/repos/aquasecurity/trivy-db/actions/runs/{run_id}/jobs (21:08 UTC)
- Trivy 24-hour update interval: https://raw.githubusercontent.com/aquasecurity/trivy-db/main/Makefile (20:33 UTC); https://raw.githubusercontent.com/aquasecurity/trivy-db/main/pkg/vulndb/db.go (20:34 UTC); client rule https://raw.githubusercontent.com/aquasecurity/trivy/main/pkg/db/db.go (20:34 UTC); README statement https://raw.githubusercontent.com/aquasecurity/trivy-db/main/README.md (20:34 UTC)
- Trivy commands and server refresh: https://raw.githubusercontent.com/aquasecurity/trivy/main/pkg/commands/app.go (20:36 UTC); https://raw.githubusercontent.com/aquasecurity/trivy/main/pkg/rpc/server/listen.go (20:34 UTC)
- Grype data sync: https://raw.githubusercontent.com/anchore/grype-db/main/.github/workflows/daily-data-sync.yaml (20:35 UTC); GitHub provider: https://raw.githubusercontent.com/anchore/vunnel/main/src/vunnel/providers/github/__init__.py (20:35 UTC)
- Grype publish: https://raw.githubusercontent.com/anchore/grype-db/main/.github/workflows/daily-db-publisher-r2.yaml (20:35 UTC); observed runs: https://api.github.com/repos/anchore/grype-db/actions/workflows/daily-db-publisher-r2.yaml/runs?event=schedule&per_page=5 (20:39 UTC)
- Grype update check every 2 hours: https://raw.githubusercontent.com/anchore/grype/main/grype/db/v6/installation/curator.go (20:35 UTC); https://oss.anchore.com/docs/reference/grype/configuration/ (20:36 UTC)
