# Dependencies benchmark: Gradle lockfiles (2026-11-28)

## Setup

Vorda at this branch's head, osv-scanner 2.7.0, three open-source projects that commit Gradle lockfiles, shallow clones from 2026-11-28. Online: `VORDA_ADVISORIES=online vorda scan --json --root DIR`. Offline: `vorda db update --ecosystem Maven` (7,146 advisories, fetched 2026-11-29T01:20Z), then `vorda scan --offline-db --json --root DIR`. osv-scanner: `osv-scanner scan source -r --format json DIR`; its package counts come from a second run with `--all-packages`, counting the packages of results whose source ends in `gradle.lockfile`. [`gradle-compare.py`](../gradle-compare.py) counts only packages read from `gradle.lockfile` and `buildscript-gradle.lockfile` and matches findings to osv-scanner's advisory groups by any shared id or alias.

| Project (commit) | Lockfiles | Packages: Vorda / osv-scanner | Advisory groups: osv-scanner | Vorda online: matched / extra | Vorda offline: matched / extra |
| --- | --- | --- | --- | --- | --- |
| Netflix/maestro (`4af9a65`) | 15 | 1,651 / 1,651 | 289 | 289 / 0 | 289 / 0 |
| apache/solr (`c0c9894`) | 36 | 5,198 / 5,198 | 173 | 173 / 0 | 173 / 0 |
| open-telemetry/opentelemetry-demo (`10b10b7`) | 3 | 392 / 392 | 12 | 12 / 0 | 12 / 0 |
| **Total** | 54 | 7,241 / 7,241 | 474 | 474 / 0 | 474 / 0 |

Before this change Vorda read none of these lockfiles (0 of 474) and every scan was `unknown`.

## What Vorda still names as not checked

- Solr: 23 gaps. These are `settings-gradle.lockfile` (not read, as in osv-scanner), five `build.gradle` / `build.gradle.kts` files with no `gradle.lockfile` in their folder (named with `gradle dependencies --write-locks`), and `settings.gradle(.kts)` files of included builds with no lockfile beside them. The scan is `vulnerable` with coverage `partial`.
- opentelemetry-demo: `mix.exs` and `mix.lock` (Elixir, not a Gradle gap).
- Maestro: none. Coverage is `complete`.
