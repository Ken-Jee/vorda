# Dependencies benchmark: transitive Maven dependencies from `pom.xml` (2026-11-29)

## Setup

Vorda at this branch's head, osv-scanner 2.7.0 (the version of the Gradle lockfile bench), Apache Maven 3.9.9 on Temurin JDK 21 as ground truth. Three open-source projects with only `pom.xml` files, shallow clones from 2026-11-28/29: WebGoat (`4e98f1c`, one module), OWASP BenchmarkJava (`10dfcc5`, one module), DependencyTrack/dependency-track (`04c92ff`, 77 modules).

- Online: `VORDA_ADVISORIES=online vorda scan --json --root DIR`. Offline: `vorda db update --ecosystem Maven`, then `vorda scan --offline-db --json --root DIR`.
- osv-scanner: `osv-scanner scan source -r --all-packages --format json DIR`. Its transitive resolution (deps.dev's Maven resolver against Maven Central) is on by default.
- Maven: `mvn dependency:list -DoutputFile=list.txt` (Dependency-Track: the whole reactor with `-Dmaven.main.skip -Dmaven.test.skip compile dependency:list`, because its modules depend on unpublished sibling SNAPSHOT modules; 75 of 77 modules list, `e2e` needs a packaged build).
- [`pom-compare.py`](../pom-compare.py) matches findings to osv-scanner's advisory groups by any shared id or alias, per `pom.xml` package and version, and compares package lists with Maven's. [`pom-maven-modules.py`](../pom-maven-modules.py) compares each module's list with Maven's.

## Results

| Project | Packages: Maven / Vorda online (same as Maven) / osv-scanner | osv-scanner groups | Vorda online: matched / missed / extra | Vorda offline: matched / missed / extra |
| --- | --- | --- | --- | --- |
| WebGoat | 244 / 244 (244) / 244 | 37 | 37 / 0 / 0 | 36 / 1 / 0 |
| BenchmarkJava | 132 / 132 (132) / 132 | 47 | 46 / 1 / 0 | 27 / 20 / 0 |
| Dependency-Track (75 modules) | 2,836 / 2,603 (2,603) / 720 | 0 | 0 / 0 / 0 | 0 / 0 / 0 |

- **0 new false alarms** in every scan, and no Vorda package at a version Maven does not resolve (0 of 2,979).
- **Before (main, online):** direct dependencies only. WebGoat 47 packages, 37 of 37 groups (its one transitive advisory, `commons-lang3`, is also declared directly). BenchmarkJava 43 packages, 27 of 47 groups. Dependency-Track 721 packages, 0 groups. Offline, this branch keeps main's direct-only list (WebGoat 24 because the outside parent is not downloaded offline).
- **Test scope:** Vorda marks a package dev-only exactly when Maven puts it in `test` scope, on all 376 packages of WebGoat and BenchmarkJava. On Dependency-Track 8 packages disagree, all in `support/datanucleus-plugin/test/pom.xml`, which main also marks dev-only because the module sits in a `test` folder (not this change).
- **BenchmarkJava miss:** `org.bouncycastle:bcprov-jdk15on` 1.70 is listed (a direct dependency) but CVE-2023-33202 is not reported online; main misses it too, so this is advisory matching, not resolution.
- **Dependency-Track:** osv-scanner fails resolution in 94 modules (`failed resolving ... org.dependencytrack:...:5.3.0-SNAPSHOT: not found`) and keeps direct dependencies there. Vorda reads sibling modules from the project, as Maven's reactor does. The 233 packages it does not list are named: they sit below `org.dependencytrack:alpine-parent:5.3.0-SNAPSHOT`, a reactor module imported as a BOM, which Vorda still tries to download (named "could not be downloaded"), and below the `e2e` module.
- An earlier build of this branch, without managed exclusions on direct dependencies, reported 3 `lz4-java` 1.11.2 advisories in `notification/publishing` that Maven excludes (root management excludes `lz4-java` from `kafka-clients`). That is fixed and covered by `online_root_management_exclusions_apply_to_direct_dependencies`.

## Time and limits

Online scan wall time: WebGoat 29 s, BenchmarkJava 14 s, Dependency-Track 40 s (downloads from Maven Central, one at a time; 15 s to 29 s varies with the network). Peak memory 33-64 MB. No scan reached the 1,024-POM, 64 MB or 120 s limits.

## What stays named

- Root `pom.xml` profiles (as before), and downloaded POMs with JDK, OS or file profile conditions (WebGoat 8, BenchmarkJava 2).
- Offline: "offline scans do not resolve the transitive dependencies Maven adds"; the scan stays partial, never a silent pass.
