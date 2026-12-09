# Dockerfile checks benchmark, 2026-11-27

This benchmark compares Vorda 0.2.1 (`vorda iac`), Trivy 0.76.2 (published 2026-11-05, pinned by SHA-256 in `benchmark/tools.json`, run with embedded checks via `--skip-check-update`), and Checkov 3.4.11 (published 2026-11-25, installed from `benchmark/iac/checkov-requirements.txt` with `pip --require-hashes`); release versions were checked on 2026-11-27. Trivy ran twice, once as `trivy config` and once as `trivy fs --scanners misconfig,secret` (which adds its secret scanner), and Checkov ran `checkov -d DIR --skip-download` with no framework filter so all default frameworks and its secrets scanner were active. No tool received a config file, ignore file, or token, and every run executed under `unshare -rn` with no network (`run.sh` refuses to run without it). The labelled corpus holds 42 case files in `benchmark/iac/cases/dockerfile/` (35 rule cases in 9 groups plus 7 file-name cases, with true cases and look-alikes) and 184 labels; test credentials (an AWS access key id, an AWS secret key, and a GitHub token) are generated at run time by `build.py` so the repository stores none. Labels were written by an independent labeller that saw only the case files and `taxonomy.json`, never Vorda's code, rules, or output, using 12 neutral risk facts from the CIS Docker Benchmark section 4 and Docker's build checks fixed before labelling with a line, stage, or file granularity. `families.json` maps each tool's rule ids to a taxonomy family: a line label covers its full instruction including continuation lines and heredoc body, a stage label matches any finding in the last stage, a file label matches any finding in the file, findings in a scored family with no matching label count as false alarms, and the three strength tiers (`must-report`, `debatable`, and `hygiene`) are scored separately. An unlabelled real set adds 320 build files from 20 public repositories pinned by commit on 2026-11-27 in `repos.txt` (up to 25 evenly spaced files per repository). To reproduce, set `BENCH_HOME` outside any git checkout, run `benchmark/setup-tools.sh` and `benchmark/iac/setup-checkov.sh`, set `VORDA_BIN`, optionally populate a folder with `benchmark/iac/fetch-real.py benchmark/iac/repos.txt DIR` and set `REAL_DIR`, and run `benchmark/iac/run.sh`. This report records counts only and contains no secret values.

**Update (re-run):** Re-run after the Dockerfile `RUN` rule follow-ups using the same Trivy 0.76.2, Checkov 3.4.11, labels, and real set. Vorda now hits `fetch/redirect-then-run` (`curl URL > file && sh file`), raising `unverified-download-run` to 9 of 9 (was 8 of 9) and `must-report` hits to 31 of 31 (was 30 of 31); all Trivy, Checkov, and real-set counts are unchanged. This update also adds `benchmark/iac/cases/dockerfile/discovery/build/Docker-file.case`, which had been ignored by the repository's `build/` `.gitignore` rule so every tool lost one `discovery` hit. With that file committed, main's Vorda reproduces the earlier numbers exactly.

## Summary

- On the labelled cases, Vorda hits 31 of 31 `must-report` labels, 9 of 10 `debatable` labels, and 40 of 76 `hygiene` labels; `trivy config` hits 12 of 31, 5 of 10, and 38 of 76; `trivy fs` hits 13 of 31, 5 of 10, and 38 of 76; Checkov hits 15 of 31, 3 of 10, and 38 of 76.
- Vorda catches download-then-run scripts, disabled TLS or signature verification, unverified `ADD` of URLs and unpinned git sources, and 40 of 40 image-pinning labels (compared with 2 for Trivy and 1 for Checkov); it prints 0 planted credential values (Trivy's JSON prints 4 and Checkov's prints 3).
- Vorda misses a builder-only `ENV NPM_TOKEN=` case, and it has no rules for missing `HEALTHCHECK` (35 of the 76 hygiene labels, which Trivy and Checkov all hit) or `apt-get update` alone.
- On labelled cases, Vorda has 0 false alarms on labels and 3 unlabelled findings (root user on non-last build targets, counted as false alarms); Trivy has 7 false alarms in both runs (5 on non-secret names and 2 from scanning template or vendored files); Checkov has 5 false alarms on the rule cases (`ADD vendor.tar.gz` and four remote-URL `ADD` lines, all reported as "use COPY") plus 1 from reading `Dockerfile.j2` (6 in all).
- Across the 320 unlabelled real files, Vorda reports findings in 280 files, Trivy in 313, and Checkov in 302; the gap comes from missing `HEALTHCHECK` (no Vorda rule), vendored folders Vorda skips, and base images or users set by build arguments with no default, which Vorda lists as unchecked; hand-reading disagreements confirms real download-then-run installs and unverified remote `ADD` instructions found only by Vorda.

## Labelled cases

The tables below are printed by `score.py`.

### run-as-root (stage; 6 to report, 27 not to report, 2 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 6 | 0 | 3 | 0 |
| trivy-config | 4 | 2 | 0 | 1 |
| trivy-fs | 4 | 2 | 0 | 1 |
| checkov | 3 | 3 | 0 | 1 |

### secret-in-image (line; 7 to report, 7 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 6 | 1 | 0 | 0 |
| trivy-config | 5 | 2 | 5 | 0 |
| trivy-fs | 6 | 1 | 5 | 0 |
| checkov | 3 | 4 | 0 | 0 |

### unverified-remote-source (line; 2 to report, 2 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 2 | 0 | 0 | 0 |
| trivy-config | 0 | 2 | 0 | 0 |
| trivy-fs | 0 | 2 | 0 | 0 |
| checkov | 0 | 2 | 0 | 0 |

### unverified-download-run (line; 9 to report, 2 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 9 | 0 | 0 | 0 |
| trivy-config | 0 | 9 | 0 | 0 |
| trivy-fs | 0 | 9 | 0 | 0 |
| checkov | 0 | 9 | 0 | 0 |

### verification-disabled (line; 8 to report, 3 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 8 | 0 | 0 | 0 |
| trivy-config | 0 | 8 | 0 | 0 |
| trivy-fs | 0 | 8 | 0 | 0 |
| checkov | 6 | 2 | 0 | 0 |

### image-not-pinned (line; 40 to report, 10 not to report, 3 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 40 | 0 | 0 | 2 |
| trivy-config | 2 | 38 | 0 | 0 |
| trivy-fs | 2 | 38 | 0 | 0 |
| checkov | 1 | 39 | 0 | 1 |

### sudo-in-build (line; 1 to report, 2 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 1 | 0 | 0 | 0 |
| trivy-config | 1 | 0 | 0 | 0 |
| trivy-fs | 1 | 0 | 0 | 0 |
| checkov | 1 | 0 | 0 | 0 |

### ssh-exposed (line; 2 to report, 1 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 2 | 0 | 0 | 0 |
| trivy-config | 1 | 1 | 0 | 0 |
| trivy-fs | 1 | 1 | 0 | 0 |
| checkov | 1 | 1 | 0 | 0 |

### add-where-copy-works (line; 2 to report, 1 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 2 | 0 | 0 | 0 |
| trivy-config | 2 | 0 | 0 | 0 |
| trivy-fs | 2 | 0 | 0 | 0 |
| checkov | 2 | 0 | 5 | 0 |

### no-healthcheck (file; 35 to report, 0 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 35 | 0 | 0 |
| trivy-config | 35 | 0 | 0 | 0 |
| trivy-fs | 35 | 0 | 0 | 0 |
| checkov | 35 | 0 | 0 | 0 |

### package-update-alone (line; 1 to report, 4 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 0 | 1 | 0 | 0 |
| trivy-config | 1 | 0 | 0 | 0 |
| trivy-fs | 1 | 0 | 0 | 0 |
| checkov | 1 | 0 | 0 | 0 |

### discovery (file; 4 to report, 3 not to report, 0 unknown)

| Tool | Hits | Misses | False alarms | Unknown reported |
|---|---|---|---|---|
| vorda | 4 | 0 | 0 | 0 |
| trivy-config | 4 | 0 | 2 | 0 |
| trivy-fs | 4 | 0 | 2 | 0 |
| checkov | 3 | 1 | 1 | 0 |

### By strength tier (all scored families)

| Tool | must-report hits | debatable hits | hygiene hits | False alarms on labels | Unlabelled findings |
|---|---|---|---|---|---|
| vorda | 31 of 31 | 9 of 10 | 40 of 76 | 0 | 3 |
| trivy-config | 12 of 31 | 5 of 10 | 38 of 76 | 7 | 0 |
| trivy-fs | 13 of 31 | 5 of 10 | 38 of 76 | 7 | 0 |
| checkov | 15 of 31 | 3 of 10 | 38 of 76 | 2 | 4 |

### Rules with no taxonomy family (not scored)

- vorda: none
- trivy-config: DS-0014 1, DS-0019 1, DS-0029 6
- trivy-fs: DS-0014 1, DS-0019 1, DS-0029 6
- checkov: none

### Runs and leaks

- vorda: exit 3
- trivy-config: exit 0
- trivy-fs: exit 0
- checkov: exit 1
- vorda: planted credential values printed 0 times
- trivy-config: planted credential values printed 4 times
- trivy-fs: planted credential values printed 4 times
- checkov: planted credential values printed 3 times

## Real Dockerfiles (unlabelled)

Files with any finding: vorda 280, trivy-config 313, trivy-fs 313, checkov 302
| Family | vorda | trivy-config | trivy-fs | checkov |
|---|---|---|---|---|
| (no family) | 0 | 61 | 61 | 3 |
| add-where-copy-works | 39 | 41 | 41 | 82 |
| image-not-pinned | 319 | 0 | 0 | 95 |
| no-healthcheck | 0 | 309 | 309 | 297 |
| package-update-alone | 0 | 2 | 2 | 0 |
| run-as-root | 230 | 233 | 233 | 225 |
| secret-in-image | 6 | 24 | 24 | 2 |
| sudo-in-build | 0 | 0 | 0 | 1 |
| unverified-download-run | 5 | 0 | 0 | 0 |
| unverified-remote-source | 36 | 0 | 0 | 0 |
| verification-disabled | 1 | 0 | 0 | 10 |
Places found by one tool and by neither other tool's rules of that family (a place is a file and
line for `line` families, a file for `stage` and `file` families):
- only vorda: image-not-pinned 263, run-as-root 5, unverified-download-run 5, unverified-remote-source 36
- only trivy-fs: no-healthcheck 15, package-update-alone 2, run-as-root 1, secret-in-image 17
- only checkov: add-where-copy-works 42, image-not-pinned 39, no-healthcheck 3, run-as-root 2, secret-in-image 2, sudo-in-build 1, verification-disabled 9
Inline ignore comments in the real files: trivy:ignore 0, checkov:skip 0
Vorda errors: 5, skipped files: 4, unchecked values: 101
- vorda: exit 3
- trivy-config: exit 0
- trivy-fs: exit 0
- checkov: exit 1

## What the misses and false alarms are

- **Vorda misses**: `ENV NPM_TOKEN=` with a placeholder-looking value in a builder stage only (`debatable`; Vorda checks secret names only in the final stage chain), `apt-get update` alone (no Vorda rule), and missing `HEALTHCHECK` (no Vorda rule).
- **Vorda unlabelled findings (3, counted as false alarms)**: `root-user` reported on stages that are build targets but not the last stage (two in `images/tags`, one in `images/arg-base`). Vorda checks every stage that nothing else builds on at lower severity, while the taxonomy names only the last stage.
- **Trivy misses (`trivy config` and `trivy fs`)**: all 9 download-then-run cases (no rule for this pattern), all 8 cases where TLS or signature checks are turned off, 2 `ADD` cases (a URL with no checksum and an unpinned git `ADD`), `USER ${RUN_AS}` where the `ARG` defaults to root, a last stage with no `USER` after a builder stage set one (Trivy reads the last `USER` anywhere in the file), `EXPOSE 20-25` (a port range containing 22), and 38 of 40 unpinned images (Trivy flags only missing tags or `latest`). `trivy config` also misses the GitHub token in a `git clone` URL; `trivy fs` finds it.
- **Trivy false alarms (7 in each run: 5 on labels plus 2 discovery)**: secret-like names that are not secrets (`PASSWORD_FILE=/run/secrets/...`, `TOKEN_URL=` set to a URL, `API_KEY_HEADER=X-Api-Key`, `SECRET_ENABLED=true`, and `ARG CACHE_KEY=v3`), plus scanning `Dockerfile.j2` (a template) and `node_modules/pkg/Dockerfile` (vendored).
- **Checkov misses**: all 9 download-then-run cases, 2 `ADD` cases (URL and git), `USER 0:0`, `USER ${RUN_AS}` with a root default, a last stage with no `USER` after a builder `USER`, `ARG DB_PASSWORD=hunter2` and the `ENV` copying it, `ARG NPM_TOKEN` with no default, `EXPOSE 20-25`, 39 of 40 unpinned images (Checkov flags only missing tags or `latest`), files named `Containerfile` (not read), and 2 of 8 verification cases (`GOSUMDB=off` and git `sslVerify` false).
- **Checkov false alarms (5 on rule cases plus 1 discovery, 6 in all)**: flags `ADD vendor.tar.gz` (a local tar archive that `ADD` unpacks) and the four remote-URL `ADD` lines in `fetch/add-url` (remote fetches, not local copies) as "use COPY", and reads `Dockerfile.j2`.
- **Credential leaks and run times**: Vorda printed the planted credential values 0 times, while Trivy's JSON printed them 4 times and Checkov's printed them 3 times because both include matching source lines in their JSON output. Run times are not compared here: they varied several-fold between runs with the load on the test machine (`runs.txt` in each run folder has them).

## Real Dockerfiles: hand-read disagreements

- Across the 320 real build files, Vorda reported findings in 280 files, Trivy in 313, and Checkov in 302. Of the 36 files Trivy flags and Vorda does not, 9 have only `HEALTHCHECK` or unscored findings, 9 are in vendored folders Vorda skips, and 18 have scored findings, mostly a root user where Vorda left a base image set by a build argument with no default as unchecked, plus 2 files Vorda could not parse. Against Checkov the split is 1, 8 and 28. The real files hold no `trivy:ignore` or `checkov:skip` comments, and the fetched files include no tool config.
- Vorda could not check 5 files (invalid test fixtures in buildkit's parser tests and a Kubernetes file with a template placeholder instruction), skipped 4 vendored folders (9 files), and listed 101 values it could not resolve offline (images and users from build arguments with no default) as unchecked instead of guessing.
- Findings reported only by Vorda were all read and confirmed real: 5 download-and-run installs (4 `curl ... | bash` and 1 that saves the download and runs it; including a NodeSource setup script and an AI tool installer), 36 `ADD` instructions pulling URLs with no checksum, and 263 image references pinned to a version tag without a digest.
- Findings reported only by Checkov: 39 `FROM $BASEIMAGE` style lines where the image comes from a build argument with no default (Vorda lists these as unchecked), 42 remote-URL `ADD` instructions reported as "use COPY" (Vorda reports them as unverified remote sources), 9 `apk index --allow-untrusted` lines in nginx images (indexing locally built packages that the same `RUN` then signs, not turning off install verification), 1 `apk add ... sudo` (installing `sudo`, not running it), and 2 secret alarms on `"test"` and a tokenizer name.
- Findings reported only by Trivy: 17 secret-name alarms that on reading are mostly not secrets (`GPG_KEY` and `*_KEY_FINGERPRINT` values holding public key fingerprints, `ENV AWS_ACCESS_KEY_ID=$aws_access_key_id` referencing a build argument, and multi-line `ENV` blocks) and 2 `apt-get update` alone findings.
- Root user counts are close across all three tools (Vorda 230 findings, Trivy 233, Checkov 225); Vorda also reports 5 files where a non-last build target runs as root.

## Rules Vorda does not have

Real-set finding counts for rules present in Trivy or Checkov with no Vorda counterpart:

- **Trivy**: no `HEALTHCHECK` (309), `RUN cd` instead of `WORKDIR` (36), `apt-get` without `--no-install-recommends` (15), `apk add` without `--no-cache` (5), both `wget` and `curl` (3), `apt-get update` alone (2), `COPY` with more than two arguments not ending in `/` (1), relative `WORKDIR` (1).
- **Checkov**: no `HEALTHCHECK` (297), `apt` instead of `apt-get` (2), relative `WORKDIR` (1).

These are build-hygiene checks rather than direct security risks. Teams that want them still need Trivy or Checkov today.

## Limits of this benchmark

- One labeller wrote all labels and assigned the strength tiers, so both reflect a single set of judgments.
- The labelled case corpus was written by the Vorda maintainers, which may favour patterns Vorda already handles; the look-alike cases and the real repository set are included to test for that bias.
- The real set of 320 files is unlabelled, and only disagreements between tools were read by hand.
- Trivy ran with its embedded checks (`--skip-check-update`) rather than the moving online bundle so runs remain offline and reproducible.
- Kubernetes manifests and Terraform configurations are not covered yet.
