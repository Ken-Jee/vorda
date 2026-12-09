# Workflows benchmark: known-vulnerable-actions (2026-11-28)

## Setup

A live `vorda db update --ecosystem "GitHub Actions"` on 2026-11-28 fetched 63 advisories. Vorda was run at this branch's head with and without that database.

## zizmor's own tests

- `known-vulnerable-actions` test (from zizmor's integration-test snapshots, which zizmor runs online): `shivammathur/setup-php@accd6127cb78bee3e8082180cb391013d204ef9f # 2.37.0` at line 17 expects `GHSA-5wxr-w449-57cm` and `GHSA-pqwm-q9pv-ph8r`. Vorda finds both (basis `pin-comment`, `medium`). Offline zizmor finds neither, because this audit needs the network.
- Three `--fix` tests for `actions/download-artifact` (`GHSA-cxww-7g56-2vh6`, fixed in `4.1.3`; not in the scorecard answer key because they test `--fix`):
  - `actions/download-artifact@v4.0.0`: found (basis `tag`).
  - `actions/download-artifact@7a1cd3216ca9260cd8022db641d960b1db4d1be4 # v4.0.0`: found (basis `pin-comment`).
  - `actions/download-artifact@7a1cd3216ca9260cd8022db641d960b1db4d1be4` (no comment): listed in `unchecked`, not clear. Online zizmor resolves the commit through GitHub's API.
- Other zizmor test files where zizmor expects none (checked by hand because the scorecard does not count `known-vulnerable-actions` as extras): 1 new flag, `obfuscation.yml` line 19, `github/codeql-action/./init@b8d3...# v2.28.1`, `GHSA-vqf5-2xx6-9wfm` (GitHub's range `>= 2.26.11, < 3.0.0` includes `2.28.1`). It is right by its pin comment; zizmor's test expects nothing there only because that test runs offline.

## Product scorecard

| Suite | Without DB | With DB | Notes |
| --- | --- | --- | --- |
| Workflows area (zizmor, 212 expectations) | 65 / 212 | 66 / 212 | +1 from the `shivammathur/setup-php` test |
| Audits Vorda implements (zizmor) | 65 / 78 | 66 / 79 | Adds `known-vulnerable-actions` |
| Extras counted by scorecard | 10 | 10 | Unchanged |
| KICS GitHub Actions cases | 19 / 29 | 19 / 29 | KICS has no `known-vulnerable-actions` query; 0 new findings |

## Workflow benchmark

Across 414 labels (labelled cases vs zizmor 1.33.1 default and auditor), every family's hits, misses and false alarms are the same with and without the database. There are 0 `known-vulnerable-actions` findings on the labelled cases, 4 refs in `unchecked` and 1 pin in `unverified`.

## Real repositories

Across 15 real public repositories pinned by commit (518 files, 0 errors):

- 0 `known-vulnerable-actions` findings.
- `unchecked` rises from 25 to 125 (100 added action refs: mostly `actions/download-artifact` commit pins with no comment and `actions/download-artifact@v4`, which `GHSA-cxww-7g56-2vh6` leaves unknown).
- 176 commit pins are clear only by their comment (`unverified`).

## Database fix

OSV.dev's GitHub Actions export sometimes leaves a range open (only `introduced`) when GitHub's range has an end but no patched version, keeping that end only in `database_specific.last_known_affected_version_range` (for example `< 3.0.0`). Without closing that bound, `GHSA-vqf5-2xx6-9wfm` (GitHub's range `>= 2.26.11, < 3.0.0` for `github/codeql-action`) read as hitting every v3 release, causing false alarms on `github/codeql-action/init@v3` and `upload-sarif@v3` in `menagerie-of-uses.yml`.

With the fix, a GitHub Actions range that opens and never closes ends where `database_specific.last_known_affected_version_range` says (`< X` as fixed in `X`, `<= X` as last affected `X`). Both `v3` refs in `menagerie-of-uses.yml` are now `unchecked` (unknown), because the `v3` line holds both affected releases (`3.26.11` to `3.28.2`) and fixed releases. The index now keeps that field; a database built before this change keeps the old reading until the next `vorda db update`.

## Caveats

- The 15 real repositories gave 0 true findings to check, so recall rests on zizmor's `known-vulnerable-actions` test, zizmor's three `--fix` tests and Vorda's own tests.
- A pin comment is not checked against the commit.
- 63 advisories is a small set, and OSV.dev's export is Vorda's only source.
- The bound fix applies only to GitHub Actions records; other ecosystems are unchanged.
