# Workflows benchmark: github-env and artipacked (2026-11-27)

## Setup

Compared `vorda workflows` with zizmor 1.33.1 (the current release). Both tools ran all audits offline with `--no-config --no-ignores`, no token, and network blocked via `unshare -rn`.

Added two new case groups:

- `github-env` (6 files): `workflows/pr-target.yml`, `workflows/after-ci.yml` (`workflow_run` reading a downloaded artifact), `workflows/windows.yml` (PowerShell and cmd), `workflows/comments.yml` (`issue_comment`), `workflows/pull-request.yml` (plain `pull_request`), and `actions/setup-tool/action.yml` (composite action). Labelled for `github-env` and `template-injection`.
- `artipacked` (4 files): `workflows/build.yml`, `workflows/release.yml`, `workflows/split.yml`, and `actions/build/action.yml`. Covers `upload-artifact` versions before and after v4.4.0 (hidden files skipped from v4.4.0), `include-hidden-files: true`, SHA pins with and without a version comment, checkout v6, checkout `path:`, uploads before the checkout or in another job, `upload-pages-artifact`, globs, and path lists.

Two independent labellers each saw only these case files and the written rules. The second ran after one fact was added to the rules: GitHub logins hold only letters, digits, and hyphens, so they cannot carry text, matching the earlier workflow labels. The two labellers disagreed on 2 lines, and a third fresh labeller decided by majority of three:

- `pr-target.yml` line 37 (a `${{ }}` title inside a shell comment line, `template-injection`): not to report.
- `release.yml` line 36 (SHA-pinned checkout and upload with no version comment, `artipacked`): report.

This added 69 new labels, raising the total from 221 to 290. Table counts are hits/misses/false alarms.

## Results

| Rule | Labels (to report) | Vorda | zizmor default | zizmor auditor |
| --- | --- | --- | --- | --- |
| `github-env` | 32 (14) | 14/0/0 | 12/2/12 | 12/2/12 |
| `artipacked` | 21 (9) | 9/0/0 | 9/0/8 | 9/0/9 |
| `template-injection` (all groups) | 74 (38) | 38/0/6 | 36/2/14 | 36/2/28 |

## Misses and false alarms

### `github-env`

zizmor missed 2 lines:

- `comments.yml` line 13 (`issue_comment` comment body; zizmor checks only `pull_request_target` and `workflow_run`).
- `pr-target.yml` line 33 (a `{ ... } >> "$GITHUB_ENV"` group writing the pull request body).

zizmor produced 12 false alarms on writes of fixed text that it reports anyway: literals (`pr-target.yml` lines 23 and 26, `windows.yml` lines 13 and 20), a pull request number (`pr-target.yml` line 24), a run id (`after-ci.yml` line 26), the runner's `$HOME` path (`pr-target.yml` line 25), a base branch name (`pr-target.yml` line 20), runner paths in the composite action (`action.yml` lines 14 and 20), a login (`windows.yml` line 24), and one read (`windows.yml` line 21). Some of these come from zizmor reporting a whole `run:` block as one span, so one finding covers several labelled lines.

### `artipacked`

Both tools find every leak. zizmor produced 8 default false alarms:

- Every checkout without `persist-credentials: false` reported at `medium` even with no upload of `.git` (`build.yml` lines 28 and 45, `release.yml` lines 70 and 77, `split.yml` line 9).
- Checkout v6 with an upload reported at `medium` (`release.yml` line 44; from v6 the token is not stored in `.git`).
- Uploads that skip hidden files reported at `high` (`release.yml` line 11 with `upload-artifact@v4`, `release.yml` line 28 with a SHA commented `# v4.6.2`).

The auditor persona adds 1 false alarm on `release.yml` line 82 (`persist-credentials: true` with no upload). This difference from zizmor is deliberate. Vorda reports `artipacked` only when a later `actions/upload-artifact` step in the same job uploads `.git` with hidden files, while zizmor also reports every `actions/checkout` without `persist-credentials: false`. Because `vorda workflows` exits 3 on any unaccepted finding and has no separate note level, reporting a stored token alone would fail most CI runs for checkouts that leak nothing.

zizmor also reports two real leaks only at `medium` (the `**` glob in `build.yml` line 64 and the checkout `path:` folder in `release.yml` line 52), because it does not know they upload `.git`. Scoring counts them as hits since it matches lines, not severities.

### `template-injection`

The new `github-env` group adds 16 labels (11 to report). On this group, Vorda scored 11/0/1 and zizmor default scored 11/0/2.

Vorda's new false alarm is `pr-target.yml` line 37 (a title inside a shell comment). zizmor also reports `pr-target.yml` line 37 and the login on `windows.yml` line 24.

Vorda now follows `${{ env.NAME }}` to an earlier step's `GITHUB_ENV` write (`after-ci.yml` line 30, `pull-request.yml` line 14). zizmor reports both as `low`.

## Caveats

The rule authors wrote the cases, so gaps such as `issue_comment`, the `{ ... }` group, and `upload-artifact` versions are home-field. Label counts are small (32 and 21). Each tool ran once.

## Real repositories

Ran against the same 15 public repositories pinned by commit (518 files, 0 errors, no labels):

- `github-env`: Vorda reported 0 places; zizmor reported 8. All 8 were read by hand and write values set by the runner. Six in `home-assistant/core` (`check-requirements.lock.yml` and `quality-scale-reviewer.lock.yml`) write `GH_HOST` built from `GITHUB_SERVER_URL`, and 2 write `RUNNER_TOOL_CACHE` from `runner.tool_cache`. Those workflows carry `zizmor: ignore[github-env]` comments stating the value is not user input, which `--no-ignores` bypasses. A first Vorda run reported the 6 `GH_HOST` writes as `medium` (unchecked) because `GH_HOST="${GH_HOST#http://}"` reads its own earlier value. Vorda now skips a variable's own name inside its assignment.
- `artipacked`: Vorda reported 0 places; zizmor reported 240 findings on 205 places, all `medium` with no upload (zizmor's stored-token note). zizmor found no checkout paired with an upload, so neither tool found a leak.
- `template-injection`: unchanged (Vorda 50 places, zizmor 153).

## Unchanged families

- `pinning`: 34/0/0
- `dangerous-triggers`: 16/0/0
- `excessive-permissions`: 7/0/0
- `bot-conditions`: 10/0/0
- `unsound-condition`: 7/0/0
- `unsound-contains`: 5/0/0
- `unsound-ternary`: 5/0/0
