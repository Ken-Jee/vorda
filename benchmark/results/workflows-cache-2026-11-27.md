# Workflows benchmark: cache-poisoning (2026-11-27)

## Setup

`vorda workflows` was tested against zizmor `1.33.1` (sha256-pinned in `benchmark/tools.json`) with all audits enabled and offline (`--offline --no-config --no-ignores`, no token, network blocked with `unshare -rn`). zizmor ran once under the `default` persona and once under the `auditor` persona. Vorda ran once.

A new `cache-poisoning` case group adds 11 workflow files:

- `release-tags.yml`: tag push with 30 steps across cache actions, versions, SHA pins with and without comments, `lookup-only`, `actions/cache/save`, `actions/cache/restore`, and `setup-buildx` with and without `version:`.
- `release-event.yml`: `release` event with `setup-java`, `setup-ruby`, an `if:` false on tags, `lookup-only` set by a tag expression, an `inputs` value, `setup-gradle`, `sccache`, and a job whose `if:` excludes `release`.
- `release-branch.yml`: `push` to `release/**`.
- `ci.yml`: `push` to `main` and pull requests, plus `docker/build-push-action` with `push: false`.
- `publish-pypi.yml`: `workflow_dispatch` with a build job that the PyPI publish job needs and a lint job it does not.
- `npm-publish.yml`: `push` to `main` with `npm publish`, a `--dry-run` job, and an image push.
- `cache-modes.yml`: tag release with `none`, `write-only`, and `read` jobs.
- `pr-target.yml`: workflow-level `write` with `read` and `write-only` job overrides.
- `after-ci.yml`: `workflow_run` with `read`.
- `comments.yml`: `issue_comment` with a reusable workflow call job set to `write`.
- `nightly.yml`: `schedule` and `push` with `write` (not reported).

Two fresh independent labellers each saw only these case files and the written rules, never the code. They agreed on all 72 labels: 25 to report, 44 not to report, and 3 not knowable offline (`setup-node` v5 with no `cache:` input, `setup-go` by SHA with no comment, and `setup-go` with `cache: ${{ inputs.cache }}`). The benchmark now has 362 labels in total, up from 290.

## Results

Scores are hits/misses/false alarms.

| Rule | Labels (to report) | Vorda | zizmor default | zizmor auditor |
| --- | --- | --- | --- | --- |
| `cache-poisoning` | 72 (25) | 25/0/0 | 22/3/6 | 22/3/6 |

Both tools report all 3 not-knowable lines (Vorda reports them at `medium`). All other rule families are unchanged: pinning 34/0/0, `dangerous-triggers` 16/0/0, `excessive-permissions` 7/0/0, `template-injection` 38/0/6, `bot-conditions` 10/0/0, `unsound-condition` 7/0/0, `unsound-contains` 5/0/0, `unsound-ternary` 5/0/0, `github-env` 14/0/0, and `artipacked` 9/0/0. zizmor is unchanged on all other families as well.

## Misses and false alarms

Vorda has no misses and no false alarms on `cache-poisoning`.

zizmor misses 3 cases:

- `npm-publish.yml` line 14: `cache: npm` in the job that runs `npm publish`.
- `publish-pypi.yml` line 11: `cache: pip` in the build job that the PyPI publish job needs.
- `release-tags.yml` line 55: `actions/cache/restore`.

zizmor has 6 false alarms:

- `cache-modes.yml` line 17: job with `cache-mode: write-only`, which never restores.
- `release-event.yml` line 36: step whose `if:` is false on tag refs.
- `release-event.yml` line 53: job whose `if:` excludes `release`.
- `release-tags.yml` lines 16 and 76: `setup-go` v3, which does not cache by default.
- `release-tags.yml` line 26: `setup-node` v4, which does not cache by default.

## Real repositories

The corpus has 15 public repositories pinned by commit, with 518 workflow files and 0 errors. On `cache-poisoning`, Vorda reports 51 places and zizmor reports 75. There are 24 Vorda-only places and 48 zizmor-only places. Every disagreement was read by hand with a script that prints each step.

Only Vorda (24):

- 22 `actions/cache/restore` steps in releasing jobs: 18 in `facebook/react` `runtime_build_and_test.yml` (runs on pushes to `releases/**`), 3 in `vercel/next.js` `build_and_deploy.yml` (runs on tag pushes), and 1 in `facebook/react` `devtools_cdt_mcp_publish.yml` (a manual workflow whose job runs `npm publish`).
- 2 `medium` places in `microsoft/vscode` `component-fixtures.yml` (pushes to `release/*`): `actions/setup-node` v7.1.0 with no `cache:` input reached through YAML aliases, where caching depends on that repository's `package.json`.

Only zizmor (48):

- 28 steps in `denoland/deno` `ci.generated.yml` whose `if:` includes `!startsWith(github.ref, 'refs/tags/')`, so they never run in its tag-push releases.
- 20 `actions/setup-node@v4` steps with no `cache:` input in `facebook/react` `runtime_build_and_test.yml`, where automatic caching did not exist before v5.

All 48 zizmor-only places are false alarms. Real-repository results for all other families are unchanged.

## Compared with zizmor

Both tools match the zizmor `1.33.1` list of cache actions and publishing actions, and both flag `cache-mode: write` or `write-only` on `pull_request_target`, `workflow_run`, and `issue_comment` triggers.

What Vorda does that zizmor does not:

- Reads action versions from tags or SHA comments: `actions/setup-go` caches by default only from v4, `actions/setup-node` without a `cache:` input only from v5, and `astral-sh/setup-uv` by default before v10.
- Treats `actions/cache/restore` as restoring and `actions/cache/save` as not restoring.
- Skips jobs with `cache-mode: write-only` when checking cache restores.
- Evaluates `if:` conditions (`true`, `false`, `!`, `&&`, `||`, `startsWith(github.ref, ...)`, and `==`/`!=` on `github.ref_type` or `github.event_name`) to skip jobs or steps that are false in every release run when every release run is a tag push or a `release` event, unless the job publishes or is needed by a publishing job in other runs.
- Does not count `docker/build-push-action` with `push: false` (or without `push:`) as publishing.
- Counts publishing `run:` commands (`npm publish`, `cargo publish`, `twine upload`, `gh release create`, `docker push`, and related commands, excluding `--dry-run` and comments) and treats jobs needed through `needs:` (directly or through other jobs) by a publishing job as releasing.
- Reports `medium` when caching is decided by an expression, an unknown version (a SHA with no comment), or `package.json` (`actions/setup-node` v5+ automatic caching).

What zizmor does that Vorda does not:

- Auto-fix support.
- Inline ignore comments in workflow files.

Vorda does not check composite actions (their trigger belongs to the caller), the contents of `package.json`, or caches restored by other actions or scripts.

## Artipacked fixes

For `actions/checkout`, a full commit SHA with a major-only version comment such as `# v6` now counts as that major version. `actions/checkout@SHA # v6` is treated as v6 (token stored outside the workspace) and no longer causes a `high` false alarm when the workspace is uploaded with hidden files. The upload side still requires a full `# vX.Y.Z` comment because its hidden-files cut-off (`v4.4.0`) is inside the v4 line.

The `artipacked` benchmark case file `actions/build/action.yml` was labelled in an earlier change but never committed because `.gitignore` drops `build/` folders. It is now force-added, restoring the complete labelled `artipacked` set (Vorda moves from 8/1/0 without it back to 9/0/0 with it).

## Caveats

- The 11 `cache-poisoning` case files were written by the same author who implemented the rule (home-field).
- 72 labels is a small set, and Vorda's rules and the labelling rules were written together.
- Each tool ran once.
- `cache-mode:` is new on GitHub and does not appear in any of the 15 real repositories, so the write-mode checks are tested only on the labelled cases.
- Hostile input check: a 1 MB file of 2,000 jobs reusing one 300-name `needs:` list and one 500-step list through YAML aliases, plus a release with 30,000 cache steps, ends with exit 2 ("needs too much work to check") in about 0.2 seconds.
