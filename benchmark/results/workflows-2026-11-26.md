# Workflow checks benchmark, 2026-11-26

This run compares Vorda 0.2.1 and zizmor 1.33.1 (pinned by SHA-256 in `benchmark/tools.json`) on Linux x86_64, one run each, offline. zizmor ran with `--offline --no-config --no-ignores`, no token and `unshare -rn` network isolation. The labelled corpus in `benchmark/workflows/` has 113 labels written by two separate labellers. The first 56 labels (the pinning groups) are unchanged, written by a labeller that saw only those cases and GitHub's rules, with the ref-less `uses:` case in its own `invalid-refs` group because zizmor refuses a whole run on it. The 57 new labels in `triggers`, `permissions` and `self-repo` were written by a second labeller that saw only those case files and the written rules. When the workflow-level write-scope rule was narrowed so a workflow-level `write` scope counts only when two or more jobs inherit it, that labeller re-judged those labels under the new wording (4 changed from report to not report) and labelled one added case (`permissions/.github/workflows/shared-write.yml`). To reproduce, set `BENCH_HOME` outside any git checkout, run `benchmark/setup-tools.sh`, set `VORDA_BIN` and run `benchmark/workflows/run.sh`; set `REAL_DIR` to a folder filled by `fetch-real.py repos.txt DIR` for the real-repo pass. This report holds counts only, never a token.

## Labelled cases

`score.py` scores each rule family in its own table and only in the groups that have labels for that family: pinning (`unpinned-uses` and `unpinned-images` together) in `actions-meta`, `discovery`, `invalid-refs`, `matrix`, `pins-actions`, `pins-images`, `self-repo` and `yaml-styles`; `dangerous-triggers` in `permissions` and `triggers`; `excessive-permissions` in `permissions`, `self-repo` and `triggers`. A pinning case with no `permissions:` block is not counted against either tool for `excessive-permissions`. A hit is rule family, file and labelled line inside the reported line span.

### Pinning

61 labels: 34 to report, 25 not to report, 2 not knowable offline. The `self-repo` group added 1 to report (a tagged third-party action) and 4 not to report (including `$/` and `./` uses).

| Tool | Hits (of 34) | Misses | False alarms | Refused groups |
|---|---|---|---|---|
| Vorda 0.2.1 | 34 | 0 | 0 | none |
| zizmor 1.33.1 default | 24 | 10 | 0 | invalid-refs |
| zizmor 1.33.1 `--persona auditor` | 29 | 5 | 2 | invalid-refs |

zizmor default misses (10):

- 6 tag-only images (string `container`, `services`, registry with port, `docker://` step, literal matrix values)
- 1 Docker action `runs.image: docker://` with a tag
- 1 starter workflow in `.github/workflow-templates` (zizmor does not check that folder)
- 1 step reached through a YAML alias
- 1 ref-less `uses:` (refused group `invalid-refs`)

zizmor `--persona auditor` misses (5) and false alarms (2):

- Missed the starter workflow, the ref-less `uses:`, the two literal matrix values and the alias use site.
- Its 2 false alarms are the matrix expression line reported twice instead of the value lines, so it would score 31 of 34 if lines were ignored.

### Dangerous triggers

22 labels: 16 to report, 6 not to report.

| Tool | Hits (of 16) | Misses | False alarms | Refused groups |
|---|---|---|---|---|
| Vorda 0.2.1 | 16 | 0 | 0 | none |
| zizmor 1.33.1 default | 6 | 10 | 0 | none |
| zizmor 1.33.1 `--persona auditor` | 6 | 10 | 0 | none |

zizmor default and `--persona auditor` report every `pull_request_target`, `workflow_run` and `issue_comment` trigger (all 6 trigger labels hit), but never the checkout of the event's code. Both missed all 10 checkout labels: `actions/checkout` with `ref` from the pull request head, `github.head_ref`, the merge commit, `refs/pull/N/head`, `workflow_run.head_sha`, `repository` from the head repository, a head SHA passed in `with:` to a reusable workflow, a `gh pr checkout` line and a `git fetch` of `pull/N/head`. Because of that, zizmor cannot tell a labeller that only reads the base branch (Vorda: `low`) from a workflow that builds a fork's code with secrets (Vorda: `high`).

### Excessive permissions

30 labels: 7 to report, 23 not to report.

| Tool | Hits (of 7) | Misses | False alarms | Refused groups |
|---|---|---|---|---|
| Vorda 0.2.1 | 7 | 0 | 0 | none |
| zizmor 1.33.1 default | 7 | 0 | 6 | none |
| zizmor 1.33.1 `--persona auditor` | 7 | 0 | 10 | none |

What the zizmor false alarms are (6 for default, 10 for `--persona auditor`):

- 3 for both personas in `no-block.yml` are a line-span effect, not separate reports: zizmor's workflow-wide "default permissions" finding spans the whole file, so negative labels inside it (a job with its own `permissions:`, `permissions: {}`) fall inside its span.
- 3 for both personas (`release.yml` lines 6 to 8) and 1 more for `--persona auditor` (`labeler.yml` line 5) are workflow-level write scopes that only one job inherits. zizmor reports them (except in a workflow with a single job, for its default persona), while Vorda does not under its narrowed rule, because moving the scope to that one job changes nothing. This is a rule choice, so count it as a difference in policy, not a zizmor error.
- 3 more for `--persona auditor` only: 1 workflow-level `write-all` that every job overrides with its own `permissions:` (`overridden.yml`), and 2 missing-permissions reports in `workflow_call`-only workflows, whose jobs get the calling job's token (GitHub documents that a called workflow can only reduce the caller's permissions).

## Real repositories

An unlabelled offline pass checked 518 workflow files from 15 public repositories, each pinned to a commit in `benchmark/workflows/repos.txt` and fetched by `fetch-real.py`. A place is a file and line. Vorda finished in 0.3 seconds with 0 errors, 25 values listed as `unchecked` and 994 places reported; zizmor default reported 973 places in 5.6 seconds total. Seconds come from one run and vary between runs.

- Only Vorda (41, all reviewed by hand and correct): 36 tag-only images, 3 `docker://` step images with a tag (zizmor's default does not flag a tag), 2 untagged images written as literal matrix values (zizmor reports the expression line instead), and 1 `uses:` of an action in the same repository by another repository path at `@main`, a branch that can move.
- Only zizmor (20): all container images built from expressions such as `${{ inputs.docker-image }}`; 19 are in Vorda's `unchecked` list and the other is the matrix expression line whose literal values Vorda reported.

Before the `$/` fix found by this pass, only Vorda was 161: the first build reported 120 `$/path` `uses:` lines across 6 of the 15 repositories as `unpinned-uses` with ref kind `none`. `$/path` is GitHub's documented self-repository form for actions and reusable workflows in the same repository (GitHub Docs, "Using pre-written building blocks in your workflow", https://docs.github.com/en/actions/writing-workflows/choosing-what-your-workflow-does/using-pre-written-building-blocks-in-your-workflow). It is now treated like `./` and never reported; `rust/tests/workflows_scan.rs` covers a `$/` step and a `$/` reusable workflow call.

On the same 518 files from 15 repositories, the pinning counts above are unchanged (Vorda 994, zizmor 973; only Vorda 41, only zizmor 20), and every disagreement on the two new rules was reviewed by hand:

- `dangerous-triggers`: Vorda reported 50 places and zizmor reported 50, with no disagreement. None of the 15 repositories checks out a fork's code under a dangerous trigger. A first build also reported 4 `git show` and `git commit` lines in one repository that name `github.event.workflow_run.head_sha`. Reading a commit runs none of its code, so `run:` lines now count only git commands that fetch or switch code (`git fetch`, `git checkout`, `git switch`, `git pull`, `git reset`, `git merge`, `git worktree add`) and `gh pr checkout`.
- `excessive-permissions`: Vorda reported 157 places and zizmor reported 184 (zizmor also reports a workflow-wide span next to each job, so its count is higher for the same jobs). Only Vorda (4): 2 workflow-level `id-token: write` scopes in reusable workflows that two jobs inherit, and 2 workflow-level `read-all` blocks. Only zizmor (6): 4 jobs in `workflow_call`-only workflows with no `permissions:` (Vorda leaves these to the calling workflow), and 2 workflow-level write scopes that only one job inherits (Vorda's narrowed rule).

## Compared with zizmor

Checked 2026-11-26 against the zizmor audits page (https://docs.zizmor.sh/audits/) and usage page (https://docs.zizmor.sh/usage/). For actions, both tools want a full commit SHA (zizmor's default since v1.20.0).

- Where Vorda is stricter: `docker://` step refs (wants `@sha256:`; zizmor accepts a tag) and tag-only images in zizmor's default persona. Vorda also checks `services` images, Docker action `runs.image`, literal matrix values and starter workflows. For `dangerous-triggers`, it also detects checkouts of the event's code and sets severity by guard (`if:` limiting the job or step to branches of this repository lowers it to `medium`).
- Where Vorda is weaker: no per-owner pin policy file, no network checks (impostor commits, stale refs, known-vulnerable actions) and no SARIF output yet. For `dangerous-triggers`, artifact downloads from the triggering run and values passed through `env:` or step outputs are not followed. Template injection and zizmor's other audits come in later slices.
