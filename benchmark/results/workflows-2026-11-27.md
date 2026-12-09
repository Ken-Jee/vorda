# Workflow template-injection benchmark, 2026-11-27

This run compares Vorda 0.2.1 (from this branch) and zizmor 1.33.1 (pinned by SHA-256 in `benchmark/tools.json`) on Linux x86_64, offline, for the new `template-injection` rule only (earlier rules are in `workflows-2026-11-26.md`). zizmor ran with `--offline --no-config --no-ignores`, no token and `unshare -rn` network isolation. The new labelled group `benchmark/workflows/cases/injection/` holds 25 workflow files and 1 composite action, with 48 labels (21 to report, 27 not to report) written by a third, separate labeller that saw only those case files and GitHub's script-injection guidance (from what it knew, with no web access). `benchmark/workflows/labels.json` now has 161 labels in total. To reproduce, set `BENCH_HOME` outside any git checkout, run `benchmark/setup-tools.sh`, set `VORDA_BIN` and run `benchmark/workflows/run.sh`; set `REAL_DIR` to a folder filled by `fetch-real.py repos.txt DIR` for the real-repository pass. This report holds counts only, never a token.

## Labelled cases

48 labels: 21 to report, 27 not to report. Both zizmor personas refuse the `invalid-refs` group as before, which has no injection labels.

| Tool | Hits (of 21) | Misses | False alarms | Refused groups |
|---|---|---|---|---|
| Vorda 0.2.1 | 21 | 0 | 5 | none |
| zizmor 1.33.1 default | 20 | 1 | 9 | invalid-refs |
| zizmor 1.33.1 `--persona auditor` | 20 | 1 | 19 | invalid-refs |

Misses and false alarms:

- zizmor (default and `--persona auditor`) misses 1 case: the step reused through a YAML alias (`anchor.yml` line 12). Vorda had 0 misses.
- Vorda false alarms (5): two `workflow_dispatch` inputs (Vorda severity `low`), two label names (`low`), and an issue title in a workflow that only runs on `schedule` (`medium`).
- zizmor default false alarms (9): the same 5, plus a user login, `vars`/`matrix`/`runner` values, a step output and `github.ref_name`.
- zizmor `--persona auditor` false alarms (19): adds booleans from `contains()`, comparisons and `!`, numbers, and a literal `env:` value.

## Real repositories

An unlabelled offline pass checked the same 15 public repositories as before (518 files, no file over the work limit, 0 errors). Vorda reported 46 places and zizmor default reported 153.

- Only Vorda (1): a `workflow_call` string input (`inputs.device`) pasted into a script.
- Only zizmor (108, all reviewed by hand): `steps.*.outputs` values (not checked by Vorda yet), `env.*` values that Vorda followed to fixed text, `matrix`, `needs` and `runner` values, `github.actor`, `github.workspace` and `github.token`, SHA fields, comparisons, and `github.event.inputs` of `choice` inputs. None is text someone outside the repository can set.

Before the input-type and `fork` fixes, Vorda had 33 only-Vorda places, all `boolean`, `number` or `choice` inputs or the boolean `head.repo.fork`; the fix removed them.

## Compared with zizmor

- Where Vorda is stronger: grades severity by trigger (zizmor does not), follows `env:` to its source instead of flagging every `env.*`, skips typed inputs (`boolean`, `number` and `choice`), and catches alias reuse.
- Where Vorda is weaker: zizmor also checks `steps.*.outputs`, `matrix`, and more action inputs as sinks.

## Step outputs, job outputs and two-hop env

This re-run covers this branch (step and job outputs, two-hop `env:`, capitalised `Script:` and the three known actions) on top of the earlier `vorda workflows` fixes now on `main`. It compares Vorda 0.2.1 built from this branch (merged with current `main`) against zizmor 1.33.1 offline, using the same setup as above. The labelled `template-injection` group now holds 32 files (six new cases: `step-output-run.yml`, `step-output-heredoc.yml`, `step-output-action.yml`, `job-output.yml`, `env-two-hop.yml` and `script-capital.yml`) with 58 labels (27 to report, 31 not to report). The 10 new labels were written by another separate labeller that saw only those six files, bringing `benchmark/workflows/labels.json` to 171 labels.

| Tool | Hits (of 27) | Misses | False alarms | Refused groups |
|---|---|---|---|---|
| Vorda 0.2.1 | 27 | 0 | 5 | none |
| zizmor 1.33.1 default | 25 | 2 | 12 | invalid-refs |
| zizmor 1.33.1 `--persona auditor` | 25 | 2 | 23 | invalid-refs |

Misses and false alarms:

- Vorda has 0 misses and the same 5 false alarms as before (two `workflow_dispatch` inputs, two label names and an issue title in a `schedule`-only workflow).
- zizmor misses (both personas, 2): the step reused through a YAML alias (`anchor.yml` line 12, as before) and the capitalised `Script:` input of `actions/github-script` (`script-capital.yml` line 10). Both personas refuse the `invalid-refs` group as before.
- New zizmor false alarms from the six cases (both personas): a step output set to the fixed text `3` (`step-output-run.yml` line 14), a job output that is the pull request number (`job-output.yml` line 21) and an `env:` value that reads another `env:` holding the fixed word `release` (`env-two-hop.yml` line 15). `--persona auditor` also flags the pull request number in `job-output.yml` line 15.

The other rule families are unchanged on this run (Vorda hits/misses/false alarms): pinning 34/0/0, `dangerous-triggers` 16/0/0 and `excessive-permissions` 7/0/0.

Real repositories (same 15 public repositories, 518 files, 0 errors): Vorda now reports 50 `template-injection` places (46 before) and zizmor default reports 153. Only Vorda: 1 place (the `workflow_call` string input `inputs.device`, as before). Only zizmor: 104 (108 before). The 4 new Vorda places are all real: two Grafana workflows (`pr-mt-service-compatibility.yml` lines 110 and 113, `pr-unified-storage-compatibility.yml` lines 104 and 107) paste `tj-actions/changed-files` `*_all_changed_files` outputs (file names from the pull request) into `run:` under `pull_request`. The remaining only-zizmor places are the kinds listed above (outputs of other actions, `env.*` values that hold fixed text, `matrix`, `needs` and `runner` values, `github.actor`, `github.workspace`, `github.token`, SHA fields, comparisons and `choice` inputs); none is text someone outside the repository can set.

The earlier "Where Vorda is weaker" note about `steps.*.outputs` is now covered; zizmor still checks `matrix` values and more action inputs as sinks.

The run was repeated after follow-up fixes (4-read limit, narrower action outputs, whole-word heredoc end). Every number above is the same for both the labelled cases and the real repositories.
