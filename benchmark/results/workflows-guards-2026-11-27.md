# Workflows benchmark: guard and ternary rules (2026-11-27)

## Setup

Compared `vorda workflows` with zizmor 1.33.1 (the current release), running all audits offline with `--no-config --no-ignores`.

Added a new `guards` case group with 7 files: `automerge.yml`, `bot-calls.yml`, `bot-pr.yml`, `conditions.yml`, `contains.yml`, `ternary.yml` and `actions/setup/action.yml`. Cases come from zizmor's docs and test files and from real workflows (Prometheus and Grafana bot checks, Ruff `if: |` blocks).

An independent labeller saw only those 7 files and the written rules and produced 50 labels, raising the total from 171 labels to 221. Table counts are hits/misses/false alarms.

## Guard and ternary results

| Rule | Labels (to report) | Vorda | zizmor default | zizmor auditor |
| --- | --- | --- | --- | --- |
| `bot-conditions` | 16 (10) | 10/0/0 | 7/3/0 | 7/3/0 |
| `unsound-condition` | 13 (7) | 7/0/0 | 7/0/0 | 7/0/0 |
| `unsound-contains` | 11 (5) | 5/0/0 | 5/0/0 | 5/0/0 |
| `unsound-ternary` | 10 (5) | 5/0/0 | 5/0/0 | 5/0/0 |

## Misses and caveat

Vorda had 0 misses and 0 false alarms on `guards`.

zizmor missed 3 cases in both default and auditor modes: the `startsWith`, `contains` and `endsWith` actor checks in `bot-calls.yml` (lines 9, 11 and 13). zizmor only matches `==` for `bot-conditions`, while Vorda also matches those three functions.

Caveat: those cases were written for this change, so that gap is home-field. On the forms zizmor matches, the two tools are equal.

## Real repositories

Ran both tools on the same 15 public repositories (518 files, 0 errors, no labels). Both tools reported the same 2 findings and nothing else for these four rules:

- `home-assistant/core` `check-requirements.lock.yml` line 87 (`unsound-condition`, Vorda `high`)
- `vercel/next.js` `sync_backport_canary_release.yml` line 109 (`unsound-ternary`, `${{ github.event_name == 'workflow_dispatch' && '' || ... }}`)

## Checkout downgrade change

Parsing `if:` guards for `dangerous-triggers` checkouts changed no real-repository severities. All 50 `dangerous-triggers` findings on the 15 repositories have the same severities as the previous run before this change (compared finding by finding: path, line and severity).

## Unchanged families

Earlier case groups kept the same scores:

- `pinning`: 34/0/0
- `dangerous-triggers`: 16/0/0
- `excessive-permissions`: 7/0/0
- `template-injection`: 27/0/5
