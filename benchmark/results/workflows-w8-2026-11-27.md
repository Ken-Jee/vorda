# Workflows benchmark: dangerous-checkout, secrets-inherit, overprovisioned-secrets (2026-11-27)

## Setup

This run compares `vorda workflows` with zizmor `1.33.1` (sha256-pinned in `benchmark/tools.json`), running all audits offline (`--offline --no-config --no-ignores`, no token, network blocked with `unshare -rn`). zizmor ran once under the `default` persona and once under the `auditor` persona; Vorda ran once.

This update adds 52 new labels across three groups, bringing the benchmark from 362 to 414 labels. Two fresh independent labellers saw only the case files and the written rules, never the code, and agreed on all 52 labels.

New case files:

- `checkout` group: `pr-target.yml` (`pull_request_target`: v7 checkouts of the head SHA with no switch, with `true`, with `'TRUE'`, with `false` and with an expression; a SHA with a `# v7.0.1` comment checking out the fork repository; v7.0.1 with `refs/pull/N/merge`; a SHA with a `# v6.0.2` comment and a SHA with no comment checking out the head SHA; a `git fetch` of the pull request in `run:`; and a step with the switch but no `ref:` or `repository:`), `after-ci.yml` (`workflow_run`: v7 checkout of `head_sha` with and without the switch), `comment-or-target.yml` (`issue_comment` plus `pull_request_target`, where a v7 checkout is still reported), `called.yml` (`workflow_call` only, with the switch), `push.yml` (`push` only, with the switch, not reported), and composite action `actions/pr-checkout/action.yml` (with the switch).
- `secrets` group: `deploy.yml` (three `secrets: inherit` calls, one written as `"inherit"`, one call with named secrets, `toJSON(secrets)` in `env:`, `toJson(secrets)` in `run:`, `secrets[format(...)]`, `fromJSON(toJSON(secrets)).DEPLOY_KEY`, `secrets.*`, and not reported: `toJSON(secrets.DEPLOY_KEY)`, `secrets['DEPLOY_TOKEN']` and a commented line) and `build.yml` (a reusable workflow that only reads its secrets by name).
- `cache-poisoning` group: `publish-lookalikes.yml` (tag release jobs with `echo "npm publish"`, a trailing `# cargo publish` comment, `printf 'gem push'`, `--dry-run` on one command of two, a real `npm publish`, `if cargo publish; then`, `bash -c "twine upload dist/*"`, a real `docker push` and `NPM_TOKEN=x npm publish`).

## Results

Scores are hits/misses/false alarms, with the number of labels to report in brackets.

| Rule | Labels (to report) | Vorda | zizmor default | zizmor auditor |
| --- | --- | --- | --- | --- |
| `dangerous-checkout` | 10 (5) | 5/0/0 | 5/0/2 | 5/0/2 |
| `dangerous-triggers` | 40 (26) | 26/0/0 | 10/16/0 | 10/16/0 |
| `secrets-inherit` | 4 (3) | 3/0/0 | 3/0/0 | 3/0/0 |
| `overprovisioned-secrets` | 12 (5) | 5/0/0 | 4/1/0 | 4/1/0 |
| `cache-poisoning` | 80 (30) | 30/0/0 | 22/8/6 | 22/8/6 |

`dangerous-checkout` also has 1 not-knowable label (the switch set by an expression). Both tools report it, and Vorda reports it at `medium`.

All other rule families are unchanged. Vorda's scores are pinning 34/0/0, `excessive-permissions` 7/0/0, `template-injection` 38/0/6, `bot-conditions` 10/0/0, `unsound-condition` 7/0/0, `unsound-contains` 5/0/0, `unsound-ternary` 5/0/0, `github-env` 14/0/0 and `artipacked` 9/0/0; zizmor is unchanged on those families too.

## Misses and false alarms

- `dangerous-checkout`: Vorda has 0 misses and 0 false alarms. zizmor has 2 false alarms in both personas: `pr-target.yml` line 89 (a step with `allow-unsafe-pr-checkout` but no `ref:` or `repository:`) and `push.yml` line 14 (a `push`-only workflow). zizmor reports the switch in every workflow, even on `push`-only workflows and steps without `ref:` or `repository:`.
- `dangerous-triggers`: Vorda has 0 misses and 0 false alarms. zizmor has 16 misses in both personas: the 10 checkout misses from before (zizmor reports the trigger but not the checkout places), plus 6 new misses in the `checkout` group: `after-ci.yml` line 21, `pr-target.yml` lines 20 and 81 (switch on), `pr-target.yml` line 36 (v6, no refusal), `pr-target.yml` line 73 (`git fetch` of the pull request) and `comment-or-target.yml` line 14 (`issue_comment` is not refused by v7).
- `secrets-inherit`: both tools score 3/0/0. zizmor's `secrets-inherit` finding spans the `uses:` and `secrets:` lines, and a scorer fix now counts it once (before the fix, zizmor scored 0/3/3).
- `overprovisioned-secrets`: Vorda scores 5/0/0. zizmor scores 4/1/0 in both personas because it misses `secrets.*` on `deploy.yml` line 49.
- `cache-poisoning`: Vorda scores 30/0/0. zizmor scores 22/8/6 in both personas; its new misses are the 5 real publishes in `publish-lookalikes.yml` (lines 35, 43, 52, 60 and 68). Neither tool reports the publish look-alikes.

## Real repositories

Both tools ran on 15 public repositories pinned by commit (518 files, 0 errors):

- `dangerous-checkout`: Vorda 1, zizmor 1 (the same place, in `pytorch/pytorch`).
- `secrets-inherit`: Vorda 320, zizmor 320 (the same places).
- `overprovisioned-secrets`: Vorda 0, zizmor 0.
- `dangerous-triggers`: Vorda 50, zizmor 50 places, with no change because no real workflow in the set uses `actions/checkout` v7 on these triggers yet.
- `cache-poisoning`: Vorda 52, zizmor 75. Vorda reports one more place than before: `vercel/next.js` `release-next-rspack.yml` line 85, a real `pnpm publish` whose `--dry-run` sits only inside a quoted expression on the same line, which the old line-wide `--dry-run` check skipped.

## Changes to existing rules

- `dangerous-triggers`: an `actions/checkout` v7 or later step (version from the tag, or from the version comment after a full commit SHA) that does not turn `allow-unsafe-pr-checkout` on is no longer reported as a checkout of the event's code when every dangerous trigger of the workflow is `pull_request_target` or `workflow_run` and `repository` is the fork, or `ref` starts with `refs/pull/` or names `head.sha`, `head_sha`, `merge_commit_sha` or `head_commit.id`. Because `actions/checkout` itself fails such a step, it cannot run the fork's code. `issue_comment` workflows (v7 does not check them), a `ref` naming a branch such as `github.head_ref` or `head.ref` (v7 does not check branch names), v6 and earlier, unknown versions, and `git` or `gh pr checkout` commands in `run:` are still reported. The trigger finding itself stays.
- `cache-poisoning`: a `run:` line counts as publishing only when the shell runs the publish command. Quoted text is only text unless it follows a shell (`sh`, `bash`, `dash`, `zsh`, or `ksh`, with or without a path or `sudo`) and a short flag with `c` (`-c`, `-ec`, `-lc`). That quoted script is split into commands the same way as the line, so `bash -c "cd dist && npm publish"` and `sh -ec 'npm publish'` publish, while `echo "npm publish"`, `grep -c 'npm publish' log.txt`, and `bash -c 'echo "npm publish"'` do not. A `#` that starts a word outside quotes starts a comment (`make # npm publish` does not publish). A command still counts after `;`, `&&`, `||`, `|`, `&`, brackets or backticks, after `sudo`, `then`, `do`, `else`, `if`, `while`, `until`, `exec`, `time`, `command`, `nohup` and similar words, and after `NAME=value` settings (`NPM_TOKEN=x npm publish`). `--dry-run` now skips only the command it belongs to, not the whole line.

## Not added

zizmor's `secrets-outside-env` audit was not added. It runs only under the `auditor` persona and reports every `secrets.NAME` outside a deployment environment, which is too noisy.

## Caveats

- The new cases were written by the rule authors, 52 labels is small, and Vorda's rules and the labelling rules were written together.
- Each tool ran once.
- The v7 facts come from the `actions/checkout` v7.0.1 source (`src/unsafe-pr-checkout-helper.ts` and `src/input-helper.ts`), read offline; later `actions/checkout` releases may change them.
- No real repository in the set uses `actions/checkout` v7 on a dangerous trigger, so the `dangerous-triggers` change is tested only on labelled cases.
