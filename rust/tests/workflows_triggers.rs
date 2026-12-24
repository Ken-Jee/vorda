//! `vorda workflows`: triggers that run with this repository's secrets on events from outside, the
//! checkouts of code those events name, and token permissions wider than a job needs.

mod secrets_support;
use secrets_support::{assert_no_leak, redacted, write, Rng};
use serde_json::Value;
use std::{path::Path, process::Command};

const SHA: &str = "3d3c42e5aac5ba805825da76410c181273ba90b1";

/// Runs `vorda --state STATE workflows ARGS` in `root`, checks that none of `tokens` leaked, and
/// returns the exit code and standard output.
fn vorda(root: &Path, args: &[&str], tokens: &[String]) -> (i32, String) {
    let state = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        // No advisory database, so results never depend on this machine's cache.
        .env(
            "VORDA_ADVISORY_DB_DIR",
            concat!(env!("CARGO_TARGET_TMPDIR"), "/no-advisory-db"),
        )
        .current_dir(root)
        .arg("--state")
        .arg(state.path().join("never-created"))
        .arg("workflows")
        .args(args)
        .output()
        .unwrap();
    assert_no_leak(&output.stdout, tokens);
    assert_no_leak(&output.stderr, tokens);
    (
        output.status.code().unwrap(),
        String::from_utf8(output.stdout).unwrap(),
    )
}

/// Runs `vorda --state STATE workflows --json` in `root`; returns the exit code and the result.
fn scan(root: &Path) -> (i32, Value) {
    let (code, text) = vorda(root, &["--json"], &[]);
    let result = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}: {text}"));
    (code, result)
}

/// The 1-based line of the first line of `text` that contains `needle`.
fn line_of(text: &str, needle: &str) -> u64 {
    text.lines().position(|l| l.contains(needle)).unwrap() as u64 + 1
}

/// (file name, line, rule, severity) of every finding of the W2 rules, in output order.
fn found(result: &Value) -> Vec<(String, u64, String, String)> {
    result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| {
            let rule = f["rule"].as_str().unwrap();
            !rule.starts_with("unpinned-") && rule != "self-repository"
        })
        .map(|f| {
            let path = f["path"].as_str().unwrap().replace('\\', "/");
            (
                path.rsplit('/').next().unwrap().to_string(),
                f["line"].as_u64().unwrap(),
                f["rule"].as_str().unwrap().to_string(),
                f["severity"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn row(file: &str, line: u64, rule: &str, severity: &str) -> (String, u64, String, String) {
    (file.into(), line, rule.into(), severity.into())
}

fn workflow(root: &Path, name: &str, text: &str) {
    write(root, &format!(".github/workflows/{name}"), text);
}

#[test]
fn checkouts_of_untrusted_code_under_dangerous_triggers_are_reported() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let head = format!(
        "on: pull_request_target
permissions:
  contents: read
jobs:
  build:
    runs-on: x
    steps:
      - uses: actions/checkout@{SHA}
        with:
          ref: ${{{{ github.event.pull_request.head.sha }}}}
      - uses: actions/checkout@{SHA}
      - run: make
  call:
    uses: ./.github/workflows/build.yml
    with:
      ref: ${{{{ github.head_ref }}}}
"
    );
    workflow(root, "head.yml", &head);
    let comment = format!(
        "on: [issue_comment]
permissions:
  contents: read
jobs:
  test:
    runs-on: x
    steps:
      - run: |

          # gh pr checkout is how we used to do it
          gh pr checkout ${{{{ github.event.issue.number }}}}
          git fetch origin pull/${{{{ github.event.issue.number }}}}/head:pr
          git log -1
      - uses: Actions/Checkout@{SHA}
        with:
          repository: ${{{{ github.event.workflow_run.head_repository.full_name }}}}
"
    );
    workflow(root, "comment.yml", &comment);
    let run = "on:
  workflow_run:
    workflows: [ci]
permissions: {}
jobs:
  report:
    runs-on: x
    steps:
      - uses: actions/checkout@v4
        with:
          ref: refs/pull/${{ github.event.workflow_run.pull_requests[0].number }}/merge
";
    workflow(root, "run.yml", run);
    let (code, result) = scan(root);
    assert_eq!(code, 3, "{result}");
    let rule = "dangerous-triggers";
    assert_eq!(
        found(&result),
        [
            row("comment.yml", 1, rule, "high"),
            row(
                "comment.yml",
                line_of(&comment, "gh pr checkout $"),
                rule,
                "high"
            ),
            row("comment.yml", line_of(&comment, "git fetch"), rule, "high"),
            row(
                "comment.yml",
                line_of(&comment, "repository:"),
                rule,
                "high"
            ),
            row("head.yml", 1, rule, "high"),
            row(
                "head.yml",
                line_of(&head, "ref: ${{ github.event"),
                rule,
                "high"
            ),
            row("head.yml", line_of(&head, "github.head_ref"), rule, "high"),
            row("run.yml", 2, rule, "high"),
            row("run.yml", line_of(run, "refs/pull/"), rule, "high"),
        ]
    );
    let checkout = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| {
            f["path"].as_str().unwrap().ends_with("run.yml") && f["rule"] == rule && f["step"] == 1
        })
        .unwrap();
    assert_eq!(checkout["job"], "report");
    assert_eq!(checkout["trigger"], "workflow_run");
    assert!(checkout["checkout"]
        .as_str()
        .unwrap()
        .starts_with("refs/pull/"));
}

#[test]
fn a_bare_trigger_is_low_and_a_same_repository_guard_lowers_a_checkout() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    workflow(
        root,
        "label.yml",
        &format!(
            "on:\n  pull_request_target:\n    types: [opened]\npermissions:\n  contents: read\njobs:\n  label:\n    runs-on: x\n    steps:\n      - uses: actions/labeler@{SHA}\n"
        ),
    );
    let guarded = format!(
        "on: pull_request_target
permissions:
  contents: read
jobs:
  same-repo:
    if: ${{{{ github.event.pull_request.head.repo.full_name == github.repository }}}}
    runs-on: x
    steps:
      - uses: actions/checkout@{SHA}
        with:
          ref: ${{{{ github.event.pull_request.head.sha }}}}
  either:
    if: github.repository == github.event.pull_request.head.repo.full_name || always()
    runs-on: x
    steps:
      - uses: actions/checkout@{SHA}
        with:
          ref: ${{{{ github.event.pull_request.head.ref }}}}
"
    );
    workflow(root, "guarded.yml", &guarded);
    // The same checkout under pull_request runs with a read-only token and no secrets.
    workflow(
        root,
        "pr.yml",
        &format!("on: pull_request\npermissions: {{}}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: actions/checkout@{SHA}\n        with:\n          ref: ${{{{ github.event.pull_request.head.sha }}}}\n"),
    );
    let (code, result) = scan(root);
    assert_eq!(code, 3, "{result}");
    let rule = "dangerous-triggers";
    assert_eq!(
        found(&result),
        [
            row("guarded.yml", 1, rule, "high"),
            row("guarded.yml", line_of(&guarded, "head.sha"), rule, "medium"),
            row("guarded.yml", line_of(&guarded, "head.ref"), rule, "high"),
            row("label.yml", 2, rule, "low"),
        ]
    );
}

#[test]
fn token_permissions_wider_than_a_job_needs_are_reported() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let top = "on: push
permissions:
  contents: write
  id-token: write
  issues: read
jobs:
  inherits:
    runs-on: x
    steps: [{run: make}]
  also-inherits:
    runs-on: x
    steps: [{run: make}]
  everything:
    runs-on: x
    permissions: write-all
    steps: [{run: make}]
  reads:
    runs-on: x
    permissions: read-all
    steps: [{run: make}]
  narrow:
    runs-on: x
    permissions:
      contents: write
    steps: [{run: make}]
";
    workflow(root, "top.yml", top);
    let missing = "on: [push, pull_request_target]
jobs:
  default:
    runs-on: x
    steps: [{run: make}]
  none:
    runs-on: x
    permissions: {}
    steps: [{run: make}]
  call:
    uses: ./.github/workflows/called.yml
";
    workflow(root, "missing.yml", missing);
    // For one inheriting job a workflow-level scope is the same as its own.
    workflow(
        root,
        "single.yml",
        "on: push\npermissions:\n  contents: write\njobs:\n  a:\n    runs-on: x\n    steps: [{run: make}]\n  b:\n    runs-on: x\n    permissions: {}\n    steps: [{run: make}]\n",
    );
    // Unused at the top: every job sets its own.
    workflow(
        root,
        "own.yml",
        "on: push\npermissions: write-all\njobs:\n  a:\n    runs-on: x\n    permissions: {}\n    steps: [{run: make}]\n",
    );
    // A reusable workflow's jobs get the calling job's token, which is judged at the caller.
    workflow(
        root,
        "called.yml",
        "on:\n  workflow_call:\njobs:\n  a:\n    runs-on: x\n    steps: [{run: make}]\n",
    );
    let (code, result) = scan(root);
    assert_eq!(code, 3, "{result}");
    let rule = "excessive-permissions";
    assert_eq!(
        found(&result),
        [
            row("missing.yml", 1, "dangerous-triggers", "low"),
            row("missing.yml", 3, rule, "high"),
            row("missing.yml", 10, rule, "high"),
            row("top.yml", line_of(top, "write-all"), rule, "high"),
            row("top.yml", line_of(top, "read-all"), rule, "low"),
            row("top.yml", 3, rule, "medium"),
            row("top.yml", 4, rule, "medium"),
        ]
    );
    let scopes: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (f["permission"].as_str(), f["level"].as_str()))
        .collect();
    assert!(scopes.contains(&(Some("contents: write"), Some("workflow"))));
    assert!(scopes.contains(&(Some("default"), Some("job"))));

    // Only permission findings still mean issues found.
    let clean = tempfile::tempdir().unwrap();
    workflow(
        clean.path(),
        "a.yml",
        "on: push\njobs:\n  a:\n    runs-on: x\n    steps: [{run: make}]\n",
    );
    assert_eq!(scan(clean.path()).0, 3);
    workflow(
        clean.path(),
        "a.yml",
        "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps: [{run: make}]\n",
    );
    assert_eq!(scan(clean.path()).0, 0);
}

#[test]
fn self_repository_refs_empty_jobs_and_blank_lines_before_a_block_value() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    workflow(
        root,
        "self.yml",
        "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: $/.github/actions/setup@v1\n",
    );
    workflow(root, "empty.yml", "on: push\npermissions: {}\njobs: {}\n");
    let (code, result) = scan(root);
    assert_eq!(
        (code, result["status"].as_str()),
        (2, Some("unknown")),
        "{result}"
    );
    let errors: Vec<_> = result["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            e["path"]
                .as_str()
                .unwrap()
                .rsplit('/')
                .next()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(errors, ["empty.yml", "self.yml"]);
    assert!(result["errors"][1]["error"]
        .as_str()
        .unwrap()
        .starts_with("line 7: "));

    let image = "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    container:\n      image: >-\n\n        node:20\n    steps: [{run: make}]\n";
    workflow(root, "self.yml", image);
    workflow(root, "empty.yml", image);
    let (code, result) = scan(root);
    assert_eq!(code, 3, "{result}");
    assert_eq!(result["findings"][0]["line"], line_of(image, "node:20"));
}

#[test]
fn each_finding_says_what_was_found_and_long_commands_are_redacted_before_the_cut() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let token = Rng(0x0057_0F10_0002).token("ghp_");
    // The token starts at character 181 of the command, across the 200-character cut.
    let long = format!("gh pr checkout 7 && echo {} {token}", "a".repeat(155));
    let high = format!(
        "on: pull_request_target
permissions: write-all
env:
  HEAD: &x ${{{{ github.event.pull_request.head.sha }}}}
jobs:
  a:
    runs-on: x
    steps:
      - uses: actions/checkout@{SHA}
        with:
          ref: *x
      - run: |
          git -C src fetch origin ${{{{ github.head_ref }}}}
          make # gh pr checkout 1
          gh pr \\
            checkout 8
          {long}
          make\t# gh pr checkout 2
          # gh pr checkout 3 \\
          gh pr checkout 9
          git worktree add w ${{{{ github.head_ref }}}}
          git worktree list ${{{{ github.head_ref }}}}
      - run: |-
          echo
          gh pr checkout 5 \\
"
    );
    workflow(root, "high.yml", &high);
    workflow(
        root,
        "guarded.yml",
        &format!("on: workflow_run\npermissions: {{}}\njobs:\n  a:\n    if: github.event.workflow_run.head_repository.full_name == github.repository\n    runs-on: x\n    steps:\n      - uses: actions/checkout@{SHA}\n        with:\n          ref: ${{{{ github.event.workflow_run.head_sha }}}}\n"),
    );
    workflow(
        root,
        "low.yml",
        "on: issue_comment\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps: [{run: make}]\n",
    );
    workflow(
        root,
        "reads.yml",
        "on: push\npermissions: read-all\njobs:\n  a:\n    runs-on: x\n    steps: [{run: make}]\n",
    );
    let two_jobs = "jobs:\n  a:\n    runs-on: x\n    steps: [{run: make}]\n  b:\n    runs-on: x\n    steps: [{run: make}]\n";
    workflow(
        root,
        "scope.yml",
        &format!("on: push\npermissions:\n  contents: write\n{two_jobs}"),
    );
    workflow(root, "default.yml", &format!("on: push\n{two_jobs}"));

    let tokens = [token.clone()];
    let (code, text) = vorda(root, &["--json"], &tokens);
    assert_eq!(code, 3, "{text}");
    let result: Value = serde_json::from_str(&text).unwrap();
    let findings = result["findings"].as_array().unwrap();
    let at = |file: &str, line: u64| {
        let hits: Vec<_> = findings
            .iter()
            .filter(|f| f["path"].as_str().unwrap().ends_with(file) && f["line"] == line)
            .filter(|f| f["rule"] != "template-injection")
            .collect();
        assert_eq!(hits.len(), 1, "{file}:{line} in {text}");
        hits[0]
    };
    let message = |f: &Value| f["message"].as_str().unwrap().to_string();
    let says = |f: &Value, words: &str| {
        assert!(message(f).contains(words), "{words:?} not in {f}");
    };

    // Triggers: the message names what this workflow does with the event's code.
    let trigger = at("high.yml", 1);
    assert_eq!(trigger["severity"], "high");
    says(
        trigger,
        "pull_request_target runs with your repository's secrets",
    );
    says(trigger, "checks out or runs the event's code");
    let trigger = at("guarded.yml", 1);
    assert_eq!(trigger["severity"], "medium");
    says(trigger, "workflow_run runs");
    says(trigger, "with checkouts limited by if:");
    let trigger = at("low.yml", 1);
    assert_eq!(trigger["severity"], "low");
    says(trigger, "issue_comment runs");
    says(trigger, "no checkout of the event's code was found");

    // Checkouts: the value is shown, and an alias points at its use, not its anchor.
    let aliased = at("high.yml", line_of(&high, "ref: *x"));
    assert_eq!(
        aliased["checkout"],
        "${{ github.event.pull_request.head.sha }}"
    );
    says(
        aliased,
        "with your repository's secrets and token; remove this checkout",
    );
    let git = at("high.yml", line_of(&high, "git -C src fetch"));
    assert_eq!(
        git["checkout"],
        "git -C src fetch origin ${{ github.head_ref }}"
    );
    let continued = at("high.yml", line_of(&high, "gh pr \\"));
    let shown = continued["checkout"].as_str().unwrap();
    assert!(
        shown.starts_with("gh pr ") && shown.ends_with(" checkout 8"),
        "{shown}"
    );
    let cut = at("high.yml", line_of(&high, "&& echo"));
    // 221 characters before redaction, under 200 after it: nothing is cut and nothing leaks.
    let expected = long.replace(&token, &redacted(&token));
    assert_eq!(cut["checkout"], expected.as_str());
    says(cut, &format!("({expected})"));
    // Commented-out checkouts are not ones, and a comment's `\` does not continue it.
    let shown: Vec<&str> = findings
        .iter()
        .filter_map(|f| f["checkout"].as_str())
        .collect();
    for gone in ["checkout 1", "checkout 2", "checkout 3", "worktree list"] {
        assert!(
            !shown.iter().any(|c| c.contains(gone)),
            "{gone} in {shown:?}"
        );
    }
    for (needle, value) in [
        ("gh pr checkout 9", "gh pr checkout 9"),
        ("worktree add", "git worktree add w ${{ github.head_ref }}"),
        // The last line of a block counts even when it ends in `\`.
        ("checkout 5", "gh pr checkout 5 \\"),
    ] {
        assert_eq!(at("high.yml", line_of(&high, needle))["checkout"], value);
    }
    let guarded = at("guarded.yml", 10);
    assert_eq!(guarded["severity"], "medium");
    says(
        guarded,
        "under workflow_run, limited by an if: to your repository's branches",
    );

    // Permissions: each kind says what the token can do and what to set instead.
    let all = at("high.yml", 2);
    assert_eq!(
        (&all["permission"], &all["severity"]),
        (&"write-all".into(), &"high".into())
    );
    says(all, "write access to every scope");
    let reads = at("reads.yml", 2);
    assert_eq!(reads["severity"], "low");
    says(reads, "read access to every scope");
    let scope = at("scope.yml", 3);
    assert_eq!(scope["permission"], "contents: write");
    says(
        scope,
        "contents: write at the workflow level gives write access to all 2 jobs",
    );
    for line in [3, 6] {
        let default = at("default.yml", line);
        assert_eq!(default["permission"], "default");
        says(default, "gets your repository's default token");
    }

    // The text output prints each finding's location, rule and message on one line.
    let (code, out) = vorda(root, &[], &tokens);
    assert_eq!(code, 3, "{out}");
    for f in [at("low.yml", 1), cut, scope, at("default.yml", 3)] {
        let line = format!(
            "{}:{}:{}: {}: {}",
            f["path"].as_str().unwrap(),
            f["line"],
            f["column"],
            f["rule"].as_str().unwrap(),
            message(f)
        );
        assert!(
            out.lines().any(|l| l.starts_with(&line)),
            "{line:?} not in {out}"
        );
    }
}

#[test]
fn aliased_inputs_point_at_their_use_and_long_values_and_lines_stay_bounded() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let long_ref = format!("${{{{ github.head_ref }}}}{}", "x".repeat(300));
    let aliased = format!(
        "on: pull_request_target
permissions: {{}}
jobs:
  a:
    runs-on: x
    steps:
      - uses: actions/checkout@{SHA}
        with: &w
          ref: ${{{{ github.event.pull_request.head.sha }}}}
      - uses: actions/checkout@{SHA}
        with: *w
      - uses: actions/checkout@{SHA}
        with:
          ref: {long_ref}
"
    );
    workflow(root, "aliased.yml", &aliased);
    // One very long line of words that start with `-`: read in about one pass, not one per word.
    // Long lines of words that start with `-`, or of `git -c` pairs, each reused through aliases:
    // read in about one pass per use, not one per word.
    let options = " -x".repeat(100_000);
    let pairs = " git -c".repeat(60_000);
    let uses = "      - run: *o\n      - run: *p\n".repeat(10);
    workflow(
        root,
        "wide.yml",
        &format!("on: pull_request_target\npermissions: {{}}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: &o echo{options}\n      - run: &p echo{pairs}\n{uses}"),
    );
    let started = std::time::Instant::now();
    let (code, result) = scan(root);
    assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
    assert_eq!(code, 3, "{result}");
    let rule = "dangerous-triggers";
    assert_eq!(
        found(&result),
        [
            row("aliased.yml", 1, rule, "high"),
            row("aliased.yml", line_of(&aliased, "head.sha"), rule, "high"),
            row("aliased.yml", line_of(&aliased, "with: *w"), rule, "high"),
            row(
                "aliased.yml",
                line_of(&aliased, "ref: ${{ github.head_ref"),
                rule,
                "high"
            ),
            row("wide.yml", 1, rule, "low"),
        ]
    );
    let cut = result["findings"][3]["checkout"].as_str().unwrap();
    assert_eq!(cut, long_ref.chars().take(200).collect::<String>());
}

#[test]
fn a_trigger_listed_many_times_is_named_once_in_each_checkout() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let on = "pull_request_target, ".repeat(3);
    workflow(
        root,
        "many.yml",
        &format!("on: [{on}issue_comment]\npermissions: {{}}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: gh pr checkout 1\n"),
    );
    let (code, result) = scan(root);
    assert_eq!(code, 3, "{result}");
    let checkout = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| !f["checkout"].is_null())
        .unwrap();
    let names = "pull_request_target, issue_comment";
    assert_eq!(checkout["trigger"], names);
    assert!(
        checkout["message"]
            .as_str()
            .unwrap()
            .contains(&format!("under {names} with")),
        "{checkout}"
    );
}

#[test]
fn git_after_shell_separators_by_path_or_after_a_valued_option_is_a_checkout() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let text = "on: pull_request_target
permissions: {}
jobs:
  build:
    runs-on: x
    steps:
      - run: |
          make;git fetch origin ${{ github.head_ref }}
          make&&git checkout ${{ github.head_ref }}
          echo $(git fetch origin ${{ github.head_ref }})
          echo `git pull origin ${{ github.head_ref }}`
          /usr/bin/git fetch origin ${{ github.head_ref }}
          git --git-dir .git --work-tree . fetch origin ${{ github.head_ref }}
          git --git-dir .git log ${{ github.head_ref }}
          git -C src show ${{ github.head_ref }}
          git.exe fetch origin ${{ github.head_ref }}
          & \"C:\\Program Files\\Git\\bin\\git.exe\" checkout ${{ github.head_ref }}
          echo \"branch: $(git fetch origin ${{ github.head_ref }})\"
          git commit -m \"sync ${{ github.head_ref }} (git pull later)\"
          echo 'run |git checkout ${{ github.head_ref }}| to test'
          echo \"$(echo $(printf x);git fetch origin ${{ github.head_ref }})\"
";
    workflow(root, "ci.yml", text);
    let (code, result) = scan(root);
    assert_eq!(code, 3, "{result}");
    let checkouts: Vec<u64> = found(&result)
        .into_iter()
        .filter(|(_, line, rule, _)| rule == "dangerous-triggers" && *line > 1)
        .map(|(_, line, _, severity)| {
            assert_eq!(severity, "high");
            line
        })
        .collect();
    let expected: Vec<u64> = [
        "make;git",
        "make&&git",
        "$(git",
        "`git",
        "/usr/bin/git",
        "--work-tree",
        "git.exe fetch",
        "Git\\bin",
        "branch: $(git",
        "printf x);git",
    ]
    .iter()
    .map(|needle| line_of(text, needle))
    .collect();
    assert_eq!(checkouts, expected);
}

#[test]
fn permissions_values_github_rejects_are_errors() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let text = "on: push
permissions: write
jobs:
  a:
    runs-on: x
    permissions:
      contents: admin
      issues: read
      pull-requests: none
    steps: [{run: make}]
";
    workflow(root, "bad.yml", text);
    // An empty permissions: is null, which GitHub reads as no scopes.
    workflow(
        root,
        "empty.yml",
        "on: push\npermissions:\njobs:\n  a:\n    runs-on: x\n    steps: [{run: make}]\n",
    );
    let (code, result) = scan(root);
    assert_eq!(code, 2, "{result}");
    assert_eq!(result["findings"], serde_json::json!([]));
    let errors: Vec<(String, String)> = result["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let path = e["path"].as_str().unwrap().replace('\\', "/");
            (
                path.rsplit('/').next().unwrap().to_string(),
                e["error"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(errors.len(), 2, "{result}");
    assert!(errors.iter().all(|(file, _)| file == "bad.yml"));
    // The job's value first, then the workflow's.
    assert!(errors[0]
        .1
        .starts_with(&format!("line {}:", line_of(text, "admin"))));
    assert!(errors[0].1.contains("admin"));
    assert!(errors[1].1.starts_with("line 2:") && errors[1].1.contains("write"));
}

#[test]
fn powershell_paths_do_not_escape_the_closing_quote() {
    let temp = tempfile::tempdir().unwrap();
    let text = r#"on: pull_request_target
permissions: {}
jobs:
  build:
    runs-on: windows-latest
    defaults:
      run:
        shell: pwsh
    steps:
      - run: |
          Write-Output "C:\temp\";git fetch origin ${{ github.head_ref }}
      - shell: powershell
        run: |
          Write-Output "C:\temp\";git fetch origin ${{ github.head_ref }}
"#;
    workflow(temp.path(), "ci.yml", text);
    let (code, result) = scan(temp.path());
    assert_eq!(code, 3, "{result}");
    let lines: Vec<_> = found(&result)
        .into_iter()
        .filter(|(_, line, rule, _)| rule == "dangerous-triggers" && *line > 1)
        .map(|(_, line, _, _)| line)
        .collect();
    assert_eq!(lines, [11, 14], "{result}");
}

#[test]
fn quoted_shell_scripts_split_glued_commands_but_literal_messages_do_not() {
    for (script, count) in [
        ("bash -c \"true&&git fetch origin refs/pull/1/head\"", 1),
        ("sh -c 'cd app;git fetch origin pull/1/head'", 1),
        ("eval 'cd app;git fetch origin pull/1/head'", 1),
        ("echo 'cd app;git fetch origin pull/1/head'", 0),
        (
            "bash ./notify.sh --comment \"x;git fetch origin refs/pull/1/head\"",
            0,
        ),
        (
            "bash ./notify.sh --config \"x;git fetch origin refs/pull/1/head\"",
            0,
        ),
        (
            r#"pwsh -Command 'Write-Output "C:\temp\";git fetch origin refs/pull/1/head'"#,
            1,
        ),
        (
            "pwsh -NonInteractive 'true;git fetch origin refs/pull/1/head'",
            0,
        ),
        ("cmd /c 'echo x^&git fetch origin refs/pull/1/head'", 0),
        (
            r#"cmd /c 'echo "C:\temp\"&git fetch origin refs/pull/1/head'"#,
            1,
        ),
        ("bash -xc \"x;git fetch origin refs/pull/1/head\"", 1),
        ("bash -c \"echo 'cd app;git fetch origin pull/1/head'\"", 0),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let text = format!("on: pull_request_target\npermissions: {{}}\njobs:\n  build:\n    runs-on: x\n    steps:\n      - run: |\n          {script}\n");
        workflow(temp.path(), "ci.yml", &text);
        let (_, result) = scan(temp.path());
        let checkouts = found(&result)
            .into_iter()
            .filter(|(_, line, rule, _)| rule == "dangerous-triggers" && *line > 1)
            .count();
        assert_eq!(checkouts, count, "{script}: {result}");
    }
}

#[test]
fn checkout_scripts_preserve_outer_expansions_and_shell_options() {
    for script in [
        "echo $(bash -c 'true;git fetch origin refs/pull/1/head')",
        r#"bash -c "echo '$(git fetch origin refs/pull/1/head)'""#,
        "bash -lc 'true;git fetch origin refs/pull/1/head'",
        "bash -o pipefail -c 'true;git fetch origin refs/pull/1/head'",
        "bash -l -c 'true;git fetch origin refs/pull/1/head'",
        "pwsh -Command 'true;git fetch origin refs/pull/1/head'",
        "cmd /c 'true&git fetch origin refs/pull/1/head'",
    ] {
        let temp = tempfile::tempdir().unwrap();
        workflow(temp.path(), "ci.yml", &format!("on: pull_request_target\npermissions: {{}}\njobs:\n  j:\n    runs-on: x\n    steps:\n      - run: |\n          {script}\n"));
        let (_, result) = scan(temp.path());
        assert_eq!(
            found(&result)
                .into_iter()
                .filter(|(_, line, rule, _)| rule == "dangerous-triggers" && *line > 1)
                .count(),
            1,
            "{script}: {result}"
        );
    }
}

#[test]
fn windows_runner_label_array_selects_powershell() {
    let temp = tempfile::tempdir().unwrap();
    workflow(temp.path(), "ci.yml", "on: pull_request_target\npermissions: {}\njobs:\n  j:\n    runs-on: [self-hosted, windows, x64]\n    steps:\n      - run: |\n          Write-Output \"C:\\temp\\\";git fetch origin refs/pull/1/head\n");
    let (_, result) = scan(temp.path());
    assert_eq!(
        found(&result)
            .into_iter()
            .filter(|(_, line, rule, _)| rule == "dangerous-triggers" && *line > 1)
            .count(),
        1,
        "{result}"
    );
}

#[test]
fn adjacent_quotes_have_bounded_scan_time_at_workflow_size_limit() {
    for size in [32 * 1024, 512 * 1024] {
        let temp = tempfile::tempdir().unwrap();
        let quotes = "''".repeat(size / 2);
        workflow(temp.path(), "ci.yml", &format!("on: pull_request_target\npermissions: {{}}\njobs:\n  j:\n    runs-on: x\n    steps:\n      - run: |\n          echo {quotes}\n          git fetch origin refs/pull/1/head\n"));
        let start = std::time::Instant::now();
        let (_, result) = scan(temp.path());
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "{size} bytes took {:?}",
            start.elapsed()
        );
        assert_eq!(
            found(&result)
                .into_iter()
                .filter(|(_, line, rule, _)| rule == "dangerous-triggers" && *line > 1)
                .count(),
            1,
            "{result}"
        );
    }
}

#[test]
fn deeply_nested_shell_scripts_finish_with_an_exit_neutral_limit_note() {
    for (runner, count) in [("bash -c", 100), ("bash -c", 200), ("eval", 1000)] {
        let temp = tempfile::tempdir().unwrap();
        let script = format!(
            "{}true{}",
            format!("{runner} \"$(").repeat(count),
            ")\"".repeat(count)
        );
        workflow(temp.path(), "ci.yml", &format!("on: pull_request_target\npermissions: {{}}\njobs:\n  j:\n    runs-on: x\n    steps:\n      - run: |\n          {script}\n          git fetch origin refs/pull/1/head\n"));
        let start = std::time::Instant::now();
        let (code, result) = scan(temp.path());
        assert!(
            start.elapsed() < std::time::Duration::from_millis(750),
            "{runner} x{count}: {:?}",
            start.elapsed()
        );
        assert_eq!(code, 3, "{result}");
        assert!(
            result["unchecked"]
                .as_array()
                .unwrap()
                .iter()
                .any(|n| n["rule"] == "dangerous-triggers"
                    && n["reason"].as_str().unwrap().contains("limit")),
            "{result}"
        );
        assert_eq!(
            found(&result)
                .into_iter()
                .filter(|(_, line, rule, _)| rule == "dangerous-triggers" && *line > 1)
                .count(),
            1,
            "{result}"
        );
    }
}

#[test]
fn blank_run_commands_do_not_report_scan_limits() {
    for script in ["", "   ", "echo ok\n\n   \necho done\n"] {
        let temp = tempfile::tempdir().unwrap();
        workflow(temp.path(), "ci.yml", &format!("on: pull_request_target\npermissions: {{}}\njobs:\n  j:\n    runs-on: x\n    steps:\n      - run: |\n          {}\n", script.replace('\n', "\n          ")));
        let (_, result) = scan(temp.path());
        assert!(
            result["unchecked"].as_array().unwrap().is_empty(),
            "{result}"
        );
    }
}

#[test]
fn partial_checkout_scan_has_an_honest_text_summary() {
    let temp = tempfile::tempdir().unwrap();
    let script = format!("{}true{}", "eval \"$(".repeat(100), ")\"".repeat(100));
    workflow(temp.path(), "ci.yml", &format!("on: pull_request_target\npermissions: {{}}\njobs:\n  j:\n    runs-on: x\n    steps:\n      - run: |\n          {script}\n"));
    let (code, text) = vorda(temp.path(), &[], &[]);
    assert_eq!(code, 3, "{text}");
    assert!(
        text.contains("1 nested shell script scan reached its limit"),
        "{text}"
    );
    assert!(text.contains("checkout check was partial"), "{text}");
    assert!(
        !text.contains("images set by expressions") && !text.contains("image set by an expression"),
        "{text}"
    );
    assert!(
        !text.contains("no checkout of the event's code was found"),
        "{text}"
    );
}
