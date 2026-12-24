//! `vorda workflows`: `allow-unsafe-pr-checkout` and opaque checkout `with:` (`unsafe-checkout`), actions/checkout v7's
//! refusal of fork code in `dangerous-triggers`, `secrets: inherit` (`secrets-inherit`) and
//! expressions that load every secret (`overprovisioned-secrets`), secrets read without a deployment
//! environment (`secrets-outside-env`) and `ACTIONS_ALLOW_UNSECURE_COMMANDS` (`insecure-commands`).

mod secrets_support;
use secrets_support::write;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{path::Path, process::Command};

fn scan_args(root: &Path, args: &[&str]) -> (i32, Value) {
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
    (
        output.status.code().unwrap(),
        serde_json::from_slice(&output.stdout).unwrap(),
    )
}

fn scan(root: &Path) -> (i32, Value) {
    scan_args(root, &["--json"])
}

/// (file name, line, severity) of every finding of `rule`, sorted.
fn found(result: &Value, rule: &str) -> Vec<(String, u64, String)> {
    let mut rows: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == rule)
        .map(|f| {
            let path = f["path"].as_str().unwrap().replace('\\', "/");
            (
                path.rsplit('/').next().unwrap().to_string(),
                f["line"].as_u64().unwrap(),
                f["severity"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    rows.sort();
    rows
}

fn rows(list: &[(&str, u64, &str)]) -> Vec<(String, u64, String)> {
    list.iter()
        .map(|&(p, l, s)| (p.to_string(), l, s.to_string()))
        .collect()
}

const STEP: &str = "    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@";

#[test]
fn checkout_v7_refuses_fork_code_unless_the_switch_is_on() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let sha = "3d3c42e5aac5ba805825da76410c181273ba90b1";
    let job = |name: &str, version: &str, with: &str| {
        format!("  {name}:\n{STEP}{version}\n        with:\n{with}")
    };
    let head = "          ref: ${{ github.event.pull_request.head.sha }}\n";
    let jobs = [
        job("v7", "v7", head),
        job("v6", "v6", head),
        job("pinned", &format!("{sha} # v7.0.1"), head),
        job("bare-sha", sha, head),
        job(
            "on",
            "v7",
            &format!("{head}          allow-unsafe-pr-checkout: TRUE\n"),
        ),
        job(
            "maybe",
            "v7",
            &format!("{head}          allow-unsafe-pr-checkout: ${{{{ vars.X }}}}\n"),
        ),
        job(
            "off",
            "v7",
            &format!("{head}          allow-unsafe-pr-checkout: nope\n"),
        ),
        job(
            "fork",
            "v7",
            "          repository: ${{ github.event.pull_request.head.repo.full_name }}\n",
        ),
        job(
            "merge",
            "v7",
            "          ref: refs/pull/${{ github.event.number }}/merge\n",
        ),
        job(
            "branch",
            "v7",
            "          ref: ${{ github.event.pull_request.head.ref }}\n",
        ),
        job(
            "default",
            "v7",
            "          allow-unsafe-pr-checkout: true\n          path: tools\n",
        ),
    ];
    write(
        root,
        ".github/workflows/target.yml",
        format!(
            "on: pull_request_target\npermissions: {{}}\njobs:\n{}",
            jobs.concat()
        ),
    );
    // Under issue_comment too, v7 does not refuse anything.
    write(
        root,
        ".github/workflows/comment.yml",
        format!(
            "on: [pull_request_target, issue_comment]\npermissions: {{}}\njobs:\n{}",
            job("v7", "v7", head)
        ),
    );
    write(
        root,
        ".github/workflows/after.yml",
        format!(
            "on: workflow_run\npermissions: {{}}\njobs:\n{}{}",
            job("v7", "v7", "          ref: ${{ github.event.workflow_run.head_sha }}\n"),
            job("on", "v7", "          ref: ${{ github.event.workflow_run.head_sha }}\n          allow-unsafe-pr-checkout: true\n"),
        ),
    );
    write(
        root,
        ".github/workflows/push.yml",
        format!(
            "on: push\npermissions: {{}}\njobs:\n{}",
            job(
                "on",
                "v7",
                &format!("{head}          allow-unsafe-pr-checkout: true\n")
            )
        ),
    );
    write(
        root,
        ".github/workflows/called.yml",
        format!(
            "on: workflow_call\npermissions: {{}}\njobs:\n{}",
            job(
                "on",
                "v7",
                "          ref: ${{ inputs.ref }}\n          allow-unsafe-pr-checkout: true\n"
            )
        ),
    );
    write(
        root,
        ".github/actions/pr/action.yml",
        "runs:\n  using: composite\n  steps:\n    - uses: actions/checkout@v7\n      with:\n        ref: ${{ inputs.ref }}\n        allow-unsafe-pr-checkout: 'true'\n",
    );
    let (code, result) = scan(root);
    assert_eq!(code, 3, "{result:#}");
    let checkouts: Vec<_> = found(&result, "dangerous-triggers")
        .into_iter()
        .filter(|(_, line, _)| *line > 1)
        .collect();
    // Jobs start at line 4 and take 6 lines (7 with two inputs): the refs of v6 (15), bare-sha
    // (27), on (33), maybe (40) and branch (66) are reported; v7, pinned, off, fork and merge are not.
    assert_eq!(
        checkouts,
        rows(&[
            ("after.yml", 15, "high"),
            ("comment.yml", 9, "high"),
            ("target.yml", 15, "high"),
            ("target.yml", 27, "high"),
            ("target.yml", 33, "high"),
            ("target.yml", 40, "high"),
            ("target.yml", 66, "high"),
        ])
    );
    assert_eq!(
        found(&result, "unsafe-checkout"),
        rows(&[
            ("action.yml", 7, "medium"),
            ("after.yml", 16, "high"),
            ("called.yml", 10, "medium"),
            ("push.yml", 10, "low"),
            ("target.yml", 34, "high"),
            ("target.yml", 41, "medium"),
            ("target.yml", 72, "low"),
        ])
    );
}

#[test]
fn unsafe_checkout_reports_opaque_with_and_case_insensitive_inputs_without_flagging_safe_values() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    write(
        root,
        ".github/workflows/opaque.yml",
        r#"on: push
permissions: {}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with: ${{ fromJSON('{}') }}
      - uses: Actions/Checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          ALLOW-UNSAFE-PR-CHECKOUT: 'true'
      - uses: |
          actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          allow-unsafe-pr-checkout: ${{ github.event_name == 'push' }}
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          allow-unsafe-pr-checkout: false
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          allow-unsafe-pr-checkout:
      - uses: actions/setup-node@3d3c42e5aac5ba805825da76410c181273ba90b1
        with: ${{ fromJSON('{}') }}
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with: &bad
          allow-unsafe-pr-checkout: true
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with: *bad
"#,
    );
    write(
        root,
        ".github/workflows/pr_opaque.yml",
        r#"on: pull_request_target
permissions: {}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: " actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
        with: ${{ fromJSON('{}') }}
      - uses: " actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
        with:
          REF: ${{ github.event.pull_request.head.sha }}
          allow-unsafe-pr-checkout: true
"#,
    );
    let (code, result) = scan(root);
    assert_eq!(code, 3, "{result:#}");
    assert_eq!(
        found(&result, "unsafe-checkout"),
        rows(&[
            ("opaque.yml", 8, "low"),
            ("opaque.yml", 11, "low"),
            ("opaque.yml", 15, "low"),
            ("opaque.yml", 26, "low"),
            ("opaque.yml", 28, "low"),
            ("pr_opaque.yml", 8, "medium"),
            ("pr_opaque.yml", 12, "high"),
        ])
    );
}

#[test]
fn dangerous_checkout_baseline_still_accepts_renamed_unsafe_checkout_findings() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let sha = "3d3c42e5aac5ba805825da76410c181273ba90b1";
    write(
        root,
        ".github/workflows/pr.yml",
        format!(
            "on: workflow_call\npermissions: {{}}\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@{sha}\n        with:\n          ref: ${{{{ inputs.ref }}}}\n          allow-unsafe-pr-checkout: true\n"
        ),
    );
    // Compute the exact pre-rename 0.3.1 fingerprint using rule id `dangerous-checkout`.
    let legacy_parts = format!("dangerous-checkout\0build\0\0actions/checkout@{sha}\0medium\0\01");
    let mut hash = Sha256::new();
    hash.update(format!("vorda-workflow-v1:{legacy_parts}"));
    let legacy_hex: String = hash.finalize()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let legacy_fp = format!("sha256:{legacy_hex}");

    let baseline_file = root.join("baseline.json");
    let baseline_json = json!({
        "schema": "vorda-workflows-baseline/v1",
        "accepted": [{
            "fingerprint": legacy_fp,
            "path": "./.github/workflows/pr.yml",
            "rule": "dangerous-checkout",
            "reason": "reviewed safe",
        }]
    });
    std::fs::write(
        &baseline_file,
        serde_json::to_string_pretty(&baseline_json).unwrap(),
    )
    .unwrap();
    let bl = baseline_file.to_str().unwrap();

    // 1. --baseline --json suppresses the renamed finding, exits 0, and reports 0 stale entries.
    let (code, result) = scan_args(root, &["--baseline", bl, "--json"]);
    assert_eq!(code, 0, "{result:#}");
    assert_eq!(result["status"], "no-issues-found");
    assert_eq!(result["baseline"]["accepted"], 1);
    assert_eq!(result["baseline"]["stale"], json!([]));
    let finding = &result["findings"][0];
    assert_eq!(finding["rule"], "unsafe-checkout");
    assert_eq!(finding["accepted"], true);
    assert_eq!(finding["reason"], "reviewed safe");

    // 2. --baseline --sarif emits the matching external suppression and exits 0.
    let (sarif_code, sarif) = scan_args(root, &["--baseline", bl, "--sarif"]);
    assert_eq!(sarif_code, 0, "{sarif:#}");
    let sarif_res = &sarif["runs"][0]["results"][0];
    assert_eq!(sarif_res["ruleId"], "unsafe-checkout");
    assert_eq!(
        sarif_res["suppressions"][0]["justification"],
        "reviewed safe"
    );

    // 3. --write-baseline preserves the reviewed legacy entry without creating a duplicate.
    let (write_code, write_res) = scan_args(root, &["--write-baseline", bl, "--json"]);
    assert_eq!(write_code, 0, "{write_res:#}");
    let written: Value =
        serde_json::from_str(&std::fs::read_to_string(&baseline_file).unwrap()).unwrap();
    assert_eq!(
        written["accepted"].as_array().unwrap().len(),
        1,
        "{written:#}"
    );
}

#[test]
fn inherited_and_whole_secrets_are_reported() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    write(
        root,
        ".github/workflows/deploy.yml",
        r#"on: push
permissions: {}
env:
  ALL: ${{ toJSON(secrets) }}
jobs:
  call:
    uses: ./.github/workflows/build.yml
    secrets: inherit
  named:
    uses: ./.github/workflows/build.yml
    secrets:
      token: ${{ secrets.TOKEN }}
  run:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo start
          echo '${{ toJson(secrets) }}' > all.json
      - run: ./deploy.sh
        env:
          ONE: ${{ secrets['TOKEN'] }}
          PICKED: ${{ secrets[matrix.name] }}
          FIELD: ${{ toJSON(secrets.KEYS.*) }}
"#,
    );
    let (code, result) = scan(root);
    assert_eq!(code, 3, "{result:#}");
    assert_eq!(
        found(&result, "secrets-inherit"),
        rows(&[("deploy.yml", 7, "medium")])
    );
    let inherit = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "secrets-inherit")
        .unwrap();
    assert_eq!(inherit["end_line"], 8);
    assert_eq!(
        found(&result, "overprovisioned-secrets"),
        rows(&[
            ("deploy.yml", 4, "medium"),
            ("deploy.yml", 18, "medium"),
            ("deploy.yml", 22, "medium"),
        ])
    );
    // The reusable workflow call is skipped; every other read is outside an environment.
    assert_eq!(
        found(&result, "secrets-outside-env"),
        rows(&[
            ("deploy.yml", 4, "low"),
            ("deploy.yml", 18, "low"),
            ("deploy.yml", 21, "low"),
            ("deploy.yml", 22, "low"),
            ("deploy.yml", 23, "low"),
        ])
    );
}

#[test]
fn environments_callable_workflows_and_the_job_token_are_not_outside_env() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let job = "    runs-on: ubuntu-latest\n    steps:\n      - run: ./go.sh\n        env:\n";
    write(
        root,
        ".github/workflows/ci.yml",
        format!(
            "on: push\npermissions: {{}}\njobs:\n  test:\n{job}          T: ${{{{ secrets.GITHUB_TOKEN }}}}\n          L: ${{{{ secrets['github_token'] }}}}\n          K: ${{{{ secrets.Key }}}}\n  deploy:\n    environment: ${{{{ github.ref_name }}}}\n{job}          K: ${{{{ secrets.KEY }}}}\n"
        ),
    );
    write(
        root,
        ".github/workflows/called.yml",
        format!("on: [workflow_call, push]\npermissions: {{}}\nenv:\n  K: ${{{{ secrets.KEY }}}}\njobs:\n  test:\n{job}          K: ${{{{ secrets.KEY }}}}\n"),
    );
    write(
        root,
        ".github/workflows/steps.yml",
        "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - id: one\n        run: echo ${{ secrets.KEY }}\n      - id: two\n        run: echo ${{ secrets.KEY }}\n",
    );
    let (code, result) = scan(root);
    assert_eq!(code, 3, "{result:#}");
    assert_eq!(
        found(&result, "secrets-outside-env"),
        rows(&[
            ("ci.yml", 11, "low"),
            ("steps.yml", 8, "low"),
            ("steps.yml", 10, "low")
        ])
    );
    // Each read keeps its step, and the step id is part of its fingerprint.
    let in_steps: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| {
            f["rule"] == "secrets-outside-env" && f["path"].as_str().unwrap().ends_with("steps.yml")
        })
        .collect();
    assert_eq!(in_steps[0]["step"], 1);
    assert_eq!(in_steps[1]["step"], 2);
    assert_ne!(in_steps[0]["fingerprint"], in_steps[1]["fingerprint"]);
}

#[test]
fn unsecure_commands_turned_on_in_env_or_github_env_are_reported() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    write(
        root,
        ".github/workflows/ci.yml",
        r#"on: push
permissions: {}
env:
  ACTIONS_ALLOW_UNSECURE_COMMANDS: true
jobs:
  build:
    runs-on: ubuntu-latest
    env: { ACTIONS_ALLOW_UNSECURE_COMMANDS: " TRUE" }
    steps:
      - uses: example/setup@0123456789abcdef0123456789abcdef01234567
        env:
          ACTIONS_ALLOW_UNSECURE_COMMANDS: "true"
      - run: &w |
          echo start
          echo "ACTIONS_ALLOW_UNSECURE_COMMANDS=true" >> "$GITHUB_ENV"
        env:
          ACTIONS_ALLOW_UNSECURE_COMMANDS: ${{ matrix.on }}
      - run: echo off
        env:
          ACTIONS_ALLOW_UNSECURE_COMMANDS: yes
      - run: *w
"#,
    );
    write(
        root,
        ".github/actions/old/action.yml",
        "name: old\nruns:\n  using: composite\n  steps:\n    - run: echo hi\n      shell: bash\n      env:\n        ACTIONS_ALLOW_UNSECURE_COMMANDS: True\n",
    );
    let (code, result) = scan(root);
    assert_eq!(code, 3, "{result:#}");
    assert_eq!(
        found(&result, "insecure-commands"),
        rows(&[
            ("action.yml", 7, "high"),
            ("ci.yml", 3, "high"),
            ("ci.yml", 8, "high"),
            ("ci.yml", 11, "high"),
            ("ci.yml", 15, "high"),
            ("ci.yml", 21, "high"),
        ])
    );
    let at = |line: u64| {
        result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| {
                f["rule"] == "insecure-commands"
                    && f["line"] == line
                    && f["path"].as_str().unwrap().ends_with("ci.yml")
            })
            .unwrap()
    };
    assert_eq!(at(3)["end_line"], 4);
    assert_eq!(
        (&at(3)["job"], &at(3)["step"]),
        (&Value::Null, &Value::Null)
    );
    assert_eq!(
        (&at(8)["job"], &at(8)["step"]),
        (&"build".into(), &Value::Null)
    );
    assert_eq!(
        (&at(11)["job"], &at(11)["step"]),
        (&"build".into(), &1.into())
    );
    assert_eq!(at(15)["step"], 2);
    // Reused through an alias, the write is reported at the alias.
    assert_eq!(at(21)["step"], 4);
}

/// Long alias chains above one whole-secrets value run out of work at different points of the walk; each
/// such file is an error, never a crash, and the scan still prints its result.
#[test]
fn alias_chains_that_run_out_of_work_are_errors() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    for links in (3500..=4000).step_by(100) {
        let mut text = String::from("on: push\nx0: &a0 ['${{ toJSON(secrets) }}']\n");
        for i in 1..links {
            text.push_str(&format!("x{i}: &a{i} [*a{}]\n", i - 1));
        }
        text.push_str(
            "jobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n",
        );
        write(root, &format!(".github/workflows/chain-{links}.yml"), text);
    }
    let (code, result) = scan(root);
    assert_eq!(code, 2, "{result}");
    let errors = result["errors"].as_array().unwrap();
    assert!(!errors.is_empty(), "{result}");
    assert!(errors
        .iter()
        .all(|e| e["error"].as_str().unwrap().contains("too much work")));
}

#[test]
fn nested_blocks_after_then_do_and_else_write_the_setting() {
    for script in [
        "for f in a; do { echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true; }; done >> \"$GITHUB_ENV\"",
        "if true; then if true; then\n echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true\n fi\nfi >> $GITHUB_ENV",
        "for x in a; do while true; do\n echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true\n done\ndone >> $GITHUB_ENV",
        "if false; then :; else if true; then\n echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true\n fi\nfi >> $GITHUB_ENV",
    ] {
        let temp = tempfile::tempdir().unwrap();
        let indented = script.replace('\n', "\n          ");
        write(temp.path(), ".github/workflows/ci.yml", format!("on: push\npermissions: {{}}\njobs:\n  j:\n    runs-on: x\n    steps:\n      - run: |\n          {indented}\n"));
        let (code, result) = scan(temp.path());
        assert_eq!(code, 3, "{script}: {result}");
        assert_eq!(found(&result, "insecure-commands").len(), 1, "{script}: {result}");
    }
}

#[test]
fn nested_group_propagation_exhausts_budget_instead_of_silently_passing() {
    let temp = tempfile::tempdir().unwrap();
    let script = format!(
        "{}\n{}{}\n",
        "{ ".repeat(5000),
        "          echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true\n".repeat(7000),
        "          };\n".repeat(5000)
    );
    write(temp.path(), ".github/workflows/ci.yml", format!("on: push\npermissions: {{}}\njobs:\n  j:\n    runs-on: x\n    steps:\n      - run: |\n          {script}"));
    let (code, result) = scan(temp.path());
    assert_eq!(code, 2, "{result}");
    assert!(
        result["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["error"].as_str().unwrap().contains("too much work")),
        "{result}"
    );
}

#[test]
fn stdout_descriptor_copies_respect_redirect_order() {
    let temp = tempfile::tempdir().unwrap();
    let text = r#"on: push
permissions: {}
jobs:
  j:
    runs-on: x
    steps:
      - run: |
          echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true 2>> "$GITHUB_ENV" 1>&2
          { echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true; } 2>> "$GITHUB_ENV" 1>&2
          echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true 1>&2 2>> "$GITHUB_ENV"
          echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true >> "$GITHUB_ENV" > /dev/null
"#;
    write(temp.path(), ".github/workflows/ci.yml", text);
    let (code, result) = scan(temp.path());
    assert_eq!(code, 3, "{result}");
    assert_eq!(
        found(&result, "insecure-commands"),
        rows(&[("ci.yml", 8, "high"), ("ci.yml", 9, "high")]),
        "{result}"
    );
}

#[test]
fn heredoc_data_does_not_execute_apparent_groups() {
    let temp = tempfile::tempdir().unwrap();
    let text = r#"on: push
permissions: {}
jobs:
  j:
    runs-on: x
    steps:
      - run: |
          cat <<'EOF'
          {
            echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true
          } >> "$GITHUB_ENV"
          EOF
          { echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true; } >> "$GITHUB_ENV"
"#;
    write(temp.path(), ".github/workflows/ci.yml", text);
    let (code, result) = scan(temp.path());
    assert_eq!(code, 3, "{result}");
    assert_eq!(
        found(&result, "insecure-commands"),
        rows(&[("ci.yml", 13, "high")]),
        "{result}"
    );
}

#[test]
fn comments_do_not_execute_groups_and_quoted_hashes_remain_data() {
    let temp = tempfile::tempdir().unwrap();
    let text = r#"on: push
permissions: {}
jobs:
  j:
    runs-on: x
    steps:
      - run: |
          echo ok # ; { echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true; } >> "$GITHUB_ENV"
          { echo '#' >/dev/null; echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true; } >> "$GITHUB_ENV"
          { echo x# >/dev/null; echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true; } >> "$GITHUB_ENV"
"#;
    write(temp.path(), ".github/workflows/ci.yml", text);
    let (_, result) = scan(temp.path());
    assert_eq!(
        found(&result, "insecure-commands"),
        rows(&[("ci.yml", 9, "high"), ("ci.yml", 10, "high")]),
        "{result}"
    );
}

#[test]
fn compound_conditions_print_to_the_compound_stdout() {
    let temp = tempfile::tempdir().unwrap();
    let text = r#"on: push
permissions: {}
jobs:
  j:
    runs-on: x
    steps:
      - run: |
          if echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true; then :; fi >> "$GITHUB_ENV"
          while echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true; do break; done >> "$GITHUB_ENV"
          until echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true; do :; done >> "$GITHUB_ENV"
"#;
    write(temp.path(), ".github/workflows/ci.yml", text);
    let (code, result) = scan(temp.path());
    assert_eq!(code, 3, "{result}");
    assert_eq!(
        found(&result, "insecure-commands"),
        rows(&[
            ("ci.yml", 8, "high"),
            ("ci.yml", 9, "high"),
            ("ci.yml", 10, "high")
        ]),
        "{result}"
    );
}

#[test]
fn shell_syntax_does_not_hide_later_insecure_writes() {
    let write_on = r#"echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true >> "$GITHUB_ENV""#;
    for (shell, script) in [
        ("bash", format!("bc <<< 2\n{write_on}")),
        ("bash", format!("(( x = 1<<2 ))\n{write_on}")),
        ("cmd", format!("((echo ready) & {write_on}\n)")),
        ("bash", format!("echo $(( (1+2)<<3 ))\n{write_on}")),
        (
            "bash",
            format!("for ((i=1; i<4; i<<=1)); do\n{write_on}\ndone"),
        ),
        ("bash", format!("cat <<EOF\n`{write_on}`\nEOF")),
        (
            "bash",
            "{ echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true; } >> \"$GITHUB_ENV\" | cat >/dev/null"
                .to_string(),
        ),
        ("bash", format!("echo $((1<<2))\n{write_on}")),
        ("bash", format!("cat <<END-1\ndata\nEND-1\n{write_on}")),
        (
            "bash",
            format!("cat <<'END-OF-DATA'\ndata\nEND-OF-DATA\n{write_on}"),
        ),
        ("bash", format!("cat <<EOF\n$({write_on})\nEOF")),
        ("bash", format!("{write_on} | cat >/dev/null")),
        ("bash", format!("{write_on} | cat >&2")),
        (
            "bash",
            r#"{ echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true; } | tee -a "$GITHUB_ENV""#.into(),
        ),
        (
            "bash",
            r#"{ echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true; } | cat >> "$GITHUB_ENV""#.into(),
        ),
        (
            "bash",
            "while true; do\n echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true\ndone | tee -a $GITHUB_ENV"
                .into(),
        ),
        (
            "bash",
            "echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true | tee -a \"$GITHUB_ENV\"".into(),
        ),
        (
            "cmd",
            "echo # & echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true>>\"%GITHUB_ENV%\"".into(),
        ),
        (
            "bash",
            "{\n echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true 1>&1\n} >> \"$GITHUB_ENV\"".into(),
        ),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let text = format!("on: push\npermissions: {{}}\njobs:\n  j:\n    runs-on: x\n    steps:\n      - shell: {shell}\n        run: |\n          {}\n", script.replace('\n', "\n          "));
        write(temp.path(), ".github/workflows/ci.yml", &text);
        let (code, result) = scan(temp.path());
        assert_eq!(code, 3, "{script}: {result}");
        assert_eq!(
            found(&result, "insecure-commands").len(),
            1,
            "{script}: {result}"
        );
    }
}

#[test]
fn literal_heredoc_data_and_redirected_stdout_do_not_enable_commands() {
    for script in [
        "let x=1<<2\necho ACTIONS_ALLOW_UNSECURE_COMMANDS=true >> $GITHUB_ENV\n2",
        r#"echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true >/dev/null | cat >> "$GITHUB_ENV""#,
        r#"cat <<'EOF'
`echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true >> "$GITHUB_ENV"`
EOF"#,
        r#"cat <<EOF
\`echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true >> "$GITHUB_ENV"\`
EOF"#,
        r#"{ echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true; } >/dev/null | cat >> "$GITHUB_ENV""#,
        r#"cat <<'EOF'
$(echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true >> "$GITHUB_ENV")
EOF"#,
        r#"cat <<EOF
\$(echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true >> "$GITHUB_ENV")
EOF"#,
        r#"cat <<EOF
$(echo ok) echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true >> "$GITHUB_ENV"
EOF"#,
        r#"{ echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true >&2; } >> "$GITHUB_ENV""#,
        r#"echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true >> "$GITHUB_ENV" >/dev/null"#,
    ] {
        let temp = tempfile::tempdir().unwrap();
        let text = format!("on: push\npermissions: {{}}\njobs:\n  j:\n    runs-on: x\n    steps:\n      - run: |\n          {}\n", script.replace('\n', "\n          "));
        write(temp.path(), ".github/workflows/ci.yml", &text);
        let (_, result) = scan(temp.path());
        assert!(
            found(&result, "insecure-commands").is_empty(),
            "{script}: {result}"
        );
    }
}

#[test]
fn secrets_inherit_span_covers_uses_and_secrets_lines_and_handles_order_and_aliases() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    write(
        root,
        ".github/workflows/inherit.yml",
        r#"on: push
permissions: {}
jobs:
  normal:
    uses: ./.github/workflows/a.yml
    # comment between keys
    secrets: inherit
  reversed:
    secrets: inherit
    uses: |
      ./.github/workflows/b.yml
  inline: { uses: ./.github/workflows/c.yml, secrets: inherit }
  anchored: &call
    uses: ./.github/workflows/d.yml
    secrets: inherit
  reused: *call
"#,
    );
    let (code, result) = scan(root);
    assert_eq!(code, 3, "{result:#}");
    let spans: Vec<(String, u64, Option<u64>)> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "secrets-inherit")
        .map(|f| {
            (
                f["job"].as_str().unwrap().to_string(),
                f["line"].as_u64().unwrap(),
                f["end_line"].as_u64(),
            )
        })
        .collect();
    assert_eq!(
        spans,
        vec![
            ("normal".to_string(), 5, Some(7)),
            ("reversed".to_string(), 9, Some(11)),
            ("inline".to_string(), 12, None),
            ("anchored".to_string(), 14, Some(15)),
            ("reused".to_string(), 16, None),
        ]
    );
    let state = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .env(
            "VORDA_ADVISORY_DB_DIR",
            concat!(env!("CARGO_TARGET_TMPDIR"), "/no-advisory-db"),
        )
        .current_dir(root)
        .arg("--state")
        .arg(state.path().join("never-created"))
        .args(["workflows", "--sarif"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let sarif: Value = serde_json::from_slice(&out.stdout).unwrap();
    let regions: Vec<(u64, Option<u64>)> = sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["ruleId"] == "secrets-inherit")
        .map(|r| {
            let region = &r["locations"][0]["physicalLocation"]["region"];
            (
                region["startLine"].as_u64().unwrap(),
                region["endLine"].as_u64(),
            )
        })
        .collect();
    assert_eq!(
        regions,
        vec![
            (5, Some(7)),
            (9, Some(11)),
            (12, None),
            (14, Some(15)),
            (16, None),
        ]
    );
}
