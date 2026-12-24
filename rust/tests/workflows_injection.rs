//! `vorda workflows`: `${{ }}` expressions that paste text someone outside the repository can set
//! into a `run:` script or an `actions/github-script` script (template-injection).

mod secrets_support;
use secrets_support::{assert_no_leak, redacted, write, Rng};
use serde_json::Value;
use std::{path::Path, process::Command};

const SHA: &str = "3d3c42e5aac5ba805825da76410c181273ba90b1";

/// Runs `vorda --state STATE workflows --json` in `root`, checks that none of `tokens` leaked, and
/// returns the exit code and the result.
fn scan(root: &Path, tokens: &[String]) -> (i32, Value) {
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
        .args(["workflows", "--json"])
        .output()
        .unwrap();
    assert_no_leak(&output.stdout, tokens);
    assert_no_leak(&output.stderr, tokens);
    let text = String::from_utf8(output.stdout).unwrap();
    let result = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}: {text}"));
    (output.status.code().unwrap(), result)
}

/// The 1-based line of the first line of `text` that contains `needle`.
fn line_of(text: &str, needle: &str) -> u64 {
    text.lines().position(|l| l.contains(needle)).unwrap() as u64 + 1
}

/// (file name, line, severity, context, sink, step) of every template-injection finding, in order.
fn found(result: &Value) -> Vec<(String, u64, String, String, String, u64)> {
    result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "template-injection")
        .map(|f| {
            let path = f["path"].as_str().unwrap();
            (
                path.rsplit('/').next().unwrap().to_string(),
                f["line"].as_u64().unwrap(),
                f["severity"].as_str().unwrap().to_string(),
                f["context"].as_str().unwrap().to_string(),
                f["sink"].as_str().unwrap().to_string(),
                f["step"].as_u64().unwrap_or(0),
            )
        })
        .collect()
}

fn row(
    file: &str,
    line: u64,
    severity: &str,
    context: &str,
    sink: &str,
    step: u64,
) -> (String, u64, String, String, String, u64) {
    (
        file.into(),
        line,
        severity.into(),
        context.into(),
        sink.into(),
        step,
    )
}

#[test]
fn outside_text_pasted_into_scripts_is_reported_at_its_line() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let pr = format!(
        "on: pull_request_target
permissions: {{}}
env:
  TITLE: ${{{{ github.event.pull_request.title }}}}
  PLAIN: fixed
jobs:
  a:
    runs-on: x
    steps:
      - run: |
          echo \"${{{{ github.event.issue.title }}}}\"
          echo \"${{{{ github.event.pull_request.number }}}} ${{{{ github.sha }}}} ${{{{ secrets.T }}}}\"
          echo \"$TITLE\"
          echo \"${{{{ env.title }}}} ${{{{ env.PLAIN }}}}\"
          [ \"${{{{ contains(github.event.pull_request.title, 'x') }}}}\" ] && echo ${{{{ github.head_ref == 'main' }}}}
          echo '${{{{ toJSON(github.event.pull_request) }}}}'
          echo '${{{{ github.event.pull_request.title }}' # unclosed
      - uses: actions/github-script@{SHA}
        with:
          script: console.log('${{{{ github.event.comment.body }}}}')
      - uses: actions/checkout@{SHA}
        with:
          ref: ${{{{ github.head_ref }}}}
      - run: echo ${{{{ github.event.issue.labels[0].name }}}} ${{{{ format('{{0}}', github.event['head_commit'].message) }}}}
"
    );
    write(root, ".github/workflows/pr.yml", &pr);
    let dispatch = "on: workflow_dispatch
permissions: {}
jobs:
  a:
    runs-on: x
    env:
      NAME: ${{ inputs.name }}
    steps:
      - run: echo ${{ inputs.name }} ${{ github.event.issue.title || 'none' }}
        env:
          NAME: plain
      - run: echo ${{ env.NAME }}
";
    write(root, ".github/workflows/dispatch.yml", dispatch);
    let called = "on: workflow_call
jobs:
  a:
    runs-on: x
    steps:
      - &script
        run: echo ${{ inputs.name }}
  b:
    runs-on: x
    steps:
      - *script
";
    write(root, ".github/workflows/called.yml", called);
    let action = "runs:
  using: composite
  steps:
    - run: echo ${{ inputs.x }}
      shell: bash
    - run: >-
        echo
        \"${{ github.event.pull_request.title }}\"
      shell: bash
";
    write(root, ".github/actions/x/action.yml", action);
    let typed = "on:
  workflow_call:
    inputs:
      n: {type: number}
      s: {type: string}
  workflow_dispatch:
    inputs:
      s: {type: boolean}
      c: {type: choice, options: [a, b]}
jobs:
  a:
    runs-on: x
    steps:
      - run: echo ${{ inputs.n }} ${{ inputs.C }} ${{ github.event.inputs.c }} ${{ github.event.pull_request.head.repo.fork }}
      - run: echo ${{ inputs.s }}
";
    write(root, ".github/workflows/typed.yml", typed);

    let (code, result) = scan(root, &[]);
    assert_eq!(code, 3, "{result}");
    let alias = line_of(called, "- *script");
    assert_eq!(
        found(&result),
        [
            row("action.yml", 4, "medium", "inputs.x", "run", 1),
            row(
                "action.yml",
                7,
                "high",
                "github.event.pull_request.title",
                "run",
                2
            ),
            row("called.yml", 7, "medium", "inputs.name", "run", 1),
            row("called.yml", alias, "medium", "inputs.name", "run", 1),
            row("dispatch.yml", 9, "low", "inputs.name", "run", 1),
            row(
                "dispatch.yml",
                9,
                "medium",
                "github.event.issue.title",
                "run",
                1
            ),
            row("dispatch.yml", 12, "low", "inputs.name", "run", 2),
            row(
                "pr.yml",
                line_of(&pr, "issue.title"),
                "high",
                "github.event.issue.title",
                "run",
                1
            ),
            row(
                "pr.yml",
                line_of(&pr, "env.title"),
                "high",
                "github.event.pull_request.title",
                "run",
                1
            ),
            row(
                "pr.yml",
                line_of(&pr, "toJSON"),
                "high",
                "github.event.pull_request",
                "run",
                1
            ),
            row(
                "pr.yml",
                line_of(&pr, "script:"),
                "high",
                "github.event.comment.body",
                "script",
                2
            ),
            row(
                "pr.yml",
                line_of(&pr, "labels[0]"),
                "low",
                "github.event.issue.labels.*.name",
                "run",
                4
            ),
            row(
                "pr.yml",
                line_of(&pr, "labels[0]"),
                "high",
                "github.event.head_commit.message",
                "run",
                4
            ),
            row("typed.yml", 15, "medium", "inputs.s", "run", 2),
        ]
    );
    let findings = result["findings"].as_array().unwrap();
    let via = findings.iter().find(|f| f["env"] == "TITLE").unwrap();
    assert_eq!(via["context"], "github.event.pull_request.title");
    assert_eq!(via["expression"], "${{ env.title }}");
    let message = via["message"].as_str().unwrap();
    assert!(
        message.contains("env.TITLE") && message.contains("github.event.pull_request.title"),
        "{message}"
    );
    let direct = findings
        .iter()
        .find(|f| f["rule"] == "template-injection" && f["sink"] == "run" && f["env"].is_null())
        .unwrap();
    assert!(
        direct["message"]
            .as_str()
            .unwrap()
            .contains("${{ inputs.x }}"),
        "{direct}"
    );
}

#[test]
fn values_copied_into_a_finding_are_redacted_and_cut() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let token = Rng(0x0057_0F10_0003).token("ghp_");
    let workflow = format!(
        "on: issues\npermissions: {{}}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo ${{{{ format('{} {token} {}', github.event.issue.body) }}}}\n      - run: echo ${{{{ github.event.issue['{token}'] }}}}\n",
        "a".repeat(100),
        "b".repeat(80)
    );
    write(root, ".github/workflows/w.yml", &workflow);
    let (code, result) = scan(root, std::slice::from_ref(&token));
    assert_eq!(code, 3, "{result}");
    let finding = &result["findings"][0];
    assert_eq!(finding["context"], "github.event.issue.body");
    let expression = finding["expression"].as_str().unwrap();
    assert!(expression.chars().count() <= 200, "{expression}");
    assert!(expression.contains(&redacted(&token)), "{expression}");
    // A token used as a property name stays as written in `context`, so it is redacted there too.
    let keyed = &result["findings"][1];
    let context = keyed["context"].as_str().unwrap();
    assert_eq!(context, format!("github.event.issue.{}", redacted(&token)));
    assert!(
        keyed["message"].as_str().unwrap().contains(context),
        "{keyed}"
    );
}

#[test]
fn outputs_and_env_read_through_env_are_followed_to_their_source() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let text = "on: issues
permissions: {}
env:
  BODY: ${{ github.event.issue.body }}
jobs:
  build:
    runs-on: x
    env:
      TITLE: ${{ github.event.issue.title }}
    outputs:
      title: ${{ steps.meta.outputs.title }}
      fixed: ${{ steps.meta.outputs.size }}
    steps:
      - id: meta
        env:
          T: ${{ env.TITLE }}
        run: |
          echo \"title=$T\" >> \"$GITHUB_OUTPUT\"
          size=\"$T\"
          echo \"size=3\" >> \"$GITHUB_OUTPUT\"
          echo \"xsize=$T\" >> \"$GITHUB_OUTPUT\"
          {
            echo \"notes<<EOF\"
            echo \"$BODY\"
            echo EOF
          } >> \"$GITHUB_OUTPUT\"
      - id: tool
        uses: some/action@SHA
      - id: files
        uses: tj-actions/changed-files@SHA
      - run: echo ${{ steps.meta.outputs.title }}
      - run: echo ${{ steps.meta.outputs.size }}
      - run: echo ${{ steps.meta.outputs.notes }}
      - run: echo ${{ steps.tool.outputs.x }}
      - run: echo ${{ steps.files.outputs.all_changed_files }} ${{ steps.files.outputs.any_changed }}
      - env:
          T2: ${{ env.TITLE }}
        run: echo ${{ env.T2 }}
      - uses: actions/github-script@SHA
        with:
          Script: console.log(\"${{ github.event.issue.title }}\")
      - id: br
        uses: tj-actions/branch-names@SHA
      - run: echo ${{ steps.br.outputs.head_ref_branch }}
      - run: echo ${{ steps.br.outputs.base_ref_branch }}
  after:
    needs: build
    runs-on: x
    steps:
      - run: echo ${{ needs.build.outputs.title }}
      - run: echo ${{ needs.build.outputs.fixed }}
"
    .replace("SHA", SHA);
    write(root, ".github/workflows/w.yml", &text);
    let (code, result) = scan(root, &[]);
    assert_eq!(code, 3, "{result}");
    let title = "github.event.issue.title";
    assert_eq!(
        found(&result),
        [
            row(
                "w.yml",
                line_of(&text, "- run: echo ${{ steps.meta.outputs.title"),
                "high",
                title,
                "run",
                4
            ),
            row(
                "w.yml",
                line_of(&text, "outputs.notes"),
                "high",
                "github.event.issue.body",
                "run",
                6
            ),
            row(
                "w.yml",
                line_of(&text, "outputs.all_changed_files"),
                "high",
                "steps.files.outputs.all_changed_files",
                "run",
                8
            ),
            row("w.yml", line_of(&text, "env.T2"), "high", title, "run", 9),
            row(
                "w.yml",
                line_of(&text, "Script:"),
                "high",
                title,
                "script",
                10
            ),
            row(
                "w.yml",
                line_of(&text, "outputs.head_ref_branch"),
                "high",
                "steps.br.outputs.head_ref_branch",
                "run",
                12
            ),
            row(
                "w.yml",
                line_of(&text, "needs.build.outputs.title"),
                "high",
                title,
                "run",
                1
            ),
        ]
    );
    let findings = result["findings"].as_array().unwrap();
    let output = &findings[0];
    assert!(output["env"].is_null(), "{output}");
    let message = output["message"].as_str().unwrap();
    assert!(
        message.contains("${{ steps.meta.outputs.title }} (set from github.event.issue.title)"),
        "{message}"
    );
    assert_eq!(findings[3]["env"], "T2");
}

#[test]
fn chains_stop_after_four_reads_and_only_text_outputs_of_known_actions_count() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let text = "on: pull_request_target
permissions: {}
env:
  W: ${{ github.event.pull_request.title }}
jobs:
  a:
    runs-on: x
    env:
      J: ${{ env.W }}
    outputs:
      o: ${{ steps.s.outputs.x }}
    steps:
      - id: t
        env:
          S: ${{ env.J }}
        run: echo \"z=${{ env.S }}\" >> \"$GITHUB_OUTPUT\"
      - id: s
        env:
          S: ${{ env.J }}
        run: |
          echo \"x=${{ env.S }}\" >> \"$GITHUB_OUTPUT\"
          echo \"y=${{ steps.t.outputs.z }}\" >> \"$GITHUB_OUTPUT\"
          echo \"notes<<END\" >> \"$GITHUB_OUTPUT\"
          echo APPENDED >> \"$GITHUB_OUTPUT\"
          echo \"$S\" >> \"$GITHUB_OUTPUT\"
          echo END >> \"$GITHUB_OUTPUT\"
      - id: changed
        uses: tj-actions/changed-files@SHA
      - id: br
        uses: tj-actions/branch-names@SHA
      - run: echo ${{ steps.s.outputs.x }}
      - run: echo ${{ steps.s.outputs.y }}
      - run: echo ${{ steps.s.outputs.notes }}
      - run: echo ${{ steps.changed.outputs.all_changed_files_count }} ${{ steps.br.outputs.default_branch }} ${{ steps.br.outputs.ref_branch }}
      - run: echo ${{ steps.br.outputs.current_branch }}
  b:
    needs: a
    runs-on: x
    steps:
      - run: echo ${{ needs.a.outputs.o }}
"
    .replace("SHA", SHA);
    write(root, ".github/workflows/w.yml", &text);
    let (code, result) = scan(root, &[]);
    assert_eq!(code, 3, "{result}");
    let title = "github.event.pull_request.title";
    // Four reads (for example steps.t, env.S, env.J, env.W) are followed; five (steps.s.outputs.y
    // through steps.t, or the job output through steps.s) are not.
    let at = |needle| line_of(&text, needle);
    assert_eq!(
        found(&result),
        [
            row("w.yml", at("z=${{ env.S }}"), "high", title, "run", 1),
            row("w.yml", at("x=${{ env.S }}"), "high", title, "run", 2),
            row("w.yml", at("y=${{ steps.t"), "high", title, "run", 2),
            row(
                "w.yml",
                at("echo ${{ steps.s.outputs.x"),
                "high",
                title,
                "run",
                5
            ),
            row("w.yml", at("outputs.notes"), "high", title, "run", 7),
            row(
                "w.yml",
                at("outputs.current_branch"),
                "high",
                "steps.br.outputs.current_branch",
                "run",
                9
            ),
        ]
    );
}

#[test]
fn matrix_values_set_from_outside_text_are_followed() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let text = "on: [pull_request_target, push]
permissions: {}
jobs:
  plan:
    runs-on: x
    outputs:
      names: ${{ steps.s.outputs.names }}
    steps:
      - id: s
        run: echo \"names=${{ github.event.pull_request.title }}\" >> \"$GITHUB_OUTPUT\"
  whole:
    needs: plan
    runs-on: x
    strategy:
      matrix: ${{ fromJSON(needs.plan.outputs.names) }}
    steps:
      - run: echo ${{ matrix.name }}
  keyed:
    runs-on: x
    strategy:
      matrix:
        os: [linux, mac]
        label: ['${{ github.head_ref }}']
        build:
          - version: '20'
            note: ${{ github.event.pull_request.title }}
        include:
          - extra: ${{ github.event.pull_request.body }}
    steps:
      - run: echo ${{ matrix.os }} ${{ matrix.LABEL }}
      - run: echo ${{ matrix.extra }}
      - run: echo ${{ matrix.missing }}
      - run: echo ${{ matrix.build.version }} ${{ matrix.build.NOTE }}
      - run: echo ${{ toJSON(matrix.build.*) }}
  rows:
    runs-on: x
    strategy:
      matrix:
        os: [linux]
        include:
          - ${{ fromJSON(needs.plan.outputs.names) }}
    needs: plan
    steps:
      - run: echo ${{ matrix.row }}
  whole-strategy:
    needs: plan
    runs-on: x
    strategy: ${{ fromJSON(needs.plan.outputs.names) }}
    steps:
      - run: echo ${{ matrix.any }}
  fixed:
    runs-on: x
    strategy:
      matrix:
        os: [linux, mac]
        include: ${{ fromJSON('[{\"os\":\"win\"}]') }}
    steps:
      - run: echo ${{ matrix.os }}
";
    write(root, ".github/workflows/m.yml", text);
    let (code, result) = scan(root, &[]);
    assert_eq!(code, 3, "{result}");
    let rows: Vec<_> = found(&result)
        .into_iter()
        .filter(|(_, line, ..)| *line > line_of(text, "whole:"))
        .collect();
    assert_eq!(
        rows,
        [
            row(
                "m.yml",
                line_of(text, "matrix.name"),
                "high",
                "github.event.pull_request.title",
                "run",
                1
            ),
            row(
                "m.yml",
                line_of(text, "matrix.LABEL"),
                "high",
                "github.head_ref",
                "run",
                1
            ),
            row(
                "m.yml",
                line_of(text, "matrix.extra"),
                "high",
                "github.event.pull_request.body",
                "run",
                2
            ),
            row(
                "m.yml",
                line_of(text, "matrix.build.version"),
                "high",
                "github.event.pull_request.title",
                "run",
                4
            ),
            row(
                "m.yml",
                line_of(text, "matrix.build.*"),
                "high",
                "github.event.pull_request.title",
                "run",
                5
            ),
            row(
                "m.yml",
                line_of(text, "matrix.row"),
                "high",
                "github.event.pull_request.title",
                "run",
                1
            ),
            row(
                "m.yml",
                line_of(text, "matrix.any"),
                "high",
                "github.event.pull_request.title",
                "run",
                1
            ),
        ]
    );
    let via = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["expression"] == "${{ matrix.extra }}")
        .unwrap();
    assert!(
        via["message"]
            .as_str()
            .unwrap()
            .starts_with("${{ matrix.extra }} (set from github.event.pull_request.body)"),
        "{via}"
    );
}

#[test]
fn code_inputs_of_other_actions_are_sinks() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let text = "on: issue_comment
permissions: {}
jobs:
  a:
    runs-on: x
    steps:
      - uses: azure/cli@SHA
        with:
          InlineScript: echo ${{ github.event.comment.body }}
      - uses: appleboy/ssh-action@SHA
        with:
          script: |
            cd app
            echo ${{ github.event.issue.title }}
      - uses: addnab/docker-run-action@SHA
        with:
          image: x
          options: -e A=${{ github.event.comment.body }}
          run: make
      - uses: mikefarah/yq/sub@SHA
        with:
          cmd: yq ${{ github.event.comment.body }}
      - uses: azure/login@SHA
        with:
          inlineScript: ${{ github.event.comment.body }}
"
    .replace("SHA", SHA);
    write(root, ".github/workflows/i.yml", &text);
    let (code, result) = scan(root, &[]);
    assert_eq!(code, 3, "{result}");
    let body = "github.event.comment.body";
    assert_eq!(
        found(&result),
        [
            row(
                "i.yml",
                line_of(&text, "InlineScript"),
                "high",
                body,
                "inlineScript",
                1
            ),
            row(
                "i.yml",
                line_of(&text, "issue.title"),
                "high",
                "github.event.issue.title",
                "script",
                2
            ),
            row(
                "i.yml",
                line_of(&text, "options:"),
                "high",
                body,
                "options",
                3
            ),
        ]
    );
    let first = &result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "template-injection")
        .unwrap();
    assert_eq!(first["action"], "azure/cli");
    assert!(
        first["message"]
            .as_str()
            .unwrap()
            .contains("the inlineScript input of azure/cli"),
        "{first}"
    );
}

#[test]
fn whole_matrix_and_wildcards_follow_only_selected_fields() {
    let temp = tempfile::tempdir().unwrap();
    let text = r#"on: pull_request_target
permissions: {}
jobs:
  j:
    runs-on: x
    strategy:
      matrix:
        title: ['${{ github.event.pull_request.title }}']
        build: [{a: {version: '20', note: '${{ github.event.pull_request.title }}'}}]
    steps:
      - run: echo '${{ toJSON(matrix) }}'
      - run: echo '${{ join(matrix.*, ' ') }}'
      - run: echo '${{ toJSON(matrix.build.*.version) }}'
      - run: echo '${{ toJSON(matrix.build.*.note) }}'
"#;
    write(temp.path(), ".github/workflows/ci.yml", text);
    let (code, result) = scan(temp.path(), &[]);
    assert_eq!(code, 3, "{result}");
    let lines: Vec<_> = found(&result).into_iter().map(|row| row.1).collect();
    assert_eq!(lines, [11, 12, 14], "{result}");
}

#[test]
fn octokit_request_action_data_output_is_reported_in_run_and_ignored_for_other_outputs() {
    let temp = tempfile::tempdir().unwrap();
    let text = format!(
        "on: repository_dispatch
permissions: {{}}
jobs:
  find:
    runs-on: ubuntu-latest
    steps:
      - id: runs
        uses: octokit/request-action@{SHA}
        with:
          route: GET /repos/org/repo/actions/workflows/ci.yml/runs
      - run: |
          echo \"id=${{{{ fromJson(steps.runs.outputs.data).workflow_runs[0].id }}}}\" >> \"$GITHUB_OUTPUT\"
      - run: echo ${{{{ steps.runs.outputs.status }}}}
"
    );
    write(temp.path(), ".github/workflows/octokit.yml", &text);
    let (code, result) = scan(temp.path(), &[]);
    assert_eq!(code, 3, "{result}");
    assert_eq!(
        found(&result),
        [row(
            "octokit.yml",
            line_of(&text, "fromJson(steps.runs.outputs.data)"),
            "medium",
            "steps.runs.outputs.data",
            "run",
            2,
        )]
    );
}
