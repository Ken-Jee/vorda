//! `vorda workflows`: writes of outside or unchecked text to `GITHUB_ENV` and `GITHUB_PATH`
//! (`github-env`), checkout tokens uploaded in artifacts (`artipacked`), and `${{ env.NAME }}`
//! followed back to the step that wrote it to `GITHUB_ENV`.

mod secrets_support;
use secrets_support::write;
use serde_json::Value;
use std::{path::Path, process::Command};

fn scan(root: &Path) -> (i32, Value) {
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
    (
        output.status.code().unwrap(),
        serde_json::from_slice(&output.stdout).unwrap(),
    )
}

/// (line, end_line, severity) of every finding of `rule` in output order.
fn spans(result: &Value, rule: &str) -> Vec<(u64, Option<u64>, String)> {
    result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == rule)
        .map(|f| {
            (
                f["line"].as_u64().unwrap(),
                f["end_line"].as_u64(),
                f["severity"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn span_rows(list: &[(u64, Option<u64>, &str)]) -> Vec<(u64, Option<u64>, String)> {
    list.iter()
        .map(|&(l, e, s)| (l, e, s.to_string()))
        .collect()
}

/// (line, severity) of every finding of `rule` in output order.
fn found(result: &Value, rule: &str) -> Vec<(u64, String)> {
    result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == rule)
        .map(|f| {
            (
                f["line"].as_u64().unwrap(),
                f["severity"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

/// The first finding of `rule`.
fn first<'a>(result: &'a Value, rule: &str) -> &'a Value {
    result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == rule)
        .unwrap()
}

fn rows(list: &[(u64, &str)]) -> Vec<(u64, String)> {
    list.iter().map(|&(l, s)| (l, s.to_string())).collect()
}

#[test]
fn env_file_writes_are_graded_by_what_they_write_on_dangerous_triggers() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let text = r#"on: [pull_request_target]
permissions: {}
jobs:
  a:
    runs-on: x
    env:
      HEAD: ${{ github.head_ref }}
      FIXED: release
    steps:
      - run: echo "T=${{ github.event.pull_request.title }}" >> $GITHUB_ENV
      - run: |
          echo "B=$HEAD" >> "$GITHUB_ENV"
          echo "F=$FIXED" >> "$GITHUB_ENV"
          echo "N=${{ github.event.pull_request.number }}" >> ${GITHUB_ENV}
          echo "$HOME/bin" >> $GITHUB_PATH
          # echo "C=${{ github.event.pull_request.title }}" >> $GITHUB_ENV
          cat "$GITHUB_ENV"
          echo "S=$(cat version.txt)" >> "$GITHUB_ENV"
          x=$(echo "$HEAD" | cut -c1-8)
          echo "X=$x" | tee -a "$GITHUB_ENV"
          {
            echo "BODY<<EOF"
            echo "${{ github.event.pull_request.body }}"
            echo EOF
          } >> "$GITHUB_ENV"
          cat <<EOF >> "$GITHUB_ENV"
          LITERAL=1
          EOF
          echo "V=${{ steps.meta.outputs.version }}" >> $GITHUB_ENV
      - shell: pwsh
        run: |
          "P=$env:HEAD" >> $env:GITHUB_ENV
          Add-Content -Path $env:GITHUB_PATH -Value "C:\tools"
"#;
    write(root, ".github/workflows/w.yml", text);
    let (code, result) = scan(root);
    assert_eq!(code, 3);
    assert_eq!(
        spans(&result, "github-env"),
        span_rows(&[
            (10, None, "high"),
            (11, Some(12), "high"),
            (11, Some(18), "medium"),
            (11, Some(20), "high"),
            (11, Some(25), "high"),
            (11, Some(29), "medium"),
            (31, Some(32), "high"),
        ])
    );
    let env = first(&result, "github-env");
    assert_eq!(env["file"], "GITHUB_ENV");
    assert_eq!(env["context"], "github.event.pull_request.title");
    // The same writes are not a privilege problem on a plain pull_request.
    write(
        root,
        ".github/workflows/w.yml",
        text.replace("pull_request_target", "pull_request"),
    );
    assert_eq!(found(&scan(root).1, "github-env"), vec![]);
}

#[test]
fn composite_actions_report_input_writes_and_issue_comment_counts() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    write(
        root,
        "action.yml",
        r#"runs:
  using: composite
  steps:
    - shell: bash
      run: echo "$GITHUB_ACTION_PATH/bin" >> "$GITHUB_PATH"
    - shell: bash
      run: echo "V=${{ inputs.version }}" >> "$GITHUB_ENV"
    - shell: bash
      run: cat env.txt >> "$GITHUB_ENV"
"#,
    );
    write(
        root,
        ".github/workflows/c.yml",
        r#"on:
  issue_comment:
permissions: {}
jobs:
  a:
    runs-on: x
    steps:
      - run: echo "C=${{ github.event.comment.body }}" >> "$GITHUB_ENV"
      - run: echo "I=${{ github.event.issue.number }}" >> "$GITHUB_ENV"
      - run: |
          H="${GITHUB_SERVER_URL#https://}"
          H="${H#http://}"
          echo "H=${H}" >> "$GITHUB_ENV"
"#,
    );
    let result = scan(root).1;
    let mut lines: Vec<(String, u64, String)> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "github-env")
        .map(|f| {
            (
                f["path"].as_str().unwrap().replace('\\', "/"),
                f["line"].as_u64().unwrap(),
                f["severity"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    lines.sort();
    assert_eq!(
        lines,
        vec![
            (
                "./.github/workflows/c.yml".to_string(),
                8,
                "high".to_string()
            ),
            ("./action.yml".to_string(), 7, "medium".to_string()),
            ("./action.yml".to_string(), 9, "low".to_string()),
        ]
    );
}

#[test]
fn env_values_written_to_github_env_are_followed_by_template_injection() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    write(
        root,
        ".github/workflows/w.yml",
        r#"on: pull_request
permissions: {}
jobs:
  a:
    runs-on: x
    steps:
      - env:
          T: ${{ github.event.pull_request.title }}
        run: echo "TITLE=$T" >> "$GITHUB_ENV"
      - run: echo "${{ env.TITLE }}"
      - run: echo "${{ env.OTHER }}"
      - id: o
        env:
          T: ${{ github.event.pull_request.title }}
        run: |
          {
            echo "name=$T"
          } >> "$GITHUB_OUTPUT"
      - run: echo "${{ steps.o.outputs.name }}"
  b:
    runs-on: x
    steps:
      - run: echo "${{ env.LATE }}"
      - env:
          T: ${{ github.event.pull_request.title }}
        run: echo "LATE=$T" >> "$GITHUB_ENV"
"#,
    );
    let result = scan(root).1;
    assert_eq!(
        found(&result, "template-injection"),
        rows(&[(10, "high"), (19, "high")])
    );
    let finding = first(&result, "template-injection");
    assert_eq!(finding["context"], "github.event.pull_request.title");
}

#[test]
fn checkout_tokens_are_reported_only_when_an_upload_can_carry_the_git_folder() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let sha = "ea165f8d65b6e75b540449e92b4886f43607fa02";
    let text = format!(
        r#"on: push
permissions: {{}}
jobs:
  old:
    runs-on: x
    steps:
      - uses: actions/checkout@v4
      - uses: actions/upload-artifact@{sha} # v4.3.6
        with:
          path: .
  hidden:
    runs-on: x
    steps:
      - uses: actions/checkout@v5
      - uses: actions/upload-artifact@v4
        with:
          path: |
            dist/
            ${{{{ github.workspace }}}}
          include-hidden-files: true
  unknown:
    runs-on: x
    steps:
      - uses: actions/checkout@v4
        with:
          path: src
      - uses: actions/upload-artifact@{sha}
        with:
          path: src/
  safe:
    runs-on: x
    steps:
      - uses: actions/checkout@v4
      - uses: actions/checkout@v6
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: actions/upload-artifact@v4
        with:
          path: .
      - uses: actions/upload-artifact@{sha} # v4.6.2
        with:
          path: .
      - uses: actions/upload-artifact@v3.1.0
        with:
          path: |
            dist/
            !.
  later:
    runs-on: x
    steps:
      - uses: actions/upload-artifact@v2
        with:
          path: .
      - uses: actions/checkout@v6.0.1
  six:
    runs-on: x
    steps:
      - uses: actions/checkout@v6
      - uses: actions/upload-artifact@v4.3.6
        with:
          path: .
  six-sha:
    runs-on: x
    steps:
      - uses: actions/checkout@{sha} # v6
      - uses: actions/upload-artifact@v4
        with:
          path: .
          include-hidden-files: true
  five-sha:
    runs-on: x
    steps:
      - uses: actions/checkout@{sha} # v5
      - uses: actions/upload-artifact@v4
        with:
          path: .
          include-hidden-files: true
"#
    );
    write(root, ".github/workflows/w.yml", &text);
    let result = scan(root).1;
    assert_eq!(
        found(&result, "artipacked"),
        rows(&[(7, "high"), (14, "high"), (24, "medium"), (74, "high")])
    );
    let leak = first(&result, "artipacked");
    assert_eq!(leak["upload_step"], 2);
    assert_eq!(
        leak["upload"],
        format!("actions/upload-artifact@{sha}").as_str()
    );
}

#[test]
fn loops_in_groups_exclusions_and_narrow_globs_keep_their_meaning() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    write(
        root,
        ".github/workflows/w.yml",
        r#"on: [pull_request_target]
permissions: {}
jobs:
  a:
    runs-on: x
    steps:
      - env:
          T: ${{ github.event.pull_request.title }}
        run: |
          {
            echo "TITLE=$T"
            for x in a b; do echo "X_$x=1"; done
          } >> "$GITHUB_ENV"
  b:
    runs-on: x
    steps:
      - uses: actions/checkout@v4
      - uses: actions/upload-artifact@v2
        with:
          path: |
            .
            !.git
      - uses: actions/upload-artifact@v2
        with:
          path: "**/target/surefire-reports/*.xml"
  c:
    runs-on: x
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: no
      - uses: actions/upload-artifact@v2
        with:
          path: .
  d:
    runs-on: x
    steps:
      - uses: actions/checkout@v4
      - uses: actions/upload-artifact@v2
        with:
          path: "**/.git"
  e:
    runs-on: x
    steps:
      - uses: actions/checkout@v4
      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4
        with:
          path: .
"#,
    );
    let result = scan(root).1;
    assert_eq!(
        spans(&result, "github-env"),
        span_rows(&[(9, Some(13), "high")])
    );
    assert_eq!(
        found(&result, "artipacked"),
        rows(&[(38, "high"), (45, "medium")])
    );
}

#[test]
fn github_env_spans_cover_run_block_and_respect_aliases_and_sarif() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    write(
        root,
        ".github/workflows/spans.yml",
        r#"on: pull_request_target
permissions: {}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: &shared |

          echo "A=${{ github.event.pull_request.title }}" >> $GITHUB_ENV
      - run: *shared
      - &aliased_step
        run: >
          echo "B=${{ github.event.pull_request.title }}" >> $GITHUB_ENV
      - *aliased_step
      - run: echo "C=${{ github.event.pull_request.title }}" >> $GITHUB_ENV
"#,
    );
    let (code, result) = scan(root);
    assert_eq!(code, 3, "{result:#}");
    assert_eq!(
        spans(&result, "github-env"),
        span_rows(&[
            (7, Some(9), "high"),
            (10, None, "high"),
            (12, Some(13), "high"),
            (14, None, "high"),
            (15, None, "high"),
        ])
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
        .filter(|r| r["ruleId"] == "github-env")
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
            (7, Some(9)),
            (10, None),
            (12, Some(13)),
            (14, None),
            (15, None)
        ]
    );
}
