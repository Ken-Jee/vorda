//! `vorda workflows`: actions and reusable workflows from archived repositories (`archived-uses`).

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

/// (file name, line, column, uses) of each `archived-uses` finding.
fn found(result: &Value) -> Vec<(String, u64, u64, String)> {
    let mut rows: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "archived-uses")
        .map(|f| {
            assert_eq!(f["severity"], "medium");
            let path = f["path"].as_str().unwrap().replace('\\', "/");
            (
                path.rsplit('/').next().unwrap().to_string(),
                f["line"].as_u64().unwrap(),
                f["column"].as_u64().unwrap(),
                f["uses"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    rows.sort();
    rows
}

const SHA: &str = "e932e7af67fc4a8fc77bd86b744acd4e42fe3543";

/// zizmor's own test file `archived-uses.yml`.
const ZIZMOR: &str = r#"name: archived-uses

on: [push, pull_request]

concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true

permissions: {}

jobs:
  archived-uses:
    name: archived-uses
    runs-on: ubuntu-latest
    steps:
      - name: setup ruby
        uses: actions/setup-ruby@e932e7af67fc4a8fc77bd86b744acd4e42fe3543 # v1.1.3

      - name: SETUP RUBY BUT LOUDLY
        uses: ACTIONS/SETUP-RUBY@e932e7af67fc4a8fc77bd86b744acd4e42fe3543 # v1.1.3

  archived-uses-reusable:
    name: archived-uses-reusable
    uses: actions/setup-ruby/.github/workflows/notreal.yml@e932e7af67fc4a8fc77bd86b744acd4e42fe3543 # v1.1.3
"#;

#[test]
fn zizmor_test_files_archived_repositories_are_reported() {
    let temp = tempfile::tempdir().unwrap();
    write(temp.path(), ".github/workflows/archived-uses.yml", ZIZMOR);
    // zizmor's composite action test file.
    write(
        temp.path(),
        ".github/actions/archived/action.yml",
        format!("name: archived-uses\n\ndescription: archived-uses composite action\n\nruns:\n  using: composite\n  steps:\n    - name: setup ruby\n      uses: actions/setup-ruby@{SHA} # v1.1.3\n"),
    );
    let (code, result) = scan(temp.path());
    assert_eq!(code, 3, "{result:#}");
    let row = |f: &str, l: u64, c: u64, u: &str| (f.to_string(), l, c, u.to_string());
    assert_eq!(
        found(&result),
        vec![
            row("action.yml", 9, 13, &format!("actions/setup-ruby@{SHA}")),
            row(
                "archived-uses.yml",
                17,
                15,
                &format!("actions/setup-ruby@{SHA}")
            ),
            row(
                "archived-uses.yml",
                20,
                15,
                &format!("ACTIONS/SETUP-RUBY@{SHA}")
            ),
            row(
                "archived-uses.yml",
                24,
                11,
                &format!("actions/setup-ruby/.github/workflows/notreal.yml@{SHA}")
            ),
        ]
    );
    let loud = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "archived-uses" && f["line"] == 20)
        .unwrap();
    assert_eq!(
        loud["message"],
        "ACTIONS/SETUP-RUBY is an archived repository, so it gets no more fixes, security fixes included; replace it with a maintained action or workflow"
    );
    assert_eq!(loud["job"], "archived-uses");
    assert_eq!(loud["step"], 2);
    // The pinned steps have no other finding.
    assert_eq!(result["findings"].as_array().unwrap().len(), 4);
}

#[test]
fn only_listed_repositories_are_archived() {
    let temp = tempfile::tempdir().unwrap();
    write(
        temp.path(),
        ".github/workflows/ci.yml",
        r#"on: push
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions-rs/toolchain@v1
      - uses: actions-rs/toolchain/sub@v1
      - uses: actions/checkout@v4
      - uses: actions-rs-fork/toolchain@v1
      - uses: actions/setup-ruby-next@v1
      - uses: ./actions/setup-ruby
      - uses: docker://actions/setup-ruby:latest
"#,
    );
    let (code, result) = scan(temp.path());
    assert_eq!(code, 3, "{result:#}");
    let lines: Vec<u64> = found(&result).iter().map(|r| r.1).collect();
    assert_eq!(lines, vec![7, 8]);
    // Archived and unpinned are separate findings on the same line.
    let unpinned: Vec<u64> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "unpinned-uses")
        .map(|f| f["line"].as_u64().unwrap())
        .collect();
    assert_eq!(unpinned, vec![7, 8, 9, 10, 11, 13]);
}

/// Spellings of an archived `uses:` value: quotes, any case, no ref, flow style, anchors and
/// aliases, a full SHA, a trailing comment, a sub-path, a reusable workflow call, a workflow
/// template and an `action.yaml`. Near names, local paths and Docker images are not archived.
#[test]
fn archived_repositories_are_found_in_every_spelling() {
    let temp = tempfile::tempdir().unwrap();
    write(
        temp.path(),
        ".github/workflows/ci.yml",
        r#"on: push
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: "actions/create-release@v1"
      - uses: 'actions-rs/cargo@main'
      - uses: Actions-RS/Clippy-Check@v1
      - uses: actions/upload-release-asset
      - {uses: 8398a7/action-slack@v3}
      - &tool
        uses: actions-rs/toolchain@v1
      - *tool
      - uses: actions-rs/grcov@0123456789012345678901234567890123456789 # v0.1
      - uses: actions-rs/tarpaulin@v0.1.0 # pinned later
      - uses: actions/setup-elixir/sub/dir@v1
      - uses: actions/setup-rubyy@v1
      - uses: actions/setup-ru@v1
      - uses: setup-ruby/actions@v1
      - uses: ./.github/actions/setup-ruby
      - uses: docker://actions-rs/cargo:latest
      - uses: actions-rs@v1
  call:
    uses: AZURE/container-scan/.github/workflows/scan.yml@v1
"#,
    );
    write(
        temp.path(),
        ".github/workflow-templates/release.yml",
        "on: push\npermissions: {}\njobs:\n  r:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/setup-haskell@v1\n",
    );
    write(
        temp.path(),
        "action.yaml",
        "name: a\ndescription: a\nruns:\n  using: composite\n  steps:\n    - uses: actions-rs/install@v0.1\n",
    );
    let (code, result) = scan(temp.path());
    assert_eq!(code, 3, "{result:#}");
    let rows: Vec<(String, u64, String)> = found(&result)
        .into_iter()
        .map(|(file, line, _, uses)| (file, line, uses))
        .collect();
    let row = |f: &str, l: u64, u: &str| (f.to_string(), l, u.to_string());
    assert_eq!(
        rows,
        vec![
            row("action.yaml", 6, "actions-rs/install@v0.1"),
            row("ci.yml", 7, "actions/create-release@v1"),
            row("ci.yml", 8, "actions-rs/cargo@main"),
            row("ci.yml", 9, "Actions-RS/Clippy-Check@v1"),
            row("ci.yml", 10, "actions/upload-release-asset"),
            row("ci.yml", 11, "8398a7/action-slack@v3"),
            row("ci.yml", 13, "actions-rs/toolchain@v1"),
            row("ci.yml", 14, "actions-rs/toolchain@v1"),
            row(
                "ci.yml",
                15,
                "actions-rs/grcov@0123456789012345678901234567890123456789"
            ),
            row("ci.yml", 16, "actions-rs/tarpaulin@v0.1.0"),
            row("ci.yml", 17, "actions/setup-elixir/sub/dir@v1"),
            row(
                "ci.yml",
                25,
                "AZURE/container-scan/.github/workflows/scan.yml@v1"
            ),
            row("release.yml", 7, "actions/setup-haskell@v1"),
        ]
    );
}
