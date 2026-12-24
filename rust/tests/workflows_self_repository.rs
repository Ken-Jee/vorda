//! `vorda workflows`: workspace-relative `uses: ./...` references (`self-repository`).

mod secrets_support;
use secrets_support::write;
use serde_json::Value;
use std::{path::Path, process::Command};

const SHA: &str = "3d3c42e5aac5ba805825da76410c181273ba90b1";

fn scan(root: &Path, args: &[&str]) -> (i32, Value) {
    let state = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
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

fn rows(result: &Value) -> Vec<(String, u64, String, String)> {
    let mut out: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "self-repository")
        .map(|f| {
            let path = f["path"].as_str().unwrap().replace('\\', "/");
            (
                path.rsplit('/').next().unwrap().to_string(),
                f["line"].as_u64().unwrap(),
                f["severity"].as_str().unwrap().to_string(),
                f["uses"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    out.sort();
    out
}

#[test]
fn local_dot_slash_uses_are_reported_in_steps_reusable_jobs_and_composite_actions() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let digest = format!("sha256:{}", "a".repeat(64));
    write(
        root,
        ".github/workflows/ci.yml",
        format!(
            "on: push
permissions: {{}}
jobs:
  steps:
    runs-on: ubuntu-latest
    steps:
      - uses: ./some-action
      - uses: ./
      - uses: $/some-action
      - uses: $/
      - uses: actions/checkout@{SHA}
      - uses: github/codeql-action/./init@{SHA}
      - uses: docker://alpine@{digest}
  reusable:
    uses: ./.github/workflows/reuse.yml
  self-reusable:
    uses: $/.github/workflows/reuse.yml
"
        ),
    );
    write(
        root,
        ".github/actions/local/action.yml",
        r#"runs:
  using: composite
  steps:
    - uses: ./nested
    - uses: $/nested
"#,
    );
    let (code, result) = scan(root, &["--json"]);
    assert_eq!(code, 3, "{result:#}");
    assert_eq!(
        rows(&result),
        vec![
            (
                "action.yml".to_string(),
                4,
                "low".to_string(),
                "./nested".to_string()
            ),
            (
                "ci.yml".to_string(),
                7,
                "low".to_string(),
                "./some-action".to_string()
            ),
            ("ci.yml".to_string(), 8, "low".to_string(), "./".to_string()),
            (
                "ci.yml".to_string(),
                15,
                "low".to_string(),
                "./.github/workflows/reuse.yml".to_string()
            ),
        ]
    );
    let step = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "self-repository" && f["line"] == 7)
        .unwrap();
    let step_msg = step["message"].as_str().unwrap();
    assert!(
        step_msg.contains("$/some-action") && step_msg.contains("earlier step can change"),
        "{step_msg}"
    );
    let reusable = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "self-repository" && f["line"] == 15)
        .unwrap();
    let reusable_msg = reusable["message"].as_str().unwrap();
    assert!(
        reusable_msg.contains("$/.github/workflows/reuse.yml")
            && reusable_msg.contains("pinned-actions policy")
            && !reusable_msg.to_ascii_lowercase().contains("checkout"),
        "{reusable_msg}"
    );
}

#[test]
fn checked_out_subpaths_and_alternate_ref_checkouts_do_not_suggest_unresolved_self_paths() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    write(
        root,
        ".github/workflows/fetched.yml",
        format!(
            "on: push
permissions: {{}}
jobs:
  pr-checkout:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA}
      - uses: actions/checkout@{SHA}
        with:
          path: ./pr
      - uses: actions/checkout@{SHA}
        with:
          path: .grafana-main
      - uses: ./pr/.github/actions/setup-node
      - uses: ./.grafana-main/.github/actions/changelog
      - uses: ./.github/actions/local-tool
  alt-ref:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA}
        with:
          ref: main
      - uses: ./.github/actions/yarn-install
  odd-paths:
    runs-on: ubuntu-latest
    steps:
      - uses: ./../outside
      - uses: ./x@v1
"
        ),
    );
    let (code, result) = scan(root, &["--json"]);
    assert_eq!(code, 3, "{result:#}");
    let by_line = |line: u64| -> String {
        result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["rule"] == "self-repository" && f["line"] == line)
            .unwrap()["message"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let pr_msg = by_line(14);
    assert!(
        pr_msg.contains("path in this repository is unknown") && !pr_msg.contains("$/pr/"),
        "{pr_msg}"
    );
    let main_msg = by_line(15);
    assert!(
        main_msg.contains("path in this repository is unknown")
            && !main_msg.contains("$/.grafana-main/"),
        "{main_msg}"
    );
    // Sibling action outside checked-out subpaths still gets a direct $/ suggestion.
    let local_msg = by_line(16);
    assert!(
        local_msg.contains("$/.github/actions/local-tool"),
        "{local_msg}"
    );
    // Root checkout with explicit ref: makes repository path unknown.
    let alt_msg = by_line(23);
    assert!(
        alt_msg.contains("path in this repository is unknown")
            && !alt_msg.contains("$/.github/actions/yarn-install"),
        "{alt_msg}"
    );
    // Odd paths with .. or @ref never get broken $/ suggestions.
    let parent_msg = by_line(27);
    assert!(
        parent_msg.contains("path in this repository is unknown") && !parent_msg.contains("$/.."),
        "{parent_msg}"
    );
    let ref_msg = by_line(28);
    assert!(
        ref_msg.contains("path in this repository is unknown") && !ref_msg.contains("$/x@v1"),
        "{ref_msg}"
    );
}

#[test]
fn aliases_and_sarif_preserve_call_sites_and_self_repository_rule() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    write(
        root,
        ".github/workflows/aliases.yml",
        r#"on: push
permissions: {}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - &local_step
        uses: ./local-a
      - *local_step
      - uses: &u ./local-b
      - uses: *u
  call: &reusable
    uses: ./.github/workflows/r.yml
  call2: *reusable
"#,
    );
    let (code, result) = scan(root, &["--json"]);
    assert_eq!(code, 3, "{result:#}");
    let lines: Vec<u64> = rows(&result).into_iter().map(|r| r.1).collect();
    assert_eq!(lines, vec![8, 9, 10, 11, 13, 14]);
    let (sarif_code, sarif) = scan(root, &["--sarif"]);
    assert_eq!(sarif_code, 3);
    let results: Vec<(u64, &str)> = sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["ruleId"] == "self-repository")
        .map(|r| {
            (
                r["locations"][0]["physicalLocation"]["region"]["startLine"]
                    .as_u64()
                    .unwrap(),
                r["level"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        results,
        vec![
            (8, "note"),
            (9, "note"),
            (10, "note"),
            (11, "note"),
            (13, "note"),
            (14, "note"),
        ]
    );
}
