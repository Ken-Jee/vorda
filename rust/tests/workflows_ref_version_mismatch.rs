//! `vorda workflows`: commit-SHA `uses:` pins with mismatched inline version comments
//! (`ref-version-mismatch`).

mod secrets_support;
use secrets_support::write;
use serde_json::Value;
use std::{path::Path, process::Command};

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

fn rows(result: &Value) -> Vec<(String, u64, String)> {
    let mut out: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "ref-version-mismatch")
        .map(|f| {
            let path = f["path"].as_str().unwrap().replace('\\', "/");
            (
                path.rsplit('/').next().unwrap().to_string(),
                f["line"].as_u64().unwrap(),
                f["severity"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    out.sort();
    out
}

#[test]
fn mismatched_and_spoofed_version_comments_are_reported_and_valid_pins_are_clean() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    write(
        root,
        ".github/workflows/pins.yml",
        r#"on: push
permissions: {}
jobs:
  mismatches:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-node@1a4442cacd436585916779262731d5b162bc6ec7 # v3.8.1
      - uses: actions/setup-node@1a4442cacd436585916779262731d5b162bc6ec7 # v300000.8.1
      - uses: actions/setup-node@1a4442cacd436585916779262731d5b162bc6ec7 # v4
      - uses: actions/setup-node@1a4442cacd436585916779262731d5b162bc6ec7 # tag=v3.9
      - uses: actions/setup-go@4a3601121dd01d1626a1e23e37211e3254c1c06c # v9.9.9
      - uses: actions/setup-node@0123456789abcdef0123456789abcdef01234567 # v3.8.2
      - uses: |- # v1.2.3
          astral-sh/setup-uv@20cfd1bf945f4377ade1205e4dbc17946fc9a30d
      - uses: actions/github-script@d746ffe35508b1917358783b479e04febd2b8f71 # v99.0.0
  reusable:
    uses: docker/github-builder/.github/workflows/build.yml@58cb9f5b71b1836d6f690c1e95effdeb9b98cb8a # v1.16.0
  clean:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/github-script@d746ffe35508b1917358783b479e04febd2b8f71 # v9.0.0
      - uses: actions/github-script@3a2844b7e9c422d3c10d287c895573f7108da1b3 # v9.0.0
      - uses: actions/setup-node@1a4442cacd436585916779262731d5b162bc6ec7 # v3.8.2
      - uses: actions/setup-node@1a4442cacd436585916779262731d5b162bc6ec7 # 3.8.2
      - uses: actions/setup-node@1a4442cacd436585916779262731d5b162bc6ec7 # tag=v3.8.2
      - uses: actions/setup-node@1a4442cacd436585916779262731d5b162bc6ec7 # v3.8
      - uses: actions/setup-node@1a4442cacd436585916779262731d5b162bc6ec7 # v3
      - uses: actions/setup-node@1a4442cacd436585916779262731d5b162bc6ec7 # some comment
      - uses: actions/setup-node@1a4442cacd436585916779262731d5b162bc6ec7 # 2026
      - uses: actions/setup-node@1a4442cacd436585916779262731d5b162bc6ec7
      - uses: actions/setup-node@v3.8.2 # v3.8.1
      - uses: actions/setup-node@0123456789abcdef0123456789abcdef01234567 # v99.0.0
      - uses: actions/setup-node@0123456789abcdef0123456789abcdef01234567 # v4
      - uses: Swatinem/rust-cache@9d47c6ad4b02e050fd481d890b2ea34778fd09d6 # v2.7.8
      - uses: unlisted/action@0123456789abcdef0123456789abcdef01234567 # v1.0.0
"#,
    );
    write(
        root,
        ".github/actions/local/action.yml",
        r#"runs:
  using: composite
  steps:
    - uses: actions/setup-node@1a4442cacd436585916779262731d5b162bc6ec7 # v3.8.0
"#,
    );
    let (code, result) = scan(root, &["--json"]);
    assert_eq!(code, 3, "{result:#}");
    assert_eq!(
        rows(&result),
        vec![
            ("action.yml".to_string(), 4, "medium".to_string()),
            ("pins.yml".to_string(), 7, "medium".to_string()),
            ("pins.yml".to_string(), 8, "medium".to_string()),
            ("pins.yml".to_string(), 9, "medium".to_string()),
            ("pins.yml".to_string(), 10, "medium".to_string()),
            ("pins.yml".to_string(), 11, "medium".to_string()),
            ("pins.yml".to_string(), 12, "medium".to_string()),
            ("pins.yml".to_string(), 13, "medium".to_string()),
            ("pins.yml".to_string(), 15, "medium".to_string()),
            ("pins.yml".to_string(), 17, "medium".to_string()),
        ]
    );
    let block = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "ref-version-mismatch" && f["line"] == 13)
        .unwrap();
    assert_eq!(block["end_line"], 14);
    let spoofed = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "ref-version-mismatch" && f["line"] == 12)
        .unwrap();
    let spoofed_msg = spoofed["message"].as_str().unwrap();
    assert!(
        spoofed_msg.contains("1a4442cacd436585916779262731d5b162bc6ec7")
            && spoofed_msg.contains("not a release Vorda knows")
            && spoofed_msg.contains("nobody reviewed"),
        "{spoofed}"
    );
    let known_wrong = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "ref-version-mismatch" && f["line"] == 7)
        .unwrap();
    let known_wrong_msg = known_wrong["message"].as_str().unwrap();
    assert!(
        known_wrong_msg.contains("Reviewers and update tools trust the comment")
            && known_wrong_msg.contains("Change the comment to v3.8.2")
            && known_wrong_msg.contains("if you meant v3.8.1"),
        "{known_wrong}"
    );
    let unknown_comment_ver = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "ref-version-mismatch" && f["line"] == 8)
        .unwrap();
    let unknown_ver_msg = unknown_comment_ver["message"].as_str().unwrap();
    assert!(
        unknown_ver_msg.contains("Reviewers and update tools trust the comment")
            && unknown_ver_msg.contains("Change the comment to v3.8.2.")
            && !unknown_ver_msg.contains("if you meant"),
        "{unknown_comment_ver}"
    );

    let (sarif_code, sarif) = scan(root, &["--sarif"]);
    assert_eq!(sarif_code, 3);
    let sarif_hits: Vec<(u64, &str)> = sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["ruleId"] == "ref-version-mismatch")
        .map(|r| {
            (
                r["locations"][0]["physicalLocation"]["region"]["startLine"]
                    .as_u64()
                    .unwrap(),
                r["level"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(sarif_hits.len(), 10);
    assert!(sarif_hits.iter().all(|&(_, lvl)| lvl == "warning"));
}

#[test]
fn trimmed_block_and_quoted_uses_values_affect_unpinned_uses_accurately() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    write(
        root,
        ".github/workflows/trim.yml",
        r#"on: push
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: |
          actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - uses: "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 "
      - uses: |
          actions/checkout@v4
"#,
    );
    let (code, result) = scan(root, &["--json"]);
    assert_eq!(code, 3, "{result:#}");
    let unpinned: Vec<u64> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "unpinned-uses")
        .map(|f| f["line"].as_u64().unwrap())
        .collect();
    assert_eq!(unpinned, vec![11], "{result:#}");
}
