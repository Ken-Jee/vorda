//! `vorda workflows`: `uses:` values one typo away from a popular repository another account owns
//! (`typosquat-uses`).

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

/// (file name, line, column, resembles) of each `typosquat-uses` finding.
fn found(result: &Value) -> Vec<(String, u64, u64, String)> {
    let mut rows: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "typosquat-uses")
        .map(|f| {
            assert_eq!(f["severity"], "high");
            let path = f["path"].as_str().unwrap().replace('\\', "/");
            (
                path.rsplit('/').next().unwrap().to_string(),
                f["line"].as_u64().unwrap(),
                f["column"].as_u64().unwrap(),
                f["resembles"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    rows.sort();
    rows
}

fn row(file: &str, line: u64, column: u64, resembles: &str) -> (String, u64, u64, String) {
    (file.to_string(), line, column, resembles.to_string())
}

/// zizmor's own test file `typosquat-uses.yml`: five look-alikes, then a same-owner name and an
/// unrelated name that are not reported.
const ZIZMOR: &str = r#"name: typosquat-uses

on: [push, pull_request]

concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true

permissions: {}

jobs:
  typosquat-uses:
    name: typosquat-uses
    runs-on: ubuntu-latest
    steps:
      - name: omission
        uses: action/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2

      - name: transposition
        uses: cations/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2

      - name: homoglyph
        uses: acti0ns/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2

      - name: repetition
        uses: actiions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2

      - name: owner transposition
        uses: dokcer/login-action@9780b0c442fbb1117ed29e0efdff1e18412f7567 # v3.3.0

      - name: not a squat (same owner)
        uses: actions/chckout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2

      - name: not a squat (unrelated)
        uses: example/totally-different-thing@11bd71901bbe5b1630ceea73d27597364c9af683 # v1.0.0
"#;

#[test]
fn zizmor_test_file_look_alikes_are_reported() {
    let temp = tempfile::tempdir().unwrap();
    write(temp.path(), ".github/workflows/typosquat-uses.yml", ZIZMOR);
    let (code, result) = scan(temp.path());
    assert_eq!(code, 3, "{result:#}");
    let file = "typosquat-uses.yml";
    assert_eq!(
        found(&result),
        vec![
            row(file, 17, 15, "actions/checkout"),
            row(file, 20, 15, "actions/checkout"),
            row(file, 23, 15, "actions/checkout"),
            row(file, 26, 15, "actions/checkout"),
            row(file, 29, 15, "docker/login-action"),
        ]
    );
    let first = &result["findings"].as_array().unwrap()[0];
    assert_eq!(
        first["uses"],
        "action/checkout@11bd71901bbe5b1630ceea73d27597364c9af683"
    );
    assert_eq!(first["job"], "typosquat-uses");
    assert_eq!(first["step"], 1);
    assert_eq!(
        first["message"],
        "action/checkout omits a character of the popular actions/checkout, but another account owns it; check that this is the repository you meant, because anyone can register a look-alike name"
    );
    // Every finding in the file is a look-alike; the pinned steps have no other finding.
    assert_eq!(result["findings"].as_array().unwrap().len(), 5);
}

#[test]
fn reusable_workflows_composite_actions_and_any_case_are_checked() {
    let temp = tempfile::tempdir().unwrap();
    write(
        temp.path(),
        ".github/workflows/ci.yml",
        r#"on: push
permissions: {}
jobs:
  call:
    uses: dcoker/build-push-action/.github/workflows/build.yml@v6
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: Actions/Checkout@v4
      - uses: ACTI0NS/Setup-Node@v4
      - uses: ./.github/actions/acti0ns
      - uses: docker://acti0ns/checkout:latest
      - uses: actions/checkout/sub/path@v4
      - uses: astral-sh/setup-uv@v6
      - uses: my-org/checkout@v1
      - uses: acti0ns/cache
"#,
    );
    write(
        temp.path(),
        ".github/actions/setup/action.yml",
        "name: setup\nruns:\n  using: composite\n  steps:\n    - uses: peter-evnas/create-pull-request@v7\n",
    );
    let (code, result) = scan(temp.path());
    assert_eq!(code, 3, "{result:#}");
    assert_eq!(
        found(&result),
        vec![
            row("action.yml", 5, 13, "peter-evans/create-pull-request"),
            row("ci.yml", 5, 11, "docker/build-push-action"),
            row("ci.yml", 10, 15, "actions/setup-node"),
            row("ci.yml", 16, 15, "actions/cache"),
        ]
    );
    // The name is shown as written.
    let node = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "typosquat-uses" && f["line"] == 10)
        .unwrap();
    assert!(node["message"]
        .as_str()
        .unwrap()
        .starts_with("ACTI0NS/Setup-Node has a common typo of the popular actions/setup-node"));
    // Unpinned look-alikes are also reported as unpinned, independently.
    let unpinned = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "unpinned-uses")
        .count();
    assert_eq!(unpinned, 9);
}

/// A `uses:` far longer than any popular name, alone or repeated through an alias, is decided at
/// once: it cannot be one typo away from a listed name (each check changes the length by at most
/// one byte), so it is clear for this rule, and the file's other rules still run on it.
#[test]
fn very_long_uses_values_are_decided_quickly() {
    let temp = tempfile::tempdir().unwrap();
    let long = format!("{}/{}", "a".repeat(50_000), "b".repeat(50_000));
    let mut workflow = format!(
        "on: push\npermissions: {{}}\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: {long}@v1\n      - &u\n        uses: {}/x@v1\n",
        "c".repeat(10_000)
    );
    for _ in 0..50 {
        workflow.push_str("      - *u\n");
    }
    write(temp.path(), ".github/workflows/ci.yml", workflow);
    let start = std::time::Instant::now();
    let (code, result) = scan(temp.path());
    let elapsed = start.elapsed();
    assert_eq!(code, 3, "{result:#}");
    assert!(found(&result).is_empty());
    assert_eq!(
        result["errors"].as_array().map_or(0, Vec::len),
        0,
        "{result:#}"
    );
    // Both values are still read by the other rules: 1 + 51 unpinned findings.
    let unpinned = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "unpinned-uses")
        .count();
    assert_eq!(unpinned, 52);
    // Before the length bound this took minutes; a debug build now needs well under a second.
    assert!(elapsed < std::time::Duration::from_secs(3), "{elapsed:?}");
}

#[test]
fn fingerprints_follow_the_uses_value() {
    let temp = tempfile::tempdir().unwrap();
    let file = ".github/workflows/typosquat-uses.yml";
    write(temp.path(), file, ZIZMOR);
    let (_, before) = scan(temp.path());
    write(temp.path(), file, ZIZMOR.replace("jobs:\n", "\njobs:\n"));
    let (_, after) = scan(temp.path());
    let prints = |r: &Value| -> Vec<String> {
        r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["fingerprint"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(prints(&before), prints(&after));
    assert_eq!(found(&after)[0].1, 18);
}

/// A pinned `owner/repo` short enough to be checked, reused through YAML aliases: one anchored
/// step repeated `steps` times in a job whose steps every other job reuses.
fn alias_bomb(name: &str, steps: usize, jobs: usize) -> String {
    let mut workflow = format!(
        "on: push\npermissions: {{}}\njobs:\n  j0:\n    runs-on: x\n    steps: &S\n      - &u\n        uses: {name}@11bd71901bbe5b1630ceea73d27597364c9af683\n"
    );
    workflow.push_str(&"      - *u\n".repeat(steps - 1));
    for job in 1..jobs {
        workflow.push_str(&format!("  j{job}: {{runs-on: x, steps: *S}}\n"));
    }
    workflow
}

/// Aliases make one look-alike check run once per reuse; each name is now checked once per file
/// and every reuse is charged to the file's work budget. A 7 KB file (25,600 reuses, within the
/// budget) is clean and a 68 KB one (800,000 reuses) ends in the work limit, as without this rule,
/// and both take as long as without it. Before, they took 58 s and 40 s in a release build.
#[test]
fn look_alike_checks_reused_through_aliases_stay_fast() {
    for (steps, jobs, size, error) in [(160, 160, 7_000, false), (400, 2000, 68_000, true)] {
        let temp = tempfile::tempdir().unwrap();
        let workflow = alias_bomb("my-org-ci/deploy-prod-app-service", steps, jobs);
        assert!(workflow.len().abs_diff(size) < 1_500, "{}", workflow.len());
        write(temp.path(), ".github/workflows/ci.yml", workflow);
        let start = std::time::Instant::now();
        let (code, result) = scan(temp.path());
        let elapsed = start.elapsed();
        assert_eq!(result["findings"], serde_json::json!([]), "{result:#}");
        assert_eq!(result["unchecked"], serde_json::json!([]), "{result:#}");
        let errors = result["errors"].as_array().unwrap();
        if error {
            assert_eq!(code, 2, "{result:#}");
            assert_eq!(errors.len(), 1, "{result:#}");
            assert!(errors[0]["error"]
                .as_str()
                .unwrap()
                .starts_with("needs too much work to check"));
        } else {
            assert_eq!(code, 0, "{result:#}");
            assert!(errors.is_empty(), "{result:#}");
        }
        assert!(
            elapsed < std::time::Duration::from_secs(3),
            "{steps}x{jobs}: {elapsed:?}"
        );
    }
}

/// A look-alike reused through an alias is reported at each reuse, from the one answer.
#[test]
fn a_look_alike_reused_through_aliases_is_reported_at_each_use() {
    let temp = tempfile::tempdir().unwrap();
    write(
        temp.path(),
        ".github/workflows/ci.yml",
        alias_bomb("acti0ns/checkout", 3, 2),
    );
    let (code, result) = scan(temp.path());
    assert_eq!(code, 3, "{result:#}");
    assert_eq!(
        found(&result),
        [
            row("ci.yml", 8, 15, "actions/checkout"),
            row("ci.yml", 9, 9, "actions/checkout"),
            row("ci.yml", 10, 9, "actions/checkout"),
            // Job j1 reuses all three steps through its one `steps: *S` alias.
            row("ci.yml", 11, 27, "actions/checkout"),
            row("ci.yml", 11, 27, "actions/checkout"),
            row("ci.yml", 11, 27, "actions/checkout"),
        ]
    );
}

/// The look-alike checks are charged to the file's work budget, and each file pays for its own:
/// 200 distinct names that could each be a look-alike fit in one file's budget, 450 do not and
/// end in the work limit (not checked) instead of costing seconds, even after another file has
/// checked 200 of them. A real workflow names a few dozen.
#[test]
fn look_alike_checks_spend_each_files_own_work_budget() {
    let temp = tempfile::tempdir().unwrap();
    let names = |count: usize| {
        let mut workflow = String::from(
            "on: push\npermissions: {}\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n",
        );
        for i in 0..count {
            workflow.push_str(&format!(
                "      - uses: abcde-fghij-klmno/pqrst-uvwxyz{i:08}@11bd71901bbe5b1630ceea73d27597364c9af683\n"
            ));
        }
        workflow
    };
    write(temp.path(), ".github/workflows/a.yml", names(200));
    write(temp.path(), ".github/workflows/b.yml", names(450));
    let start = std::time::Instant::now();
    let (code, result) = scan(temp.path());
    let elapsed = start.elapsed();
    assert_eq!(code, 2, "{result:#}");
    assert_eq!(result["findings"], serde_json::json!([]), "{result:#}");
    assert_eq!(result["files_scanned"], 1, "{result:#}");
    let errors = result["errors"].as_array().unwrap();
    assert_eq!(errors.len(), 1, "{result:#}");
    assert!(errors[0]["path"].as_str().unwrap().ends_with("b.yml"));
    assert!(errors[0]["error"]
        .as_str()
        .unwrap()
        .starts_with("needs too much work to check"));
    assert!(elapsed < std::time::Duration::from_secs(3), "{elapsed:?}");
}
