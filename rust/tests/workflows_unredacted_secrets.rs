//! `vorda workflows`: secrets decoded by `fromJSON()` (`unredacted-secrets`), whose fields and
//! reformatted text GitHub's log masking does not know.

mod secrets_support;
use secrets_support::write;
use serde_json::Value;
use std::{path::Path, process::Command};

fn scan(root: &Path, json: bool) -> (i32, Value, String) {
    let state = tempfile::tempdir().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_vorda"));
    command
        // No advisory database, so results never depend on this machine's cache.
        .env(
            "VORDA_ADVISORY_DB_DIR",
            concat!(env!("CARGO_TARGET_TMPDIR"), "/no-advisory-db"),
        )
        .current_dir(root)
        .arg("--state")
        .arg(state.path().join("never-created"))
        .arg("workflows");
    if json {
        command.arg("--json");
    }
    let output = command.output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let value = if json {
        serde_json::from_str(&stdout).unwrap()
    } else {
        Value::Null
    };
    (output.status.code().unwrap(), value, stdout)
}

/// (line, column, severity, expression) of each entry of `key` with this rule.
fn rows(result: &Value, key: &str) -> Vec<(u64, u64, String, String)> {
    result[key]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "unredacted-secrets")
        .map(|f| {
            (
                f["line"].as_u64().unwrap(),
                f["column"].as_u64().unwrap(),
                f["severity"].as_str().unwrap_or("").to_string(),
                f["expression"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn row(line: u64, column: u64, severity: &str, expression: &str) -> (u64, u64, String, String) {
    (line, column, severity.to_string(), expression.to_string())
}

/// zizmor's own test file `unredacted-secrets.yml`, with the two findings its snapshot expects.
const ZIZMOR: &str = r#"# unredacted-secrets.yml

on: push

name: unredacted-secrets

permissions: {}

jobs:
  test:
    name: test
    runs-on: ubuntu-latest
    environment: foobar
    steps:
      - run: echo "${stuff} ${otherstuff}"
        env:
          # NOT OK: potentially leaves 'password' unredacted in the runner's logs
          stuff: ${{ fromJSON(secrets.password) }}

          # NOT OK: potentially leaves 'field' within 'otherstuff' unredacted in the runner's logs
          otherstuff: ${{ fromJson(secrets.otherstuff).field }}
"#;

#[test]
fn zizmor_test_file_findings_are_reported_at_the_expression() {
    let temp = tempfile::tempdir().unwrap();
    write(
        temp.path(),
        ".github/workflows/unredacted-secrets.yml",
        ZIZMOR,
    );
    let (code, result, _) = scan(temp.path(), true);
    assert_eq!(code, 3, "{result:#}");
    assert_eq!(
        rows(&result, "findings"),
        vec![
            row(18, 18, "medium", "fromJSON(secrets.password)"),
            row(21, 23, "medium", "fromJson(secrets.otherstuff).field"),
        ]
    );
    let finding = &result["findings"].as_array().unwrap()[0];
    assert_eq!(finding["job"], "test");
    assert_eq!(finding["step"], 1);
    assert!(finding["message"]
        .as_str()
        .unwrap()
        .contains("GitHub does not know to mask"));
    assert!(rows(&result, "unchecked").is_empty());
}

#[test]
fn every_field_and_operator_that_gives_the_secret_counts() {
    let temp = tempfile::tempdir().unwrap();
    write(
        temp.path(),
        ".github/workflows/deploy.yml",
        r#"on: push
permissions: {}
env:
  TOP: ${{ fromJSON(secrets.CONFIG || '{}').region }}
jobs:
  deploy:
    runs-on: ubuntu-latest
    environment: prod
    if: ${{ fromJSON(secrets['FLAGS']).deploy }}
    steps:
      - run: |
          echo start
          echo "${{ fromJSON(secrets.CREDS).user }}"
      - uses: some/action@0123456789abcdef0123456789abcdef01234567
        with:
          token: ${{ github.event_name == 'push' && fromjson(secrets.TOKENS).push }}
          safe: ${{ fromJSON(toJSON(secrets)).KEY }}
          flag: ${{ fromJSON(secrets.A == 'yes') }}
          config: ${{ fromJSON(inputs.config).secrets }}
"#,
    );
    let (code, result, _) = scan(temp.path(), true);
    assert_eq!(code, 3, "{result:#}");
    assert_eq!(
        rows(&result, "findings"),
        vec![
            row(4, 8, "medium", "fromJSON(secrets.CONFIG || '{}').region"),
            row(9, 9, "medium", "fromJSON(secrets['FLAGS']).deploy"),
            row(13, 11, "medium", "fromJSON(secrets.CREDS).user"),
            row(
                16,
                18,
                "medium",
                "github.event_name == 'push' && fromjson(secrets.TOKENS).push"
            ),
        ]
    );
    // `toJSON(secrets)` is still reported, as loading every secret, but not as decoded.
    let whole: Vec<u64> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "overprovisioned-secrets")
        .map(|f| f["line"].as_u64().unwrap())
        .collect();
    assert_eq!(whole, vec![17]);
}

#[test]
fn a_secret_inside_other_text_is_unchecked_never_clean() {
    let temp = tempfile::tempdir().unwrap();
    write(
        temp.path(),
        ".github/workflows/ci.yml",
        r#"on: push
permissions: {}
jobs:
  test:
    runs-on: ubuntu-latest
    environment: ci
    steps:
      - run: ./go.sh
        env:
          WRAPPED: ${{ fromJSON(format('{{"k":"{0}"}}', secrets.KEY)).k }}
          JOINED: ${{ fromJSON(join(secrets.*, ',')) }}
"#,
    );
    let (code, result, _) = scan(temp.path(), true);
    assert!(rows(&result, "findings").is_empty(), "{result:#}");
    assert_eq!(
        rows(&result, "unchecked"),
        vec![
            row(
                10,
                20,
                "",
                r#"fromJSON(format('{{"k":"{0}"}}', secrets.KEY)).k"#
            ),
            row(11, 19, "", "fromJSON(join(secrets.*, ','))"),
        ]
    );
    let entry = &result["unchecked"].as_array().unwrap()[0];
    assert_eq!(entry["job"], "test");
    assert_eq!(entry["step"], 1);
    assert!(entry["reason"]
        .as_str()
        .unwrap()
        .contains("cannot be decided"));
    // `secrets.*` is still a whole-secrets finding; the unchecked entries do not change the code.
    assert_eq!(code, 3);

    // Without other findings an unchecked entry alone exits 0 and is counted in the summary.
    let temp = tempfile::tempdir().unwrap();
    write(
        temp.path(),
        ".github/workflows/ci.yml",
        "on: push\npermissions: {}\njobs:\n  test:\n    runs-on: x\n    environment: ci\n    steps:\n      - run: ./go.sh\n        env:\n          W: ${{ fromJSON(format('[{0}]', secrets.KEY)) }}\n",
    );
    let (code, result, _) = scan(temp.path(), true);
    assert_eq!(code, 0, "{result:#}");
    assert_eq!(rows(&result, "unchecked").len(), 1);
    let (code, _, text) = scan(temp.path(), false);
    assert_eq!(code, 0);
    assert!(
        text.contains(
            "No issues found in 1 workflow or action file; 1 fromJSON() of text built from a secret could not be checked"
        ),
        "{text}"
    );
    assert!(!text.contains("image"), "{text}");
}

#[test]
fn fingerprints_follow_the_expression_not_the_line() {
    let temp = tempfile::tempdir().unwrap();
    let file = ".github/workflows/unredacted-secrets.yml";
    write(temp.path(), file, ZIZMOR);
    let (_, before, _) = scan(temp.path(), true);
    write(
        temp.path(),
        file,
        ZIZMOR.replace("on: push\n", "on: push\n\n\n"),
    );
    let (_, after, _) = scan(temp.path(), true);
    let prints = |r: &Value| -> Vec<String> {
        r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["fingerprint"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(prints(&before), prints(&after));
    assert_ne!(prints(&before)[0], prints(&before)[1]);
    assert_eq!(rows(&after, "findings")[0].0, 20);
}

#[test]
fn a_secret_that_is_only_a_condition_is_not_decoded() {
    let temp = tempfile::tempdir().unwrap();
    write(
        temp.path(),
        ".github/workflows/ci.yml",
        r#"on: push
permissions: {}
jobs:
  t:
    runs-on: ubuntu-latest
    environment: ci
    steps:
      - run: echo ok
        env:
          A: ${{ fromJSON(secrets.DEPLOY_KEY && 'true' || 'false') }}
          B: ${{ fromJSON(secrets.AWS_KEY && '["aws"]' || '[]') }}
          C: ${{ fromJSON(secrets.TOKEN && '{}') }}
          D: ${{ fromJSON((secrets.A || secrets.B) && 'true' || 'false') }}
          E: ${{ fromJSON(secrets.A && format('[{0}]', secrets.B)) }}
"#,
    );
    let (code, result, _) = scan(temp.path(), true);
    assert_eq!(code, 0, "{result:#}");
    assert!(rows(&result, "findings").is_empty(), "{result:#}");
    assert_eq!(
        rows(&result, "unchecked"),
        vec![row(
            14,
            14,
            "",
            "fromJSON(secrets.A && format('[{0}]', secrets.B))"
        )]
    );

    // The secret as the value of the same ternary is still reported.
    write(
        temp.path(),
        ".github/workflows/ci.yml",
        "on: push\npermissions: {}\njobs:\n  t:\n    runs-on: x\n    environment: ci\n    steps:\n      - run: echo ok\n        env:\n          A: ${{ fromJSON(github.ref == 'refs/heads/main' && secrets.CONFIG || '{}').region }}\n",
    );
    let (code, result, _) = scan(temp.path(), true);
    assert_eq!(code, 3, "{result:#}");
    assert_eq!(
        rows(&result, "findings"),
        vec![row(
            10,
            14,
            "medium",
            "fromJSON(github.ref == 'refs/heads/main' && secrets.CONFIG || '{}').region"
        )]
    );
}
