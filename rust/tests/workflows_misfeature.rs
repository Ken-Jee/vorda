//! `vorda workflows`: brittle GitHub Actions features (`misfeature`), covering
//! `actions/setup-python` `pip-install` and `run:` steps using Windows `cmd`.

mod secrets_support;
use secrets_support::write;
use serde_json::Value;
use std::{path::Path, process::Command};

const SHA: &str = "83679a892e2d95755f2dac6acb0bfd1e9ac5d548";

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
        .filter(|f| f["rule"] == "misfeature")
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
fn setup_python_pip_install_is_reported_with_exact_matching_and_clean_negatives() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    write(
        root,
        ".github/workflows/python.yml",
        format!(
            "on: pull_request
permissions: {{}}
jobs:
  flagged:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-python@{SHA}
        with:
          pip-install: -r requirements.txt
      - uses: Actions/Setup-Python@{SHA}
        with:
          PIP-INSTALL: pytest
      - uses: |
          actions/setup-python@{SHA}
        with:
          pip-install: ${{{{ inputs.reqs }}}}
  clean:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-python@{SHA}
        with:
          python-version: '3.12'
      - uses: actions/setup-python@{SHA}
        with:
          pip-install: ''
      - uses: actions/setup-python@{SHA}
        with:
          pip-install:
      - uses: actions/setup-python/sub@{SHA}
        with:
          pip-install: pytest
      - uses: other/setup-python@{SHA}
        with:
          pip-install: pytest
      - uses: actions/setup-python@{SHA}
        with: ${{{{ fromJSON(vars.PY) }}}}
"
        ),
    );
    write(
        root,
        ".github/actions/py/action.yml",
        format!(
            "runs:
  using: composite
  steps:
    - uses: actions/setup-python@{SHA}
      with:
        pip-install: ruff
"
        ),
    );
    let (code, result) = scan(root, &["--json"]);
    assert_eq!(code, 3, "{result:#}");
    assert_eq!(
        rows(&result),
        vec![
            ("action.yml".to_string(), 6, "low".to_string()),
            ("python.yml".to_string(), 9, "low".to_string()),
            ("python.yml".to_string(), 12, "low".to_string()),
            ("python.yml".to_string(), 16, "low".to_string()),
        ]
    );
    let first = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "misfeature" && f["line"] == 9)
        .unwrap();
    assert_eq!(first["input"], "pip-install");
    assert_eq!(first["uses"], format!("actions/setup-python@{SHA}"));
    assert!(first["message"]
        .as_str()
        .unwrap()
        .contains("virtual environment"));
}

#[test]
fn cmd_shells_follow_step_job_and_workflow_defaults_and_overrides() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    write(
        root,
        ".github/workflows/step-cmd.yml",
        r#"on: pull_request
permissions: {}
jobs:
  win:
    runs-on: windows-latest
    steps:
      - shell: cmd
        run: echo one
      - shell: C:\Windows\System32\CMD.EXE /c {0}
        run: echo two
      - shell: pwsh
        run: Write-Host ok
      - shell: tcc -run {0}
        run: int main() { return 0; }
      - shell: cmd
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
"#,
    );
    write(
        root,
        ".github/workflows/job-default.yml",
        r#"on: pull_request
permissions: {}
jobs:
  uses-default:
    runs-on: windows-latest
    defaults:
      run:
        shell: cmd
    steps:
      - run: echo first
      - run: echo second
  overridden:
    runs-on: windows-latest
    defaults:
      run:
        shell: cmd
    steps:
      - shell: pwsh
        run: Write-Host overridden
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
"#,
    );
    write(
        root,
        ".github/workflows/wf-default.yml",
        r#"on: pull_request
permissions: {}
defaults:
  run:
    shell: cmd
jobs:
  a:
    runs-on: windows-latest
    steps:
      - run: echo one
  b:
    runs-on: windows-latest
    steps:
      - run: echo two
"#,
    );
    write(
        root,
        ".github/workflows/wf-overridden.yml",
        r#"on: pull_request
permissions: {}
defaults:
  run:
    shell: cmd
jobs:
  a:
    runs-on: windows-latest
    defaults:
      run:
        shell: bash
    steps:
      - run: echo safe
  b:
    runs-on: windows-latest
    steps:
      - shell: pwsh
        run: Write-Host safe
"#,
    );
    write(
        root,
        ".github/actions/win/action.yml",
        r#"runs:
  using: composite
  steps:
    - shell: cmd
      run: echo from composite
    - shell: bash
      run: echo ok
"#,
    );
    let (code, result) = scan(root, &["--json"]);
    assert_eq!(code, 3, "{result:#}");
    assert_eq!(
        rows(&result),
        vec![
            ("action.yml".to_string(), 4, "low".to_string()),
            ("job-default.yml".to_string(), 8, "low".to_string()),
            ("step-cmd.yml".to_string(), 7, "low".to_string()),
            ("step-cmd.yml".to_string(), 9, "low".to_string()),
            ("wf-default.yml".to_string(), 5, "low".to_string()),
        ]
    );
}

#[test]
fn aliases_point_at_call_sites_and_sarif_records_misfeature_rule() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    write(
        root,
        ".github/workflows/aliases.yml",
        format!(
            "on: pull_request
permissions: {{}}
jobs:
  a:
    runs-on: windows-latest
    steps:
      - &cmd_step
        shell: cmd
        run: echo hi
      - *cmd_step
      - uses: actions/setup-python@{SHA}
        with: &py
          pip-install: pytest
      - uses: actions/setup-python@{SHA}
        with: *py
"
        ),
    );
    let (code, result) = scan(root, &["--json"]);
    assert_eq!(code, 3, "{result:#}");
    assert_eq!(
        rows(&result),
        vec![
            ("aliases.yml".to_string(), 8, "low".to_string()),
            ("aliases.yml".to_string(), 10, "low".to_string()),
            ("aliases.yml".to_string(), 13, "low".to_string()),
            ("aliases.yml".to_string(), 15, "low".to_string()),
        ]
    );
    let (sarif_code, sarif) = scan(root, &["--sarif"]);
    assert_eq!(sarif_code, 3);
    let results: Vec<(u64, &str)> = sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["ruleId"] == "misfeature")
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
        vec![(8, "note"), (10, "note"), (13, "note"), (15, "note")]
    );
}
