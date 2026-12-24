//! `vorda workflows`: setup steps that install the newest release of a tool (`unpinned-tools`).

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

/// (file name, line, input) of each entry of `key` with this rule.
fn rows(result: &Value, key: &str) -> Vec<(String, u64, String)> {
    let mut rows: Vec<_> = result[key]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "unpinned-tools")
        .map(|f| {
            let path = f["path"].as_str().unwrap().replace('\\', "/");
            (
                path.rsplit('/').next().unwrap().to_string(),
                f["line"].as_u64().unwrap(),
                f["input"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    rows.sort();
    rows
}

fn row(file: &str, line: u64, input: &str) -> (String, u64, String) {
    (file.to_string(), line, input.to_string())
}

const HEAD: &str = "on: push\n\npermissions: {}\n\nconcurrency:\n  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}\n  cancel-in-progress: true\n\njobs:\n";

#[test]
fn zizmor_test_files_unpinned_tools_are_reported() {
    let temp = tempfile::tempdir().unwrap();
    // zizmor's `unpinned-tools.yml`, `unpinned-tools/setup-just.yml` and `if-false.yml`.
    write(
        temp.path(),
        ".github/workflows/unpinned-tools.yml",
        format!("name: unpinned-tools\n\n{HEAD}  artipacked:\n    name: artipacked\n    runs-on: ubuntu-latest\n    steps:\n      - uses: aquasecurity/setup-trivy@3fb12ec12f41e471780db15c232d5dd185dcb514 # v0.2.6\n      - uses: aquasecurity/setup-trivy@3fb12ec12f41e471780db15c232d5dd185dcb514 # v0.2.6\n        with:\n          version: latest\n      - uses: 1password/load-secrets-action@92467eb28f72e8255933372f1e0707c567ce2259 # v4.0.0\n      - uses: 1password/load-secrets-action@92467eb28f72e8255933372f1e0707c567ce2259 # v4.0.0\n        with:\n          version: latest\n      - uses: aquasecurity/setup-trivy@3fb12ec12f41e471780db15c232d5dd185dcb514 # v0.2.6\n        with:\n          version: ${{{{ inputs.trivy-version }}}}\n"),
    );
    write(
        temp.path(),
        ".github/workflows/setup-just.yml",
        format!("name: setup-just\n\n{HEAD}  setup-just:\n    name: setup-just\n    runs-on: ubuntu-latest\n    steps:\n      - uses: extractions/setup-just@53165ef7e734c5c07cb06b3c8e7b647c5aa16db3 # v4.0.0\n      - uses: extractions/setup-just@53165ef7e734c5c07cb06b3c8e7b647c5aa16db3 # v4.0.0\n        with:\n          just-version: \"*\"\n      - uses: extractions/setup-just@53165ef7e734c5c07cb06b3c8e7b647c5aa16db3 # v4.0.0\n        with:\n          just-version: ${{{{ inputs.just-version }}}}\n      - uses: extractions/setup-just@53165ef7e734c5c07cb06b3c8e7b647c5aa16db3 # v4.0.0\n        with:\n          just-version: 1.40.0\n"),
    );
    write(
        temp.path(),
        ".github/workflows/if-false.yml",
        "name: unpinned-tools-if-false\n\non: push\n\npermissions: {}\n\njobs:\n  allowlist:\n    name: allowlist\n    runs-on: ubuntu-latest\n    steps:\n      - uses: 1password/load-secrets-action@92467eb28f72e8255933372f1e0707c567ce2259 # v4.0.0\n        if: false\n\n      - uses: aquasecurity/setup-trivy@3fb12ec12f41e471780db15c232d5dd185dcb514 # v0.2.6\n        if: ${{ false }} # zizmor: ignore[obfuscation]\n        with:\n          version: latest\n",
    );
    let (code, result, _) = scan(temp.path(), true);
    assert_eq!(code, 3, "{result:#}");
    assert_eq!(
        rows(&result, "findings"),
        vec![
            row("setup-just.yml", 16, "just-version"),
            row("setup-just.yml", 19, "just-version"),
            row("setup-just.yml", 22, "just-version"),
            row("unpinned-tools.yml", 16, "version"),
            row("unpinned-tools.yml", 19, "version"),
            row("unpinned-tools.yml", 20, "version"),
            row("unpinned-tools.yml", 23, "version"),
            row("unpinned-tools.yml", 26, "version"),
        ]
    );
    assert_eq!(rows(&result, "unchecked"), vec![]);
    let expr_finding = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "unpinned-tools" && f["line"] == 26)
        .unwrap();
    assert!(
        expr_finding["message"]
            .as_str()
            .unwrap()
            .contains("without workflow_dispatch or workflow_call"),
        "{expr_finding}"
    );
    let first = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "unpinned-tools")
        .unwrap();
    assert_eq!(first["severity"], "medium");
    assert_eq!(first["column"], 15);
    assert_eq!(first["step"], 1);
    assert_eq!(
        first["message"],
        "extractions/setup-just@53165ef7e734c5c07cb06b3c8e7b647c5aa16db3 installs the newest release of just when the job runs, because just-version is not set (the default is *); set just-version to an exact version"
    );
    let latest = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "unpinned-tools" && f["line"] == 19 && f["input"] == "version")
        .unwrap();
    assert_eq!(latest["column"], 11);
    assert!(latest["message"]
        .as_str()
        .unwrap()
        .ends_with("installs the newest release of Trivy when the job runs, because version is latest; set version to an exact version"));
}

#[test]
fn input_names_in_any_case_composite_actions_and_undecidable_versions() {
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
      - uses: AquaSecurity/Setup-Trivy@v0.2.6
        with:
          VERSION: latest
      - uses: aquasecurity/setup-trivy@v0.2.6
        with:
          version: Latest
      - uses: aquasecurity/setup-trivy@v0.2.6
        with:
          version: v0.56.1
      - uses: aquasecurity/setup-trivy@v0.2.6
        with:
          version: ""
      - uses: extractions/setup-crate@v1
        with: ${{ fromJSON(inputs.crate) }}
      - uses: extractions/setup-crate@v1
        with:
          owner: rustsec
      - uses: extractions/setup-crate@v1
        with:
      - uses: aquasecurity/setup-trivy/sub@v0.2.6
      - uses: aquasecurity/setup-trivy@v0.2.6
        if: github.event_name == 'never'
      - uses: aquasecurity/setup-trivy@v0.2.6
        if: false || true
"#,
    );
    write(
        temp.path(),
        ".github/actions/scan/action.yml",
        "name: scan\nruns:\n  using: composite\n  steps:\n    - uses: 1password/load-secrets-action@v2\n",
    );
    let (code, result, _) = scan(temp.path(), true);
    assert_eq!(code, 3, "{result:#}");
    assert_eq!(
        rows(&result, "findings"),
        vec![
            row("action.yml", 5, "version"),
            row("ci.yml", 9, "version"),
            row("ci.yml", 18, "version"),
            row("ci.yml", 21, "version"),
            row("ci.yml", 24, "version"),
            row("ci.yml", 27, "version"),
            row("ci.yml", 29, "version"),
        ]
    );
    assert_eq!(
        rows(&result, "unchecked"),
        vec![row("ci.yml", 20, "version")]
    );
    let entry = result["unchecked"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["rule"] == "unpinned-tools" && u["line"] == 20)
        .unwrap();
    assert_eq!(entry["job"], "build");
    assert_eq!(entry["step"], 5);
    assert!(entry["reason"]
        .as_str()
        .unwrap()
        .contains("with: is set by an expression"));

    // Unchecked entries alone exit 0 and are counted in the text summary.
    let temp = tempfile::tempdir().unwrap();
    write(
        temp.path(),
        ".github/workflows/ci.yml",
        "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: extractions/setup-just@53165ef7e734c5c07cb06b3c8e7b647c5aa16db3\n        with:\n          just-version: ${{ vars.JUST }}\n",
    );
    let (code, result, _) = scan(temp.path(), true);
    assert_eq!(code, 0, "{result:#}");
    let (code, _, text) = scan(temp.path(), false);
    assert_eq!(code, 0);
    assert!(
        text.contains(
            "No issues found in 1 workflow or action file; 1 tool version could not be checked offline"
        ),
        "{text}"
    );
}

/// Spellings of a step that installs the newest release: quoted values, input names in another
/// case, flow-style `with:`, no ref, anchored and aliased steps and values, and a version input
/// under the wrong name. `if: ${{ false }}`, `if: "false"` and `if: " false "` steps never run;
/// text around a `${{ false }}` (a space, a block scalar's newline) makes it a true string. Other
/// cases, other input names' exact versions and list values are not findings; lists and
/// expressions are unchecked.
#[test]
fn every_spelling_of_a_newest_release_step() {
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
      - uses: aquasecurity/setup-trivy@v0.2.6
        with:
          version: "latest"
      - uses: extractions/setup-just@v2
        with:
          JUST-VERSION: '*'
      - uses: extractions/setup-crate@v1
        with: {version: "*"}
      - uses: 1Password/Load-Secrets-Action
      - &trivy
        uses: aquasecurity/setup-trivy@v0.2.6
      - *trivy
      - uses: aquasecurity/setup-trivy@v0.2.6
        if: ${{ false }}
      - uses: aquasecurity/setup-trivy@v0.2.6
        if: "false"
      - uses: aquasecurity/setup-trivy@v0.2.6
        with:
          version: LATEST
      - uses: aquasecurity/setup-trivy@v0.2.6
        with:
          version: [latest]
      - uses: aquasecurity/setup-trivy@v0.2.6
        with:
          version: ${{ 'latest' }}
      - uses: aquasecurity/setup-trivy@v0.2.6
        with:
          version: &v latest
      - uses: aquasecurity/setup-trivy@v0.2.6
        with:
          version: *v
      - uses: extractions/setup-just@v2
        with:
          just-version: 1.36.0
      - uses: extractions/setup-just@v2
        with:
          version: "*"
      - uses: aquasecurity/setup-trivy@v0.2.6
        if: "${{ false }} "
      - uses: aquasecurity/setup-trivy@v0.2.6
        if: " ${{ false }}"
      - uses: aquasecurity/setup-trivy@v0.2.6
        if: |
          ${{ false }}
      - uses: aquasecurity/setup-trivy@v0.2.6
        if: " false "
"#,
    );
    let (code, result, _) = scan(temp.path(), true);
    assert_eq!(code, 3, "{result:#}");
    assert_eq!(
        rows(&result, "findings"),
        vec![
            row("ci.yml", 9, "version"),
            row("ci.yml", 12, "just-version"),
            row("ci.yml", 14, "version"),
            row("ci.yml", 15, "version"),
            row("ci.yml", 17, "version"),
            row("ci.yml", 18, "version"),
            row("ci.yml", 34, "version"),
            row("ci.yml", 37, "version"),
            row("ci.yml", 41, "just-version"),
            row("ci.yml", 44, "version"),
            row("ci.yml", 46, "version"),
            row("ci.yml", 48, "version"),
        ]
    );
    assert_eq!(
        rows(&result, "unchecked"),
        vec![row("ci.yml", 28, "version"), row("ci.yml", 31, "version")]
    );
    let list = result["unchecked"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["rule"] == "unpinned-tools" && u["line"] == 28)
        .unwrap();
    assert!(list["reason"]
        .as_str()
        .unwrap()
        .contains("is a list or map"));
}

/// A YAML null (`null`, `~`, `Null`, `NULL`, nothing, `!!null`) and an empty string reach the action
/// as an empty input, and each of the four actions installs the newest release for an empty
/// version, so these are findings, as is a null `with:`. The text `"null"` is a version name, and a
/// `with:` that is text is not a map of inputs (unchecked).
#[test]
fn null_and_empty_versions_install_the_newest_release() {
    let temp = tempfile::tempdir().unwrap();
    write(
        temp.path(),
        ".github/workflows/nulls.yml",
        r#"on: push
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: aquasecurity/setup-trivy@v0.2.6
        with:
          version: null
      - uses: aquasecurity/setup-trivy@v0.2.6
        with:
          version: ~
      - uses: aquasecurity/setup-trivy@v0.2.6
        with:
          version: Null
      - uses: aquasecurity/setup-trivy@v0.2.6
        with:
          version: NULL
      - uses: aquasecurity/setup-trivy@v0.2.6
        with:
          version:
      - uses: aquasecurity/setup-trivy@v0.2.6
        with:
          version: !!null ""
      - uses: aquasecurity/setup-trivy@v0.2.6
        with:
          version: ""
      - uses: aquasecurity/setup-trivy@v0.2.6
        with:
          version: "null"
      - uses: aquasecurity/setup-trivy@v0.2.6
        with: null
      - uses: aquasecurity/setup-trivy@v0.2.6
        with: ~
      - uses: extractions/setup-just@v2
        with:
          just-version: ~
      - uses: 1password/load-secrets-action@v2
        with:
          VERSION: null
      - uses: extractions/setup-crate@v1
        with:
          version: ~
          owner: casey
          name: just
      - uses: aquasecurity/setup-trivy@v0.2.6
        with:
          version: &n ~
      - uses: aquasecurity/setup-trivy@v0.2.6
        with:
          version: *n
      - uses: aquasecurity/setup-trivy@v0.2.6
        with: "~"
      - uses: aquasecurity/setup-trivy@v0.2.6
        with:
          version: v0.56.1
"#,
    );
    let (code, result, _) = scan(temp.path(), true);
    assert_eq!(code, 3, "{result:#}");
    assert_eq!(
        rows(&result, "findings"),
        vec![
            row("nulls.yml", 9, "version"),
            row("nulls.yml", 12, "version"),
            row("nulls.yml", 15, "version"),
            row("nulls.yml", 18, "version"),
            row("nulls.yml", 21, "version"),
            row("nulls.yml", 24, "version"),
            row("nulls.yml", 27, "version"),
            row("nulls.yml", 31, "version"),
            row("nulls.yml", 33, "version"),
            row("nulls.yml", 37, "just-version"),
            row("nulls.yml", 40, "version"),
            row("nulls.yml", 43, "version"),
            row("nulls.yml", 48, "version"),
            row("nulls.yml", 51, "version"),
        ]
    );
    assert_eq!(
        rows(&result, "unchecked"),
        vec![row("nulls.yml", 53, "version")]
    );
    let empty = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["line"] == 9 && f["rule"] == "unpinned-tools")
        .unwrap();
    assert_eq!(
        empty["message"],
        "aquasecurity/setup-trivy@v0.2.6 installs the newest release of Trivy when the job runs, because version is empty, which means latest; set version to an exact version"
    );
    let text = result["unchecked"][0]["reason"].as_str().unwrap();
    assert!(text.contains("with: is not a map"), "{text}");
}

/// `extractions/setup-crate` reads the version after the `@` in `repo` first (its documented way;
/// `version` is deprecated), then `version`, and installs the newest release with neither. A
/// pinned or ranged `repo` is clear in any key case, quoting, flow map or alias; `@*` is a finding
/// at the `repo` line; no version, or an empty one after the `@`, is a finding at the `uses:`
/// line; an expression or a list in `repo` is unchecked. The action trims the input, so a space
/// after `@*` changes nothing. `setup-just` has no `repo` input.
#[test]
fn setup_crate_reads_the_version_in_repo_first() {
    let temp = tempfile::tempdir().unwrap();
    write(
        temp.path(),
        ".github/workflows/crate.yml",
        r#"on: push
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: extractions/setup-crate@7577c1bdf2d95e6d65d532788f35ed79d4b1dda2
        with:
          repo: casey/just@1.50.0
      - uses: extractions/setup-crate@v2
        with:
          REPO: casey/just@1.50.0
      - uses: extractions/setup-crate@v2
        with: {repo: "casey/just@^1.58"}
      - uses: extractions/setup-crate@v2
        with:
          repo: casey/just@*
      - uses: extractions/setup-crate@v2
        with:
          repo: 'casey/just@*'
      - uses: extractions/setup-crate@v2
        with:
          repo: casey/just
      - uses: extractions/setup-crate@v2
        with:
          repo: casey/just@
      - uses: extractions/setup-crate@v2
        with:
          repo: casey/just@${{ env.JUST }}
      - uses: extractions/setup-crate@v2
        with:
          repo: ${{ inputs.crate }}
          version: 1.2.3
      - uses: extractions/setup-crate@v2
        with:
          repo: casey/just
          version: 1.2.3
      - uses: extractions/setup-crate@v2
        with:
          repo: casey/just
          version: "*"
      - uses: extractions/setup-crate@v2
        with:
          repo: [casey/just@1.50.0]
      - uses: extractions/setup-crate@v2
        with:
          repo: &r casey/just@1.50.0
      - uses: extractions/setup-crate@v2
        with:
          repo: *r
      - uses: extractions/setup-crate@v2
        with:
          repo: ~
          owner: casey
          name: just
      - uses: extractions/setup-crate@v2
        with:
          repo: casey/just@1.50.0@x
      - uses: extractions/setup-crate@v2
        with:
          repo: casey/just@1.50.0
          version: "*"
      - uses: extractions/setup-just@v2
        with:
          repo: casey/just@1.50.0
      - uses: extractions/setup-crate@v2
        with:
          repo: "casey/just@* "
"#,
    );
    let (code, result, _) = scan(temp.path(), true);
    assert_eq!(code, 3, "{result:#}");
    assert_eq!(
        rows(&result, "findings"),
        vec![
            row("crate.yml", 17, "repo"),
            row("crate.yml", 20, "repo"),
            row("crate.yml", 21, "version"),
            row("crate.yml", 24, "version"),
            row("crate.yml", 41, "version"),
            row("crate.yml", 51, "version"),
            row("crate.yml", 63, "just-version"),
            row("crate.yml", 68, "repo"),
        ]
    );
    assert_eq!(
        rows(&result, "unchecked"),
        vec![
            row("crate.yml", 29, "repo"),
            row("crate.yml", 32, "repo"),
            row("crate.yml", 44, "repo"),
        ]
    );
    let message = |line: u64| {
        result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["line"] == line && f["rule"] == "unpinned-tools")
            .unwrap()["message"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(
        message(17),
        "extractions/setup-crate@v2 installs the newest release of the crate when the job runs, because repo asks for version *; put an exact version after the @ in repo (owner/name@X.Y.Z)"
    );
    // The fix never asks for the deprecated version input next to a repo, which the action rejects.
    assert_eq!(
        message(21),
        "extractions/setup-crate@v2 installs the newest release of the crate when the job runs, because neither repo nor version names a version (the default is *); put an exact version after the @ in repo (owner/name@X.Y.Z), which replaces the deprecated version input"
    );
}

/// 1Password's `latest-beta` channel also resolves when the job runs (setup-trivy has no such
/// value); text around an expression stays unchecked; a finding reached through an aliased
/// `with:` points at the alias. The JavaScript actions trim their inputs, so spaces or a block
/// scalar's newline around the newest value (or around nothing) still install the newest release;
/// setup-trivy's shell script compares the value as written.
#[test]
fn beta_channel_embedded_expressions_and_aliased_with() {
    let temp = tempfile::tempdir().unwrap();
    write(
        temp.path(),
        ".github/workflows/misc.yml",
        r#"on: push
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: 1password/load-secrets-action@v2
        with:
          version: latest-beta
      - uses: aquasecurity/setup-trivy@v0.2.6
        with:
          version: latest-beta
      - uses: aquasecurity/setup-trivy@v0.2.6
        with:
          version: v${{ inputs.v }}
      - uses: aquasecurity/setup-trivy@v0.2.6
        with: &w
          version: latest
      - uses: aquasecurity/setup-trivy@v0.2.6
        with: *w
      - uses: 1password/load-secrets-action@v2
        with:
          version: " latest "
      - uses: extractions/setup-just@v2
        with:
          just-version: |
            *
      - uses: extractions/setup-crate@v2
        with:
          version: "   "
      - uses: aquasecurity/setup-trivy@v0.2.6
        with:
          version: " latest "
"#,
    );
    let (code, result, _) = scan(temp.path(), true);
    assert_eq!(code, 3, "{result:#}");
    assert_eq!(
        rows(&result, "findings"),
        vec![
            row("misc.yml", 9, "version"),
            row("misc.yml", 18, "version"),
            row("misc.yml", 20, "version"),
            row("misc.yml", 23, "version"),
            row("misc.yml", 26, "just-version"),
            row("misc.yml", 30, "version"),
        ]
    );
    assert_eq!(
        rows(&result, "unchecked"),
        vec![row("misc.yml", 15, "version")]
    );
}

/// More than one unchecked version is counted in the plural in the text summary, still exit 0.
#[test]
fn unchecked_versions_are_counted_in_the_text_summary() {
    let temp = tempfile::tempdir().unwrap();
    write(
        temp.path(),
        ".github/workflows/ci.yml",
        "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: extractions/setup-crate@7577c1bdf2d95e6d65d532788f35ed79d4b1dda2\n        with:\n          repo: casey/just@${{ env.V }}\n      - uses: aquasecurity/setup-trivy@3fb12ec12f41e471780db15c232d5dd185dcb514\n        with:\n          version: ${{ vars.TRIVY }}\n",
    );
    let (code, _, text) = scan(temp.path(), false);
    assert_eq!(code, 0, "{text}");
    assert!(
        text.contains(
            "No issues found in 1 workflow or action file; 2 tool versions could not be checked offline"
        ),
        "{text}"
    );
}

#[test]
fn inputs_expressions_are_resolved_against_declared_workflow_and_action_inputs() {
    let temp = tempfile::tempdir().unwrap();
    write(
        temp.path(),
        ".github/workflows/dispatch.yml",
        r#"on:
  workflow_dispatch:
    inputs:
      req_ver:
        required: true
      pinned_ver:
        default: '0.56.1'
      latest_ver:
        default: latest
      opt_ver:
        required: false
permissions: {}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: aquasecurity/setup-trivy@3fb12ec12f41e471780db15c232d5dd185dcb514
        with:
          version: ${{ inputs.req_ver }}
      - uses: aquasecurity/setup-trivy@3fb12ec12f41e471780db15c232d5dd185dcb514
        with:
          version: ${{ inputs.pinned_ver }}
      - uses: aquasecurity/setup-trivy@3fb12ec12f41e471780db15c232d5dd185dcb514
        with:
          version: ${{ inputs.latest_ver }}
      - uses: aquasecurity/setup-trivy@3fb12ec12f41e471780db15c232d5dd185dcb514
        with:
          version: ${{ inputs.opt_ver }}
      - uses: aquasecurity/setup-trivy@3fb12ec12f41e471780db15c232d5dd185dcb514
        with:
          version: ${{ inputs.undeclared }}
      - uses: aquasecurity/setup-trivy@3fb12ec12f41e471780db15c232d5dd185dcb514
        with:
          version: ${{ inputs.opt_ver || '0.56.1' }}
"#,
    );
    write(
        temp.path(),
        ".github/actions/tools/action.yml",
        r#"inputs:
  req:
    required: true
  opt:
    description: optional
runs:
  using: composite
  steps:
    - uses: extractions/setup-just@53165ef7e734c5c07cb06b3c8e7b647c5aa16db3
      with:
        just-version: ${{ inputs.req }}
    - uses: extractions/setup-just@53165ef7e734c5c07cb06b3c8e7b647c5aa16db3
      with:
        just-version: ${{ inputs.opt }}
    - uses: extractions/setup-just@53165ef7e734c5c07cb06b3c8e7b647c5aa16db3
      with:
        just-version: ${{ inputs.missing }}
"#,
    );
    let (code, result, _) = scan(temp.path(), true);
    assert_eq!(code, 3, "{result:#}");
    assert_eq!(
        rows(&result, "findings"),
        vec![
            row("action.yml", 14, "just-version"),
            row("action.yml", 17, "just-version"),
            row("dispatch.yml", 25, "version"),
            row("dispatch.yml", 28, "version"),
            row("dispatch.yml", 31, "version"),
        ]
    );
    assert_eq!(
        rows(&result, "unchecked"),
        vec![
            row("action.yml", 11, "just-version"),
            row("dispatch.yml", 19, "version"),
            row("dispatch.yml", 22, "version"),
            row("dispatch.yml", 34, "version"),
        ]
    );
    let msgs: Vec<String> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["message"].as_str().unwrap().to_string())
        .collect();
    assert!(
        msgs.iter()
            .any(|m| m.contains("empty unless a caller passes it")),
        "{msgs:#?}"
    );
    assert!(
        msgs.iter().any(|m| m.contains("which has no default")),
        "{msgs:#?}"
    );
    assert!(
        msgs.iter().any(|m| m.contains("whose default is latest")),
        "{msgs:#?}"
    );
}

#[test]
fn computed_nested_typed_and_mixed_trigger_inputs_stay_unchecked() {
    let temp = tempfile::tempdir().unwrap();
    write(
        temp.path(),
        ".github/workflows/dynamic.yml",
        r#"on:
  workflow_dispatch:
    inputs:
      trivy:
        required: true
      which:
        required: true
      opt_str:
        type: string
        default: ''
  workflow_call:
    inputs:
      which:
        required: true
permissions: {}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: aquasecurity/setup-trivy@3fb12ec12f41e471780db15c232d5dd185dcb514
        with:
          version: ${{ inputs[matrix.k] }}
      - uses: aquasecurity/setup-trivy@3fb12ec12f41e471780db15c232d5dd185dcb514
        with:
          version: ${{ inputs[inputs.which] }}
      - uses: aquasecurity/setup-trivy@3fb12ec12f41e471780db15c232d5dd185dcb514
        with:
          version: ${{ inputs.* }}
      - uses: aquasecurity/setup-trivy@3fb12ec12f41e471780db15c232d5dd185dcb514
        with:
          version: ${{ inputs.trivy.nested }}
      - uses: aquasecurity/setup-trivy@3fb12ec12f41e471780db15c232d5dd185dcb514
        with:
          version: ${{ inputs.trivy }}
      - uses: aquasecurity/setup-trivy@3fb12ec12f41e471780db15c232d5dd185dcb514
        with:
          version: ${{ inputs.opt_str }}
"#,
    );
    write(
        temp.path(),
        ".github/workflows/typed.yml",
        r#"on:
  workflow_dispatch:
    inputs:
      num_ver:
        type: number
      bool_ver:
        type: boolean
      choice_ver:
        type: choice
        options: ['0.56.1', '0.57.0']
      str_empty:
        type: string
        default: ''
permissions: {}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: aquasecurity/setup-trivy@3fb12ec12f41e471780db15c232d5dd185dcb514
        with:
          version: ${{ inputs.num_ver }}
      - uses: aquasecurity/setup-trivy@3fb12ec12f41e471780db15c232d5dd185dcb514
        with:
          version: ${{ inputs.bool_ver }}
      - uses: aquasecurity/setup-trivy@3fb12ec12f41e471780db15c232d5dd185dcb514
        with:
          version: ${{ inputs.choice_ver }}
      - uses: aquasecurity/setup-trivy@3fb12ec12f41e471780db15c232d5dd185dcb514
        with:
          version: ${{ inputs.str_empty }}
"#,
    );
    write(
        temp.path(),
        ".github/actions/computed/action.yml",
        r#"inputs:
  ver:
    required: true
runs:
  using: composite
  steps:
    - uses: extractions/setup-just@53165ef7e734c5c07cb06b3c8e7b647c5aa16db3
      with:
        just-version: ${{ inputs[github.job] }}
    - uses: extractions/setup-just@53165ef7e734c5c07cb06b3c8e7b647c5aa16db3
      with:
        just-version: ${{ inputs.* }}
"#,
    );
    let (code, result, _) = scan(temp.path(), true);
    assert_eq!(code, 3, "{result:#}");
    assert_eq!(
        rows(&result, "findings"),
        vec![
            row("dynamic.yml", 37, "version"),
            row("typed.yml", 30, "version"),
        ]
    );
    let msgs: Vec<String> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["message"].as_str().unwrap().to_string())
        .collect();
    assert!(
        msgs.iter().any(|m| m.contains("no pinned default")),
        "{msgs:#?}"
    );
    assert!(
        msgs.iter().any(|m| m.contains("whose default is empty")),
        "{msgs:#?}"
    );
    assert_eq!(
        rows(&result, "unchecked"),
        vec![
            row("action.yml", 9, "just-version"),
            row("action.yml", 12, "just-version"),
            row("dynamic.yml", 22, "version"),
            row("dynamic.yml", 25, "version"),
            row("dynamic.yml", 28, "version"),
            row("dynamic.yml", 31, "version"),
            row("dynamic.yml", 34, "version"),
            row("typed.yml", 21, "version"),
            row("typed.yml", 24, "version"),
            row("typed.yml", 27, "version"),
        ]
    );
}
