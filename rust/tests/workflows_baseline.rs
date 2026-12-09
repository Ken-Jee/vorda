//! `vorda workflows --baseline` and `--write-baseline`: reviewed findings stop counting, and a
//! finding keeps its fingerprint when lines move or steps are added, but not when its value
//! changes.

use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};

/// The exit code, stdout and stderr of `vorda workflows ARGS` run in `root`.
fn vorda(root: &Path, args: &[&str]) -> (i32, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        // No advisory database, so results never depend on this machine's cache.
        .env(
            "VORDA_ADVISORY_DB_DIR",
            concat!(env!("CARGO_TARGET_TMPDIR"), "/no-advisory-db"),
        )
        .current_dir(root)
        .arg("workflows")
        .args(args)
        .output()
        .unwrap();
    let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap();
    (
        output.status.code().unwrap(),
        text(output.stdout),
        text(output.stderr),
    )
}

fn json_run(root: &Path, args: &[&str]) -> (i32, Value) {
    let (code, stdout, stderr) = vorda(root, &[args, &["--json"]].concat());
    let value = serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("{e}: {stdout}{stderr}"));
    (code, value)
}

fn workflow(root: &Path, name: &str, text: &str) {
    let folder = root.join(".github/workflows");
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join(name), text).unwrap();
}

/// Gives every entry of the baseline file a reason, or only those whose rule is `only`.
fn review(file: &Path, only: Option<&str>) {
    let mut baseline: Value = serde_json::from_slice(&fs::read(file).unwrap()).unwrap();
    for entry in baseline["accepted"].as_array_mut().unwrap() {
        if only.is_none_or(|rule| entry["rule"] == rule) {
            entry["reason"] = json!("reviewed");
        }
    }
    fs::write(file, serde_json::to_vec(&baseline).unwrap()).unwrap();
}

/// (rule, accepted) for each finding, in order.
fn verdicts(result: &Value) -> Vec<(String, bool)> {
    result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["rule"].as_str().unwrap().to_string(),
                f["accepted"] == true,
            )
        })
        .collect()
}

const CI: &str = "on: pull_request_target
permissions: {}
jobs:
  build:
    runs-on: x
    steps:
      - uses: some/action@main
      - run: echo ${{ github.event.issue.title }}
";

#[test]
fn reviewed_entries_accept_findings_in_every_output_and_unreviewed_ones_still_count() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    workflow(root, "ci.yml", CI);
    let file = root.join("baseline.json");

    let (code, out, err) = vorda(root, &["--write-baseline", "baseline.json"]);
    assert_eq!(code, 3, "{out}{err}");
    assert!(
        err.contains("Wrote 3 baseline entries to baseline.json."),
        "{err}"
    );
    assert!(
        err.contains("3 findings are in the baseline without a reason"),
        "{err}"
    );
    let written: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    assert_eq!(written["schema"], "vorda-workflows-baseline/v1");
    let rules: Vec<&str> = written["accepted"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["rule"].as_str().unwrap())
        .collect();
    assert_eq!(rules.len(), 3, "{written}");
    for rule in ["dangerous-triggers", "unpinned-uses", "template-injection"] {
        assert!(rules.contains(&rule), "{written}");
    }

    review(&file, Some("unpinned-uses"));
    let (code, result) = json_run(root, &["--baseline", "baseline.json"]);
    assert_eq!(code, 3);
    assert_eq!(result["status"], "issues-found");
    assert_eq!(result["baseline"]["accepted"], 1);
    assert_eq!(result["baseline"]["needs_reason"], 2);

    review(&file, None);
    let (code, out, err) = vorda(root, &["--baseline", "baseline.json"]);
    assert_eq!(code, 0, "{out}{err}");
    assert_eq!(out.matches(" (accepted)\n").count(), 3, "{out}");
    assert!(
        out.ends_with(
            "No issues found in 1 workflow or action file; 3 more accepted by the baseline.\n"
        ),
        "{out}"
    );
    let (code, result) = json_run(root, &["--baseline", "baseline.json"]);
    assert_eq!(code, 0);
    assert_eq!(result["status"], "no-issues-found");
    assert!(result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .all(|f| f["reason"] == "reviewed"));

    let (code, out, _) = vorda(root, &["--baseline", "baseline.json", "--sarif"]);
    assert_eq!(code, 0);
    let log: Value = serde_json::from_str(&out).unwrap();
    let results = log["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);
    for r in results {
        assert_eq!(r["suppressions"][0]["status"], "accepted", "{r}");
        assert_eq!(r["suppressions"][0]["justification"], "reviewed", "{r}");
        assert!(r["partialFingerprints"]["vorda/v1"]
            .as_str()
            .unwrap()
            .starts_with("sha256:"));
    }
}

#[test]
fn an_entry_stops_accepting_a_finding_whose_risk_or_source_changed() {
    let guarded = "on: pull_request_target
permissions: {}
jobs:
  build:
    runs-on: x
    steps:
      - uses: actions/checkout@0000000000000000000000000000000000000000
        if: github.event.pull_request.head.repo.full_name == github.repository
        with:
          ref: ${{ github.event.pull_request.head.sha }}
";
    let inside = "on: workflow_dispatch
permissions: {}
jobs:
  build:
    runs-on: x
    env:
      T: ${{ inputs.name }}
    steps:
      - run: echo ${{ github.event.issue.title }} ${{ env.T }}
";
    let two_jobs = "on: push
permissions:
  contents: write
jobs:
  a: {runs-on: x, steps: [{run: make}]}
  b: {runs-on: x, steps: [{run: make}]}
";
    let from_title = inside.replace("${{ inputs.name }}", "${{ github.event.issue.title }}");
    let changed = [
        (
            guarded,
            guarded.replace(
                "        if: github.event.pull_request.head.repo.full_name == github.repository\n",
                "",
            ),
        ),
        (
            inside,
            inside.replace("on: workflow_dispatch", "on: [workflow_dispatch, issues]"),
        ),
        (
            inside,
            inside.replace("${{ inputs.name }}", "${{ github.event.issue.body }}"),
        ),
        // The same severity from another source still needs a new review.
        (
            from_title.as_str(),
            from_title.replace("issue.title }}\n    steps", "comment.body }}\n    steps"),
        ),
        // A workflow-level scope reviewed for two jobs does not cover a third that starts inheriting it.
        (
            two_jobs,
            format!("{two_jobs}  c: {{runs-on: x, steps: [{{run: make}}]}}\n"),
        ),
    ];
    for (before, after) in changed {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        workflow(root, "ci.yml", before);
        vorda(root, &["--write-baseline", "baseline.json"]);
        review(&root.join("baseline.json"), None);
        assert_eq!(
            json_run(root, &["--baseline", "baseline.json"]).0,
            0,
            "{before}"
        );
        workflow(root, "ci.yml", &after);
        let (code, result) = json_run(root, &["--baseline", "baseline.json"]);
        assert_eq!(code, 3, "{after}\n{result}");
        let counting = verdicts(&result).iter().filter(|(_, a)| !a).count();
        let stale = result["baseline"]["stale"].as_array().unwrap().len();
        assert!(counting > 0 && stale == counting, "{after}\n{result}");
    }
}

#[test]
fn moved_lines_and_added_steps_keep_entries_but_a_changed_value_or_file_does_not() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let ci = "on: push
permissions: {}
jobs:
  build:
    runs-on: x
    steps:
      - uses: some/action@main
      - uses: some/action@main
      - id: pinned
        uses: other/action@v1
";
    workflow(root, "ci.yml", ci);
    vorda(root, &["--write-baseline", "baseline.json"]);
    let file = root.join("baseline.json");
    let mut baseline: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    // The same value twice in one job is two entries; accept only the first and the step with an id.
    let entries = baseline["accepted"].as_array_mut().unwrap();
    assert_eq!(entries.len(), 3, "{baseline}");
    let first = json_run(root, &[]).1["findings"][0]["fingerprint"].clone();
    for entry in entries.iter_mut() {
        if entry["fingerprint"] == first {
            entry["reason"] = json!("first copy reviewed");
        }
    }
    let pinned = json_run(root, &[]).1["findings"][2]["fingerprint"].clone();
    for entry in entries.iter_mut() {
        if entry["fingerprint"] == pinned {
            entry["reason"] = json!("id step reviewed");
        }
    }
    fs::write(&file, serde_json::to_vec(&baseline).unwrap()).unwrap();
    let (code, result) = json_run(root, &["--baseline", "baseline.json"]);
    assert_eq!(code, 3);
    assert_eq!(
        verdicts(&result),
        [
            ("unpinned-uses".into(), true),
            ("unpinned-uses".into(), false),
            ("unpinned-uses".into(), true)
        ]
    );

    // Lines moved and a step with the id step's value added above it, in a new name and step
    // number: the id keeps that entry; the ordinal keeps the others.
    let moved =
        "# a comment\non: push\npermissions: {}\njobs:\n  build:\n    runs-on: x\n    steps:
      - run: echo hi
      - uses: other/action@v1
      - uses: some/action@main
      - uses: some/action@main
      - id: pinned
        name: renamed
        uses: other/action@v1
";
    workflow(root, "ci.yml", moved);
    let (_, result) = json_run(root, &["--baseline", "baseline.json"]);
    let accepted: Vec<u64> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["accepted"] == true)
        .map(|f| f["step"].as_u64().unwrap())
        .collect();
    assert_eq!(accepted, [3, 5], "{result}");
    assert!(result["baseline"]["stale"].as_array().unwrap().is_empty());

    // A new ref is a new value: the entry for the old one is stale and the finding counts.
    workflow(
        root,
        "ci.yml",
        &ci.replace("other/action@v1", "other/action@v2"),
    );
    let (_, result) = json_run(root, &["--baseline", "baseline.json"]);
    assert_eq!(result["findings"][2]["accepted"], false);
    assert_eq!(result["baseline"]["stale"][0]["reason"], "id step reviewed");

    // The same workflow in another file is not accepted: the path is part of the match.
    fs::remove_file(root.join(".github/workflows/ci.yml")).unwrap();
    workflow(root, "other.yml", ci);
    let (code, result) = json_run(root, &["--baseline", "baseline.json"]);
    assert_eq!(code, 3);
    assert!(verdicts(&result).iter().all(|(_, accepted)| !accepted));
}

#[test]
fn write_baseline_keeps_reasons_and_drops_unreviewed_entries_that_no_longer_match() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    workflow(root, "ci.yml", CI);
    vorda(root, &["--write-baseline", "baseline.json"]);
    let file = root.join("baseline.json");
    review(&file, Some("template-injection"));
    workflow(
        root,
        "ci.yml",
        &CI.replace("some/action@main", "some/action@dev"),
    );
    let (code, _, err) = vorda(root, &["--write-baseline", "baseline.json"]);
    assert_eq!(code, 3, "{err}");
    let written: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    let entries = written["accepted"].as_array().unwrap();
    // Kept: the reviewed injection entry and the trigger; replaced: the old @main entry.
    assert_eq!(entries.len(), 3, "{written}");
    let reviewed: Vec<&Value> = entries.iter().filter(|e| e["reason"] != "").collect();
    assert_eq!(reviewed.len(), 1);
    assert_eq!(reviewed[0]["rule"], "template-injection");
}

#[test]
fn a_bad_baseline_stops_the_run_before_anything_is_checked() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    workflow(root, "ci.yml", CI);
    let secrets_schema = r#"{"schema": "vorda-secrets-baseline/v1", "accepted": []}"#;
    fs::write(root.join("secrets.json"), secrets_schema).unwrap();
    fs::write(root.join("bad.json"), "{").unwrap();
    for (file, why) in [
        (
            "secrets.json",
            "not a valid workflows baseline (schema is not vorda-workflows-baseline/v1)",
        ),
        ("bad.json", "not a valid workflows baseline"),
        ("missing.json", "baseline file not found"),
    ] {
        let (code, out, err) = vorda(root, &["--baseline", file, "--json"]);
        assert_eq!(code, 2, "{file}: {err}");
        assert!(out.is_empty(), "{file}: {out}");
        assert!(err.contains(why), "{file}: {err}");
    }
    let (code, _, err) = vorda(root, &["--write-baseline", "secrets.json"]);
    assert_eq!(code, 2, "{err}");
    assert_eq!(
        fs::read_to_string(root.join("secrets.json")).unwrap(),
        secrets_schema
    );
    for args in [
        &["--baseline"][..],
        &["--write-baseline", "--json"],
        &["--baseline", "a.json", "--write-baseline", "b.json"],
    ] {
        let (code, _, err) = vorda(root, args);
        assert_eq!(code, 64, "{args:?}: {err}");
    }
}

#[test]
fn reordering_inheriting_jobs_keeps_a_workflow_scope_entry() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let jobs = [
        "  a: {runs-on: x, steps: [{run: make}]}\n",
        "  b: {runs-on: x, steps: [{run: make}]}\n",
    ];
    let head = "on: push\npermissions:\n  contents: write\njobs:\n";
    workflow(root, "ci.yml", &format!("{head}{}{}", jobs[0], jobs[1]));
    vorda(root, &["--write-baseline", "baseline.json"]);
    review(&root.join("baseline.json"), None);
    workflow(root, "ci.yml", &format!("{head}{}{}", jobs[1], jobs[0]));
    let (code, result) = json_run(root, &["--baseline", "baseline.json"]);
    assert_eq!(code, 0, "{result}");
    assert_eq!(
        verdicts(&result),
        [("excessive-permissions".to_string(), true)]
    );
    assert_eq!(result["findings"][0]["jobs"], json!(["a", "b"]));
}
