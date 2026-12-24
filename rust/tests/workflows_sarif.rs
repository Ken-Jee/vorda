//! `vorda workflows --sarif`: the same findings and exit code as `--json`, as a SARIF 2.1.0 log.

use serde_json::Value;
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

fn parsed(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|e| panic!("{e}: {text}"))
}

#[test]
fn sarif_has_the_json_findings_with_levels_from_severity_and_problems_as_notifications() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let workflows = root.join(".github/workflows");
    fs::create_dir_all(&workflows).unwrap();
    let ci = "on: pull_request_target
jobs:
  build:
    runs-on: x
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - {name: é, uses: some/action@main}
";
    fs::write(workflows.join("ci.yml"), ci).unwrap();
    // A bare issue_comment trigger is the one low finding.
    fs::write(
        workflows.join("low.yml"),
        "on: issue_comment\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps: [{run: make}]\n",
    )
    .unwrap();
    fs::write(workflows.join("bad.yml"), "on: [\n").unwrap();

    let (json_code, json, _) = vorda(root, &["--json"]);
    let (code, sarif, _) = vorda(root, &["--sarif"]);
    assert_eq!((code, json_code), (3, 3));
    let (json, log) = (parsed(&json), parsed(&sarif));
    assert_eq!(log["version"], "2.1.0");
    let run = &log["runs"][0];
    let rules: Vec<&str> = run["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        rules,
        [
            "unpinned-uses",
            "unpinned-images",
            "dangerous-triggers",
            "excessive-permissions",
            "template-injection",
            "bot-conditions",
            "unsound-condition",
            "unsound-contains",
            "unsound-ternary",
            "github-env",
            "artipacked",
            "cache-poisoning",
            "unsafe-checkout",
            "secrets-inherit",
            "overprovisioned-secrets",
            "secrets-outside-env",
            "insecure-commands",
            "use-trusted-publishing",
            "adhoc-packages",
            "obfuscation",
            "github-app",
            "known-vulnerable-actions",
            "unredacted-secrets",
            "archived-uses",
            "typosquat-uses",
            "unpinned-tools",
            "ref-version-mismatch",
            "misfeature",
            "dependabot-cooldown",
            "self-repository",
        ]
    );

    let findings = json["findings"].as_array().unwrap();
    let results = run["results"].as_array().unwrap();
    assert_eq!(results.len(), findings.len());
    let mut levels = Vec::new();
    for (finding, result) in findings.iter().zip(results) {
        let level = match finding["severity"].as_str().unwrap() {
            "high" => "error",
            "medium" => "warning",
            _ => "note",
        };
        levels.push(level);
        assert_eq!(result["ruleId"], finding["rule"]);
        let index = rules.iter().position(|r| *r == finding["rule"]).unwrap();
        assert_eq!(result["ruleIndex"], index);
        assert_eq!(result["level"], level);
        assert_eq!(result["message"]["text"], finding["message"]);
        let location = &result["locations"][0]["physicalLocation"];
        let path = finding["path"].as_str().unwrap();
        assert!(path.ends_with(".yml"), "{path}");
        assert_eq!(
            location["artifactLocation"]["uri"],
            path.trim_start_matches("./")
        );
        assert_eq!(location["region"]["startLine"], finding["line"]);
        assert_eq!(location["region"]["startColumn"], finding["column"]);
        assert_eq!(result["properties"]["severity"], finding["severity"]);
        assert_eq!(result["properties"]["job"], finding["job"]);
        assert_eq!(result["properties"]["step"], finding["step"]);
    }
    for level in ["error", "warning", "note"] {
        assert!(levels.contains(&level), "no {level} result: {levels:?}");
    }
    // Columns count characters, as SARIF's columnKind says: `é` is one, though two bytes.
    let pinned = results
        .iter()
        .find(|r| {
            r["message"]["text"]
                .as_str()
                .unwrap()
                .starts_with("some/action@main")
        })
        .unwrap();
    let line = ci.lines().find(|l| l.contains("some/action")).unwrap();
    let column = line[..line.find("some/").unwrap()].chars().count() as u64 + 1;
    assert_eq!(run["columnKind"], "unicodeCodePoints");
    assert_eq!(
        pinned["locations"][0]["physicalLocation"]["region"]["startColumn"],
        column
    );

    let invocation = &run["invocations"][0];
    assert_eq!(invocation["executionSuccessful"], false);
    let notes = invocation["toolExecutionNotifications"].as_array().unwrap();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0]["level"], "error");
    let note = notes[0]["message"]["text"].as_str().unwrap();
    assert!(
        note.starts_with("./.github/workflows/bad.yml: invalid YAML"),
        "{note}"
    );

    for name in ["bad.yml", "low.yml"] {
        fs::remove_file(workflows.join(name)).unwrap();
    }
    fs::write(
        workflows.join("ci.yml"),
        "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps: [{run: make}]\n",
    )
    .unwrap();
    let (code, sarif, _) = vorda(root, &["--sarif"]);
    let run = &parsed(&sarif)["runs"][0];
    assert_eq!(code, 0);
    assert_eq!(run["results"].as_array().unwrap().len(), 0);
    assert_eq!(run["invocations"][0]["executionSuccessful"], true);

    let (code, stdout, stderr) = vorda(root, &["--json", "--sarif"]);
    assert_eq!((code, stdout.as_str()), (64, ""));
    assert!(
        stderr.contains("pass --json or --sarif, not both"),
        "{stderr}"
    );
}

#[test]
fn nothing_to_check_is_an_unsuccessful_run_not_a_clean_one() {
    let temp = tempfile::tempdir().unwrap();
    let (code, sarif, _) = vorda(temp.path(), &["--sarif"]);
    assert_eq!(code, 2);
    let invocation = &parsed(&sarif)["runs"][0]["invocations"][0];
    assert_eq!(invocation["executionSuccessful"], false);
    let notes = invocation["toolExecutionNotifications"].as_array().unwrap();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0]["level"], "error");
    assert_eq!(
        notes[0]["message"]["text"],
        "no workflow or action files found"
    );
}

#[test]
fn a_file_over_the_work_limit_is_an_error_notification_with_none_of_its_findings() {
    let temp = tempfile::tempdir().unwrap();
    let workflows = temp.path().join(".github/workflows");
    fs::create_dir_all(&workflows).unwrap();
    // The unpinned action is found before the 38,000 checkout lines use up the work limit, so a
    // partial result would hold that finding.
    let lines = "          gh pr checkout 1\n".repeat(38_000);
    let text = format!("on: pull_request_target\npermissions: {{}}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: a/b@v1\n      - run: |\n{lines}");
    fs::write(workflows.join("lines.yml"), text).unwrap();
    let (code, sarif, _) = vorda(temp.path(), &["--sarif"]);
    assert_eq!(code, 2);
    let run = &parsed(&sarif)["runs"][0];
    assert_eq!(run["results"], serde_json::json!([]));
    let invocation = &run["invocations"][0];
    assert_eq!(invocation["executionSuccessful"], false);
    let notes = invocation["toolExecutionNotifications"].as_array().unwrap();
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert_eq!(notes[0]["level"], "error");
    let note = notes[0]["message"]["text"].as_str().unwrap();
    assert!(
        note.starts_with("./.github/workflows/lines.yml: needs too much work to check"),
        "{note}"
    );
}

#[test]
fn every_unchecked_row_is_a_note_notification_at_its_place() {
    let app = |with: &str| {
        format!("on: push\npermissions: {{}}\njobs:\n  a:\n    runs-on: x\n    environment: release\n    steps:\n      - uses: actions/create-github-app-token@{with}\n")
    };
    let v340 = "f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc # v3.4.0";
    let nested = format!("{}true{}", "eval \"$(".repeat(100), ")\"".repeat(100));
    let fixtures = [
        // github-app: a permission set only by an expression.
        app(&format!("{v340}\n        with:\n          client-id: ${{{{ vars.ID }}}}\n          permission-contents: ${{{{ vars.APP_PERMISSION }}}}\n")),
        // ... a repository list set only by an expression beside owner.
        app(&format!("{v340}\n        with:\n          owner: example\n          repositories: ${{{{ vars.REPOS }}}}\n          permission-contents: read\n")),
        // ... an enterprise target set only by an expression.
        app(&format!("{v340}\n        with:\n          enterprise: ${{{{ inputs.enterprise }}}}\n")),
        // ... an input given twice.
        app(&format!("{v340}\n        with:\n          owner: octo\n          Owner: ''\n          permission-contents: read\n")),
        // ... a commit that names no known release, with and without a comment.
        app("09c1ab7079f14af5f0d64c9325739c49a8541f56\n        with:\n          permission-contents: read\n"),
        app("09c1ab7079f14af5f0d64c9325739c49a8541f56 # v2.0.3\n        with:\n          permission-contents: read\n"),
        // ... a branch, and a release line newer than any known.
        app("main\n        with:\n          permission-contents: read\n"),
        app("v4\n"),
        // Two github-app rows in one file, and rows of other rules beside them.
        format!("{}      - uses: actions/create-github-app-token@main\n        with:\n          permission-contents: read\n", app(&format!("{v340}\n        with:\n          permission-contents: ${{{{ vars.P }}}}\n"))),
        // An image set by an expression (its row has no rule).
        "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    container: ${{ inputs.image }}\n    steps: [{run: make}]\n".to_string(),
        // A nested shell script scan that reached its limit (its row has no column).
        format!("on: pull_request_target\npermissions: {{}}\njobs:\n  j:\n    runs-on: x\n    steps:\n      - run: |\n          {nested}\n"),
        // A publishing registry set by a variable.
        "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: npm publish --registry \"$REGISTRY\"\n".to_string(),
    ];
    for text in fixtures {
        let temp = tempfile::tempdir().unwrap();
        let workflows = temp.path().join(".github/workflows");
        fs::create_dir_all(&workflows).unwrap();
        fs::write(workflows.join("check.yml"), &text).unwrap();
        let (json_code, json, _) = vorda(temp.path(), &["--json"]);
        let (sarif_code, sarif, _) = vorda(temp.path(), &["--sarif"]);
        assert_eq!(json_code, sarif_code, "{text}");
        let unchecked = parsed(&json)["unchecked"].as_array().unwrap().clone();
        assert!(
            !unchecked.is_empty(),
            "the fixture lists nothing unchecked: {text}"
        );
        let invocation = parsed(&sarif)["runs"][0]["invocations"][0].clone();
        // Notes leave the run successful, as they leave the exit code.
        assert_eq!(invocation["executionSuccessful"], true, "{text}");
        let notes = invocation["toolExecutionNotifications"].as_array().unwrap();
        assert_eq!(notes.len(), unchecked.len(), "{notes:?}\n{unchecked:?}");
        for (note, row) in notes.iter().zip(&unchecked) {
            assert_eq!(note["level"], "note");
            let reason = row["reason"].as_str().unwrap();
            let message = note["message"]["text"].as_str().unwrap();
            assert!(
                message.starts_with(row["path"].as_str().unwrap()) && message.ends_with(reason),
                "{message}"
            );
            if let Some(rule) = row["rule"].as_str() {
                assert_eq!(note["associatedRule"]["id"], rule);
                assert!(message.contains(rule), "{message}");
            }
            let place = &note["locations"][0]["physicalLocation"];
            assert_eq!(
                place["artifactLocation"]["uri"],
                ".github/workflows/check.yml"
            );
            assert_eq!(place["region"]["startLine"], row["line"]);
            match row["column"].as_u64() {
                Some(column) => assert_eq!(place["region"]["startColumn"], column),
                None => assert!(place["region"].get("startColumn").is_none()),
            }
        }
    }
}
