//! `vorda secrets --sarif`: the same result as a SARIF 2.1.0 log, for code-scanning upload.
//!
//! No token is written in this file. Every token is built at run time from a fixed seed.

mod secrets_support;
use secrets_support::*;
use serde_json::{json, Value};
use std::fs;

fn run_of(log: &Value) -> &Value {
    assert_eq!(log["version"], "2.1.0");
    assert_eq!(log["runs"].as_array().unwrap().len(), 1);
    let run = &log["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], "vorda");
    run
}

/// (uri, startLine, ruleId, message) of every result.
fn results(run: &Value) -> Vec<(String, u64, String, String)> {
    run["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            let location = &r["locations"][0]["physicalLocation"];
            (
                location["artifactLocation"]["uri"]
                    .as_str()
                    .unwrap()
                    .to_string(),
                location["region"]["startLine"].as_u64().unwrap(),
                r["ruleId"].as_str().unwrap().to_string(),
                r["message"]["text"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[test]
fn a_folder_scan_writes_a_sarif_log_with_the_same_findings_and_exit_code() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0x5A21_F00D_0000_0001);
    let (pat, app) = (rng.token("ghp_"), rng.token("ghs_"));
    let tokens = vec![pat.clone(), app.clone()];
    write(root, "a b/#1.env", format!("x\n  {pat}\n"));
    write(root, "app.txt", &app);
    write(root, "clean.txt", "nothing here");

    let run = secrets_in(root, &["--sarif"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    let log: Value = json(&run);
    let sarif = run_of(&log);

    // Every rule is listed once; a rule id two kinds share names both.
    let rules = sarif["tool"]["driver"]["rules"].as_array().unwrap();
    let ids: Vec<&str> = rules.iter().map(|r| r["id"].as_str().unwrap()).collect();
    let mut unique = ids.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), ids.len(), "{ids:?}");
    let app_rule = rules
        .iter()
        .find(|r| r["id"] == "github-app-token")
        .unwrap();
    let description = app_rule["shortDescription"]["text"].as_str().unwrap();
    assert!(description.contains("installation token"), "{description}");
    assert!(description.contains("user access token"), "{description}");

    let mut found = results(sarif);
    found.sort();
    assert_eq!(
        found,
        vec![
            (
                "a%20b/%231.env".to_string(),
                2,
                "github-pat".to_string(),
                format!("GitHub personal access token {}", redacted(&pat)),
            ),
            (
                "app.txt".to_string(),
                1,
                "github-app-token".to_string(),
                format!("GitHub App installation token {}", redacted(&app)),
            ),
        ]
    );
    for result in sarif["results"].as_array().unwrap() {
        assert_eq!(result["level"], "error");
        let index = result["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(rules[index]["id"], result["ruleId"]);
        // Byte columns are not SARIF columns, so none is given.
        let region = &result["locations"][0]["physicalLocation"]["region"];
        assert!(region.get("startColumn").is_none(), "{region}");
        assert!(result.get("suppressions").is_none());
    }
    assert_eq!(sarif["invocations"][0]["executionSuccessful"], true);

    // The same token in a second file is a second result with its own fingerprint; each
    // fingerprint is stable across runs and the same whether the PATH is `.` or left out.
    write(root, "copy.txt", &pat);
    let prints = |args: &[&str]| -> Vec<(String, String)> {
        let run = secrets_in(root, args, &tokens);
        assert_eq!(run.code, 3, "{}", run.stderr);
        let mut rows: Vec<(String, String)> = run_of(&json(&run))["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                        .as_str()
                        .unwrap()
                        .to_string(),
                    r["partialFingerprints"]["vorda/v1"]
                        .as_str()
                        .unwrap()
                        .to_string(),
                )
            })
            .collect();
        rows.sort();
        rows
    };
    let first = prints(&["--sarif"]);
    assert_eq!(first.len(), 3);
    let mut values: Vec<&String> = first.iter().map(|(_, print)| print).collect();
    values.sort();
    values.dedup();
    assert_eq!(values.len(), 3, "{first:?}");
    for (_, print) in &first {
        assert!(print.starts_with("sha256:") && print.len() == 23, "{print}");
        assert_ne!(print, &fingerprint(&pat));
    }
    assert_eq!(prints(&[".", "--sarif"]), first);
    // An absolute PATH inside the current folder gives file: URIs but the same fingerprints.
    let absolute = prints(&[root.to_str().unwrap(), "--sarif"]);
    let mut values: Vec<&String> = first.iter().map(|(_, print)| print).collect();
    let mut again: Vec<&String> = absolute.iter().map(|(_, print)| print).collect();
    values.sort();
    again.sort();
    assert_eq!(again, values);
    fs::remove_file(root.join("copy.txt")).unwrap();

    // A clean tree: no results, exit 0.
    let run = secrets_in(root, &["clean.txt", "--sarif"], &tokens);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(run_of(&json(&run))["results"], json!([]));

    // An absolute PATH gives file: URIs.
    let run = secrets(
        &[root.join("app.txt").to_str().unwrap(), "--sarif"],
        &tokens,
    );
    assert_eq!(run.code, 3, "{}", run.stderr);
    let uri = results(run_of(&json(&run)))[0].0.clone();
    assert!(uri.starts_with("file:///"), "{uri}");
    assert!(uri.ends_with("/app.txt"), "{uri}");
}

#[test]
fn sarif_and_json_together_is_a_usage_error() {
    let run = secrets(&["--sarif", "--json"], &[]);
    assert_eq!(run.code, 64, "{}", run.stderr);
    assert!(run.stdout.is_empty());
    // The error names the conflict, not an unknown flag.
    assert!(run.stderr.contains("--json"), "{}", run.stderr);
}

#[test]
fn accepted_findings_are_suppressed_and_history_findings_name_their_commit() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0x5A21_F00D_0000_0002);
    let (kept, accepted) = (rng.token("ghp_"), rng.token("gho_"));
    let tokens = vec![kept.clone(), accepted.clone()];
    repo(root);
    write(root, "kept.txt", &kept);
    write(root, "accepted.txt", &accepted);
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", "add"]);
    let commit = git(root, &["rev-parse", "HEAD"]).trim().to_string();
    let base = temp.path().join("baseline.json");
    fs::write(
        &base,
        serde_json::to_vec(&json!({
            "schema": "vorda-secrets-baseline/v1",
            "accepted": [{"fingerprint": fingerprint(&accepted), "path": "accepted.txt",
                          "rule": "github-oauth", "reason": "test fixture"}],
        }))
        .unwrap(),
    )
    .unwrap();
    let base = base.to_str().unwrap();

    let run = secrets_in(root, &["--history", "--sarif", "--baseline", base], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    let log = json(&run);
    let sarif = run_of(&log);
    let mut by_uri: Vec<(String, Value, Value)> = sarif["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                    .as_str()
                    .unwrap()
                    .to_string(),
                r["properties"]["commit"].clone(),
                r.get("suppressions").cloned().unwrap_or(Value::Null),
            )
        })
        .collect();
    by_uri.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        by_uri,
        vec![
            (
                "accepted.txt".to_string(),
                json!(commit),
                json!([{"kind": "external", "status": "accepted", "justification": "test fixture"}]),
            ),
            ("kept.txt".to_string(), json!(commit), Value::Null),
        ]
    );

    // With only the accepted finding left, the exit code is 0, as without --sarif, and the
    // accepted finding is still in the log.
    fs::remove_file(root.join("kept.txt")).unwrap();
    let run = secrets_in(root, &["--sarif", "--baseline", base], &tokens);
    assert_eq!(run.code, 0, "{}", run.stderr);
    let log = json(&run);
    let results = run_of(&log)["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(
        results[0]["suppressions"][0]["justification"],
        "test fixture"
    );
}

#[cfg(unix)]
#[test]
fn an_unreadable_file_marks_the_run_unsuccessful() {
    use std::os::unix::fs::PermissionsExt;
    // Root reads every file, so this only holds for other users.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    write(root, "locked.txt", "nothing");
    let path = root.join("locked.txt");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    let run = secrets_in(root, &["--sarif"], &[]);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(run.code, 2, "{}", run.stderr);
    let log = json(&run);
    let invocation = &run_of(&log)["invocations"][0];
    assert_eq!(invocation["executionSuccessful"], false);
    let notes = invocation["toolExecutionNotifications"].as_array().unwrap();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0]["level"], "error");
    let text = notes[0]["message"]["text"].as_str().unwrap();
    assert!(text.starts_with("./locked.txt: "), "{text}");
}
