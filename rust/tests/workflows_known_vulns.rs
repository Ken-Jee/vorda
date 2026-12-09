//! `vorda workflows` known-vulnerable-actions: `uses:` refs checked against the GitHub Actions
//! advisories in the offline database that `vorda db update` builds.
use serde_json::{json, Value};
use std::{fs, io::Write, path::Path, process::Command};

const SETUP_PHP_SHA: &str = "accd6127cb78bee3e8082180cb391013d204ef9f";
const SHA: &str = "7a1cd3216ca9260cd8022db641d960b1db4d1be4";
const INTRODUCED: &str = "60c091c7cc8f86c6b0c5954031097364fea0a201";

fn zip_of(entries: &[(String, Value)]) -> Vec<u8> {
    let mut out = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, record) in entries {
        out.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        out.write_all(record.to_string().as_bytes()).unwrap();
    }
    out.finish().unwrap().into_inner()
}

fn advisory(id: &str, name: &str, severity: &str, ranges: Value) -> (String, Value) {
    (
        format!("{id}.json"),
        json!({"id":id,"modified":"2099-01-01T00:00:00Z","summary":format!("{id} summary"),
            "database_specific":{"severity":severity},
            "affected":[{"package":{"ecosystem":"GitHub Actions","name":name},"ranges":ranges}]}),
    )
}

/// `len` pseudo-random letters and digits, so the export does not compress like a zip bomb.
fn noise(len: usize) -> String {
    let mut x: u64 = 1;
    (0..len)
        .map(|_| {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            char::from(b"0123456789abcdefghijklmnopqrstuvwxyz"[(x >> 33) as usize % 36])
        })
        .collect()
}

/// An advisory database in `dir` built by `vorda db update` from a mirror of these records.
fn database(dir: &Path) -> std::path::PathBuf {
    let ecosystem = |events: Value| json!([{"type":"ECOSYSTEM","events":events}]);
    let records = [
        advisory(
            "GHSA-5wxr-w449-57cm",
            "shivammathur/setup-php",
            "MODERATE",
            ecosystem(json!([{"introduced":"0"},{"fixed":"2.37.1"}])),
        ),
        advisory(
            "GHSA-pqwm-q9pv-ph8r",
            "shivammathur/setup-php",
            "MODERATE",
            ecosystem(json!([{"introduced":"2.25.0"},{"fixed":"2.37.1"}])),
        ),
        advisory(
            "GHSA-cxww-7g56-2vh6",
            "actions/download-artifact",
            "HIGH",
            ecosystem(json!([{"introduced":"4.0.0"},{"fixed":"4.1.3"}])),
        ),
        advisory(
            "GHSA-test-git1",
            "tmatens/compose-lint",
            "LOW",
            json!([
                {"type":"ECOSYSTEM","events":[{"introduced":"0.1.0"},{"fixed":"0.4.0"}]},
                {"type":"GIT","repo":"https://github.com/tmatens/compose-lint","events":[{"introduced":INTRODUCED},{"fixed":"a6a7a76736de1c72abfa96c41ff8af556ffdc55f"}]}
            ]),
        ),
        // Hostile database text: many fixed versions, one of them 100 KB long.
        advisory(
            "GHSA-test-huge",
            "example/huge",
            "LOW",
            json!((0..=30)
                .map(|i| {
                    let fixed = match i {
                        0 => format!("1.0.0-{}", noise(100_000)),
                        _ => format!("1.0.{i}"),
                    };
                    json!({"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":fixed}]})
                })
                .collect::<Vec<_>>()),
        ),
        advisory(
            "GHSA-test-crit",
            "example/workflows",
            "CRITICAL",
            ecosystem(json!([{"introduced":"0"}])),
        ),
    ];
    let mirror = dir.join("mirror");
    fs::create_dir_all(mirror.join("GitHub Actions")).unwrap();
    fs::write(mirror.join("GitHub Actions/all.zip"), zip_of(&records)).unwrap();
    fs::write(
        mirror.join("kev.json"),
        r#"{"vulnerabilities":[{"cveID":"CVE-2099-0001"}]}"#,
    )
    .unwrap();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(b"#model_version:v2026.06.15,score_date:2026-11-27T12:00:25Z\ncve,epss,percentile\nCVE-2099-0001,0.97,0.999\n")
        .unwrap();
    fs::write(
        mirror.join("epss_scores-current.csv.gz"),
        gz.finish().unwrap(),
    )
    .unwrap();
    let db = dir.join("advisory-db");
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .arg("--state")
        .arg(dir.join("state"))
        .args(["db", "update", "--ecosystem", "GitHub Actions", "--from"])
        .arg(&mirror)
        .env("VORDA_ADVISORY_DB_DIR", &db)
        .env("VORDA_ADVISORY_DB_MIN_ENTRIES", "1")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    db
}

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

fn workflows(root: &Path, db: &Path, args: &[&str]) -> Run {
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .current_dir(root)
        .arg("--state")
        .arg(root.join("never-created"))
        .arg("workflows")
        .args(args)
        .env("VORDA_ADVISORY_DB_DIR", db)
        .output()
        .unwrap();
    assert!(!root.join("never-created").exists());
    Run {
        code: output.status.code().unwrap(),
        stdout: String::from_utf8(output.stdout).unwrap(),
        stderr: String::from_utf8(output.stderr).unwrap(),
    }
}

fn json_of(root: &Path, db: &Path) -> (i32, Value) {
    let run = workflows(root, db, &["--json"]);
    (run.code, serde_json::from_str(&run.stdout).unwrap())
}

fn write_workflow(root: &Path, steps: &[String]) -> String {
    let mut text = String::from(
        "on: push\npermissions: {}\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n",
    );
    for step in steps {
        text.push_str(&format!("      - uses: {step}\n"));
    }
    fs::create_dir_all(root.join(".github/workflows")).unwrap();
    fs::write(root.join(".github/workflows/ci.yml"), &text).unwrap();
    text
}

/// (line, uses, advisory, severity, basis) of each known-vulnerable-actions finding.
fn hits(result: &Value) -> Vec<(u64, String, String, String, String)> {
    result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "known-vulnerable-actions")
        .map(|f| {
            let s = |k: &str| f[k].as_str().unwrap_or("").to_owned();
            (
                f["line"].as_u64().unwrap(),
                s("uses"),
                s("advisory"),
                s("severity"),
                s("basis"),
            )
        })
        .collect()
}

fn listed(result: &Value, key: &str) -> Vec<(u64, String)> {
    result[key]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| {
            (
                u["line"].as_u64().unwrap(),
                u["uses"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

#[test]
fn refs_with_published_advisories_are_reported_by_tag_commit_or_pin_comment() {
    let temp = tempfile::tempdir().unwrap();
    let db = database(temp.path());
    let root = temp.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    let php = format!("shivammathur/setup-php@{SETUP_PHP_SHA}");
    let artifact = format!("actions/download-artifact@{SHA}");
    let lint = format!("tmatens/compose-lint@{INTRODUCED}");
    write_workflow(
        &root,
        &[
            // zizmor's own known-vulnerable-actions test input.
            format!("{php} # 2.37.0"),
            "actions/download-artifact@v4.0.0".into(),
            "actions/download-artifact@v4.1.3".into(),
            "actions/download-artifact@v4".into(),
            artifact.clone(),
            format!("{artifact}  # v4.1.3"),
            format!("{artifact} # v4.0.0"),
            lint.clone(),
            format!("actions/checkout@{SHA}"),
            "actions/checkout@main".into(),
            "Example/Workflows/.github/workflows/build.yml@v9".into(),
        ],
    );
    let (code, result) = json_of(&root, &db);
    assert_eq!(code, 3);
    assert_eq!(result["advisories"]["checked"], true, "{result}");
    assert_eq!(
        hits(&result),
        [
            (
                7,
                php.clone(),
                "GHSA-5wxr-w449-57cm".into(),
                "medium".into(),
                "pin-comment".into()
            ),
            (
                7,
                php,
                "GHSA-pqwm-q9pv-ph8r".into(),
                "medium".into(),
                "pin-comment".into()
            ),
            (
                8,
                "actions/download-artifact@v4.0.0".into(),
                "GHSA-cxww-7g56-2vh6".into(),
                "high".into(),
                "tag".into()
            ),
            (
                13,
                artifact.clone(),
                "GHSA-cxww-7g56-2vh6".into(),
                "high".into(),
                "pin-comment".into()
            ),
            (
                14,
                lint,
                "GHSA-test-git1".into(),
                "low".into(),
                "commit".into()
            ),
            (
                17,
                "Example/Workflows/.github/workflows/build.yml@v9".into(),
                "GHSA-test-crit".into(),
                "high".into(),
                "tag".into()
            ),
        ]
    );
    let finding = |line: u64| {
        result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["rule"] == "known-vulnerable-actions" && f["line"] == line)
            .unwrap()
            .clone()
    };
    let message = finding(13)["message"].as_str().unwrap().to_owned();
    assert!(
        message.contains("(per pin comment v4.0.0, unverified)"),
        "{message}"
    );
    assert!(
        message.contains("update to a fixed version (4.1.3)"),
        "{message}"
    );
    assert!(
        finding(17)["message"]
            .as_str()
            .unwrap()
            .contains("no fixed version"),
        "{result}"
    );
    // Two advisories on one line are two findings a baseline tells apart.
    let fingerprints: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "known-vulnerable-actions" && f["line"] == 7)
        .map(|f| f["fingerprint"].clone())
        .collect();
    assert_ne!(fingerprints[0], fingerprints[1]);
    // A moving tag over affected and fixed releases, and a bare commit, are unknown, never clear.
    let unchecked = listed(&result, "unchecked");
    assert_eq!(
        unchecked,
        [
            (10, "actions/download-artifact@v4".into()),
            (11, artifact.clone()),
        ],
        "{result}"
    );
    assert!(result["unchecked"][0]["reason"]
        .as_str()
        .unwrap()
        .contains("moving tag"));
    // A commit clear only by its comment says so.
    assert_eq!(listed(&result, "unverified"), [(12, artifact.clone())]);
    assert_eq!(result["unverified"][0]["pin_comment"], "v4.1.3");

    let run = workflows(&root, &db, &[]);
    assert_eq!(run.code, 3);
    // The summary line's notes are exactly these (no image note when no image is unchecked).
    let last = run.stdout.lines().last().unwrap();
    assert_eq!(
        &last[last.find("; ").unwrap()..],
        "; 2 action refs could not be checked for known vulnerabilities; 1 commit pin is clear only by its version comment, which was not verified (see --json).",
        "{}",
        run.stdout
    );
    assert!(!run.stderr.contains("not checked"), "{}", run.stderr);
}

#[test]
fn a_commit_pin_under_an_advisory_is_unknown_and_its_comment_can_leave_it_unknown_too() {
    let temp = tempfile::tempdir().unwrap();
    let db = database(temp.path());
    let root = temp.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    let artifact = format!("actions/download-artifact@{SHA}");
    // `# v4` names a line that holds both affected and fixed releases.
    write_workflow(&root, &[format!("{artifact} # v4")]);
    let (code, result) = json_of(&root, &db);
    assert_eq!(code, 0, "{result}");
    assert!(hits(&result).is_empty());
    let reason = result["unchecked"][0]["reason"].as_str().unwrap();
    assert!(
        reason.starts_with("per pin comment v4 (unverified): ") && reason.contains("moving tag"),
        "{reason}"
    );
    assert_eq!(result["unverified"], json!([]));
}

#[test]
fn without_github_actions_advisories_the_check_is_skipped_with_a_note() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    write_workflow(&root, &["actions/download-artifact@v4.0.0".into()]);
    let missing = temp.path().join("no-database");
    let (code, result) = json_of(&root, &missing);
    // The unpinned tag is still reported; the exit code does not change.
    assert_eq!(code, 3);
    assert!(hits(&result).is_empty());
    assert_eq!(result["advisories"]["checked"], false);
    assert!(result["advisories"]["reason"]
        .as_str()
        .unwrap()
        .contains("vorda db update"));
    let run = workflows(&root, &missing, &[]);
    assert!(
        run.stderr.contains("Known-vulnerable actions were not checked: no local advisory database for GitHub Actions; run `vorda db update`"),
        "{}",
        run.stderr
    );
}

#[test]
fn fixed_versions_from_the_database_are_shown_cut_and_capped() {
    let temp = tempfile::tempdir().unwrap();
    let db = database(temp.path());
    let root = temp.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    write_workflow(&root, &vec!["example/huge@v0.5.0".to_string(); 50]);
    let run = workflows(&root, &db, &["--json"]);
    assert_eq!(run.code, 3, "{}", run.stderr);
    // 50 findings stay small although each advisory row holds over 100 KB of fixed versions.
    assert!(run.stdout.len() < 500_000, "{}", run.stdout.len());
    let result: Value = serde_json::from_str(&run.stdout).unwrap();
    let findings: Vec<&Value> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "known-vulnerable-actions")
        .collect();
    assert_eq!(findings.len(), 50);
    for finding in findings {
        let fixed = finding["fixed"].as_array().unwrap();
        assert_eq!(fixed.len(), 10, "{finding}");
        assert!(
            fixed.iter().all(|f| f.as_str().unwrap().len() <= 200),
            "{finding}"
        );
        assert!(finding["message"].as_str().unwrap().len() < 3_000);
    }
}
