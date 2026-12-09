// `vorda db update --delta`: after a full export, the local index takes only the advisories
// OSV changed since, read from the change list, and a scan with every network route dead
// sees them. A change it cannot read yet is tried again; nothing is guessed.
use serde_json::{json, Value};
use std::{fs, io::Write, process::Command};

const DEAD: &str = "http://127.0.0.1:9";

struct World {
    _tmp: tempfile::TempDir,
    root: std::path::PathBuf,
    state: std::path::PathBuf,
    db: std::path::PathBuf,
    mirror: std::path::PathBuf,
}

fn world(packages: &[(&str, &str)]) -> World {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    fs::create_dir_all(&root).unwrap();
    let packages: serde_json::Map<String, Value> = packages
        .iter()
        .map(|(n, v)| (format!("node_modules/{n}"), json!({"version":v})))
        .collect();
    let lock = json!({"lockfileVersion":3,"packages":packages});
    fs::write(root.join("package-lock.json"), lock.to_string()).unwrap();
    let mirror = tmp.path().join("mirror");
    fs::create_dir_all(mirror.join("npm")).unwrap();
    fs::write(
        mirror.join("kev.json"),
        r#"{"vulnerabilities":[{"cveID":"CVE-2099-0001"}]}"#,
    )
    .unwrap();
    fs::write(
        mirror.join("epss_scores-current.csv.gz"),
        epss_file("CVE-2099-0001,0.97,0.999\nCVE-2099-0002,0.01,0.2\nCVE-2099-0003,0.5,0.9\n"),
    )
    .unwrap();
    World {
        root,
        state: tmp.path().join("state"),
        db: tmp.path().join("cache/advisory-db"),
        mirror,
        _tmp: tmp,
    }
}

/// An npm advisory for `name`, fixed at `fixed`, last changed at `modified`.
fn npm(id: &str, name: &str, fixed: &str, modified: &str) -> Value {
    json!({"id":id,"modified":modified,"aliases":[],"affected":[{"package":{"ecosystem":"npm","name":name},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":fixed}]}]}]})
}

fn full_export(w: &World, records: &[Value]) {
    let mut out = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for r in records {
        out.start_file(
            format!("{}.json", r["id"].as_str().unwrap()),
            zip::write::SimpleFileOptions::default(),
        )
        .unwrap();
        out.write_all(r.to_string().as_bytes()).unwrap();
    }
    fs::write(
        w.mirror.join("npm/all.zip"),
        out.finish().unwrap().into_inner(),
    )
    .unwrap();
}

/// Publish records and a change list naming `listed` (time, id), newest first.
fn changes(w: &World, records: &[Value], listed: &[(&str, &str)]) {
    for r in records {
        let id = r["id"].as_str().unwrap();
        fs::write(w.mirror.join(format!("npm/{id}.json")), r.to_string()).unwrap();
    }
    let list: String = listed.iter().map(|(t, id)| format!("{t},{id}\n")).collect();
    fs::write(w.mirror.join("npm/modified_id.csv"), list).unwrap();
}

fn vorda(w: &World, args: &[&str]) -> (i32, String, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vorda"));
    command.arg("--state").arg(&w.state).args(args);
    // Every network route is dead: any request the command makes fails.
    for var in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        command.env(var, DEAD);
    }
    let output = command
        .env("NO_PROXY", "")
        .env("no_proxy", "")
        .env("VORDA_ADVISORY_DB_DIR", &w.db)
        .env_remove("VORDA_ADVISORIES")
        .env_remove("VORDA_ADVISORY_DB_MAX_AGE_HOURS")
        .env("VORDA_ADVISORY_DB_MIN_ENTRIES", "1")
        .output()
        .unwrap();
    (
        output.status.code().unwrap(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// The npm line of `db update [--delta] --json`, and the exit code.
fn update(w: &World, delta: bool) -> (i32, Value) {
    let mirror = w.mirror.to_string_lossy().into_owned();
    let mut args = vec![
        "db",
        "update",
        "--ecosystem",
        "npm",
        "--from",
        &mirror,
        "--json",
    ];
    if delta {
        args.push("--delta");
    }
    let (code, out, err) = vorda(w, &args);
    let lines: Value = serde_json::from_str(&out).unwrap_or_else(|_| panic!("{out}\n{err}"));
    (code, lines[0].clone())
}

/// The advisories a scan with the offline database reports.
fn found(w: &World) -> Vec<String> {
    let root = w.root.to_string_lossy().into_owned();
    let (_, out, err) = vorda(w, &["scan", "--root", &root, "--json", "--offline-db"]);
    let result: Value = serde_json::from_str(&out).unwrap_or_else(|_| panic!("{out}\n{err}"));
    assert!(
        !result["errors"].to_string().contains("offline-db:npm"),
        "{result}"
    );
    let mut ids: Vec<String> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["advisory"].as_str().unwrap().to_owned())
        .collect();
    ids.sort();
    ids
}

const T0: &str = "2099-01-01T00:00:00Z";

/// A world with a full export holding GHSA-old-0001 (example < 1.2.4) loaded.
fn loaded() -> World {
    let w = world(&[("example", "1.2.3"), ("fresh", "1.0.0")]);
    full_export(&w, &[npm("GHSA-old-0001", "example", "1.2.4", T0)]);
    assert_eq!(update(&w, false).1["outcome"], "updated");
    assert_eq!(found(&w), ["GHSA-old-0001"]);
    // From here on the full export is gone: only the change list can bring news.
    fs::remove_file(w.mirror.join("npm/all.zip")).unwrap();
    w
}

#[test]
fn a_delta_adds_changes_and_withdraws_advisories_without_the_full_export() {
    let w = loaded();
    let t1 = "2099-01-01T00:15:00.25Z";
    changes(
        &w,
        &[
            npm("GHSA-new-0001", "fresh", "1.0.1", t1),
            // Fixed earlier than once thought: example 1.2.3 is no longer affected.
            npm("GHSA-old-0001", "example", "1.2.0", t1),
        ],
        &[
            (t1, "GHSA-new-0001"),
            (t1, "GHSA-old-0001"),
            (T0, "GHSA-old-0001"),
        ],
    );
    let (code, line) = update(&w, true);
    assert_eq!((code, &line["outcome"]), (0, &json!("applied")), "{line}");
    assert_eq!((&line["changed"], &line["removed"]), (&json!(2), &json!(0)));
    assert!(line["changes_applied_through"].is_string(), "{line}");
    assert_eq!(found(&w), ["GHSA-new-0001"]);

    let t2 = "2099-01-01T00:30:00Z";
    let mut withdrawn = npm("GHSA-new-0001", "fresh", "1.0.1", t2);
    withdrawn["withdrawn"] = json!(t2);
    changes(
        &w,
        &[withdrawn],
        &[(t2, "GHSA-new-0001"), (t1, "GHSA-old-0001")],
    );
    let (code, line) = update(&w, true);
    assert_eq!((code, &line["outcome"]), (0, &json!("applied")), "{line}");
    assert_eq!((&line["changed"], &line["removed"]), (&json!(0), &json!(1)));
    assert_eq!(found(&w), Vec::<String>::new());

    // The same change list again: nothing is downloaded.
    for id in ["GHSA-new-0001", "GHSA-old-0001"] {
        fs::remove_file(w.mirror.join(format!("npm/{id}.json"))).unwrap();
    }
    let (code, line) = update(&w, true);
    assert_eq!((code, &line["outcome"]), (0, &json!("unchanged")), "{line}");

    // Status still dates the index by its full export, in text as in JSON.
    let (_, out, _) = vorda(&w, &["db", "status"]);
    assert!(
        out.lines().any(|l| l.starts_with("npm: ready, fetched 20")),
        "{out}"
    );
}

#[test]
fn a_change_that_cannot_be_read_yet_is_tried_again_and_the_rest_applies() {
    let w = loaded();
    let t1 = "2099-01-01T00:15:00Z";
    let t2 = "2099-01-01T00:16:00Z";
    // GHSA-new-0002 is listed but not published yet, GHSA-new-0003's copy is older than
    // the list says, GHSA-bad-0004 is not JSON; GHSA-new-0001 is fine.
    changes(
        &w,
        &[
            npm("GHSA-new-0001", "fresh", "1.0.1", t1),
            npm("GHSA-new-0003", "example", "9.0.0", T0),
        ],
        &[
            (t2, "GHSA-new-0002"),
            (t2, "GHSA-new-0003"),
            (t2, "GHSA-bad-0004"),
            (t1, "GHSA-new-0001"),
        ],
    );
    fs::write(w.mirror.join("npm/GHSA-bad-0004.json"), "{not json").unwrap();
    let (code, line) = update(&w, true);
    assert_eq!(code, 2, "{line}");
    assert_eq!(line["outcome"], "applied-partial", "{line}");
    assert_eq!((&line["changed"], &line["pending"]), (&json!(1), &json!(3)));
    assert!(
        line["error"].as_str().unwrap().contains("1 unreadable"),
        "{line}"
    );
    assert_eq!(found(&w), ["GHSA-new-0001", "GHSA-old-0001"]);

    // Once all three are readable, the next delta applies them: the cursor was held.
    changes(
        &w,
        &[
            npm("GHSA-new-0002", "example", "2.0.0", t2),
            npm("GHSA-new-0003", "example", "9.0.0", t2),
            npm("GHSA-bad-0004", "example", "3.0.0", t2),
        ],
        &[
            (t2, "GHSA-new-0002"),
            (t2, "GHSA-new-0003"),
            (t2, "GHSA-bad-0004"),
            (t1, "GHSA-new-0001"),
        ],
    );
    let (code, line) = update(&w, true);
    assert_eq!((code, &line["outcome"]), (0, &json!("applied")), "{line}");
    assert_eq!(line["changed"], 3, "{line}");
    assert_eq!(
        found(&w),
        [
            "GHSA-bad-0004",
            "GHSA-new-0001",
            "GHSA-new-0002",
            "GHSA-new-0003",
            "GHSA-old-0001"
        ]
    );
}

#[test]
fn a_delta_never_guesses_when_it_needs_the_full_export() {
    // No index yet: nothing is built from the change list alone.
    let w = world(&[("example", "1.2.3")]);
    changes(
        &w,
        &[npm("GHSA-new-0001", "example", "2.0.0", T0)],
        &[(T0, "GHSA-new-0001")],
    );
    let (code, line) = update(&w, true);
    assert_eq!(
        (code, &line["outcome"]),
        (2, &json!("needs-full")),
        "{line}"
    );
    assert!(
        line["error"].as_str().unwrap().contains("vorda db update"),
        "{line}"
    );
    assert!(!w.db.join("npm.sqlite").exists());

    // A malformed change list applies nothing.
    let w = loaded();
    fs::write(w.mirror.join("npm/modified_id.csv"), "yesterday,GHSA-x\n").unwrap();
    let (code, line) = update(&w, true);
    assert_eq!(
        (code, &line["outcome"]),
        (2, &json!("kept-previous")),
        "{line}"
    );
    assert_eq!(found(&w), ["GHSA-old-0001"]);

    // More changes than one delta downloads.
    let list: Vec<(String, String)> = (0..5_001)
        .map(|i| {
            (
                "2099-01-01T01:00:00Z".to_owned(),
                format!("GHSA-many-{i:04}"),
            )
        })
        .collect();
    let listed: Vec<(&str, &str)> = list.iter().map(|(t, i)| (t.as_str(), i.as_str())).collect();
    changes(&w, &[], &listed);
    let (code, line) = update(&w, true);
    assert_eq!(
        (code, &line["outcome"]),
        (2, &json!("needs-full")),
        "{line}"
    );
    assert!(line["error"].as_str().unwrap().contains("5000"), "{line}");
    assert_eq!(found(&w), ["GHSA-old-0001"]);
}

/// FIRST's daily EPSS file as a mirror holds it.
fn epss_file(rows: &str) -> Vec<u8> {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(
        format!("#model_version:v2026.06.15,score_date:2026-11-27T12:00:25Z\ncve,epss,percentile\n{rows}")
            .as_bytes(),
    )
    .unwrap();
    gz.finish().unwrap()
}
