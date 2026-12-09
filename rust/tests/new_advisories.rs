// `vorda check --new-advisories`: after a full check saved its inventory, an advisory OSV
// publishes later reaches the mailbox from the change list alone, with no rescan, dated by
// that inventory. With no saved inventory, or one too old, the answer is unknown, not clean.
use serde_json::{json, Value};
use std::{fs, io::Write, process::Command};

const DEAD: &str = "http://127.0.0.1:9";
const T0: &str = "2099-01-01T00:00:00Z";
const T1: &str = "2099-01-01T00:15:00Z";

struct World {
    tmp: tempfile::TempDir,
    root: std::path::PathBuf,
    mirror: std::path::PathBuf,
}

/// A project locking example 1.2.3 and fresh 1.0.0, and a mirror whose full npm export
/// holds GHSA-old-0001 (example < 1.2.4), loaded into the offline database.
fn world() -> World {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    fs::create_dir_all(&root).unwrap();
    let lock = json!({"lockfileVersion":3,"packages":{
        "node_modules/example":{"version":"1.2.3"},
        "node_modules/fresh":{"version":"1.0.0"}}});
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
    let w = World { tmp, root, mirror };
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    zip.start_file(
        "GHSA-old-0001.json",
        zip::write::SimpleFileOptions::default(),
    )
    .unwrap();
    zip.write_all(
        npm("GHSA-old-0001", "example", "1.2.4", T0)
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    fs::write(
        w.mirror.join("npm/all.zip"),
        zip.finish().unwrap().into_inner(),
    )
    .unwrap();
    let mirror = w.mirror.to_string_lossy().into_owned();
    let (code, out, err) = vorda(
        &w,
        &["db", "update", "--ecosystem", "npm", "--from", &mirror],
        &[],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    w
}

fn npm(id: &str, name: &str, fixed: &str, modified: &str) -> Value {
    json!({"id":id,"modified":modified,"aliases":[],"affected":[{"package":{"ecosystem":"npm","name":name},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":fixed}]}]}]})
}

/// Publish records and a change list naming `listed` (time, id), newest first.
fn publish(w: &World, records: &[Value], listed: &[(&str, &str)]) {
    for r in records {
        let id = r["id"].as_str().unwrap();
        fs::write(w.mirror.join(format!("npm/{id}.json")), r.to_string()).unwrap();
    }
    let list: String = listed.iter().map(|(t, id)| format!("{t},{id}\n")).collect();
    fs::write(w.mirror.join("npm/modified_id.csv"), list).unwrap();
}

fn vorda(w: &World, args: &[&str], env: &[(&str, &str)]) -> (i32, String, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vorda"));
    command
        .arg("--state")
        .arg(w.tmp.path().join("state"))
        .args(args);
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
    command
        .env("NO_PROXY", "")
        .env("no_proxy", "")
        .env(
            "VORDA_ADVISORY_DB_DIR",
            w.tmp.path().join("cache/advisory-db"),
        )
        .env_remove("VORDA_ADVISORIES")
        .env_remove("VORDA_ADVISORY_DB_MAX_AGE_HOURS")
        .env_remove("VORDA_INVENTORY_MAX_AGE_HOURS")
        .env("VORDA_ADVISORY_DB_MIN_ENTRIES", "1");
    for (k, v) in env {
        command.env(k, v);
    }
    let output = command.output().unwrap();
    (
        output.status.code().unwrap(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn json_of(code: i32, out: &str, err: &str) -> (i32, Value) {
    let v = serde_json::from_str(out).unwrap_or_else(|_| panic!("{code}\n{out}\n{err}"));
    (code, v)
}

/// A full check of the project, which saves its inventory.
fn full_check(w: &World) -> (i32, Value) {
    let root = w.root.to_string_lossy().into_owned();
    let (code, out, err) = vorda(
        w,
        &["check", "--root", &root, "--offline-db", "--json"],
        &[],
    );
    json_of(code, &out, &err)
}

fn new_advisories(w: &World, env: &[(&str, &str)]) -> (i32, Value) {
    run_new_advisories(w, &[], env)
}

/// The run the watch schedules.
fn scheduled(w: &World) -> (i32, Value) {
    run_new_advisories(w, &["--scheduled"], &[])
}

fn run_new_advisories(w: &World, extra: &[&str], env: &[(&str, &str)]) -> (i32, Value) {
    let (root, mirror) = (
        w.root.to_string_lossy().into_owned(),
        w.mirror.to_string_lossy().into_owned(),
    );
    let mut args = vec![
        "check",
        "--new-advisories",
        "--root",
        &root,
        "--from",
        &mirror,
        "--json",
    ];
    args.extend(extra);
    let (code, out, err) = vorda(w, &args, env);
    json_of(code, &out, &err)
}

/// (kind, advisory or title) of every mailbox message, oldest first. Each call reads as a
/// new reader, since a reader's list shows only what it has not seen.
fn mail(w: &World) -> Vec<(String, String)> {
    static READS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let reader = format!(
        "test-{}",
        READS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    let args = ["mail", "list", "--reader", &reader, "--limit", "100"];
    let (code, out, err) = vorda(w, &args, &[]);
    let (_, v) = json_of(code, &out, &err);
    let items = v.as_array().unwrap_or_else(|| panic!("{v}"));
    items
        .iter()
        .map(|m| {
            let what = m["advisory"]
                .as_str()
                .or(m["title"].as_str())
                .unwrap_or("?");
            (
                m["kind"].as_str().unwrap_or("?").to_owned(),
                what.to_owned(),
            )
        })
        .collect()
}

fn advisories(result: &Value) -> Vec<&str> {
    let mut ids: Vec<&str> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["advisory"].as_str().unwrap())
        .collect();
    ids.sort();
    ids
}

#[test]
fn a_new_advisory_for_a_saved_package_is_mailed_without_a_rescan_and_once() {
    let w = world();
    let (code, saved) = full_check(&w);
    assert_eq!(
        (code, advisories(&saved)),
        (3, vec!["GHSA-old-0001"]),
        "{saved}"
    );
    // From here the project is gone: only the saved inventory can match.
    fs::remove_file(w.root.join("package-lock.json")).unwrap();
    publish(
        &w,
        &[
            npm("GHSA-new-0001", "fresh", "1.0.1", T1),
            npm("GHSA-new-0002", "not-installed", "9.0.0", T1),
        ],
        &[(T1, "GHSA-new-0001"), (T1, "GHSA-new-0002")],
    );
    let (code, result) = new_advisories(&w, &[]);
    assert_eq!(code, 3, "{result}");
    assert_eq!(result["status"], "vulnerable");
    assert_eq!(advisories(&result), ["GHSA-new-0001"], "{result}");
    assert_eq!(result["advisory_changes"], 2);
    assert_eq!(result["new_messages"], 1);
    // Only the package the change names was checked, dated by the saved inventory.
    assert_eq!(result["packages"].as_array().unwrap().len(), 1, "{result}");
    let finding = &result["findings"][0];
    assert_eq!(
        finding["inventory_observed_at"],
        saved["inventory_observed_at"]
    );
    assert_eq!(finding["scan_scope"], saved["scan_scope"]);
    assert!(
        result["inventory_age_hours"].as_f64().unwrap() < 1.0,
        "{result}"
    );
    assert_eq!(
        mail(&w).last().unwrap(),
        &("finding".to_owned(), "GHSA-new-0001".to_owned())
    );

    // The same changes again: nothing new is checked or mailed.
    let (code, again) = new_advisories(&w, &[]);
    assert_eq!(
        (code, &again["status"]),
        (0, &json!("no-new-findings")),
        "{again}"
    );
    assert_eq!(again["new_messages"], 0);

    // The next full check finds the same advisory and mails nothing new for it.
    fs::write(
        w.root.join("package-lock.json"),
        json!({"lockfileVersion":3,"packages":{
            "node_modules/example":{"version":"1.2.3"},
            "node_modules/fresh":{"version":"1.0.0"}}})
        .to_string(),
    )
    .unwrap();
    let (_, full) = full_check(&w);
    assert_eq!(
        advisories(&full),
        ["GHSA-new-0001", "GHSA-old-0001"],
        "{full}"
    );
    assert_eq!(full["new_messages"], 0, "{full}");
}

#[test]
fn a_withdrawn_advisory_closes_its_finding() {
    let w = world();
    let (_, saved) = full_check(&w);
    assert_eq!(advisories(&saved), ["GHSA-old-0001"]);
    let mut withdrawn = npm("GHSA-old-0001", "example", "1.2.4", T1);
    withdrawn["withdrawn"] = json!(T1);
    publish(&w, &[withdrawn], &[(T1, "GHSA-old-0001")]);
    let (code, result) = new_advisories(&w, &[]);
    assert_eq!(
        (code, &result["status"]),
        (0, &json!("no-new-findings")),
        "{result}"
    );
    assert_eq!(result["packages"].as_array().unwrap().len(), 1, "{result}");
    assert_eq!(
        mail(&w).last().unwrap(),
        &("closed".to_owned(), "GHSA-old-0001".to_owned())
    );
}

#[test]
fn only_packages_the_last_full_check_saw_are_matched() {
    let w = world();
    full_check(&w);
    // fresh is upgraded, and an unreadable lockfile leaves the next full check incomplete,
    // so the row for fresh 1.0.0 stays saved beside the new one.
    let lock = json!({"lockfileVersion":3,"packages":{
        "node_modules/example":{"version":"1.2.3"},
        "node_modules/fresh":{"version":"1.0.1"}}});
    fs::write(w.root.join("package-lock.json"), lock.to_string()).unwrap();
    fs::create_dir_all(w.root.join("broken")).unwrap();
    fs::write(w.root.join("broken/package-lock.json"), "{not json").unwrap();
    let (_, second) = full_check(&w);
    assert_eq!(second["coverage_evidence"]["status"], "partial", "{second}");
    // Affects fresh 1.0.0 only.
    publish(
        &w,
        &[npm("GHSA-new-0001", "fresh", "1.0.1", T1)],
        &[(T1, "GHSA-new-0001")],
    );
    let (code, result) = new_advisories(&w, &[]);
    assert_eq!(advisories(&result), Vec::<&str>::new(), "{result}");
    assert_eq!(code, 0, "{result}");
    let checked: Vec<&Value> = result["packages"].as_array().unwrap().iter().collect();
    assert_eq!(checked.len(), 1, "{result}");
    assert_eq!(checked[0]["version"], "1.0.1");
}

#[test]
fn a_change_list_that_cannot_be_read_is_unknown() {
    let w = world();
    full_check(&w);
    fs::write(w.mirror.join("npm/modified_id.csv"), "not a change list\n").unwrap();
    let (code, result) = new_advisories(&w, &[]);
    assert_eq!(
        (code, &result["status"]),
        (2, &json!("unknown")),
        "{result}"
    );
    assert!(
        result["errors"].to_string().contains("advisory-update:npm"),
        "{result}"
    );
}

#[test]
fn no_saved_inventory_is_unknown_and_mailed_until_a_full_check() {
    let w = world();
    publish(
        &w,
        &[npm("GHSA-new-0001", "fresh", "1.0.1", T1)],
        &[(T1, "GHSA-new-0001")],
    );
    let (code, result) = new_advisories(&w, &[]);
    assert_eq!(
        (code, &result["status"]),
        (2, &json!("unknown")),
        "{result}"
    );
    assert!(result["inventory_observed_at"].is_null(), "{result}");
    assert!(
        result["errors"].to_string().contains("no full check"),
        "{result}"
    );
    assert_eq!(
        mail(&w),
        [("health".to_owned(), "New advisories not checked".to_owned())]
    );

    // A full check saves the inventory and closes the health message.
    full_check(&w);
    let kinds: Vec<(String, String)> = mail(&w);
    assert!(
        kinds.contains(&("closed".to_owned(), "New advisories not checked".to_owned())),
        "{kinds:?}"
    );
}

#[test]
fn an_inventory_older_than_the_limit_is_unknown_but_its_hits_still_alert() {
    let w = world();
    full_check(&w);
    let old = [("VORDA_INVENTORY_MAX_AGE_HOURS", "0")];
    publish(
        &w,
        &[npm("GHSA-new-0001", "fresh", "1.0.1", T1)],
        &[(T1, "GHSA-new-0001")],
    );
    let (code, result) = new_advisories(&w, &old);
    assert_eq!(
        (code, advisories(&result)),
        (3, vec!["GHSA-new-0001"]),
        "{result}"
    );
    assert!(
        result["errors"].to_string().contains("older than"),
        "{result}"
    );

    // No change since: still unknown, never clean.
    let (code, result) = new_advisories(&w, &old);
    assert_eq!(
        (code, &result["status"]),
        (2, &json!("unknown")),
        "{result}"
    );
}

#[test]
fn options_that_change_what_a_full_check_saves_are_refused() {
    let w = world();
    let root = w.root.to_string_lossy().into_owned();
    for extra in [["--online", ""], ["--exclude", "x"]] {
        let mut args = vec!["check", "--new-advisories", "--root", &root];
        args.extend(extra.iter().filter(|a| !a.is_empty()));
        let (code, _, err) = vorda(&w, &args, &[]);
        assert_ne!(code, 0, "{err}");
        assert!(err.contains("cannot be combined"), "{err}");
    }
    let (code, _, err) = vorda(&w, &["check", "--from", "x"], &[]);
    assert!(code != 0 && err.contains("--new-advisories"), "{err}");
    // Online mode by setting, not flag: findings an online check made stay its own.
    let args = ["check", "--new-advisories", "--root", &root];
    let (code, _, err) = vorda(&w, &args, &[("VORDA_ADVISORIES", "online")]);
    assert!(code != 0 && err.contains("online mode"), "{err}");
}

#[test]
fn a_scheduled_run_is_quiet_before_the_first_full_check_and_skips_while_busy() {
    let w = world();
    publish(
        &w,
        &[npm("GHSA-new-0001", "fresh", "1.0.1", T1)],
        &[(T1, "GHSA-new-0001")],
    );
    // Right after install: unknown, but nothing in the mailbox to page anyone.
    let (code, result) = scheduled(&w);
    assert_eq!(
        (code, &result["status"]),
        (2, &json!("unknown")),
        "{result}"
    );
    assert_eq!(mail(&w), []);

    full_check(&w);
    let hold = |path: std::path::PathBuf| {
        let file = fs::File::create(path).unwrap();
        fs2::FileExt::lock_exclusive(&file).unwrap();
        file
    };
    for lock in [
        w.tmp.path().join("cache/advisory-db/.update.lock"),
        w.tmp.path().join("state/scan.lock"),
    ] {
        let held = hold(lock);
        let (code, result) = scheduled(&w);
        assert_eq!(
            (code, &result["status"]),
            (0, &json!("skipped")),
            "{result}"
        );
        drop(held);
    }
    // The skipped runs left the change to the next one.
    let (code, result) = scheduled(&w);
    assert_eq!(
        (code, advisories(&result)),
        (3, vec!["GHSA-new-0001"]),
        "{result}"
    );
}

#[test]
fn a_lockfile_the_last_full_check_could_not_read_again_is_unknown() {
    let w = world();
    // A change for a package nobody has, so only the inventory decides the result.
    publish(
        &w,
        &[npm("GHSA-new-0002", "unused", "1.0.1", T1)],
        &[(T1, "GHSA-new-0002")],
    );
    // A lockfile that never parses keeps every full check of the scope incomplete, so rows of
    // earlier checks stay saved.
    fs::create_dir_all(w.root.join("broken")).unwrap();
    fs::write(w.root.join("broken/package-lock.json"), "{not json").unwrap();
    let other = w.root.join("other");
    fs::create_dir_all(&other).unwrap();
    let lock = json!({"lockfileVersion":3,"packages":{"node_modules/left":{"version":"1.0.0"}}});
    fs::write(other.join("package-lock.json"), lock.to_string()).unwrap();
    full_check(&w);
    fs::write(other.join("package-lock.json"), "{not json").unwrap();
    full_check(&w);
    let (code, result) = new_advisories(&w, &[]);
    assert_eq!(
        (code, &result["status"]),
        (2, &json!("unknown")),
        "{result}"
    );
    let paths: Vec<&str> = result["errors"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|e| e["paths"].as_array().into_iter().flatten())
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(paths.len(), 1, "{result}");
    assert!(paths[0].ends_with("other/package-lock.json"), "{result}");

    // A lockfile deleted since is gone, not unread: a full check that is never complete keeps
    // its rows, and they must not keep the result unknown.
    fs::remove_dir_all(&other).unwrap();
    let (_, full) = full_check(&w);
    assert_eq!(full["coverage_evidence"]["status"], "partial", "{full}");
    let (code, result) = new_advisories(&w, &[]);
    assert_eq!(
        (code, &result["status"]),
        (0, &json!("no-new-findings")),
        "{result}"
    );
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
