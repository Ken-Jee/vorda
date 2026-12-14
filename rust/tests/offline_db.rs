// The offline advisory database: `vorda db update` builds a local index from OSV export
// zips, and `scan --offline-db` answers from it with every network route dead. Whenever the
// local answer could be wrong the scan says unknown, with the reason.
use serde_json::{json, Value};
use std::{fs, io::Write, process::Command};

const DEAD: &str = "http://127.0.0.1:9";
const KEV: &str = r#"{"vulnerabilities":[{"cveID":"CVE-2099-0001"}]}"#;

fn zip_of(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut out = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for (name, bytes) in entries {
        out.start_file(*name, options).unwrap();
        out.write_all(bytes).unwrap();
    }
    out.finish().unwrap().into_inner()
}

fn record(value: Value) -> Vec<u8> {
    value.to_string().into_bytes()
}

/// An npm advisory for `name` with one range of `events`.
fn npm(id: &str, name: &str, events: Value) -> Value {
    json!({"id":id,"modified":"2099-01-01T00:00:00Z","aliases":[],"affected":[{"package":{"ecosystem":"npm","name":name},"ranges":[{"type":"SEMVER","events":events}]}]})
}

fn good_npm() -> Vec<(&'static str, Vec<u8>)> {
    let mut first = npm(
        "GHSA-test-0001",
        "example",
        json!([{"introduced":"0"},{"fixed":"1.2.4"}]),
    );
    first["aliases"] = json!(["CVE-2099-0001"]);
    first["severity"] =
        json!([{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]);
    let mut withdrawn = npm("GHSA-test-0003", "example", json!([{"introduced":"0"}]));
    withdrawn["withdrawn"] = json!("2099-01-02T00:00:00Z");
    vec![
        ("GHSA-test-0001.json", record(first)),
        (
            "GHSA-test-0002.json",
            record(npm(
                "GHSA-test-0002",
                "other",
                json!([{"introduced":"0"},{"fixed":"2.0.0"}]),
            )),
        ),
        ("GHSA-test-0003.json", record(withdrawn)),
    ]
}

struct World {
    _tmp: tempfile::TempDir,
    root: std::path::PathBuf,
    state: std::path::PathBuf,
    db: std::path::PathBuf,
    mirror: std::path::PathBuf,
}

fn world(lock: &str) -> World {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("package-lock.json"), lock).unwrap();
    let mirror = tmp.path().join("mirror");
    fs::create_dir_all(mirror.join("npm")).unwrap();
    fs::write(mirror.join("kev.json"), KEV).unwrap();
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

fn uv_lock(pins: &[&str]) -> String {
    use std::fmt::Write;
    let mut text = "version = 1\n".to_string();
    for pin in pins {
        let (name, version) = pin.split_once("==").unwrap();
        writeln!(
            text,
            "[[package]]\nname = {name:?}\nversion = {version:?}\nsource = {{ registry = \"https://pypi.org/simple\" }}"
        )
        .unwrap();
    }
    text
}

fn lock(packages: &[(&str, &str)]) -> String {
    let packages: serde_json::Map<String, Value> = packages
        .iter()
        .map(|(n, v)| (format!("node_modules/{n}"), json!({"version":v})))
        .collect();
    json!({"lockfileVersion":3,"packages":packages}).to_string()
}

fn publish(w: &World, ecosystem: &str, zip: &[u8]) {
    fs::create_dir_all(w.mirror.join(ecosystem)).unwrap();
    fs::write(w.mirror.join(ecosystem).join("all.zip"), zip).unwrap();
}

fn vorda(w: &World, args: &[&str], env: &[(&str, &str)]) -> (i32, String, String) {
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
    command
        .env("NO_PROXY", "")
        .env("no_proxy", "")
        .env("VORDA_ADVISORY_DB_DIR", &w.db)
        .env_remove("VORDA_ADVISORIES")
        .env_remove("VORDA_ADVISORY_DB_MAX_AGE_HOURS")
        // Test exports hold a handful of entries, far below a real export's floor.
        .env("VORDA_ADVISORY_DB_MIN_ENTRIES", "1");
    // An empty value removes the variable, so a test can see the built-in default.
    for (k, v) in env {
        if v.is_empty() {
            command.env_remove(k);
        } else {
            command.env(k, v);
        }
    }
    let output = command.output().unwrap();
    (
        output.status.code().unwrap(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn update(w: &World) -> (i32, String, String) {
    let mirror = w.mirror.to_string_lossy().into_owned();
    vorda(
        w,
        &["db", "update", "--ecosystem", "npm", "--from", &mirror],
        &[],
    )
}

fn scan_json(w: &World, extra: &[&str], env: &[(&str, &str)]) -> (i32, Value) {
    let root = w.root.to_string_lossy().into_owned();
    let mut args = vec!["scan", "--root", &root, "--json"];
    args.extend_from_slice(extra);
    let (code, out, err) = vorda(w, &args, env);
    let value = serde_json::from_str(&out).unwrap_or_else(|_| panic!("{out}\n{err}"));
    (code, value)
}

fn errors(result: &Value) -> String {
    result["errors"].to_string()
}

#[test]
fn a_lockfile_without_its_ecosystem_index_is_unknown_and_an_inventory_file_only_lists_unchecked_packages(
) {
    // Every lockfile Vorda reads is matched offline; one whose index was not downloaded
    // (here NuGet, as only npm was) is an error, in a named project or a machine scan alike.
    let w = world(&lock(&[("example", "1.2.3")]));
    publish(&w, "npm", &zip_of(&good_npm()));
    assert_eq!(update(&w).0, 0);
    fs::write(
        w.root.join("packages.lock.json"),
        r#"{"version":1,"dependencies":{"net8.0":{"Acme.Rack":{"type":"Direct","resolved":"2.0.0"}}}}"#,
    )
    .unwrap();
    // A finding anywhere still wins.
    let (code, result) = scan_json(&w, &["--offline-db"], &[]);
    assert_eq!(
        (code, &result["status"]),
        (3, &json!("vulnerable")),
        "{result}"
    );

    fs::remove_file(w.root.join("package-lock.json")).unwrap();
    let root = w.root.to_string_lossy().into_owned();
    let (code, out, _) = vorda(&w, &["scan", "--offline-db", &root], &[]);
    assert_eq!(code, 2, "{out}");
    assert!(out.starts_with("Vorda scan: unknown"), "{out}");
    assert!(
        out.lines()
            .any(|l| l.contains("offline-db:NuGet") && l.contains("vorda db update")),
        "{out}"
    );

    let home = w.root.parent().unwrap().to_string_lossy().into_owned();
    let (code, out, err) = vorda(
        &w,
        &["scan", "--offline-db", "--json"],
        &[("HOME", &home), ("USERPROFILE", &home)],
    );
    let result: Value = serde_json::from_str(&out).unwrap_or_else(|_| panic!("{out}\n{err}"));
    assert_eq!((code, &result["machine"]), (2, &json!(true)), "{result}");
    assert!(!errors(&result).contains("named project"), "{result}");
    assert!(errors(&result).contains("Acme.Rack 2.0.0"), "{result}");

    // An inventory file names no project, even when its paths sit under the working folder:
    // a package no offline index covers is only listed.
    let file = w.state.with_extension("inventory.json");
    let lockfile = std::env::current_dir().unwrap().join("installed-status");
    fs::write(
        &file,
        json!({"status":"complete","observed":vorda::store::now(),"packages":[
            {"name":"acme-rack","version":"2.0.0","ecosystem":"Bitnami","path":lockfile,"scope":"installed","origin":"project"}
        ]})
        .to_string(),
    )
    .unwrap();
    let file = file.to_string_lossy().into_owned();
    let (code, out, err) = vorda(
        &w,
        &["scan", "--offline-db", "--inventory-file", &file, "--json"],
        &[],
    );
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("offline-db:Bitnami"), "{out}");
}

#[test]
fn epss_scores_load_whole_or_keep_the_previous_ones_and_are_named_when_missing_or_old() {
    let w = world(&lock(&[("example", "1.2.3")]));
    publish(&w, "npm", &zip_of(&good_npm()));
    assert_eq!(update(&w).0, 0);
    let epss = |w: &World| {
        let (code, result) = scan_json(w, &["--offline-db"], &[]);
        assert_eq!(code, 3, "{result}");
        (result["findings"][0]["epss"].clone(), errors(&result))
    };
    assert_eq!(epss(&w), (json!(0.97), "[]".to_owned()));

    // One bad row: the file is refused and the scores already loaded stay in use.
    let file = w.mirror.join("epss_scores-current.csv.gz");
    fs::write(
        &file,
        epss_file("CVE-2099-0001,0.2,0.5\nCVE-2099-0002,high,0.5\n"),
    )
    .unwrap();
    let (code, out, _) = update(&w);
    assert_eq!(code, 2, "{out}");
    assert!(
        out.contains("EPSS: kept-previous: the EPSS file has an unreadable row 4"),
        "{out}"
    );
    assert_eq!(epss(&w), (json!(0.97), "[]".to_owned()));

    // A mirror file past the age limit loads, but scans name it instead of using it.
    fs::write(&file, epss_file("CVE-2099-0001,0.2,0.5\n")).unwrap();
    age(&file, 100);
    let (code, out, _) = update(&w);
    assert_eq!(code, 2, "{out}");
    assert!(
        out.contains("EPSS: updated-stale: the EPSS file is 100 hours old, over the limit of 72 hours; it is loaded, but findings get no EPSS score until a fresher copy loads"),
        "{out}"
    );
    let (score, why) = epss(&w);
    assert_eq!(score, Value::Null);
    assert!(
        why.contains("the local EPSS scores are 100 hours old"),
        "{why}"
    );

    // A database from before EPSS was kept offline: the finding still wins, the gap is named.
    fs::remove_file(w.db.join("epss.sqlite")).unwrap();
    let missing = "the EPSS scores are not in the local advisory database; run `vorda db update`";
    let (score, why) = epss(&w);
    assert_eq!(score, Value::Null);
    assert!(why.contains(missing), "{why}");
    let (code, status, _) = vorda(&w, &["db", "status"], &[]);
    assert_eq!(code, 2);
    assert!(
        status.contains(&format!("EPSS: unknown: {missing}")),
        "{status}"
    );
}

#[test]
fn a_missing_kev_list_asks_for_db_update() {
    let w = world(&lock(&[("example", "1.2.3")]));
    let missing = "the KEV list is not in the local advisory database; run `vorda db update`";
    publish(&w, "npm", &zip_of(&good_npm()));
    assert_eq!(update(&w).0, 0);
    fs::remove_file(w.db.join("kev.json")).unwrap();
    let (code, result) = scan_json(&w, &["--offline-db"], &[]);
    // The npm finding still wins; the missing KEV list is named beside it.
    assert_eq!(code, 3, "{result}");
    assert!(errors(&result).contains(missing), "{result}");
}

#[cfg(unix)]
#[test]
fn linked_database_parent_is_ready_but_linked_kev_file_is_refused() {
    let mut w = world(&lock(&[("example", "1.2.3")]));
    publish(&w, "npm", &zip_of(&good_npm()));
    assert_eq!(update(&w).0, 0);
    let real = w.db.clone();
    let linked = w._tmp.path().join("linked-cache");
    std::os::unix::fs::symlink(&real, &linked).unwrap();
    w.db = linked;
    let (code, result) = scan_json(&w, &[], &[]);
    assert_eq!(code, 3, "{result}");
    assert!(result["errors"].as_array().unwrap().is_empty(), "{result}");
    let (_, status, _) = vorda(&w, &["db", "status"], &[]);
    assert!(status.contains("KEV: ready"), "{status}");
    let kev = real.join("kev.json");
    fs::rename(&kev, real.join("real-kev.json")).unwrap();
    std::os::unix::fs::symlink(real.join("real-kev.json"), kev).unwrap();
    let (code, result) = scan_json(&w, &[], &[]);
    assert_eq!(code, 3, "{result}");
    assert!(!errors(&result).is_empty(), "{result}");
    assert!(!errors(&result).contains("not in the local advisory database"));
    assert!(!errors(&result).contains("run `vorda db update`"));
}

#[test]
fn mcp_check_uses_local_database_and_accepts_explicit_advisory_modes() {
    use std::process::Stdio;
    let w = world(&lock(&[("example", "1.2.3")]));
    publish(&w, "npm", &zip_of(&good_npm()));
    assert_eq!(update(&w).0, 0);
    // Setup saves the offline choice even when its network refresh fails.
    let (code, _, error) = vorda(&w, &["setup", "--offline-db", "--no-watch"], &[]);
    assert_eq!(code, 2, "{error}");
    let config: Value =
        serde_json::from_slice(&fs::read(w.state.join("config.json")).unwrap()).unwrap();
    assert_eq!(config, json!({"advisories":"offline-db"}));
    let call = |args: Value, configured: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_vorda"))
            .arg("--state")
            .arg(&w.state)
            .arg("mcp")
            .current_dir(&w.root)
            .env("VORDA_ADVISORY_DB_DIR", &w.db)
            .env("VORDA_ADVISORIES", configured)
            .env("HTTPS_PROXY", DEAD)
            .env("HTTP_PROXY", DEAD)
            .env("VORDA_OSV_BATCH_URL", DEAD)
            .env("VORDA_KEV_URL", DEAD)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(child.stdin.take().unwrap(), "{}", json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"check","arguments":args}})).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    for args in [json!({}), json!({"offline_db":true})] {
        let response = call(args, "");
        let result: Value = serde_json::from_str(
            response["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or_else(|| panic!("MCP check after setup failed: {response}")),
        )
        .unwrap();
        assert_eq!(result["advisory_source"], "offline-db");
        assert_eq!(result["status"], "vulnerable", "{result}");
        assert!(result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["advisory"] == "CVE-2099-0001"));
    }
    for args in [json!({"online":true}), json!({})] {
        let response = call(args, "online");
        let result: Value =
            serde_json::from_str(response["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(result["status"], "unknown");
        assert_ne!(result["advisory_source"], "offline-db");
    }
    for args in [
        json!({"online":true,"offline_db":true}),
        json!({"offline":true,"offline_db":true}),
        json!({"online":true,"offline":true}),
        json!({"online":"yes"}),
    ] {
        let message = call(args, "")["error"]["message"].to_string();
        assert!(
            message.contains("online") || message.contains("offline"),
            "{message}"
        );
        assert!(
            !message.contains("--") && !message.contains("configuration"),
            "{message}"
        );
    }
    fs::rename(&w.db, w._tmp.path().join("saved-db")).unwrap();
    let response = call(json!({}), "");
    let result: Value =
        serde_json::from_str(response["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(result["status"], "unknown");
    assert_eq!(result["advisory_source"], "offline-db");
    assert!(
        errors(&result).contains("the KEV list is not in the local advisory database"),
        "{result}"
    );
    let store = vorda::store::Store::open(&w.state).unwrap();
    assert!(store
        .active()
        .unwrap()
        .iter()
        .any(|f| f.get("kind") == Some(&json!("health"))));
}

#[test]
fn offline_db_scan_finds_advisories_with_every_network_route_dead() {
    let w = world(&lock(&[("example", "1.2.3"), ("other", "2.0.0")]));
    publish(&w, "npm", &zip_of(&good_npm()));
    let (code, out, err) = update(&w);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(out.contains("npm: updated"), "{out}");
    assert!(out.contains("KEV: updated"), "{out}");
    assert!(out.contains("EPSS: updated"), "{out}");
    assert!(
        out.contains("epss_scores-current.csv.gz, 3 scores\n"),
        "{out}"
    );

    let (code, result) = scan_json(&w, &["--offline-db"], &[]);
    assert_eq!(code, 3, "{result}");
    assert_eq!(result["status"], "vulnerable", "{}", errors(&result));
    assert_eq!(result["errors"], json!([]));
    let findings = result["findings"].as_array().unwrap();
    // `other` 2.0.0 is the fixed version and GHSA-test-0003 is withdrawn: one finding.
    assert_eq!(findings.len(), 1, "{findings:?}");
    let f = &findings[0];
    assert_eq!(f["advisory"], "CVE-2099-0001");
    assert_eq!(f["package"]["name"], "example");
    assert_eq!(f["fixed"], json!(["1.2.4"]));
    assert_eq!(f["kev"], true);
    // Ranked by the EPSS score in the local copy, as online.
    assert_eq!(f["epss"], 0.97);
    assert_eq!(f["severity"][0]["type"], "CVSS_V3");
    assert_eq!(result["advisory_source"], "offline-db");
    for source in result["sources"].as_array().unwrap() {
        assert!(
            source["source_url"]
                .as_str()
                .unwrap()
                .starts_with("offline-db:"),
            "{source}"
        );
    }

    let root = w.root.to_string_lossy().into_owned();
    let (code, out, _) = vorda(&w, &["scan", "--root", &root, "--offline-db"], &[]);
    assert_eq!(code, 3);
    assert!(
        out.contains("Advisories: local offline database (no network).\n"),
        "{out}"
    );
    let (code, out, _) = vorda(&w, &["db", "status"], &[]);
    assert_eq!(
        code, 2,
        "PyPI, crates.io, Go, RubyGems and Packagist have no index yet: {out}"
    );
    assert!(out.contains("npm: ready"), "{out}");
    assert!(
        out.contains("PyPI: unknown: no local advisory database for PyPI"),
        "{out}"
    );
}

#[test]
fn offline_db_reports_unknown_with_a_reason_whenever_it_could_be_wrong() {
    let w = world(&lock(&[("example", "1.2.3"), ("odd", "1.0.0")]));
    fs::write(w.root.join("requirements.txt"), "requests==2.0.0\n").unwrap();

    let mut entries = good_npm();
    entries.push((
        "GHSA-test-0004.json",
        record(npm(
            "GHSA-test-0004",
            "odd",
            json!([{"introduced":"0"},{"fixed":"next"}]),
        )),
    ));
    publish(&w, "npm", &zip_of(&entries));
    assert_eq!(update(&w).0, 0);
    let (code, result) = scan_json(&w, &["--offline-db"], &[]);
    // `example` has a finding, so the scan is vulnerable; `odd` is still named as unchecked.
    assert_eq!(
        (code, &result["status"]),
        (3, &json!("vulnerable")),
        "{result}"
    );
    let text = errors(&result);
    // A range the comparator cannot order makes that package unknown, not clean.
    assert!(
        text.contains("GHSA-test-0004: event version \\\"next\\\" cannot be ordered: 1 package not checked (odd 1.0.0)"),
        "{text}"
    );
    // An ecosystem missing from the index.
    assert!(
        text.contains("no local advisory database for PyPI"),
        "{text}"
    );
    // The finding that could be checked is still reported.
    assert_eq!(result["findings"][0]["advisory"], "CVE-2099-0001");

    // An index older than the limit is not used.
    let (code, result) = scan_json(
        &w,
        &["--offline-db"],
        &[("VORDA_ADVISORY_DB_MAX_AGE_HOURS", "0")],
    );
    assert_eq!(code, 2);
    assert!(
        errors(&result).contains("old, over the limit of 0 hours"),
        "{}",
        errors(&result)
    );
    assert_eq!(result["findings"], json!([]));

    // An index built before package names were stored in their current form.
    rusqlite::Connection::open(w.db.join("npm.sqlite"))
        .unwrap()
        .execute("DELETE FROM meta WHERE key = 'names'", [])
        .unwrap();
    let (code, result) = scan_json(&w, &["--offline-db"], &[]);
    assert_eq!(code, 2);
    assert!(
        errors(&result).contains("stores package names in an older form"),
        "{}",
        errors(&result)
    );
    assert_eq!(result["findings"], json!([]));
}

#[test]
fn a_hostile_or_broken_export_never_counts_as_clean_and_a_good_one_recovers() {
    let w = world(&lock(&[("example", "1.2.3")]));
    publish(&w, "npm", &zip_of(&good_npm()));
    assert_eq!(update(&w).0, 0);

    // A truncated download is not a zip: the update fails and scans say unknown.
    let good = zip_of(&good_npm());
    publish(&w, "npm", &good[..good.len() / 2]);
    let (code, out, _) = update(&w);
    assert_eq!(code, 2, "{out}");
    assert!(
        out.contains("npm: unreadable: export is not a zip archive"),
        "{out}"
    );
    let (code, result) = scan_json(&w, &["--offline-db"], &[]);
    assert_eq!(code, 2);
    assert!(
        errors(&result).contains("the latest npm export could not be read"),
        "{}",
        errors(&result)
    );

    // An expansion bomb, a deeply nested record and an entry named to escape the folder.
    let mut entries = good_npm();
    entries.push(("bomb.json", vec![b' '; 9 << 20]));
    entries.push((
        "deep.json",
        format!("{}{}", "[".repeat(100), "]".repeat(100)).into_bytes(),
    ));
    entries.push((
        "../../escaped.json",
        record(npm(
            "GHSA-test-0005",
            "example",
            json!([{"introduced":"0"}]),
        )),
    ));
    publish(&w, "npm", &zip_of(&entries));
    let (code, out, _) = update(&w);
    // The update says the export was partly unreadable and exits non-zero.
    assert_eq!(code, 2, "{out}");
    assert!(
        out.contains(
            "npm: updated-with-unreadable-records: 2 records in the npm export could not be read"
        ),
        "{out}"
    );
    let (code, result) = scan_json(&w, &["--offline-db"], &[]);
    assert_eq!(code, 2);
    assert!(
        errors(&result).contains(
            "2 records in the npm export could not be read (entry 3 expands to 9437184 bytes"
        ),
        "{}",
        errors(&result)
    );
    for dir in [w.db.clone(), w.db.join(".."), w.db.join("../..")] {
        assert!(!dir.join("escaped.json").exists());
    }

    // A good export replaces it and the scan is complete again.
    publish(&w, "npm", &zip_of(&good_npm()));
    assert_eq!(update(&w).0, 0);
    let (code, result) = scan_json(&w, &["--offline-db"], &[]);
    assert_eq!(code, 3, "{}", errors(&result));
    assert_eq!(result["status"], "vulnerable");
}

#[test]
fn the_advisory_source_follows_the_environment_then_config_and_flags_win() {
    let w = world(&lock(&[("example", "1.2.3")]));
    publish(&w, "npm", &zip_of(&good_npm()));
    assert_eq!(update(&w).0, 0);

    let (code, result) = scan_json(&w, &[], &[]);
    assert_eq!(
        (code, &result["advisory_source"]),
        (3, &json!("offline-db"))
    );

    let (code, result) = scan_json(&w, &[], &[("VORDA_ADVISORIES", "offline-db")]);
    assert_eq!(
        (code, &result["advisory_source"]),
        (3, &json!("offline-db"))
    );

    fs::create_dir_all(&w.state).unwrap();
    fs::write(
        w.state.join("config.json"),
        r#"{"advisories":"offline-db"}"#,
    )
    .unwrap();
    let (code, result) = scan_json(&w, &[], &[]);
    assert_eq!(
        (code, &result["advisory_source"]),
        (3, &json!("offline-db"))
    );

    // --online wins over the config; with the network dead it cannot be clean.
    let (code, result) = scan_json(&w, &["--online"], &[]);
    assert_eq!(code, 2);
    assert_eq!(result["advisory_source"], Value::Null);
    assert_eq!(result["status"], "unknown");

    let root = w.root.to_string_lossy().into_owned();
    let (code, _, err) = vorda(
        &w,
        &["scan", "--root", &root],
        &[("VORDA_ADVISORIES", "sometimes")],
    );
    assert_ne!(code, 0);
    assert!(
        err.contains("VORDA_ADVISORIES must be online or offline-db"),
        "{err}"
    );

    // A value that is not text is refused, not read as the default.
    fs::write(w.state.join("config.json"), r#"{"advisories":5}"#).unwrap();
    let (code, _, err) = vorda(&w, &["scan", "--root", &root], &[]);
    assert_eq!(code, 2, "{err}");
    assert!(
        err.contains("in config.json must be online or offline-db, not 5"),
        "{err}"
    );

    // The two flags contradict each other in either order.
    for flags in [["--offline-db", "--online"], ["--online", "--offline-db"]] {
        let mut args = vec!["scan", "--root", &root];
        args.extend(flags);
        let (code, _, err) = vorda(&w, &args, &[]);
        assert_eq!(code, 64, "{flags:?}: {err}");
        assert!(
            err.contains("--offline-db and --online cannot be combined"),
            "{err}"
        );
    }
}

#[test]
fn agentbom_follows_the_offline_db_setting() {
    let w = world(&lock(&[]));
    fs::write(
        w.root.join(".mcp.json"),
        json!({"mcpServers":{"example":{"command":"npx","args":["-y","example@1.2.3"]}}})
            .to_string(),
    )
    .unwrap();
    let mut entries = good_npm();
    let git = json!({"id":"GHSA-test-git","modified":"2099-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"example"},"ranges":[{"type":"GIT","events":[{"introduced":"0"},{"fixed":"abc"}]}]}]});
    entries.push(("GHSA-test-git.json", record(git)));
    publish(&w, "npm", &zip_of(&entries));
    assert_eq!(update(&w).0, 0);
    let home = w.root.parent().unwrap().join("home");
    fs::create_dir_all(&home).unwrap();
    let (root, home) = (
        w.root.to_string_lossy().into_owned(),
        home.to_string_lossy().into_owned(),
    );
    let args = [
        "agentbom",
        "--root",
        &root,
        "--home",
        &home,
        "--host",
        "fixture",
        "--no-save",
        "--no-models",
    ];
    // Every network route is dead: only the local database can find the advisory.
    let (code, out, err) = vorda(&w, &args, &[("VORDA_ADVISORIES", "offline-db")]);
    let result: Value = serde_json::from_str(&out).unwrap_or_else(|_| panic!("{out}\n{err}"));
    assert_eq!(code, 1, "{result}");
    assert_eq!(result["status"], "vulnerable", "{result}");
    assert!(
        result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["advisory"] == "CVE-2099-0001"),
        "{result}"
    );
    // A record no version can match is named, as `scan` names it.
    assert!(
        result["warnings"]
            .to_string()
            .contains("GHSA-test-git gives only git commit ranges"),
        "{result}"
    );

    let mut offline = args.to_vec();
    offline.push("--offline");
    let (code, _, err) = vorda(&w, &offline, &[("VORDA_ADVISORIES", "offline-db")]);
    assert_eq!(code, 64, "{err}");
    assert!(err.contains("cannot be combined"), "{err}");
}

#[test]
fn offline_db_matches_pypi_crates_go_rubygems_and_packagist_by_their_own_version_rules() {
    let w = world(&lock(&[]));
    fs::remove_file(w.root.join("package-lock.json")).unwrap();
    fs::write(w.root.join("requirements.txt"), "Flask_Cors==3.0.0rc1\n").unwrap();
    fs::write(
        w.root.join("Cargo.lock"),
        "version = 3\n\n[[package]]\nname = \"smallvec\"\nversion = \"1.6.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"fe0f37c9e8f3c5a4a66ad655a93c74daac4ad00c441533bf5c6e7990bb42604e\"\n\n[[package]]\nname = \"block-buffer\"\nversion = \"0.11.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"deno\"\nversion = \"1.32.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )
    .unwrap();
    fs::write(
        w.root.join("go.sum"),
        "golang.org/x/net v0.16.0 h1:7eBu7KsSvFDtSXUIDbh3aqlK4DPsZ1rByC8PFfBThos=\n",
    )
    .unwrap();
    // A platform build (`-x86_64-linux`) is read at its version; 7.0.4.1 is the fix itself.
    fs::write(
        w.root.join("Gemfile.lock"),
        "GEM\n  specs:\n    actionpack (7.0.4)\n    activerecord (7.0.4.1)\n    nokogiri (1.15.4.rc1-x86_64-linux)\n",
    )
    .unwrap();
    let rails = |id: &str, name: &str| json!({"id":id,"affected":[{"package":{"ecosystem":"RubyGems","name":name},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"7.0.0"},{"fixed":"7.0.4.1"}]}]}]});
    let nokogiri = json!({"id":"GHSA-test-noko","affected":[{"package":{"ecosystem":"RubyGems","name":"nokogiri"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.15.4"}]}]}]});
    publish(
        &w,
        "RubyGems",
        &zip_of(&[
            (
                "GHSA-test-ap.json",
                record(rails("GHSA-test-ap", "actionpack")),
            ),
            (
                "GHSA-test-ar.json",
                record(rails("GHSA-test-ar", "activerecord")),
            ),
            ("GHSA-test-noko.json", record(nokogiri)),
        ]),
    );
    // Composer's `v` prefix is dropped; 9.52.0 is the fix itself and a dev branch sorts below
    // every release.
    fs::write(
        w.root.join("composer.lock"),
        r#"{"packages":[{"name":"symfony/http-kernel","version":"v5.4.19"},{"name":"laravel/framework","version":"9.52.0"},{"name":"acme/tool","version":"dev-main"},{"name":"drupal/webform","version":"5.10.0"}]}"#,
    )
    .unwrap();
    let php = |id: &str, name: &str, introduced: &str, fixed: &str| json!({"id":id,"affected":[{"package":{"ecosystem":"Packagist","name":name},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":introduced},{"fixed":fixed}]}]}]});
    publish(
        &w,
        "Packagist",
        &zip_of(&[
            (
                "GHSA-test-sf.json",
                record(php(
                    "GHSA-test-sf",
                    "symfony/http-kernel",
                    "5.0.0",
                    "5.4.20",
                )),
            ),
            (
                "GHSA-test-lv.json",
                // Another ecosystem's entry in the same record is not read as Packagist.
                record({
                    let mut r = php("GHSA-test-lv", "laravel/framework", "0", "9.52.0");
                    r["affected"].as_array_mut().unwrap().push(json!({"package":{"ecosystem":"npm","name":"laravel/framework"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}));
                    r
                }),
            ),
            (
                "GHSA-test-tool.json",
                record(php("GHSA-test-tool", "acme/tool", "0", "1.0.0")),
            ),
            // OSV files Drupal's own advisories under a Packagist variant; queries for
            // Packagist match them online too.
            (
                "DRUPAL-CONTRIB-test.json",
                record(
                    json!({"id":"DRUPAL-CONTRIB-test","affected":[{"package":{"ecosystem":"Packagist:https://packages.drupal.org/8","name":"drupal/webform"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"5.11.0"}]}]}]}),
                ),
            ),
        ]),
    );
    let pypi = json!({"id":"PYSEC-test-1","affected":[{"package":{"ecosystem":"PyPI","name":"flask-cors"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.0"}]}]}]});
    let crates = json!({"id":"RUSTSEC-test-1","affected":[{"package":{"ecosystem":"crates.io","name":"smallvec"},"ranges":[{"type":"SEMVER","events":[{"introduced":"1.6.0"},{"last_affected":"1.6.0"}]}]}]});
    // Real OSV records filed under a spelling other than the crate's, trimmed to crates.io.
    let block = json!({"id":"GHSA-qwgh-2vcv-g2f7","affected":[{"package":{"ecosystem":"crates.io","name":"block_buffer"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0.11.0"},{"fixed":"0.12.1"}]}]}]});
    let deno = json!({"id":"GHSA-c25x-cm9x-qqgx","aliases":["CVE-2023-28445"],"affected":[{"package":{"ecosystem":"crates.io","name":"Deno"},"ranges":[{"type":"SEMVER","events":[{"introduced":"1.32.0"},{"fixed":"1.32.1"}]}]}]});
    let go = json!({"id":"GO-test-1","affected":[{"package":{"ecosystem":"Go","name":"golang.org/x/net"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.17.0"}]}]}]});
    publish(&w, "PyPI", &zip_of(&[("PYSEC-test-1.json", record(pypi))]));
    publish(
        &w,
        "crates.io",
        &zip_of(&[
            ("RUSTSEC-test-1.json", record(crates)),
            ("GHSA-qwgh-2vcv-g2f7.json", record(block)),
            ("GHSA-c25x-cm9x-qqgx.json", record(deno)),
        ]),
    );
    publish(&w, "Go", &zip_of(&[("GO-test-1.json", record(go))]));
    let mirror = w.mirror.to_string_lossy().into_owned();
    let (code, out, err) = vorda(
        &w,
        &[
            "db",
            "update",
            "--ecosystem",
            "PyPI",
            "--ecosystem",
            "crates.io",
            "--ecosystem",
            "Go",
            "--ecosystem",
            "RubyGems",
            "--ecosystem",
            "Packagist",
            "--from",
            &mirror,
        ],
        &[],
    );
    assert_eq!(code, 0, "{out}\n{err}");

    let (code, result) = scan_json(&w, &["--offline-db"], &[]);
    assert_eq!(code, 3, "{}", errors(&result));
    let mut found: Vec<&str> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["advisory"].as_str().unwrap())
        .collect();
    found.sort();
    assert_eq!(
        found,
        [
            "CVE-2023-28445",
            "DRUPAL-CONTRIB-test",
            "GHSA-qwgh-2vcv-g2f7",
            "GHSA-test-ap",
            "GHSA-test-noko",
            "GHSA-test-sf",
            "GHSA-test-tool",
            "GO-test-1",
            "PYSEC-test-1",
            "RUSTSEC-test-1"
        ]
    );
}

#[test]
fn offline_db_matches_nuget_names_in_any_letter_case() {
    // OSV.dev's NuGet export files some packages under more than one letter case; NuGet
    // names are case-insensitive, so a lockfile in a third case matches both records.
    let w = world(&lock(&[("other", "2.0.0")]));
    publish(&w, "npm", &zip_of(&good_npm()));
    let nuget = |id: &str, name: &str, fixed: &str| {
        record(
            json!({"id":id,"affected":[{"package":{"ecosystem":"NuGet","name":name},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":fixed}]}]}]}),
        )
    };
    publish(
        &w,
        "NuGet",
        &zip_of(&[
            (
                "GHSA-test-nu1.json",
                nuget(
                    "GHSA-test-nu1",
                    "Microsoft.NETCore.App.Runtime.linux-x64",
                    "8.0.2",
                ),
            ),
            (
                "GHSA-test-nu2.json",
                nuget(
                    "GHSA-test-nu2",
                    "Microsoft.NetCore.App.Runtime.linux-x64",
                    "8.0.1.1",
                ),
            ),
            (
                "GHSA-test-nu3.json",
                nuget(
                    "GHSA-test-nu3",
                    "microsoft.netcore.app.runtime.linux-x64",
                    "8.0.1",
                ),
            ),
        ]),
    );
    let mirror = w.mirror.to_string_lossy().into_owned();
    let (code, out, err) = vorda(
        &w,
        &[
            "db",
            "update",
            "--ecosystem",
            "npm",
            "--ecosystem",
            "NuGet",
            "--from",
            &mirror,
        ],
        &[],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    fs::write(
        w.root.join("packages.lock.json"),
        r#"{"version":1,"dependencies":{"net8.0":{"MICROSOFT.NETCORE.APP.RUNTIME.LINUX-X64":{"type":"Direct","resolved":"8.0.1"}}}}"#,
    )
    .unwrap();
    let (code, result) = scan_json(&w, &["--offline-db"], &[]);
    assert_eq!(code, 3, "{}", errors(&result));
    let mut found: Vec<&str> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["advisory"].as_str().unwrap())
        .collect();
    found.sort();
    // 8.0.1 is fixed for the third record only.
    assert_eq!(found, ["GHSA-test-nu1", "GHSA-test-nu2"], "{result}");
}

#[test]
fn offline_db_matches_maven_packages_and_leaves_an_unorderable_range_unknown() {
    let w = world(&lock(&[("other", "2.0.0")]));
    publish(&w, "npm", &zip_of(&good_npm()));
    let maven = |id: &str, name: &str, introduced: &str, fixed: &str| {
        (
            format!("{id}.json"),
            record(
                json!({"id":id,"affected":[{"package":{"ecosystem":"Maven","name":name},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":introduced},{"fixed":fixed}]}]}]}),
            ),
        )
    };
    let records = [
        maven("GHSA-test-mv1", "org.example:core", "0", "2.15.0"),
        maven("GHSA-test-mv2", "org.example:final", "0", "1.0.0"),
        // OSV.dev's comparison orders 1.0.0.RC1 < 1 < 1-1 < 1.0.0.RC1.
        maven("GHSA-test-mv3", "org.example:cycle", "1.0.0.RC1", "1-1"),
    ];
    let named: Vec<(&str, Vec<u8>)> = records
        .iter()
        .map(|(n, r)| (n.as_str(), r.clone()))
        .collect();
    publish(&w, "Maven", &zip_of(&named));
    let mirror = w.mirror.to_string_lossy().into_owned();
    let (code, out, err) = vorda(
        &w,
        &[
            "db",
            "update",
            "--ecosystem",
            "npm",
            "--ecosystem",
            "Maven",
            "--from",
            &mirror,
        ],
        &[],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let file = w.state.with_extension("inventory.json");
    let package = |name: &str, version: &str| json!({"name":name,"version":version,"ecosystem":"Maven","path":"/opt/app/pom.properties","scope":"installed","origin":"project"});
    fs::write(
        &file,
        json!({"status":"complete","observed":vorda::store::now(),"packages":[
            package("org.example:core", "2.15.0-rc1"),
            package("org.example:final", "1.0.0.Final"),
            package("org.example:cycle", "1"),
        ]})
        .to_string(),
    )
    .unwrap();
    let file = file.to_string_lossy().into_owned();
    let (_, out, err) = vorda(
        &w,
        &["scan", "--offline-db", "--inventory-file", &file, "--json"],
        &[],
    );
    let result: Value = serde_json::from_str(&out).unwrap_or_else(|_| panic!("{out}\n{err}"));
    let found: Vec<&str> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["advisory"].as_str().unwrap())
        .collect();
    // 2.15.0-rc1 sorts below 2.15.0; 1.0.0.Final equals the fixed 1.0.0.
    assert_eq!(found, ["GHSA-test-mv1"], "{result}");
    assert!(
        !result["not_assessed"]
            .to_string()
            .contains("offline-db:Maven"),
        "{result}"
    );
    let errors = errors(&result);
    assert!(
        errors.contains("GHSA-test-mv3") && errors.contains("Maven ordering is not consistent"),
        "{errors}"
    );
}

#[test]
fn offline_db_matches_the_versions_a_gradle_lockfile_resolves() {
    let w = world(&lock(&[("other", "2.0.0")]));
    fs::write(
        w.root.join("gradle.lockfile"),
        "# This is a Gradle generated file for dependency locking.\n\
         org.example:core:2.14.1=compileClasspath,runtimeClasspath\n\
         org.example:safe:2.15.0=runtimeClasspath\n\
         empty=annotationProcessor\n",
    )
    .unwrap();
    publish(&w, "npm", &zip_of(&good_npm()));
    let maven = |id: &str, name: &str| {
        record(
            json!({"id":id,"affected":[{"package":{"ecosystem":"Maven","name":name},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.15.0"}]}]}]}),
        )
    };
    publish(
        &w,
        "Maven",
        &zip_of(&[
            (
                "GHSA-test-gr1.json",
                maven("GHSA-test-gr1", "org.example:core"),
            ),
            (
                "GHSA-test-gr2.json",
                maven("GHSA-test-gr2", "org.example:safe"),
            ),
        ]),
    );
    let mirror = w.mirror.to_string_lossy().into_owned();
    let (code, out, err) = vorda(
        &w,
        &[
            "db",
            "update",
            "--ecosystem",
            "npm",
            "--ecosystem",
            "Maven",
            "--from",
            &mirror,
        ],
        &[],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let (_, result) = scan_json(&w, &["--offline-db"], &[]);
    let found: Vec<(&Value, &Value)> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (&f["advisory"], &f["package"]["name"]))
        .collect();
    assert_eq!(
        found,
        [(&json!("GHSA-test-gr1"), &json!("org.example:core"))],
        "{result}"
    );
    assert_eq!(result["errors"], json!([]), "{result}");
}

#[test]
fn the_github_actions_lookup_matches_tags_paths_and_any_letter_case_and_leaves_commits_and_moving_tags_unknown(
) {
    let w = world(&lock(&[("other", "2.0.0")]));
    publish(&w, "npm", &zip_of(&good_npm()));
    let action = |id: &str, name: &str, events: Value| {
        (
            format!("{id}.json"),
            record(
                json!({"id":id,"modified":"2099-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"GitHub Actions","name":name},"ranges":[{"type":"ECOSYSTEM","events":events}]}]}),
            ),
        )
    };
    let records = [
        action(
            "GHSA-test-ga1",
            "actions/download-artifact",
            json!([{"introduced":"4.0.0"},{"fixed":"4.1.3"}]),
        ),
        action(
            "GHSA-test-ga2",
            "github/codeql-action",
            json!([{"introduced":"3.26.11"},{"fixed":"3.28.3"}]),
        ),
        action(
            "GHSA-test-ga3",
            "https://github.com/Example/Repo/.github/actions/setup",
            json!([{"introduced":"0"}]),
        ),
        action(
            "GHSA-test-ga5",
            "lint/lint",
            json!([{"introduced":"0"},{"fixed":"7.1.0"}]),
        ),
        // An open range that GitHub ends below 3.0.0, which the export keeps only on the side.
        (
            "GHSA-test-ga7.json".into(),
            record(
                json!({"id":"GHSA-test-ga7","modified":"2099-01-01T00:00:00Z","affected":[
                    {"package":{"ecosystem":"GitHub Actions","name":"bound/action"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.26.11"}]}],
                     "database_specific":{"last_known_affected_version_range":"< 3.0.0"}}]}),
            ),
        ),
        // A commit range: its introduced commit is affected, any other commit unknown.
        (
            "GHSA-test-ga6.json".into(),
            record(
                json!({"id":"GHSA-test-ga6","modified":"2099-01-01T00:00:00Z","summary":"Ga6","database_specific":{"severity":"LOW"},"affected":[
                    {"package":{"ecosystem":"GitHub Actions","name":"git/action"},"ranges":[
                        {"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0.0"}]},
                        {"type":"GIT","repo":"https://github.com/git/action","events":[{"introduced":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},{"fixed":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]}]}]}),
            ),
        ),
        // One advisory filed under a repository and an action at a path inside it.
        (
            "GHSA-test-ga4.json".into(),
            record(
                json!({"id":"GHSA-test-ga4","modified":"2099-01-01T00:00:00Z","affected":[
                    {"package":{"ecosystem":"GitHub Actions","name":"lint/lint"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"6.0.0"},{"fixed":"8.3.1"}]}]},
                    {"package":{"ecosystem":"GitHub Actions","name":"lint/lint/slim"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"6.0.0"},{"fixed":"8.3.1"}]}]}]}),
            ),
        ),
    ];
    let named: Vec<(&str, Vec<u8>)> = records
        .iter()
        .map(|(n, r)| (n.as_str(), r.clone()))
        .collect();
    publish(&w, "GitHub Actions", &zip_of(&named));
    let mirror = w.mirror.to_string_lossy().into_owned();
    let args = [
        "db",
        "update",
        "--ecosystem",
        "github actions",
        "--from",
        &mirror,
    ];
    // Without the test override, an export this small is refused.
    let (code, out, _) = vorda(&w, &args, &[("VORDA_ADVISORY_DB_MIN_ENTRIES", "")]);
    assert_eq!(code, 2, "{out}");
    assert!(
        out.contains("fewer than the 30 a complete GitHub Actions export holds"),
        "{out}"
    );
    let (code, out, err) = vorda(&w, &args, &[]);
    assert_eq!(code, 0, "{out}\n{err}");
    let (_, status, _) = vorda(&w, &["db", "status"], &[]);
    assert!(status.contains("GitHub Actions: ready"), "{status}");
    let mut db = vorda::scanner::osvdb::LocalDb::new(&w.db);
    let mut ids = |uses: &str| -> (Vec<String>, String) {
        let row = db.action(uses);
        let ids = row["vulns"]
            .as_array()
            .map(|v| {
                v.iter()
                    .map(|v| v["id"].as_str().unwrap().to_owned())
                    .collect()
            })
            .unwrap_or_default();
        (ids, row["unknown"].as_str().unwrap_or("").to_owned())
    };
    assert_eq!(ids("actions/download-artifact@v4.1.2").0, ["GHSA-test-ga1"]);
    assert_eq!(ids("Actions/Download-Artifact@4.1.2").0, ["GHSA-test-ga1"]);
    assert_eq!(
        ids("actions/download-artifact@v4.1.3"),
        (vec![], String::new())
    );
    assert_eq!(ids("actions/download-artifact@v3"), (vec![], String::new()));
    // `4` is hexadecimal but no commit: a moving tag.
    for uses in [
        "actions/download-artifact@v4",
        "actions/download-artifact@4",
    ] {
        let (found, why) = ids(uses);
        assert!(
            found.is_empty() && why.contains("moving tag"),
            "{uses}: {why}"
        );
    }
    // An advisory found under both names counts once, beside one found under the repository.
    assert_eq!(
        ids("lint/lint/slim@v7.0.0").0,
        ["GHSA-test-ga4", "GHSA-test-ga5"]
    );
    // An action at a path inside a repository is checked under the repository too.
    assert_eq!(
        ids("github/codeql-action/init@v3.28.2").0,
        ["GHSA-test-ga2"]
    );
    assert_eq!(
        ids("github/codeql-action/init@v3.28.3").0,
        Vec::<String>::new()
    );
    assert_eq!(
        ids("example/repo/.github/actions/setup@v1").0,
        ["GHSA-test-ga3"]
    );
    let (found, why) = ids("github/codeql-action@3d3c42e5aac5ba805825da76410c181273ba90b1");
    assert!(
        found.is_empty() && why.contains("pinned to a commit"),
        "{why}"
    );
    let (found, why) = ids("git/action@bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    assert!(
        found.is_empty() && why.contains("pinned to a commit"),
        "{why}"
    );
    assert_eq!(ids("bound/action@v2.28.1").0, ["GHSA-test-ga7"]);
    assert_eq!(ids("bound/action@v3"), (vec![], String::new()));
    // No advisory names the action, so no ref of it can be affected.
    for uses in [
        "nobody/listed@3d3c42e5aac5ba805825da76410c181273ba90b1",
        "nobody/listed@main",
    ] {
        assert_eq!(ids(uses), (vec![], String::new()), "{uses}");
    }
    for uses in [
        "actions/download-artifact",
        "actions/download-artifact@x@v4.1.2",
    ] {
        let (_, why) = ids(uses);
        assert!(why.contains("names no version"), "{uses}: {why}");
    }
    let row = db.action("Git/Action@AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    assert_eq!(row["vulns"][0]["id"], "GHSA-test-ga6", "{row}");
    assert!(row["unknown"].is_null(), "{row}");
    assert_eq!(
        (
            &row["vulns"][0]["summary"],
            &row["vulns"][0]["severity"],
            &row["vulns"][0]["fixed"]
        ),
        (&json!("Ga6"), &json!("LOW"), &json!(["2.0.0"]))
    );
}

#[test]
fn records_no_version_can_match_are_warnings_as_online_not_unknown() {
    let w = world(&lock(&[]));
    fs::remove_file(w.root.join("package-lock.json")).unwrap();
    fs::write(
        w.root.join("uv.lock"),
        uv_lock(&[
            "tensorflow==2.4.0",
            "keras==2.3.0",
            "gradio==3.0",
            "apache-airflow==1.10.0",
        ]),
    )
    .unwrap();
    let pypi = |id: &str, name: &str, affected: Value| {
        let mut a = affected;
        a["package"] = json!({"ecosystem":"PyPI","name":name});
        (
            format!("{id}.json"),
            record(json!({"id":id,"modified":"2099-01-01T00:00:00Z","affected":[a]})),
        )
    };
    let entries = [
        // The shapes OSV carries for these packages today.
        pypi(
            "OSV-test-git",
            "tensorflow",
            json!({"ranges":[{"type":"GIT","events":[{"introduced":"0834086910de"},{"fixed":"7677422a56f1"}]}]}),
        ),
        pypi("PYSEC-test-empty", "gradio", json!({})),
        pypi("PYSEC-test-empty2", "keras", json!({})),
        // Ordinary records for the same packages still match.
        pypi(
            "PYSEC-test-tf",
            "tensorflow",
            json!({"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.4.1"}]}]}),
        ),
        pypi(
            "PYSEC-test-af",
            "apache-airflow",
            json!({"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.10.1"}]}]}),
        ),
    ];
    let entries: Vec<(&str, Vec<u8>)> = entries
        .iter()
        .map(|(n, b)| (n.as_str(), b.clone()))
        .collect();
    publish(&w, "PyPI", &zip_of(&entries));
    let mirror = w.mirror.to_string_lossy().into_owned();
    let (code, out, err) = vorda(
        &w,
        &["db", "update", "--ecosystem", "PyPI", "--from", &mirror],
        &[],
    );
    assert_eq!(code, 0, "{out}\n{err}");

    let (code, result) = scan_json(&w, &["--offline-db"], &[]);
    assert_eq!(code, 3, "{}", errors(&result));
    assert_eq!(result["status"], "vulnerable");
    assert_eq!(result["errors"], json!([]));
    let mut found: Vec<&str> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["advisory"].as_str().unwrap())
        .collect();
    found.sort();
    assert_eq!(found, ["PYSEC-test-af", "PYSEC-test-tf"]);
    let warnings = result["warnings"].to_string();
    for expected in [
        "OSV-test-git gives only git commit ranges, so no version can match it (OSV version queries do not match it either): tensorflow 2.4.0",
        "PYSEC-test-empty lists no affected versions or ranges, so no version can match it (OSV version queries do not match it either): gradio 3.0",
        "PYSEC-test-empty2 lists no affected versions or ranges",
    ] {
        assert!(warnings.contains(expected), "{expected}\n{warnings}");
    }
}

#[test]
fn a_range_that_cannot_be_read_stays_unknown_even_when_the_entry_lists_versions() {
    let w = world(&lock(&[]));
    fs::remove_file(w.root.join("package-lock.json")).unwrap();
    let pypi = |id: &str, name: &str, affected: Value| {
        let mut a = affected;
        a["package"] = json!({"ecosystem":"PyPI","name":name});
        (
            format!("{id}.json"),
            record(json!({"id":id,"modified":"2099-01-01T00:00:00Z","affected":[a]})),
        )
    };
    let entries = [
        // A list that stops at the last release when the record was built, plus a
        // `fixed` that is not a PEP 440 version: later releases may still be affected.
        pypi(
            "GHSA-test-bb",
            "buildbot",
            json!({"versions":["0.7.6","0.7.11","2.0.0","4.3.0"],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0.7.6"},{"fixed":"0.7.11p3"}]}]}),
        ),
        pypi(
            "PYSEC-test-na",
            "apache-airflow",
            json!({"versions":["2.9.0b1","2.9.0rc1"],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"last_affected":"2.9.0-NA"}]}]}),
        ),
        pypi(
            "PYSEC-test-na2",
            "apache-airflow",
            json!({"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"last_affected":"2.10.0-NA"}]}]}),
        ),
        pypi(
            "PYSEC-test-evt",
            "example-evt",
            json!({"versions":["1.0.0"],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.0.0"},{"unfixed":"3.0.0"}]}]}),
        ),
        pypi(
            "PYSEC-test-none",
            "example-none",
            json!({"versions":["1.0.0"],"ranges":[{"type":"ECOSYSTEM","events":[]}]}),
        ),
    ];
    let entries: Vec<(&str, Vec<u8>)> = entries
        .iter()
        .map(|(n, b)| (n.as_str(), b.clone()))
        .collect();
    publish(&w, "PyPI", &zip_of(&entries));
    let mirror = w.mirror.to_string_lossy().into_owned();
    let (code, out, err) = vorda(
        &w,
        &["db", "update", "--ecosystem", "PyPI", "--from", &mirror],
        &[],
    );
    assert_eq!(code, 0, "{out}\n{err}");

    for (pin, id) in [
        ("buildbot==4.4.0", "GHSA-test-bb"),
        ("example-evt==2.0.0", "PYSEC-test-evt"),
        ("example-none==2.0.0", "PYSEC-test-none"),
    ] {
        fs::write(w.root.join("requirements.txt"), format!("{pin}\n")).unwrap();
        let (code, result) = scan_json(&w, &["--offline-db"], &[]);
        assert_eq!(code, 2, "{pin}: {result}");
        assert_eq!(result["status"], "unknown", "{pin}");
        assert!(
            errors(&result).contains(&format!("{id}:")),
            "{pin}: {}",
            errors(&result)
        );
    }

    // A listed version is still a finding, and so is one below the event's release.
    for (pin, id, expected) in [
        ("buildbot==4.3.0", "GHSA-test-bb", 3),
        ("apache-airflow==2.9.0rc1", "PYSEC-test-na", 3),
        ("apache-airflow==1.10.0", "PYSEC-test-na", 3),
    ] {
        fs::write(w.root.join("requirements.txt"), format!("{pin}\n")).unwrap();
        let (code, result) = scan_json(&w, &["--offline-db"], &[]);
        assert_eq!(code, expected, "{pin}: {}", errors(&result));
        assert!(
            result["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["advisory"] == id),
            "{pin}: {result}"
        );
    }
}

#[test]
fn an_event_that_cannot_be_ordered_leaves_only_its_own_release_unknown() {
    let w = world(&lock(&[]));
    fs::remove_file(w.root.join("package-lock.json")).unwrap();
    // Real OSV records, trimmed to their ranges.
    let entry = |ecosystem: &str, name: &str, kind: &str, events: Value| json!({"package":{"ecosystem":ecosystem,"name":name},"ranges":[{"type":kind,"events":events}]});
    let torch = |id: &str, events: Value| {
        let affected = [entry("PyPI", "torch", "ECOSYSTEM", events)];
        (
            format!("{id}.json"),
            record(json!({"id":id,"modified":"2099-01-01T00:00:00Z","affected":affected})),
        )
    };
    let pypi = [
        torch(
            "PYSEC-2025-189",
            json!([{"introduced":"0"},{"last_affected":"2.6.0-cu124"}]),
        ),
        torch(
            "PYSEC-2025-210",
            json!([{"introduced":"0"},{"last_affected":"2.5.0-NA"},{"last_affected":"2.7.1-NA"}]),
        ),
    ];
    let redis = "github.com/redis/go-redis/v9";
    let go = json!({"id":"GHSA-92cp-5422-2mw7","modified":"2099-01-01T00:00:00Z","affected":[
        entry("Go", redis, "SEMVER", json!([{"introduced":"9.7.0-beta.1"},{"fixed":"9.7.3"}])),
        entry("Go", redis, "ECOSYSTEM", json!([{"introduced":"9.6.0b1"},{"fixed":"9.6.3"}])),
        entry("Go", redis, "SEMVER", json!([{"introduced":"9.5.1"},{"fixed":"9.5.5"}])),
    ]});
    let pypi: Vec<(&str, Vec<u8>)> = pypi.iter().map(|(n, b)| (n.as_str(), b.clone())).collect();
    publish(&w, "PyPI", &zip_of(&pypi));
    publish(
        &w,
        "Go",
        &zip_of(&[("GHSA-92cp-5422-2mw7.json", record(go))]),
    );
    let mirror = w.mirror.to_string_lossy().into_owned();
    let args = [
        "db",
        "update",
        "--ecosystem",
        "PyPI",
        "--ecosystem",
        "Go",
        "--from",
        &mirror,
    ];
    let (code, out, err) = vorda(&w, &args, &[]);
    assert_eq!(code, 0, "{out}\n{err}");

    let pin = |name: &str, version: &str| {
        let (file, text) = match name {
            "torch" => ("uv.lock", uv_lock(&[&format!("torch=={version}")])),
            _ => (
                "go.sum",
                format!("{redis} {version} h1:7eBu7KsSvFDtSXUIDbh3aqlK4DPsZ1rByC8PFfBThos=\n"),
            ),
        };
        for other in ["uv.lock", "go.sum"] {
            let _ = fs::remove_file(w.root.join(other));
        }
        fs::write(w.root.join(file), text).unwrap();
        scan_json(&w, &["--offline-db"], &[])
    };
    // (package, version, exit code, findings)
    for (name, version, code, findings) in [
        ("torch", "2.9.0", 0, 0),
        ("torch", "2.5.1", 3, 2),
        ("torch", "1.13.0", 3, 2),
        (redis, "v9.16.0", 0, 0),
        (redis, "v9.6.2", 3, 1),
    ] {
        let (got, result) = pin(name, version);
        assert_eq!(got, code, "{name} {version}: {}", errors(&result));
        assert_eq!(
            result["findings"].as_array().unwrap().len(),
            findings,
            "{name} {version}"
        );
    }
    // A version of the event's own release could be either side of it, and one below an
    // introduced the OSV service would sort below every version stays unknown.
    let go_why = "GHSA-92cp-5422-2mw7: event version \\\"9.6.0b1\\\" cannot be ordered";
    for (name, version, why) in [
        (
            "torch",
            "2.6.0",
            "PYSEC-2025-189: event version \\\"2.6.0-cu124\\\" cannot be ordered",
        ),
        (redis, "v9.6.0", go_why),
        (redis, "v9.5.0", go_why),
    ] {
        let (got, result) = pin(name, version);
        // A finding from another record still wins; the unordered event stays named.
        let expected = if result["findings"].as_array().unwrap().is_empty() {
            2
        } else {
            3
        };
        assert_eq!(got, expected, "{name} {version}: {result}");
        assert!(errors(&result).contains(why), "{}", errors(&result));
    }
}

#[test]
fn a_range_with_several_last_affected_events_matches_up_to_the_highest() {
    let w = world(&lock(&[]));
    fs::remove_file(w.root.join("package-lock.json")).unwrap();
    // The shape of real PyPI records: one introduced, then many last_affected, and a
    // version list that skips some of the versions in between.
    let advisory = json!({"id":"PYSEC-test-la","modified":"2099-01-01T00:00:00Z","affected":[
        {"package":{"ecosystem":"PyPI","name":"example-la"},
         "versions":["1.0.0","3.0.0"],
         "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"last_affected":"1.0.0"},{"last_affected":"2.0.0"},{"last_affected":"3.0.0"}]}]}]});
    publish(
        &w,
        "PyPI",
        &zip_of(&[("PYSEC-test-la.json", record(advisory))]),
    );
    let mirror = w.mirror.to_string_lossy().into_owned();
    let (code, out, err) = vorda(
        &w,
        &["db", "update", "--ecosystem", "PyPI", "--from", &mirror],
        &[],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    for (pin, expected) in [
        ("example-la==1.5.0", 3),
        ("example-la==2.0.0", 3),
        ("example-la==3.0.0", 3),
        ("example-la==3.0.1", 0),
    ] {
        fs::write(w.root.join("uv.lock"), uv_lock(&[pin])).unwrap();
        let (code, result) = scan_json(&w, &["--offline-db"], &[]);
        assert_eq!(code, expected, "{pin}: {result}");
        let found = result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["advisory"] == "PYSEC-test-la");
        assert_eq!(found, expected == 3, "{pin}: {result}");
    }
}

#[test]
fn events_at_one_version_keep_their_order_and_give_an_answer() {
    let w = world(&lock(&[]));
    fs::remove_file(w.root.join("package-lock.json")).unwrap();
    // Real shapes: `introduced X, fixed X` marks an unaffected branch (RUSTSEC-2024-0399),
    // and `fixed X, introduced X` is affected again from X (PYSEC-2024-258).
    let unaffected = json!({"id":"PYSEC-test-tie1","modified":"2099-01-01T00:00:00Z","affected":[
        {"package":{"ecosystem":"PyPI","name":"example-tie"},
         "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0.23.0"},{"fixed":"0.23.0"},{"introduced":"0.23.13"},{"fixed":"0.23.18"}]}]}]});
    let again = json!({"id":"PYSEC-test-tie2","modified":"2099-01-01T00:00:00Z","affected":[
        {"package":{"ecosystem":"PyPI","name":"example-tie"},
         "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0.20.0"},{"introduced":"0.20.0"},{"fixed":"0.23.10"}]}]}]});
    publish(
        &w,
        "PyPI",
        &zip_of(&[
            ("PYSEC-test-tie1.json", record(unaffected)),
            ("PYSEC-test-tie2.json", record(again)),
        ]),
    );
    let mirror = w.mirror.to_string_lossy().into_owned();
    let (code, out, err) = vorda(
        &w,
        &["db", "update", "--ecosystem", "PyPI", "--from", &mirror],
        &[],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    for (pin, ids, code_wanted) in [
        ("example-tie==0.23.5", &["PYSEC-test-tie2"][..], 3),
        ("example-tie==0.23.15", &["PYSEC-test-tie1"][..], 3),
        ("example-tie==0.23.20", &[][..], 0),
    ] {
        fs::write(w.root.join("uv.lock"), uv_lock(&[pin])).unwrap();
        let (code, result) = scan_json(&w, &["--offline-db"], &[]);
        assert_eq!(code, code_wanted, "{pin}: {result}");
        let mut found: Vec<&str> = result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|f| f["advisory"].as_str())
            .collect();
        found.sort();
        assert_eq!(found, ids, "{pin}: {result}");
    }
}

#[test]
fn an_advisory_shared_by_two_ecosystems_keeps_each_ecosystems_fixed_versions() {
    let w = world(&lock(&[("shared", "1.0.0")]));
    fs::write(w.root.join("requirements.txt"), "shared==1.0.0\n").unwrap();
    let advisory = json!({"id":"GHSA-test-0010","modified":"2099-01-01T00:00:00Z","affected":[
        {"package":{"ecosystem":"npm","name":"shared"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.0"}]}]},
        {"package":{"ecosystem":"PyPI","name":"shared"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.3.0"}]}]}]});
    for ecosystem in ["npm", "PyPI"] {
        publish(
            &w,
            ecosystem,
            &zip_of(&[("GHSA-test-0010.json", record(advisory.clone()))]),
        );
    }
    let mirror = w.mirror.to_string_lossy().into_owned();
    let args = [
        "db",
        "update",
        "--ecosystem",
        "npm",
        "--ecosystem",
        "PyPI",
        "--from",
        &mirror,
    ];
    let (code, out, err) = vorda(&w, &args, &[]);
    assert_eq!(code, 0, "{out}\n{err}");

    let (code, result) = scan_json(&w, &["--offline-db"], &[]);
    assert_eq!(code, 3, "{}", errors(&result));
    let mut seen: Vec<(String, Value, Value)> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["package"]["ecosystem"].as_str().unwrap().to_owned(),
                f["fixed"].clone(),
                f["affected_ranges"][0]["events"][1].clone(),
            )
        })
        .collect();
    seen.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        seen,
        [
            (
                "PyPI".to_owned(),
                json!(["1.3.0"]),
                json!({"fixed":"1.3.0"})
            ),
            ("npm".to_owned(), json!(["1.2.0"]), json!({"fixed":"1.2.0"})),
        ]
    );
}

/// `ranges` SEMVER ranges of 1,000 events each; version 1.0.0 is affected by the first.
fn many_events(id: &str, name: &str, ranges: usize) -> Vec<u8> {
    let ranges: Vec<Value> = (0..ranges)
        .map(|r| {
            let events: Vec<Value> = (0..1000)
                .map(|i| match i {
                    0 => json!({"introduced":"0"}),
                    i if i % 2 == 1 => json!({"fixed":format!("{}.0.{i}", r + 2)}),
                    i => json!({"introduced":format!("{}.0.{i}", r + 2)}),
                })
                .collect();
            json!({"type":"SEMVER","events":events})
        })
        .collect();
    record(
        json!({"id":id,"modified":"2099-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":name},"ranges":ranges}]}),
    )
}

#[test]
fn range_events_are_bounded_per_package_and_per_scan_across_every_lockfile() {
    let w = world(&lock(&[("wide", "1.0.0")]));
    publish(
        &w,
        "npm",
        &zip_of(&[
            (
                "GHSA-test-0020.json",
                many_events("GHSA-test-0020", "wide", 21),
            ),
            (
                "GHSA-test-0021.json",
                many_events("GHSA-test-0021", "big", 10),
            ),
        ]),
    );
    assert_eq!(update(&w).0, 0);
    // 21,000 events for one package: over the per-package bound.
    let (code, result) = scan_json(&w, &["--offline-db"], &[]);
    assert_eq!(code, 2, "{}", errors(&result));
    assert!(
        errors(&result).contains("wide: matched advisories carry more range events than the offline lookup bound (20000 per package, 50000 per scan counting every place a package is installed): 1 package not checked (wide 1.0.0)"),
        "{}",
        errors(&result)
    );

    // 10,000 events copied into each lockfile's finding: four copies fit the scan bound.
    fs::remove_file(w.root.join("package-lock.json")).unwrap();
    for copies in [4, 6] {
        for c in 0..copies {
            let dir = w.root.join(format!("m{c}"));
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("package-lock.json"), lock(&[("big", "1.0.0")])).unwrap();
        }
        let (code, result) = scan_json(&w, &["--offline-db"], &[]);
        if copies == 4 {
            assert_eq!(code, 3, "{}", errors(&result));
            assert_eq!(result["findings"].as_array().unwrap().len(), 4);
        } else {
            // Six copies are 60,000 events: unknown with the reason, never a silent drop.
            assert_eq!(code, 2, "{}", errors(&result));
            assert_eq!(result["findings"], json!([]));
            assert!(
                errors(&result).contains("big: matched advisories carry more range events than the offline lookup bound (20000 per package, 50000 per scan counting every place a package is installed): 1 package not checked (big 1.0.0)"),
                "{}",
                errors(&result)
            );
        }
    }
}

#[test]
fn advisory_data_is_bounded_per_package_by_records_and_bytes() {
    let w = world(&lock(&[
        ("full", "1.0.0"),
        ("many", "1.0.0"),
        ("huge", "1.0.0"),
    ]));
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    // 2,000 records is the bound itself; 2,001 is over it.
    for (name, count) in [("full", 2_000), ("many", 2_001)] {
        for i in 0..count {
            let id = format!("GHSA-{name}-{i:04}");
            let events = json!([{"introduced":"0"},{"fixed":"9.9.9"}]);
            entries.push((format!("{id}.json"), record(npm(&id, name, events))));
        }
    }
    // Five records of a few MB each: few records, but over the 8 MiB bound.
    for i in 0..5 {
        let id = format!("GHSA-huge-{i}");
        entries.push((format!("{id}.json"), many_events(&id, "huge", 100)));
    }
    let named: Vec<(&str, Vec<u8>)> = entries
        .iter()
        .map(|(n, b)| (n.as_str(), b.clone()))
        .collect();
    publish(&w, "npm", &zip_of(&named));
    assert_eq!(update(&w).0, 0);
    let (code, result) = scan_json(&w, &["--offline-db"], &[]);
    let errors = errors(&result);
    // `full` is checked (a finding); the other two are unknown with the bound named.
    assert_eq!(code, 3, "{errors}");
    let bound =
        "has more advisory data than the offline lookup bound (2000 records, 8388608 bytes)";
    assert!(!errors.contains(&format!("full {bound}")), "{errors}");
    assert!(errors.contains(&format!("many {bound}")), "{errors}");
    assert!(errors.contains(&format!("huge {bound}")), "{errors}");
}

#[test]
fn advisory_data_is_bounded_per_scan_and_by_time() {
    // Seven packages of three large records each: every package fits its own 8 MiB bound,
    // but together they pass the 32 MiB a scan may load, so the last few are unknown.
    let names = ["p1", "p2", "p3", "p4", "p5", "p6", "p7"];
    let packages: Vec<(&str, &str)> = names.iter().map(|n| (*n, "1.0.0")).collect();
    let w = world(&lock(&packages));
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    for name in names {
        for i in 0..3 {
            let id = format!("GHSA-{name}-{i}");
            entries.push((format!("{id}.json"), many_events(&id, name, 100)));
        }
    }
    let named: Vec<(&str, Vec<u8>)> = entries
        .iter()
        .map(|(n, b)| (n.as_str(), b.clone()))
        .collect();
    publish(&w, "npm", &zip_of(&named));
    assert_eq!(update(&w).0, 0);
    let (code, result) = scan_json(&w, &["--offline-db"], &[]);
    let text = errors(&result);
    assert_eq!(code, 2, "{text}");
    let over = "this scan reached the offline lookup bound of 33554432 bytes of advisory data";
    // The packages loaded after the bound are named in one error: "N package(s) not checked".
    let unknown: usize = text
        .split(&format!("{over}: "))
        .nth(1)
        .and_then(|rest| rest.split(' ').next())
        .and_then(|n| n.parse().ok())
        .unwrap_or(0);
    assert!((1..=3).contains(&unknown), "{text}");
    // With no time left, every lookup is unknown with the reason.
    let (code, result) = scan_json(&w, &["--offline-db"], &[("VORDA_FEED_BUDGET_SECONDS", "0")]);
    assert_eq!(code, 2, "{}", errors(&result));
    assert!(
        errors(&result).contains("the offline lookup time budget ran out"),
        "{}",
        errors(&result)
    );
}

#[test]
fn an_unknown_package_is_never_counted_as_covered() {
    let w = world(&lock(&[("example", "1.2.3"), ("odd", "1.0.0")]));
    let mut entries = good_npm();
    entries.push((
        "GHSA-test-0004.json",
        record(npm(
            "GHSA-test-0004",
            "odd",
            json!([{"introduced":"0"},{"fixed":"next"}]),
        )),
    ));
    publish(&w, "npm", &zip_of(&entries));
    assert_eq!(update(&w).0, 0);
    let (code, result) = scan_json(&w, &["--offline-db"], &[]);
    assert_eq!(code, 3, "{}", errors(&result));
    assert!(!errors(&result).is_empty(), "{result}");
    // Only `example` was fully answered; `odd` is unknown and must not retire saved findings.
    assert_eq!(
        result["covered"],
        json!([result["findings"][0]["asset"].clone()])
    );
}

fn age(path: &std::path::Path, hours: u64) {
    let when = std::time::SystemTime::now() - std::time::Duration::from_secs(hours * 3600);
    fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(when)
        .unwrap();
}

#[test]
fn a_mirror_is_as_old_as_its_files_not_the_copy() {
    let w = world(&lock(&[("example", "1.2.3")]));
    publish(&w, "npm", &zip_of(&good_npm()));
    age(&w.mirror.join("npm/all.zip"), 100);
    age(&w.mirror.join("kev.json"), 100);
    // The refresh loads the old export but exits non-zero, so a timer notices.
    let (code, out, err) = update(&w);
    assert_eq!(code, 2, "{out}\n{err}");
    assert!(
        out.contains(
            "npm: updated-stale: the npm export is 100 hours old, over the limit of 72 hours"
        ),
        "{out}"
    );
    assert!(
        out.contains(
            "KEV: updated-stale: the KEV list is 100 hours old, over the limit of 72 hours"
        ),
        "{out}"
    );
    let (code, result) = scan_json(&w, &["--offline-db"], &[]);
    assert_eq!(code, 2, "{}", errors(&result));
    let text = errors(&result);
    assert!(
        text.contains(
            "local advisory database for npm is 100 hours old, over the limit of 72 hours"
        ),
        "{text}"
    );
    assert!(
        text.contains("the local KEV list is 100 hours old"),
        "{text}"
    );
}

#[test]
fn a_mirror_export_much_smaller_than_the_index_is_refused() {
    let w = world(&lock(&[("example", "1.2.3"), ("pkg7", "1.0.0")]));
    let full: Vec<(String, Vec<u8>)> = (0..20)
        .map(|k| {
            let id = format!("GHSA-test-1{k:03}");
            let name = format!("pkg{k}");
            (
                format!("{id}.json"),
                record(npm(
                    &id,
                    &name,
                    json!([{"introduced":"0"},{"fixed":"2.0.0"}]),
                )),
            )
        })
        .collect();
    let named: Vec<(&str, Vec<u8>)> = full.iter().map(|(n, b)| (n.as_str(), b.clone())).collect();
    publish(&w, "npm", &zip_of(&named));
    assert_eq!(update(&w).0, 0);

    // A partial export (3 of 20 entries) would hide the pkg7 advisory: keep the full index.
    publish(&w, "npm", &zip_of(&good_npm()));
    let (code, out, _) = update(&w);
    assert_eq!(code, 2, "{out}");
    assert!(
        out.contains("npm: kept-previous: export has 3 entries, fewer than 90% of the 20 this index has held"),
        "{out}"
    );
    let (_, result) = scan_json(&w, &["--offline-db"], &[]);
    let found: Vec<&str> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["advisory"].as_str().unwrap())
        .collect();
    assert_eq!(found, ["GHSA-test-1007"], "{}", errors(&result));
}

/// An npm export of `n` advisories, `GHSA-test-2<k>` for package `pkg<k>`.
fn numbered(n: usize) -> Vec<u8> {
    let entries: Vec<(String, Vec<u8>)> = (0..n)
        .map(|k| {
            let id = format!("GHSA-test-2{k:03}");
            let body = record(npm(
                &id,
                &format!("pkg{k}"),
                json!([{"introduced":"0"},{"fixed":"2.0.0"}]),
            ));
            (format!("{id}.json"), body)
        })
        .collect();
    let named: Vec<(&str, Vec<u8>)> = entries
        .iter()
        .map(|(n, b)| (n.as_str(), b.clone()))
        .collect();
    zip_of(&named)
}

fn advisories(w: &World) -> Vec<String> {
    let (_, result) = scan_json(w, &["--offline-db"], &[]);
    result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["advisory"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn a_mirror_that_shrinks_a_little_each_sync_is_refused_once_it_is_far_below_its_largest() {
    let w = world(&lock(&[("pkg17", "1.0.0")]));
    publish(&w, "npm", &numbered(20));
    assert_eq!(update(&w).0, 0);
    // 18 of 20 is within 10%: accepted.
    publish(&w, "npm", &numbered(18));
    let (code, out, _) = update(&w);
    assert_eq!(code, 0, "{out}");
    // 17 is within 10% of the 18 now loaded, but not of the 20 the index has held.
    publish(&w, "npm", &numbered(17));
    let (code, out, _) = update(&w);
    assert_eq!(code, 2, "{out}");
    assert!(
        out.contains("npm: kept-previous: export has 17 entries, fewer than 90% of the 20 this index has held"),
        "{out}"
    );
    assert_eq!(advisories(&w), ["GHSA-test-2017"]);
}

#[test]
fn an_export_with_unreadable_records_does_not_erase_the_largest_size_held() {
    let w = world(&lock(&[("pkg17", "1.0.0")]));
    publish(&w, "npm", &numbered(20));
    assert_eq!(update(&w).0, 0);
    // The same 20 plus one record nested too deep to read.
    let mut entries: Vec<(String, Vec<u8>)> = (0..20)
        .map(|k| {
            let id = format!("GHSA-test-2{k:03}");
            let body = record(npm(
                &id,
                &format!("pkg{k}"),
                json!([{"introduced":"0"},{"fixed":"2.0.0"}]),
            ));
            (format!("{id}.json"), body)
        })
        .collect();
    entries.push((
        "deep.json".to_owned(),
        format!("{}{}", "[".repeat(100), "]".repeat(100)).into_bytes(),
    ));
    let named: Vec<(&str, Vec<u8>)> = entries
        .iter()
        .map(|(n, b)| (n.as_str(), b.clone()))
        .collect();
    publish(&w, "npm", &zip_of(&named));
    let (code, out, _) = update(&w);
    assert_eq!(code, 2, "{out}");
    assert!(
        out.contains("npm: updated-with-unreadable-records"),
        "{out}"
    );
    // 5 is far below the 20 the index has held.
    publish(&w, "npm", &numbered(5));
    let (code, out, _) = update(&w);
    assert_eq!(code, 2, "{out}");
    assert!(
        out.contains("npm: kept-previous: export has 5 entries, fewer than 90% of the 20 this index has held"),
        "{out}"
    );
    // The kept index is the partly unreadable one, so the scan stays unknown, never clean.
    let (code, result) = scan_json(&w, &["--offline-db"], &[]);
    assert_eq!(code, 2);
    assert!(
        errors(&result).contains("1 records in the npm export could not be read"),
        "{}",
        errors(&result)
    );
}

#[test]
fn a_first_install_far_smaller_than_a_complete_export_is_refused() {
    let w = world(&lock(&[("example", "1.2.3")]));
    publish(&w, "npm", &zip_of(&good_npm()));
    let mirror = w.mirror.to_string_lossy().into_owned();
    let args = ["db", "update", "--ecosystem", "npm", "--from", &mirror];
    let (code, out, _) = vorda(&w, &args, &[("VORDA_ADVISORY_DB_MIN_ENTRIES", "")]);
    assert_eq!(code, 2, "{out}");
    assert!(
        out.contains("npm: kept-previous: export has 3 entries, fewer than the 115000 a complete npm export holds"),
        "{out}"
    );
    let (code, _, err) = vorda(&w, &["scan", "--offline-db", "--json"], &[]);
    assert_eq!(code, 2);
    let error: Value = serde_json::from_str(&err).unwrap();
    assert_eq!(error["status"], "unknown");
    assert!(error["error"].as_str().unwrap().contains("vorda db update"));
    // A small private mirror sets its own floor.
    let (code, out, _) = vorda(&w, &args, &[("VORDA_ADVISORY_DB_MIN_ENTRIES", "3")]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(advisories(&w), ["CVE-2099-0001"]);
}

#[test]
fn db_help_states_what_update_checks_and_what_it_cannot() {
    let w = world(&lock(&[]));
    let (code, out, _) = vorda(&w, &["db", "--help"], &[]);
    assert_eq!(code, 0);
    assert!(!out.contains("only when the new one is complete"), "{out}");
    for needed in [
        "OSV exports carry no completeness marker",
        "90% of the most entries",
        "VORDA_ADVISORY_DB_MIN_ENTRIES",
        "exits 2",
    ] {
        assert!(out.contains(needed), "missing {needed:?}:\n{out}");
    }
}

#[test]
fn db_update_takes_an_ecosystem_name_in_any_case() {
    let w = world(&lock(&[("example", "1.2.3")]));
    publish(&w, "npm", &zip_of(&good_npm()));
    let mirror = w.mirror.to_string_lossy().into_owned();
    let (code, out, err) = vorda(
        &w,
        &["db", "update", "--ecosystem", "NPM", "--from", &mirror],
        &[],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(out.contains("npm: updated"), "{out}");
}

#[test]
fn findings_win_over_files_not_checked_and_an_empty_folder_has_nothing_to_scan() {
    let w = world(&lock(&[("example", "1.2.3")]));
    publish(&w, "npm", &zip_of(&good_npm()));
    assert_eq!(update(&w).0, 0);
    let pubspec = w.root.join("pubspec.lock");
    fs::write(&pubspec, "packages: {}\n").unwrap();
    let not_covered =
        |result: &Value| {
            result["errors"].as_array().unwrap().iter().any(|e| {
                e["not_covered"] == true && e["error"].to_string().contains("pubspec.lock")
            })
        };
    let (code, result) = scan_json(&w, &["--offline-db"], &[]);
    assert_eq!(
        (code, &result["status"]),
        (3, &json!("vulnerable")),
        "{result}"
    );
    assert!(not_covered(&result), "{result}");

    // With no findings, the same file not checked could hide one: unknown until excluded.
    fs::write(
        w.root.join("package-lock.json"),
        lock(&[("other", "2.0.0")]),
    )
    .unwrap();
    let (code, result) = scan_json(&w, &["--offline-db"], &[]);
    assert_eq!(
        (code, &result["status"]),
        (2, &json!("unknown")),
        "{result}"
    );
    assert!(not_covered(&result), "{result}");
    let pubspec = pubspec.to_string_lossy().into_owned();
    let (code, result) = scan_json(&w, &["--offline-db", "--exclude", &pubspec], &[]);
    assert_eq!(
        (code, &result["status"]),
        (0, &json!("no-known-findings")),
        "{result}"
    );
    assert_eq!(result["excluded"], json!([pubspec]));

    let empty = w.root.join("scripts-only");
    fs::create_dir(&empty).unwrap();
    fs::write(empty.join("run.sh"), "echo hi\n").unwrap();
    let empty = empty.to_string_lossy().into_owned();
    let (code, out, err) = vorda(
        &w,
        &["scan", "--offline-db", "--root", &empty, "--json"],
        &[],
    );
    let result: Value = serde_json::from_str(&out).unwrap_or_else(|_| panic!("{out}\n{err}"));
    assert_eq!(
        (code, &result["status"]),
        (0, &json!("no-known-findings")),
        "{result}"
    );
    assert_eq!(
        (result["packages"].clone(), result["errors"].clone()),
        (json!([]), json!([]))
    );

    // A source asked for by name that finds nothing proves nothing: still unknown.
    let apps = w.root.join("no-apps");
    fs::create_dir(&apps).unwrap();
    let apps = apps.to_string_lossy().into_owned();
    let (code, out, err) = vorda(
        &w,
        &[
            "scan",
            "--offline-db",
            "--root",
            &empty,
            "--installed-root",
            &apps,
            "--json",
        ],
        &[],
    );
    let result: Value = serde_json::from_str(&out).unwrap_or_else(|_| panic!("{out}\n{err}"));
    assert_eq!(
        (code, &result["status"]),
        (2, &json!("unknown")),
        "{result}"
    );
}

#[test]
fn an_advisory_title_is_shown_but_a_new_title_never_reports_the_finding_as_changed() {
    let w = world(&lock(&[("example", "1.2.3")]));
    publish(&w, "npm", &zip_of(&good_npm()));
    assert_eq!(update(&w).0, 0);
    let (code, first) = scan_json(&w, &["--offline-db"], &[]);
    assert_eq!(code, 3, "{first}");

    let mut titled = good_npm();
    let mut record: Value = serde_json::from_slice(&titled[0].1).unwrap();
    record["summary"] = json!("example is unmaintained");
    record["modified"] = json!("2099-02-01T00:00:00Z");
    titled[0].1 = serde_json::to_vec(&record).unwrap();
    publish(&w, "npm", &zip_of(&titled));
    assert_eq!(update(&w).0, 0);
    let (code, second) = scan_json(&w, &["--offline-db"], &[]);
    assert_eq!(code, 3, "{second}");
    assert!(
        second["findings"]
            .to_string()
            .contains("example is unmaintained"),
        "{second}"
    );
    let (_, out, err) = vorda(
        &w,
        &["mail", "list", "--reader", "t", "--limit", "100"],
        &[],
    );
    let mail: Value = serde_json::from_str(&out).unwrap_or_else(|_| panic!("{out}\n{err}"));
    assert!(
        mail.as_array()
            .unwrap()
            .iter()
            .all(|m| m["kind"] != "changed"),
        "{mail}"
    );
}

#[test]
fn every_dashboard_page_shows_the_saved_partial_coverage() {
    use vorda::surfaces::dashboard::{data, views};
    let w = world(&lock(&[("other", "2.0.0")]));
    publish(&w, "npm", &zip_of(&good_npm()));
    assert_eq!(update(&w).0, 0);
    let pages = |w: &World| {
        let snapshot = data::snapshot(&w.state, vorda::store::now(), None).unwrap();
        let page =
            |screen, filter| views::render(&snapshot, screen, "", filter, "", "", false).unwrap();
        [
            page("overview", ""),
            page("findings", "coverage"),
            page("inventory", ""),
        ]
    };
    assert_eq!(scan_json(&w, &["--offline-db"], &[]).0, 0);
    let [overview, coverage, inventory] = pages(&w);
    assert!(overview.contains("Nothing needs attention"), "{overview}");
    assert!(coverage.contains("Coverage is complete"), "{coverage}");
    assert!(inventory.contains("Coverage complete"), "{inventory}");

    // A named project with an unchecked lockfile is unknown, so the gap comes from an inventory file.
    let file = w.root.join("inventory.json");
    let package = |name: &str, ecosystem: &str| json!({"name":name,"version":"2.0.0","ecosystem":ecosystem,"path":"inventory","scope":"installed"});
    let observed = vorda::store::now();
    fs::write(
        &file,
        json!({"status":"complete","observed":observed,"packages":[package("other", "npm"), package("acme-rack", "Bitnami")]})
            .to_string(),
    )
    .unwrap();
    let file = file.to_string_lossy().into_owned();
    assert_eq!(
        scan_json(&w, &["--offline-db", "--inventory-file", &file], &[]).0,
        0
    );
    let [overview, coverage, inventory] = pages(&w);
    let reason = "1 package not assessed: offline-db:Bitnami";
    assert!(
        overview.contains("Scan coverage is incomplete"),
        "{overview}"
    );
    for page in [&overview, &coverage, &inventory] {
        assert!(page.contains(reason), "{page}");
    }
    assert!(!coverage.contains("Coverage is complete"), "{coverage}");
    assert!(
        !inventory.contains("Coverage complete") && inventory.contains("Not assessed (1)"),
        "{inventory}"
    );
}

#[test]
fn an_excluded_scan_never_closes_full_scan_findings_and_a_missed_exclude_is_only_warned() {
    let w = world(&lock(&[("example", "1.2.3")]));
    publish(&w, "npm", &zip_of(&good_npm()));
    assert_eq!(update(&w).0, 0);
    let sub = w.root.join("sub");
    fs::create_dir(&sub).unwrap();
    fs::write(sub.join("package-lock.json"), lock(&[("example", "1.2.3")])).unwrap();
    let (code, full) = scan_json(&w, &["--offline-db"], &[]);
    assert_eq!(code, 3, "{full}");

    // The root lockfile is fixed; the excluded one is not read, so its finding stays open.
    fs::write(
        w.root.join("package-lock.json"),
        lock(&[("example", "1.2.4")]),
    )
    .unwrap();
    let sub = sub.to_string_lossy().into_owned();
    // Another spelling of the same path still counts as reached and is listed once.
    let spelled = format!("{sub}/");
    let (code, result) = scan_json(&w, &["--offline-db", "--exclude", &spelled], &[]);
    assert_eq!(code, 0, "{result}");
    assert_eq!(result["excluded"], json!([sub]));
    assert_ne!(result["scan_scope"], full["scan_scope"]);
    let (_, out, err) = vorda(
        &w,
        &["mail", "list", "--reader", "t", "--limit", "100"],
        &[],
    );
    let mail: Value = serde_json::from_str(&out).unwrap_or_else(|_| panic!("{out}\n{err}"));
    let excluded: Vec<&Value> = mail
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| {
            m["package"]["path"]
                .as_str()
                .is_some_and(|p| p.starts_with(&sub))
        })
        .collect();
    assert!(!excluded.is_empty(), "{mail}");
    assert!(
        excluded
            .iter()
            .all(|m| m["kind"] != "closed" && m["state"] == "open"),
        "{mail}"
    );

    // An --exclude that matches nothing leaves nothing out: warned, not listed, full scope.
    fs::write(
        w.root.join("package-lock.json"),
        lock(&[("example", "1.2.3")]),
    )
    .unwrap();
    let missing = w.root.join("no-such-dir").to_string_lossy().into_owned();
    let root = w.root.to_string_lossy().into_owned();
    let (code, out, err) = vorda(
        &w,
        &[
            "scan",
            "--offline-db",
            "--root",
            &root,
            "--exclude",
            &missing,
            "--json",
        ],
        &[],
    );
    let result: Value = serde_json::from_str(&out).unwrap_or_else(|_| panic!("{out}\n{err}"));
    assert_eq!(code, 3, "{result}");
    assert_eq!(result["excluded"], Value::Null, "{result}");
    assert_eq!(result["scan_scope"], full["scan_scope"]);
    assert!(
        err.lines()
            .any(|l| l.starts_with("Warning:") && l.contains(&missing)),
        "{err}"
    );
}

#[test]
fn the_summary_counts_packages_checked_not_packages_found() {
    let w = world(&lock(&[("other", "2.0.0")]));
    publish(&w, "npm", &zip_of(&good_npm()));
    assert_eq!(update(&w).0, 0);
    let root = w.root.to_string_lossy().into_owned();
    let inventory = w.state.with_extension("inventory.json");
    let file = inventory.to_string_lossy().into_owned();
    let text = |extra: &[&str]| {
        let mut args = vec!["scan", "--offline-db", "--root", &root];
        args.extend(extra);
        vorda(&w, &args, &[]).1
    };
    assert!(
        text(&[]).starts_with("Vorda scan: no-known-findings, 1 package checked\n"),
        "{}",
        text(&[])
    );

    // No offline index covers Bitnami, so its package is listed, not checked.
    fs::write(
        &inventory,
        json!({"status":"complete","observed":vorda::store::now(),"packages":[
            {"name":"other","version":"2.0.0","ecosystem":"npm","path":"inventory","scope":"installed"},
            {"name":"acme-rack","version":"2.0.0","ecosystem":"Bitnami","path":"inventory","scope":"installed"}
        ]})
        .to_string(),
    )
    .unwrap();
    let out = text(&["--inventory-file", &file]);
    assert!(
        out.starts_with("Vorda scan: no-known-findings, 1 of 2 packages checked, 1 not assessed\n"),
        "{out}"
    );
    assert!(
        out.lines()
            .any(|l| l.starts_with("Not assessed: Bitnami (1). --online")),
        "{out}"
    );
    let (_, result) = scan_json(&w, &["--offline-db", "--inventory-file", &file], &[]);
    assert_eq!(
        result["ecosystems"],
        json!({
            "Bitnami": {"found": 1, "assessed": 0, "not_assessed": 1},
            "npm": {"found": 1, "assessed": 1, "not_assessed": 0},
        }),
        "{result}"
    );
}

#[test]
fn what_offline_mode_cannot_assess_is_listed_and_never_makes_the_scan_unknown() {
    let w = world(&lock(&[("other", "2.0.0")]));
    publish(&w, "npm", &zip_of(&good_npm()));
    assert_eq!(update(&w).0, 0);
    let observed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    let package = |name: &str, version: &str, ecosystem: &str| json!({"name":name,"version":version,"ecosystem":ecosystem,"path":"inventory","scope":"installed"});
    let file = w.root.join("inventory.json");
    fs::write(
        &file,
        json!({"status":"complete","observed":observed,"packages":[
            package("other", "2.0.0", "npm"),
            package("acme-rack", "2.0.0", "Bitnami"),
            package("bash", "5.2.037-1", "Arch Linux"),
            package("tool", "1.0", "Homebrew"),
            package("app", "unknown", "npm"),
        ]})
        .to_string(),
    )
    .unwrap();
    let file = file.to_string_lossy().into_owned();
    let (code, result) = scan_json(&w, &["--offline-db", "--inventory-file", &file], &[]);
    assert_eq!(
        (code, &result["status"], &result["errors"]),
        (0, &json!("no-known-findings"), &json!([])),
        "{result}"
    );
    let listed: Vec<(&str, Value)> = result["not_assessed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| (n["source"].as_str().unwrap(), n["packages"].clone()))
        .collect();
    assert_eq!(
        listed,
        vec![
            ("arch", json!([])),
            ("coverage:Homebrew", json!(["tool 1.0"])),
            ("coverage:version", json!(["app"])),
            ("offline-db:Bitnami", json!(["acme-rack 2.0.0"])),
        ],
        "{result}"
    );
    // Nothing unassessed counts as checked, so saved findings are never retired by it.
    assert_eq!(result["coverage_evidence"]["status"], "partial");
    assert_eq!(
        result["ecosystems"]["Arch Linux"],
        json!({"found": 1, "assessed": 0, "not_assessed": 1}),
        "{result}"
    );

    let root = w.root.to_string_lossy().into_owned();
    let (code, out, _) = vorda(
        &w,
        &[
            "scan",
            "--offline-db",
            "--root",
            &root,
            "--inventory-file",
            &file,
        ],
        &[],
    );
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("(4):\n"), "{out}");
    assert!(out.contains("\n  coverage:Homebrew: "), "{out}");
}

#[test]
fn a_strict_action_fails_and_skips_upload_when_an_ecosystem_index_is_missing() {
    let w = world(&lock(&[("other", "2.0.0")]));
    publish(&w, "npm", &zip_of(&good_npm()));
    assert_eq!(update(&w).0, 0);
    let (sarif, outputs) = (
        w.state.with_extension("sarif"),
        w.state.with_extension("out"),
    );
    let action = |fail: &str| {
        fs::write(&outputs, "").unwrap();
        let root = w.root.to_string_lossy().into_owned();
        let (code, out, err) = vorda(
            &w,
            &["action-scan"],
            &[
                ("VORDA_PATH", &format!("'{root}'")),
                ("VORDA_ADVISORY_INPUT", "offline-db"),
                ("VORDA_SARIF", &sarif.to_string_lossy()),
                ("GITHUB_OUTPUT", &outputs.to_string_lossy()),
                ("VORDA_FAIL", fail),
            ],
        );
        (code, out + &err, fs::read_to_string(&outputs).unwrap())
    };

    let (code, out, written) = action("true");
    assert_eq!(
        (code, written.as_str()),
        (
            0,
            "status=no-known-findings\nfindings=0\ncoverage=complete\nnot-assessed=0\n"
        ),
        "{out}"
    );

    fs::write(
        w.root.join("packages.lock.json"),
        r#"{"version":1,"dependencies":{"net8.0":{"Acme.Rack":{"type":"Direct","resolved":"2.0.0"}}}}"#,
    )
    .unwrap();
    // A lockfile whose ecosystem index was not downloaded is unknown; the annotation names it.
    let (code, out, written) = action("true");
    assert_eq!(code, 2, "{out}");
    assert!(
        written.starts_with("status=unknown\n")
            && written.contains("coverage=partial\nnot-assessed=0\n"),
        "{written}"
    );
    assert!(
        out.lines()
            .any(|l| l.starts_with("::error title=vorda::Scan incomplete")),
        "{out}"
    );
    assert!(
        out.lines().any(|l| l.starts_with("vorda scan error:")
            && l.contains("offline-db:NuGet")
            && l.contains("vorda db update")),
        "{out}"
    );

    let (code, out, written) = action("false");
    assert_eq!(code, 0, "{out}");
    assert!(written.contains("coverage=partial\n"), "{written}");
    assert!(out.contains("::warning title=vorda::"), "{out}");
}

/// The exit-code truth table in docs/github-action.md, one row per case.
#[test]
fn every_exit_code_row_holds_for_the_cli_and_the_strict_action() {
    let w = world(&lock(&[("other", "2.0.0")]));
    publish(&w, "npm", &zip_of(&good_npm()));
    assert_eq!(update(&w).0, 0);
    let root = w.root.to_string_lossy().into_owned();
    let (sarif, outputs) = (
        w.state.with_extension("sarif"),
        w.state.with_extension("out"),
    );
    let (lockfile, nuget, requirements, manifest) = (
        w.root.join("package-lock.json"),
        w.root.join("packages.lock.json"),
        w.root.join("requirements.txt"),
        w.root.join("package.json"),
    );
    let (clean, vulnerable) = (lock(&[("other", "2.0.0")]), lock(&[("example", "1.2.3")]));
    let empty = lock(&[]);
    let dotnet = Some((
        &nuget,
        r#"{"version":1,"dependencies":{"net8.0":{"Acme.Rack":{"type":"Direct","resolved":"2.0.0"}}}}"#,
    ));
    let unpinned = Some((&requirements, "requests\n"));
    let no_dependencies = Some((&manifest, "{\"name\":\"empty\"}"));
    // case, package-lock.json, second file -> scan exit, status, coverage_evidence.status,
    // strict Action exit, Action coverage output, an annotation the strict Action prints
    #[rustfmt::skip]
    let rows = [
        // First: later, an earlier row's saved finding survives the unreadable "error" row,
        // so removing its package-lock.json is observed evidence and coverage reads complete.
        ("nothing to scan", None, None, 0, "no-known-findings", "partial", 2, "partial", "::error title=vorda::Nothing to scan"),
        ("clean", Some(clean.as_str()), None, 0, "no-known-findings", "complete", 0, "complete", "vorda: no-known-findings"),
        ("finding", Some(vulnerable.as_str()), None, 3, "vulnerable", "complete", 1, "complete", "vorda: vulnerable"),
        ("finding with gaps", Some(vulnerable.as_str()), dotnet, 3, "vulnerable", "partial", 1, "partial", "::warning title=vorda::Findings reported, but some files"),
        ("finding with an unchecked file", Some(vulnerable.as_str()), unpinned, 3, "vulnerable", "partial", 1, "partial", "::warning title=vorda::Findings reported, but some files"),
        ("error", Some("{"), None, 2, "unknown", "partial", 2, "partial", "::error title=vorda::Scan incomplete"),
        // Not a table row: a lockfile that lists no packages was read, so it is not "nothing to scan".
        ("empty lockfile", Some(empty.as_str()), no_dependencies, 0, "no-known-findings", "complete", 0, "complete", "vorda: no-known-findings"),
    ];
    for (case, npm_lock, other, exit, status, evidence, action_exit, coverage, note) in rows {
        for path in [&lockfile, &nuget, &requirements, &manifest] {
            let _ = fs::remove_file(path);
        }
        if let Some(text) = npm_lock {
            fs::write(&lockfile, text).unwrap();
        }
        if let Some((path, text)) = other {
            fs::write(path, text).unwrap();
        }
        let (code, result) = scan_json(&w, &["--offline-db"], &[]);
        assert_eq!(
            (
                code,
                result["status"].as_str(),
                result["coverage_evidence"]["status"].as_str()
            ),
            (exit, Some(status), Some(evidence)),
            "{case}: {result}"
        );
        for strict in ["true", "false"] {
            fs::write(&outputs, "").unwrap();
            let (code, out, err) = vorda(
                &w,
                &["action-scan"],
                &[
                    ("VORDA_PATH", &format!("'{root}'")),
                    ("VORDA_ADVISORY_INPUT", "offline-db"),
                    ("VORDA_SARIF", &sarif.to_string_lossy()),
                    ("GITHUB_OUTPUT", &outputs.to_string_lossy()),
                    ("VORDA_FAIL", strict),
                ],
            );
            let written = fs::read_to_string(&outputs).unwrap();
            // Report only passes every row.
            let expected = if strict == "true" { action_exit } else { 0 };
            assert_eq!(code, expected, "{case} strict={strict}: {out}{err}");
            assert!(
                written.starts_with(&format!("status={status}\n"))
                    && written.contains(&format!("coverage={coverage}\n")),
                "{case} strict={strict}: {written}"
            );
            if strict == "false" {
                assert_eq!(
                    out.contains("::warning title=vorda::"),
                    coverage == "partial",
                    "{case} report only: {out}"
                );
            } else {
                assert!(out.contains(note), "{case}: {out}");
                assert_eq!(
                    out.contains("Nothing to scan"),
                    case == "nothing to scan",
                    "{case}: {out}"
                );
            }
        }
    }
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

#[test]
fn compiled_requirements_are_complete_offline_but_plain_inputs_are_partial() {
    let w = world(&lock(&[]));
    fs::remove_file(w.root.join("package-lock.json")).unwrap();
    let advisory = json!({"id":"PYSEC-test-frozen","modified":"2099-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"PyPI","name":"django"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2"}]}]}]});
    publish(
        &w,
        "PyPI",
        &zip_of(&[("PYSEC-test-frozen.json", record(advisory))]),
    );
    let mirror = w.mirror.to_string_lossy().into_owned();
    assert_eq!(
        vorda(
            &w,
            &["db", "update", "--ecosystem", "PyPI", "--from", &mirror],
            &[]
        )
        .0,
        0
    );
    for text in [
        include_str!("fixtures/python-frozen/compiled-hash.txt"),
        "# compiled\nDjango==2.2 \\\n    --hash=sha256:abc\n",
    ] {
        fs::write(w.root.join("requirements.txt"), text).unwrap();
        let (code, result) = scan_json(&w, &["--offline-db"], &[]);
        assert_eq!(code, 0, "{result}");
        assert_eq!(result["errors"], json!([]));
        assert_eq!(result["coverage_evidence"]["status"], "complete");
    }
    for text in [
        include_str!("fixtures/python-frozen/frozen.txt"),
        "Django == 2.2\n",
        "Django>=2.2\n",
        "--require-hashes\nDjango == 2.2\n",
    ] {
        fs::write(w.root.join("requirements.txt"), text).unwrap();
        let (code, result) = scan_json(&w, &["--offline-db"], &[]);
        assert_eq!(code, 2, "{result}");
        assert_eq!(result["coverage_evidence"]["status"], "partial");
    }
}

// Use the same on-disk inputs for the scan, its text summary, the Action and both dashboard views.
const SAMPLE_DIRS: [&str; 10] = [
    "test",
    "Tests",
    "testdata",
    "web/__tests__",
    "__fixtures__",
    "fixtures",
    "app/example",
    "EXAMPLES",
    "benchmark",
    "Benchmarks/nested",
];

fn coverage_world(vulnerable: bool, skipped: usize) -> World {
    let version = if vulnerable { "1.2.3" } else { "1.2.4" };
    let w = world(&lock(&[("example", version)]));
    publish(&w, "npm", &zip_of(&good_npm()));
    assert_eq!(update(&w).0, 0);
    for dir in &SAMPLE_DIRS[..skipped] {
        fs::create_dir_all(w.root.join(dir)).unwrap();
        fs::write(w.root.join(dir).join("package-lock.json"), "{").unwrap();
    }
    w
}

#[test]
fn coverage_matrix_action_requires_complete_input_even_with_no_scan_errors() {
    for skipped in [0, 1, 2, 5, 10] {
        for vulnerable in [false, true] {
            let w = coverage_world(vulnerable, skipped);
            let status = if vulnerable {
                "vulnerable"
            } else {
                "no-known-findings"
            };
            let coverage = if skipped == 0 { "complete" } else { "partial" };
            let (code, result) = scan_json(&w, &["--offline-db"], &[]);
            assert_eq!(code, if vulnerable { 3 } else { 0 }, "{result}");
            assert_eq!(result["coverage_evidence"]["status"], coverage);
            assert_eq!(result["errors"], json!([]));
            let root = w.root.to_string_lossy();
            let outputs = w.state.with_extension("out");
            let sarif = w.state.with_extension("sarif");
            for strict in [false, true] {
                fs::write(&outputs, "").unwrap();
                let (exit, out, err) = vorda(
                    &w,
                    &["action-scan"],
                    &[
                        ("VORDA_PATH", &format!("'{root}'")),
                        ("VORDA_ADVISORY_INPUT", "offline-db"),
                        ("VORDA_SARIF", &sarif.to_string_lossy()),
                        ("GITHUB_OUTPUT", &outputs.to_string_lossy()),
                        ("VORDA_FAIL", if strict { "true" } else { "false" }),
                    ],
                );
                let written = fs::read_to_string(&outputs).unwrap();
                assert_eq!(
                    written,
                    format!(
                        "status={status}\nfindings={}\ncoverage={coverage}\nnot-assessed=0\n",
                        usize::from(vulnerable)
                    ),
                    "{out}{err}"
                );
                let expected = if !strict {
                    0
                } else if vulnerable {
                    1
                } else if skipped > 0 {
                    2
                } else {
                    0
                };
                assert_eq!(exit, expected, "{written}{out}{err}");
                if skipped > 0 {
                    assert!(out.contains("no SARIF") && out.contains("skipped"), "{out}");
                    assert_eq!(out.contains("so this is not a pass"), strict, "{out}");
                }
            }
            let (_, summary, _) = vorda(&w, &["scan", "--offline-db", "--root", &root], &[]);
            assert_eq!(
                summary.contains("Partial coverage"),
                skipped > 0,
                "{summary}"
            );
        }
    }
    assert!(include_str!("../../action.yml").contains("steps.scan.outputs.coverage == 'complete'"));
}

fn dashboard_coverage(w: &World, skipped: usize) {
    use vorda::surfaces::dashboard::{data, views};
    let snapshot = data::snapshot(&w.state, vorda::store::now(), None).unwrap();
    let page =
        |screen, filter| views::render(&snapshot, screen, "", filter, "", "", false).unwrap();
    let (overview, coverage) = (page("overview", ""), page("findings", "coverage"));
    assert_eq!(overview.contains("Nothing needs attention"), skipped == 0);
    assert_eq!(coverage.contains("Coverage is complete"), skipped == 0);
    let state = if skipped == 0 { "ok" } else { "partial" };
    for item in ["projects", "hosts"] {
        assert_eq!(snapshot[item][0]["scan"], state, "{item}");
    }
    if skipped > 0 {
        let why = format!(
            "{skipped} file{} skipped",
            if skipped == 1 { "" } else { "s" }
        );
        assert!(overview.contains(&why) && coverage.contains(&why), "{why}");
        assert!(coverage.contains("--json"));
    }
}

#[test]
fn coverage_matrix_dashboard_remembers_skipped_files_until_a_full_rescan() {
    let w = coverage_world(false, 10);
    for skipped in (0..=10).rev() {
        assert_eq!(scan_json(&w, &["--offline-db"], &[]).0, 0);
        dashboard_coverage(&w, skipped);
        if skipped > 0 {
            fs::remove_file(
                w.root
                    .join(SAMPLE_DIRS[skipped - 1])
                    .join("package-lock.json"),
            )
            .unwrap();
        }
    }
}

#[test]
fn coverage_matrix_older_scan_uses_its_own_checkpoint() {
    let w = coverage_world(false, 1);
    assert_eq!(scan_json(&w, &["--offline-db"], &[]).0, 0);
    let db = rusqlite::Connection::open(w.state.join("mail.db")).unwrap();
    db.execute_batch("CREATE TABLE legacy AS SELECT host,started,finished,status,seconds,findings,errors,scan_scope,not_assessed FROM scans;
                      DROP TABLE scans; ALTER TABLE legacy RENAME TO scans;").unwrap();
    db.execute("UPDATE assessment_checkpoints SET payload=json_remove(payload, '$.coverage_evidence.skipped_files', '$.coverage_evidence.reason', '$.coverage_evidence.counts', '$.coverage_evidence.package_outcomes')", []).unwrap();
    dashboard_coverage(&w, 1);
    assert_eq!(scan_json(&w, &["--offline-db"], &[]).0, 0);
    db.execute("DELETE FROM assessment_checkpoints", [])
        .unwrap();
    dashboard_coverage(&w, 1);
}

fn saved_paths(w: &World) -> Vec<std::path::PathBuf> {
    let db = rusqlite::Connection::open(w.state.join("mail.db")).unwrap();
    let mut stmt = db.prepare("SELECT DISTINCT json_extract(payload,'$.record.path') FROM asset_observations ORDER BY 1").unwrap();
    stmt.query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .map(|r| r.unwrap().into())
        .collect()
}

#[test]
fn coverage_matrix_only_proven_removals_retire_during_partial_discovery() {
    let w = coverage_world(false, 0);
    let mut saved = vec![w.root.join("package-lock.json")];
    for dir in SAMPLE_DIRS {
        let path = w.root.join(dir).join("package-lock.json");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::copy(&saved[0], &path).unwrap();
        saved.push(path);
    }
    for (name, version) in [("flagged", "1.2.3"), ("clean", "1.2.4")] {
        fs::create_dir(w.root.join(name)).unwrap();
        fs::write(
            w.root.join(name).join("package-lock.json"),
            lock(&[("example", version)]),
        )
        .unwrap();
    }
    assert_eq!(scan_json(&w, &["--offline-db"], &[]).0, 3);
    assert_eq!(saved_paths(&w).len(), saved.len() + 2);
    for name in ["flagged", "clean"] {
        fs::remove_file(w.root.join(name).join("package-lock.json")).unwrap();
    }
    for path in &saved[1..] {
        fs::write(path, "{").unwrap();
    }
    let (exit, result) = scan_json(&w, &["--offline-db"], &[]);
    assert_eq!(exit, 0);
    assert_eq!(result["coverage_evidence"]["status"], "partial");
    saved.sort();
    assert_eq!(saved_paths(&w), saved);
    assert!(vorda::store::Store::open(&w.state)
        .unwrap()
        .active()
        .unwrap()
        .is_empty());
    for path in saved {
        fs::remove_file(path).unwrap();
    }
    let (_, empty) = scan_json(&w, &["--offline-db"], &[]);
    assert_eq!(empty["coverage_evidence"]["status"], "complete");
    assert!(saved_paths(&w).is_empty());
}

#[test]
fn coverage_matrix_excluded_absent_and_completed_paths_keep_full_scan_findings() {
    let w = coverage_world(true, 0);
    let sub = w.root.join("sub");
    for dir in SAMPLE_DIRS {
        let child = sub.join(dir);
        fs::create_dir_all(&child).unwrap();
        fs::copy(
            w.root.join("package-lock.json"),
            child.join("package-lock.json"),
        )
        .unwrap();
    }
    let active = || {
        vorda::store::Store::open(&w.state)
            .unwrap()
            .active()
            .unwrap()
            .len()
    };
    assert_eq!(scan_json(&w, &["--offline-db"], &[]).0, 3);
    assert_eq!(active(), 11);
    for dir in SAMPLE_DIRS {
        fs::remove_file(sub.join(dir).join("package-lock.json")).unwrap();
    }
    fs::write(
        w.root.join("package-lock.json"),
        lock(&[("example", "1.2.4")]),
    )
    .unwrap();
    let (_, partial) = scan_json(
        &w,
        &["--offline-db", "--exclude", &sub.to_string_lossy()],
        &[],
    );
    assert!(!partial["coverage_evidence"]["observations"]
        .to_string()
        .contains("observed-removal"));
    assert_eq!(active(), 11);
    assert_eq!(scan_json(&w, &["--offline-db"], &[]).0, 0);
    assert_eq!(active(), 0);
}

#[test]
fn coverage_matrix_scoped_recheck_of_the_same_asset_cannot_close_another_scope() {
    let w = coverage_world(true, 0);
    fs::create_dir(w.root.join("sub")).unwrap();
    assert_eq!(scan_json(&w, &["--offline-db"], &[]).0, 3);
    let sub = w.root.join("sub");
    // Seeing the same key in a narrower scan must not transfer closure rights.
    assert_eq!(
        scan_json(
            &w,
            &["--offline-db", "--exclude", &sub.to_string_lossy()],
            &[]
        )
        .0,
        3
    );
    withdraw_example(&w);
    let (_, result) = scan_json(
        &w,
        &[
            "--offline-db",
            "--exclude",
            &w.root.join("sub").to_string_lossy(),
        ],
        &[],
    );
    assert_eq!(result["findings"], json!([]));
    let active = || {
        vorda::store::Store::open(&w.state)
            .unwrap()
            .active()
            .unwrap()
            .len()
    };
    assert_eq!(active(), 1);
    assert_eq!(scan_json(&w, &["--offline-db"], &[]).0, 0);
    assert_eq!(active(), 0);
}

#[test]
fn coverage_matrix_counts_each_occurrence_only_after_a_successful_lookup() {
    let w = coverage_world(false, 0);
    for dir in SAMPLE_DIRS {
        let path = w.root.join(dir);
        fs::create_dir_all(&path).unwrap();
        fs::copy(
            w.root.join("package-lock.json"),
            path.join("package-lock.json"),
        )
        .unwrap();
    }
    for (mode, expected, checked, text) in [
        ("--online", 2, 0, "0 of 11 packages checked"),
        ("--offline-db", 0, 11, "11 packages checked"),
    ] {
        let (code, result) = scan_json(&w, &[mode], &[]);
        assert_eq!(code, expected);
        assert_eq!(result["ecosystems"]["npm"]["assessed"], checked);
        let outcomes = &result["coverage_evidence"]["package_outcomes"];
        assert_eq!(
            outcomes,
            &json!(vec![if checked == 0 { "failed" } else { "checked" }; 11])
        );
        let (_, out, _) = vorda(
            &w,
            &["scan", mode, "--root", &w.root.to_string_lossy()],
            &[],
        );
        assert!(out.lines().next().unwrap().contains(text), "{out}");
    }
}

#[cfg(unix)]
#[test]
fn coverage_matrix_inaccessible_exclusion_is_not_evidence_of_removal() {
    use std::os::unix::fs::PermissionsExt;
    let w = coverage_world(false, 0);
    let path = w.root.join("private");
    fs::create_dir(&path).unwrap();
    let file = path.join("package-lock.json");
    fs::write(&file, lock(&[("example", "1.2.3")])).unwrap();
    assert_eq!(scan_json(&w, &["--offline-db"], &[]).0, 3);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    let (_, result) = scan_json(
        &w,
        &["--offline-db", "--exclude", &path.to_string_lossy()],
        &[],
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(file.exists());
    assert!(!result["coverage_evidence"]["observations"]
        .to_string()
        .contains("observed-removal"));
    assert_eq!(
        vorda::store::Store::open(&w.state)
            .unwrap()
            .active()
            .unwrap()
            .len(),
        1
    );
    fs::remove_file(&file).unwrap();
    // The excluded path itself also disappeared. An unmatched exclude is still a
    // warning, but it cannot turn a previously excluded child into a checked one.
    fs::remove_dir(&path).unwrap();
    let (_, result) = scan_json(
        &w,
        &["--offline-db", "--exclude", &path.to_string_lossy()],
        &[],
    );
    assert!(!result["coverage_evidence"]["observations"]
        .to_string()
        .contains("observed-removal"));
    assert!(saved_paths(&w).contains(&file));
    assert_eq!(result["coverage_evidence"]["reason"], "unverified-paths");
    let (_, summary, _) = vorda(
        &w,
        &[
            "scan",
            "--offline-db",
            "--root",
            &w.root.to_string_lossy(),
            "--exclude",
            &path.to_string_lossy(),
        ],
        &[],
    );
    assert!(
        summary.contains("Partial coverage") && summary.contains("verified"),
        "{summary}"
    );
    assert_eq!(scan_json(&w, &["--offline-db"], &[]).0, 0);
    assert!(!saved_paths(&w).contains(&file));
}

#[test]
fn coverage_matrix_full_scan_protects_a_key_first_seen_with_an_exclusion() {
    let w = coverage_world(true, 0);
    let sub = w.root.join("sub");
    fs::create_dir(&sub).unwrap();
    let sub = sub.to_string_lossy();
    let excluded = ["--offline-db", "--exclude", &sub];
    assert_eq!(scan_json(&w, &excluded, &[]).0, 3);
    let (code, full) = scan_json(&w, &["--offline-db"], &[]);
    assert_eq!(code, 3);
    assert_eq!(full["new_messages"], 0);
    fs::write(
        w.root.join("package-lock.json"),
        lock(&[("example", "1.2.4")]),
    )
    .unwrap();
    assert_eq!(scan_json(&w, &excluded, &[]).0, 0);
    let active = || {
        vorda::store::Store::open(&w.state)
            .unwrap()
            .active()
            .unwrap()
    };
    let open = active();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0]["scan_scope"], full["scan_scope"]);
    assert_eq!(scan_json(&w, &["--offline-db"], &[]).0, 0);
    assert!(active().is_empty());
}

fn withdraw_example(w: &World) {
    let mut withdrawn = good_npm();
    withdrawn[0].1 = record(npm(
        "GHSA-test-0001",
        "example",
        json!([{"introduced":"0"},{"fixed":"1.2.3"}]),
    ));
    publish(w, "npm", &zip_of(&withdrawn));
    let (code, out, err) = update(w);
    assert_eq!(code, 0, "{out}{err}");
}

#[test]
fn scope_matrix_positive_path_evidence_closes_saved_findings() {
    let mut failed = Vec::new();
    for transition in [
        "same",
        "parent",
        "parent-reobserved",
        "child",
        "full-after-exclude",
        "deleted-excluded-dir",
    ] {
        for change in ["fixed", "deleted", "withdrawn"] {
            let mut w = world(&lock(&[("example", "1.2.3")]));
            publish(&w, "npm", &zip_of(&good_npm()));
            assert_eq!(update(&w).0, 0);
            let project = w.root.clone();
            let app = project.join("app");
            let sub = project.join("sub");
            fs::create_dir(&app).unwrap();
            fs::create_dir(&sub).unwrap();
            let file = app.join("package-lock.json");
            fs::rename(project.join("package-lock.json"), &file).unwrap();
            if transition.starts_with("parent") {
                w.root = app.clone();
            }
            let sub_arg = sub.to_string_lossy();
            let full = ["--offline-db"];
            let exclude = ["--offline-db", "--exclude", &sub_arg];
            let first: &[&str] = if transition.contains("exclude") {
                &exclude
            } else {
                &full
            };
            let (exit, initial) = scan_json(&w, first, &[]);
            assert_eq!(exit, 3);
            let key = initial["findings"][0]["key"].as_str().unwrap();
            w.root = if transition == "child" { app } else { project };
            if transition == "parent-reobserved" {
                assert_eq!(scan_json(&w, &full, &[]).0, 3);
            }
            if transition == "deleted-excluded-dir" {
                fs::remove_dir(&sub).unwrap();
            }
            match change {
                "fixed" => fs::write(&file, lock(&[("example", "1.2.4")])).unwrap(),
                "deleted" => fs::remove_file(&file).unwrap(),
                _ => withdraw_example(&w),
            }
            let (exit, checked) = scan_json(&w, &full, &[]);
            assert_eq!(exit, 0, "{transition}/{change}: {checked}");
            assert_eq!(checked["findings"], json!([]));
            let saved = vorda::store::Store::open(&w.state).unwrap();
            let closed: i64 = saved
                .db
                .query_row(
                    "SELECT count(*) FROM messages WHERE key=? AND kind='closed'",
                    [key],
                    |r| r.get(0),
                )
                .unwrap();
            let dashboard =
                vorda::surfaces::dashboard::data::snapshot(&w.state, vorda::store::now(), None)
                    .unwrap();
            if !saved.active().unwrap().is_empty()
                || closed != 1
                || dashboard["projects"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|p| p["open"] != 0)
            {
                failed.push(format!("{transition}/{change}"));
            }
        }
    }
    assert!(failed.is_empty(), "unclosed findings: {failed:?}");
}

fn open_project_findings(w: &World) -> usize {
    vorda::store::Store::open(&w.state)
        .unwrap()
        .active()
        .unwrap()
        .iter()
        .filter(|f| f.get("kind").and_then(Value::as_str) != Some("health"))
        .count()
}

#[test]
fn scope_matrix_only_verified_files_cross_roots() {
    let mut w = coverage_world(true, 0);
    let project = w.root.clone();
    let app = project.join("app");
    fs::create_dir(&app).unwrap();
    let file = app.join("package-lock.json");
    fs::rename(project.join("package-lock.json"), &file).unwrap();
    w.root = app.clone();
    assert_eq!(scan_json(&w, &["--offline-db"], &[]).0, 3);
    w.root = project;
    fs::write(&file, "{").unwrap();
    assert_eq!(scan_json(&w, &["--offline-db"], &[]).0, 2);
    assert_eq!(open_project_findings(&w), 1);
    fs::remove_file(&file).unwrap();
    let excluded = app.to_string_lossy();
    for _ in 0..2 {
        let (_, result) = scan_json(&w, &["--offline-db", "--exclude", &excluded], &[]);
        assert!(!result["coverage_evidence"]["observations"]
            .to_string()
            .contains("observed-removal"));
        assert_eq!(open_project_findings(&w), 1);
        if app.exists() {
            fs::remove_dir(&app).unwrap();
        }
    }
    assert_eq!(scan_json(&w, &["--offline-db"], &[]).0, 0);
    assert_eq!(open_project_findings(&w), 0);
}

#[test]
fn scope_matrix_imported_paths_are_isolated_even_when_they_match_a_project() {
    let w = coverage_world(false, 0);
    let file = w.root.join("package-lock.json");
    let inventory = w.state.with_extension("json");
    let other = w.state.with_extension("other.json");
    let list = |version: &str| {
        json!({"status":"complete","observed":vorda::store::now(),"packages":[
            {"name":"example","version":version,"ecosystem":"npm",
             "scope":"runtime","origin":"project","path":file}
        ]})
        .to_string()
    };
    fs::write(&inventory, list("1.2.3")).unwrap();
    fs::write(&other, list("1.2.4")).unwrap();
    let scan = |input: &std::path::Path| {
        scan_json(
            &w,
            &["--offline-db", "--inventory-file", &input.to_string_lossy()],
            &[],
        )
        .0
    };
    assert_eq!(scan(&inventory), 3);
    assert_eq!(scan(&other), 0);
    assert_eq!(scan_json(&w, &["--offline-db"], &[]).0, 0);
    assert_eq!(open_project_findings(&w), 1);
    fs::write(&inventory, list("1.2.4")).unwrap();
    assert_eq!(scan(&inventory), 0);
    assert_eq!(open_project_findings(&w), 0);
}

#[test]
fn scope_matrix_machine_and_explicit_home_remain_separate() {
    for machine_first in [false, true] {
        let w = coverage_world(true, 0);
        let home = w.root.to_string_lossy();
        let scan = |machine: bool| {
            if machine {
                let (_, out, err) = vorda(
                    &w,
                    &["scan", "--offline-db", "--json"],
                    // Do not mix the host's installed package managers into this fixture.
                    &[("HOME", &home), ("USERPROFILE", &home), ("PATH", &home)],
                );
                let result: Value =
                    serde_json::from_str(&out).unwrap_or_else(|_| panic!("{out}{err}"));
                assert_eq!(result["machine"], true);
                assert!(
                    result["completed_paths"]
                        .to_string()
                        .contains("package-lock.json"),
                    "{}",
                    errors(&result)
                );
            } else {
                scan_json(&w, &["--offline-db"], &[]);
            }
        };
        scan(machine_first);
        assert_eq!(open_project_findings(&w), 1);
        fs::write(
            w.root.join("package-lock.json"),
            lock(&[("example", "1.2.4")]),
        )
        .unwrap();
        scan(!machine_first);
        assert_eq!(open_project_findings(&w), 1);
        scan(machine_first);
        assert_eq!(open_project_findings(&w), 0);
    }
}

#[test]
fn scope_matrix_legacy_project_finding_requires_a_verified_path() {
    let w = coverage_world(true, 0);
    let file = w.root.join("package-lock.json");
    assert_eq!(scan_json(&w, &["--offline-db"], &[]).0, 3);
    let store = vorda::store::Store::open(&w.state).unwrap();
    store
        .db
        .execute(
            "UPDATE findings SET payload=json_remove(payload, '$.scan_scope')",
            [],
        )
        .unwrap();
    drop(store);
    fs::write(&file, lock(&[("example", "1.2.4")])).unwrap();
    scan_json(
        &w,
        &["--offline-db", "--exclude", &file.to_string_lossy()],
        &[],
    );
    assert_eq!(open_project_findings(&w), 1);
    assert_eq!(scan_json(&w, &["--offline-db"], &[]).0, 0);
    assert_eq!(open_project_findings(&w), 0);
}
