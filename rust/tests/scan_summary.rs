// The scan summary as people and programs get it from the real binary. Output that is not a
// terminal (piped plain text, --json, the Action's SARIF and outputs, the delta check) stays
// byte for byte what it was before the terminal summary existed: the scan-cli snapshots were
// written by main's binary. A terminal (a pseudo-terminal from util-linux `script`) gets color
// unless NO_COLOR or TERM=dumb, upgrades proven against every advisory the offline database
// lists for the package, and next steps that are this scan's own commands, run here as printed.
#![cfg(target_os = "linux")]

use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const DEAD: &str = "http://127.0.0.1:9";
const T0: &str = "2099-01-01T00:00:00Z";
const T1: &str = "2099-01-01T00:15:00Z";
const PROJECT: &str = "O'Brien app";
const STATE: &str = "private state";

/// A folder at a fixed path, so the ids a scan derives from paths match main's snapshots; one
/// test at a time holds it (a lock file), and it is removed when the test ends.
struct World {
    root: PathBuf,
    _lock: fs::File,
}

impl World {
    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn zip_of(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, bytes) in entries {
        out.start_file(name.as_str(), zip::write::SimpleFileOptions::default())
            .unwrap();
        out.write_all(bytes).unwrap();
    }
    out.finish().unwrap().into_inner()
}

fn epss_file(rows: &str) -> Vec<u8> {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(
        format!("#model_version:v2026.06.15,score_date:2026-11-27T12:00:25Z\ncve,epss,percentile\n{rows}")
            .as_bytes(),
    )
    .unwrap();
    gz.finish().unwrap()
}

/// The real OSV records the reviews cited, as OSV.dev serves them.
fn real(id: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/osv-upgrade")
        .join(format!("{id}.json"));
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn npm(id: &str, name: &str, events: Value, versions: &[&str]) -> Value {
    json!({"id":id,"modified":T0,"aliases":[],"affected":[{"package":{"ecosystem":"npm","name":name},
        "ranges":[{"type":"SEMVER","events":events}],"versions":versions}]})
}

/// A project locking html-janitor 0.0.1, example 1.2.3, listed 1.0.0 and fresh 1.0.0 and
/// requiring go-guerrilla v1.6.0, an empty folder, and the offline database loaded from a
/// mirror holding the real html-janitor and go-guerrilla records and three made-up ones:
/// example < 1.2.4, and for `listed` A (< 1.1.0, and 1.2.0 listed) and B (< 1.2.0).
fn world() -> World {
    let base = Path::new("/tmp/vorda-scan-summary");
    fs::create_dir_all(base).unwrap();
    let held = fs::File::create(base.join("lock")).unwrap();
    fs2::FileExt::lock_exclusive(&held).unwrap();
    let root = base.join("world");
    if root.exists() {
        fs::remove_dir_all(&root).unwrap();
    }
    fs::create_dir_all(&root).unwrap();
    let w = World { root, _lock: held };
    let root = w.path(PROJECT);
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(w.path("empty")).unwrap();
    fs::create_dir_all(w.path("home")).unwrap();
    lock(&w, "0.0.1");
    fs::write(
        root.join("go.mod"),
        "module example.com/app\n\ngo 1.22\n\nrequire github.com/phires/go-guerrilla v1.6.0\n",
    )
    .unwrap();
    let mirror = w.path("mirror");
    fs::create_dir_all(mirror.join("npm")).unwrap();
    fs::create_dir_all(mirror.join("Go")).unwrap();
    fs::write(
        mirror.join("kev.json"),
        r#"{"vulnerabilities":[{"cveID":"CVE-2017-0931"}]}"#,
    )
    .unwrap();
    fs::write(
        mirror.join("epss_scores-current.csv.gz"),
        epss_file("CVE-2017-0931,0.5,0.9\n"),
    )
    .unwrap();
    fs::write(mirror.join("npm/all.zip"), zip_of(&files(npm_records()))).unwrap();
    let go_records = [
        "GHSA-c2c3-pqw5-5p7c",
        "GHSA-hghq-53p7-c582",
        "GO-2025-3588",
        "GO-2026-7019",
    ]
    .into_iter()
    .map(real)
    .collect();
    fs::write(mirror.join("Go/all.zip"), zip_of(&files(go_records))).unwrap();
    let (code, out, err) = vorda(
        &w,
        &[
            "--state",
            STATE,
            "db",
            "update",
            "--ecosystem",
            "npm",
            "--ecosystem",
            "Go",
            "--from",
            "mirror",
        ],
        &[],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    w
}

/// The npm records of the mirror `world` loads.
fn npm_records() -> Vec<Value> {
    vec![
        real("GHSA-fx46-whrj-73v5"),
        real("GHSA-hfj4-96f7-6r5g"),
        npm(
            "GHSA-test-0001",
            "example",
            json!([{"introduced":"0"},{"fixed":"1.2.4"}]),
            &[],
        ),
        npm(
            "GHSA-test-000a",
            "listed",
            json!([{"introduced":"0"},{"fixed":"1.1.0"}]),
            &["1.2.0"],
        ),
        npm(
            "GHSA-test-000b",
            "listed",
            json!([{"introduced":"0"},{"fixed":"1.2.0"}]),
            &[],
        ),
    ]
}

/// Records as the files of an OSV export.
fn files(records: Vec<Value>) -> Vec<(String, Vec<u8>)> {
    records
        .into_iter()
        .map(|r| {
            (
                format!("{}.json", r["id"].as_str().unwrap()),
                r.to_string().into_bytes(),
            )
        })
        .collect()
}

fn lock(w: &World, janitor: &str) {
    write_lock(
        w,
        PROJECT,
        &[
            ("html-janitor", janitor),
            ("example", "1.2.3"),
            ("listed", "1.0.0"),
            ("fresh", "1.0.0"),
        ],
    );
}

/// `folder`'s package-lock.json, locking each (name, version).
fn write_lock(w: &World, folder: &str, packages: &[(&str, &str)]) {
    let packages: serde_json::Map<String, Value> = packages
        .iter()
        .map(|(name, version)| (format!("node_modules/{name}"), json!({"version": version})))
        .collect();
    let lock = json!({"lockfileVersion":3,"packages":packages});
    fs::write(w.path(folder).join("package-lock.json"), lock.to_string()).unwrap();
}

/// `vorda ARGS` in the world's folder with every network route dead and HOME inside it.
fn command(w: &World, args: &[&str], env: &[(&str, &str)]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vorda"));
    command.args(args).current_dir(&w.root);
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
        .env("HOME", w.path("home"))
        .env("NO_PROXY", "")
        .env("no_proxy", "")
        .env("VORDA_ADVISORY_DB_DIR", w.path("cache/advisory-db"))
        .env("VORDA_ADVISORY_DB_MIN_ENTRIES", "1")
        .env("TERM", "xterm-256color")
        .env_remove("VORDA_HOME")
        .env_remove("VORDA_ADVISORIES")
        .env_remove("VORDA_ADVISORY_DB_MAX_AGE_HOURS")
        .env_remove("VORDA_INVENTORY_MAX_AGE_HOURS")
        .env_remove("NO_COLOR")
        .env_remove("CLICOLOR_FORCE")
        .stdin(Stdio::null());
    for (k, v) in env {
        command.env(k, v);
    }
    command
}

fn vorda(w: &World, args: &[&str], env: &[(&str, &str)]) -> (i32, String, String) {
    let output = command(w, args, env).output().unwrap();
    (
        output.status.code().unwrap(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// `vorda ARGS` with stdout on a pseudo-terminal: its exit code and what the terminal showed.
/// stderr goes to a file, so the terminal holds only stdout.
fn at_terminal(w: &World, args: &[&str], env: &[(&str, &str)]) -> (i32, String) {
    let mut words = vec![env!("CARGO_BIN_EXE_vorda").to_string()];
    words.extend(args.iter().map(|a| a.to_string()));
    let line = format!("{} 2>terminal-stderr.txt", shell_words::join(&words));
    let mut script = Command::new("script");
    script.args(["-qefc", &line, "/dev/null"]);
    // The same environment as `command`, on the `script` process the binary inherits it from.
    let base = command(w, &[], env);
    for (k, v) in base.get_envs() {
        match v {
            Some(v) => script.env(k, v),
            None => script.env_remove(k),
        };
    }
    let output = script
        .current_dir(&w.root)
        .stdin(Stdio::null())
        .output()
        .expect("util-linux script runs the command on a pseudo-terminal");
    (
        output.status.code().unwrap(),
        String::from_utf8_lossy(&output.stdout).replace("\r\n", "\n"),
    )
}

fn without_color(text: &str) -> String {
    regex::Regex::new("\x1b\\[[0-9;]*m")
        .unwrap()
        .replace_all(text, "")
        .into_owned()
}

/// Output with what differs between runs replaced: the temporary folder, times and durations.
fn steady(w: &World, text: &str) -> String {
    let mut text = text.to_string();
    for root in [w.root.clone(), w.root.canonicalize().unwrap()] {
        text = text.replace(&root.display().to_string(), "<TMP>");
    }
    let time =
        regex::Regex::new(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?")
            .unwrap();
    let text = time.replace_all(&text, "<TIME>");
    // Epoch times (`*_at`, `observed`) and durations (`seconds`, `*_seconds`, `*_ms`).
    let numbers =
        regex::Regex::new(r#""([a-z_]*(_at|_seconds|_ms)|seconds|observed)": -?[0-9][0-9.e+-]*"#)
            .unwrap();
    let text = numbers.replace_all(&text, "\"$1\": <N>");
    let temp = regex::Regex::new(r"vorda-action-[A-Za-z0-9]+").unwrap();
    let text = temp.replace_all(&text, "vorda-action-<X>");
    // The release that wrote a JSON result, so a version bump changes no snapshot.
    text.replace(
        &format!("\"vorda_version\": \"{}\"", env!("CARGO_PKG_VERSION")),
        "\"vorda_version\": \"<VERSION>\"",
    )
}

/// JSON output with what belongs to this machine masked: its host name, and in the host's
/// asset inventory the ids derived from it, with the items in a host-independent order. It is
/// written back as vorda writes JSON, so everything else stays byte for byte.
fn hostless(out: &str) -> String {
    let Ok(mut value) = serde_json::from_str::<Value>(out) else {
        return out.to_string();
    };
    fn mask(v: &mut Value, host: &str) {
        match v {
            Value::String(s) if s == host => *s = "<HOST>".into(),
            Value::Array(a) => a.iter_mut().for_each(|v| mask(v, host)),
            Value::Object(o) => o.values_mut().for_each(|v| mask(v, host)),
            _ => {}
        }
    }
    let host = fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
    mask(&mut value, host.trim());
    if let Some(items) = value["assets"]["items"].as_array_mut() {
        for item in items.iter_mut() {
            item["id"] = json!("<ID>");
            if let Some(aliases) = item["aliases"].as_array_mut() {
                aliases.iter_mut().for_each(|a| *a = json!("<ID>"));
            }
        }
        items.sort_by_key(|item| item.to_string());
    }
    format!("{}\n", serde_json::to_string_pretty(&value).unwrap())
}

/// Compares with tests/snapshots/scan-cli/NAME.txt (VORDA_UPDATE_SNAPSHOTS=1 rewrites it), and
/// adds a difference to `failed`.
fn compare(failed: &mut Vec<String>, name: &str, text: &str) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/snapshots/scan-cli")
        .join(format!("{name}.txt"));
    if std::env::var_os("VORDA_UPDATE_SNAPSHOTS").is_some() {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, text).unwrap();
        return;
    }
    let expected = fs::read_to_string(&path).unwrap_or_default();
    if expected != text {
        failed.push(format!(
            "{name} differs from main's output\n--- main\n{expected}\n--- now\n{text}"
        ));
    }
}

fn record(w: &World, (code, out, err): (i32, String, String)) -> String {
    steady(
        w,
        &format!(
            "exit: {code}\n--- stdout\n{}--- stderr\n{err}",
            hostless(&out)
        ),
    )
}

#[test]
fn output_that_is_not_a_terminal_is_byte_for_byte_mains() {
    let w = world();
    let mut failed = Vec::new();
    let scan = ["--state", STATE, "scan", PROJECT];
    compare(&mut failed, "scan", &record(&w, vorda(&w, &scan, &[])));
    compare(
        &mut failed,
        "scan-json",
        &record(&w, vorda(&w, &[&scan[..], &["--json"]].concat(), &[])),
    );
    // NO_COLOR, TERM and CLICOLOR_FORCE change nothing off a terminal.
    for env in [("NO_COLOR", "1"), ("TERM", "dumb"), ("CLICOLOR_FORCE", "1")] {
        compare(&mut failed, "scan", &record(&w, vorda(&w, &scan, &[env])));
    }
    compare(
        &mut failed,
        "scan-empty",
        &record(&w, vorda(&w, &["--state", STATE, "scan", "empty"], &[])),
    );
    compare(
        &mut failed,
        "scan-online-unreachable",
        &record(
            &w,
            vorda(&w, &["--state", STATE, "scan", PROJECT, "--online"], &[]),
        ),
    );
    compare(
        &mut failed,
        "usage",
        &record(&w, vorda(&w, &["--state", STATE, "scan", "--color"], &[])),
    );
    // The GitHub Action: its log, SARIF file and step outputs (a file GitHub creates first).
    fs::write(w.path("action-output.txt"), "").unwrap();
    let (code, out, err) = vorda(
        &w,
        &["action-scan"],
        &[
            ("VORDA_SARIF", "action.sarif"),
            ("GITHUB_OUTPUT", "action-output.txt"),
            ("VORDA_PATH", &shell_words::quote(PROJECT)),
            ("VORDA_ADVISORY_INPUT", "offline-db"),
            ("VORDA_FAIL", "true"),
        ],
    );
    let files = format!(
        "{}--- action.sarif\n{}\n--- action-output.txt\n{}",
        record(&w, (code, out, err)),
        fs::read_to_string(w.path("action.sarif")).unwrap(),
        fs::read_to_string(w.path("action-output.txt")).unwrap()
    );
    compare(&mut failed, "action", &steady(&w, &files));
    // A full check saves the inventory; a delta check then matches a new advisory against it.
    let check = ["--state", STATE, "check", "--root", PROJECT, "--offline-db"];
    compare(&mut failed, "check", &record(&w, vorda(&w, &check, &[])));
    publish_delta(&w);
    let delta = [
        "--state",
        STATE,
        "check",
        "--new-advisories",
        "--root",
        PROJECT,
        "--from",
        "mirror",
    ];
    compare(
        &mut failed,
        "check-new-advisories",
        &record(&w, vorda(&w, &delta, &[])),
    );
    assert!(failed.is_empty(), "{}", failed.join("\n\n"));
}

/// A new advisory for fresh 1.0.0 in the mirror's change list.
fn publish_delta(w: &World) {
    let record = npm(
        "GHSA-new-0001",
        "fresh",
        json!([{"introduced":"0"},{"fixed":"1.0.1"}]),
        &[],
    );
    let mut record = record;
    record["modified"] = json!(T1);
    fs::write(w.path("mirror/npm/GHSA-new-0001.json"), record.to_string()).unwrap();
    fs::write(
        w.path("mirror/npm/modified_id.csv"),
        format!("{T1},GHSA-new-0001\n"),
    )
    .unwrap();
}

#[test]
fn a_terminal_gets_color_unless_no_color_or_a_dumb_terminal_and_the_same_words() {
    let w = world();
    let scan = ["--state", STATE, "scan", PROJECT];
    let (code, colored) = at_terminal(&w, &scan, &[]);
    assert_eq!(code, 3, "{colored}");
    assert!(colored.contains("\x1b["), "{colored}");
    assert!(
        colored.starts_with("Vorda scan: \x1b[1;31mvulnerable\x1b[0m, "),
        "{colored}"
    );
    let (code, no_color) = at_terminal(&w, &scan, &[("NO_COLOR", "1")]);
    assert_eq!(code, 3);
    assert!(!no_color.contains('\x1b'), "{no_color}");
    assert_eq!(without_color(&colored), no_color);
    let (_, dumb) = at_terminal(&w, &scan, &[("TERM", "dumb")]);
    assert_eq!(dumb, no_color);
    // An empty NO_COLOR is unset (no-color.org).
    let (_, empty) = at_terminal(&w, &scan, &[("NO_COLOR", "")]);
    assert_eq!(empty, colored);
    // The terminal summary is not what a pipe gets.
    let (_, piped, _) = vorda(&w, &scan, &[]);
    assert!(no_color.contains("\nNext steps:\n") && !piped.contains("Next steps"));
}

#[test]
fn upgrades_are_proven_from_the_complete_records_and_a_rescan_agrees() {
    let w = world();
    let (code, text) = at_terminal(
        &w,
        &["--state", STATE, "scan", PROJECT],
        &[("NO_COLOR", "1")],
    );
    assert_eq!(code, 3, "{text}");
    let line = |name: &str| {
        text.lines()
            .find(|l| l.contains(&format!("] {name} ")))
            .unwrap_or_else(|| panic!("{name}: {text}"))
            .to_string()
    };
    // CVE-2017-0928 has no fix; GitHub only says its last affected release is below 2.0.4,
    // which was never published, and 2.0.3 is still inside it.
    assert!(
        line("html-janitor").ends_with("2 advisories, 1 known exploited; no proven fixed version"),
        "{text}"
    );
    // 1.6.7 is listed outright by CVE-2026-115578, whose other fix 1.6.7-1 is below 1.6.7.
    assert!(
        line("github.com/phires/go-guerrilla").ends_with("2 advisories; no proven fixed version"),
        "{text}"
    );
    assert!(
        line("listed").ends_with("2 advisories; no proven fixed version"),
        "{text}"
    );
    assert!(
        line("example").ends_with("1 advisory; advisories list a fix in 1.2.4"),
        "{text}"
    );
    // Following the advice clears it on a rescan.
    write_lock(&w, PROJECT, &[("example", "1.2.4")]);
    assert!(findings_for(&w, PROJECT, "example").is_empty());
}

/// The findings a JSON rescan of `folder` reports for the package `name`.
fn findings_for(w: &World, folder: &str, name: &str) -> Vec<String> {
    let (_, out, err) = vorda(w, &["--state", STATE, "scan", folder, "--json"], &[]);
    let result: Value = serde_json::from_str(&out).unwrap_or_else(|_| panic!("{out}\n{err}"));
    result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["package"]["name"] == name)
        .map(|f| f["advisory"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn a_target_is_a_published_fix_outside_every_advisory_listed_for_the_package() {
    let w = world();
    // The database now also holds, for npm: lodash A (< 4.17.21) and C (4.0.0 up to 4.17.23),
    // babel-traverse with only GitHub's "< 7.23.2" bound, and gitfix with a git commit range
    // beside its version range (< 1.0.5).
    let mut records = npm_records();
    records.push(npm(
        "GHSA-lodash-a",
        "lodash",
        json!([{"introduced":"0"},{"fixed":"4.17.21"}]),
        &[],
    ));
    records.push(npm(
        "GHSA-lodash-c",
        "lodash",
        json!([{"introduced":"4.0.0"},{"fixed":"4.17.23"}]),
        &[],
    ));
    let mut bound = npm(
        "GHSA-67hx-6x53-jw92",
        "babel-traverse",
        json!([{"introduced":"0"}]),
        &[],
    );
    bound["affected"][0]["database_specific"] =
        json!({"last_known_affected_version_range": "< 7.23.2"});
    records.push(bound);
    let mut git = npm(
        "PYSEC-like-0001",
        "gitfix",
        json!([{"introduced":"0"},{"fixed":"1.0.5"}]),
        &[],
    );
    git["affected"][0]["ranges"].as_array_mut().unwrap().insert(
        0,
        json!({"type":"GIT","repo":"https://example.invalid/gitfix",
            "events":[{"introduced":"0"},{"fixed":"0a1b2c3d4e5f60718293a4b5c6d7e8f901234567"}]}),
    );
    records.push(git);
    fs::write(w.path("mirror/npm/all.zip"), zip_of(&files(records))).unwrap();
    let update = [
        "--state",
        STATE,
        "db",
        "update",
        "--ecosystem",
        "npm",
        "--from",
        "mirror",
    ];
    let (code, out, err) = vorda(&w, &update, &[]);
    assert_eq!(code, 0, "{out}\n{err}");
    fs::create_dir_all(w.path("more")).unwrap();
    write_lock(
        &w,
        "more",
        &[
            ("lodash", "2.4.2"),
            ("babel-traverse", "6.26.0"),
            ("gitfix", "1.0.0"),
        ],
    );
    let (code, text) = at_terminal(
        &w,
        &["--state", STATE, "scan", "more"],
        &[("NO_COLOR", "1")],
    );
    assert_eq!(code, 3, "{text}");
    let line = |name: &str| {
        text.lines()
            .find(|l| l.contains(&format!("] {name} ")))
            .unwrap_or_else(|| panic!("{name}: {text}"))
            .to_string()
    };
    // 4.17.21 clears A but is inside C, so the target is C's fix.
    assert!(
        line("lodash").ends_with("1 advisory; advisories list a fix in 4.17.23 (major upgrade)"),
        "{text}"
    );
    // The bound names no published release.
    assert!(
        line("babel-traverse").ends_with("1 advisory; no proven fixed version"),
        "{text}"
    );
    // The commit is not a version; the version range still names 1.0.5.
    assert!(
        line("gitfix").ends_with("1 advisory; advisories list a fix in 1.0.5"),
        "{text}"
    );
    // A rescan agrees: at 4.17.21 C is found; at each target nothing is.
    write_lock(&w, "more", &[("lodash", "4.17.21")]);
    assert_eq!(findings_for(&w, "more", "lodash"), ["GHSA-lodash-c"]);
    write_lock(&w, "more", &[("lodash", "4.17.23"), ("gitfix", "1.0.5")]);
    assert!(findings_for(&w, "more", "lodash").is_empty());
    assert!(findings_for(&w, "more", "gitfix").is_empty());
}

/// The commands under "Next steps:", by label.
fn next_steps(text: &str) -> Vec<(String, Vec<String>)> {
    let mut steps = Vec::new();
    let mut lines = text.lines();
    for line in lines.by_ref() {
        if line == "Next steps:" {
            break;
        }
        if let Some(command) = line.strip_prefix("Full result as JSON: ") {
            steps.push((
                "Full result as JSON:".to_string(),
                shell_words::split(command).unwrap(),
            ));
        }
    }
    for line in lines {
        let line = line.trim_start();
        for label in ["Browse saved findings:", "Full result as JSON:"] {
            if let Some(command) = line.strip_prefix(label) {
                steps.push((
                    label.to_string(),
                    shell_words::split(command.trim()).unwrap(),
                ));
            }
        }
    }
    steps
}

#[test]
fn each_suggested_command_runs_as_this_scans_own() {
    let w = world();
    let (code, text) = at_terminal(
        &w,
        &[
            "--state",
            STATE,
            "scan",
            PROJECT,
            "--webhook",
            "https://hooks.invalid/x",
            "--ntfy",
            "https://ntfy.invalid/t",
            "--desktop",
        ],
        &[("NO_COLOR", "1")],
    );
    assert_eq!(code, 3, "{text}");
    let steps = next_steps(&text);
    assert_eq!(
        steps,
        vec![
            (
                "Browse saved findings:".to_string(),
                ["vorda", "--state", STATE, "dashboard"]
                    .map(String::from)
                    .to_vec()
            ),
            (
                "Full result as JSON:".to_string(),
                ["vorda", "--state", STATE, "scan", PROJECT, "--json"]
                    .map(String::from)
                    .to_vec()
            ),
        ],
        "{text}"
    );
    // The JSON command prints this scan's result from the same state.
    let json_words: Vec<&str> = steps[1].1[1..].iter().map(String::as_str).collect();
    let (rerun, out, err) = vorda(&w, &json_words, &[]);
    let result: Value = serde_json::from_str(&out).unwrap_or_else(|_| panic!("{out}\n{err}"));
    assert_eq!((rerun, result["status"].as_str()), (3, Some("vulnerable")));
    assert!(
        !w.path("home/.local/share/vorda").exists(),
        "no command touched the default state"
    );
    // The dashboard command parses as given (its help, so no server starts).
    let mut dashboard: Vec<&str> = steps[0].1[1..].iter().map(String::as_str).collect();
    dashboard.push("--help");
    assert_eq!(vorda(&w, &dashboard, &[]).0, 0);
    // A scan that ran online reruns online: a rerun cannot ask the first-run question.
    let (_, online) = at_terminal(
        &w,
        &["--state", STATE, "scan", PROJECT],
        &[("NO_COLOR", "1"), ("VORDA_ADVISORIES", "online")],
    );
    let steps = next_steps(&online);
    let json_step = steps
        .iter()
        .find(|(label, _)| label == "Full result as JSON:")
        .unwrap_or_else(|| panic!("{online}"));
    assert_eq!(
        json_step.1,
        ["vorda", "--state", STATE, "scan", PROJECT, "--online", "--json"]
            .map(String::from)
            .to_vec()
    );
    let words: Vec<&str> = json_step.1[1..].iter().map(String::as_str).collect();
    let (_, out, _) = vorda(&w, &words, &[]);
    let result: Value = serde_json::from_str(&out).unwrap();
    assert_ne!(result["advisory_source"], "offline-db", "{result}");
    // A folder name with a line break cannot be pasted as one line: no JSON command then.
    fs::create_dir_all(w.path("two\nlines")).unwrap();
    let (_, text) = at_terminal(
        &w,
        &["--state", STATE, "scan", "two\nlines"],
        &[("NO_COLOR", "1")],
    );
    assert!(!text.contains("--json"), "{text}");
    // A delta check is applied once, so only the dashboard is suggested.
    let (code, _, err) = vorda(
        &w,
        &[
            "--state",
            STATE,
            "check",
            "--root",
            PROJECT,
            "--offline-db",
            "--json",
        ],
        &[],
    );
    assert_eq!(code, 3, "{err}");
    publish_delta(&w);
    let (code, text) = at_terminal(
        &w,
        &[
            "--state",
            STATE,
            "check",
            "--new-advisories",
            "--root",
            PROJECT,
            "--from",
            "mirror",
        ],
        &[("NO_COLOR", "1")],
    );
    assert_eq!(code, 3, "{text}");
    assert_eq!(
        next_steps(&text),
        vec![(
            "Browse saved findings:".to_string(),
            ["vorda", "--state", STATE, "dashboard"]
                .map(String::from)
                .to_vec()
        )],
        "{text}"
    );
}

/// `vorda ARGS` with every standard stream on a pseudo-terminal, as a person runs it, typing
/// `answer` at its prompt: its exit code and what the terminal showed.
fn typed_at_terminal(
    w: &World,
    args: &[&str],
    env: &[(&str, &str)],
    answer: &str,
) -> (i32, String) {
    let mut words = vec![env!("CARGO_BIN_EXE_vorda").to_string()];
    words.extend(args.iter().map(|a| a.to_string()));
    let mut script = Command::new("script");
    script.args(["-qefc", &shell_words::join(&words), "/dev/null"]);
    let base = command(w, &[], env);
    for (k, v) in base.get_envs() {
        match v {
            Some(v) => script.env(k, v),
            None => script.env_remove(k),
        };
    }
    // A person at a terminal: CI and GitHub Actions runs never prompt.
    script.env_remove("CI").env_remove("GITHUB_ACTIONS");
    let mut child = script
        .current_dir(&w.root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("util-linux script runs the command on a pseudo-terminal");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{answer}\n").as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    (
        output.status.code().unwrap(),
        String::from_utf8_lossy(&output.stdout).replace("\r\n", "\n"),
    )
}

#[test]
fn suggested_commands_keep_a_one_command_state_and_the_mode_or_are_left_out() {
    let w = world();
    // VORDA_HOME set for one command. Pasted into a shell without it, the suggested
    // commands must still open that state.
    let review = w.path("review state");
    let home = review.to_str().unwrap();
    let (code, text) = at_terminal(
        &w,
        &["scan", PROJECT],
        &[("NO_COLOR", "1"), ("VORDA_HOME", home)],
    );
    assert_eq!(code, 3, "{text}");
    let steps = next_steps(&text);
    assert_eq!(
        steps,
        vec![
            (
                "Browse saved findings:".to_string(),
                ["vorda", "--state", home, "dashboard"]
                    .map(String::from)
                    .to_vec()
            ),
            (
                "Full result as JSON:".to_string(),
                ["vorda", "--state", home, "scan", PROJECT, "--json"]
                    .map(String::from)
                    .to_vec()
            ),
        ],
        "{text}"
    );
    let json_words: Vec<&str> = steps[1].1[1..].iter().map(String::as_str).collect();
    let (rerun, out, err) = vorda(&w, &json_words, &[]);
    let result: Value = serde_json::from_str(&out).unwrap_or_else(|_| panic!("{out}\n{err}"));
    assert_eq!((rerun, result["status"].as_str()), (3, Some("vulnerable")));
    assert!(
        !w.path("home/.local/share/vorda").exists(),
        "no command touched the default state"
    );
    // The same folder named by --state as well is still named.
    let (_, text) = at_terminal(
        &w,
        &["--state", home, "scan", PROJECT],
        &[("NO_COLOR", "1"), ("VORDA_HOME", home)],
    );
    assert_eq!(next_steps(&text), steps, "{text}");
    // No advisory index yet, --offline-db given, and "2" (scan online once) chosen.
    // `--offline-db --online` is a usage error and `--offline-db` alone a different scan, so
    // no JSON command is suggested.
    let no_db = w.path("no-db");
    let no_db = [
        ("NO_COLOR", "1"),
        ("VORDA_ADVISORY_DB_DIR", no_db.to_str().unwrap()),
    ];
    let (code, text) = typed_at_terminal(
        &w,
        &["--state", STATE, "scan", "--offline-db", "empty"],
        &no_db,
        "2",
    );
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("2) Scan online this once"), "{text}");
    assert!(!text.contains("--json"), "{text}");
    // Without --offline-db, the choice reruns online, and that command works as printed.
    let (code, text) = typed_at_terminal(&w, &["--state", STATE, "scan", "empty"], &no_db, "2");
    assert_eq!(code, 0, "{text}");
    let printed = text
        .lines()
        .find_map(|l| l.strip_prefix("Full result as JSON: "))
        .unwrap_or_else(|| panic!("{text}"));
    let words = shell_words::split(printed).unwrap();
    assert_eq!(
        words,
        ["vorda", "--state", STATE, "scan", "empty", "--online", "--json"]
    );
    let words: Vec<&str> = words[1..].iter().map(String::as_str).collect();
    let (code, out, err) = vorda(&w, &words, &no_db);
    assert_eq!(code, 0, "{err}");
    serde_json::from_str::<Value>(&out).unwrap_or_else(|_| panic!("{out}\n{err}"));
}

#[test]
fn allow_dev_only_changes_the_exit_code_only_when_every_finding_is_dev_only() {
    let w = world();
    let tests = w.path("devonly/tests/x");
    fs::create_dir_all(&tests).unwrap();
    // `example` 1.2.3 has a finding (fixed in 1.2.4), here only in a test folder.
    write_lock(&w, "devonly/tests/x", &[("example", "1.2.3")]);
    let scan = |flag: bool| {
        let mut args = vec!["--state", STATE, "scan", "devonly"];
        if flag {
            args.push("--allow-dev-only");
        }
        vorda(&w, &args, &[])
    };
    let (code, _, err) = scan(false);
    assert_eq!(code, 3, "{err}");
    let (code, out, err) = scan(true);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(
        err.contains("so --allow-dev-only kept it out of the exit code"),
        "{err}"
    );
    // A file outside the test folder that cannot be checked: exit 2, and the summary says so.
    fs::write(w.path("devonly/requirements.txt"), "flask\n").unwrap();
    let (code, out, err) = scan(true);
    assert_eq!(code, 2, "{out}\n{err}");
    assert!(out.contains("(exit 2 with --allow-dev-only)"), "{out}");
    fs::remove_file(w.path("devonly/requirements.txt")).unwrap();
    // The same finding outside the test folder is real: exit 3 with the flag too.
    write_lock(&w, "devonly", &[("example", "1.2.3")]);
    let (code, out, err) = scan(true);
    assert_eq!(code, 3, "{out}\n{err}");
}
