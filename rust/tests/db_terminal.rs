// `vorda db update` and `vorda db status` at a terminal: each source gets a row as it loads and
// a one-line verdict closes. Piped or with --json they print exactly the lines they always have.
#![cfg(unix)]
use std::{fs, io::Write, path::Path, process::Command};

const DEAD: &str = "http://127.0.0.1:9";

fn zip_of(entries: &[(&str, String)]) -> Vec<u8> {
    let mut out = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for (name, text) in entries {
        out.start_file(*name, options).unwrap();
        out.write_all(text.as_bytes()).unwrap();
    }
    out.finish().unwrap().into_inner()
}

fn npm(id: &str, name: &str) -> String {
    serde_json::json!({"id":id,"modified":"2099-01-01T00:00:00Z","aliases":[],"affected":[{"package":{"ecosystem":"npm","name":name},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.0.0"}]}]}]}).to_string()
}

/// A home folder holding a mirror (`~/mirror`) with an npm export of two advisories, plus the
/// KEV list and EPSS scores unless `kev` is false.
fn home(kev: bool) -> tempfile::TempDir {
    let home = tempfile::tempdir().unwrap();
    let mirror = home.path().join("mirror");
    fs::create_dir_all(mirror.join("npm")).unwrap();
    fs::write(
        mirror.join("npm/all.zip"),
        zip_of(&[
            ("GHSA-test-0001.json", npm("GHSA-test-0001", "example")),
            ("GHSA-test-0002.json", npm("GHSA-test-0002", "other")),
        ]),
    )
    .unwrap();
    if kev {
        fs::write(
            mirror.join("kev.json"),
            r#"{"vulnerabilities":[{"cveID":"CVE-2099-0001"}]}"#,
        )
        .unwrap();
    }
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(
        b"#model_version:v2026.06.15,score_date:2026-11-27T12:00:25Z\ncve,epss,percentile\nCVE-2099-0001,0.97,0.999\n",
    )
    .unwrap();
    fs::write(
        mirror.join("epss_scores-current.csv.gz"),
        gz.finish().unwrap(),
    )
    .unwrap();
    home
}

fn vorda(home: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vorda"));
    command
        .arg("--state")
        .arg(home.join("state"))
        .args(args)
        .current_dir(home)
        .env("HOME", home)
        .env(
            "VORDA_ADVISORY_DB_DIR",
            home.join(".cache/vorda/advisory-db"),
        )
        // Test exports hold a handful of entries, far below a real export's floor.
        .env("VORDA_ADVISORY_DB_MIN_ENTRIES", "1")
        .env_remove("VORDA_ADVISORY_DB_MAX_AGE_HOURS")
        .env_remove("NO_COLOR")
        .env("TERM", "xterm-256color")
        .env("NO_PROXY", "")
        .env("no_proxy", "");
    for var in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
    ] {
        command.env(var, DEAD);
    }
    command
}

const UPDATE: &[&str] = &["db", "update", "--ecosystem", "npm", "--from", "mirror"];

/// Run `command` with every stream on a fresh pseudo-terminal; its exit code and raw output.
fn terminal(mut command: Command) -> (Option<i32>, String) {
    use std::fs::File;
    use std::io::Read;
    use std::os::fd::FromRawFd;
    let (mut master, mut slave) = (-1, -1);
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        },
        0
    );
    let mut master = unsafe { File::from_raw_fd(master) };
    let slave = unsafe { File::from_raw_fd(slave) };
    let mut child = command
        .stdin(slave.try_clone().unwrap())
        .stderr(slave.try_clone().unwrap())
        .stdout(slave.try_clone().unwrap())
        .spawn()
        .unwrap();
    drop(command);
    drop(slave);
    let mut bytes = Vec::new();
    let _ = master.read_to_end(&mut bytes);
    let code = child.wait().unwrap().code();
    (code, String::from_utf8_lossy(&bytes).into_owned())
}

/// What the terminal ends up showing: a carriage return overwrites its line, color is gone, the
/// temporary home reads `<home>` and timings read 0.0 (their width is kept).
fn screen(raw: &str, home: &Path) -> String {
    let raw = regex::Regex::new("\x1b\\[[0-9;]*m")
        .unwrap()
        .replace_all(raw, "");
    let mut lines = Vec::new();
    for line in raw.replace("\r\n", "\n").split('\n') {
        let mut shown: Vec<char> = Vec::new();
        for part in line.split('\r') {
            for (i, c) in part.chars().enumerate() {
                match shown.get_mut(i) {
                    Some(slot) => *slot = c,
                    None => shown.push(c),
                }
            }
        }
        lines.push(shown.into_iter().collect::<String>().trim_end().to_string());
    }
    let text = lines
        .join("\n")
        .replace(&home.display().to_string(), "<home>");
    regex::Regex::new(r"\d+\.\d s")
        .unwrap()
        .replace_all(&text, "0.0 s")
        .into_owned()
}

/// Compares `text` with tests/snapshots/db/NAME.txt; VORDA_UPDATE_SNAPSHOTS=1 rewrites it.
fn matches_snapshot(name: &str, text: &str) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/snapshots/db/{name}.txt"));
    if std::env::var_os("VORDA_UPDATE_SNAPSHOTS").is_some() {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, text).unwrap();
        return;
    }
    let expected = fs::read_to_string(&path).unwrap_or_default();
    assert_eq!(
        expected, text,
        "{name} changed; if intended, rerun with VORDA_UPDATE_SNAPSHOTS=1"
    );
}

#[test]
fn db_update_at_a_terminal_shows_each_source_then_a_verdict() {
    let home = home(true);
    let (code, raw) = terminal(vorda(home.path(), UPDATE));
    assert_eq!(code, Some(0), "{raw}");
    // Each row first says it is loading, then the same line is overwritten with the result.
    assert!(raw.contains("    npm             loading…\r  "), "{raw:?}");
    // The mark is colored by the binary's own terminal decision, not by the test.
    assert!(raw.contains("\x1b[32m✓\x1b[0m npm"), "{raw:?}");
    let shown = screen(&raw, home.path());
    matches_snapshot("update", &shown);

    // NO_COLOR keeps every word and only drops the color.
    let mut plain = vorda(home.path(), UPDATE);
    plain.env("NO_COLOR", "1");
    let (code, raw) = terminal(plain);
    assert_eq!(code, Some(0), "{raw}");
    assert!(!raw.contains('\x1b'), "{raw:?}");
    assert_eq!(screen(&raw, home.path()), shown);
}

#[test]
fn db_update_at_a_terminal_names_what_did_not_update_and_exits_2() {
    let home = home(false);
    let (code, raw) = terminal(vorda(home.path(), UPDATE));
    assert_eq!(code, Some(2), "{raw}");
    assert!(raw.contains("\x1b[31m✗\x1b[0m KEV"), "{raw:?}");
    matches_snapshot("update-incomplete", &screen(&raw, home.path()));
}

#[test]
fn db_status_at_a_terminal_says_ready_or_what_is_missing() {
    let home = home(true);
    let (code, raw) = terminal(vorda(home.path(), &["db", "status"]));
    assert_eq!(code, Some(2), "{raw}");
    matches_snapshot("status-empty", &screen(&raw, home.path()));
    assert_eq!(
        vorda(home.path(), UPDATE).output().unwrap().status.code(),
        Some(0)
    );
    let (code, raw) = terminal(vorda(home.path(), &["db", "status"]));
    assert_eq!(code, Some(2), "{raw}");
    matches_snapshot("status-partial", &screen(&raw, home.path()));
    // NO_COLOR keeps the words and drops the color.
    let mut plain = vorda(home.path(), &["db", "status"]);
    plain.env("NO_COLOR", "1");
    let (_, raw) = terminal(plain);
    assert!(!raw.contains('\x1b'), "{raw:?}");
    assert!(raw.contains("not downloaded"), "{raw}");
}

#[test]
fn db_status_at_a_terminal_says_why_a_downloaded_database_is_not_ready() {
    let home = home(true);
    assert_eq!(
        vorda(home.path(), UPDATE).output().unwrap().status.code(),
        Some(0)
    );
    // Every downloaded source past its age limit: each row says how old it is.
    let mut old = vorda(home.path(), &["db", "status"]);
    old.env("VORDA_ADVISORY_DB_MAX_AGE_HOURS", "0");
    let (code, raw) = terminal(old);
    let shown = screen(&raw, home.path());
    assert_eq!(code, Some(2), "{shown}");
    assert!(!shown.contains("not downloaded yet"), "{shown}");
    assert!(
        shown.starts_with("Advisory database: not ready ("),
        "{shown}"
    );
    for source in ["npm", "KEV", "EPSS"] {
        let row = shown
            .lines()
            .find(|l| l.trim_start().starts_with(&format!("✗ {source} ")))
            .unwrap_or_else(|| panic!("no {source} row: {shown}"));
        assert!(row.contains("over the limit of"), "{row}");
    }
    assert!(shown.contains("Run vorda db update"), "{shown}");
    // Unreadable files: each row says it cannot be read, never that nothing was downloaded.
    let db = home.path().join(".cache/vorda/advisory-db");
    let mut broken = 0;
    for entry in fs::read_dir(&db).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if name.ends_with(".sqlite") || name == "kev.json" {
            fs::write(&path, "not a database").unwrap();
            broken += 1;
        }
    }
    assert!(broken >= 3, "{broken}");
    let (code, raw) = terminal(vorda(home.path(), &["db", "status"]));
    let shown = screen(&raw, home.path());
    assert_eq!(code, Some(2), "{shown}");
    assert!(!shown.contains("not downloaded yet"), "{shown}");
    let npm = shown.lines().find(|l| l.contains("✗ npm ")).unwrap();
    assert!(!npm.contains("not downloaded"), "{npm}");
}

#[test]
fn db_output_piped_or_as_json_keeps_its_lines() {
    let home = home(false);
    let output = vorda(home.path(), UPDATE).output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 3, "{stdout}");
    assert!(
        regex::Regex::new(r"^npm: updated, fetched \S+Z from mirror/npm/all.zip, 2 advisories$")
            .unwrap()
            .is_match(lines[0]),
        "{stdout}"
    );
    assert!(lines[1].starts_with("KEV: kept-previous: "), "{stdout}");
    assert!(lines[2].starts_with("EPSS: updated, fetched "), "{stdout}");
    assert!(!stdout.contains('✓') && !stdout.contains('\r') && !stdout.contains("ready"));
    assert!(
        output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let status = vorda(home.path(), &["db", "status"]).output().unwrap();
    let stdout = String::from_utf8(status.stdout).unwrap();
    assert!(stdout.starts_with("npm: ready, fetched "), "{stdout}");
    assert!(stdout.contains("\nPyPI: unknown: "), "{stdout}");

    // --json at a terminal is still the JSON array, nothing else.
    let mut json = vorda(home.path(), UPDATE);
    json.arg("--json");
    let (code, raw) = terminal(json);
    assert_eq!(code, Some(2), "{raw}");
    let lines: serde_json::Value =
        serde_json::from_str(raw.trim()).unwrap_or_else(|e| panic!("{e}: {raw}"));
    assert_eq!(lines[0]["outcome"], "updated");
}
