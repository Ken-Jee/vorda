//! One output contract for `scan`, `check`, `secrets`, `workflows` and `iac`: `--format` names
//! the same outputs as `--json` and `--sarif` (same bytes), every `--json` result ends with
//! `schema_version` and `vorda_version`, and at a terminal the code scanners count findings by
//! severity, sorted by place and tagged. Text sent to a file or program stays as it was.

mod secrets_support;
use secrets_support::{assert_no_leak, write, Rng};
use serde_json::Value;
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

const WORKFLOW: &str = "name: ci
on: pull_request_target
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: echo \"${{ github.event.pull_request.title }}\"
";

/// A folder with findings for every code scanner and one npm lockfile for `scan`.
fn project(tokens: &mut Vec<String>) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(root, ".github/workflows/ci.yml", WORKFLOW);
    write(
        root,
        ".github/workflows/a.yml",
        "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    permissions: {}\n    steps:\n      - uses: actions/setup-node@v4\n",
    );
    write(root, "Dockerfile", "FROM alpine\nUSER root\nEXPOSE 22\n");
    write(
        root,
        "deploy/Dockerfile",
        "FROM alpine:3.20\nEXPOSE 22\nUSER root\n",
    );
    // Kubernetes rows come out in rule order, not line order.
    write(
        root,
        "deploy/pod.yaml",
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  hostNetwork: true\n  containers:\n    - name: c\n      image: nginx\n      securityContext:\n        privileged: true\n",
    );
    let mut rng = Rng(0x0F0E_A7ED_5EC2_0001);
    let (one, two) = (rng.token("ghp_"), rng.token("gho_"));
    write(root, "config/app.env", format!("A=1\nGH_TOKEN={one}\n"));
    write(root, "notes.txt", format!("token: {two}\n"));
    tokens.extend([one, two]);
    write(
        root,
        "package-lock.json",
        r#"{"name":"app","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"app","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}},"node_modules/left-pad":{"version":"1.3.0"}}}"#,
    );
    dir
}

/// `vorda` in `root` with a state folder of its own, so no run sees what an earlier one saved.
fn vorda(root: &Path, args: &[&str]) -> Command {
    static RUNS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let run = RUNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut command = Command::new(env!("CARGO_BIN_EXE_vorda"));
    command
        .arg("--state")
        .arg(root.join(format!(".state-{run}")))
        .args(args)
        .current_dir(root)
        .env("HOME", root)
        // No advisory database, so results never depend on this machine's cache.
        .env(
            "VORDA_ADVISORY_DB_DIR",
            concat!(env!("CARGO_TARGET_TMPDIR"), "/no-advisory-db"),
        )
        .env_remove("NO_COLOR")
        .env_remove("VORDA_ADVISORIES")
        .env("TERM", "xterm-256color");
    command
}

fn piped(root: &Path, args: &[&str], tokens: &[String]) -> Output {
    let output = vorda(root, args).output().unwrap();
    assert_no_leak(&output.stdout, tokens);
    assert_no_leak(&output.stderr, tokens);
    output
}

/// Run `command` with every stream on a fresh pseudo-terminal; its exit code and raw output.
fn terminal(mut command: Command) -> (Option<i32>, String) {
    use std::fs::File;
    use std::io::Read;
    use std::os::fd::FromRawFd;
    let (mut master, mut slave) = (-1, -1);
    // A wide terminal, so no line is wrapped by width.
    let size = libc::winsize {
        ws_row: 50,
        ws_col: 200,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                &size,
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

/// What the terminal shows, without color, with the temporary folder read as `<root>`.
fn screen(raw: &str, root: &Path) -> String {
    regex::Regex::new("\x1b\\[[0-9;]*m")
        .unwrap()
        .replace_all(raw, "")
        .replace("\r\n", "\n")
        .replace(&root.display().to_string(), "<root>")
}

/// Compares `text` with tests/snapshots/output/NAME.txt; VORDA_UPDATE_SNAPSHOTS=1 rewrites it.
fn matches_snapshot(name: &str, text: &str) {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/snapshots/output/{name}.txt"));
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

/// Scan JSON with its clock readings blanked, so two runs compare.
fn steady(bytes: &[u8]) -> String {
    regex::Regex::new(
        r#"("[a-z_]*_at": |"seconds": |"observed": |"duration_ms": )("[^"]*"|[0-9.]+)"#,
    )
    .unwrap()
    .replace_all(&String::from_utf8_lossy(bytes), "${1}T")
    .into_owned()
}

#[test]
fn format_prints_the_same_bytes_and_exit_code_as_the_flag_it_names() {
    let mut tokens = Vec::new();
    let dir = project(&mut tokens);
    let root = dir.path();
    for command in ["secrets", "workflows", "iac"] {
        for (format, flag) in [
            ("json", Some("--json")),
            ("sarif", Some("--sarif")),
            ("text", None),
        ] {
            let named = piped(root, &[command, "--format", format], &tokens);
            let old = piped(root, &[&[command][..], flag.as_slice()].concat(), &tokens);
            assert_eq!(named.status.code(), Some(3), "{command} --format {format}");
            assert_eq!(named.status.code(), old.status.code(), "{command} {format}");
            assert_eq!(
                String::from_utf8_lossy(&named.stdout),
                String::from_utf8_lossy(&old.stdout),
                "{command} --format {format}"
            );
            assert_eq!(named.stderr, old.stderr, "{command} --format {format}");
        }
    }
    for command in ["scan", "check"] {
        for (format, flag) in [("json", Some("--json")), ("text", None)] {
            let named = piped(
                root,
                &[command, ".", "--offline", "--format", format],
                &tokens,
            );
            let old = piped(
                root,
                &[&[command, ".", "--offline"][..], flag.as_slice()].concat(),
                &tokens,
            );
            assert_eq!(named.status.code(), Some(2), "{command} --format {format}");
            assert_eq!(
                steady(&named.stdout),
                steady(&old.stdout),
                "{command} --format {format}"
            );
            assert_eq!(named.stderr, old.stderr, "{command} --format {format}");
        }
    }
}

#[test]
fn every_json_result_ends_with_its_schema_and_vorda_version() {
    let mut tokens = Vec::new();
    let dir = project(&mut tokens);
    let root = dir.path();
    for args in [
        &["secrets", "--json"][..],
        &["workflows", "--json"],
        &["iac", "--format", "json"],
        &["scan-code", "--json"],
        &["scan-code", "--format", "json"],
        &["scan", ".", "--offline", "--json"],
        &["check", ".", "--offline", "--format", "json"],
        // The unattended path a watch runs; with no saved inventory it answers `unknown`.
        &["check", "--new-advisories", "--offline-db", "--json"],
        &[
            "check",
            "--new-advisories",
            "--offline-db",
            "--format",
            "json",
        ],
    ] {
        let output = piped(root, args, &tokens);
        let result: Value =
            serde_json::from_slice(&output.stdout).unwrap_or_else(|e| panic!("{args:?}: {e}"));
        let keys: Vec<&String> = result.as_object().unwrap().keys().collect();
        assert_eq!(
            keys[keys.len() - 2..],
            ["schema_version", "vorda_version"],
            "{args:?}"
        );
        assert_eq!(result["schema_version"], 1, "{args:?}");
        assert_eq!(
            result["vorda_version"],
            env!("CARGO_PKG_VERSION"),
            "{args:?}"
        );
    }
    // SARIF already names its version in tool.driver and gains no key.
    let sarif: Value =
        serde_json::from_slice(&piped(root, &["iac", "--sarif"], &tokens).stdout).unwrap();
    assert!(sarif.get("schema_version").is_none());
    assert!(sarif.get("vorda_version").is_none());
}

#[test]
fn scan_code_format_matches_json_and_sarif_flags() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "App.java",
        "class App { void f() throws Exception { java.security.MessageDigest.getInstance(\"MD5\"); } }\n",
    );
    for (format, flag) in [
        ("json", Some("--json")),
        ("sarif", Some("--sarif")),
        ("text", None),
    ] {
        let named = piped(root, &["scan-code", "--format", format], &[]);
        let old = piped(root, &[&["scan-code"][..], flag.as_slice()].concat(), &[]);
        assert_eq!(named.status.code(), Some(3), "scan-code --format {format}");
        assert_eq!(named.status.code(), old.status.code(), "scan-code {format}");
        assert_eq!(
            String::from_utf8_lossy(&named.stdout),
            String::from_utf8_lossy(&old.stdout),
            "scan-code --format {format}"
        );
        assert_eq!(named.stderr, old.stderr, "scan-code --format {format}");
    }
}

#[test]
fn text_sent_to_a_program_keeps_its_words_and_order() {
    let mut tokens = Vec::new();
    let dir = project(&mut tokens);
    let root = dir.path();
    for (command, summary) in [
        ("workflows", "issues found in 2 workflow or action files"),
        ("iac", "issues found in 3 files"),
        ("secrets", "2 secrets found in "),
    ] {
        let text = String::from_utf8(piped(root, &[command], &tokens).stdout).unwrap();
        assert!(text.contains(summary), "{command}: {text}");
        assert!(!text.contains('\x1b'), "{command}: {text}");
        assert!(!text.contains("finding"), "{command}: {text}");
        assert!(
            !text.lines().any(|l| l.starts_with('[')),
            "{command}: {text}"
        );
        // Lines come in the scanner's order, the order of the JSON findings.
        let result: Value =
            serde_json::from_slice(&piped(root, &[command, "--json"], &tokens).stdout).unwrap();
        let places: Vec<String> = result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| {
                format!(
                    "{}:{}:{}:",
                    f["path"].as_str().unwrap(),
                    f["line"],
                    f["column"]
                )
            })
            .collect();
        // stdout holds the finding lines, then the summary line.
        let lines: Vec<&str> = text.lines().collect();
        let shown = &lines[..lines.len() - 1];
        assert_eq!(shown.len(), places.len(), "{command}: {text}");
        for (line, place) in shown.iter().zip(&places) {
            assert!(
                line.starts_with(place.as_str()),
                "{command}: {line} vs {place}"
            );
        }
    }
}

#[test]
fn a_terminal_counts_findings_by_severity_in_place_order_with_tags() {
    let mut tokens = Vec::new();
    let dir = project(&mut tokens);
    let root = dir.path();
    for command in ["workflows", "iac", "secrets"] {
        let (code, raw) = terminal(vorda(root, &[command]));
        assert_eq!(code, Some(3), "{command}: {raw}");
        assert_no_leak(raw.as_bytes(), &tokens);
        let text = screen(&raw, root);
        matches_snapshot(command, &text);
        // NO_COLOR keeps every word and drops every color.
        let mut plain = vorda(root, &[command]);
        plain.env("NO_COLOR", "1");
        let (plain_code, plain_raw) = terminal(plain);
        assert_eq!(plain_code, code);
        assert!(!plain_raw.contains('\x1b'), "{command}: {plain_raw}");
        assert_eq!(screen(&plain_raw, root), text, "{command}");
        let mut dumb = vorda(root, &[command]);
        dumb.env("TERM", "dumb");
        assert!(!terminal(dumb).1.contains('\x1b'), "{command}");
        // The summary names findings, never issues or secrets found.
        let summary = text
            .lines()
            .find(|l| l.split(' ').nth(1) == Some("findings"))
            .unwrap_or_else(|| panic!("{command}: {text}"));
        assert!(summary.contains(" findings"), "{command}: {summary}");
        assert!(
            !summary.contains("issue") && !summary.contains("secrets found"),
            "{summary}"
        );
    }
    for command in ["workflows", "iac"] {
        let (_, raw) = terminal(vorda(root, &[command]));
        let text = screen(&raw, root);
        // Every finding line is tagged and colored by its severity.
        let rows: Vec<&str> = text.lines().filter(|l| l.starts_with('[')).collect();
        assert!(rows.len() >= 3, "{command}: {text}");
        for (severity, code) in [("high", "31"), ("medium", "33"), ("low", "34")] {
            if text.contains(&format!("[{severity}] ")) {
                assert!(
                    raw.contains(&format!("\x1b[{code}m[{severity}]\x1b[0m ")),
                    "{command}"
                );
            }
        }
        // Rows are ordered by file, then line and column.
        let place = |row: &str| {
            let rest = row.split_once("] ").unwrap().1;
            let mut parts = rest.splitn(4, ':');
            let path = parts.next().unwrap().to_string();
            let line: u64 = parts.next().unwrap().parse().unwrap();
            let column: u64 = parts.next().unwrap().parse().unwrap();
            (path, line, column)
        };
        let places: Vec<_> = rows.iter().map(|r| place(r)).collect();
        let mut sorted = places.clone();
        sorted.sort();
        assert_eq!(places, sorted, "{command}: {text}");
        // The summary counts what the rows show.
        let summary = text.lines().find(|l| l.contains(" findings (")).unwrap();
        let mut counts = Vec::new();
        for severity in ["critical", "high", "medium", "low"] {
            let n = rows
                .iter()
                .filter(|r| r.starts_with(&format!("[{severity}]")))
                .count();
            if n > 0 {
                counts.push(format!("{n} {severity}"));
            }
        }
        assert!(
            summary.starts_with(&format!("{} findings ({})", rows.len(), counts.join(", "))),
            "{command}: {summary}"
        );
    }
}

#[test]
fn output_flag_mistakes_are_usage_errors_and_help_still_wins() {
    let mut tokens = Vec::new();
    let dir = project(&mut tokens);
    let root = dir.path();
    for (args, message) in [
        (
            &["iac", "--format", "yaml"][..],
            "--format takes text, json or sarif",
        ),
        (
            &["secrets", "--format"],
            "--format needs text, json or sarif",
        ),
        (
            &["workflows", "--json", "--format", "sarif"],
            "pass --json or --sarif, not both",
        ),
        (
            &["iac", "--format", "text", "--json"],
            "--format text cannot be combined",
        ),
        (
            &["scan", ".", "--format", "sarif"],
            "scan --format takes text or json",
        ),
        (
            &["check", ".", "--format", "text", "--json"],
            "--format text cannot be combined",
        ),
        (&["scan", ".", "--format"], "--format requires a value"),
    ] {
        let output = piped(root, args, &tokens);
        assert_eq!(output.status.code(), Some(64), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(message), "{args:?}: {stderr}");
        assert!(output.stdout.is_empty(), "{args:?}");
    }
    for args in [
        &["iac", "--json", "--sarif", "--help"][..],
        &["workflows", "--format", "text", "--sarif", "--help"],
        &["scan", "--format", "text", "--json", "--help"],
    ] {
        let output = piped(root, args, &tokens);
        assert_eq!(output.status.code(), Some(0), "{args:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("--format FORMAT"),
            "{args:?}"
        );
    }
}

#[test]
fn format_text_errors_read_as_text_at_a_terminal() {
    let dir = tempfile::tempdir().unwrap();
    let (code, raw) = terminal(vorda(dir.path(), &["iac", "--format", "text", "--bogus"]));
    assert_eq!(code, Some(64));
    assert!(!raw.contains("{\"error\""), "{raw}");
    assert!(raw.contains("unrecognized iac argument: --bogus"), "{raw}");
    let (code, raw) = terminal(vorda(dir.path(), &["iac", "--format", "json", "--bogus"]));
    assert_eq!(code, Some(64));
    assert!(raw.contains("{\"error\""), "{raw}");
}

#[test]
fn a_terminal_counts_only_findings_the_baseline_did_not_accept() {
    let mut tokens = Vec::new();
    let dir = project(&mut tokens);
    let root = dir.path();
    for (command, rule) in [("workflows", "excessive-permissions"), ("iac", "ssh-port")] {
        let file = root.join(format!("{command}-baseline.json"));
        let file = file.to_str().unwrap();
        let written = piped(root, &[command, "--write-baseline", file], &tokens);
        assert_eq!(written.status.code(), Some(3), "{command}");
        let mut baseline: Value = serde_json::from_slice(&fs::read(file).unwrap()).unwrap();
        let mut accepted = 0;
        for entry in baseline["accepted"].as_array_mut().unwrap() {
            if entry["rule"] == rule {
                entry["reason"] = serde_json::json!("reviewed");
                accepted += 1;
            }
        }
        assert!(accepted > 0, "{command}");
        fs::write(file, serde_json::to_vec(&baseline).unwrap()).unwrap();
        let (code, raw) = terminal(vorda(root, &[command, "--baseline", file]));
        assert_eq!(code, Some(3), "{command}: {raw}");
        let text = screen(&raw, root);
        let rows: Vec<&str> = text.lines().filter(|l| l.starts_with('[')).collect();
        let open = rows.iter().filter(|r| !r.ends_with(" (accepted)")).count();
        assert_eq!(rows.len() - open, accepted, "{command}: {text}");
        let summary = text
            .lines()
            .find(|l| l.split(' ').nth(1) == Some("findings"))
            .unwrap_or_else(|| panic!("{command}: {text}"));
        assert!(
            summary.starts_with(&format!("{open} findings (")),
            "{command}: {summary}"
        );
        let more = match accepted {
            1 => "; 1 more accepted by the baseline".to_string(),
            n => format!("; {n} more accepted by the baseline"),
        };
        assert!(summary.contains(&more), "{command}: {summary}");
    }
}
