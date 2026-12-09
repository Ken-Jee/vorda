//! What a failed command prints: plain text when stderr is a terminal, and exactly the bytes it
//! printed before this feature everywhere else. It never suggests another option or command.
//! Expected terminal text lives in tests/snapshots/errors/; run with VORDA_UPDATE_SNAPSHOTS=1 to
//! rewrite it after an intended change, then review the diff. The off-terminal record is never
//! rewritten that way (see `errors_off_a_terminal_match_the_recorded_bytes`).
use std::{
    fs,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// The text a person sees at a terminal for `vorda --state TMP ARGS`, from the real parser.
fn at_terminal(args: &[&str], color: bool) -> String {
    let (_state, argv) = with_state(args);
    let error = vorda::cli::run(&argv).expect_err("the command should fail");
    vorda::error::person_report(&error, &argv, color)
}

/// `--state TMP ARGS`, with the folder that lives as long as the returned guard, unless ARGS
/// already start with their own `--state`.
fn with_state(args: &[&str]) -> (tempfile::TempDir, Vec<String>) {
    let state = tempfile::tempdir().unwrap();
    let mut argv = Vec::new();
    if args.first() != Some(&"--state") {
        argv = vec!["--state".to_string(), state.path().display().to_string()];
    }
    argv.extend(args.iter().map(|a| a.to_string()));
    (state, argv)
}

fn matches_snapshot(name: &str, actual: &str) {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/snapshots/errors/{name}.txt"));
    let actual = format!("{actual}\n");
    if std::env::var_os("VORDA_UPDATE_SNAPSHOTS").is_some() {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, &actual).unwrap();
        return;
    }
    let expected = fs::read_to_string(&path).unwrap_or_default();
    assert_eq!(
        expected, actual,
        "terminal output changed for {name}; if intended, rerun with VORDA_UPDATE_SNAPSHOTS=1"
    );
}

#[test]
fn terminal_errors_say_what_failed_and_where_usage_is() {
    for (name, args) in [
        ("misspelled-command", vec!["scna"]),
        ("misspelled-command-prefix", vec!["dash"]),
        ("misspelled-global-flag", vec!["-v"]),
        ("help-for-misspelled-command", vec!["help", "inventroy"]),
        ("internal-command-not-suggested", vec!["hoo"]),
        ("unrelated-command", vec!["frobnicate"]),
        ("command-takes-no-arguments", vec!["version", "extra"]),
        ("misspelled-flag", vec!["scan", "--jsn"]),
        ("misspelled-flag-with-value", vec!["scan", "--rot=src"]),
        ("flag-written-with-equals", vec!["scan", "--root=src"]),
        ("switch-given-a-value", vec!["scan", "--offline=true"]),
        ("switch-given-a-value-online", vec!["scan", "--online=true"]),
        ("misspelled-flag-iac", vec!["iac", "--sarf"]),
        ("prose-flag-not-suggested-iac", vec!["iac", "--checksumm"]),
        (
            "secrets-value-not-echoed",
            vec!["secrets", "--baselin=ghp_x"],
        ),
        (
            "misspelled-flag-dashboard",
            vec!["dashboard", "--prot", "8080"],
        ),
        ("dashboard-flag-with-value", vec!["dashboard", "--tokn=1"]),
        (
            "misspelled-flag-link-action",
            vec!["link", "--db", "x", "serve", "--prot", "8080"],
        ),
        (
            "misspelled-link-action",
            vec!["link", "--db", "x", "servee"],
        ),
        (
            "other-action-flag-db-status",
            vec!["db", "status", "--dleta"],
        ),
        ("misspelled-flag-db-update", vec!["db", "update", "--delt"]),
        ("misspelled-db-action", vec!["db", "statue"]),
        ("flag-mentioning-help", vec!["db", "update", "--helpful"]),
        (
            "misspelled-mail-action",
            vec!["mail", "lst", "--reader", "sam"],
        ),
        (
            "other-action-flag-mail-read",
            vec!["mail", "read", "--limt", "5"],
        ),
        ("misspelled-watch-action", vec!["watch", "instal"]),
        ("misspelled-watch-uninstall", vec!["watch", "unistall"]),
        ("unrelated-flag", vec!["scan", "--frobnicate"]),
        ("missing-value", vec!["scan", "--root"]),
        ("missing-action", vec!["watch"]),
        ("missing-agent-and-action", vec!["can"]),
        ("extra-mode-argument", vec!["mode", "watch", "extra"]),
        (
            "extra-connect-argument",
            vec!["connect", "claude-code", "extra"],
        ),
        ("not-a-usage-error", vec!["scan", "/vorda-no-such-folder"]),
        (
            "control-characters-escaped",
            vec!["scan", "/vorda-no-such-\nfolder\u{1b}[2J"],
        ),
    ] {
        matches_snapshot(name, &at_terminal(&args, false));
    }
}

#[test]
fn terminal_errors_are_colored_only_when_asked() {
    let plain = at_terminal(&["scna"], false);
    assert!(!plain.contains('\x1b'), "{plain:?}");
    let colored = at_terminal(&["scna"], true);
    assert!(
        colored.starts_with("\x1b[1;31merror:\x1b[0m "),
        "{colored:?}"
    );
    let stripped = colored.replace("\x1b[1;31m", "").replace("\x1b[0m", "");
    assert_eq!(stripped, plain);
}

// ---- Off a terminal: the bytes main printed ------------------------------------------------

/// Commands `vorda` dispatches, internal ones included.
const COMMANDS: &[&str] = &[
    "scan",
    "check",
    "inventory",
    "db",
    "agentbom",
    "secrets",
    "workflows",
    "iac",
    "mail",
    "dashboard",
    "mcp",
    "setup",
    "connect",
    "snippet",
    "hook",
    "watch",
    "fix",
    "repair",
    "repair-mcp",
    "mode",
    "can",
    "link",
    "hub-mcp",
    "snapshot-read",
    "update",
    "verify-self",
    "licenses",
    "version",
    "help",
    "render-manifests",
    "capture-export",
];

/// Every error class for every command, plus the command-level ones.
fn off_terminal_cases() -> Vec<Vec<&'static str>> {
    let mut cases: Vec<Vec<&str>> = vec![
        vec!["scna"],
        vec!["hoo"],
        vec!["-v"],
        vec!["--versin"],
        vec!["help", "scna"],
        vec!["help", "updat"],
        vec!["help", "scan", "db"],
        vec!["version", "extra"],
        vec!["db", "statue"],
        vec!["db", "update", "--delt"],
        vec!["db", "status", "--delta"],
        vec!["db", "update", "--offline"],
        vec!["mail", "lst"],
        vec!["mail", "read", "--reader", "me", "--limt", "5"],
        vec!["mail", "list", "--reader", "me", "--frobnicate", "1"],
        vec!["link", "servee"],
        vec!["link", "serve", "--prot", "8080"],
        vec!["link", "serve", "--device", "x"],
        vec!["link", "--db", "x", "serve", "--consent"],
        vec!["watch", "instal"],
        vec!["watch", "install", "--new-advisories"],
        vec!["watch", "install", "--offline=true"],
        vec!["repair", "aply"],
        vec!["snippet", "agent"],
        vec!["mode", "watch", "extra"],
        vec!["connect", "claude-code", "extra"],
        vec!["dashboard", "--token=1"],
        vec!["scan", "--root"],
        vec!["scan", "--rot=src"],
        vec!["scan", "--root=src"],
        vec!["scan", "--online=true"],
        vec!["scan", "--webhook", "ftp://x"],
        vec!["scan", "/vorda-no-such-folder"],
        vec!["scan", "/vorda-no-such-\nfolder\u{1b}[2J"],
        vec!["inventory", "src"],
        vec!["inventory", "--json"],
        vec!["check", "--from"],
        vec!["iac", "--checksum"],
        vec!["secrets", "--baselin=ghp_x"],
        vec!["setup", "--machine"],
        vec!["setup", "--online", "--offline-db"],
        vec!["update", "--version", "../x"],
    ];
    for command in COMMANDS {
        for class in [
            &["--frobnicate"][..],
            &["--frobnicate=1"],
            &["--jsn"],
            &["--offline=true"],
            &["--onlin"],
            &["--root"],
            &["extra1", "extra2", "extra3"],
        ] {
            let mut case = vec![*command];
            case.extend(class);
            cases.push(case);
        }
    }
    for command in [
        "watch",
        "can",
        "snippet",
        "repair",
        "mail",
        "repair-mcp",
        "hub-mcp",
        "snapshot-read",
    ] {
        cases.push(vec![command]);
    }
    cases
}

/// Run the vorda executable at `exe` with stdin, stdout and stderr all off a terminal, in an empty
/// home and state folder; returns one record block with the exact bytes and exit code.
fn record(exe: &str, args: &[&str]) -> String {
    let home = tempfile::tempdir().unwrap();
    let state = home.path().join("state");
    let mut child = Command::new(exe)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home.path())
        .env("TERM", "xterm-256color")
        .current_dir(home.path())
        .arg("--state")
        .arg(&state)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while child.try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "vorda {args:?} did not stop");
        std::thread::sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output().unwrap();
    let home = home.path().display().to_string();
    let shown =
        |bytes: &[u8]| format!("{:?}", String::from_utf8_lossy(bytes)).replace(&home, "$HOME");
    format!(
        "$ vorda {args:?}\nexit {:?}\nstdout {}\nstderr {}\n",
        output.status.code(),
        shown(&output.stdout),
        shown(&output.stderr)
    )
}

/// Off a terminal (scripts, agents, CI), every command prints the same stdout and stderr bytes
/// and exits with the same code as before terminal errors existed. The record was made from a
/// baseline executable with
/// `VORDA_RECORD_OFF_TERMINAL=/path/to/main/vorda cargo test --test error_output off_a_terminal`;
/// it is never rewritten from this branch's own executable.
#[test]
fn errors_off_a_terminal_match_the_recorded_bytes() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/snapshots/errors/off-terminal.txt");
    let recorder = std::env::var("VORDA_RECORD_OFF_TERMINAL").ok();
    let exe = recorder.as_deref().unwrap_or(env!("CARGO_BIN_EXE_vorda"));
    let actual: String = off_terminal_cases()
        .iter()
        .map(|args| record(exe, args))
        .collect::<Vec<_>>()
        .join("\n");
    if recorder.is_some() {
        fs::write(&path, &actual).unwrap();
        return;
    }
    let expected = fs::read_to_string(&path).unwrap();
    for (want, got) in expected.split("\n\n").zip(actual.split("\n\n")) {
        assert_eq!(want, got, "off-terminal output differs from main");
    }
    assert_eq!(expected, actual, "the case list and the record differ");
}

// ---- At a real terminal: the executable's own choice of report -------------------------------

/// Run the vorda executable with stderr on a fresh pseudo-terminal (and stdout too when asked),
/// with `env` added. Returns the exit code, what the terminal showed, and the piped stdout.
#[cfg(unix)]
fn on_terminal(
    args: &[&str],
    env: &[(&str, &str)],
    stdout_on_terminal: bool,
    stderr_on_terminal: bool,
) -> (Option<i32>, String, String, String) {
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
    let state = tempfile::tempdir().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_vorda"));
    command
        .env_remove("NO_COLOR")
        .env_remove("CI")
        .env("TERM", "xterm-256color")
        .envs(env.iter().copied())
        .arg("--state")
        .arg(state.path())
        .args(args)
        .stdin(Stdio::null());
    let piped = |on: bool| {
        if on {
            Stdio::from(slave.try_clone().unwrap())
        } else {
            Stdio::piped()
        }
    };
    let child = command
        .stdout(piped(stdout_on_terminal))
        .stderr(piped(stderr_on_terminal))
        .spawn()
        .unwrap();
    drop(command);
    drop(slave);
    let output = child.wait_with_output().unwrap();
    let mut shown = Vec::new();
    let _ = master.read_to_end(&mut shown);
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).replace("\r\n", "\n");
    (
        output.status.code(),
        text(&shown),
        text(&output.stdout),
        text(&output.stderr),
    )
}

#[cfg(unix)]
#[test]
fn a_terminal_on_stderr_gets_colored_text() {
    let (code, shown, stdout, _) = on_terminal(&["scan", "--jsn"], &[], false, true);
    assert_eq!(code, Some(64));
    assert_eq!(
        shown,
        "\x1b[1;31merror:\x1b[0m unrecognized scan argument: --jsn\nRun 'vorda scan --help' for usage.\n"
    );
    assert_eq!(stdout, "");
    // An empty NO_COLOR does not turn colors off (no-color.org).
    let (_, shown, _, _) = on_terminal(&["scna"], &[("NO_COLOR", "")], false, true);
    assert!(shown.starts_with("\x1b[1;31merror:"), "{shown:?}");
}

#[cfg(unix)]
#[test]
fn no_color_and_a_dumb_terminal_get_plain_text() {
    let plain = "error: unrecognized command: scna\nRun 'vorda --help' to see all commands.\n";
    for env in [
        &[("NO_COLOR", "1")][..],
        &[("NO_COLOR", "0")],
        &[("TERM", "dumb")],
    ] {
        let (code, shown, _, _) = on_terminal(&["scna"], env, false, true);
        assert_eq!(code, Some(64), "{env:?}");
        assert_eq!(shown, plain, "{env:?}");
    }
    let (code, shown, _, _) = on_terminal(
        &["scan", "/vorda-no-such-folder"],
        &[("NO_COLOR", "1")],
        false,
        true,
    );
    assert_eq!(code, Some(2));
    assert_eq!(
        shown,
        "error: /vorda-no-such-folder: no such folder or file; nothing was scanned or saved\n"
    );
}

#[cfg(unix)]
#[test]
fn a_terminal_on_stdout_only_still_gets_json_on_stderr() {
    let (code, shown, _, stderr) = on_terminal(&["scna"], &[], true, false);
    assert_eq!(code, Some(64));
    assert_eq!(shown, "");
    assert_eq!(
        stderr,
        "{\"error\":\"unrecognized command: scna\",\"status\":\"usage_error\"}\n"
    );
}

/// Asking for machine output keeps errors as the JSON line, byte for byte as before, even when
/// stderr is a terminal: usage and operational errors alike.
#[cfg(unix)]
#[test]
fn machine_output_keeps_json_errors_at_a_terminal() {
    for (args, code, line) in [
        (
            &["scan", "--json", "--root"][..],
            64,
            r#"{"error":"--root requires a value","status":"usage_error"}"#,
        ),
        (
            &["scan", "--json", "--jsn"],
            64,
            r#"{"error":"unrecognized scan argument: --jsn","status":"usage_error"}"#,
        ),
        (
            &["scan", "--json", "/vorda-no-such-folder"],
            2,
            r#"{"error":"/vorda-no-such-folder: no such folder or file; nothing was scanned or saved","status":"unknown"}"#,
        ),
        (
            &["inventory", "--format", "spdx", "--rot", "x"],
            64,
            r#"{"error":"unrecognized inventory argument: --rot","status":"usage_error"}"#,
        ),
        (
            &["iac", "--sarif", "--sarf"],
            64,
            r#"{"error":"unrecognized iac argument: --sarf","status":"usage_error"}"#,
        ),
        (
            &["db", "status", "--json=1", "--dleta"],
            64,
            r#"{"error":"unrecognized db argument: --json=1","status":"usage_error"}"#,
        ),
    ] {
        let (status, shown, stdout, _) = on_terminal(args, &[], false, true);
        assert_eq!(status, Some(code), "{args:?}");
        assert_eq!(shown, format!("{line}\n"), "{args:?}");
        assert_eq!(stdout, "", "{args:?}");
    }
}

// ---- No suggestions: every reviewer reproduction ----------------------------------------------

/// Command lines reviewers showed getting a "did you mean" tip that reversed what was asked
/// (read-only to writing, excluding to including, skipping to enabling), widened its scope,
/// named a line that still fails, or held back its error. There are no tips now; each one gets
/// its own error and a pointer to help.
const REVIEWER_LINES: &[&[&str]] = &[
    // Read-only and exclusion requests.
    &["secrets", "--read-baseline", "review.json"],
    &["iac", "--read-baseline", "review.json"],
    &["workflows", "--read-baseline", "review.json"],
    &[
        "agentbom",
        "--root",
        ".",
        "--exclude-home",
        "--offline",
        "--no-save",
    ],
    &["dashboard", "--token", "--disallow-writes"],
    &[
        "link",
        "--db",
        "tmp.db",
        "restore",
        "--dont-discard-post-upgrade",
    ],
    // A scope the mode setter would ignore.
    &["mode", "fix", "--grop", "ops", "--fleet", "policy.json"],
    &["mod", "fix", "--group", "ops", "--fleet", "policy.json"],
    &["mode", "--grup", "x"],
    // A typo must not read the policy from stdin first.
    &["mode", "--fleat", "/dev/stdin"],
    // Corrected lines that still fail.
    &["scan", ".", "--offline", "--offline-d"],
    &["check", ".", "--offline", "--offline-d"],
    &["scan", "--offline", "--offline-d"],
    &["check", "--offline", "--offline-d"],
    &["scan", "--offline-db", "--offlin"],
    &["link", "--db", "example.db", "serve", "--prot", "65536"],
    &["dashboard", "--bnd", "0.0.0.0"],
    &["hlep", "install"],
    &["hlep", "frobnicate"],
    &["hlep", "--bad"],
    &["dashboard", "--bind", "0.0.0.0", "--prot", "8080"],
    &["link", "--db", "x", "serve", "--prot", "abc"],
    &["db", "update", "--ecosystem", "bogus", "--delt"],
    // `skip-`, `disable-` and `without-` in front of a positive switch.
    &["dashboard", "--skip-allow-writes"],
    &[
        "link",
        "--db",
        "x",
        "restore",
        "--disable-discard-post-upgrade",
    ],
    &[
        "link",
        "--db",
        "x",
        "restore",
        "--without-discard-post-upgrade",
    ],
    &[
        "link",
        "--db",
        "x",
        "restore",
        "--skip-discard-post-upgrade",
    ],
    &["agentbom", "--skip-include-home"],
    &["scan", "--skip-os-packages"],
    &["scan", "--skip-installed-apps"],
    &["scan", "--skip-offline-db"],
    &["check", "--skip-os-packages"],
    &["check", "--skip-installed-apps"],
    &["check", "--skip-offline-db"],
    &["check", "--skip-new-advisories"],
    &["inventory", "--skip-os-packages"],
    &["inventory", "--skip-installed-apps"],
    &["setup", "--skip-offline-db"],
    &["secrets", "--skip-verified-only"],
    &["link", "--db", "x", "migrate", "--skip-change-log"],
    &["scan", "--n-online"],
    // Switches given a value, a `no` added or dropped, or opposite choices.
    &["scan", "--online=false"],
    &["scan", "--onlin=false"],
    &["setup", "--watch=false"],
    &["fix", "--chromium", "--appl=false"],
    &["dashboard", "--allow-write=false"],
    &["scan", "--no-online"],
    &["dashboard", "--no-allow-writes"],
    &["link", "--db", "x", "export", "--no-consent"],
    &["watch", "install", "--db-refresh"],
    &["agentbom", "--no-include-home"],
    &["fix", "--noapply"],
    &["agentbom", "--onlin"],
    &["setup", "--offline"],
    &["fix", "--appl"],
    &["fix", "--aply"],
    // Misspellings whose nearest spelling parsed, or nearly did.
    &["scna"],
    &["help", "scna"],
    &["updtae", "--check"],
    &["mail", "lst", "--reader", "sam"],
    &[
        "watch",
        "instal",
        "--root",
        "./project",
        "--offline-db",
        "--no-db-refresh",
    ],
    &["link", "--prot", "8080", "health"],
    &["link", "--db", "x", "--consnt", "serve"],
    &["db", "update", "--fom=Local Feeds"],
    &["scan", "--rot=src"],
    &["scan", "--onlin"],
    &["fix", "--dryrun"],
    &["setup", "--no-wach"],
    &["hoo"],
];

/// Every `--option` and every `vorda COMMAND` a report names was typed by the person.
fn names_only_what_was_typed(args: &[&str], report: &str) {
    let typed = |word: &str| {
        args.iter()
            .any(|arg| arg.split_once('=').map_or(*arg, |(name, _)| name) == word)
    };
    for (at, _) in report.match_indices("--") {
        let word: String = report[at..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect();
        assert!(
            word == "--" || word == "--help" || typed(&word),
            "{args:?} names {word}, which was not typed:\n{report}"
        );
    }
    for (at, _) in report.match_indices("'vorda ") {
        let command = report[at + 7..]
            .split([' ', '\''])
            .next()
            .unwrap_or_default();
        assert!(
            command.starts_with('-') || typed(command),
            "{args:?} names vorda {command}, which was not typed:\n{report}"
        );
    }
}

/// Run `vorda --state TMP ARGS` in an empty folder with stdin an open pipe that is never
/// written or closed, and stderr on a fresh pseudo-terminal, or piped. Returns the exit code and
/// stderr. The command must stop within a few seconds without waiting for input, and leave the
/// folder empty: no baseline, policy or database is written.
#[cfg(unix)]
fn reviewer_run(args: &[&str], stderr_on_terminal: bool) -> (Option<i32>, String) {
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
    let (state, cwd) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut child = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", cwd.path())
        .env("TERM", "xterm-256color")
        .env("NO_COLOR", "1")
        .current_dir(cwd.path())
        .arg("--state")
        .arg(state.path())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(if stderr_on_terminal {
            Stdio::from(slave.try_clone().unwrap())
        } else {
            Stdio::piped()
        })
        .spawn()
        .unwrap();
    drop(slave);
    let stdin = child.stdin.take();
    let deadline = Instant::now() + Duration::from_secs(10);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("vorda {args:?} waited instead of stopping on its error");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    let stderr = if stderr_on_terminal {
        let mut shown = Vec::new();
        let _ = master.read_to_end(&mut shown);
        String::from_utf8_lossy(&shown).replace("\r\n", "\n")
    } else {
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    let written: Vec<_> = fs::read_dir(cwd.path()).unwrap().collect();
    assert!(written.is_empty(), "vorda {args:?} wrote {written:?}");
    (output.status.code(), stderr)
}

/// At a terminal, each reviewer line gets its own error, the exit code it gets off a terminal,
/// and a pointer to help: no tip, and no option or command the person did not type.
#[cfg(unix)]
#[test]
fn reviewer_lines_get_their_error_and_no_suggestion() {
    for args in REVIEWER_LINES {
        let (code, json) = reviewer_run(args, false);
        let json: serde_json::Value = serde_json::from_str(json.trim())
            .unwrap_or_else(|_| panic!("{args:?}: not one JSON line: {json:?}"));
        assert_eq!(json["status"], "usage_error", "{args:?}");
        assert_eq!(code, Some(64), "{args:?}");
        let (code, shown) = reviewer_run(args, true);
        assert_eq!(code, Some(64), "{args:?}");
        let message = json["error"].as_str().unwrap();
        assert!(
            shown.starts_with(&format!("error: {message}\n")),
            "{args:?}: {shown:?}"
        );
        assert!(
            !shown.contains("tip:") && !shown.contains("did you mean"),
            "{args:?} got a suggestion:\n{shown}"
        );
        assert!(
            shown.contains("--help") || message.contains("(see vorda "),
            "{args:?}: no pointer to help:\n{shown}"
        );
        names_only_what_was_typed(args, &shown);
    }
}
