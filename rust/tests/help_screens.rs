//! The everyday help screens at a terminal: they fit 80 columns as written, a narrower
//! terminal gets them broken at spaces (never inside a word), only real commands count as
//! commands in error messages, and every flag a command accepts is in its help and the docs.

use std::{fs, path::Path, process::Command};

const SCREENS: [&str; 7] = ["", "scan", "check", "secrets", "workflows", "iac", "setup"];

fn vorda(dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vorda"));
    command
        .arg("--state")
        .arg(dir.join("state"))
        .args(args)
        .current_dir(dir)
        .env("HOME", dir)
        .env_remove("NO_COLOR")
        .env("TERM", "xterm-256color");
    command
}

fn help_args(command: &str) -> Vec<&str> {
    [command, "--help"]
        .into_iter()
        .filter(|a| !a.is_empty())
        .collect()
}

/// Run `command` with every stream on a fresh pseudo-terminal `columns` wide; its exit code
/// and what it printed, with line ends as `\n`.
fn terminal(mut command: Command, columns: u16) -> (Option<i32>, String) {
    use std::fs::File;
    use std::io::Read;
    use std::os::fd::FromRawFd;
    let (mut master, mut slave) = (-1, -1);
    let size = libc::winsize {
        ws_row: 50,
        ws_col: columns,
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
    let text = String::from_utf8_lossy(&bytes).replace("\r\n", "\n");
    let text = regex::Regex::new("\x1b\\[[0-9;]*m")
        .unwrap()
        .replace_all(&text, "");
    (code, text.into_owned())
}

/// Compares `text` with tests/snapshots/help/NAME.txt; VORDA_UPDATE_SNAPSHOTS=1 rewrites it.
fn matches_snapshot(name: &str, text: &str) {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/snapshots/help/{name}.txt"));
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
fn help_fits_80_columns_as_written_and_breaks_at_spaces_when_narrower() {
    let dir = tempfile::tempdir().unwrap();
    for command in SCREENS {
        let args = help_args(command);
        let piped = vorda(dir.path(), &args).output().unwrap();
        assert_eq!(piped.status.code(), Some(0), "{command}");
        let piped = String::from_utf8(piped.stdout).unwrap();
        let name = if command.is_empty() { "vorda" } else { command };
        for columns in [80u16, 60] {
            let (code, shown) = terminal(vorda(dir.path(), &args), columns);
            assert_eq!(code, Some(0), "{command}");
            matches_snapshot(&format!("{name}-{columns}"), &shown);
            // No line is wider than the terminal, so the terminal never breaks one itself,
            // except a single word (a link) longer than the whole line.
            for line in shown.lines() {
                assert!(
                    line.chars().count() <= usize::from(columns) || !line.trim().contains(' '),
                    "{name}-{columns}: {line}"
                );
            }
            // Every word is there, whole and in order.
            assert_eq!(
                shown.split_whitespace().collect::<Vec<_>>(),
                piped.split_whitespace().collect::<Vec<_>>(),
                "{name}-{columns}"
            );
        }
        // At 80 columns the terminal shows the help exactly as written.
        assert_eq!(terminal(vorda(dir.path(), &args), 80).1, piped, "{name}");
    }
}

#[test]
fn only_real_commands_count_as_commands_in_error_messages() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("s");
    let state = state.to_str().unwrap();
    for (args, unrecognized) in [
        (&["vorda", "scan", "."][..], "vorda"),
        (&["vorda"], "vorda"),
        (&["help", "vorda"], "vorda"),
        (&["--state", state, "--state"], "--state"),
    ] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vorda"));
        command
            .args(args)
            .current_dir(dir.path())
            .env("HOME", dir.path());
        let (code, shown) = terminal(command, 80);
        assert_eq!(code, Some(64), "{args:?}: {shown}");
        assert!(
            shown.contains(&format!("error: unrecognized command: {unrecognized}")),
            "{args:?}: {shown}"
        );
        assert!(
            shown.contains("Run 'vorda --help' to see all commands."),
            "{args:?}: {shown}"
        );
        assert!(!shown.contains("takes no arguments"), "{args:?}: {shown}");
    }
    // Each listed command is one vorda runs: its help prints and exits 0.
    for command in vorda::cli::commands() {
        let args: &[&str] = if command == "help" {
            &["help"]
        } else {
            &[command, "--help"]
        };
        let output = vorda(dir.path(), args).output().unwrap();
        assert_eq!(output.status.code(), Some(0), "{command}: {output:?}");
        assert!(!output.stdout.is_empty(), "{command}");
    }
}

/// The flags the argument loop of `function` in the source file `file` matches.
fn flags_in(file: &str, function: &str) -> Vec<String> {
    let source =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src").join(file)).unwrap();
    let start = source
        .find(function)
        .unwrap_or_else(|| panic!("{function} in {file}"));
    // The function ends at the first line that closes a top-level item.
    let end = start + source[start..].find("\n}\n").unwrap();
    let mut flags: Vec<String> = regex::Regex::new(r#""(--[a-z][a-z-]*)""#)
        .unwrap()
        .captures_iter(&source[start..end])
        .map(|c| c[1].to_string())
        .filter(|flag| flag != "--help")
        .collect();
    flags.sort();
    flags.dedup();
    flags
}

#[test]
fn every_flag_a_command_accepts_is_in_its_help_and_the_docs() {
    let dir = tempfile::tempdir().unwrap();
    let docs = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../docs/cli.md")).unwrap();
    let help = |args: &[&str]| {
        let output = vorda(dir.path(), args).output().unwrap();
        String::from_utf8(output.stdout).unwrap()
    };
    let scan_like = format!(
        "{}{}{}",
        help(&["scan", "--help"]),
        help(&["check", "--help"]),
        help(&["inventory", "--help"])
    );
    // secrets, workflows and iac read --format, --json and --sarif through one shared parser.
    let output_flags = flags_in("scanner/findings_cli.rs", "pub(crate) fn read(");
    assert_eq!(output_flags, ["--format", "--json", "--sarif"]);
    let with_output = |mut flags: Vec<String>| {
        flags.extend(output_flags.iter().cloned());
        flags.sort();
        flags.dedup();
        flags
    };
    for (flags, shown, command) in [
        (
            flags_in("cli.rs", "fn scan_args("),
            scan_like,
            "scan, check or inventory",
        ),
        (
            with_output(flags_in("scanner/secrets.rs", "pub fn command(")),
            help(&["secrets", "--help"]),
            "secrets",
        ),
        (
            with_output(flags_in("scanner/workflows.rs", "pub fn command(")),
            help(&["workflows", "--help"]),
            "workflows",
        ),
        (
            with_output(flags_in(
                "scanner/findings_cli.rs",
                "pub(super) fn command(",
            )),
            help(&["iac", "--help"]),
            "iac",
        ),
        (
            with_output(flags_in(
                "scanner/findings_cli.rs",
                "pub(super) fn command(",
            )),
            help(&["scan-code", "--help"]),
            "scan-code",
        ),
    ] {
        assert!(flags.len() >= 4, "{command}: {flags:?}");
        for flag in &flags {
            let listed = regex::Regex::new(&format!(
                r"(^|[\s\[|,(]){}([\s\]|,=)]|$)",
                regex::escape(flag)
            ))
            .unwrap();
            assert!(
                listed.is_match(&shown),
                "{command} accepts {flag}, its help does not list it"
            );
            assert!(
                listed.is_match(&docs),
                "{command} accepts {flag}, docs/cli.md does not list it"
            );
        }
    }
}
