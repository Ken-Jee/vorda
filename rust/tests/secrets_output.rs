//! `vorda secrets` text output: a file name cannot forge, hide or reorder output lines, or run a
//! CI workflow command.
//!
//! No token is written in this file. Every token is built at run time from a fixed seed.

mod secrets_support;
use secrets_support::*;

/// Every way the names below try to break out of their line.
#[cfg(unix)]
fn assert_one_line_each(text: &str, lines: usize) {
    assert_eq!(text.lines().count(), lines, "{text}");
    for raw in ['\x1b', '\r', '\u{85}', '\u{202e}', '\u{2028}'] {
        assert!(!text.contains(raw), "raw {raw:?}: {text:?}");
    }
    assert!(!text.contains("##["), "legacy workflow command: {text}");
    for line in text.lines() {
        assert!(
            !line.trim_start().starts_with("::"),
            "workflow command: {line}"
        );
    }
}

#[cfg(unix)]
#[test]
fn control_characters_in_file_names_are_escaped_in_text_output() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0x5EC2_E75A_11CE_0601);
    let names = [
        "evil\nFAKE.txt:1:1: clean \x1b[2K\rname.txt",
        "::stop-commands::x.txt",
        "a\u{202e}txt.exe",
        "x##[add-mask]y.txt",
        "line\u{2028}next\u{85}end.txt",
    ];
    let tokens: Vec<String> = ["ghp_", "gho_", "ghs_", "ghr_", "ghu_", "ghp_"]
        .iter()
        .map(|p| rng.token(p))
        .collect();
    for (name, token) in names.iter().zip(&tokens) {
        write(root, name, token);
    }
    let shown = [
        r"evil\nFAKE.txt:1:1: clean \u{1b}[2K\rname.txt:1:1: ",
        r"a\u{202e}txt.exe:1:1: ",
        r"x#\u{23}[add-mask]y.txt:1:1: ",
        r"line\u{2028}next\u{85}end.txt:1:1: ",
    ];

    // A folder scan run with no PATH prints each path with ./ in front.
    let run = secrets_in(root, &[], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    assert_one_line_each(&run.stdout, 6);
    for part in shown {
        assert!(run.stdout.contains(part), "{part}: {}", run.stdout);
    }

    // JSON keeps the real name.
    let result = json(&secrets_in(root, &["--json"], &tokens));
    let paths: Vec<&str> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap())
        .collect();
    for name in names {
        assert!(paths.contains(&format!("./{name}").as_str()), "{paths:?}");
    }

    // The same in --staged, where paths have no `./` in front, and in --history, where each line
    // starts with the commit.
    repo(root);
    git(root, &["add", "-A"]);
    let run = secrets_in(root, &["--staged"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    assert_one_line_each(&run.stdout, 6);
    assert!(
        run.stdout.contains(r"./::stop-commands::x.txt:1:1: "),
        "{}",
        run.stdout
    );
    git(root, &["commit", "-q", "-m", "names"]);
    let run = secrets_in(root, &["--history"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    assert_one_line_each(&run.stdout, 6);
    for part in shown {
        assert!(run.stdout.contains(part), "{part}: {}", run.stdout);
    }

    // Unreadable files are listed on stderr, escaped the same way.
    if unsafe { libc::geteuid() } != 0 {
        let name = "locked\n::error::forged";
        write(root, name, &tokens[5]);
        let path = root.join(name);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let run = secrets_in(root, &[], &tokens);
        assert_eq!(run.code, 3, "{}", run.stderr);
        assert_one_line_each(&run.stderr, 1);
        assert!(
            run.stderr.contains(r"locked\n::error::forged"),
            "{}",
            run.stderr
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}
