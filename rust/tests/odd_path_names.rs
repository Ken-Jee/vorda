//! A file or folder name can be any bytes on Linux. One that is not valid Unicode must not stop
//! the scan: what is in the folder is still read or named, and the exit code still says so.
#![cfg(target_os = "linux")]

use serde_json::Value;
use std::{
    ffi::OsStr,
    fs,
    os::unix::{ffi::OsStrExt, fs::symlink},
    path::{Path, PathBuf},
    process::{Command, Output},
};

/// A folder below `root` whose name is not valid Unicode.
fn odd(root: &Path) -> PathBuf {
    root.join(OsStr::from_bytes(b"bad\xff"))
}

fn write(path: PathBuf, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

fn vorda(args: &[&OsStr]) -> Output {
    let state = tempfile::tempdir().unwrap();
    Command::new(env!("CARGO_BIN_EXE_vorda"))
        .arg("--state")
        .arg(state.path())
        .args(args)
        .env_remove("VORDA_ADVISORIES")
        .output()
        .unwrap()
}

/// The JSON a command printed, with its exit code.
fn json(command: &str, root: &Path, rest: &[&str]) -> (Option<i32>, Value) {
    let mut args = vec![OsStr::new(command), OsStr::new("--root"), root.as_os_str()];
    args.extend(rest.iter().map(OsStr::new));
    let output = vorda(&args);
    let result = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("no JSON result: {output:?}"));
    (output.status.code(), result)
}

#[test]
fn a_lockfile_in_a_folder_with_an_odd_name_is_read() {
    let root = tempfile::tempdir().unwrap();
    write(
        odd(root.path()).join("go.sum"),
        "example.com/a v1.2.3 h1:x=\n",
    );
    let (_, inventory) = json("inventory", root.path(), &[]);
    assert_eq!(
        inventory["packages"][0]["name"], "example.com/a",
        "{inventory}"
    );
    let (_, scan) = json("scan", root.path(), &["--offline", "--json"]);
    assert_eq!(scan["packages"][0]["version"], "v1.2.3", "{scan}");
}

#[test]
fn what_cannot_be_checked_in_a_folder_with_an_odd_name_is_named() {
    // Each shape is reported through its own path in the walk.
    type Build = fn(&Path);
    let shapes: [(&str, i32, Build); 5] = [
        ("No supported lockfile", 2, |root| {
            write(
                odd(root).join("package.json"),
                r#"{"dependencies":{"a":"1"}}"#,
            )
        }),
        ("regenerate the lockfile", 2, |root| {
            write(odd(root).join("package-lock.json"), "{")
        }),
        ("test, example or benchmark", 2, |root| {
            write(odd(&root.join("tests")).join("package-lock.json"), "{")
        }),
        ("holds no supported lockfile", 0, |root| {
            write(odd(root).join("pyvenv.cfg"), "home = /usr\n");
        }),
        ("skipped symlink directory", 2, |root| {
            symlink("/etc", odd(root)).unwrap()
        }),
    ];
    for (reason, code, build) in shapes {
        let root = tempfile::tempdir().unwrap();
        build(root.path());
        let (exit, result) = json("inventory", root.path(), &[]);
        assert!(result.to_string().contains(reason), "{reason}: {result}");
        assert_eq!(exit, Some(code), "{reason}: {result}");
    }
}

#[test]
fn agent_settings_in_a_folder_with_an_odd_name_are_read() {
    let root = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let project = odd(root.path());
    write(
        project.join(".mcp.json"),
        r#"{"mcpServers":{"files":{"command":"npx","args":["some-server"]}}}"#,
    );
    write(
        project.join(".claude/settings.json"),
        r#"{"permissions":{"defaultMode":"bypassPermissions"}}"#,
    );
    write(
        project.join(".claude/skills/s/SKILL.md"),
        "---\nname: helper\n---\ntext\n",
    );
    let home = home.path().to_str().unwrap();
    let (_, result) = json(
        "agentbom",
        root.path(),
        &["--home", home, "--offline", "--no-save"],
    );
    let text = result.to_string();
    for found in ["some-server", "bypassPermissions", "helper"] {
        assert!(text.contains(found), "{found}: {result}");
    }
}

#[test]
fn an_argument_that_is_not_valid_unicode_is_a_usage_error() {
    let output = vorda(&[OsStr::new("scan"), OsStr::from_bytes(b"bad\xff")]);
    assert_eq!(output.status.code(), Some(64), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("not valid Unicode"));
}
