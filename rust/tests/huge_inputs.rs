//! A small repository can hold a file built to take far more memory than its size once parsed.
//! Such a file is refused before it is built, named, and leaves the scan unknown (exit 2).

use serde_json::Value;
use std::{fs, path::Path, process::Command};

/// Runs Vorda, on Linux with `limit` KiB of address space.
fn capped(limit: u32, args: &[&str]) -> (Option<i32>, Value) {
    let state = tempfile::tempdir().unwrap();
    let vorda = env!("CARGO_BIN_EXE_vorda");
    let mut run = if cfg!(target_os = "linux") {
        let mut shell = Command::new("sh");
        shell.args([
            "-c",
            &format!("ulimit -v {limit}; exec \"$@\""),
            "sh",
            vorda,
        ]);
        shell
    } else {
        Command::new(vorda)
    };
    let output = run
        .arg("--state")
        .arg(state.path())
        .args(args)
        .output()
        .unwrap();
    let result = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("no JSON result: {output:?}"));
    (output.status.code(), result)
}

/// Runs `command` on `root` and returns the exit code and the errors it named. The parsers used to
/// take 3 GB or more for these files; the process gets 1.2 GB.
fn errors(command: &str, root: &Path, args: &[&str]) -> (Option<i32>, String) {
    let root = root.to_str().unwrap();
    let (exit, result) = capped(1_200_000, &[&[command, "--root", root][..], args].concat());
    (exit, result["errors"].to_string())
}

/// `[0,0,0,...]` as the value of an extra key: 14 MB.
fn numbers(before: &str) -> String {
    format!(r#"{{{before}"x":[{}0]}}"#, "0,".repeat(7_000_000))
}

#[test]
fn a_json_lockfile_of_millions_of_values_is_refused_not_built() {
    for (name, before) in [
        ("package-lock.json", r#""lockfileVersion":3,"packages":{},"#),
        ("composer.lock", r#""packages":[],"#),
        (
            "Pipfile.lock",
            r#""_meta":{"pipfile-spec":6},"default":{},"#,
        ),
        ("packages.lock.json", r#""version":1,"dependencies":{},"#),
        ("bun.lock", r#""lockfileVersion":1,"packages":{},"#),
    ] {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join(name), numbers(before)).unwrap();
        let (exit, errors) = errors("inventory", root.path(), &[]);
        assert_eq!(exit, Some(2), "{name}: {errors}");
        assert!(
            errors.contains(name) && errors.contains("too large to read safely"),
            "{name}: {errors}"
        );
    }
}

#[test]
fn a_pom_of_millions_of_elements_is_refused_not_built() {
    let root = tempfile::tempdir().unwrap();
    let pom = format!("<project>{}</project>", "<a/>".repeat(1_100_000));
    fs::write(root.path().join("pom.xml"), pom).unwrap();
    let (exit, errors) = errors("inventory", root.path(), &[]);
    assert_eq!(exit, Some(2), "{errors}");
    assert!(errors.contains("too many to read safely"), "{errors}");
}

#[test]
fn agent_settings_of_millions_of_values_are_refused_not_built() {
    let root = tempfile::tempdir().unwrap();
    let servers = "[mcp_servers.a]\n".repeat(1_100_000);
    fs::write(root.path().join(".mcp.json"), numbers("")).unwrap();
    fs::create_dir(root.path().join(".codex")).unwrap();
    fs::write(root.path().join(".codex/config.toml"), servers).unwrap();
    let home = tempfile::tempdir().unwrap();
    let home = home.path().to_str().unwrap();
    let (exit, errors) = errors(
        "agentbom",
        root.path(),
        &["--home", home, "--offline", "--no-save"],
    );
    assert_eq!(exit, Some(2), "{errors}");
    for name in [".mcp.json", "config.toml"] {
        assert!(errors.contains(name), "{name}: {errors}");
    }
    assert_eq!(errors.matches("read safely").count(), 2, "{errors}");
}

/// The manifest read beside a lockfile that lists nothing, to see whether that can be right.
#[test]
fn a_manifest_of_millions_of_values_is_refused_not_built() {
    for (lock, empty, manifest) in [
        ("Cargo.lock", "version = 4\n", "Cargo.toml"),
        (
            "Pipfile.lock",
            r#"{"_meta":{"pipfile-spec":6},"default":{},"develop":{}}"#,
            "Pipfile",
        ),
    ] {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join(lock), empty).unwrap();
        let values = format!("[package]\nx = [{}0]\n", "0,".repeat(7_000_000));
        fs::write(root.path().join(manifest), values).unwrap();
        let (exit, errors) = errors("inventory", root.path(), &[]);
        assert_eq!(exit, Some(2), "{manifest}: {errors}");
        assert!(
            errors.contains(&format!("no readable {manifest}")),
            "{manifest}: {errors}"
        );
    }
}

/// The manifest of a crate that a lockfile higher up lists, read to match the two.
#[test]
fn a_workspace_member_of_millions_of_values_is_refused_not_built() {
    let root = tempfile::tempdir().unwrap();
    let package = "[[package]]\nname = \"member\"\nversion = \"1.0.0\"\n";
    fs::write(
        root.path().join("Cargo.lock"),
        format!("version = 4\n\n{package}"),
    )
    .unwrap();
    let workspace = "[workspace]\nmembers = [\"member\"]\n";
    fs::write(root.path().join("Cargo.toml"), workspace).unwrap();
    let member = format!(
        "[package]\nname = \"member\"\nversion = \"1.0.0\"\nx = [{}0]\n",
        "0,".repeat(7_000_000)
    );
    fs::create_dir(root.path().join("member")).unwrap();
    fs::write(root.path().join("member/Cargo.toml"), member).unwrap();
    let (exit, errors) = errors("inventory", root.path(), &[]);
    assert_eq!(exit, Some(2), "{errors}");
    assert!(
        errors.contains("does not list this folder as a workspace member"),
        "{errors}"
    );
}

/// 72,000 variables that each hold a copy of one 16 KB value would take over a gigabyte.
#[test]
fn a_dockerfile_of_long_values_is_refused_not_built() {
    let root = tempfile::tempdir().unwrap();
    let mut dockerfile = format!("FROM a\nARG V={}\n", "x".repeat(16_000));
    for line in 0..9_000 {
        dockerfile += "ARG";
        for i in 0..8 {
            dockerfile += &format!(" A{line}_{i}=$V");
        }
        dockerfile += "\n";
    }
    fs::write(root.path().join("Dockerfile"), dockerfile).unwrap();
    let (exit, result) = capped(600_000, &["iac", "--json", root.path().to_str().unwrap()]);
    assert_eq!(exit, Some(2), "{result}");
    let errors = result["errors"].to_string();
    assert!(errors.contains("needs too much work to check"), "{errors}");
}
