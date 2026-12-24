//! A file with very many entries is read at the speed of its size, not held up by work repeated
//! for every entry. Each time limit is several times what the run takes and well below what it
//! took when the readers compiled their patterns again for each entry.

use serde_json::Value;
use std::{
    fs,
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

fn timed(command: &str, root: &Path, args: &[&str]) -> (Option<i32>, Value, Duration) {
    let state = tempfile::tempdir().unwrap();
    let start = Instant::now();
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .arg("--state")
        .arg(state.path())
        .args([command, "--root"])
        .arg(root)
        .args(args)
        .output()
        .unwrap();
    let taken = start.elapsed();
    let result = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("no JSON result: {output:?}"));
    (output.status.code(), result, taken)
}

#[test]
fn a_yarn_lock_far_over_the_package_cap_is_refused_quickly() {
    let root = tempfile::tempdir().unwrap();
    let mut lock = String::from("# yarn lockfile v1\n\n");
    for i in 0..400_000 {
        lock += &format!("a{i}@^1:\n  version \"1.0.0\"\n");
    }
    fs::write(root.path().join("yarn.lock"), lock).unwrap();
    let (exit, result, taken) = timed("inventory", root.path(), &[]);
    assert_eq!(exit, Some(2), "{result}");
    let errors = result["errors"].to_string();
    assert!(
        errors.contains("over the per-input cap of 20000"),
        "{errors}"
    );
    assert!(taken < Duration::from_secs(20), "{taken:?}");
}

#[test]
fn agent_settings_with_thousands_of_servers_are_read_quickly() {
    let root = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let servers: Vec<String> = (0..5_000)
        .map(|i| format!(r#""s{i}":{{"command":"npx","args":["some-server-{i}"]}}"#))
        .collect();
    let settings = format!(r#"{{"mcpServers":{{{}}}}}"#, servers.join(","));
    fs::write(root.path().join(".mcp.json"), settings).unwrap();
    let home = home.path().to_str().unwrap();
    let args = ["--home", home, "--offline", "--no-save"];
    let (_, result, taken) = timed("agentbom", root.path(), &args);
    // Every server, and the settings file itself.
    assert_eq!(result["items"].as_array().unwrap().len(), 5_001);
    assert!(taken < Duration::from_secs(20), "{taken:?}");
}

#[test]
fn a_dockerfile_with_thousands_of_variables_is_checked_quickly() {
    let root = tempfile::tempdir().unwrap();
    let mut dockerfile = String::from("FROM a\nARG A0=x\n");
    for i in 1..18_000 {
        dockerfile += &format!("ARG A{i}=${{A{}}}\n", i - 1);
    }
    fs::write(root.path().join("Dockerfile"), dockerfile).unwrap();
    let start = Instant::now();
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .args(["iac", "--json"])
        .arg(root.path())
        .output()
        .unwrap();
    let taken = start.elapsed();
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["status"], "issues-found", "{result}");
    assert_eq!(result["errors"], serde_json::json!([]));
    assert!(taken < Duration::from_secs(20), "{taken:?}");
}
