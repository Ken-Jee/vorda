//! Every lockfile and manifest Vorda reads fails closed: input its parser cannot understand makes
//! the scan unknown and names the file. It never yields a finding, a package or a silent clean.
//! The table is `LOCKS` itself, so a newly supported file format is covered without editing this.
use serde_json::{json, Value};
use std::{fs, process::Command};
use vorda::{
    scanner::{feeds::KEV, inventory::LOCKS},
    store::{identity, now},
};

/// Unparseable input of the shapes real repositories produce: an unresolved merge, a file cut off
/// mid-write, and bytes that are not text.
const GARBAGE: &[(&str, &[u8])] = &[
    ("merge conflict", b"<<<<<<< ours\n=======\n>>>>>>> theirs\n"),
    (
        "truncated",
        b"{\"packages\": {\"node_modules/example\": {\"version\": \"1.2",
    ),
    ("binary", b"\x00\x9f\x92\x96\xff\xfe\x00\x01"),
];

#[test]
fn every_lockfile_parser_fails_closed_on_garbage() {
    let state = tempfile::tempdir().unwrap();
    let cache = state.path().join("cache");
    fs::create_dir(&cache).unwrap();
    // KEV is fetched on every online scan; serve it from the cache so the network stays out.
    let url = KEV.to_string();
    fs::write(
        cache.join(format!(
            "{}.json",
            identity(&json!([url, Value::Null])).unwrap()
        )),
        json!({"source_url": url, "checked": now(), "data": {"vulnerabilities": []}}).to_string(),
    )
    .unwrap();
    let mut failures = Vec::new();
    for name in LOCKS {
        for (shape, bytes) in GARBAGE {
            let root = tempfile::tempdir().unwrap();
            fs::write(root.path().join(name), bytes).unwrap();
            let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
                .env("VORDA_ADVISORIES", "online")
                .env("HTTPS_PROXY", "http://localhost:9")
                .env("HTTP_PROXY", "http://localhost:9")
                .env("NO_PROXY", "")
                .arg("--state")
                .arg(state.path())
                .args(["scan", "--json", "--root"])
                .arg(root.path())
                .output()
                .unwrap();
            let Ok(result) = serde_json::from_slice::<Value>(&output.stdout) else {
                failures.push(format!("{name} ({shape}): no JSON result"));
                continue;
            };
            let empty = |key: &str| result[key].as_array().is_none_or(Vec::is_empty);
            let named = result["errors"].to_string().contains(*name);
            if output.status.code() != Some(2)
                || result["status"] != "unknown"
                || !named
                || !empty("findings")
                || !empty("packages")
            {
                failures.push(format!(
                    "{name} ({shape}): exit {:?}, status {}, file named in errors: {named}, findings {}, packages {}",
                    output.status.code(),
                    result["status"],
                    result["findings"],
                    result["packages"],
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
