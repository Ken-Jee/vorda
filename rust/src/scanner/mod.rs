use crate::domain::{InventoryOptions, Package, Record};
use crate::{Error, Result};
use serde_json::{json, Value};
use std::path::Path;

pub mod agentbom;
mod baseline;
pub mod browsers;
pub mod container;
pub(crate) mod coverage;
pub mod cpe;
pub mod distro;
pub mod epssdb;
pub mod feeds;
mod findings_cli;
pub mod iac;
pub mod input;
pub mod inventory;
pub mod osvdb;
pub mod osvdelta;
pub mod outputs;
pub mod own_code;
pub mod priority;
pub mod sarif;
pub mod secrets;
pub mod versions;
pub mod workflows;
mod yaml_tree;

pub fn inventory(options: &InventoryOptions) -> Result<Record> {
    inventory::collect(options)
}

pub fn scan(packages: &[Package], cache: &Path, offline: bool) -> Result<Record> {
    feeds::scan(packages, &mut feeds::Fetch::new(cache, offline))
}

/// A pattern written in the code, compiled once and kept. The readers match some of them once per
/// package or line, where compiling again each time costs far more than the match. Never call it
/// with text from a scanned file.
fn rx(pattern: &str) -> &'static regex::Regex {
    use std::{collections::HashMap, sync};
    type Patterns = sync::Mutex<HashMap<String, &'static regex::Regex>>;
    static PATTERNS: sync::OnceLock<Patterns> = sync::OnceLock::new();
    let mut patterns = PATTERNS.get_or_init(Patterns::default).lock().unwrap();
    if let Some(compiled) = patterns.get(pattern) {
        return compiled;
    }
    let compiled = Box::leak(Box::new(
        regex::Regex::new(pattern).expect("a valid static pattern"),
    ));
    patterns.insert(pattern.to_owned(), compiled);
    compiled
}

pub(crate) fn error(message: impl ToString) -> Error {
    Error {
        message: message.to_string(),
        class: "ValueError".into(),
        http_status: None,
        usage: false,
        busy: false,
        hint: None,
    }
}
pub(crate) fn record(value: Value) -> Record {
    value.as_object().cloned().unwrap_or_default()
}
pub(crate) fn string<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}
pub(crate) fn array(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or(&[])
}
pub(crate) fn package(
    name: &str,
    version: &str,
    ecosystem: &str,
    path: &str,
    dev: bool,
    origin: &str,
) -> Package {
    Package {
        name: name.into(),
        version: version.into(),
        ecosystem: ecosystem.into(),
        path: path.into(),
        scope: if dev {
            "likely-dev-only"
        } else {
            "reachable-unknown"
        }
        .into(),
        extra: record(json!({"origin":origin})),
    }
}
pub(crate) fn source_name(p: &Package) -> &str {
    p.extra
        .get("source_name")
        .and_then(Value::as_str)
        .unwrap_or(&p.name)
}
pub(crate) fn source_version(p: &Package) -> &str {
    p.extra
        .get("source_version")
        .and_then(Value::as_str)
        .unwrap_or(&p.version)
}
pub(crate) fn now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

#[cfg(test)]
mod tests;
