//! A small SARIF 2.1.0 writer for commands whose findings point at places in files, such as
//! `vorda secrets`. The caller supplies its rules, its findings and any problems that left the
//! scan incomplete; this module only shapes them into one run of a SARIF log.

use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::path::Path;

/// SARIF's result levels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Error,
    Warning,
    Note,
}

impl Level {
    fn as_str(self) -> &'static str {
        match self {
            Level::Error => "error",
            Level::Warning => "warning",
            Level::Note => "note",
        }
    }
}

/// One rule a finding can refer to by `id`.
pub struct Rule<'a> {
    pub id: &'a str,
    /// One line naming what the rule finds, shown as the rule's short description.
    pub description: &'a str,
}

/// One finding at a place in a file.
pub struct Finding {
    pub rule: String,
    pub level: Level,
    pub message: String,
    /// The file's path as the command shows it: relative paths stay relative (resolved against
    /// the folder the command ran in or the repository root), absolute paths become `file:` URIs.
    pub path: String,
    /// 1-based line, if known.
    pub line: Option<u64>,
    /// Inclusive last line of a source span, if known.
    pub end_line: Option<u64>,
    /// 1-based column in Unicode code points, if known (SARIF's `unicodeCodePoints`). Leave it
    /// out when only a byte column is known.
    pub column: Option<u64>,
    /// A value that stays the same for the same finding across runs; written to
    /// `partialFingerprints` under `vorda/v1`.
    pub fingerprint: Option<String>,
    /// Set when the finding was reviewed and accepted: the reason, written as an external
    /// suppression.
    pub accepted: Option<String>,
    /// Extra values for the result's `properties` bag.
    pub properties: Map<String, Value>,
}

/// One run of a SARIF log. `rules` should list every rule the tool has; a finding whose rule is
/// not listed gets a `ruleId` with no `ruleIndex`. Each entry in `problems` (something that could
/// not be scanned) becomes an error notification and marks the run as not fully successful.
pub fn log(rules: &[Rule], findings: &[Finding], problems: &[String]) -> Value {
    let index: HashMap<&str, usize> = rules.iter().enumerate().map(|(i, r)| (r.id, i)).collect();
    let results: Vec<Value> = findings
        .iter()
        .map(|finding| {
            let physical = physical(
                &finding.path,
                finding.line,
                finding.end_line,
                finding.column,
            );
            let mut result = json!({
                "ruleId": finding.rule,
                "level": finding.level.as_str(),
                "message": {"text": finding.message},
                "locations": [{"physicalLocation": physical}],
            });
            if let Some(&i) = index.get(finding.rule.as_str()) {
                result["ruleIndex"] = json!(i);
            }
            if let Some(fingerprint) = &finding.fingerprint {
                result["partialFingerprints"] = json!({"vorda/v1": fingerprint});
            }
            if let Some(reason) = &finding.accepted {
                result["suppressions"] =
                    json!([{"kind": "external", "status": "accepted", "justification": reason}]);
            }
            if !finding.properties.is_empty() {
                result["properties"] = Value::Object(finding.properties.clone());
            }
            result
        })
        .collect();
    let notifications: Vec<Value> = problems
        .iter()
        .map(|text| json!({"level": "error", "message": {"text": text}}))
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "vorda",
                "version": env!("CARGO_PKG_VERSION"),
                "rules": rules.iter().map(|r| json!({
                    "id": r.id,
                    "shortDescription": {"text": r.description},
                })).collect::<Vec<_>>(),
            }},
            "columnKind": "unicodeCodePoints",
            "invocations": [{
                "executionSuccessful": problems.is_empty(),
                "toolExecutionNotifications": notifications,
            }],
            "results": results,
        }],
    })
}

/// An informational notification (level `note`) for something at a place in `path` that was
/// not fully checked, linked to its rule when it has one. It leaves `executionSuccessful` as it is.
pub fn note(
    rule: Option<&str>,
    text: &str,
    path: &str,
    line: Option<u64>,
    column: Option<u64>,
) -> Value {
    let mut note = json!({
        "level": "note",
        "message": {"text": text},
        "locations": [{"physicalLocation": physical(path, line, None, column)}],
    });
    if let Some(rule) = rule {
        note["associatedRule"] = json!({"id": rule});
    }
    note
}

/// A `physicalLocation`: the file's URI and, when the line is known, its region.
fn physical(path: &str, line: Option<u64>, end_line: Option<u64>, column: Option<u64>) -> Value {
    let mut region = Map::new();
    if let Some(line) = line {
        region.insert("startLine".into(), json!(line));
        if let Some(end) = end_line.filter(|&end| end > line) {
            region.insert("endLine".into(), json!(end));
        }
        if let Some(column) = column {
            region.insert("startColumn".into(), json!(column));
        }
    }
    let mut physical = json!({"artifactLocation": {"uri": uri(path)}});
    if !region.is_empty() {
        physical["region"] = Value::Object(region);
    }
    physical
}

/// A path as a SARIF URI: absolute paths as `file:` URIs, relative paths as relative references
/// with `/` separators (a backslash is one only on Windows), no leading `./`, and every byte
/// outside the unreserved set and `/` percent-encoded (so a `:`, `#`, `?`, `%`, backslash or
/// space in a name cannot change its meaning).
fn uri(path: &str) -> String {
    if Path::new(path).is_absolute() {
        if let Ok(url) = url::Url::from_file_path(path) {
            return url.to_string();
        }
    }
    // A backslash separates folders only on Windows; elsewhere it is part of a name.
    let path = if cfg!(windows) {
        path.replace('\\', "/")
    } else {
        path.to_string()
    };
    let mut path = path.as_str();
    while let Some(rest) = path.strip_prefix("./") {
        path = rest.trim_start_matches('/');
    }
    let mut out = String::with_capacity(path.len());
    for &byte in path.as_bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~/".contains(&byte) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_paths_become_encoded_relative_references() {
        assert_eq!(uri("./a b/c.env"), "a%20b/c.env");
        assert_eq!(uri("././x"), "x");
        assert_eq!(uri("../up/#1?.txt"), "../up/%231%3F.txt");
        assert_eq!(uri("c:d%e"), "c%3Ad%25e");
        assert_eq!(uri("é"), "%C3%A9");
        assert_eq!(uri(".//sub/f"), "sub/f");
        if cfg!(windows) {
            assert_eq!(uri(r"dir\f.txt"), "dir/f.txt");
        } else {
            assert_eq!(uri(r"a\b.env"), "a%5Cb.env");
            assert_eq!(uri(r"\\evil\x.env"), "%5C%5Cevil%5Cx.env");
        }
    }

    #[cfg(unix)]
    #[test]
    fn absolute_paths_become_file_uris() {
        assert_eq!(uri("/repo/a b.env"), "file:///repo/a%20b.env");
    }

    #[test]
    fn a_log_has_rules_results_and_notifications() {
        let rules = [
            Rule {
                id: "one",
                description: "First",
            },
            Rule {
                id: "two",
                description: "Second",
            },
        ];
        let findings = [Finding {
            rule: "two".into(),
            level: Level::Warning,
            message: "m".into(),
            path: "./f".into(),
            line: Some(3),
            end_line: None,
            column: None,
            fingerprint: Some("fp".into()),
            accepted: Some("ok".into()),
            properties: Map::new(),
        }];
        let log = log(&rules, &findings, &["x: unreadable".into()]);
        let run = &log["runs"][0];
        assert_eq!(run["tool"]["driver"]["rules"][1]["id"], "two");
        let result = &run["results"][0];
        assert_eq!(result["ruleIndex"], 1);
        assert_eq!(result["level"], "warning");
        let location = &result["locations"][0]["physicalLocation"];
        assert_eq!(location["artifactLocation"]["uri"], "f");
        assert_eq!(location["region"], json!({"startLine": 3}));
        assert_eq!(result["partialFingerprints"]["vorda/v1"], "fp");
        assert_eq!(result["suppressions"][0]["justification"], "ok");
        assert!(result.get("properties").is_none());
        assert_eq!(run["invocations"][0]["executionSuccessful"], false);
        assert_eq!(
            run["invocations"][0]["toolExecutionNotifications"][0]["message"]["text"],
            "x: unreadable"
        );
    }
}
