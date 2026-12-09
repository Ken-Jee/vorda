use std::{
    collections::{HashMap, HashSet},
    fmt::Write,
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tree_sitter::{Node, ParseOptions, Parser};

use super::{
    baseline, findings_cli, input, sarif,
    secrets::{plain, redact},
};
use crate::{Error, Result};

mod java;

const HELP: &str = "Usage: vorda scan-code [PATH ...] [--format text|json|sarif] [--json | --sarif] [--baseline FILE | --write-baseline FILE]\n\
    Scan Java source for selected API risks and local Servlet input flows (offline preview).\n\
    --json (or --format json) ends with schema_version and vorda_version.\n\
    Exit 3 for findings, 2 for partial coverage with no unaccepted findings.";
const COVERAGE: &str = "Java preview covers selected APIs and bounded local flows. Project-wide analysis is incomplete.";
const MAX_SOURCE: u64 = 1_048_576;
const MAX_ENTRIES: usize = 100_000;
const BASELINE: baseline::Kind = baseline::Kind {
    schema: "vorda-scan-code-baseline/v1",
    name: "scan-code",
    status,
};

#[derive(Clone, Copy)]
enum Rule {
    WeakCipher,
    WeakHash,
    WeakRandom,
    CookieSecure,
    Sql,
    Traversal,
    Command,
}

impl Rule {
    const ALL: [Self; 7] = [
        Self::WeakCipher,
        Self::WeakHash,
        Self::WeakRandom,
        Self::CookieSecure,
        Self::Sql,
        Self::Traversal,
        Self::Command,
    ];

    fn info(self) -> (&'static str, u32, &'static str) {
        match self {
            Self::WeakCipher => ("java-weak-cipher", 327, "Weak cipher or ECB cipher mode"),
            Self::WeakHash => ("java-weak-hash", 328, "Weak message digest algorithm"),
            Self::WeakRandom => (
                "java-weak-random",
                330,
                "Servlet cookie value comes from a predictable random generator",
            ),
            Self::CookieSecure => (
                "java-cookie-secure",
                614,
                "Servlet cookie is added without the Secure flag",
            ),
            Self::Sql => (
                "java-sql-injection",
                89,
                "Request data reaches a SQL statement",
            ),
            Self::Traversal => (
                "java-path-traversal",
                22,
                "Request data reaches a filesystem or resource path",
            ),
            Self::Command => (
                "java-command-injection",
                78,
                "Request data reaches a process command",
            ),
        }
    }

    fn cwe(self) -> u32 {
        self.info().1
    }
}

pub fn command(args: &[String]) -> Result<i32> {
    findings_cli::command(
        &findings_cli::Scanner {
            help: HELP,
            baseline: BASELINE,
            scan,
            text,
            sarif: sarif_log,
        },
        args,
    )
}

fn findings(result: &Value) -> &[Value] {
    result["findings"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
}

fn string<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_default()
}

fn status(result: &Value) -> &'static str {
    if findings(result)
        .iter()
        .any(|finding| finding["accepted"] != true)
    {
        "issues-found"
    } else {
        "unknown"
    }
}

fn shown(cwd: &Path, path: &Path) -> String {
    redact(&path.strip_prefix(cwd).unwrap_or(path).to_string_lossy())
}

struct Scan {
    cwd: PathBuf,
    parser: Parser,
    visited: HashSet<PathBuf>,
    findings: Vec<Value>,
    errors: Vec<Value>,
    files_scanned: usize,
}

fn scan(roots: &[PathBuf]) -> Result<Value> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_java::LANGUAGE.into())
        .map_err(super::error)?;
    let mut scan = Scan {
        cwd: std::env::current_dir().map_err(super::error)?,
        parser,
        visited: HashSet::new(),
        findings: Vec::new(),
        errors: Vec::new(),
        files_scanned: 0,
    };
    for root in roots {
        match input::absolute(root) {
            Ok(root) => scan.visit(&root, 0),
            Err(error) => scan.problem(root, &error.to_string()),
        }
    }
    scan.findings.sort_by(|a, b| {
        (string(a, "path"), a["line"].as_u64(), string(a, "rule")).cmp(&(
            string(b, "path"),
            b["line"].as_u64(),
            string(b, "rule"),
        ))
    });
    scan.errors.sort_by(|a, b| {
        (string(a, "path"), string(a, "error")).cmp(&(string(b, "path"), string(b, "error")))
    });
    scan.errors.dedup();
    let mut result = json!({
        "files_scanned": scan.files_scanned,
        "coverage": "partial",
        "coverage_reason": COVERAGE,
        "findings": scan.findings,
        "errors": scan.errors,
    });
    result["status"] = json!(status(&result));
    Ok(result)
}

impl Scan {
    fn problem(&mut self, path: &Path, message: &str) {
        self.errors
            .push(json!({"path": shown(&self.cwd, path), "error": redact(message)}));
    }

    fn visit(&mut self, path: &Path, depth: usize) {
        if self.visited.len() >= MAX_ENTRIES {
            self.problem(path, "Scan reached the file and directory limit");
            return;
        }
        if depth > 64 {
            self.problem(path, "Scan reached the directory depth limit");
            return;
        }
        if !self.visited.insert(path.into()) {
            return;
        }
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(error) => return self.problem(path, &error.to_string()),
        };
        if input::linked(path) {
            self.problem(path, "Skipped symbolic link");
        } else if meta.is_dir() {
            let entries = match fs::read_dir(path) {
                Ok(entries) => entries,
                Err(error) => return self.problem(path, &error.to_string()),
            };
            for entry in entries {
                match entry {
                    Ok(entry) => {
                        let name = entry.file_name();
                        if !matches!(name.to_str(), Some(".git" | ".hg" | ".svn")) {
                            self.visit(&entry.path(), depth + 1);
                        }
                    }
                    Err(error) => self.problem(path, &error.to_string()),
                }
                if self.visited.len() >= MAX_ENTRIES {
                    self.problem(path, "Scan reached the file and directory limit");
                    break;
                }
            }
        } else if path
            .extension()
            .is_some_and(|extension| extension == "java")
        {
            if let Err(error) = self.java(path) {
                self.problem(path, &error.to_string());
            }
        } else if depth == 0 {
            self.problem(path, "Expected a Java source file or a directory");
        }
    }

    fn java(&mut self, path: &Path) -> Result<()> {
        let bytes = input::read_regular(path, None, MAX_SOURCE, false)?;
        let source = std::str::from_utf8(&bytes).map_err(super::error)?;
        let start = Instant::now();
        let mut timed_out =
            |_: &tree_sitter::ParseState| start.elapsed() > Duration::from_millis(500);
        let mut read = |offset, _| bytes.get(offset..).unwrap_or_default();
        let options = ParseOptions::new().progress_callback(&mut timed_out);
        let tree = self
            .parser
            .parse_with_options(&mut read, None, Some(options))
            .ok_or_else(|| {
                self.parser.reset();
                Error::new("Java parsing did not finish within its budget")
            })?;
        let root = tree.root_node();
        if root.has_error() {
            return Err(Error::new("Java syntax could not be parsed"));
        }
        if !within_budget(root) {
            return Err(Error::new(
                "Java syntax tree exceeded its node or depth limit",
            ));
        }
        let path = shown(&self.cwd, path);
        self.files_scanned += 1;
        let mut ordinals = HashMap::new();
        for hit in java::analyze(source, root) {
            let (rule, cwe, message) = hit.rule.info();
            let mut hash = Sha256::new();
            hash.update(b"vorda-scan-code-v1\0");
            hash.update(rule);
            hash.update(b"\0");
            hash.update(&bytes[hit.start..hit.end]);
            let identity = hash.finalize();
            let ordinal = ordinals.entry(identity).or_insert(0_u64);
            *ordinal += 1;
            let mut hash = Sha256::new();
            hash.update(identity);
            hash.update(ordinal.to_be_bytes());
            let hex: String = hash.finalize()[..8]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            self.findings.push(json!({
                "rule": rule, "cwe": format!("CWE-{cwe}"), "path": path, "line": hit.line,
                "message": message, "fingerprint": format!("sha256:{hex}"),
            }));
        }
        Ok(())
    }
}

fn within_budget(root: Node<'_>) -> bool {
    let mut cursor = root.walk();
    let (mut count, mut depth) = (1, 0);
    loop {
        if cursor.goto_first_child() {
            depth += 1;
        } else {
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    return true;
                }
                depth -= 1;
            }
        }
        count += 1;
        if count > 100_000 || depth > 96 {
            return false;
        }
    }
}

fn text(result: &Value, _terminal: Option<bool>) -> String {
    let mut out = String::new();
    for finding in findings(result) {
        let mark = if finding["accepted"] == true {
            " (accepted)"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "{}:{}: {} {} {}{mark}",
            plain(string(finding, "path")),
            finding["line"],
            plain(string(finding, "rule")),
            plain(string(finding, "cwe")),
            plain(string(finding, "message"))
        );
    }
    let _ = writeln!(
        out,
        "{} Java files checked. {COVERAGE}",
        result["files_scanned"]
    );
    out
}

fn sarif_log(result: &Value) -> Value {
    let rules: Vec<_> = Rule::ALL
        .iter()
        .map(|rule| {
            let (id, _, description) = rule.info();
            sarif::Rule { id, description }
        })
        .collect();
    let findings: Vec<_> = findings(result)
        .iter()
        .map(|finding| {
            let path = string(finding, "path");
            sarif::Finding {
                rule: string(finding, "rule").into(),
                level: sarif::Level::Warning,
                message: string(finding, "message").into(),
                path: path.into(),
                line: finding["line"].as_u64(),
                end_line: None,
                column: None,
                fingerprint: Some(baseline::place(
                    "vorda-scan-code-place-v1:",
                    string(finding, "fingerprint"),
                    path,
                )),
                accepted: (finding["accepted"] == true).then(|| string(finding, "reason").into()),
                properties: [("cwe".into(), finding["cwe"].clone())]
                    .into_iter()
                    .collect(),
            }
        })
        .collect();
    let problems: Vec<_> = result["errors"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|error| format!("{}: {}", string(error, "path"), string(error, "error")))
        .collect();
    let mut log = sarif::log(&rules, &findings, &problems);
    let run = &mut log["runs"][0];
    run["properties"] = json!({"coverage": "partial", "coverageReason": COVERAGE, "filesScanned": result["files_scanned"]});
    for (index, rule) in Rule::ALL.iter().enumerate() {
        run["tool"]["driver"]["rules"][index]["properties"] =
            json!({"cwe": format!("CWE-{}", rule.cwe())});
    }
    log
}
