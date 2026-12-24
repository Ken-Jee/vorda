use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt::Write,
    fs,
    path::{Path, PathBuf},
    rc::Rc,
    time::{Duration, Instant},
};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tree_sitter::{Node, ParseOptions, Parser, Tree};

use super::{
    baseline, findings_cli, input, sarif,
    secrets::{plain, redact},
};
use crate::{Error, Result};

mod java;
mod python;
mod ts;

const HELP: &str = "Usage: vorda scan-code [PATH ...] [--format text|json|sarif] [--json | --sarif] [--baseline FILE | --write-baseline FILE]\n\
    Scan Java, Python, TypeScript and JavaScript source for selected security risks and input flows (offline preview).\n\
    Flows are followed within each file. Java request input is also followed into another scanned file when exactly one method can run.\n\
    --json (or --format json) ends with schema_version and vorda_version.\n\
    Exit 3 for findings, 2 for partial coverage with no unaccepted findings.";
const COVERAGE: &str = "Java, Python, TypeScript and JavaScript preview covers selected APIs and flows within each file. Calls into other files are followed only for Java request input, and only where exactly one method can run; a file whose calls reached a limit is listed under errors.";
const MAX_SOURCE: u64 = 1_048_576;
const MAX_ENTRIES: usize = 100_000;
/// Java files analysed together have at most this many syntax tree nodes, and so do the parsed
/// files kept for the next caller.
const MAX_JAVA_NODES: usize = 1 << 18;
/// All following of Java calls between files does at most this much work: a floor plus an
/// allowance per syntax tree node of the scanned Java files.
const JAVA_CALLS_FLOOR: usize = 1 << 20;
const JAVA_CALLS_PER_NODE: usize = 8;
/// What parsing a Java file again costs per syntax tree node.
const JAVA_PARSE_COST: usize = 3;
/// About how many bytes are kept of the calls into other files until every file has been read.
const MAX_JAVA_CALLERS: usize = 1 << 26;
/// Methods of helper files that are remembered at a time.
const MAX_JAVA_METHODS: usize = 1 << 19;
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
    Xss,
    Ldap,
    XPath,
}

impl Rule {
    const ALL: [Self; 10] = [
        Self::WeakCipher,
        Self::WeakHash,
        Self::WeakRandom,
        Self::CookieSecure,
        Self::Sql,
        Self::Traversal,
        Self::Command,
        Self::Xss,
        Self::Ldap,
        Self::XPath,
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
            Self::Xss => (
                "java-xss",
                79,
                "A page displays input from a visitor without escaping it. A browser could run it as code. Escape the text for HTML before writing it to the page.",
            ),
            Self::Ldap => (
                "java-ldap-injection",
                90,
                "Text sent to your site is pasted into a directory (LDAP) search filter, so a visitor \
                 could change the search to find or sign in as other users. Pass the value as a filter \
                 argument ({0}), or escape it for LDAP first, for example with Spring's \
                 LdapEncoder.filterEncode.",
            ),
            Self::XPath => (
                "java-xpath-injection",
                643,
                "Text sent to your site is pasted into an XPath query over an XML document, so a \
                 visitor could change the query to read records they should not see. Keep the query \
                 fixed and pass the value as an XPath variable.",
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
    py_parser: Parser,
    ts_parser: Parser,
    tsx_parser: Parser,
    ts_helpers: ts::HelperCache,
    current_root: Option<PathBuf>,
    visited: HashSet<PathBuf>,
    findings: Vec<Value>,
    errors: Vec<Value>,
    files_scanned: usize,
    java: JavaCalls,
}

/// What following Java calls between files needs once every file has been checked on its own.
#[derive(Default)]
struct JavaCalls {
    project: java::exact::Project,
    pending: Vec<JavaCaller>,
    /// About how many bytes `pending` takes.
    pending_size: usize,
    /// Per file with findings, where they are and how often each text was seen.
    found: HashMap<PathBuf, (HashSet<(usize, u32)>, Ordinals)>,
    parsed: HashMap<PathBuf, Rc<java::exact::Parsed>>,
    /// Syntax tree nodes of the files in `parsed`.
    cached: usize,
    /// Of each file loaded so far, its size in nodes and the methods calls can be followed into.
    helpers: HashMap<PathBuf, (usize, Rc<java::exact::Methods>)>,
    /// How many methods `helpers` holds.
    methods: usize,
    /// Syntax tree nodes of all scanned files.
    nodes: usize,
    /// Work left for following calls.
    work: usize,
}

/// A file that passes request input to classes of other files.
struct JavaCaller {
    path: PathBuf,
    nodes: usize,
    wanted: HashSet<java::exact::Name>,
    packages: java::exact::Packages,
    /// What its own check already reported as partly checked.
    unchecked: Vec<(usize, java::Partial)>,
    /// A limit already left some of these calls out.
    limited: bool,
}

type Ordinals = HashMap<[u8; 32], u64>;

fn scan(roots: &[PathBuf]) -> Result<Value> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_java::LANGUAGE.into())
        .map_err(super::error)?;
    let mut py_parser = Parser::new();
    py_parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .map_err(super::error)?;
    let mut ts_parser = Parser::new();
    ts_parser
        .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
        .map_err(super::error)?;
    let mut tsx_parser = Parser::new();
    tsx_parser
        .set_language(&tree_sitter_typescript::LANGUAGE_TSX.into())
        .map_err(super::error)?;
    let mut scan = Scan {
        cwd: std::env::current_dir().map_err(super::error)?,
        parser,
        py_parser,
        ts_parser,
        tsx_parser,
        ts_helpers: ts::HelperCache::default(),
        current_root: None,
        visited: HashSet::new(),
        findings: Vec::new(),
        errors: Vec::new(),
        files_scanned: 0,
        java: JavaCalls::default(),
    };
    for root in roots {
        match input::absolute(root) {
            Ok(root) => {
                scan.current_root = if root.is_dir() {
                    Some(root.clone())
                } else {
                    root.parent().map(Path::to_path_buf)
                };
                scan.visit(&root, 0);
            }
            Err(error) => scan.problem(root, &error.to_string()),
        }
    }
    scan.java_calls();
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
                        let entry_path = entry.path();
                        if !name
                            .to_str()
                            .is_some_and(|n| should_skip_dir(&entry_path, n))
                        {
                            self.visit(&entry_path, depth + 1);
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
                let source = input::read_regular(path, None, MAX_SOURCE, false).unwrap_or_default();
                let source = String::from_utf8_lossy(&source);
                self.java.project.add_unread(path, &source);
                self.problem(path, &error.to_string());
            }
        } else if path.extension().is_some_and(|extension| extension == "py") {
            if let Err(error) = self.python(path) {
                self.problem(path, &error.to_string());
            }
        } else if ts::is_ts_or_js(path) {
            if let Err(error) = self.typescript(path) {
                self.problem(path, &error.to_string());
            }
        } else if depth == 0 {
            self.problem(
                path,
                "Expected a Java, Python, TypeScript or JavaScript source file or a directory",
            );
        }
    }

    fn parse_java(&mut self, bytes: &[u8]) -> Result<Tree> {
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
        Ok(tree)
    }

    fn java(&mut self, file: &Path) -> Result<()> {
        let bytes = input::read_regular(file, None, MAX_SOURCE, false)?;
        let source = std::str::from_utf8(&bytes).map_err(super::error)?;
        let tree = self.parse_java(&bytes)?;
        let path = shown(&self.cwd, file);
        self.files_scanned += 1;
        let mut ordinals = HashMap::new();
        let report = java::analyze(source, tree.root_node());
        let nodes = tree.root_node().descendant_count();
        self.java.nodes += nodes;
        self.java
            .project
            .add(file, &report.packages.own, &report.types);
        for (line, why) in &report.unchecked {
            self.errors.push(json!({
                "path": path,
                "error": format!("Code starting at line {line} {}; it was only partly checked", why.reason()),
            }));
        }
        let mut places = HashSet::new();
        for hit in report.hits {
            places.insert((hit.start, hit.rule.cwe()));
            self.java_finding(&path, &bytes, &mut ordinals, &hit);
        }
        if !places.is_empty() {
            self.java.found.insert(file.into(), (places, ordinals));
        }
        if !report.wanted.is_empty() || report.limited {
            let mut caller = JavaCaller {
                path: file.into(),
                nodes,
                wanted: report.wanted,
                packages: report.packages,
                unchecked: report.unchecked,
                limited: report.limited,
            };
            let size = report.wanted_size
                + caller.packages.size()
                + std::mem::size_of_val(&caller.unchecked[..]);
            if self.java.pending_size + size > MAX_JAVA_CALLERS {
                caller.wanted = HashSet::new();
                caller.packages = java::exact::Packages::default();
                caller.unchecked = Vec::new();
                caller.limited = true;
            } else {
                self.java.pending_size += size;
            }
            self.java.pending.push(caller);
        }
        Ok(())
    }

    fn java_finding(&mut self, path: &str, bytes: &[u8], ordinals: &mut Ordinals, hit: &java::Hit) {
        let (rule, cwe, message) = hit.rule.info();
        self.push_finding(
            path, bytes, ordinals, rule, cwe, message, hit.line, hit.start, hit.end,
        );
    }

    /// Checks the files that pass request input to another file once more, together with the
    /// files that certainly receive it. This only ever adds findings, and one note for a file
    /// whose calls a limit cut short: findings already reported keep their fingerprints.
    fn java_calls(&mut self) {
        // With files left out, a second class of the same name could go unseen.
        if self.visited.len() >= MAX_ENTRIES {
            return;
        }
        self.java.work =
            JAVA_CALLS_FLOOR.saturating_add(self.java.nodes.saturating_mul(JAVA_CALLS_PER_NODE));
        let mut added = BTreeMap::new();
        for caller in std::mem::take(&mut self.java.pending) {
            let (units, hits, limited) = if self.java.project.is_full() {
                (Vec::new(), Vec::new(), true)
            } else {
                self.follow_java(&caller)
            };
            if limited || caller.limited {
                self.errors.push(json!({
                    "path": shown(&self.cwd, &caller.path),
                    "error": "Following request input from this file into other files reached a limit; those calls were only partly checked",
                }));
            }
            for hit in hits {
                let unit = &units[hit.unit];
                let place = (hit.start, hit.rule.cwe());
                let known = self.java.found.get(&unit.path);
                if known.is_none_or(|(places, _)| !places.contains(&place)) {
                    added
                        .entry((unit.path.clone(), place))
                        .or_insert_with(|| (unit.clone(), hit));
                }
            }
        }
        for ((path, _), (unit, hit)) in added {
            let mut ordinals = self
                .java
                .found
                .get_mut(&path)
                .map(|(_, ordinals)| std::mem::take(ordinals))
                .unwrap_or_default();
            let shown = shown(&self.cwd, &path);
            self.java_finding(&shown, unit.source.as_bytes(), &mut ordinals, &hit);
            self.java.found.entry(path).or_default().1 = ordinals;
        }
    }

    /// Checks one caller with the files its calls certainly reach, loading them level by level.
    /// Returns the files, what was found in them, and whether a limit left something out.
    fn follow_java(
        &mut self,
        caller: &JavaCaller,
    ) -> (Vec<Rc<java::exact::Parsed>>, Vec<java::Hit>, bool) {
        let mut units: Vec<Rc<java::exact::Parsed>> = Vec::new();
        let mut hits = Vec::new();
        let mut nodes = caller.nodes;
        // Of the files left out, and of the last analysis.
        let (mut skipped, mut cut) = (false, false);
        let mut wanted = None;
        loop {
            let mut found: BTreeMap<PathBuf, Vec<&java::exact::Name>> = BTreeMap::new();
            for name in wanted.as_ref().unwrap_or(&caller.wanted) {
                let (from, packages) = units
                    .get(name.from)
                    .map_or((&caller.path, &caller.packages), |unit| {
                        (&unit.path, unit.packages())
                    });
                if let Some(path) = self.java.project.locate(name, packages, from.parent()) {
                    if path != caller.path && units.iter().all(|unit| unit.path != path) {
                        found.entry(path.into()).or_default().push(name);
                    }
                }
            }
            let mut more = Vec::new();
            for (path, names) in found {
                match self.java_helper(&path) {
                    Some((size, methods)) => {
                        if names.iter().any(|name| name.is_among(&methods)) {
                            more.push((path, size));
                        }
                    }
                    None => skipped = true,
                }
            }
            let mut loaded = Vec::new();
            for (path, size) in more {
                if units.len().max(1) + loaded.len() >= java::exact::MAX_UNITS
                    || nodes + size > MAX_JAVA_NODES
                {
                    skipped = true;
                } else if let Some(file) = self.parsed(&path) {
                    nodes += size;
                    loaded.push(file);
                } else {
                    skipped = true;
                }
            }
            if loaded.is_empty() {
                break;
            }
            if units.is_empty() {
                let Some(first) = self.load(&caller.path) else {
                    skipped = true;
                    break;
                };
                units.push(first);
            }
            units.append(&mut loaded);
            let report = java::analyze_calls(&self.java.project, &units, self.java.work);
            self.java.work -= report.work;
            cut = report.limited
                || report
                    .unchecked
                    .iter()
                    .any(|member| !caller.unchecked.contains(member));
            hits = report.hits;
            wanted = Some(report.wanted);
        }
        (units, hits, skipped || cut)
    }

    /// The size of a file and the methods calls can be followed into. `None` when it can no
    /// longer be loaded.
    fn java_helper(&mut self, path: &Path) -> Option<(usize, Rc<java::exact::Methods>)> {
        if !self.java.helpers.contains_key(path) {
            let file = self.parsed(path)?;
            let methods: usize = file.methods.values().map(|names| 1 + names.len()).sum();
            if self.java.methods + methods > MAX_JAVA_METHODS {
                self.java.helpers.clear();
                self.java.methods = 0;
            }
            self.java.methods += methods;
            self.java
                .helpers
                .insert(path.into(), (file.nodes, file.methods.clone()));
        }
        self.java.helpers.get(path).cloned()
    }

    /// Parses a file again, or not once the work for following calls is spent.
    fn load(&mut self, path: &Path) -> Option<Rc<java::exact::Parsed>> {
        if self.java.work == 0 {
            return None;
        }
        let bytes = input::read_regular(path, None, MAX_SOURCE, false).ok()?;
        let tree = self.parse_java(&bytes).ok()?;
        let source = String::from_utf8(bytes).ok()?;
        let parsed = java::exact::Parsed::new(path.into(), source, tree);
        let cost = parsed.nodes.saturating_mul(JAVA_PARSE_COST);
        self.java.work = self.java.work.saturating_sub(cost);
        Some(Rc::new(parsed))
    }

    /// A helper file, kept for the next caller.
    fn parsed(&mut self, path: &Path) -> Option<Rc<java::exact::Parsed>> {
        if let Some(parsed) = self.java.parsed.get(path) {
            return Some(parsed.clone());
        }
        let parsed = self.load(path)?;
        if self.java.cached + parsed.nodes > MAX_JAVA_NODES {
            self.java.parsed.clear();
            self.java.cached = 0;
        }
        self.java.cached += parsed.nodes;
        self.java.parsed.insert(path.into(), parsed.clone());
        Some(parsed)
    }

    fn python(&mut self, path: &Path) -> Result<()> {
        let bytes = input::read_regular(path, None, MAX_SOURCE, false)?;
        let source = std::str::from_utf8(&bytes).map_err(super::error)?;
        let start = Instant::now();
        let mut timed_out =
            |_: &tree_sitter::ParseState| start.elapsed() > Duration::from_millis(500);
        let mut read = |offset, _| bytes.get(offset..).unwrap_or_default();
        let options = ParseOptions::new().progress_callback(&mut timed_out);
        let tree = self
            .py_parser
            .parse_with_options(&mut read, None, Some(options))
            .ok_or_else(|| {
                self.py_parser.reset();
                Error::new("Python parsing did not finish within its budget")
            })?;
        let root = tree.root_node();
        if root.has_error() {
            return Err(Error::new("Python syntax could not be parsed"));
        }
        if !within_budget(root) {
            return Err(Error::new(
                "Python syntax tree exceeded its node or depth limit",
            ));
        }
        let path = shown(&self.cwd, path);
        let hits = python::analyze(source, root)?;
        self.files_scanned += 1;
        let mut ordinals = HashMap::new();
        for hit in hits {
            let info = hit.rule.info();
            self.push_finding(
                &path,
                &bytes,
                &mut ordinals,
                info.id,
                info.cwe,
                info.message,
                hit.line,
                hit.start,
                hit.end,
            );
        }
        Ok(())
    }

    fn typescript(&mut self, path: &Path) -> Result<()> {
        let bytes = input::read_regular(path, None, MAX_SOURCE, false)?;
        let source = std::str::from_utf8(&bytes).map_err(super::error)?;
        let parser = if ts::uses_tsx(path) {
            &mut self.tsx_parser
        } else {
            &mut self.ts_parser
        };
        let (source, tree) = ts::parse(parser, source)?;
        let root = tree.root_node();
        if !within_budget(root) {
            return Err(Error::new(
                "TypeScript/JavaScript syntax tree exceeded its node or depth limit",
            ));
        }
        let shown_path = shown(&self.cwd, path);
        let hits = ts::analyze(
            &source,
            root,
            self.current_root.as_deref(),
            Some(path),
            &mut self.ts_helpers,
        )?;
        self.files_scanned += 1;
        let mut ordinals = HashMap::new();
        for hit in hits {
            let info = hit.rule.info();
            self.push_finding(
                &shown_path,
                &bytes,
                &mut ordinals,
                info.id,
                info.cwe,
                info.message,
                hit.line,
                hit.start,
                hit.end,
            );
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn push_finding(
        &mut self,
        path: &str,
        bytes: &[u8],
        ordinals: &mut HashMap<[u8; 32], u64>,
        rule: &str,
        cwe: u32,
        message: &str,
        line: usize,
        start: usize,
        end: usize,
    ) {
        let mut hash = Sha256::new();
        hash.update(b"vorda-scan-code-v1\0");
        hash.update(rule);
        hash.update(b"\0");
        hash.update(&bytes[start..end]);
        let identity: [u8; 32] = hash.finalize().into();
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
            "rule": rule, "cwe": format!("CWE-{cwe}"), "path": path, "line": line,
            "message": message, "fingerprint": format!("sha256:{hex}"),
        }));
    }
}

fn should_skip_dir(path: &Path, name: &str) -> bool {
    match name {
        ".git" | ".hg" | ".svn" | "node_modules" | "__pycache__" | "site-packages"
        | "dist-packages" | ".tox" | ".mypy_cache" | ".pytest_cache" => true,
        ".venv" | "venv" => path.join("pyvenv.cfg").is_file(),
        _ => false,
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
        "{} source files checked. {COVERAGE}",
        result["files_scanned"]
    );
    out
}

fn sarif_log(result: &Value) -> Value {
    let total = Rule::ALL.len() + python::RULES.len() + ts::RULES.len();
    let mut rules: Vec<sarif::Rule<'static>> = Vec::with_capacity(total);
    let mut rule_cwes: Vec<u32> = Vec::with_capacity(total);
    for rule in Rule::ALL {
        let (id, cwe, description) = rule.info();
        rules.push(sarif::Rule { id, description });
        rule_cwes.push(cwe);
    }
    for rule in python::RULES {
        let info = rule.info();
        rules.push(sarif::Rule {
            id: info.id,
            description: info.message,
        });
        rule_cwes.push(info.cwe);
    }
    for rule in ts::RULES {
        let info = rule.info();
        rules.push(sarif::Rule {
            id: info.id,
            description: info.message,
        });
        rule_cwes.push(info.cwe);
    }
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
    for (index, cwe) in rule_cwes.iter().enumerate() {
        run["tool"]["driver"]["rules"][index]["properties"] = json!({"cwe": format!("CWE-{cwe}")});
    }
    log
}
