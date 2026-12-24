//! Offline Python security analysis for `vorda scan-code`.
//!
//! Uses `tree-sitter-python` with bounded lexical/control-flow tracking within a single module
//! and table-driven sinks for high-precision web, command, deserialization, XXE, SSRF, crypto,
//! and filesystem checks.

use std::collections::{HashMap, HashSet};

use tree_sitter::Node;

use crate::{Error, Result};

/// Rule metadata emitted in JSON, text, and SARIF output.
#[derive(Clone, Copy)]
pub(super) struct RuleInfo {
    pub id: &'static str,
    pub cwe: u32,
    pub message: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum PyRule {
    SqlInjection,
    CommandInjection,
    CodeInjection,
    UnsafeYamlLoad,
    UnsafeDeserialization,
    Ssti,
    Xxe,
    Ssrf,
    WeakPasswordHash,
    PathTraversal,
}

impl PyRule {
    pub(super) const ALL: [Self; 10] = [
        Self::SqlInjection,
        Self::CommandInjection,
        Self::CodeInjection,
        Self::UnsafeYamlLoad,
        Self::UnsafeDeserialization,
        Self::Ssti,
        Self::Xxe,
        Self::Ssrf,
        Self::WeakPasswordHash,
        Self::PathTraversal,
    ];

    pub(super) const fn info(self) -> RuleInfo {
        match self {
            Self::SqlInjection => RuleInfo {
                id: "py-sql-injection",
                cwe: 89,
                message: "User input from a web request is built directly into a SQL query string. An attacker can change the query to read, alter, or delete database records. Pass user values as query parameters (such as ? or %s with a separate values tuple) instead of formatting them into SQL text.",
            },
            Self::CommandInjection => RuleInfo {
                id: "py-command-injection",
                cwe: 78,
                message: "User input from a web request reaches a shell command. An attacker can inject shell operators such as ;, |, or $() to run arbitrary commands on the server. Use subprocess.run with a fixed argument list and keep shell=False.",
            },
            Self::CodeInjection => RuleInfo {
                id: "py-code-injection",
                cwe: 94,
                message: "User input from a web request is passed to eval, exec, or compile. An attacker can execute arbitrary Python code inside the server process. Replace dynamic code evaluation with ast.literal_eval or a safe data parser.",
            },
            Self::UnsafeYamlLoad => RuleInfo {
                id: "py-unsafe-yaml-load",
                cwe: 502,
                message: "YAML is parsed with an unsafe PyYAML loader that can construct arbitrary Python objects. Untrusted YAML input can run arbitrary code during parsing. Use yaml.safe_load or pass Loader=yaml.SafeLoader instead.",
            },
            Self::UnsafeDeserialization => RuleInfo {
                id: "py-unsafe-deserialization",
                cwe: 502,
                message: "User input from a web request is deserialized with pickle or marshal. An attacker can craft a payload that executes arbitrary code as soon as it is loaded. Replace pickle with a data-only format such as JSON.",
            },
            Self::Ssti => RuleInfo {
                id: "py-ssti",
                cwe: 1336,
                message: "User input from a web request is compiled directly as a Jinja2 or Flask template string. An attacker can inject template expressions to read secrets or run arbitrary code on the server. Render a fixed template file and pass user values only as template variables.",
            },
            Self::Xxe => RuleInfo {
                id: "py-xxe",
                cwe: 611,
                message: "An XML parser explicitly enables external entity resolution. Untrusted XML documents can read local server files or trigger internal network requests. Disable external entities or parse XML with defusedxml.",
            },
            Self::Ssrf => RuleInfo {
                id: "py-ssrf",
                cwe: 918,
                message: "A server-side HTTP request uses a URL controlled directly by web request input. An attacker can point the server at internal services or cloud metadata endpoints. Restrict requests to an explicit allowlist of trusted hosts and schemes.",
            },
            Self::WeakPasswordHash => RuleInfo {
                id: "py-weak-password-hash",
                cwe: 916,
                message: "A password is hashed with a fast, unsalted digest algorithm (MD5 or SHA-1) instead of a slow password-hashing function. If hashes leak, attackers can crack them rapidly. Hash passwords with Argon2, bcrypt, or hashlib.scrypt using a unique per-password salt.",
            },
            Self::PathTraversal => RuleInfo {
                id: "py-path-traversal",
                cwe: 22,
                message: "User input from a web request is used to build a filesystem path without restricting it to a safe base folder. An attacker can include ../ sequences to read or overwrite sensitive files. Strip directory components with os.path.basename or verify that the resolved path stays inside your intended base directory.",
            },
        }
    }
}

/// All Python rules registered for SARIF output.
pub(super) const RULES: [PyRule; 10] = PyRule::ALL;

/// A single finding emitted by the Python analyzer.
pub(super) struct Hit {
    pub rule: PyRule,
    pub line: usize,
    pub start: usize,
    pub end: usize,
}

const MAX_DEPTH: usize = 256;
const MAX_STEPS: usize = 262_144;
const MAX_CONST_LEN: usize = 256;

const SHELL_EXECUTABLES: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ash",
    "ksh",
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
];

const UNSAFE_YAML_LOADERS: &[&str] = &[
    "Loader",
    "UnsafeLoader",
    "FullLoader",
    "CLoader",
    "CUnsafeLoader",
    "CFullLoader",
];

const SQL_EXEC_METHODS: &[&str] = &["execute", "executemany", "executescript", "raw"];

const HTTP_CLIENT_METHODS: &[&str] = &[
    "get", "post", "put", "delete", "patch", "head", "options", "request",
];

/// Analyzes a parsed Python syntax tree and returns deduplicated findings.
/// Returns an error when analysis exceeds its step or depth budget so truncated files fail closed.
pub(super) fn analyze(source: &str, root: Node<'_>) -> Result<Vec<Hit>> {
    analyze_with_budget(source, root, MAX_STEPS, MAX_DEPTH)
}

fn analyze_with_budget(
    source: &str,
    root: Node<'_>,
    max_steps: usize,
    max_depth: usize,
) -> Result<Vec<Hit>> {
    if has_python2_syntax(source, root) {
        return Err(Error::new("Python 2 syntax is not supported"));
    }
    let module = collect_module_info(source, root);
    let mut analyzer = Analyzer {
        source,
        module,
        hits: Vec::new(),
        steps: 0,
        max_steps,
        max_depth,
        budget_exhausted: false,
        conditional_guard_vars: HashSet::new(),
        checked_var_refs: HashSet::new(),
    };
    let mut env = Env::new();
    analyzer.walk_block(root, &mut env, 0);
    if analyzer.budget_exhausted {
        return Err(Error::new(
            "Python analysis exceeded its step or depth limit",
        ));
    }
    dedupe_hits(&mut analyzer.hits);
    Ok(analyzer.hits)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum ValueKind {
    #[default]
    Unknown,
    HttpRequest,
    OsModule,
    OsPathModule,
    SubprocessModule,
    YamlModule,
    PickleModule,
    HashlibModule,
    RequestsModule,
    UrllibModule,
    UrllibRequestModule,
    JinjaModule,
    LxmlModule,
    LxmlEtreeModule,
    XmlModule,
    XmlSaxModule,
    XmlSaxHandlerModule,
    Base64Module,
    PathCtor,
    PathObject,
    ConstantAllowlist,
    // Directly imported callables:
    OsSystemFn,
    OsPopenFn,
    SubprocessRunFn,
    YamlLoadFn,
    YamlUnsafeLoadFn,
    YamlUnsafeLoader,
    PickleLoadsFn,
    RenderTemplateStringFn,
    JinjaTemplateCtor,
    JinjaEnvCtor,
    JinjaEnvObject,
    LxmlXmlParserCtor,
    RequestsMethodFn,
    UrlopenFn,
    HashlibWeakFn,
    HashlibNewFn,
    WeakHashObject,
    SendFileFn,
    SaxExternalGesConst,
    Base64DecodeFn,
    FlaskModule,
    QuartModule,
    FlaskAppCtor,
    FlaskApp,
    BottleModule,
    BottleAppCtor,
    BottleApp,
    BottleRouteDec,
    SafePrimitive,
}

#[derive(Clone, Debug, Default)]
struct Value {
    kind: ValueKind,
    tainted_http: bool,
    /// True when the value carries unquoted shell metacharacters from HTTP input (`shlex.quote` clears this only).
    tainted_cmd: bool,
    /// True when the value's URL host/scheme itself is HTTP-controlled (not a fixed `https://host/{x}`).
    tainted_url_host: bool,
    /// True when the value may carry uncontained path traversal segments (`../`).
    tainted_path: bool,
    /// True when the value starts with a fixed URL origin (`https://host/` or `BASE + "/..."`).
    has_fixed_origin: bool,
    /// True when the value ends with a path separator after a fixed non-root directory prefix (`"/srv/data/"`, `BASE + "/"`).
    has_fixed_path_prefix: bool,
    /// True when `..` traversal segments have been ruled out on this value (`'..' not in x`).
    path_no_dotdot: bool,
    /// True when a leading `/` has been ruled out (`'/' not in x`, `not x.startswith('/')`, `not os.path.isabs(x)`, or Flask `<path:x>`).
    path_no_leading_slash: bool,
    /// True when the path has been normalized (`realpath`, `abspath`, `normpath`, `Path.resolve`, `Path.absolute`).
    is_normalized_path: bool,
    /// True when the value is a Python `list`/`tuple` (or concatenation of them), e.g. `subprocess` arg list.
    is_sequence: bool,
    seq_is_empty: bool,
    seq_first_is_shell: bool,
    seq_first_tainted: bool,
    seq_has_shell_flag: bool,
    /// Variables path-validated by this boolean/lookup result (e.g. `ok = is_safe_path(...)`, `repo = get_repo(id)`).
    checked_path_vars: Vec<String>,
    /// If `Some(guard_var)`, this value is path-safe whenever `guard_var` is truthy (`if guard and x: if not check(x): return`).
    path_safe_when_truthy: Option<String>,
    /// True when the value is a whole HTTP request container (`request.args`, `request.get_json()`),
    /// which must never be cleared as a whole by a single guard or lookup check.
    is_payload_container: bool,
    has_sql_clause: bool,
    constant: Option<String>,
}

impl Value {
    fn kind(kind: ValueKind) -> Self {
        Self {
            kind,
            ..Self::default()
        }
    }

    fn safe() -> Self {
        Self {
            kind: ValueKind::SafePrimitive,
            ..Self::default()
        }
    }

    fn constant(text: String) -> Self {
        let has_sql = has_sql_statement_syntax(&text);
        let fixed_origin = has_fixed_url_origin_prefix(&text);
        let fixed_path_prefix = has_fixed_dir_prefix(&text);
        let constant = (text.len() <= MAX_CONST_LEN).then_some(text);
        Self {
            kind: ValueKind::SafePrimitive,
            has_fixed_origin: fixed_origin,
            has_fixed_path_prefix: fixed_path_prefix,
            has_sql_clause: has_sql,
            constant,
            ..Self::default()
        }
    }

    fn http_tainted() -> Self {
        Self {
            tainted_http: true,
            tainted_cmd: true,
            tainted_url_host: true,
            tainted_path: true,
            ..Self::default()
        }
    }

    fn http_payload() -> Self {
        Self {
            is_payload_container: true,
            ..Self::http_tainted()
        }
    }

    fn merge(&self, other: &Self) -> Self {
        let kind = if self.kind == other.kind {
            self.kind
        } else {
            ValueKind::Unknown
        };
        let constant = match (&self.constant, &other.constant) {
            (Some(a), Some(b)) if a == b => Some(a.clone()),
            _ => None,
        };
        let checked_path_vars: Vec<String> = self
            .checked_path_vars
            .iter()
            .filter(|v| other.checked_path_vars.contains(v))
            .cloned()
            .collect();
        let path_safe_when_truthy =
            match (&self.path_safe_when_truthy, &other.path_safe_when_truthy) {
                (Some(a), Some(b)) if a == b => Some(a.clone()),
                (Some(a), None) if !other.tainted_path => Some(a.clone()),
                (None, Some(b)) if !self.tainted_path => Some(b.clone()),
                _ => None,
            };
        Self {
            kind,
            tainted_http: self.tainted_http || other.tainted_http,
            tainted_cmd: self.tainted_cmd || other.tainted_cmd,
            tainted_url_host: self.tainted_url_host || other.tainted_url_host,
            tainted_path: self.tainted_path || other.tainted_path,
            has_fixed_origin: self.has_fixed_origin && other.has_fixed_origin,
            has_fixed_path_prefix: self.has_fixed_path_prefix && other.has_fixed_path_prefix,
            path_no_dotdot: self.path_no_dotdot && other.path_no_dotdot,
            path_no_leading_slash: self.path_no_leading_slash && other.path_no_leading_slash,
            is_normalized_path: self.is_normalized_path && other.is_normalized_path,
            is_sequence: self.is_sequence && other.is_sequence,
            seq_is_empty: self.seq_is_empty && other.seq_is_empty,
            seq_first_is_shell: self.seq_first_is_shell || other.seq_first_is_shell,
            seq_first_tainted: self.seq_first_tainted || other.seq_first_tainted,
            seq_has_shell_flag: self.seq_has_shell_flag || other.seq_has_shell_flag,
            checked_path_vars,
            path_safe_when_truthy,
            is_payload_container: self.is_payload_container || other.is_payload_container,
            has_sql_clause: self.has_sql_clause || other.has_sql_clause,
            constant,
        }
    }

    fn without_taint(mut self) -> Self {
        self.tainted_http = false;
        self.tainted_cmd = false;
        self.tainted_url_host = false;
        self.tainted_path = false;
        self
    }

    fn without_cmd_taint(mut self) -> Self {
        self.tainted_cmd = false;
        self
    }

    fn without_path_taint(mut self) -> Self {
        self.tainted_path = false;
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NarrowKind {
    /// Clears all taint (SQL, command, code, SSRF, path, etc.).
    All,
    /// Clears `tainted_path` only (leaves SQL/command/SSRF taint intact).
    PathOnly,
    /// Rules out `..` traversal segments; clears `tainted_path` once leading `/` is also ruled out
    /// (or when appended after a fixed directory prefix).
    PathNoDotDot,
    /// Rules out leading `/` (`'/' not in x`, `not x.startswith('/')`, `not os.path.isabs(x)`);
    /// clears `tainted_path` once `..` is also ruled out.
    PathNoLeadingSlash,
}

impl NarrowKind {
    fn union(self, other: Self) -> Self {
        match (self, other) {
            (Self::All, _) | (_, Self::All) => Self::All,
            (Self::PathOnly, _) | (_, Self::PathOnly) => Self::PathOnly,
            (Self::PathNoDotDot, Self::PathNoLeadingSlash)
            | (Self::PathNoLeadingSlash, Self::PathNoDotDot) => Self::PathOnly,
            (Self::PathNoDotDot, Self::PathNoDotDot) => Self::PathNoDotDot,
            (Self::PathNoLeadingSlash, Self::PathNoLeadingSlash) => Self::PathNoLeadingSlash,
        }
    }

    fn intersect(self, other: Self) -> Option<Self> {
        match (self, other) {
            (Self::All, k) | (k, Self::All) => Some(k),
            (Self::PathOnly, k) | (k, Self::PathOnly) => Some(k),
            (Self::PathNoDotDot, Self::PathNoDotDot) => Some(Self::PathNoDotDot),
            (Self::PathNoLeadingSlash, Self::PathNoLeadingSlash) => Some(Self::PathNoLeadingSlash),
            (Self::PathNoDotDot, Self::PathNoLeadingSlash)
            | (Self::PathNoLeadingSlash, Self::PathNoDotDot) => None,
        }
    }
}

type Env = HashMap<String, Value>;
type GuardNarrowings = (Vec<(String, NarrowKind)>, Vec<(String, NarrowKind)>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RouteFramework {
    Flask,
    Bottle,
    Other,
}

#[derive(Default)]
struct RouteParams {
    safe: HashSet<String>,
    path_safe: HashSet<String>,
    path_tainted: HashSet<String>,
    flask_path: HashSet<String>,
    leading_slash_path: HashSet<String>,
}

#[derive(Default)]
struct ModuleFlags {
    imports_web_server: bool,
    imports_jinja: bool,
    imports_flask: bool,
    imports_bottle: bool,
}

struct ModuleInfo {
    values: Env,
    flags: ModuleFlags,
}

struct Analyzer<'a> {
    source: &'a str,
    module: ModuleInfo,
    hits: Vec<Hit>,
    steps: usize,
    max_steps: usize,
    max_depth: usize,
    budget_exhausted: bool,
    /// Tracks guard variable names referenced by any `Value::path_safe_when_truthy` so
    /// `bind_target` and `walk_if` skip scanning `env` in O(1) when no conditional guard exists.
    conditional_guard_vars: HashSet<String>,
    /// Tracks variable names referenced by any `Value::checked_path_vars` so `bind_target`
    /// drops stale check entries on reassignment in O(1) when no matching check is active.
    checked_var_refs: HashSet<String>,
}

impl<'a> Analyzer<'a> {
    fn charge(&mut self, cost: usize) -> bool {
        if self.budget_exhausted {
            return false;
        }
        self.steps = self.steps.saturating_add(cost.max(1));
        if self.steps > self.max_steps {
            self.budget_exhausted = true;
            return false;
        }
        true
    }

    fn spend_step(&mut self) -> bool {
        self.charge(1)
    }

    fn clone_env(&mut self, env: &Env) -> Env {
        if !self.charge(env.len()) {
            return Env::new();
        }
        env.clone()
    }

    fn merge_envs(&mut self, a: &Env, b: &Env) -> Env {
        if !self.charge(a.len().saturating_add(b.len())) {
            return Env::new();
        }
        merge_envs_inner(a, b)
    }

    fn enter(&mut self, depth: usize) -> bool {
        if self.budget_exhausted {
            return false;
        }
        if depth > self.max_depth {
            self.budget_exhausted = true;
            return false;
        }
        self.spend_step()
    }

    fn record(&mut self, rule: PyRule, node: Node<'a>) {
        self.hits.push(Hit {
            rule,
            line: node.start_position().row + 1,
            start: node.start_byte(),
            end: node.end_byte(),
        });
    }

    fn lookup(&self, name: &str, env: &Env) -> Value {
        if let Some(v) = env.get(name) {
            return v.clone();
        }
        if let Some(v) = self.module.values.get(name) {
            return v.clone();
        }
        Value::default()
    }

    fn walk_block(&mut self, block: Node<'a>, env: &mut Env, depth: usize) -> bool {
        if !self.enter(depth) {
            return false;
        }
        let mut cursor = block.walk();
        for child in block.named_children(&mut cursor) {
            if self.budget_exhausted {
                return false;
            }
            if child.kind() == "comment" {
                continue;
            }
            if self.walk_stmt(child, env, depth + 1) {
                return true;
            }
        }
        false
    }

    fn walk_stmt(&mut self, stmt: Node<'a>, env: &mut Env, depth: usize) -> bool {
        if !self.enter(depth) {
            return false;
        }
        match stmt.kind() {
            "block" => self.walk_block(stmt, env, depth + 1),
            "import_statement" | "import_from_statement" => {
                // Handle local imports inside function bodies too.
                collect_import(self.source, stmt, env, &mut self.module.flags);
                false
            }
            "decorated_definition" => {
                let mut is_route_handler = false;
                let mut is_pytest_fixture = false;
                let mut route_params = RouteParams::default();
                let mut cursor = stmt.walk();
                for child in stmt.named_children(&mut cursor) {
                    if self.budget_exhausted {
                        return false;
                    }
                    if child.kind() == "decorator" {
                        if decorator_is_pytest_fixture(self.source, child) {
                            is_pytest_fixture = true;
                        }
                        if self.module.flags.imports_web_server {
                            if let Some(framework) = self.decorator_route_framework(child, env) {
                                is_route_handler = true;
                                collect_route_params(
                                    self.source,
                                    child,
                                    framework,
                                    &mut route_params,
                                );
                            }
                        }
                        self.eval_expr(child, env, depth + 1);
                    }
                }
                if let Some(def) = child_by_field(stmt, "definition") {
                    match def.kind() {
                        "function_definition" => {
                            if let Some(name) = child_by_field(def, "name") {
                                let fn_name = expr_text(self.source, name);
                                if matches!(fn_name, "eval" | "exec" | "compile") {
                                    env.insert(fn_name.to_string(), Value::safe());
                                }
                            }
                            self.analyze_function(
                                def,
                                env,
                                is_route_handler,
                                is_pytest_fixture,
                                &route_params,
                                depth + 1,
                            );
                        }
                        "class_definition" => {
                            self.analyze_class(def, env, depth + 1);
                        }
                        _ => {}
                    }
                }
                false
            }
            "function_definition" => {
                if let Some(name) = child_by_field(stmt, "name") {
                    let fn_name = expr_text(self.source, name);
                    if matches!(fn_name, "eval" | "exec" | "compile") {
                        env.insert(fn_name.to_string(), Value::safe());
                    }
                }
                let empty = RouteParams::default();
                self.analyze_function(stmt, env, false, false, &empty, depth + 1);
                false
            }
            "class_definition" => {
                self.analyze_class(stmt, env, depth + 1);
                false
            }
            "expression_statement" => {
                let mut exits = false;
                let mut cursor = stmt.walk();
                for child in stmt.named_children(&mut cursor) {
                    if self.budget_exhausted {
                        return false;
                    }
                    self.eval_expr(child, env, depth + 1);
                    if is_exiting_call(self.source, child) {
                        exits = true;
                    }
                }
                exits
            }
            "return_statement" | "raise_statement" | "break_statement" | "continue_statement" => {
                let mut cursor = stmt.walk();
                for child in stmt.named_children(&mut cursor) {
                    if self.budget_exhausted {
                        return false;
                    }
                    self.eval_expr(child, env, depth + 1);
                }
                true
            }
            "if_statement" => self.walk_if(stmt, env, depth + 1),
            "match_statement" => {
                if let Some(subj) = child_by_field(stmt, "subject") {
                    self.eval_expr(subj, env, depth + 1);
                }
                let before = self.clone_env(env);
                if self.budget_exhausted {
                    return false;
                }
                let mut live: Vec<Env> = Vec::new();
                let mut has_wildcard = false;
                if let Some(body) = child_by_field(stmt, "body") {
                    let mut cursor = body.walk();
                    for child in body.named_children(&mut cursor) {
                        if self.budget_exhausted {
                            return false;
                        }
                        if child.kind() == "case_clause" {
                            if expr_text(self.source, child)
                                .trim_start()
                                .starts_with("case _")
                            {
                                has_wildcard = true;
                            }
                            let mut c_env = self.clone_env(&before);
                            if self.budget_exhausted {
                                return false;
                            }
                            if let Some(guard) = child_by_field(child, "guard") {
                                self.eval_expr(guard, &mut c_env, depth + 1);
                            }
                            let exited = child_by_field(child, "consequence")
                                .is_some_and(|b| self.walk_block(b, &mut c_env, depth + 1));
                            if !exited {
                                live.push(c_env);
                            }
                        }
                    }
                }
                if !has_wildcard {
                    live.push(before);
                }
                let mut iter = live.into_iter();
                if let Some(mut acc) = iter.next() {
                    for next in iter {
                        acc = self.merge_envs(&acc, &next);
                        if self.budget_exhausted {
                            return false;
                        }
                    }
                    std::mem::swap(env, &mut acc);
                    false
                } else {
                    has_wildcard
                }
            }
            "for_statement" => {
                let iter_val = child_by_field(stmt, "right")
                    .map(|r| self.eval_expr(r, env, depth + 1))
                    .unwrap_or_default();
                let before = self.clone_env(env);
                let mut body_env = self.clone_env(env);
                if self.budget_exhausted {
                    return false;
                }
                if let Some(left) = child_by_field(stmt, "left") {
                    self.bind_target(left, iter_val, &mut body_env);
                }
                if let Some(body) = child_by_field(stmt, "body") {
                    self.walk_block(body, &mut body_env, depth + 1);
                }
                let mut merged = self.merge_envs(&before, &body_env);
                if self.budget_exhausted {
                    return false;
                }
                if let Some(alt) = child_by_field(stmt, "alternative") {
                    if let Some(alt_block) = clause_block(alt) {
                        let mut else_env = self.clone_env(&merged);
                        if self.budget_exhausted {
                            return false;
                        }
                        let else_exits = self.walk_block(alt_block, &mut else_env, depth + 1);
                        if !else_exits {
                            merged = self.merge_envs(&merged, &else_env);
                        }
                    }
                }
                *env = merged;
                false
            }
            "while_statement" => {
                if let Some(cond) = child_by_field(stmt, "condition") {
                    self.eval_expr(cond, env, depth + 1);
                }
                let before = self.clone_env(env);
                let mut body_env = self.clone_env(env);
                if self.budget_exhausted {
                    return false;
                }
                if let Some(body) = child_by_field(stmt, "body") {
                    self.walk_block(body, &mut body_env, depth + 1);
                }
                let mut merged = self.merge_envs(&before, &body_env);
                if self.budget_exhausted {
                    return false;
                }
                if let Some(alt) = child_by_field(stmt, "alternative") {
                    if let Some(alt_block) = clause_block(alt) {
                        let mut else_env = self.clone_env(&merged);
                        if self.budget_exhausted {
                            return false;
                        }
                        let else_exits = self.walk_block(alt_block, &mut else_env, depth + 1);
                        if !else_exits {
                            merged = self.merge_envs(&merged, &else_env);
                        }
                    }
                }
                *env = merged;
                false
            }
            "with_statement" => {
                let mut cursor = stmt.walk();
                for child in stmt.named_children(&mut cursor) {
                    if self.budget_exhausted {
                        return false;
                    }
                    if child.kind() == "with_clause" {
                        let mut wc = child.walk();
                        for item in child.named_children(&mut wc) {
                            if item.kind() == "with_item" {
                                if let Some(val_node) = child_by_field(item, "value") {
                                    if val_node.kind() == "as_pattern" {
                                        let expr_val = val_node
                                            .named_child(0)
                                            .map(|n| self.eval_expr(n, env, depth + 1))
                                            .unwrap_or_default();
                                        if let Some(alias) = child_by_field(val_node, "alias") {
                                            self.bind_target(alias, expr_val, env);
                                        }
                                    } else {
                                        self.eval_expr(val_node, env, depth + 1);
                                    }
                                }
                            }
                        }
                    }
                }
                child_by_field(stmt, "body")
                    .is_some_and(|body| self.walk_block(body, env, depth + 1))
            }
            "try_statement" => {
                let before = self.clone_env(env);
                let mut try_env = self.clone_env(env);
                if self.budget_exhausted {
                    return false;
                }
                let try_exits = child_by_field(stmt, "body")
                    .is_some_and(|body| self.walk_block(body, &mut try_env, depth + 1));

                let mut live: Vec<Env> = Vec::new();
                let mut exited_envs: Vec<Env> = Vec::new();
                let mut else_exits = false;
                let mut finally_block: Option<Node<'a>> = None;

                let mut cursor = stmt.walk();
                for child in stmt.named_children(&mut cursor) {
                    if self.budget_exhausted {
                        return false;
                    }
                    match child.kind() {
                        "except_clause" | "except_group_clause" => {
                            let mut ex_env = self.clone_env(&before);
                            if self.budget_exhausted {
                                return false;
                            }
                            let ex_exits = clause_block(child)
                                .is_some_and(|blk| self.walk_block(blk, &mut ex_env, depth + 1));
                            // Do not merge state from an `except` handler that exits the block
                            // (e.g. `try: n = int(n)` / `except ValueError: return 400`).
                            if !ex_exits {
                                live.push(ex_env);
                            } else {
                                exited_envs.push(ex_env);
                            }
                        }
                        "else_clause" => {
                            if !try_exits {
                                if let Some(body) = clause_block(child) {
                                    else_exits = self.walk_block(body, &mut try_env, depth + 1);
                                }
                            }
                        }
                        "finally_clause" => {
                            finally_block = clause_block(child);
                        }
                        _ => {}
                    }
                }

                if !try_exits && !else_exits {
                    live.push(try_env);
                } else {
                    exited_envs.push(try_env);
                }

                let (mut merged, all_exited) = {
                    let mut iter = live.into_iter();
                    if let Some(mut acc) = iter.next() {
                        for next in iter {
                            acc = self.merge_envs(&acc, &next);
                            if self.budget_exhausted {
                                return false;
                            }
                        }
                        (acc, false)
                    } else {
                        let mut acc = self.clone_env(&before);
                        if finally_block.is_some() {
                            for ex in exited_envs {
                                acc = self.merge_envs(&acc, &ex);
                                if self.budget_exhausted {
                                    return false;
                                }
                            }
                        }
                        (acc, true)
                    }
                };
                if self.budget_exhausted {
                    return false;
                }

                let finally_exits =
                    finally_block.is_some_and(|body| self.walk_block(body, &mut merged, depth + 1));
                *env = merged;
                all_exited || finally_exits
            }
            "assert_statement" => {
                let mut cursor = stmt.walk();
                let mut first_expr = None;
                for child in stmt.named_children(&mut cursor) {
                    if self.budget_exhausted {
                        return false;
                    }
                    if first_expr.is_none() {
                        first_expr = Some(child);
                    }
                    self.eval_expr(child, env, depth + 1);
                }
                if let Some(cond) = first_expr {
                    let (then_n, _) = self.extract_guard_narrowings(cond, env, 0);
                    apply_narrowings(env, &then_n);
                }
                false
            }
            _ => {
                // Evaluate child expressions of any other statement form (e.g. `delete_statement`)
                // so sinks inside them are never silently skipped.
                let mut cursor = stmt.walk();
                for child in stmt.named_children(&mut cursor) {
                    if self.budget_exhausted {
                        return false;
                    }
                    self.eval_expr(child, env, depth + 1);
                }
                false
            }
        }
    }

    fn walk_if(&mut self, stmt: Node<'a>, env: &mut Env, depth: usize) -> bool {
        let cond = child_by_field(stmt, "condition");
        if let Some(c) = cond {
            self.eval_expr(c, env, depth + 1);
        }
        if self.budget_exhausted {
            return false;
        }
        let (then_n, else_n) = cond
            .map(|c| self.extract_guard_narrowings(c, env, 0))
            .unwrap_or_default();

        let mut then_env = self.clone_env(env);
        let mut else_env = self.clone_env(env);
        if self.budget_exhausted {
            return false;
        }
        apply_narrowings(&mut then_env, &then_n);
        apply_narrowings(&mut else_env, &else_n);
        if !self.conditional_guard_vars.is_empty() {
            if let Some(c) = cond {
                if self.charge(then_env.len()) {
                    apply_truthy_conditional_guards(self.source, c, &mut then_env);
                }
            }
        }

        let then_exits = child_by_field(stmt, "consequence")
            .is_some_and(|b| self.walk_block(b, &mut then_env, depth + 1));

        let mut cursor = stmt.walk();
        let mut alt_envs: Vec<(Env, bool)> = Vec::new();
        let mut has_else = false;
        for child in stmt.named_children(&mut cursor) {
            if self.budget_exhausted {
                return false;
            }
            match child.kind() {
                "elif_clause" => {
                    let mut e_env = self.clone_env(&else_env);
                    if self.budget_exhausted {
                        return false;
                    }
                    let elif_cond = child_by_field(child, "condition");
                    if let Some(c) = elif_cond {
                        self.eval_expr(c, &mut e_env, depth + 1);
                    }
                    let (e_then, e_else) = elif_cond
                        .map(|c| self.extract_guard_narrowings(c, &e_env, 0))
                        .unwrap_or_default();
                    apply_narrowings(&mut e_env, &e_then);
                    apply_narrowings(&mut else_env, &e_else);
                    if !self.conditional_guard_vars.is_empty() {
                        if let Some(c) = elif_cond {
                            if self.charge(e_env.len()) {
                                apply_truthy_conditional_guards(self.source, c, &mut e_env);
                            }
                        }
                    }
                    let exited = child_by_field(child, "consequence")
                        .is_some_and(|b| self.walk_block(b, &mut e_env, depth + 1));
                    alt_envs.push((e_env, exited));
                }
                "else_clause" => {
                    has_else = true;
                    let mut e_env = self.clone_env(&else_env);
                    if self.budget_exhausted {
                        return false;
                    }
                    let exited = clause_block(child)
                        .is_some_and(|b| self.walk_block(b, &mut e_env, depth + 1));
                    alt_envs.push((e_env, exited));
                }
                _ => {}
            }
        }

        if self.budget_exhausted {
            return false;
        }

        if !has_else && alt_envs.is_empty() {
            if then_exits {
                *env = else_env;
            } else {
                // Propagate path-safety established inside `if guard and x:` when `then` cleared
                // `tainted_path` on `x` (so `x` is known path-safe whenever `guard` is truthy later).
                if let Some(c) = cond {
                    let conj = collect_conjunction_idents(self.source, c);
                    if conj.len() == 2 {
                        for (idx, vname) in conj.iter().enumerate() {
                            let other = &conj[1 - idx];
                            if then_env.get(vname).is_some_and(|v| !v.tainted_path)
                                && else_env.get(vname).is_some_and(|v| {
                                    v.tainted_path
                                        && v.kind != ValueKind::HttpRequest
                                        && !v.is_payload_container
                                })
                            {
                                if let Some(ev) = else_env.get_mut(vname) {
                                    ev.path_safe_when_truthy = Some(other.clone());
                                    self.conditional_guard_vars.insert(other.clone());
                                }
                            }
                        }
                    }
                }
                *env = self.merge_envs(&then_env, &else_env);
            }
            return false;
        }

        let mut live: Vec<Env> = Vec::new();
        if !then_exits {
            live.push(then_env);
        }
        for (e, exited) in alt_envs {
            if !exited {
                live.push(e);
            }
        }
        if !has_else {
            live.push(else_env);
        }
        let mut iter = live.into_iter();
        if let Some(mut acc) = iter.next() {
            for next in iter {
                acc = self.merge_envs(&acc, &next);
                if self.budget_exhausted {
                    return false;
                }
            }
            std::mem::swap(env, &mut acc);
            false
        } else {
            has_else
        }
    }

    fn analyze_class(&mut self, class_node: Node<'a>, outer_env: &Env, depth: usize) {
        if !self.enter(depth) {
            return;
        }
        let Some(body) = child_by_field(class_node, "body") else {
            return;
        };
        let mut class_env = self.clone_env(outer_env);
        if self.budget_exhausted {
            return;
        }
        self.walk_block(body, &mut class_env, depth + 1);
    }

    fn analyze_function(
        &mut self,
        func: Node<'a>,
        outer_env: &Env,
        is_route_handler: bool,
        is_pytest_fixture: bool,
        route_params: &RouteParams,
        depth: usize,
    ) {
        if !self.enter(depth) {
            return;
        }
        let mut fn_env = self.clone_env(outer_env);
        if self.budget_exhausted {
            return;
        }
        let fn_name = child_by_field(func, "name")
            .map(|n| expr_text(self.source, n))
            .unwrap_or("");
        let is_test_fn = fn_name.starts_with("test_") || fn_name == "test";

        if let Some(params) = child_by_field(func, "parameters") {
            let mut cursor = params.walk();
            for param in params.named_children(&mut cursor) {
                let (name, ty, default_node) = extract_param_info(self.source, param);
                let Some(name) = name else {
                    continue;
                };
                if name == "self" || name == "cls" {
                    continue;
                }
                let ty_str = ty.as_deref().map(str::trim);
                let explicit_web_req = ty_str.is_some_and(is_web_request_type);
                let non_web_req = ty_str.is_some_and(is_non_web_request_type);
                if !is_pytest_fixture
                    && (explicit_web_req
                        || (name == "request"
                            && self.module.flags.imports_web_server
                            && !is_test_fn
                            && !non_web_req))
                {
                    fn_env.insert(name.to_string(), Value::kind(ValueKind::HttpRequest));
                    continue;
                }
                // Treat non-`request` parameters as HTTP input only in decorated route handlers
                // whose URL patterns live on the decorator (Flask/FastAPI). Django function views,
                // `@api_view` handlers, and class-based views declare URL converter types in
                // `urls.py`, so only `request` attributes (`request.GET`, `request.data`, etc.)
                // are treated as request input there.
                let taint_secondary = !is_test_fn && !is_pytest_fixture && is_route_handler;
                if taint_secondary {
                    // A typed converter constrains only its own route. Any other
                    // route accepting a string can still pass it to this handler.
                    let safe_converter = route_params.safe.contains(name)
                        && !route_params.path_safe.contains(name)
                        && !route_params.path_tainted.contains(name);
                    let is_safe_type = safe_converter || ty_str.is_some_and(is_safe_param_type);
                    let is_dependency_injection = default_node.is_some_and(|d| {
                        let text = expr_text(self.source, d);
                        text.starts_with("Depends(")
                            || text.starts_with("Security(")
                            || text.contains(".Depends(")
                    });
                    if !is_safe_type && !is_dependency_injection {
                        let val = if route_params.path_safe.contains(name)
                            && !route_params.path_tainted.contains(name)
                        {
                            // Single-segment URL parameters (`<name>`, `<string:name>`, `{name}`)
                            // cannot contain `/` separators; drop path taint only, keep SQL/shell taint.
                            Value::http_tainted().without_path_taint()
                        } else if route_params.flask_path.contains(name)
                            && !route_params.leading_slash_path.contains(name)
                        {
                            // Flask/Werkzeug `<path:x>` redirects double slashes and never delivers
                            // a leading `/`, so rejecting `..` makes it path-safe while unguarded
                            // use stays tainted. FastAPI `{x:path}` and Bottle `<x:path>` can
                            // deliver a leading `/` (e.g. `/files//etc/hostname`) and remain plain
                            // path-tainted.
                            Value {
                                path_no_leading_slash: true,
                                ..Value::http_tainted()
                            }
                        } else {
                            Value::http_tainted()
                        };
                        fn_env.insert(name.to_string(), val);
                    }
                }
            }
        }
        if let Some(body) = child_by_field(func, "body") {
            self.walk_block(body, &mut fn_env, depth + 1);
        }
    }

    fn bind_target(&mut self, target: Node<'a>, val: Value, env: &mut Env) {
        if !self.spend_step() {
            return;
        }
        match target.kind() {
            "identifier" => {
                let name = expr_text(self.source, target);
                if self.conditional_guard_vars.contains(name) && self.charge(env.len()) {
                    for v in env.values_mut() {
                        if v.path_safe_when_truthy.as_deref() == Some(name) {
                            v.path_safe_when_truthy = None;
                        }
                    }
                }
                if self.checked_var_refs.contains(name) && self.charge(env.len()) {
                    for v in env.values_mut() {
                        v.checked_path_vars.retain(|var| var != name);
                    }
                }
                env.insert(name.to_string(), val);
            }
            "as_pattern_target" => {
                if let Some(inner) = target.named_child(0) {
                    self.bind_target(inner, val, env);
                }
            }
            "pattern_list" | "tuple_pattern" | "list_pattern" => {
                let mut cursor = target.walk();
                for child in target.named_children(&mut cursor) {
                    if self.budget_exhausted {
                        return;
                    }
                    self.bind_target(child, val.clone(), env);
                }
            }
            _ => {}
        }
    }

    fn eval_expr(&mut self, node: Node<'a>, env: &mut Env, depth: usize) -> Value {
        if !self.enter(depth) {
            return Value::default();
        }
        match node.kind() {
            "parenthesized_expression" | "await" => node
                .named_child(0)
                .map(|c| self.eval_expr(c, env, depth + 1))
                .unwrap_or_default(),
            "assignment" => {
                let val = child_by_field(node, "right")
                    .map(|r| self.eval_expr(r, env, depth + 1))
                    .unwrap_or_default();
                if let Some(left) = child_by_field(node, "left") {
                    self.bind_target(left, val.clone(), env);
                }
                val
            }
            "augmented_assignment" => {
                let left_node = child_by_field(node, "left");
                let left_val = left_node
                    .map(|l| self.eval_expr(l, env, depth + 1))
                    .unwrap_or_default();
                let right_val = child_by_field(node, "right")
                    .map(|r| self.eval_expr(r, env, depth + 1))
                    .unwrap_or_default();
                let op = child_by_field(node, "operator")
                    .map(|o| expr_text(self.source, o))
                    .unwrap_or("+=");
                let combined = combine_binary(op.trim_end_matches('='), &left_val, &right_val);
                if let Some(left) = left_node {
                    self.bind_target(left, combined.clone(), env);
                }
                combined
            }
            "named_expression" => {
                let val = child_by_field(node, "value")
                    .map(|v| self.eval_expr(v, env, depth + 1))
                    .unwrap_or_default();
                if let Some(name) = child_by_field(node, "name") {
                    self.bind_target(name, val.clone(), env);
                }
                val
            }
            "identifier" => self.lookup(expr_text(self.source, node), env),
            "integer" | "float" | "true" | "false" | "none" => Value::safe(),
            "string" => self.eval_string(node, env, depth + 1),
            "concatenated_string" => {
                let mut acc = Value::constant(String::new());
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    let part = self.eval_expr(child, env, depth + 1);
                    acc = combine_binary("+", &acc, &part);
                }
                acc
            }
            "attribute" => {
                let Some(obj) = child_by_field(node, "object") else {
                    return Value::default();
                };
                let Some(attr) = child_by_field(node, "attribute") else {
                    return Value::default();
                };
                let obj_val = self.eval_expr(obj, env, depth + 1);
                let prop = expr_text(self.source, attr);
                read_attribute(&obj_val, prop)
            }
            "subscript" => {
                let Some(val_node) = child_by_field(node, "value") else {
                    return Value::default();
                };
                let val = self.eval_expr(val_node, env, depth + 1);
                if let Some(sub) = child_by_field(node, "subscript") {
                    self.eval_expr(sub, env, depth + 1);
                }
                Value {
                    tainted_http: val.tainted_http,
                    tainted_cmd: val.tainted_cmd,
                    tainted_url_host: val.tainted_url_host,
                    tainted_path: val.tainted_path,
                    ..Value::default()
                }
            }
            "binary_operator" => {
                let op = child_by_field(node, "operator")
                    .map(|o| expr_text(self.source, o))
                    .unwrap_or("");
                let left = child_by_field(node, "left")
                    .map(|l| self.eval_expr(l, env, depth + 1))
                    .unwrap_or_default();
                let right_node = child_by_field(node, "right");
                if op == "%" {
                    if let Some(rn) = right_node {
                        let inner_rn = if rn.kind() == "parenthesized_expression" {
                            rn.named_child(0).unwrap_or(rn)
                        } else {
                            rn
                        };
                        if inner_rn.kind() == "tuple" {
                            let mut th = false;
                            let mut tc = false;
                            let mut tp = false;
                            let mut first_val: Option<Value> = None;
                            let mut cursor = inner_rn.walk();
                            for child in inner_rn.named_children(&mut cursor) {
                                if self.budget_exhausted {
                                    return Value::default();
                                }
                                let v = self.eval_expr(child, env, depth + 1);
                                th |= v.tainted_http;
                                tc |= v.tainted_cmd;
                                tp |= v.tainted_path;
                                if first_val.is_none() {
                                    first_val = Some(v);
                                }
                            }
                            let first_ok = first_val.as_ref().is_some_and(|fv| {
                                let tpl = left.constant.as_deref().unwrap_or("");
                                left.has_fixed_origin
                                    || ((tpl.starts_with("%s/") || tpl.starts_with("%r/"))
                                        && !fv.tainted_http)
                                    || ((tpl.starts_with("%s") || tpl.starts_with("%r"))
                                        && fv.has_fixed_origin)
                            });
                            let combined_th = left.tainted_http || th;
                            return Value {
                                tainted_http: combined_th,
                                tainted_cmd: left.tainted_cmd || tc,
                                tainted_url_host: combined_th && !first_ok,
                                tainted_path: left.tainted_path || tp,
                                has_fixed_origin: first_ok,
                                has_sql_clause: left.has_sql_clause,
                                ..Value::default()
                            };
                        }
                    }
                }
                let right = right_node
                    .map(|r| self.eval_expr(r, env, depth + 1))
                    .unwrap_or_default();
                combine_binary(op, &left, &right)
            }
            "boolean_operator" => {
                let left = child_by_field(node, "left")
                    .map(|l| self.eval_expr(l, env, depth + 1))
                    .unwrap_or_default();
                let right = child_by_field(node, "right")
                    .map(|r| self.eval_expr(r, env, depth + 1))
                    .unwrap_or_default();
                left.merge(&right)
            }
            "conditional_expression" => {
                let mut cursor = node.walk();
                let parts: Vec<Node<'a>> = node.named_children(&mut cursor).collect();
                if parts.len() == 3 {
                    let cons = self.eval_expr(parts[0], env, depth + 1);
                    self.eval_expr(parts[1], env, depth + 1);
                    let alt = self.eval_expr(parts[2], env, depth + 1);
                    cons.merge(&alt)
                } else {
                    Value::default()
                }
            }
            "list" | "tuple" | "set" => {
                let is_seq = matches!(node.kind(), "list" | "tuple");
                let mut th = false;
                let mut tc = false;
                let mut tp = false;
                let mut all_const = true;
                let mut elem_count = 0usize;
                let mut first_is_shell = false;
                let mut first_tainted = false;
                let mut has_shell_flag = false;
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if self.budget_exhausted {
                        return Value::default();
                    }
                    let v = self.eval_expr(child, env, depth + 1);
                    if is_seq {
                        if elem_count == 0 {
                            if let Some(bin) = extract_plain_string(self.source, child) {
                                let base = bin.rsplit(['/', '\\']).next().unwrap_or(&bin);
                                first_is_shell = SHELL_EXECUTABLES
                                    .iter()
                                    .any(|s| s.eq_ignore_ascii_case(base));
                            } else {
                                first_tainted = v.tainted_cmd;
                            }
                        }
                        if extract_plain_string(self.source, child).is_some_and(|s| {
                            matches!(s.to_ascii_lowercase().as_str(), "-c" | "/c" | "-command")
                        }) {
                            has_shell_flag = true;
                        }
                    }
                    elem_count += 1;
                    th |= v.tainted_http;
                    tc |= v.tainted_cmd;
                    tp |= v.tainted_path;
                    if v.constant.is_none() {
                        all_const = false;
                    }
                }
                Value {
                    kind: if all_const {
                        ValueKind::ConstantAllowlist
                    } else {
                        ValueKind::Unknown
                    },
                    tainted_http: th,
                    tainted_cmd: tc,
                    tainted_path: tp,
                    is_sequence: is_seq,
                    seq_is_empty: is_seq && elem_count == 0,
                    seq_first_is_shell: first_is_shell,
                    seq_first_tainted: first_tainted,
                    seq_has_shell_flag: has_shell_flag,
                    ..Value::default()
                }
            }
            "dictionary" => {
                let mut th = false;
                let mut tc = false;
                let mut tp = false;
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if self.budget_exhausted {
                        return Value::default();
                    }
                    if child.kind() == "pair" {
                        if let Some(k) = child_by_field(child, "key") {
                            self.eval_expr(k, env, depth + 1);
                        }
                        if let Some(v) = child_by_field(child, "value") {
                            let val = self.eval_expr(v, env, depth + 1);
                            th |= val.tainted_http;
                            tc |= val.tainted_cmd;
                            tp |= val.tainted_path;
                        }
                    } else {
                        let val = self.eval_expr(child, env, depth + 1);
                        th |= val.tainted_http;
                        tc |= val.tainted_cmd;
                        tp |= val.tainted_path;
                    }
                }
                Value {
                    tainted_http: th,
                    tainted_cmd: tc,
                    tainted_path: tp,
                    ..Value::default()
                }
            }
            "call" => self.eval_call(node, env, depth + 1),
            "lambda" => {
                if let Some(body) = child_by_field(node, "body") {
                    let mut lam_env = self.clone_env(env);
                    if !self.budget_exhausted {
                        self.eval_expr(body, &mut lam_env, depth + 1);
                    }
                }
                Value::default()
            }
            _ => {
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if self.budget_exhausted {
                        return Value::default();
                    }
                    self.eval_expr(child, env, depth + 1);
                }
                Value::default()
            }
        }
    }

    fn eval_string(&mut self, node: Node<'a>, env: &mut Env, depth: usize) -> Value {
        let raw = expr_text(self.source, node);
        let is_fstring = raw
            .split(['\'', '"'])
            .next()
            .is_some_and(|prefix| prefix.contains('f') || prefix.contains('F'));
        if !is_fstring {
            return extract_plain_string(self.source, node)
                .map(Value::constant)
                .unwrap_or_else(Value::safe);
        }

        let mut static_text = String::new();
        let mut th = false;
        let mut tc = false;
        let mut tp = false;
        let mut url_host_tainted = false;
        let mut saw_any_part = false;
        let mut has_fixed_origin = false;
        let mut has_fixed_path_prefix = false;
        let mut saw_untainted_prefix_interp = false;
        let mut saw_untainted_path_base = false;
        let mut saw_tainted_interp = false;
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if self.budget_exhausted {
                return Value::default();
            }
            match child.kind() {
                "string_content" => {
                    let chunk = expr_text(self.source, child);
                    if !saw_any_part {
                        has_fixed_origin = has_fixed_url_origin_prefix(chunk);
                        has_fixed_path_prefix = has_fixed_dir_prefix(chunk);
                    } else {
                        if saw_untainted_prefix_interp
                            && !saw_tainted_interp
                            && chunk.starts_with('/')
                        {
                            has_fixed_origin = true;
                        }
                        if saw_untainted_path_base
                            && !saw_tainted_interp
                            && (chunk.starts_with('/') || chunk.starts_with('\\'))
                            && (chunk.ends_with('/') || chunk.ends_with('\\'))
                        {
                            has_fixed_path_prefix = true;
                        }
                    }
                    saw_any_part = true;
                    static_text.push_str(chunk);
                }
                "interpolation" => {
                    if let Some(expr) = child_by_field(child, "expression") {
                        let v = self.eval_expr(expr, env, depth + 1);
                        if v.tainted_http {
                            th = true;
                            saw_tainted_interp = true;
                            if !has_fixed_origin {
                                url_host_tainted = true;
                            }
                        } else if !saw_any_part {
                            if v.has_fixed_origin {
                                has_fixed_origin = true;
                            } else if !v.constant.as_deref().is_some_and(is_scheme_only_prefix) {
                                saw_untainted_prefix_interp = true;
                            }
                            if !v.tainted_path {
                                if v.has_fixed_path_prefix
                                    || v.constant.as_deref().is_some_and(has_fixed_dir_prefix)
                                {
                                    has_fixed_path_prefix = true;
                                } else if !v.constant.as_deref().is_some_and(|s| {
                                    s.is_empty() || s.bytes().all(|b| b == b'/' || b == b'\\')
                                }) {
                                    saw_untainted_path_base = true;
                                }
                            }
                        }
                        tc |= v.tainted_cmd;
                        if v.tainted_path && !(has_fixed_path_prefix && v.path_no_dotdot) {
                            tp = true;
                        }
                    }
                    saw_any_part = true;
                    static_text.push(' ');
                }
                _ => {}
            }
        }
        Value {
            tainted_http: th,
            tainted_cmd: tc,
            tainted_url_host: url_host_tainted,
            tainted_path: tp,
            has_fixed_origin,
            has_fixed_path_prefix,
            has_sql_clause: has_sql_statement_syntax(&static_text),
            ..Value::default()
        }
    }

    fn eval_call(&mut self, call: Node<'a>, env: &mut Env, depth: usize) -> Value {
        let Some(callee) = child_by_field(call, "function") else {
            return Value::default();
        };
        let callee_val = self.eval_expr(callee, env, depth + 1);

        let mut pos_nodes: Vec<Node<'a>> = Vec::new();
        let mut pos_vals: Vec<Value> = Vec::new();
        let mut kw_nodes: HashMap<String, Node<'a>> = HashMap::new();
        let mut kw_vals: HashMap<String, Value> = HashMap::new();
        let mut has_splat = false;

        if let Some(arg_list) = child_by_field(call, "arguments") {
            let mut cursor = arg_list.walk();
            for child in arg_list.named_children(&mut cursor) {
                if self.budget_exhausted {
                    return Value::default();
                }
                if child.kind() == "keyword_argument" {
                    if let (Some(k), Some(v)) = (
                        child_by_field(child, "name"),
                        child_by_field(child, "value"),
                    ) {
                        let key = expr_text(self.source, k).to_string();
                        let val = self.eval_expr(v, env, depth + 1);
                        kw_nodes.insert(key.clone(), v);
                        kw_vals.insert(key, val);
                    }
                } else if matches!(child.kind(), "list_splat" | "dictionary_splat") {
                    has_splat = true;
                    self.eval_expr(child, env, depth + 1);
                } else if child.kind() != "comment" {
                    let val = self.eval_expr(child, env, depth + 1);
                    pos_nodes.push(child);
                    pos_vals.push(val);
                }
            }
        }

        // Run all security checks at this call site.
        self.check_sql_injection(call, callee, &pos_nodes, &pos_vals, &kw_vals);
        self.check_command_injection(
            call,
            &callee_val,
            &pos_nodes,
            &pos_vals,
            &kw_nodes,
            &kw_vals,
            env,
        );
        self.check_code_injection(call, callee, &callee_val, &pos_vals);
        self.check_yaml_load(call, &callee_val, &pos_vals, &kw_vals, has_splat);
        self.check_deserialization(call, &callee_val, &pos_vals);
        self.check_ssti(call, &callee_val, callee, &pos_vals, env);
        self.check_xxe(call, callee, &callee_val, &pos_nodes, &pos_vals, &kw_nodes);
        self.check_ssrf(call, &callee_val, &pos_vals, &kw_vals);
        self.check_weak_password_hash(
            call,
            callee,
            &callee_val,
            &pos_nodes,
            &pos_vals,
            &kw_nodes,
            env,
        );
        self.check_path_traversal(call, callee, &callee_val, &pos_nodes, &pos_vals, &kw_vals);

        // `resolved_path.relative_to(base)` raises `ValueError` unless `resolved_path` is under
        // `base` (provided `walk_up=True` is not set); if execution continues past it (or an
        // `except` leaves), path taint is cleared.
        if callee.kind() == "attribute"
            && child_by_field(callee, "attribute")
                .is_some_and(|a| expr_text(self.source, a) == "relative_to")
            && !pos_vals.is_empty()
            && pos_vals.iter().all(|v| !v.tainted_http && !v.tainted_path)
            && !kw_vals.values().any(|v| v.tainted_http || v.tainted_path)
            && kw_nodes.get("walk_up").is_none_or(|&n| n.kind() == "false")
        {
            if let Some(obj) = child_by_field(callee, "object") {
                if let Some((var, was_norm)) = unwrap_guard_var(self.source, obj, 0) {
                    let is_norm = was_norm || self.lookup(&var, env).is_normalized_path;
                    if is_norm && self.is_narrowable_var(&var, env) {
                        if let Some(v) = env.get_mut(&var) {
                            v.tainted_path = false;
                        }
                    }
                }
            }
        }

        // Compute return value / taint propagation.
        self.eval_call_result(callee, &callee_val, &pos_nodes, &pos_vals, &kw_nodes, env)
    }

    fn check_sql_injection(
        &mut self,
        call: Node<'a>,
        callee: Node<'a>,
        pos_nodes: &[Node<'a>],
        pos_vals: &[Value],
        kw_vals: &HashMap<String, Value>,
    ) {
        if callee.kind() != "attribute" {
            return;
        }
        let method = child_by_field(callee, "attribute")
            .map(|n| expr_text(self.source, n))
            .unwrap_or("");
        if method == "extra" {
            if let Some(where_val) = kw_vals.get("where") {
                if where_val.tainted_http {
                    self.record(PyRule::SqlInjection, call);
                }
            }
            return;
        }
        if !SQL_EXEC_METHODS.contains(&method) {
            return;
        }
        let Some(first_val) = pos_vals.first() else {
            return;
        };
        if !first_val.tainted_http {
            return;
        }
        // Static string literal with query parameters is parameterized and safe.
        if pos_nodes
            .first()
            .and_then(|&n| extract_plain_string(self.source, n))
            .is_some()
        {
            return;
        }
        if method == "raw" {
            let obj_text = child_by_field(callee, "object")
                .map(|o| expr_text(self.source, o))
                .unwrap_or("");
            if obj_text.ends_with("objects") || first_val.has_sql_clause {
                self.record(PyRule::SqlInjection, call);
            }
        } else if first_val.has_sql_clause {
            self.record(PyRule::SqlInjection, call);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_command_injection(
        &mut self,
        call: Node<'a>,
        callee_val: &Value,
        pos_nodes: &[Node<'a>],
        pos_vals: &[Value],
        kw_nodes: &HashMap<String, Node<'a>>,
        kw_vals: &HashMap<String, Value>,
        env: &Env,
    ) {
        let first_val = pos_vals.first().or_else(|| kw_vals.get("args"));
        let Some(cmd_val) = first_val else {
            return;
        };
        match callee_val.kind {
            ValueKind::OsSystemFn | ValueKind::OsPopenFn => {
                if cmd_val.tainted_cmd {
                    self.record(PyRule::CommandInjection, call);
                }
            }
            ValueKind::SubprocessRunFn => {
                let shell_true = kw_nodes.get("shell").is_some_and(|&n| n.kind() == "true");
                if shell_true && cmd_val.tainted_cmd {
                    self.record(PyRule::CommandInjection, call);
                    return;
                }
                // Check argument-list commands (`[...]`, `[...] + [...]`, `args + cmd_args`):
                // with `shell=False`, only a shell wrapper (`["sh", "-c", ...]`) or a tainted
                // executable in element 0 can inject shell commands.
                if cmd_val.is_sequence {
                    if (cmd_val.seq_first_is_shell
                        && cmd_val.seq_has_shell_flag
                        && cmd_val.tainted_cmd)
                        || cmd_val.seq_first_tainted
                    {
                        self.record(PyRule::CommandInjection, call);
                    }
                    let _ = env;
                    return;
                }
                let cmd_node = pos_nodes
                    .first()
                    .copied()
                    .or_else(|| kw_nodes.get("args").copied());
                if let Some(list) = cmd_node {
                    if cmd_val.tainted_cmd
                        && !shell_true
                        && kw_nodes.get("executable").is_none()
                        && matches!(list.kind(), "string" | "binary_operator")
                    {
                        self.record(PyRule::CommandInjection, call);
                    }
                }
            }
            _ => {}
        }
    }

    fn check_code_injection(
        &mut self,
        call: Node<'a>,
        callee: Node<'a>,
        callee_val: &Value,
        pos_vals: &[Value],
    ) {
        if callee.kind() != "identifier" || callee_val.kind != ValueKind::Unknown {
            return;
        }
        let name = expr_text(self.source, callee);
        if matches!(name, "eval" | "exec" | "compile")
            && pos_vals.first().is_some_and(|v| v.tainted_http)
        {
            self.record(PyRule::CodeInjection, call);
        }
    }

    fn check_yaml_load(
        &mut self,
        call: Node<'a>,
        callee_val: &Value,
        pos_vals: &[Value],
        kw_vals: &HashMap<String, Value>,
        has_splat: bool,
    ) {
        match callee_val.kind {
            ValueKind::YamlUnsafeLoadFn => {
                self.record(PyRule::UnsafeYamlLoad, call);
            }
            ValueKind::YamlLoadFn => {
                let loader_val = kw_vals.get("Loader").or_else(|| pos_vals.get(1));
                match loader_val {
                    None => {
                        // `yaml.load(data)` with no Loader argument (skip when `*args`/`**kwargs`
                        // may supply `Loader` dynamically).
                        if !has_splat {
                            self.record(PyRule::UnsafeYamlLoad, call);
                        }
                    }
                    Some(val) => {
                        if val.kind == ValueKind::YamlUnsafeLoader {
                            self.record(PyRule::UnsafeYamlLoad, call);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn check_deserialization(&mut self, call: Node<'a>, callee_val: &Value, pos_vals: &[Value]) {
        if callee_val.kind == ValueKind::PickleLoadsFn
            && pos_vals.first().is_some_and(|v| v.tainted_http)
        {
            self.record(PyRule::UnsafeDeserialization, call);
        }
    }

    fn check_ssti(
        &mut self,
        call: Node<'a>,
        callee_val: &Value,
        callee: Node<'a>,
        pos_vals: &[Value],
        env: &Env,
    ) {
        let Some(first_val) = pos_vals.first() else {
            return;
        };
        if !first_val.tainted_http {
            return;
        }
        if matches!(
            callee_val.kind,
            ValueKind::RenderTemplateStringFn | ValueKind::JinjaTemplateCtor
        ) {
            self.record(PyRule::Ssti, call);
            return;
        }
        if callee.kind() == "attribute"
            && child_by_field(callee, "attribute")
                .is_some_and(|n| expr_text(self.source, n) == "from_string")
        {
            if let Some(obj) = child_by_field(callee, "object") {
                let obj_val = if obj.kind() == "identifier" {
                    self.lookup(expr_text(self.source, obj), env)
                } else {
                    Value::default()
                };
                let obj_lower = expr_text(self.source, obj).to_ascii_lowercase();
                let is_jinja_env = obj_val.kind == ValueKind::JinjaEnvObject
                    || (self.module.flags.imports_jinja
                        && (obj_lower == "env"
                            || obj_lower.ends_with("_env")
                            || obj_lower.ends_with(".env")
                            || obj_lower.ends_with(".jinja_env")
                            || obj_lower.contains("jinja")
                            || obj_lower.contains("template_env")));
                if is_jinja_env {
                    self.record(PyRule::Ssti, call);
                }
            }
        }
    }

    fn check_xxe(
        &mut self,
        call: Node<'a>,
        callee: Node<'a>,
        callee_val: &Value,
        pos_nodes: &[Node<'a>],
        pos_vals: &[Value],
        kw_nodes: &HashMap<String, Node<'a>>,
    ) {
        // 1. `lxml.etree.XMLParser(..., resolve_entities=True)`
        if callee_val.kind == ValueKind::LxmlXmlParserCtor
            && kw_nodes
                .get("resolve_entities")
                .is_some_and(|&n| n.kind() == "true")
        {
            self.record(PyRule::Xxe, call);
            return;
        }
        // 2. `parser.setFeature(feature_external_ges, True)`
        if callee.kind() == "attribute"
            && child_by_field(callee, "attribute")
                .is_some_and(|n| expr_text(self.source, n) == "setFeature")
        {
            let feat_is_external = pos_vals
                .first()
                .is_some_and(|v| v.kind == ValueKind::SaxExternalGesConst)
                || pos_nodes.first().is_some_and(|&n| {
                    let t = expr_text(self.source, n);
                    t.ends_with("feature_external_ges") || t.ends_with("feature_external_pes")
                });
            let enabled = pos_nodes.get(1).is_some_and(|&n| n.kind() == "true");
            if feat_is_external && enabled {
                self.record(PyRule::Xxe, call);
            }
        }
    }

    fn check_ssrf(
        &mut self,
        call: Node<'a>,
        callee_val: &Value,
        pos_vals: &[Value],
        kw_vals: &HashMap<String, Value>,
    ) {
        if !matches!(
            callee_val.kind,
            ValueKind::RequestsMethodFn | ValueKind::UrlopenFn
        ) {
            return;
        }
        // For `requests.request(method, url)`, url is pos 1; for `requests.get(url)` / `urlopen(url)`, pos 0.
        let url_val = kw_vals.get("url").or_else(|| {
            if pos_vals
                .first()
                .and_then(|v| v.constant.as_deref())
                .is_some_and(|m| {
                    matches!(
                        m.to_ascii_uppercase().as_str(),
                        "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS"
                    )
                })
            {
                pos_vals.get(1)
            } else {
                pos_vals.first()
            }
        });
        if url_val.is_some_and(|v| v.tainted_url_host) {
            self.record(PyRule::Ssrf, call);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_weak_password_hash(
        &mut self,
        call: Node<'a>,
        callee: Node<'a>,
        callee_val: &Value,
        pos_nodes: &[Node<'a>],
        pos_vals: &[Value],
        kw_nodes: &HashMap<String, Node<'a>>,
        env: &Env,
    ) {
        // Explicit `usedforsecurity=False` marks a non-security digest (cache key / checksum).
        if kw_nodes
            .get("usedforsecurity")
            .is_some_and(|&n| n.kind() == "false")
        {
            return;
        }
        // Direct `hashlib.md5(password.encode())` / `hashlib.sha1(password)`
        if callee_val.kind == ValueKind::HashlibWeakFn {
            let input = pos_nodes
                .first()
                .copied()
                .or_else(|| kw_nodes.get("string").copied())
                .or_else(|| kw_nodes.get("data").copied());
            if input.is_some_and(|n| is_password_expr(self.source, n))
                && self.is_weak_password_hash_credential_use(call, None)
            {
                self.record(PyRule::WeakPasswordHash, call);
            }
            return;
        }
        // `hashlib.new("md5", password.encode())`
        if callee_val.kind == ValueKind::HashlibNewFn {
            let alg_weak = pos_vals
                .first()
                .and_then(|v| v.constant.as_deref())
                .is_some_and(is_weak_py_hash_alg);
            let input = pos_nodes
                .get(1)
                .copied()
                .or_else(|| kw_nodes.get("data").copied());
            if alg_weak
                && input.is_some_and(|n| is_password_expr(self.source, n))
                && self.is_weak_password_hash_credential_use(call, None)
            {
                self.record(PyRule::WeakPasswordHash, call);
            }
            return;
        }
        // `h = hashlib.md5(); h.update(password.encode())`
        if callee.kind() == "attribute"
            && child_by_field(callee, "attribute")
                .is_some_and(|n| expr_text(self.source, n) == "update")
        {
            if let Some(obj) = child_by_field(callee, "object") {
                if obj.kind() == "identifier" {
                    let hash_var = expr_text(self.source, obj);
                    let obj_val = self.lookup(hash_var, env);
                    if obj_val.kind == ValueKind::WeakHashObject
                        && pos_nodes
                            .first()
                            .is_some_and(|&n| is_password_expr(self.source, n))
                        && self.is_weak_password_hash_credential_use(call, Some(hash_var))
                    {
                        self.record(PyRule::WeakPasswordHash, call);
                    }
                }
            }
        }
    }

    /// Returns true only when a fast hash of a password is used as a stored or compared password
    /// credential (or returned directly by a password-hashing helper), and NOT as a breach-list
    /// k-anonymity lookup, KDF pre-hash, symmetric cipher key derivation, or non-security digest.
    fn is_weak_password_hash_credential_use(
        &mut self,
        call: Node<'a>,
        update_hash_var: Option<&str>,
    ) -> bool {
        let scope = enclosing_function_or_module(call);
        if let Some(fn_node) = enclosing_function(call) {
            if let Some(name) = child_by_field(fn_node, "name") {
                if is_safe_hash_function_name(expr_text(self.source, name)) {
                    return false;
                }
            }
        }

        // For `h = hashlib.sha1(); h.update(password.encode())`, verify `h` is not fed additional
        // non-password inputs (e.g. HTTP Digest Auth `user:realm:password` or composite cache keys),
        // then inspect how `h` (or any digest derived from `h`) is used in the enclosing scope.
        if let Some(hash_var) = update_hash_var {
            if self.hash_obj_has_non_password_update(scope, hash_var, call.start_byte()) {
                return false;
            }
            return self.var_has_credential_hash_use(scope, hash_var, call.start_byte(), true);
        }

        // Climb past `.hexdigest()`, `.digest()`, `.upper()`, `.lower()`, `.encode()`, `.decode()`.
        let Some(expr_root) = unwind_digest_chain(self.source, call) else {
            // Sliced directly (e.g. `hashlib.sha1(pw).hexdigest()[:5]`) -> safe HIBP lookup.
            return false;
        };

        // Direct expression-level safe / credential classification.
        match classify_hash_expr_use(self.source, expr_root) {
            HashUseKind::SafeConsumer => false,
            HashUseKind::CredentialUse => true,
            HashUseKind::AssignedVar(var_name) => {
                if is_safe_hash_var_name(var_name) {
                    return false;
                }
                self.var_has_credential_hash_use(scope, var_name, expr_root.end_byte(), false)
            }
            HashUseKind::Other => false,
        }
    }

    /// Returns true if `hash_var.update(other)` is called in `scope` with a non-password argument.
    fn hash_obj_has_non_password_update(
        &mut self,
        scope: Node<'a>,
        hash_var: &str,
        this_call_start: usize,
    ) -> bool {
        let mut stack = vec![scope];
        while let Some(node) = stack.pop() {
            if !self.spend_step() {
                return false;
            }
            if node.kind() == "call" && node.start_byte() != this_call_start {
                if let Some(callee) = child_by_field(node, "function") {
                    if callee.kind() == "attribute"
                        && child_by_field(callee, "attribute")
                            .is_some_and(|a| expr_text(self.source, a) == "update")
                        && child_by_field(callee, "object")
                            .is_some_and(|o| expr_text(self.source, o) == hash_var)
                    {
                        if let Some(args) = child_by_field(node, "arguments") {
                            let first = args.named_child(0);
                            if first.is_none_or(|a| !is_password_expr(self.source, a)) {
                                return true;
                            }
                        }
                    }
                }
            }
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if child.kind() != "function_definition" && child.kind() != "class_definition" {
                    stack.push(child);
                }
            }
        }
        false
    }

    /// Scans `scope` after `after_byte` to determine whether `var_name` has a credential hash use
    /// (stored, compared, or returned) without any safe consumer (slice, KDF, cipher, HMAC).
    fn var_has_credential_hash_use(
        &mut self,
        scope: Node<'a>,
        var_name: &str,
        after_byte: usize,
        is_hash_obj: bool,
    ) -> bool {
        let mut saw_credential_use = false;
        let mut derived_vars: Vec<(&'a str, usize)> = Vec::new();
        let mut stack = vec![scope];

        while let Some(node) = stack.pop() {
            if !self.spend_step() {
                return false;
            }
            if node.end_byte() <= after_byte {
                continue;
            }
            if node.kind() == "identifier"
                && node.start_byte() >= after_byte
                && expr_text(self.source, node) == var_name
            {
                // Skip assignment LHS (reassignment) and `.update(...)` on the hash object itself.
                if is_assignment_target(node) {
                    continue;
                }
                if is_hash_obj && is_update_call_receiver(self.source, node) {
                    continue;
                }
                let Some(expr_root) = unwind_digest_chain(self.source, node) else {
                    // Sliced (e.g. `sha1[:5]` / `h.hexdigest()[:5]`) -> safe HIBP lookup.
                    return false;
                };
                match classify_hash_expr_use(self.source, expr_root) {
                    HashUseKind::SafeConsumer => return false,
                    HashUseKind::CredentialUse => saw_credential_use = true,
                    HashUseKind::AssignedVar(next_var) => {
                        if is_safe_hash_var_name(next_var) {
                            return false;
                        }
                        if next_var != var_name && derived_vars.len() < 4 {
                            derived_vars.push((next_var, expr_root.end_byte()));
                        }
                    }
                    HashUseKind::Other => {}
                }
            }
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if child.kind() != "function_definition" && child.kind() != "class_definition" {
                    stack.push(child);
                }
            }
        }

        // Follow 1-hop derived digest aliases (e.g. `digest = h.hexdigest(); return digest == stored`).
        for (alias, alias_end) in derived_vars {
            let mut alias_stack = vec![scope];
            while let Some(node) = alias_stack.pop() {
                if !self.spend_step() {
                    return false;
                }
                if node.end_byte() <= alias_end {
                    continue;
                }
                if node.kind() == "identifier"
                    && node.start_byte() >= alias_end
                    && expr_text(self.source, node) == alias
                    && !is_assignment_target(node)
                {
                    let Some(expr_root) = unwind_digest_chain(self.source, node) else {
                        return false;
                    };
                    match classify_hash_expr_use(self.source, expr_root) {
                        HashUseKind::SafeConsumer => return false,
                        HashUseKind::CredentialUse => saw_credential_use = true,
                        HashUseKind::AssignedVar(v) if is_safe_hash_var_name(v) => return false,
                        _ => {}
                    }
                }
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if child.kind() != "function_definition" && child.kind() != "class_definition" {
                        alias_stack.push(child);
                    }
                }
            }
        }

        saw_credential_use
    }

    fn check_path_traversal(
        &mut self,
        call: Node<'a>,
        callee: Node<'a>,
        callee_val: &Value,
        pos_nodes: &[Node<'a>],
        pos_vals: &[Value],
        kw_vals: &HashMap<String, Value>,
    ) {
        if callee.kind() == "identifier" && expr_text(self.source, callee) == "open" {
            let path_val = pos_vals.first().or_else(|| kw_vals.get("file"));
            if path_val.is_some_and(|v| v.tainted_path) {
                self.record(PyRule::PathTraversal, call);
            }
            return;
        }
        if callee_val.kind == ValueKind::SendFileFn {
            let path_val = pos_vals.first().or_else(|| kw_vals.get("path_or_file"));
            if path_val.is_some_and(|v| v.tainted_path) {
                self.record(PyRule::PathTraversal, call);
            }
            return;
        }
        // `Path(tainted).read_text()` / `Path(tainted).read_bytes()` / `Path(tainted).open()`
        if callee.kind() == "attribute"
            && callee_val.kind == ValueKind::PathObject
            && callee_val.tainted_path
            && child_by_field(callee, "attribute").is_some_and(|n| {
                matches!(
                    expr_text(self.source, n),
                    "read_text" | "read_bytes" | "open" | "write_text" | "write_bytes"
                )
            })
        {
            let _ = pos_nodes;
            self.record(PyRule::PathTraversal, call);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_call_result(
        &mut self,
        callee: Node<'a>,
        callee_val: &Value,
        pos_nodes: &[Node<'a>],
        pos_vals: &[Value],
        kw_nodes: &HashMap<String, Node<'a>>,
        env: &Env,
    ) -> Value {
        if callee_val.kind == ValueKind::HashlibWeakFn {
            if kw_nodes
                .get("usedforsecurity")
                .is_some_and(|&n| n.kind() == "false")
            {
                return Value::safe();
            }
            return Value::kind(ValueKind::WeakHashObject);
        }
        if callee_val.kind == ValueKind::HashlibNewFn
            && pos_vals
                .first()
                .and_then(|v| v.constant.as_deref())
                .is_some_and(is_weak_py_hash_alg)
        {
            if kw_nodes
                .get("usedforsecurity")
                .is_some_and(|&n| n.kind() == "false")
            {
                return Value::safe();
            }
            return Value::kind(ValueKind::WeakHashObject);
        }
        if callee_val.kind == ValueKind::JinjaEnvCtor {
            return Value::kind(ValueKind::JinjaEnvObject);
        }
        if callee_val.kind == ValueKind::FlaskAppCtor {
            return Value::kind(ValueKind::FlaskApp);
        }
        if callee_val.kind == ValueKind::BottleAppCtor {
            return Value::kind(ValueKind::BottleApp);
        }
        if callee_val.kind == ValueKind::Base64DecodeFn {
            return pos_vals.first().cloned().unwrap_or_default();
        }
        if callee_val.kind == ValueKind::PathCtor {
            let th = pos_vals.iter().any(|v| v.tainted_http);
            let tc = pos_vals.iter().any(|v| v.tainted_cmd);
            let tp = pos_vals.iter().any(|v| v.tainted_path);
            return Value {
                kind: ValueKind::PathObject,
                tainted_http: th,
                tainted_cmd: tc,
                tainted_path: tp,
                ..Value::default()
            };
        }

        match callee.kind() {
            "identifier" => match expr_text(self.source, callee) {
                "int" | "float" | "bool" | "len" | "abs" | "round" | "UUID" => Value::safe(),
                "secure_filename" | "safe_join" => pos_vals
                    .first()
                    .cloned()
                    .map(Value::without_path_taint)
                    .unwrap_or_else(Value::safe),
                "str" | "bytes" => pos_vals.first().cloned().unwrap_or_default(),
                _ => {
                    let checked = if is_positive_path_check_call(self.source, callee) {
                        self.collect_checked_var_args(pos_nodes, kw_nodes, env)
                    } else if is_resource_lookup_call(self.source, callee, &Value::default()) {
                        self.collect_lookup_id_arg(pos_nodes, kw_nodes, env)
                    } else {
                        Vec::new()
                    };
                    if !checked.is_empty() {
                        for var in &checked {
                            self.checked_var_refs.insert(var.clone());
                        }
                        return Value {
                            checked_path_vars: checked,
                            ..Value::default()
                        };
                    }
                    Value::default()
                }
            },
            "attribute" => {
                let method = child_by_field(callee, "attribute")
                    .map(|n| expr_text(self.source, n))
                    .unwrap_or("");
                let obj_node = child_by_field(callee, "object");
                let obj_text = obj_node.map(|o| expr_text(self.source, o)).unwrap_or("");
                let obj_val = obj_node
                    .filter(|o| o.kind() == "identifier")
                    .map(|o| self.lookup(expr_text(self.source, o), env))
                    .unwrap_or_default();

                if obj_text == "uuid" && method == "UUID" {
                    return Value::safe();
                }

                // `shlex.quote(x)` neutralizes shell injection ONLY (not SQL/eval/path).
                if obj_text == "shlex" && method == "quote" {
                    return pos_vals
                        .first()
                        .cloned()
                        .map(Value::without_cmd_taint)
                        .unwrap_or_else(Value::safe);
                }
                // `safe_join` / `secure_filename` / `os.path.basename` neutralize path traversal ONLY.
                if matches!(method, "secure_filename" | "safe_join")
                    || (method == "basename"
                        && (obj_val.kind == ValueKind::OsPathModule || obj_text.ends_with("path")))
                {
                    return pos_vals
                        .first()
                        .cloned()
                        .map(Value::without_path_taint)
                        .unwrap_or_else(Value::safe);
                }

                // `os.path.join(base, user_file)` preserves path taint from any argument.
                if method == "join"
                    && (obj_val.kind == ValueKind::OsPathModule || obj_text.ends_with("path"))
                {
                    let th = pos_vals.iter().any(|v| v.tainted_http);
                    let tc = pos_vals.iter().any(|v| v.tainted_cmd);
                    let tp = pos_vals.iter().any(|v| v.tainted_path);
                    return Value {
                        tainted_http: th,
                        tainted_cmd: tc,
                        tainted_path: tp,
                        ..Value::default()
                    };
                }

                // `os.path.abspath` / `os.path.realpath` / `os.path.normpath` preserve path taint until checked,
                // and mark the result as normalized so `startswith`/`is_relative_to` guards recognize it.
                if matches!(method, "abspath" | "realpath" | "normpath")
                    && (obj_val.kind == ValueKind::OsPathModule || obj_text.ends_with("path"))
                {
                    let mut v = pos_vals.first().cloned().unwrap_or_default();
                    v.is_normalized_path = true;
                    return v;
                }

                // `request.args.get("page", 1, type=int)` converts to a safe primitive type.
                if matches!(method, "get" | "getlist")
                    && kw_nodes
                        .get("type")
                        .is_some_and(|&n| is_safe_type_kwarg(self.source, n))
                {
                    return Value::safe();
                }

                // `request.get_json()` / `request.args.get(...)` / `request.form.get(...)`
                if matches!(
                    method,
                    "get"
                        | "getlist"
                        | "get_json"
                        | "get_data"
                        | "read"
                        | "decode"
                        | "encode"
                        | "strip"
                        | "lstrip"
                        | "rstrip"
                        | "lower"
                        | "upper"
                        | "replace"
                        | "split"
                        | "resolve"
                        | "absolute"
                ) {
                    if obj_val.kind == ValueKind::HttpRequest && method == "get_json" {
                        return Value::http_payload();
                    }
                    if obj_val.kind == ValueKind::HttpRequest && method == "get_data" {
                        return Value::http_tainted();
                    }
                    if callee_val.tainted_http || callee_val.tainted_cmd || callee_val.tainted_path
                    {
                        return Value {
                            kind: if matches!(method, "resolve" | "absolute") {
                                callee_val.kind
                            } else {
                                ValueKind::Unknown
                            },
                            tainted_http: callee_val.tainted_http,
                            tainted_cmd: callee_val.tainted_cmd,
                            tainted_url_host: callee_val.tainted_url_host,
                            tainted_path: callee_val.tainted_path,
                            is_normalized_path: callee_val.is_normalized_path
                                || matches!(method, "resolve" | "absolute"),
                            ..Value::default()
                        };
                    }
                }

                // `"SELECT ... {}".format(user)` / `"{}/users/{}".format(API, uid)`
                if method == "format" {
                    let any_tainted = pos_vals.iter().any(|v| v.tainted_http);
                    let any_cmd = pos_vals.iter().any(|v| v.tainted_cmd);
                    let any_path = pos_vals.iter().any(|v| v.tainted_path);
                    let tpl_opt = obj_node
                        .and_then(|o| extract_plain_string(self.source, o))
                        .or_else(|| obj_val.constant.clone());
                    let tpl_sql = callee_val.has_sql_clause
                        || tpl_opt.as_deref().is_some_and(has_sql_statement_syntax);
                    let fixed_origin = tpl_opt.as_deref().is_some_and(|s| {
                        has_fixed_url_origin_prefix(s)
                            || ((s.starts_with("{}/") || s.starts_with("{0}/"))
                                && pos_vals.first().is_some_and(|v| !v.tainted_http))
                            || ((s.starts_with("{}") || s.starts_with("{0}"))
                                && pos_vals.first().is_some_and(|v| v.has_fixed_origin))
                    });
                    return Value {
                        tainted_http: any_tainted || callee_val.tainted_http,
                        tainted_cmd: any_cmd || callee_val.tainted_cmd,
                        tainted_url_host: any_tainted && !fixed_origin,
                        tainted_path: any_path || callee_val.tainted_path,
                        has_fixed_origin: fixed_origin,
                        has_sql_clause: tpl_sql,
                        ..Value::default()
                    };
                }

                if !callee_val.tainted_http && !obj_val.tainted_http {
                    let checked = if is_positive_path_check_call(self.source, callee) {
                        self.collect_checked_var_args(pos_nodes, kw_nodes, env)
                    } else if is_resource_lookup_call(self.source, callee, &obj_val) {
                        self.collect_lookup_id_arg(pos_nodes, kw_nodes, env)
                    } else {
                        Vec::new()
                    };
                    if !checked.is_empty() {
                        for var in &checked {
                            self.checked_var_refs.insert(var.clone());
                        }
                        return Value {
                            checked_path_vars: checked,
                            ..Value::default()
                        };
                    }
                }
                Value::default()
            }
            _ => Value::default(),
        }
    }

    fn is_narrowable_var(&self, name: &str, env: &Env) -> bool {
        let v = self.lookup(name, env);
        v.kind != ValueKind::HttpRequest && !v.is_payload_container
    }

    fn collect_checked_var_args(
        &self,
        pos_nodes: &[Node<'a>],
        kw_nodes: &HashMap<String, Node<'a>>,
        env: &Env,
    ) -> Vec<String> {
        let mut vars = Vec::new();
        for &arg in pos_nodes {
            if let Some((var, _)) = unwrap_guard_var(self.source, arg, 0) {
                if self.is_narrowable_var(&var, env) && !vars.contains(&var) {
                    vars.push(var);
                }
            }
        }
        for &arg in kw_nodes.values() {
            if let Some((var, _)) = unwrap_guard_var(self.source, arg, 0) {
                if self.is_narrowable_var(&var, env) && !vars.contains(&var) {
                    vars.push(var);
                }
            }
        }
        vars
    }

    fn collect_lookup_id_arg(
        &self,
        pos_nodes: &[Node<'a>],
        kw_nodes: &HashMap<String, Node<'a>>,
        env: &Env,
    ) -> Vec<String> {
        let mut kw_ids: Vec<(&str, String)> = Vec::new();
        for (k, &arg) in kw_nodes {
            let kl = k.to_ascii_lowercase();
            let is_id_key = matches!(kl.as_str(), "id" | "pk" | "uuid" | "slug")
                || kl.ends_with("_id")
                || kl.ends_with("_pk")
                || kl.ends_with("_uuid")
                || kl.ends_with("_slug");
            if is_id_key {
                if let Some((var, _)) = unwrap_guard_var(self.source, arg, 0) {
                    if self.is_narrowable_var(&var, env) {
                        kw_ids.push((k.as_str(), var));
                    }
                }
            }
        }
        if !kw_ids.is_empty() {
            if kw_ids.len() == 1 {
                return vec![kw_ids.into_iter().next().unwrap().1];
            }
            if let Some((_, var)) = kw_ids.into_iter().find(|(k, _)| matches!(*k, "id" | "pk")) {
                return vec![var];
            }
            return Vec::new();
        }
        if let Some(&first) = pos_nodes.first() {
            if let Some((var, _)) = unwrap_guard_var(self.source, first, 0) {
                if self.is_narrowable_var(&var, env) {
                    return vec![var];
                }
            }
        }
        Vec::new()
    }

    /// Recognizes runtime guards in `if` / `elif` / `assert` conditions, including compound
    /// `and` / `or` / `not` guards. Returns `(then_safe, else_safe)` where each entry is
    /// `(var_name, narrow_kind)`.
    fn extract_guard_narrowings(&self, cond: Node<'a>, env: &Env, depth: usize) -> GuardNarrowings {
        if depth > 16 {
            return (Vec::new(), Vec::new());
        }
        match cond.kind() {
            "identifier" => {
                let name = expr_text(self.source, cond);
                let v = self.lookup(name, env);
                let then_n = if !v.tainted_http && !v.checked_path_vars.is_empty() {
                    v.checked_path_vars
                        .into_iter()
                        .filter(|var| self.is_narrowable_var(var, env))
                        .map(|var| (var, NarrowKind::PathOnly))
                        .collect()
                } else {
                    Vec::new()
                };
                // On the falsy (`else`) branch, `name` is `None` / empty / `0` / `False`, which
                // cannot inject SQL, shell commands, code, SSTI, SSRF, or path traversal.
                let else_n = if v.kind != ValueKind::HttpRequest && !v.is_payload_container {
                    vec![(name.to_string(), NarrowKind::All)]
                } else {
                    Vec::new()
                };
                (then_n, else_n)
            }
            "parenthesized_expression" => cond
                .named_child(0)
                .map(|c| self.extract_guard_narrowings(c, env, depth + 1))
                .unwrap_or_default(),
            "not_operator" => {
                let Some(arg) = child_by_field(cond, "argument") else {
                    return (Vec::new(), Vec::new());
                };
                let (then_n, else_n) = self.extract_guard_narrowings(arg, env, depth + 1);
                (else_n, then_n)
            }
            "boolean_operator" => {
                let op = child_by_field(cond, "operator")
                    .map(|o| expr_text(self.source, o))
                    .unwrap_or("");
                let (l_then, l_else) = child_by_field(cond, "left")
                    .map(|l| self.extract_guard_narrowings(l, env, depth + 1))
                    .unwrap_or_default();
                let (r_then, r_else) = child_by_field(cond, "right")
                    .map(|r| self.extract_guard_narrowings(r, env, depth + 1))
                    .unwrap_or_default();
                if op == "and" {
                    // `A and B`: `then` requires both `A` and `B`; `else` is `!A or !B`, so only
                    // narrowings holding on both `l_else` and `r_else` apply.
                    (
                        union_narrowings(l_then, r_then),
                        intersect_narrowings(&l_else, &r_else),
                    )
                } else if op == "or" {
                    // `A or B`: `then` holds when `A` or `B` holds (intersection); `else` requires
                    // both `!A` and `!B` (union).
                    (
                        intersect_narrowings(&l_then, &r_then),
                        union_narrowings(l_else, r_else),
                    )
                } else {
                    (Vec::new(), Vec::new())
                }
            }
            "call" => {
                let Some(callee) = child_by_field(cond, "function") else {
                    return (Vec::new(), Vec::new());
                };
                let Some(args) = child_by_field(cond, "arguments") else {
                    return (Vec::new(), Vec::new());
                };
                let mut cursor = args.walk();
                let pos: Vec<Node<'a>> = args
                    .named_children(&mut cursor)
                    .filter(|c| c.kind() != "keyword_argument" && c.kind() != "comment")
                    .collect();
                // `isinstance(x, int)` or `isinstance(x, (int, float, bool))`
                if callee.kind() == "identifier" && expr_text(self.source, callee) == "isinstance" {
                    if let (Some(&target), Some(&ty)) = (pos.first(), pos.get(1)) {
                        if target.kind() == "identifier" && is_safe_isinstance_type(self.source, ty)
                        {
                            return (
                                vec![(expr_text(self.source, target).to_string(), NarrowKind::All)],
                                Vec::new(),
                            );
                        }
                    }
                }
                // `isabs(x)` -> rejects leading `/` / absolute path on `else` branch.
                if callee.kind() == "identifier" && expr_text(self.source, callee) == "isabs" {
                    if let Some(&target) = pos.first() {
                        if let Some((var, _)) = unwrap_guard_var(self.source, target, 0) {
                            if self.is_narrowable_var(&var, env) {
                                return (Vec::new(), vec![(var, NarrowKind::PathNoLeadingSlash)]);
                            }
                        }
                    }
                }
                if callee.kind() == "attribute" {
                    let Some(obj) = child_by_field(callee, "object") else {
                        return (Vec::new(), Vec::new());
                    };
                    let Some(attr) = child_by_field(callee, "attribute") else {
                        return (Vec::new(), Vec::new());
                    };
                    let method = expr_text(self.source, attr);
                    // `os.path.isabs(x)` -> rejects absolute path on `else` branch.
                    if method == "isabs" && expr_text(self.source, obj).ends_with("path") {
                        if let Some(&target) = pos.first() {
                            if let Some((var, _)) = unwrap_guard_var(self.source, target, 0) {
                                if self.is_narrowable_var(&var, env) {
                                    return (
                                        Vec::new(),
                                        vec![(var, NarrowKind::PathNoLeadingSlash)],
                                    );
                                }
                            }
                        }
                    }
                    // `Path(x).is_absolute()` / `x.is_absolute()` -> rejects absolute path on `else`.
                    if method == "is_absolute" {
                        if let Some((var, _)) = unwrap_guard_var(self.source, obj, 0) {
                            if self.is_narrowable_var(&var, env) {
                                return (Vec::new(), vec![(var, NarrowKind::PathNoLeadingSlash)]);
                            }
                        }
                    }
                    // `x.startswith('/')` (rules out leading `/` on `else`) or
                    // `resolved.startswith(BASE_DIR)` (containment check on `then`).
                    if method == "startswith" {
                        if let Some((var, was_norm)) = unwrap_guard_var(self.source, obj, 0) {
                            if self.is_narrowable_var(&var, env) {
                                if pos
                                    .first()
                                    .is_some_and(|&p| is_leading_slash_arg(self.source, p))
                                {
                                    return (
                                        Vec::new(),
                                        vec![(var, NarrowKind::PathNoLeadingSlash)],
                                    );
                                }
                                let is_norm = was_norm || self.lookup(&var, env).is_normalized_path;
                                let has_path_prefix = pos
                                    .first()
                                    .is_some_and(|&p| is_safe_path_prefix_arg(self.source, p));
                                if is_norm && has_path_prefix {
                                    return (vec![(var, NarrowKind::PathOnly)], Vec::new());
                                }
                            }
                        }
                    }
                    if method == "is_relative_to" {
                        if let Some((var, was_norm)) = unwrap_guard_var(self.source, obj, 0) {
                            let is_norm = was_norm || self.lookup(&var, env).is_normalized_path;
                            if is_norm && self.is_narrowable_var(&var, env) {
                                return (vec![(var, NarrowKind::PathOnly)], Vec::new());
                            }
                        }
                    }
                    // `x.isdigit()` / `x.isnumeric()` / `x.isdecimal()` / `x.isalnum()`
                    if matches!(method, "isdigit" | "isnumeric" | "isdecimal" | "isalnum") {
                        if let Some((var, _)) = unwrap_guard_var(self.source, obj, 0) {
                            if self.is_narrowable_var(&var, env) {
                                return (vec![(var, NarrowKind::All)], Vec::new());
                            }
                        }
                    }
                    // `re.fullmatch(r"^[a-zA-Z0-9_-]+$", x)` / `re.match(r"^[0-9]+$", x)` (all taint),
                    // or anchored slash-free path allowlist regex with dots/plus (path taint only).
                    if expr_text(self.source, obj) == "re"
                        && matches!(method, "fullmatch" | "match")
                    {
                        if let (Some(&pat_node), Some(&target)) = (pos.first(), pos.get(1)) {
                            if let Some((var, _)) = unwrap_guard_var(self.source, target, 0) {
                                if self.is_narrowable_var(&var, env) {
                                    if let Some(pat) = extract_plain_string(self.source, pat_node) {
                                        if is_safe_validation_regex(&pat, method == "fullmatch") {
                                            return (vec![(var, NarrowKind::All)], Vec::new());
                                        }
                                        if is_safe_path_regex(&pat, method == "fullmatch") {
                                            return (vec![(var, NarrowKind::PathOnly)], Vec::new());
                                        }
                                    }
                                }
                            }
                        }
                    }
                    // `Model.objects.filter(url=url).exists()` -> database allowlist check.
                    if method == "exists" {
                        let vars: Vec<String> = extract_filter_exists_vars(self.source, obj)
                            .into_iter()
                            .filter(|v| self.is_narrowable_var(v, env))
                            .collect();
                        if !vars.is_empty() {
                            return (
                                vars.into_iter().map(|v| (v, NarrowKind::All)).collect(),
                                Vec::new(),
                            );
                        }
                    }
                }
                // Check-then-leave path validation guards (`if not is_safe_path(base, p): return`,
                // `if not is_md5(x): return`, `if is_path_traversal(p): return`). Clears path
                // taint ONLY when the boolean result decides a branch/exit.
                let mut kw_map: HashMap<String, Node<'a>> = HashMap::new();
                let mut kw_cursor = args.walk();
                for child in args.named_children(&mut kw_cursor) {
                    if child.kind() == "keyword_argument" {
                        if let (Some(k), Some(v)) = (
                            child_by_field(child, "name"),
                            child_by_field(child, "value"),
                        ) {
                            kw_map.insert(expr_text(self.source, k).to_string(), v);
                        }
                    }
                }
                if is_positive_path_check_call(self.source, callee) {
                    let vars = self.collect_checked_var_args(&pos, &kw_map, env);
                    if !vars.is_empty() {
                        return (
                            vars.into_iter()
                                .map(|v| (v, NarrowKind::PathOnly))
                                .collect(),
                            Vec::new(),
                        );
                    }
                }
                if is_negative_path_check_call(self.source, callee) {
                    let vars = self.collect_checked_var_args(&pos, &kw_map, env);
                    if !vars.is_empty() {
                        return (
                            Vec::new(),
                            vars.into_iter()
                                .map(|v| (v, NarrowKind::PathOnly))
                                .collect(),
                        );
                    }
                }
                (Vec::new(), Vec::new())
            }
            "comparison_operator" => {
                let mut cursor = cond.walk();
                let parts: Vec<Node<'a>> = cond.named_children(&mut cursor).collect();
                if parts.len() == 2 {
                    let Some(op) = comparison_operator_token(self.source, cond) else {
                        return (Vec::new(), Vec::new());
                    };
                    // `x is None` / `x is not None` -> on the branch where `x` is `None`, clear
                    // all taint on `x`.
                    if matches!(op, "is" | "is not") {
                        let target = if parts[1].kind() == "none" {
                            unwrap_ident(self.source, parts[0])
                        } else if parts[0].kind() == "none" {
                            unwrap_ident(self.source, parts[1])
                        } else {
                            None
                        };
                        if let Some(var) = target {
                            if self.is_narrowable_var(&var, env) {
                                return if op == "is" {
                                    (vec![(var, NarrowKind::All)], Vec::new())
                                } else {
                                    (Vec::new(), vec![(var, NarrowKind::All)])
                                };
                            }
                        }
                    }
                    // `os.path.commonpath([BASE, resolved]) == BASE` / `!= BASE`
                    if let Some((var, is_eq)) =
                        extract_commonpath_guard(self.source, parts[0], parts[1], op)
                    {
                        if self.is_narrowable_var(&var, env) {
                            return if is_eq {
                                (vec![(var, NarrowKind::PathOnly)], Vec::new())
                            } else {
                                (Vec::new(), vec![(var, NarrowKind::PathOnly)])
                            };
                        }
                    }
                    // `os.path.dirname(resolved) == BASE` / `!= BASE` (and `resolved.parent`)
                    if let Some((var, was_norm, base_node, is_eq)) =
                        extract_dirname_guard(self.source, parts[0], parts[1], op)
                    {
                        let is_norm = was_norm || self.lookup(&var, env).is_normalized_path;
                        let base_ok = !self.expr_has_taint(base_node, env, 0)
                            && base_node.kind() != "none"
                            && extract_plain_string(self.source, base_node).as_deref() != Some("");
                        if is_norm && base_ok && self.is_narrowable_var(&var, env) {
                            return if is_eq {
                                (vec![(var, NarrowKind::PathOnly)], Vec::new())
                            } else {
                                (Vec::new(), vec![(var, NarrowKind::PathOnly)])
                            };
                        }
                    }
                    if matches!(op, "in" | "not in") {
                        // `'..' in x` / `'..' not in x` -> rules out `..` only (still requires
                        // rejecting leading `/`, a Flask `<path:>` route, or a fixed dir prefix).
                        if extract_plain_string(self.source, parts[0]).as_deref() == Some("..") {
                            if let Some((var, _)) = unwrap_guard_var(self.source, parts[1], 0) {
                                if self.is_narrowable_var(&var, env) {
                                    return if op == "in" {
                                        (Vec::new(), vec![(var, NarrowKind::PathNoDotDot)])
                                    } else {
                                        (vec![(var, NarrowKind::PathNoDotDot)], Vec::new())
                                    };
                                }
                            }
                        }
                        // `'/' in x` / `'/' not in x` -> rules out leading `/` (still requires `..` check).
                        if extract_plain_string(self.source, parts[0]).as_deref() == Some("/")
                            || expr_text(self.source, parts[0]).trim() == "os.sep"
                        {
                            if let Some((var, _)) = unwrap_guard_var(self.source, parts[1], 0) {
                                if self.is_narrowable_var(&var, env) {
                                    return if op == "in" {
                                        (Vec::new(), vec![(var, NarrowKind::PathNoLeadingSlash)])
                                    } else {
                                        (vec![(var, NarrowKind::PathNoLeadingSlash)], Vec::new())
                                    };
                                }
                            }
                        }
                        // `base in resolved.parents` / `base not in resolved.parents`
                        if parts[1].kind() == "attribute"
                            && child_by_field(parts[1], "attribute")
                                .is_some_and(|a| expr_text(self.source, a) == "parents")
                        {
                            if let Some(obj) = child_by_field(parts[1], "object") {
                                if let Some((var, was_norm)) = unwrap_guard_var(self.source, obj, 0)
                                {
                                    let is_norm =
                                        was_norm || self.lookup(&var, env).is_normalized_path;
                                    let base_ok = !self.expr_has_taint(parts[0], env, 0)
                                        && parts[0].kind() != "none";
                                    if is_norm && base_ok && self.is_narrowable_var(&var, env) {
                                        return if op == "in" {
                                            (vec![(var, NarrowKind::PathOnly)], Vec::new())
                                        } else {
                                            (Vec::new(), vec![(var, NarrowKind::PathOnly)])
                                        };
                                    }
                                }
                            }
                        }
                        // `x in names` / `x not in names` where `names` carries no request input.
                        if let Some((var, _)) = unwrap_guard_var(self.source, parts[0], 0) {
                            if self.is_narrowable_var(&var, env)
                                && self.is_untainted_allowlist(parts[1], env, 0)
                            {
                                return if op == "in" {
                                    (vec![(var, NarrowKind::All)], Vec::new())
                                } else {
                                    (Vec::new(), vec![(var, NarrowKind::All)])
                                };
                            }
                        }
                    }
                    // `book_format.upper() == 'TXT'` / `'TXT' == book_format.upper()` / `x != 'a'`
                    if matches!(op, "==" | "!=") {
                        let var_and_const = if is_safe_const_literal(self.source, parts[1]) {
                            unwrap_guard_var(self.source, parts[0], 0).map(|(v, _)| v)
                        } else if is_safe_const_literal(self.source, parts[0]) {
                            unwrap_guard_var(self.source, parts[1], 0).map(|(v, _)| v)
                        } else {
                            None
                        };
                        if let Some(var) = var_and_const {
                            if self.is_narrowable_var(&var, env) {
                                return if op == "==" {
                                    (vec![(var, NarrowKind::All)], Vec::new())
                                } else {
                                    (Vec::new(), vec![(var, NarrowKind::All)])
                                };
                            }
                        }
                    }
                }
                (Vec::new(), Vec::new())
            }
            _ => (Vec::new(), Vec::new()),
        }
    }

    /// Returns true when `node` represents a collection/allowlist that carries no HTTP/path taint
    /// (excluding plain string literals, where `in` is a substring test rather than set membership).
    fn is_untainted_allowlist(&self, node: Node<'a>, env: &Env, depth: usize) -> bool {
        if depth > 8 {
            return false;
        }
        match node.kind() {
            "parenthesized_expression" => node
                .named_child(0)
                .is_some_and(|c| self.is_untainted_allowlist(c, env, depth + 1)),
            "string" | "concatenated_string" => false,
            "list" | "tuple" | "set" => {
                let mut cursor = node.walk();
                let tainted = node
                    .named_children(&mut cursor)
                    .any(|c| self.expr_has_taint(c, env, depth + 1));
                !tainted
            }
            "dictionary" => {
                let mut cursor = node.walk();
                let tainted = node.named_children(&mut cursor).any(|c| {
                    if c.kind() == "pair" {
                        child_by_field(c, "key")
                            .is_some_and(|k| self.expr_has_taint(k, env, depth + 1))
                    } else {
                        self.expr_has_taint(c, env, depth + 1)
                    }
                });
                !tainted
            }
            "identifier" => {
                let v = self.lookup(expr_text(self.source, node), env);
                !v.tainted_http && !v.tainted_path && v.constant.is_none()
            }
            "attribute" | "subscript" | "call" => !self.expr_has_taint(node, env, depth + 1),
            _ => false,
        }
    }

    /// Conservative read-only taint check for expressions inside guard conditions.
    fn expr_has_taint(&self, node: Node<'a>, env: &Env, depth: usize) -> bool {
        if depth > 8 {
            return true;
        }
        match node.kind() {
            "identifier" => {
                let v = self.lookup(expr_text(self.source, node), env);
                v.tainted_http || v.tainted_path || v.kind == ValueKind::HttpRequest
            }
            "integer" | "float" | "true" | "false" | "none" => false,
            "string" => {
                if extract_plain_string(self.source, node).is_some() {
                    return false;
                }
                let mut cursor = node.walk();
                let found = node
                    .named_children(&mut cursor)
                    .any(|c| self.expr_has_taint(c, env, depth + 1));
                found
            }
            _ => {
                let mut cursor = node.walk();
                let found = node
                    .named_children(&mut cursor)
                    .any(|c| self.expr_has_taint(c, env, depth + 1));
                found
            }
        }
    }

    fn decorator_route_framework(&self, dec: Node<'a>, env: &Env) -> Option<RouteFramework> {
        let expr = dec.named_child(0)?;
        if expr.kind() != "call" {
            return None;
        }
        let callee = child_by_field(expr, "function")?;
        if callee.kind() == "identifier" {
            let name = expr_text(self.source, callee);
            if self.lookup(name, env).kind == ValueKind::BottleRouteDec {
                return Some(RouteFramework::Bottle);
            }
            return None;
        }
        if !decorator_is_web_route(self.source, dec) {
            return None;
        }
        let obj = child_by_field(callee, "object")?;
        let obj_val = if obj.kind() == "identifier" {
            self.lookup(expr_text(self.source, obj), env)
        } else {
            Value::default()
        };
        let framework = match obj_val.kind {
            ValueKind::BottleModule | ValueKind::BottleApp => RouteFramework::Bottle,
            ValueKind::FlaskModule | ValueKind::FlaskApp => RouteFramework::Flask,
            _ if self.module.flags.imports_bottle && !self.module.flags.imports_flask => {
                RouteFramework::Bottle
            }
            _ if self.module.flags.imports_flask && !self.module.flags.imports_bottle => {
                RouteFramework::Flask
            }
            _ => RouteFramework::Other,
        };
        Some(framework)
    }
}

fn collect_module_info(source: &str, root: Node<'_>) -> ModuleInfo {
    let mut values = HashMap::new();
    let mut flags = ModuleFlags::default();
    let mut cursor = root.walk();
    for stmt in root.named_children(&mut cursor) {
        if matches!(stmt.kind(), "import_statement" | "import_from_statement") {
            collect_import(source, stmt, &mut values, &mut flags);
        }
    }
    ModuleInfo { values, flags }
}

fn record_module_flags(module_name: &str, flags: &mut ModuleFlags) {
    let root = module_name.split('.').next().unwrap_or(module_name);
    if matches!(
        root,
        "flask"
            | "django"
            | "fastapi"
            | "starlette"
            | "quart"
            | "sanic"
            | "bottle"
            | "tornado"
            | "pyramid"
            | "litestar"
            | "rest_framework"
            | "werkzeug"
            | "falcon"
            | "chalice"
            | "cherrypy"
    ) || root.starts_with("flask_")
        || module_name == "aiohttp.web"
        || module_name.starts_with("aiohttp.web.")
    {
        flags.imports_web_server = true;
    }
    if matches!(root, "jinja2" | "flask") {
        flags.imports_jinja = true;
    }
    if matches!(root, "flask" | "quart" | "werkzeug") || root.starts_with("flask_") {
        flags.imports_flask = true;
    }
    if root == "bottle" {
        flags.imports_bottle = true;
    }
}

fn collect_import(source: &str, stmt: Node<'_>, env: &mut Env, flags: &mut ModuleFlags) {
    match stmt.kind() {
        "import_statement" => {
            let mut cursor = stmt.walk();
            for child in stmt.named_children(&mut cursor) {
                match child.kind() {
                    "dotted_name" => {
                        let name = expr_text(source, child);
                        record_module_flags(name, flags);
                        if let Some((local, val)) = module_import_value(name, None) {
                            env.insert(local, val);
                        }
                    }
                    "aliased_import" => {
                        if let (Some(n), Some(a)) = (
                            child_by_field(child, "name"),
                            child_by_field(child, "alias"),
                        ) {
                            let name = expr_text(source, n);
                            let alias = expr_text(source, a);
                            record_module_flags(name, flags);
                            if let Some((local, val)) = module_import_value(name, Some(alias)) {
                                env.insert(local, val);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        "import_from_statement" => {
            let module = child_by_field(stmt, "module_name")
                .map(|m| expr_text(source, m))
                .unwrap_or("");
            record_module_flags(module, flags);
            let mut cursor = stmt.walk();
            for child in stmt.named_children(&mut cursor) {
                if Some(child) == child_by_field(stmt, "module_name") {
                    continue;
                }
                match child.kind() {
                    "dotted_name" => {
                        let orig = expr_text(source, child);
                        if module == "aiohttp" && orig == "web" {
                            flags.imports_web_server = true;
                        }
                        if let Some(val) = from_import_value(module, orig) {
                            env.insert(orig.to_string(), val);
                        } else if module != "builtins"
                            && matches!(orig, "compile" | "eval" | "exec")
                        {
                            // E.g. `from re import compile` shadows the builtin `compile`.
                            env.insert(orig.to_string(), Value::safe());
                        }
                    }
                    "aliased_import" => {
                        if let (Some(n), Some(a)) = (
                            child_by_field(child, "name"),
                            child_by_field(child, "alias"),
                        ) {
                            let orig = expr_text(source, n);
                            let alias = expr_text(source, a);
                            if module == "aiohttp" && orig == "web" {
                                flags.imports_web_server = true;
                            }
                            if let Some(val) = from_import_value(module, orig) {
                                env.insert(alias.to_string(), val);
                            } else if module != "builtins"
                                && matches!(alias, "compile" | "eval" | "exec")
                            {
                                env.insert(alias.to_string(), Value::safe());
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

fn module_import_value(name: &str, alias: Option<&str>) -> Option<(String, Value)> {
    if let Some(a) = alias {
        let kind = match name {
            "os" => ValueKind::OsModule,
            "os.path" => ValueKind::OsPathModule,
            "subprocess" => ValueKind::SubprocessModule,
            "yaml" => ValueKind::YamlModule,
            "pickle" | "_pickle" | "cPickle" | "marshal" => ValueKind::PickleModule,
            "hashlib" => ValueKind::HashlibModule,
            "requests" | "httpx" => ValueKind::RequestsModule,
            "urllib.request" => ValueKind::UrllibRequestModule,
            "jinja2" => ValueKind::JinjaModule,
            "lxml.etree" => ValueKind::LxmlEtreeModule,
            "xml.sax.handler" => ValueKind::XmlSaxHandlerModule,
            "base64" => ValueKind::Base64Module,
            "flask" => ValueKind::FlaskModule,
            "quart" => ValueKind::QuartModule,
            "bottle" => ValueKind::BottleModule,
            _ => return None,
        };
        return Some((a.to_string(), Value::kind(kind)));
    }
    let (local, kind) = match name {
        "os" | "os.path" => ("os", ValueKind::OsModule),
        "subprocess" => ("subprocess", ValueKind::SubprocessModule),
        "yaml" => ("yaml", ValueKind::YamlModule),
        "pickle" | "_pickle" | "cPickle" | "marshal" => (name, ValueKind::PickleModule),
        "hashlib" => ("hashlib", ValueKind::HashlibModule),
        "requests" | "httpx" => (name, ValueKind::RequestsModule),
        "urllib" | "urllib.request" => ("urllib", ValueKind::UrllibModule),
        "jinja2" => ("jinja2", ValueKind::JinjaModule),
        "lxml" | "lxml.etree" => ("lxml", ValueKind::LxmlModule),
        "xml" | "xml.sax" | "xml.sax.handler" => ("xml", ValueKind::XmlModule),
        "base64" => ("base64", ValueKind::Base64Module),
        "flask" => ("flask", ValueKind::FlaskModule),
        "quart" => ("quart", ValueKind::QuartModule),
        "bottle" => ("bottle", ValueKind::BottleModule),
        _ => return None,
    };
    Some((local.to_string(), Value::kind(kind)))
}

fn from_import_value(module: &str, orig: &str) -> Option<Value> {
    let kind = match (module, orig) {
        ("flask", "request") | ("bottle", "request") => ValueKind::HttpRequest,
        ("flask", "Flask" | "Blueprint") | ("quart", "Quart" | "Blueprint") => {
            ValueKind::FlaskAppCtor
        }
        ("flask", "render_template_string") => ValueKind::RenderTemplateStringFn,
        ("flask", "send_file") => ValueKind::SendFileFn,
        ("bottle", "Bottle") => ValueKind::BottleAppCtor,
        ("bottle", "route" | "get" | "post" | "put" | "delete" | "patch") => {
            ValueKind::BottleRouteDec
        }
        ("os", "system") => ValueKind::OsSystemFn,
        ("os", "popen") => ValueKind::OsPopenFn,
        ("os", "path") => ValueKind::OsPathModule,
        ("subprocess", "run" | "Popen" | "call" | "check_call" | "check_output") => {
            ValueKind::SubprocessRunFn
        }
        ("yaml", "load" | "load_all") => ValueKind::YamlLoadFn,
        ("yaml", "unsafe_load" | "unsafe_load_all") => ValueKind::YamlUnsafeLoadFn,
        ("yaml" | "yaml.loader" | "yaml.cyaml", name) if UNSAFE_YAML_LOADERS.contains(&name) => {
            ValueKind::YamlUnsafeLoader
        }
        ("pickle" | "_pickle" | "cPickle" | "marshal", "loads" | "load") => {
            ValueKind::PickleLoadsFn
        }
        ("jinja2", "Template") => ValueKind::JinjaTemplateCtor,
        ("jinja2" | "jinja2.sandbox", "Environment" | "SandboxedEnvironment") => {
            ValueKind::JinjaEnvCtor
        }
        ("lxml", "etree") => ValueKind::LxmlEtreeModule,
        ("lxml.etree", "XMLParser") => ValueKind::LxmlXmlParserCtor,
        ("xml.sax.handler", "feature_external_ges" | "feature_external_pes") => {
            ValueKind::SaxExternalGesConst
        }
        ("requests" | "httpx", m) if HTTP_CLIENT_METHODS.contains(&m) => {
            ValueKind::RequestsMethodFn
        }
        ("urllib.request", "urlopen") => ValueKind::UrlopenFn,
        ("hashlib", "md5" | "sha1") => ValueKind::HashlibWeakFn,
        ("hashlib", "new") => ValueKind::HashlibNewFn,
        ("base64", "b64decode" | "urlsafe_b64decode" | "standard_b64decode") => {
            ValueKind::Base64DecodeFn
        }
        ("pathlib", "Path" | "PosixPath" | "WindowsPath") => ValueKind::PathCtor,
        _ => return None,
    };
    Some(Value::kind(kind))
}

fn read_attribute(obj: &Value, prop: &str) -> Value {
    match obj.kind {
        ValueKind::HttpRequest => match prop {
            "args" | "form" | "values" | "json" | "headers" | "cookies" | "data" | "files"
            | "GET" | "POST" | "COOKIES" | "META" | "FILES" | "query_params" | "path_params" => {
                Value::http_payload()
            }
            "body" | "stream" | "url" | "full_path" | "query_string" => Value::http_tainted(),
            _ => Value::default(),
        },
        ValueKind::OsModule => match prop {
            "system" => Value::kind(ValueKind::OsSystemFn),
            "popen" => Value::kind(ValueKind::OsPopenFn),
            "path" => Value::kind(ValueKind::OsPathModule),
            _ => Value::default(),
        },
        ValueKind::SubprocessModule
            if matches!(
                prop,
                "run" | "Popen" | "call" | "check_call" | "check_output"
            ) =>
        {
            Value::kind(ValueKind::SubprocessRunFn)
        }
        ValueKind::YamlModule => match prop {
            "load" | "load_all" => Value::kind(ValueKind::YamlLoadFn),
            "unsafe_load" | "unsafe_load_all" => Value::kind(ValueKind::YamlUnsafeLoadFn),
            p if UNSAFE_YAML_LOADERS.contains(&p) => Value::kind(ValueKind::YamlUnsafeLoader),
            _ => Value::default(),
        },
        ValueKind::PickleModule if matches!(prop, "loads" | "load") => {
            Value::kind(ValueKind::PickleLoadsFn)
        }
        ValueKind::HashlibModule => match prop {
            "md5" | "sha1" => Value::kind(ValueKind::HashlibWeakFn),
            "new" => Value::kind(ValueKind::HashlibNewFn),
            _ => Value::default(),
        },
        ValueKind::RequestsModule if HTTP_CLIENT_METHODS.contains(&prop) => {
            Value::kind(ValueKind::RequestsMethodFn)
        }
        ValueKind::UrllibModule if prop == "request" => Value::kind(ValueKind::UrllibRequestModule),
        ValueKind::UrllibRequestModule if prop == "urlopen" => Value::kind(ValueKind::UrlopenFn),
        ValueKind::JinjaModule if prop == "Template" => Value::kind(ValueKind::JinjaTemplateCtor),
        ValueKind::JinjaModule if matches!(prop, "Environment" | "SandboxedEnvironment") => {
            Value::kind(ValueKind::JinjaEnvCtor)
        }
        ValueKind::LxmlModule if prop == "etree" => Value::kind(ValueKind::LxmlEtreeModule),
        ValueKind::LxmlEtreeModule if prop == "XMLParser" => {
            Value::kind(ValueKind::LxmlXmlParserCtor)
        }
        ValueKind::XmlModule if prop == "sax" => Value::kind(ValueKind::XmlSaxModule),
        ValueKind::XmlSaxModule if prop == "handler" => Value::kind(ValueKind::XmlSaxHandlerModule),
        ValueKind::XmlSaxHandlerModule
            if matches!(prop, "feature_external_ges" | "feature_external_pes") =>
        {
            Value::kind(ValueKind::SaxExternalGesConst)
        }
        ValueKind::PathObject => {
            if prop == "name" {
                return Value {
                    tainted_http: obj.tainted_http,
                    tainted_cmd: obj.tainted_cmd,
                    tainted_path: false,
                    ..Value::default()
                };
            }
            Value {
                kind: ValueKind::PathObject,
                tainted_http: obj.tainted_http,
                tainted_cmd: obj.tainted_cmd,
                tainted_path: obj.tainted_path,
                is_normalized_path: obj.is_normalized_path,
                ..Value::default()
            }
        }
        ValueKind::Base64Module
            if matches!(
                prop,
                "b64decode" | "urlsafe_b64decode" | "standard_b64decode"
            ) =>
        {
            Value::kind(ValueKind::Base64DecodeFn)
        }
        ValueKind::QuartModule if matches!(prop, "Quart" | "Blueprint") => {
            Value::kind(ValueKind::FlaskAppCtor)
        }
        ValueKind::FlaskModule => match prop {
            "Flask" | "Blueprint" => Value::kind(ValueKind::FlaskAppCtor),
            "request" => Value::kind(ValueKind::HttpRequest),
            "render_template_string" => Value::kind(ValueKind::RenderTemplateStringFn),
            "send_file" => Value::kind(ValueKind::SendFileFn),
            _ => Value::default(),
        },
        ValueKind::BottleModule => match prop {
            "Bottle" => Value::kind(ValueKind::BottleAppCtor),
            "request" => Value::kind(ValueKind::HttpRequest),
            _ => Value::default(),
        },
        _ => {
            // `Path(tainted).name` strips directory components -> safe against path traversal.
            if prop == "name" {
                return Value {
                    tainted_http: obj.tainted_http,
                    tainted_cmd: obj.tainted_cmd,
                    tainted_path: false,
                    ..Value::default()
                };
            }
            Value {
                tainted_http: obj.tainted_http,
                tainted_cmd: obj.tainted_cmd,
                tainted_url_host: obj.tainted_url_host,
                tainted_path: obj.tainted_path,
                is_normalized_path: obj.is_normalized_path,
                has_sql_clause: obj.has_sql_clause,
                ..Value::default()
            }
        }
    }
}

fn combine_binary(op: &str, left: &Value, right: &Value) -> Value {
    match op {
        "+" | "%" => {
            let th = left.tainted_http || right.tainted_http;
            let tc = left.tainted_cmd || right.tainted_cmd;
            let tp = left.tainted_path || right.tainted_path;
            if op == "+" && (left.is_sequence || right.is_sequence) {
                let (first_is_shell, first_tainted) = if left.is_sequence && !left.seq_is_empty {
                    (left.seq_first_is_shell, left.seq_first_tainted)
                } else if left.seq_is_empty {
                    (right.seq_first_is_shell, right.seq_first_tainted)
                } else {
                    (false, left.tainted_cmd)
                };
                return Value {
                    tainted_http: th,
                    tainted_cmd: tc,
                    tainted_path: tp,
                    is_sequence: true,
                    seq_is_empty: left.seq_is_empty && right.seq_is_empty,
                    seq_first_is_shell: first_is_shell,
                    seq_first_tainted: first_tainted,
                    seq_has_shell_flag: left.seq_has_shell_flag || right.seq_has_shell_flag,
                    ..Value::default()
                };
            }
            let left_fixed = left.has_fixed_origin
                || left
                    .constant
                    .as_deref()
                    .is_some_and(has_fixed_url_origin_prefix);
            let becomes_fixed_origin = op == "+"
                && (left_fixed
                    || (!left.tainted_http
                        && !left.constant.as_deref().is_some_and(is_scheme_only_prefix)
                        && right
                            .constant
                            .as_deref()
                            .is_some_and(|s| s.starts_with('/'))));
            let percent_fixed = op == "%"
                && (left_fixed
                    || (left
                        .constant
                        .as_deref()
                        .is_some_and(|s| s.starts_with("%s/") || s.starts_with("%r/"))
                        && !right.tainted_http)
                    || (left
                        .constant
                        .as_deref()
                        .is_some_and(|s| s.starts_with("%s") || s.starts_with("%r"))
                        && right.has_fixed_origin));
            let fixed_origin = if op == "+" {
                becomes_fixed_origin
            } else {
                percent_fixed
            };
            let url_host = if op == "+" {
                left.tainted_url_host
                    || (right.tainted_http && !left_fixed && !becomes_fixed_origin)
            } else {
                th && !percent_fixed
            };
            let constant = match (op, &left.constant, &right.constant) {
                ("+", Some(a), Some(b)) if a.len() + b.len() <= MAX_CONST_LEN => {
                    Some(format!("{a}{b}"))
                }
                _ => None,
            };
            let left_fixed_dir = left.has_fixed_path_prefix
                || left.constant.as_deref().is_some_and(has_fixed_dir_prefix);
            let left_non_slash = !left.tainted_http
                && !left.tainted_path
                && !left
                    .constant
                    .as_deref()
                    .is_some_and(|s| s.is_empty() || s.bytes().all(|b| b == b'/' || b == b'\\'));
            let right_is_slash_dir = right.constant.as_deref().is_some_and(|s| {
                (s.starts_with('/') || s.starts_with('\\'))
                    && (s.ends_with('/') || s.ends_with('\\'))
            });
            let fixed_path_prefix =
                op == "+" && (left_fixed_dir || (left_non_slash && right_is_slash_dir));
            let tp = if op == "+" && left_fixed_dir && !left.tainted_path && right.path_no_dotdot {
                false
            } else {
                tp
            };
            let has_sql = left.has_sql_clause
                || right.has_sql_clause
                || constant.as_deref().is_some_and(has_sql_statement_syntax);
            Value {
                tainted_http: th,
                tainted_cmd: tc,
                tainted_url_host: url_host,
                tainted_path: tp,
                has_fixed_origin: fixed_origin,
                has_fixed_path_prefix: fixed_path_prefix,
                has_sql_clause: has_sql,
                constant,
                ..Value::default()
            }
        }
        "/" => {
            // `Path(BASE) / user_file` preserves path taint and PathObject kind.
            Value {
                kind: if left.kind == ValueKind::PathObject || right.kind == ValueKind::PathObject {
                    ValueKind::PathObject
                } else {
                    ValueKind::Unknown
                },
                tainted_http: left.tainted_http || right.tainted_http,
                tainted_cmd: left.tainted_cmd || right.tainted_cmd,
                tainted_path: left.tainted_path || right.tainted_path,
                ..Value::default()
            }
        }
        _ => Value::safe(),
    }
}

fn decorator_is_web_route(source: &str, dec: Node<'_>) -> bool {
    let Some(expr) = dec.named_child(0) else {
        return false;
    };
    if expr.kind() != "call" {
        return false;
    }
    let Some(callee) = child_by_field(expr, "function") else {
        return false;
    };
    if callee.kind() != "attribute" {
        return false;
    }
    let obj = child_by_field(callee, "object")
        .map(|o| expr_text(source, o).to_ascii_lowercase())
        .unwrap_or_default();
    if obj.contains("mock")
        || obj.contains("monkeypatch")
        || obj.contains("mocker")
        || obj.contains("pytest")
        || obj.contains("unittest")
        || obj.contains("responses")
        || obj.contains("httpretty")
        || obj.contains("respx")
        || obj.contains("cache")
        || obj.contains("registry")
        || obj.contains("signal")
    {
        return false;
    }
    let method = child_by_field(callee, "attribute")
        .map(|a| expr_text(source, a))
        .unwrap_or("");
    if matches!(method, "route" | "api_route") {
        return true;
    }
    if matches!(method, "get" | "post" | "put" | "delete" | "patch") {
        // Require a URL route path literal (`"/..."` or `""`) as the first arg or `path=` kwarg
        // so non-routing decorators like `@mock.patch("pkg.sym")` or `@cache.get("key")` are ignored.
        if let Some(args) = child_by_field(expr, "arguments") {
            let mut cursor = args.walk();
            for child in args.named_children(&mut cursor) {
                if child.kind() == "keyword_argument" {
                    if child_by_field(child, "name")
                        .is_some_and(|n| matches!(expr_text(source, n), "path" | "uri"))
                    {
                        if let Some(val) = child_by_field(child, "value") {
                            if extract_plain_string(source, val)
                                .is_some_and(|s| s.is_empty() || s.starts_with('/'))
                            {
                                return true;
                            }
                        }
                    }
                } else if child.kind() != "comment" {
                    return extract_plain_string(source, child)
                        .is_some_and(|s| s.is_empty() || s.starts_with('/'));
                }
            }
        }
    }
    false
}

fn has_python2_syntax(source: &str, root: Node<'_>) -> bool {
    let mut cursor = root.walk();
    loop {
        let node = cursor.node();
        match node.kind() {
            "print_statement" | "exec_statement" | "chevron" | "<>" | "`" => return true,
            "raise_statement" => {
                // Python 2 `raise E, 'x'` has a direct `,` or `expression_list` child
                // (Python 3 `raise` takes only a single expression or `expr from cause`).
                for i in 0..node.child_count() {
                    if node
                        .child(i)
                        .is_some_and(|c| c.kind() == "," || c.kind() == "expression_list")
                    {
                        return true;
                    }
                }
            }
            "except_clause" => {
                // Python 2 `except E, e:` has a single direct `,` followed by a lowercase
                // target variable (or tuple), whereas Python 3.14 PEP 758 allows unparenthesized
                // exception-type lists like `except TypeError, ValueError:` or 3+ types.
                let mut commas = 0usize;
                let mut after_comma = None;
                for i in 0..node.child_count() {
                    let Some(c) = node.child(i) else {
                        continue;
                    };
                    if c.kind() == "," {
                        commas += 1;
                    } else if commas == 1 && after_comma.is_none() && c.is_named() {
                        after_comma = Some(c);
                    }
                }
                if commas == 1 {
                    if let Some(target) = after_comma {
                        let is_py2_target = match target.kind() {
                            "identifier" => expr_text(source, target)
                                .chars()
                                .next()
                                .is_some_and(|ch| ch.is_ascii_lowercase() || ch == '_'),
                            "tuple" | "tuple_pattern" => true,
                            _ => false,
                        };
                        if is_py2_target {
                            return true;
                        }
                    }
                }
            }
            "integer" => {
                let text = expr_text(source, node);
                if text.ends_with(['l', 'L']) {
                    return true;
                }
                if text.starts_with('0')
                    && text.len() > 1
                    && !matches!(
                        text.as_bytes().get(1),
                        Some(b'x' | b'X' | b'o' | b'O' | b'b' | b'B')
                    )
                    && text.bytes().skip(1).any(|b| matches!(b, b'1'..=b'9'))
                {
                    return true;
                }
            }
            "string_start" => {
                let text = expr_text(source, node);
                // Python 2 backtick repr literals (`x`) are lexed as `string_start` by
                // tree-sitter-python, and `ur'...'` raw-unicode prefixes are Python 2 only.
                if text.contains('`') {
                    return true;
                }
                let prefix = text.trim_end_matches(['\'', '"']);
                if (prefix.contains('u') || prefix.contains('U'))
                    && (prefix.contains('r') || prefix.contains('R'))
                {
                    return true;
                }
            }
            _ => {}
        }
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return false;
            }
        }
    }
}

fn decorator_is_pytest_fixture(source: &str, dec: Node<'_>) -> bool {
    let Some(expr) = dec.named_child(0) else {
        return false;
    };
    let target = if expr.kind() == "call" {
        child_by_field(expr, "function").unwrap_or(expr)
    } else {
        expr
    };
    let text = expr_text(source, target);
    text == "fixture" || text.ends_with(".fixture")
}

/// Extracts Flask/Werkzeug (`<int:id>`, `<name>`, `<string:name>`, `<path:rel>`),
/// Bottle (`<id:int>`, `<name>`, `<rel:path>`, `<rel:re:.*>`), and
/// FastAPI/Starlette (`{id:int}`, `{name}`, `{name:str}`, `{rel:path}`) parameter kinds
/// from route decorator path strings.
fn collect_route_params(
    source: &str,
    dec: Node<'_>,
    framework: RouteFramework,
    out: &mut RouteParams,
) {
    let Some(expr) = dec.named_child(0) else {
        return;
    };
    if expr.kind() != "call" {
        return;
    }
    let Some(args) = child_by_field(expr, "arguments") else {
        return;
    };
    let mut cursor = args.walk();
    for child in args.named_children(&mut cursor) {
        let str_node = if child.kind() == "keyword_argument" {
            if child_by_field(child, "name")
                .is_some_and(|n| matches!(expr_text(source, n), "rule" | "path" | "uri"))
            {
                child_by_field(child, "value")
            } else {
                None
            }
        } else {
            Some(child)
        };
        let Some(path) = str_node.and_then(|n| extract_plain_string(source, n)) else {
            continue;
        };
        // Flask/Werkzeug `<converter:param>`, Bottle `<param:filter>`, and plain `<param>` segments.
        let mut rest = path.as_str();
        while let Some(open) = rest.find('<') {
            rest = &rest[open + 1..];
            let Some(close) = rest.find('>') else {
                break;
            };
            let spec = &rest[..close];
            rest = &rest[close + 1..];
            if let Some((lhs, rhs)) = spec.split_once(':') {
                if framework == RouteFramework::Bottle {
                    // Bottle syntax is `<param:filter>` (or `<param:re:pattern>`). Bottle's `path`
                    // filter (`r'.+?'`) can deliver a leading `/`, so it must never set `flask_path`.
                    let param_name = lhs.trim();
                    let filter_base = rhs.split(':').next().unwrap_or(rhs).trim();
                    if param_name.is_empty() {
                        continue;
                    }
                    if matches!(filter_base, "int" | "float") {
                        out.safe.insert(param_name.to_string());
                    } else {
                        out.path_tainted.insert(param_name.to_string());
                        out.leading_slash_path.insert(param_name.to_string());
                    }
                } else {
                    let conv_base = lhs.split('(').next().unwrap_or(lhs).trim();
                    let param_name = rhs.trim();
                    if param_name.is_empty() {
                        continue;
                    }
                    if matches!(conv_base, "int" | "float" | "uuid") {
                        out.safe.insert(param_name.to_string());
                    } else if conv_base == "path" {
                        out.path_tainted.insert(param_name.to_string());
                        if framework == RouteFramework::Flask {
                            out.flask_path.insert(param_name.to_string());
                        } else {
                            out.leading_slash_path.insert(param_name.to_string());
                        }
                    } else if matches!(conv_base, "string" | "any") {
                        out.path_safe.insert(param_name.to_string());
                    } else {
                        // Custom converters (such as `<regex(".*"):f>`) may deliver slashes and
                        // leading `/` just like FastAPI `{f:path}`.
                        out.path_tainted.insert(param_name.to_string());
                        out.leading_slash_path.insert(param_name.to_string());
                    }
                }
            } else {
                let param_name = spec.trim();
                if !param_name.is_empty()
                    && param_name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    out.path_safe.insert(param_name.to_string());
                }
            }
        }
        // FastAPI/Starlette `{param}` and `{param:converter}` segments.
        let mut rest_brace = path.as_str();
        while let Some(open) = rest_brace.find('{') {
            rest_brace = &rest_brace[open + 1..];
            let Some(close) = rest_brace.find('}') else {
                break;
            };
            let spec = &rest_brace[..close];
            rest_brace = &rest_brace[close + 1..];
            if let Some((param, conv)) = spec.split_once(':') {
                let param_name = param.trim();
                let conv_base = conv.trim();
                if param_name.is_empty() {
                    continue;
                }
                if matches!(conv_base, "int" | "float" | "uuid") {
                    out.safe.insert(param_name.to_string());
                } else if conv_base == "path" {
                    out.path_tainted.insert(param_name.to_string());
                    out.leading_slash_path.insert(param_name.to_string());
                } else if conv_base == "str" {
                    out.path_safe.insert(param_name.to_string());
                } else {
                    out.path_tainted.insert(param_name.to_string());
                    out.leading_slash_path.insert(param_name.to_string());
                }
            } else {
                let param_name = spec.trim();
                if !param_name.is_empty()
                    && param_name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    out.path_safe.insert(param_name.to_string());
                }
            }
        }
    }
}

fn clause_block<'a>(clause: Node<'a>) -> Option<Node<'a>> {
    if let Some(body) = child_by_field(clause, "body") {
        return Some(body);
    }
    let mut cursor = clause.walk();
    let block = clause
        .named_children(&mut cursor)
        .find(|c| c.kind() == "block");
    block
}

fn collect_conjunction_idents(source: &str, cond: Node<'_>) -> Vec<String> {
    let mut out = Vec::new();
    fn visit(source: &str, node: Node<'_>, out: &mut Vec<String>, depth: usize) {
        if depth > 8 || out.len() > 4 {
            return;
        }
        match node.kind() {
            "identifier" => out.push(expr_text(source, node).to_string()),
            "parenthesized_expression" => {
                if let Some(c) = node.named_child(0) {
                    visit(source, c, out, depth + 1);
                }
            }
            "boolean_operator"
                if child_by_field(node, "operator")
                    .is_some_and(|o| expr_text(source, o) == "and") =>
            {
                if let Some(l) = child_by_field(node, "left") {
                    visit(source, l, out, depth + 1);
                }
                if let Some(r) = child_by_field(node, "right") {
                    visit(source, r, out, depth + 1);
                }
            }
            _ => {
                out.clear();
                out.push(String::new());
            }
        }
    }
    visit(source, cond, &mut out, 0);
    if out.iter().any(|s| s.is_empty()) {
        Vec::new()
    } else {
        out
    }
}

fn apply_truthy_conditional_guards(source: &str, cond: Node<'_>, env: &mut Env) {
    let mut truthy: HashSet<String> = HashSet::new();
    fn collect(source: &str, node: Node<'_>, out: &mut HashSet<String>, depth: usize) {
        if depth > 8 {
            return;
        }
        match node.kind() {
            "identifier" => {
                out.insert(expr_text(source, node).to_string());
            }
            "parenthesized_expression" => {
                if let Some(c) = node.named_child(0) {
                    collect(source, c, out, depth + 1);
                }
            }
            "boolean_operator"
                if child_by_field(node, "operator")
                    .is_some_and(|o| expr_text(source, o) == "and") =>
            {
                if let Some(l) = child_by_field(node, "left") {
                    collect(source, l, out, depth + 1);
                }
                if let Some(r) = child_by_field(node, "right") {
                    collect(source, r, out, depth + 1);
                }
            }
            "comparison_operator" => {
                let mut cursor = node.walk();
                let parts: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
                if parts.len() == 2 && comparison_operator_token(source, node) == Some("==") {
                    let is_truthy_lit = |n: Node<'_>| match n.kind() {
                        "true" => true,
                        "string" => extract_plain_string(source, n).is_some_and(|s| !s.is_empty()),
                        "integer" => expr_text(source, n).trim() != "0",
                        _ => false,
                    };
                    if parts[0].kind() == "identifier" && is_truthy_lit(parts[1]) {
                        out.insert(expr_text(source, parts[0]).to_string());
                    } else if parts[1].kind() == "identifier" && is_truthy_lit(parts[0]) {
                        out.insert(expr_text(source, parts[1]).to_string());
                    }
                }
            }
            _ => {}
        }
    }
    collect(source, cond, &mut truthy, 0);
    if truthy.is_empty() {
        return;
    }
    for v in env.values_mut() {
        if let Some(guard) = v.path_safe_when_truthy.as_deref() {
            if truthy.contains(guard) {
                v.tainted_path = false;
            }
        }
    }
}

/// Extracts variable names allowlisted by `...filter(field=x).exists()` (excluding substring or
/// range filter lookups such as `field__contains=x` or `field__startswith=x`).
fn extract_filter_exists_vars(source: &str, mut queryset: Node<'_>) -> Vec<String> {
    let mut vars = Vec::new();
    for _ in 0..4 {
        if queryset.kind() != "call" {
            break;
        }
        let Some(callee) = child_by_field(queryset, "function") else {
            break;
        };
        if callee.kind() != "attribute" {
            break;
        }
        let method = child_by_field(callee, "attribute")
            .map(|n| expr_text(source, n))
            .unwrap_or("");
        if method == "filter" {
            if let Some(args) = child_by_field(queryset, "arguments") {
                let mut cursor = args.walk();
                for child in args.named_children(&mut cursor) {
                    if child.kind() == "keyword_argument" {
                        let Some(k) = child_by_field(child, "name") else {
                            continue;
                        };
                        let Some(v) = child_by_field(child, "value") else {
                            continue;
                        };
                        let kname = expr_text(source, k);
                        if kname.ends_with("__in") {
                            // 1-element `__in=[x]` is an exact single-value allowlist check;
                            // reject 2+ element lists where a static entry can satisfy `.exists()`.
                            if matches!(v.kind(), "list" | "tuple" | "set") {
                                let mut item_cursor = v.walk();
                                let items: Vec<Node<'_>> = v
                                    .named_children(&mut item_cursor)
                                    .filter(|c| c.kind() != "comment")
                                    .collect();
                                if items.len() == 1 {
                                    if let Some((var, _)) = unwrap_guard_var(source, items[0], 0) {
                                        if !vars.contains(&var) {
                                            vars.push(var);
                                        }
                                    }
                                }
                            }
                            continue;
                        }
                        let is_weak_lookup = kname.contains("__")
                            && !kname.ends_with("__exact")
                            && !kname.ends_with("__iexact");
                        if is_weak_lookup {
                            continue;
                        }
                        if let Some((var, _)) = unwrap_guard_var(source, v, 0) {
                            if !vars.contains(&var) {
                                vars.push(var);
                            }
                        }
                    }
                }
            }
        } else if !matches!(method, "exclude" | "all" | "distinct" | "only" | "defer") {
            break;
        }
        let Some(next) = child_by_field(callee, "object") else {
            break;
        };
        queryset = next;
    }
    vars
}

fn callee_leaf_name<'a>(source: &'a str, callee: Node<'a>) -> &'a str {
    if callee.kind() == "attribute" {
        child_by_field(callee, "attribute")
            .map(|n| expr_text(source, n))
            .unwrap_or("")
    } else if callee.kind() == "identifier" {
        expr_text(source, callee)
    } else {
        ""
    }
}

/// Returns true ONLY for explicit path- or format-safety validation predicates (`is_safe_path`,
/// `is_md5`, `is_sha*`, `is_uuid`, `is_hex`, `is_slug`, `strict_*_check`) whose boolean result
/// decides a guard branch. Never trusts open prefixes such as `is_valid_*`, `is_allowed_*`,
/// `validate_*`, `valid_*`, `verify_*`, `check_file*`, or `check_path*`.
fn is_positive_path_check_call(source: &str, callee: Node<'_>) -> bool {
    let name = callee_leaf_name(source, callee);
    if name.is_empty() {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    if lower.contains("traversal")
        || lower.contains("unsafe")
        || lower.contains("invalid")
        || lower.contains("forbidden")
        || lower.contains("blocked")
        || lower.contains("denied")
        || lower.contains("pipe")
        || lower.contains("symlink")
    {
        return false;
    }
    matches!(
        lower.as_str(),
        "is_safe_path"
            | "is_md5"
            | "is_sha1"
            | "is_sha224"
            | "is_sha256"
            | "is_sha384"
            | "is_sha512"
            | "is_uuid"
            | "is_hex"
            | "is_slug"
    ) || (lower.starts_with("strict_") && lower.ends_with("_check"))
}

/// Returns true for explicit path-rejection predicates (returns True when input is unsafe,
/// e.g. `if is_path_traversal(p): return 403`).
fn is_negative_path_check_call(source: &str, callee: Node<'_>) -> bool {
    let lower = callee_leaf_name(source, callee).to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "is_path_traversal" | "has_path_traversal" | "is_traversal" | "is_unsafe_path"
    )
}

/// Returns true for named resource/database lookup calls (e.g. `seafile_api.get_repo(repo_id)`,
/// `Model.objects.get(id=x)`, `Task.query.get(x)`) whose truthy result proves the argument
/// matches an existing server-side record. Never matches HTTP request getters or filesystem calls.
fn is_resource_lookup_call(source: &str, callee: Node<'_>, obj_val: &Value) -> bool {
    if obj_val.tainted_http || obj_val.tainted_path || obj_val.kind == ValueKind::HttpRequest {
        return false;
    }
    let name = callee_leaf_name(source, callee);
    let lower = name.to_ascii_lowercase();
    if callee.kind() == "attribute" {
        let obj_text = child_by_field(callee, "object")
            .map(|o| expr_text(source, o).to_ascii_lowercase())
            .unwrap_or_default();
        if obj_text.contains("request")
            || obj_text.contains("environ")
            || obj_text.ends_with("path")
            || obj_text == "os"
        {
            return false;
        }
        if lower == "get"
            && (obj_text.ends_with(".objects")
                || obj_text.ends_with(".query")
                || obj_text == "objects"
                || obj_text == "query")
        {
            return true;
        }
    }
    matches!(
        lower.as_str(),
        "get_repo"
            | "get_object"
            | "get_object_or_404"
            | "get_user"
            | "get_project"
            | "get_library"
            | "get_workspace"
            | "get_account"
            | "get_org"
            | "get_organization"
            | "get_tenant"
            | "get_task"
            | "get_item"
            | "get_record"
            | "get_entry"
            | "get_by_id"
    )
}

fn is_exiting_call(source: &str, node: Node<'_>) -> bool {
    if node.kind() != "call" {
        return false;
    }
    let Some(callee) = child_by_field(node, "function") else {
        return false;
    };
    let text = expr_text(source, callee);
    matches!(
        text,
        "abort" | "flask.abort" | "werkzeug.exceptions.abort" | "sys.exit" | "os._exit" | "exit"
    )
}

fn is_safe_type_kwarg(source: &str, node: Node<'_>) -> bool {
    let text = expr_text(source, node).trim();
    matches!(text, "int" | "float" | "bool" | "UUID" | "uuid.UUID")
}

fn is_scheme_only_prefix(text: &str) -> bool {
    let trimmed = text.trim();
    trimmed.is_empty()
        || trimmed.ends_with("://")
        || matches!(trimmed.to_ascii_lowercase().as_str(), "http" | "https")
}

fn has_fixed_dir_prefix(text: &str) -> bool {
    (text.ends_with('/') || text.ends_with('\\')) && text.bytes().any(|b| b != b'/' && b != b'\\')
}

fn is_leading_slash_arg(source: &str, node: Node<'_>) -> bool {
    if let Some(lit) = extract_plain_string(source, node) {
        return matches!(lit.as_str(), "/" | "\\");
    }
    if expr_text(source, node).trim() == "os.sep" {
        return true;
    }
    if node.kind() == "tuple" {
        let mut cursor = node.walk();
        let has_slash = node.named_children(&mut cursor).any(|c| {
            extract_plain_string(source, c).as_deref() == Some("/")
                || expr_text(source, c).trim() == "os.sep"
        });
        return has_slash;
    }
    false
}

fn is_safe_path_prefix_arg(source: &str, node: Node<'_>) -> bool {
    if let Some(lit) = extract_plain_string(source, node) {
        // Require a real directory prefix, not just `"/"` or a bare filename prefix like `"report_"`.
        (lit.contains('/') || lit.contains('\\')) && lit.bytes().any(|b| b != b'/' && b != b'\\')
    } else {
        // Variable or expression such as `BASE_DIR`, `str(base)`, or `os.path.abspath(...)`.
        true
    }
}

fn is_safe_const_literal(source: &str, node: Node<'_>) -> bool {
    extract_plain_string(source, node).is_some()
        || matches!(node.kind(), "integer" | "float" | "true" | "false" | "none")
}

fn unwrap_ident(source: &str, mut node: Node<'_>) -> Option<String> {
    for _ in 0..4 {
        match node.kind() {
            "identifier" => return Some(expr_text(source, node).to_string()),
            "parenthesized_expression" => {
                node = node.named_child(0)?;
            }
            _ => return None,
        }
    }
    None
}

fn union_narrowings(
    mut a: Vec<(String, NarrowKind)>,
    b: Vec<(String, NarrowKind)>,
) -> Vec<(String, NarrowKind)> {
    for (var, kind) in b {
        if let Some(existing) = a.iter_mut().find(|(v, _)| *v == var) {
            existing.1 = existing.1.union(kind);
        } else {
            a.push((var, kind));
        }
    }
    a
}

fn intersect_narrowings(
    a: &[(String, NarrowKind)],
    b: &[(String, NarrowKind)],
) -> Vec<(String, NarrowKind)> {
    let mut out: Vec<(String, NarrowKind)> = Vec::new();
    for (var, k1) in a {
        if let Some((_, k2)) = b.iter().find(|(v, _)| v == var) {
            if let Some(combined) = k1.intersect(*k2) {
                if let Some(existing) = out.iter_mut().find(|(v, _)| v == var) {
                    existing.1 = existing.1.union(combined);
                } else {
                    out.push((var.clone(), combined));
                }
            }
        }
    }
    out
}

/// Unwraps `.resolve()`, `.absolute()`, `.upper()`, `.lower()`, `.strip()`, `.lstrip()`,
/// `.rstrip()`, `.casefold()`, and `os.path.realpath/abspath/normpath(...)` / `Path(...)` /
/// `str(...)` to the underlying variable name. Returns `(var_name, was_normalized)`.
fn unwrap_guard_var(source: &str, node: Node<'_>, depth: usize) -> Option<(String, bool)> {
    if depth > 6 {
        return None;
    }
    match node.kind() {
        "identifier" => Some((expr_text(source, node).to_string(), false)),
        "parenthesized_expression" => unwrap_guard_var(source, node.named_child(0)?, depth + 1),
        "call" => {
            let callee = child_by_field(node, "function")?;
            match callee.kind() {
                "attribute" => {
                    let obj = child_by_field(callee, "object")?;
                    let attr = child_by_field(callee, "attribute")?;
                    let method = expr_text(source, attr);
                    if matches!(method, "resolve" | "absolute") {
                        let (var, _) = unwrap_guard_var(source, obj, depth + 1)?;
                        return Some((var, true));
                    }
                    if matches!(
                        method,
                        "upper" | "lower" | "strip" | "lstrip" | "rstrip" | "casefold" | "as_posix"
                    ) {
                        return unwrap_guard_var(source, obj, depth + 1);
                    }
                    if matches!(method, "realpath" | "abspath" | "normpath") {
                        let args = child_by_field(node, "arguments")?;
                        let first = args.named_child(0)?;
                        let (var, _) = unwrap_guard_var(source, first, depth + 1)?;
                        return Some((var, true));
                    }
                    if matches!(method, "Path" | "PosixPath" | "WindowsPath" | "fspath") {
                        let args = child_by_field(node, "arguments")?;
                        let first = args.named_child(0)?;
                        return unwrap_guard_var(source, first, depth + 1);
                    }
                    None
                }
                "identifier" => {
                    let name = expr_text(source, callee);
                    let args = child_by_field(node, "arguments")?;
                    let first = args.named_child(0)?;
                    if matches!(name, "realpath" | "abspath" | "normpath") {
                        let (var, _) = unwrap_guard_var(source, first, depth + 1)?;
                        return Some((var, true));
                    }
                    if matches!(name, "Path" | "PosixPath" | "WindowsPath" | "str") {
                        return unwrap_guard_var(source, first, depth + 1);
                    }
                    None
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// Extracts the exact single comparison operator token (`"=="`, `"!="`, `"in"`, `"not in"`)
/// from a 2-operand `comparison_operator` AST node without substring matching on operand text.
fn comparison_operator_token(source: &str, cmp: Node<'_>) -> Option<&'static str> {
    let mut toks: Vec<&str> = Vec::new();
    for i in 0..cmp.child_count() {
        let child = cmp.child(i)?;
        if child.is_named() {
            continue;
        }
        let tok = expr_text(source, child).trim();
        if !tok.is_empty() {
            toks.push(tok);
        }
    }
    match toks.as_slice() {
        ["=="] => Some("=="),
        ["!="] => Some("!="),
        ["in"] => Some("in"),
        ["not in"] | ["not", "in"] => Some("not in"),
        ["is"] => Some("is"),
        ["is not"] | ["is", "not"] => Some("is not"),
        _ => None,
    }
}

fn apply_narrowings(target: &mut Env, narrowings: &[(String, NarrowKind)]) {
    for (var, kind) in narrowings {
        if let Some(v) = target.get_mut(var) {
            if v.kind == ValueKind::HttpRequest || v.is_payload_container {
                continue;
            }
            match kind {
                NarrowKind::All => *v = v.clone().without_taint(),
                NarrowKind::PathOnly => *v = v.clone().without_path_taint(),
                NarrowKind::PathNoDotDot => {
                    v.path_no_dotdot = true;
                    if v.path_no_leading_slash {
                        v.tainted_path = false;
                    }
                }
                NarrowKind::PathNoLeadingSlash => {
                    v.path_no_leading_slash = true;
                    if v.path_no_dotdot {
                        v.tainted_path = false;
                    }
                }
            }
        }
    }
}

fn is_safe_isinstance_type(source: &str, ty: Node<'_>) -> bool {
    match ty.kind() {
        "identifier" => matches!(expr_text(source, ty), "int" | "float" | "bool"),
        "tuple" | "parenthesized_expression" => {
            let mut cursor = ty.walk();
            let items: Vec<Node<'_>> = ty.named_children(&mut cursor).collect();
            !items.is_empty()
                && items
                    .iter()
                    .all(|&item| is_safe_isinstance_type(source, item))
        }
        _ => false,
    }
}

/// Conservatively validates that a regex allows only safe identifier/slug/digit characters
/// across the whole input: rejects alternation (`|`), negated classes (`[^...]`), wildcard `.`,
/// hex/unicode/octal/broad escapes (`\x`, `\u`, `\s`, `\S`, `\D`, `\W`), and cross-case or
/// punctuation-spanning ranges such as `[A-z]` or `[.-z]`.
fn is_safe_validation_regex(pattern: &str, is_fullmatch: bool) -> bool {
    is_safe_anchored_regex(pattern, is_fullmatch, false)
}

/// Validates an anchored allowlist regex that permits no slashes or backslashes (dots and `+`
/// inside `[...]`, plus escaped `\.` and `\+`, are allowed) to clear path taint ONLY.
fn is_safe_path_regex(pattern: &str, is_fullmatch: bool) -> bool {
    is_safe_anchored_regex(pattern, is_fullmatch, true)
}

fn is_safe_anchored_regex(pattern: &str, is_fullmatch: bool, allow_dot_plus: bool) -> bool {
    let body = if is_fullmatch {
        pattern
            .strip_prefix("\\A")
            .or_else(|| pattern.strip_prefix('^'))
            .unwrap_or(pattern)
    } else if let Some(rest) = pattern
        .strip_prefix("\\A")
        .or_else(|| pattern.strip_prefix('^'))
    {
        rest
    } else {
        return false;
    };
    let body = if is_fullmatch {
        body.strip_suffix("\\Z")
            .or_else(|| body.strip_suffix('$'))
            .unwrap_or(body)
    } else if let Some(core) = body.strip_suffix("\\Z").or_else(|| body.strip_suffix('$')) {
        core
    } else {
        return false;
    };
    if body.is_empty() {
        return false;
    }

    let chars: Vec<char> = body.chars().collect();
    let mut i = 0;
    let mut in_class = false;
    while i < chars.len() {
        let c = chars[i];
        if in_class {
            if c == ']' {
                in_class = false;
                i += 1;
                continue;
            }
            if c == '\\' {
                let Some(&esc) = chars.get(i + 1) else {
                    return false;
                };
                let ok_esc = matches!(esc, 'd' | 'w' | '-' | '_')
                    || (allow_dot_plus && matches!(esc, '.' | '+'));
                if !ok_esc {
                    return false;
                }
                i += 2;
                continue;
            }
            // Check character range `lo-hi` (only allow strictly within a..=z, A..=Z, or 0..=9).
            if chars.get(i + 1) == Some(&'-') && chars.get(i + 2).is_some_and(|&hi| hi != ']') {
                let hi = chars[i + 2];
                let valid_range = (c.is_ascii_lowercase() && hi.is_ascii_lowercase() && c <= hi)
                    || (c.is_ascii_uppercase() && hi.is_ascii_uppercase() && c <= hi)
                    || (c.is_ascii_digit() && hi.is_ascii_digit() && c <= hi);
                if !valid_range {
                    return false;
                }
                i += 3;
                continue;
            }
            if c.is_ascii_alphanumeric()
                || matches!(c, '-' | '_')
                || (allow_dot_plus && matches!(c, '.' | '+'))
            {
                i += 1;
                continue;
            }
            return false;
        } else {
            match c {
                '[' => {
                    // Reject negated classes `[^...]` and empty classes `[]`.
                    if matches!(chars.get(i + 1), None | Some('^') | Some(']')) {
                        return false;
                    }
                    in_class = true;
                    i += 1;
                }
                '\\' => {
                    let Some(&esc) = chars.get(i + 1) else {
                        return false;
                    };
                    let ok_esc = matches!(esc, 'd' | 'w' | '-' | '_')
                        || (allow_dot_plus && matches!(esc, '.' | '+'));
                    if !ok_esc {
                        return false;
                    }
                    i += 2;
                }
                c if c.is_ascii_alphanumeric()
                    || matches!(c, '-' | '_' | '+' | '*' | '?' | '{' | '}' | ',' | '(' | ')') =>
                {
                    i += 1;
                }
                _ => return false,
            }
        }
    }
    !in_class
}

/// Extracts `(var_name, was_normalized, base_node, is_eq)` from `os.path.dirname(real) == base`
/// / `!= base` or `real.parent == base` / `!= base`.
fn extract_dirname_guard<'a>(
    source: &str,
    lhs: Node<'a>,
    rhs: Node<'a>,
    op: &str,
) -> Option<(String, bool, Node<'a>, bool)> {
    let is_eq = match op {
        "==" => true,
        "!=" => false,
        _ => return None,
    };
    let extract_side = |node: Node<'a>| -> Option<(String, bool)> {
        let inner = if node.kind() == "parenthesized_expression" {
            node.named_child(0)?
        } else {
            node
        };
        match inner.kind() {
            "call" => {
                let callee = child_by_field(inner, "function")?;
                let is_dirname = match callee.kind() {
                    "identifier" => expr_text(source, callee) == "dirname",
                    "attribute" => {
                        child_by_field(callee, "attribute")
                            .is_some_and(|a| expr_text(source, a) == "dirname")
                            && child_by_field(callee, "object")
                                .is_some_and(|o| expr_text(source, o).ends_with("path"))
                    }
                    _ => false,
                };
                if !is_dirname {
                    return None;
                }
                let args = child_by_field(inner, "arguments")?;
                let first = args.named_child(0)?;
                unwrap_guard_var(source, first, 0)
            }
            "attribute" => {
                if child_by_field(inner, "attribute")
                    .is_some_and(|a| expr_text(source, a) == "parent")
                {
                    let obj = child_by_field(inner, "object")?;
                    unwrap_guard_var(source, obj, 0)
                } else {
                    None
                }
            }
            _ => None,
        }
    };
    if let Some((var, was_norm)) = extract_side(lhs) {
        return Some((var, was_norm, rhs, is_eq));
    }
    if let Some((var, was_norm)) = extract_side(rhs) {
        return Some((var, was_norm, lhs, is_eq));
    }
    None
}

fn extract_commonpath_guard(
    source: &str,
    lhs: Node<'_>,
    rhs: Node<'_>,
    op: &str,
) -> Option<(String, bool)> {
    let is_eq = match op {
        "==" => true,
        "!=" => false,
        _ => return None,
    };
    let (call, other) = if lhs.kind() == "call" {
        (lhs, rhs)
    } else if rhs.kind() == "call" {
        (rhs, lhs)
    } else {
        return None;
    };
    let callee = child_by_field(call, "function")?;
    let method = if callee.kind() == "attribute" {
        child_by_field(callee, "attribute").map(|n| expr_text(source, n))?
    } else {
        expr_text(source, callee)
    };
    if !matches!(method, "commonpath" | "commonprefix") {
        return None;
    }
    let args = child_by_field(call, "arguments")?;
    let seq = args.named_child(0)?;
    if !matches!(seq.kind(), "list" | "tuple") {
        return None;
    }
    let other_text = expr_text(source, other).trim();
    let mut cursor = seq.walk();
    for item in seq.named_children(&mut cursor) {
        if expr_text(source, item).trim() != other_text {
            if let Some((var, _)) = unwrap_guard_var(source, item, 0) {
                return Some((var, is_eq));
            }
        }
    }
    None
}

fn extract_param_info<'a>(
    source: &'a str,
    param: Node<'a>,
) -> (Option<&'a str>, Option<String>, Option<Node<'a>>) {
    match param.kind() {
        "identifier" => (Some(expr_text(source, param)), None, None),
        "default_parameter" => (
            child_by_field(param, "name").map(|n| expr_text(source, n)),
            None,
            child_by_field(param, "value"),
        ),
        "typed_parameter" => {
            let mut cursor = param.walk();
            let name = param
                .named_children(&mut cursor)
                .find(|c| c.kind() == "identifier")
                .map(|n| expr_text(source, n));
            let ty = child_by_field(param, "type").map(|t| expr_text(source, t).to_string());
            (name, ty, None)
        }
        "typed_default_parameter" => (
            child_by_field(param, "name").map(|n| expr_text(source, n)),
            child_by_field(param, "type").map(|t| expr_text(source, t).to_string()),
            child_by_field(param, "value"),
        ),
        _ => (None, None, None),
    }
}

fn is_web_request_type(ty: &str) -> bool {
    if is_non_web_request_type(ty) {
        return false;
    }
    ty.contains("HttpRequest")
        || matches!(
            ty,
            "Request"
                | "starlette.requests.Request"
                | "fastapi.Request"
                | "flask.Request"
                | "rest_framework.request.Request"
                | "web.Request"
                | "aiohttp.web.Request"
        )
        || ty.ends_with(".HttpRequest")
}

fn is_non_web_request_type(ty: &str) -> bool {
    ty.contains("FixtureRequest")
        || ty.contains("SubRequest")
        || ty.contains("PreparedRequest")
        || ty.contains("urllib.request.Request")
        || ty.contains("requests.Request")
        || ty.contains("httpx.Request")
}

fn is_safe_param_type(ty: &str) -> bool {
    let base = ty
        .trim()
        .strip_prefix("Optional[")
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(ty.trim());
    let base = base
        .split('|')
        .map(str::trim)
        .find(|part| *part != "None")
        .unwrap_or(base);
    let leaf = base.rsplit('.').next().unwrap_or(base);
    matches!(
        leaf,
        "int"
            | "float"
            | "bool"
            | "UUID"
            | "Decimal"
            | "date"
            | "datetime"
            | "time"
            | "timedelta"
            | "Session"
            | "AsyncSession"
            | "Response"
            | "BackgroundTasks"
            | "WebSocket"
            | "Settings"
            | "Config"
            | "DbSession"
            | "HTTPAuthorizationCredentials"
    )
}

#[derive(Clone, Copy)]
enum HashUseKind<'a> {
    SafeConsumer,
    CredentialUse,
    AssignedVar(&'a str),
    Other,
}

fn enclosing_function(mut node: Node<'_>) -> Option<Node<'_>> {
    while let Some(parent) = node.parent() {
        if parent.kind() == "function_definition" {
            return Some(parent);
        }
        node = parent;
    }
    None
}

fn enclosing_function_or_module(mut node: Node<'_>) -> Node<'_> {
    let mut current = node;
    while let Some(parent) = node.parent() {
        if parent.kind() == "function_definition" || parent.kind() == "module" {
            return parent;
        }
        current = parent;
        node = parent;
    }
    current
}

/// Climbs past `.hexdigest()` / `.digest()` / `.upper()` / `.lower()` / `.encode()` / `.decode()` /
/// `str(...)` / `bytes(...)` / parentheses. Returns `None` if the digest is sliced (e.g. `[:5]` or
/// `[5:]` for k-anonymity HIBP breach-list lookups).
fn unwind_digest_chain<'a>(source: &str, mut node: Node<'a>) -> Option<Node<'a>> {
    for _ in 0..8 {
        let Some(parent) = node.parent() else {
            break;
        };
        match parent.kind() {
            "parenthesized_expression" => {
                node = parent;
            }
            "attribute" if child_by_field(parent, "object") == Some(node) => {
                let attr = child_by_field(parent, "attribute")
                    .map(|a| expr_text(source, a))
                    .unwrap_or("");
                if matches!(
                    attr,
                    "hexdigest" | "digest" | "upper" | "lower" | "encode" | "decode" | "strip"
                ) {
                    if let Some(grand) = parent.parent() {
                        if grand.kind() == "call"
                            && child_by_field(grand, "function") == Some(parent)
                        {
                            node = grand;
                            continue;
                        }
                    }
                }
                break;
            }
            "subscript" if child_by_field(parent, "value") == Some(node) => {
                let mut cursor = parent.walk();
                let is_slice = parent
                    .named_children(&mut cursor)
                    .any(|c| c.kind() == "slice");
                if is_slice {
                    return None;
                }
                break;
            }
            "argument_list" => {
                if let Some(call) = parent.parent() {
                    if call.kind() == "call" {
                        if let Some(callee) = child_by_field(call, "function") {
                            let cname = expr_text(source, callee);
                            if matches!(
                                cname,
                                "str"
                                    | "bytes"
                                    | "bytearray"
                                    | "base64.b64encode"
                                    | "b64encode"
                                    | "urlsafe_b64encode"
                            ) {
                                node = call;
                                continue;
                            }
                        }
                    }
                }
                break;
            }
            _ => break,
        }
    }
    Some(node)
}

fn is_assignment_target(ident: Node<'_>) -> bool {
    let Some(parent) = ident.parent() else {
        return false;
    };
    matches!(parent.kind(), "assignment" | "augmented_assignment")
        && child_by_field(parent, "left") == Some(ident)
}

fn is_update_call_receiver(source: &str, ident: Node<'_>) -> bool {
    let Some(attr) = ident.parent() else {
        return false;
    };
    if attr.kind() != "attribute" || child_by_field(attr, "object") != Some(ident) {
        return false;
    }
    child_by_field(attr, "attribute").is_some_and(|a| expr_text(source, a) == "update")
}

fn classify_hash_expr_use<'a>(source: &'a str, expr: Node<'a>) -> HashUseKind<'a> {
    let Some(parent) = expr.parent() else {
        return HashUseKind::Other;
    };
    match parent.kind() {
        "return_statement" => HashUseKind::CredentialUse,
        "assignment" if child_by_field(parent, "right") == Some(expr) => {
            let Some(left) = child_by_field(parent, "left") else {
                return HashUseKind::Other;
            };
            match left.kind() {
                "identifier" => HashUseKind::AssignedVar(expr_text(source, left)),
                "attribute" => {
                    if child_by_field(left, "attribute")
                        .is_some_and(|a| is_storage_password_field(expr_text(source, a)))
                    {
                        HashUseKind::CredentialUse
                    } else {
                        HashUseKind::Other
                    }
                }
                "subscript" => {
                    if child_by_field(left, "subscript")
                        .and_then(|s| extract_plain_string(source, s))
                        .is_some_and(|k| is_storage_password_field(&k))
                    {
                        HashUseKind::CredentialUse
                    } else {
                        HashUseKind::Other
                    }
                }
                _ => HashUseKind::Other,
            }
        }
        "comparison_operator" => {
            let text = expr_text(source, parent);
            if text.contains("==") || text.contains("!=") {
                let mut cursor = parent.walk();
                let has_non_literal_other = parent.named_children(&mut cursor).any(|c| {
                    c != expr
                        && !matches!(c.kind(), "none" | "true" | "false" | "integer" | "float")
                        && !extract_plain_string(source, c).is_some_and(|s| s.is_empty())
                });
                if has_non_literal_other {
                    return HashUseKind::CredentialUse;
                }
            }
            HashUseKind::Other
        }
        "pair" if child_by_field(parent, "value") == Some(expr) => {
            if child_by_field(parent, "key")
                .and_then(|k| extract_plain_string(source, k))
                .is_some_and(|k| is_storage_password_field(&k))
            {
                HashUseKind::CredentialUse
            } else {
                HashUseKind::Other
            }
        }
        "keyword_argument" if child_by_field(parent, "value") == Some(expr) => {
            if let Some(call) = parent.parent().and_then(|p| p.parent()) {
                if call.kind() == "call" && is_safe_hash_consumer_call(source, call) {
                    return HashUseKind::SafeConsumer;
                }
            }
            if child_by_field(parent, "name")
                .is_some_and(|n| is_storage_password_field(expr_text(source, n)))
            {
                HashUseKind::CredentialUse
            } else {
                HashUseKind::Other
            }
        }
        "argument_list" => {
            let Some(call) = parent.parent() else {
                return HashUseKind::Other;
            };
            if call.kind() != "call" {
                return HashUseKind::Other;
            }
            if is_safe_hash_consumer_call(source, call) {
                return HashUseKind::SafeConsumer;
            }
            if is_credential_consumer_call(source, call) {
                return HashUseKind::CredentialUse;
            }
            HashUseKind::Other
        }
        "tuple" | "list" => {
            if let Some(arg_list) = parent.parent() {
                if arg_list.kind() == "argument_list" {
                    if let Some(call) = arg_list.parent() {
                        if call.kind() == "call" {
                            if is_safe_hash_consumer_call(source, call) {
                                return HashUseKind::SafeConsumer;
                            }
                            if is_credential_consumer_call(source, call) {
                                return HashUseKind::CredentialUse;
                            }
                        }
                    }
                }
            }
            HashUseKind::Other
        }
        "interpolation" | "binary_operator" => {
            let mut ancestor = parent;
            for _ in 0..4 {
                if ancestor.kind() == "string"
                    || ancestor.kind() == "interpolation"
                    || ancestor.kind() == "binary_operator"
                {
                    let Some(next) = ancestor.parent() else {
                        break;
                    };
                    ancestor = next;
                } else {
                    break;
                }
            }
            match ancestor.kind() {
                "return_statement" => HashUseKind::CredentialUse,
                "assignment" => {
                    if let Some(left) = child_by_field(ancestor, "left") {
                        let stored_field = match left.kind() {
                            "attribute" => child_by_field(left, "attribute")
                                .is_some_and(|a| is_storage_password_field(expr_text(source, a))),
                            "subscript" => child_by_field(left, "subscript")
                                .and_then(|s| extract_plain_string(source, s))
                                .is_some_and(|k| is_storage_password_field(&k)),
                            _ => false,
                        };
                        if stored_field {
                            return HashUseKind::CredentialUse;
                        }
                    }
                    HashUseKind::Other
                }
                _ => HashUseKind::Other,
            }
        }
        _ => HashUseKind::Other,
    }
}

fn is_safe_hash_consumer_call(source: &str, call: Node<'_>) -> bool {
    let Some(callee) = child_by_field(call, "function") else {
        return false;
    };
    let full = expr_text(source, callee).to_ascii_lowercase();
    let method = if callee.kind() == "attribute" {
        child_by_field(callee, "attribute")
            .map(|n| expr_text(source, n).to_ascii_lowercase())
            .unwrap_or_default()
    } else {
        full.clone()
    };
    if full.contains("bcrypt")
        || full.contains("argon2")
        || full.contains("scrypt")
        || full.contains("pbkdf2")
        || full.contains("passlib")
        || full.contains("passwordhasher")
        || matches!(
            method.as_str(),
            "hashpw" | "checkpw" | "pbkdf2_hmac" | "make_password" | "scrypt" | "derive" | "hkdf"
        )
    {
        return true;
    }
    if full.starts_with("aes.")
        || full.starts_with("des.")
        || full.starts_with("des3.")
        || full.starts_with("blowfish.")
        || full.starts_with("arc4.")
        || full.starts_with("chacha20.")
        || full.starts_with("salsa20.")
        || full.starts_with("fernet")
        || full.starts_with("cipher")
        || full.contains(".aes")
        || full.contains("algorithms.aes")
        || full.contains("fernet(")
        || full.starts_with("hmac.new")
        || full.starts_with("hmac.digest")
        || method == "hmac"
    {
        return true;
    }
    false
}

fn is_credential_consumer_call(source: &str, call: Node<'_>) -> bool {
    let Some(callee) = child_by_field(call, "function") else {
        return false;
    };
    let method = if callee.kind() == "attribute" {
        child_by_field(callee, "attribute")
            .map(|n| expr_text(source, n))
            .unwrap_or("")
    } else {
        expr_text(source, callee)
    };
    matches!(
        method,
        "compare_digest"
            | "constant_time_compare"
            | "execute"
            | "executemany"
            | "create"
            | "update"
            | "save"
            | "insert"
            | "insert_one"
            | "find_one"
            | "filter"
            | "authenticate"
    )
}

fn is_safe_hash_function_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("pwned")
        || lower.contains("hibp")
        || lower.contains("breach")
        || lower.contains("compromised")
        || lower.contains("cache_key")
        || lower.contains("etag")
        || lower.contains("derive_key")
        || lower.contains("evp_bytes")
        || lower.contains("digest_auth")
        || lower.contains("build_digest")
        || lower.contains("gravatar")
        || lower.contains("checksum")
        || lower.contains("fingerprint")
}

fn is_safe_hash_var_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("key")
        || lower.contains("cache")
        || lower.contains("etag")
        || lower.contains("checksum")
        || lower == "ha1"
        || lower.ends_with("_ha1")
        || lower.starts_with("ha1_")
        || lower.contains("prefix")
        || lower.contains("suffix")
        || lower.contains("hibp")
        || lower.contains("pwned")
        || lower.contains("breach")
        || lower.contains("gravatar")
        || lower.contains("fingerprint")
        || lower.contains("nonce")
        || lower == "iv"
        || lower.ends_with("_iv")
}

fn is_storage_password_field(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "password"
            | "passwd"
            | "pwd"
            | "password_hash"
            | "passwordhash"
            | "hashed_password"
            | "hashedpassword"
            | "pass_hash"
            | "passhash"
            | "pw_hash"
    )
}

fn is_weak_py_hash_alg(alg: &str) -> bool {
    let lower = alg.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "md4" | "md5" | "sha1" | "sha-1")
}

fn is_password_expr(source: &str, node: Node<'_>) -> bool {
    match node.kind() {
        "identifier" => is_password_name(expr_text(source, node)),
        "attribute" => child_by_field(node, "attribute")
            .is_some_and(|a| is_password_name(expr_text(source, a))),
        "call" => {
            // Handle `password.encode("utf-8")` / `str(password).encode()`
            if let Some(callee) = child_by_field(node, "function") {
                if callee.kind() == "attribute"
                    && child_by_field(callee, "attribute").is_some_and(|a| {
                        matches!(expr_text(source, a), "encode" | "strip" | "lower" | "upper")
                    })
                {
                    if let Some(obj) = child_by_field(callee, "object") {
                        return is_password_expr(source, obj);
                    }
                }
                if callee.kind() == "identifier"
                    && matches!(expr_text(source, callee), "bytes" | "str")
                {
                    if let Some(args) = child_by_field(node, "arguments") {
                        if let Some(first) = args.named_child(0) {
                            return is_password_expr(source, first);
                        }
                    }
                }
            }
            false
        }
        _ => false,
    }
}

fn is_password_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.contains("token")
        || lower.contains("hash")
        || lower.contains("digest")
        || lower.contains("salt")
        || lower.contains("key")
        || lower.contains("reset")
        || lower.contains("flag")
        || lower.contains("hint")
        || lower.contains("url")
        || lower.contains("header")
        || lower.contains("encrypted")
        || lower.contains("cipher")
        || lower.contains("encoded")
        || lower.contains("derived")
        || lower.contains("stored")
        || lower.contains("masked")
        || lower.contains("redacted")
        || lower.contains("cache")
        || lower.contains("etag")
        || lower.contains("checksum")
        || lower.contains("fingerprint")
    {
        return false;
    }
    lower == "password"
        || lower == "passwd"
        || lower == "pwd"
        || lower.ends_with("password")
        || lower.ends_with("passwd")
}

fn has_fixed_url_origin_prefix(text: &str) -> bool {
    let rest = if let Some(r) = text.strip_prefix("https://") {
        r
    } else if let Some(r) = text.strip_prefix("http://") {
        r
    } else {
        return false;
    };
    let Some((host, _)) = rest.split_once('/') else {
        return false;
    };
    !host.is_empty() && !host.contains('{') && !host.contains('%') && !host.contains(' ')
}

fn has_sql_statement_syntax(text: &str) -> bool {
    let upper = text.to_ascii_uppercase();
    let words: Vec<&str> = upper
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|w| !w.is_empty())
        .collect();
    if words.len() < 2 {
        return false;
    }
    let has_word = |target: &str| words.contains(&target);
    let has_pair = |a: &str, b: &str| words.windows(2).any(|w| w[0] == a && w[1] == b);

    (has_word("SELECT") && has_word("FROM"))
        || has_pair("INSERT", "INTO")
        || (has_word("UPDATE") && has_word("SET"))
        || has_pair("DELETE", "FROM")
        || has_pair("DROP", "TABLE")
        || has_pair("ALTER", "TABLE")
        || has_pair("CREATE", "TABLE")
        || has_pair("TRUNCATE", "TABLE")
        || has_pair("REPLACE", "INTO")
}

fn extract_plain_string(source: &str, node: Node<'_>) -> Option<String> {
    if node.kind() != "string" {
        return None;
    }
    let raw = expr_text(source, node);
    let prefix = raw.split(['\'', '"']).next().unwrap_or("");
    if prefix.contains('f') || prefix.contains('F') {
        return None;
    }
    let mut out = String::new();
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "string_content" {
            out.push_str(expr_text(source, child));
        } else if child.kind() == "interpolation" {
            return None;
        }
    }
    Some(out)
}

fn merge_envs_inner(a: &Env, b: &Env) -> Env {
    let mut out = HashMap::with_capacity(a.len().max(b.len()));
    for (k, va) in a {
        match b.get(k) {
            Some(vb) => {
                out.insert(k.clone(), va.merge(vb));
            }
            None => {
                out.insert(k.clone(), va.clone());
            }
        }
    }
    for (k, vb) in b {
        if !out.contains_key(k) {
            out.insert(k.clone(), vb.clone());
        }
    }
    out
}

fn child_by_field<'a>(node: Node<'a>, field: &str) -> Option<Node<'a>> {
    node.child_by_field_name(field)
}

fn expr_text<'a>(source: &'a str, node: Node<'_>) -> &'a str {
    source.get(node.byte_range()).unwrap_or("")
}

fn dedupe_hits(hits: &mut Vec<Hit>) {
    hits.sort_by_key(|h| (h.line, h.rule as u8, h.start, h.end));
    hits.dedup_by(|a, b| a.line == b.line && a.rule == b.rule);
}

#[cfg(test)]
mod tests {
    use super::*;
    use tree_sitter::Parser;

    fn parse_py(source: &str) -> tree_sitter::Tree {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .unwrap();
        parser.parse(source, None).unwrap()
    }

    #[test]
    fn analyze_fails_closed_when_step_budget_is_exhausted() {
        let src = "x = 1\ny = x + 2\nz = y + 3\nw = z + 4\n";
        let tree = parse_py(src);
        let err = analyze_with_budget(src, tree.root_node(), 5, MAX_DEPTH)
            .err()
            .expect("expected step budget error");
        assert!(
            err.to_string().contains("step or depth limit"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn analyze_fails_closed_when_depth_budget_is_exhausted() {
        let src = "def f():\n    if True:\n        if True:\n            if True:\n                x = 1\n";
        let tree = parse_py(src);
        let err = analyze_with_budget(src, tree.root_node(), MAX_STEPS, 4)
            .err()
            .expect("expected depth budget error");
        assert!(
            err.to_string().contains("step or depth limit"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn analyze_rejects_python2_syntax_constructs() {
        let cases = [
            "print 'hello'\n",
            "print >>sys.stderr, 'hello'\n",
            "try:\n    pass\nexcept ValueError, e:\n    pass\n",
            "if a <> b:\n    pass\n",
            "x = 0777\n",
            "x = 10L\n",
            "raise ValueError, 'bad'\n",
            "s = ur'raw unicode'\n",
            "s = `x`\n",
        ];
        for src in cases {
            let tree = parse_py(src);
            if tree.root_node().has_error() {
                continue;
            }
            let err = analyze(src, tree.root_node())
                .err()
                .unwrap_or_else(|| panic!("expected Python 2 error for: {src:?}"));
            assert!(
                err.to_string().contains("Python 2"),
                "unexpected error for {src:?}: {err}"
            );
        }
    }

    #[test]
    fn branch_state_copies_charge_step_budget() {
        let mut src = String::new();
        for i in 0..200 {
            src.push_str(&format!("v{i} = {i}\n"));
        }
        for i in 0..20 {
            src.push_str(&format!("if v{i}:\n    x = 1\n"));
        }
        let tree = parse_py(&src);
        // Each `if` clones & merges ~200 vars (>600 steps per branch), far exceeding a 4,000-step cap.
        let err = analyze_with_budget(&src, tree.root_node(), 4_000, MAX_DEPTH)
            .err()
            .expect("expected branch-copy step budget error");
        assert!(
            err.to_string().contains("step or depth limit"),
            "unexpected error: {err}"
        );
    }
}
