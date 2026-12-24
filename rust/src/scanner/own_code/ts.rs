//! TypeScript and JavaScript own-code security analyzer.
//!
//! Covers local intraprocedural taint tracking and table-driven API checks across `.ts`, `.tsx`,
//! `.mts`, `.cts`, `.js`, `.jsx`, `.mjs`, and `.cjs` source files.

use std::{
    collections::{HashMap, HashSet},
    path::Path,
};

use tree_sitter::Node;

use crate::{Error, Result};

mod auth_nosql;
mod rules;
mod syntax;
mod xml_jwt;

pub(super) use syntax::parse;

pub(super) use auth_nosql::HelperCache;
pub(super) use rules::TsRule;

/// All TypeScript/JavaScript rules registered for SARIF output.
pub(super) const RULES: [TsRule; 12] = TsRule::ALL;

const MAX_DEPTH: usize = 256;
const MAX_STEPS: usize = 65_536;
const MAX_CONST_LEN: usize = 256;
const MAX_OBJ_PROPS: usize = 32;

/// A finding emitted by the TypeScript/JavaScript analyzer.
#[derive(Debug)]
pub(super) struct Hit {
    pub rule: TsRule,
    pub line: usize,
    pub start: usize,
    pub end: usize,
}

/// Returns true if `path` is a TypeScript or JavaScript source file (excluding `.d.*` declarations).
pub(super) fn is_ts_or_js(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".d.ts") || lower.ends_with(".d.mts") || lower.ends_with(".d.cts") {
        return false;
    }
    matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("ts" | "tsx" | "mts" | "cts" | "js" | "jsx" | "mjs" | "cjs")
    )
}

/// Returns true if `path` should be parsed with the TSX grammar (JSX + JS/TSX).
/// Plain `.ts`/`.mts`/`.cts` files use the TypeScript grammar so `<Type>expr` casts parse cleanly.
pub(super) fn uses_tsx(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("tsx" | "jsx" | "js" | "mjs" | "cjs")
    )
}

/// Analyzes a parsed TypeScript or JavaScript syntax tree and returns deduplicated findings.
/// Returns an error when the analysis exceeds its step or depth budget so truncated files fail closed.
pub(super) fn analyze(
    source: &str,
    root: Node<'_>,
    scan_root: Option<&Path>,
    current_file: Option<&Path>,
    helpers: &mut HelperCache,
) -> Result<Vec<Hit>> {
    analyze_with_budget(
        source,
        root,
        scan_root,
        current_file,
        helpers,
        MAX_STEPS,
        MAX_DEPTH,
    )
}

fn analyze_with_budget(
    source: &str,
    root: Node<'_>,
    scan_root: Option<&Path>,
    current_file: Option<&Path>,
    helpers: &mut HelperCache,
    max_steps: usize,
    max_depth: usize,
) -> Result<Vec<Hit>> {
    let module = collect_module_info(source, root);
    let mut analyzer = Analyzer {
        source,
        module,
        hits: Vec::new(),
        class_fields: HashMap::new(),
        steps: 0,
        scan_root,
        current_file,
        helpers,
        max_steps,
        max_depth,
        budget_exhausted: false,
    };
    let mut env = analyzer.module.values.clone();
    analyzer.walk_block_statements(root, &mut env, 0);
    if analyzer.budget_exhausted {
        return Err(Error::new(
            "TypeScript/JavaScript analysis exceeded its step or depth limit",
        ));
    }
    rules::dedupe_hits(&mut analyzer.hits);
    Ok(analyzer.hits)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum ValueKind {
    #[default]
    Unknown,
    This,
    HttpRequest,
    HttpRequestBody,
    RequestHeaders,
    KoaContext,
    DomSanitizer,
    ActivatedRoute,
    ActivatedRouteSnapshot,
    ActivatedRouteObservable,
    BrowserLocation,
    BrowserDocument,
    BrowserWindow,
    UrlSearchParams,
    UrlAllowlist,
    UrlAllowlistItem,
    ConstantAllowlist,
    SqlClient,
    ServeIndexFn,
    ServeIndexNs,
    RateLimitFn,
    RateLimitNs,
    CryptoNs,
    CreateHashFn,
    FastHashObject,
    ChildProcessNs,
    ChildProcessExecFn,
    ChildProcessSpawnFn,
    JwtNs,
    JwtVerifyFn,
    VmNs,
    VmRunFn,
    VmScriptCtor,
    SafeRegex,
    SafePrimitive,
}

#[derive(Clone, Debug, Default)]
pub(super) struct Value {
    pub kind: ValueKind,
    config: xml_jwt::Config,
    pub tainted_http: bool,
    /// True when the value comes from an unvalidated JSON/query input (`req.body`/`req.query`)
    /// that may still be an object containing NoSQL query operators (`$ne`, `$gt`, etc.).
    pub tainted_raw_obj: bool,
    pub tainted_browser: bool,
    pub has_sql_clause: bool,
    pub constant: Option<String>,
    /// Per-element taint bitmask for array literals (up to 64 elements).
    pub elements_http: Option<u64>,
    pub elements_browser: Option<u64>,
    /// Per-property values for small object literals (up to 32 keys).
    pub props: Option<Vec<(String, Value)>>,
}

impl Value {
    pub(super) fn kind(kind: ValueKind) -> Self {
        Self {
            kind,
            ..Self::default()
        }
    }

    fn safe() -> Self {
        Self::kind(ValueKind::SafePrimitive)
    }

    fn http_tainted() -> Self {
        Self {
            tainted_http: true,
            ..Self::default()
        }
    }

    fn http_raw_input() -> Self {
        Self {
            kind: ValueKind::HttpRequestBody,
            tainted_http: true,
            tainted_raw_obj: true,
            ..Self::default()
        }
    }

    fn browser_tainted() -> Self {
        Self {
            tainted_browser: true,
            ..Self::default()
        }
    }

    fn constant_str(text: String) -> Self {
        let has_sql_clause = rules::has_sql_statement_syntax(&text);
        let constant = (text.len() <= MAX_CONST_LEN).then_some(text);
        Self {
            has_sql_clause,
            constant,
            ..Self::default()
        }
    }

    fn merge(&self, other: &Self) -> Self {
        let kind = if self.kind == other.kind {
            self.kind
        } else {
            ValueKind::Unknown
        };
        let constant = if self.constant == other.constant {
            self.constant.clone()
        } else {
            None
        };
        let elements_http = match (self.elements_http, other.elements_http) {
            (Some(a), Some(b)) => Some(a | b),
            _ => None,
        };
        let elements_browser = match (self.elements_browser, other.elements_browser) {
            (Some(a), Some(b)) => Some(a | b),
            _ => None,
        };
        Self {
            kind,
            config: if self.config == other.config {
                self.config
            } else {
                xml_jwt::Config::Unknown
            },
            tainted_http: self.tainted_http || other.tainted_http,
            tainted_raw_obj: self.tainted_raw_obj || other.tainted_raw_obj,
            tainted_browser: self.tainted_browser || other.tainted_browser,
            has_sql_clause: self.has_sql_clause || other.has_sql_clause,
            constant,
            elements_http,
            elements_browser,
            props: None,
        }
    }

    fn without_taint(mut self) -> Self {
        if self.kind == ValueKind::HttpRequestBody {
            self.kind = ValueKind::Unknown;
        }
        self.tainted_http = false;
        self.tainted_raw_obj = false;
        self.tainted_browser = false;
        self.elements_http = None;
        self.elements_browser = None;
        self.props = None;
        self
    }

    fn without_raw_obj(mut self) -> Self {
        if self.kind == ValueKind::HttpRequestBody {
            self.kind = ValueKind::Unknown;
        }
        self.tainted_raw_obj = false;
        self
    }

    fn element_value(&self, index: Option<Node<'_>>, source: &str) -> Self {
        if self.kind == ValueKind::UrlAllowlist {
            return Self::kind(ValueKind::UrlAllowlistItem);
        }
        let lit_idx = index.and_then(|n| parse_nonneg_int_literal(source, n));
        match lit_idx {
            Some(at) if at < 64 => {
                let th = match self.elements_http {
                    Some(mask) => (mask >> at) & 1 == 1,
                    None => self.tainted_http,
                };
                let tb = match self.elements_browser {
                    Some(mask) => (mask >> at) & 1 == 1,
                    None => self.tainted_browser,
                };
                Self {
                    tainted_http: th,
                    tainted_browser: tb,
                    ..Self::default()
                }
            }
            _ => Self {
                tainted_http: self.tainted_http,
                tainted_browser: self.tainted_browser,
                ..Self::default()
            },
        }
    }
}

pub(super) type Env = HashMap<String, Value>;
type GuardNarrowings = (Vec<(String, Value)>, Vec<(String, Value)>);

struct ModuleInfo<'a> {
    pub values: Env,
    pub functions: HashMap<String, Node<'a>>,
    pub dom_sanitizer_types: HashSet<String>,
    pub activated_route_types: HashSet<String>,
    pub imports_angular_dom_sanitizer: bool,
    pub imports_nosql: bool,
    pub webauthn_verify_fns: HashSet<String>,
    pub webauthn_namespaces: HashSet<String>,
    pub relative_imports: HashMap<String, auth_nosql::RelativeImport>,
    pub local_weak_hash_fns: HashMap<String, usize>,
}

struct Analyzer<'a> {
    pub source: &'a str,
    pub module: ModuleInfo<'a>,
    pub hits: Vec<Hit>,
    pub class_fields: HashMap<String, Value>,
    pub steps: usize,
    scan_root: Option<&'a Path>,
    current_file: Option<&'a Path>,
    helpers: &'a mut HelperCache,
    pub max_steps: usize,
    pub max_depth: usize,
    pub budget_exhausted: bool,
}

impl<'a> Analyzer<'a> {
    pub(super) fn check_local_weak_hash_helper(
        &mut self,
        specifier: &str,
        export: &str,
    ) -> Option<usize> {
        self.helpers
            .weak_hash_export_param(self.scan_root, self.current_file, specifier, export)
    }

    pub(super) fn record(&mut self, rule: TsRule, node: Node<'a>) {
        self.hits.push(Hit {
            rule,
            line: node_line(node),
            start: node.start_byte(),
            end: node.end_byte(),
        });
    }

    pub(super) fn spend_step(&mut self) -> bool {
        if self.budget_exhausted {
            return false;
        }
        self.steps += 1;
        if self.steps > self.max_steps {
            self.budget_exhausted = true;
            return false;
        }
        true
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

    fn walk_block_statements(&mut self, container: Node<'a>, env: &mut Env, depth: usize) -> bool {
        if !self.enter(depth) {
            return false;
        }
        let mut cursor = container.walk();
        for stmt in container.named_children(&mut cursor) {
            if self.budget_exhausted {
                return false;
            }
            if self.walk_statement(stmt, env, depth + 1) {
                return true;
            }
        }
        false
    }

    /// Walks a statement; returns `true` when control definitely exits the enclosing block
    /// (`return` or `throw`).
    fn walk_statement(&mut self, stmt: Node<'a>, env: &mut Env, depth: usize) -> bool {
        if !self.enter(depth) {
            return false;
        }
        match stmt.kind() {
            "statement_block" => self.walk_block_statements(stmt, env, depth + 1),
            "export_statement" => {
                let mut cursor = stmt.walk();
                for child in stmt.named_children(&mut cursor) {
                    self.walk_statement(child, env, depth + 1);
                }
                false
            }
            "lexical_declaration" | "variable_declaration" => {
                let mut cursor = stmt.walk();
                for child in stmt.named_children(&mut cursor) {
                    if child.kind() == "variable_declarator" {
                        if let Some(name) = child_by_field(child, "name") {
                            let mut val = child_by_field(child, "value")
                                .map(|v| self.eval_expr(v, env, depth + 1))
                                .unwrap_or_default();
                            if val.kind == ValueKind::Unknown {
                                if let Some(ty) = child_by_field(child, "type") {
                                    if let Some(k) = self.type_annotation_kind(ty) {
                                        val.kind = k;
                                    }
                                }
                            }
                            if name.kind() == "identifier"
                                && stmt.child(0).is_some_and(|k| k.kind() == "const")
                            {
                                if let Some(init) = child_by_field(child, "value") {
                                    val.config = xml_jwt::config(self.source, init, env);
                                }
                            }
                            self.bind_pattern(name, val, env);
                        }
                    }
                }
                false
            }
            "expression_statement" => {
                let mut cursor = stmt.walk();
                for child in stmt.named_children(&mut cursor) {
                    self.eval_expr(child, env, depth + 1);
                }
                false
            }
            "return_statement" => {
                let mut cursor = stmt.walk();
                for child in stmt.named_children(&mut cursor) {
                    self.eval_expr(child, env, depth + 1);
                }
                true
            }
            "throw_statement" => {
                let mut cursor = stmt.walk();
                for child in stmt.named_children(&mut cursor) {
                    self.eval_expr(child, env, depth + 1);
                }
                true
            }
            "if_statement" => {
                let cond = child_by_field(stmt, "condition");
                if let Some(c) = cond {
                    self.eval_expr(c, env, depth + 1);
                }
                let (then_narrowings, else_narrowings) = cond
                    .map(|c| self.extract_guard_narrowings(c, env))
                    .unwrap_or_default();

                let mut then_env = env.clone();
                let mut else_env = env.clone();
                for (key, narrowed) in &then_narrowings {
                    if key.contains('.') || then_env.contains_key(key) {
                        then_env.insert(key.clone(), narrowed.clone());
                    }
                }
                for (key, narrowed) in &else_narrowings {
                    if key.contains('.') || else_env.contains_key(key) {
                        else_env.insert(key.clone(), narrowed.clone());
                    }
                }
                let then_exits = child_by_field(stmt, "consequence")
                    .is_some_and(|b| self.walk_statement(b, &mut then_env, depth + 1));

                let else_exits = child_by_field(stmt, "alternative").is_some_and(|alt| {
                    let mut cursor = alt.walk();
                    let exited = alt
                        .named_children(&mut cursor)
                        .any(|s| self.walk_statement(s, &mut else_env, depth + 1));
                    exited
                });

                match (then_exits, else_exits) {
                    (true, true) => return true,
                    (true, false) => *env = else_env,
                    (false, true) => *env = then_env,
                    (false, false) => *env = merge_envs(&then_env, &else_env),
                }
                false
            }
            "for_statement" => {
                if let Some(init) = child_by_field(stmt, "initializer") {
                    self.walk_statement(init, env, depth + 1);
                }
                let assigned = collect_assigned_idents(self.source, stmt);
                invalidate_constants(env, &assigned);
                if let Some(cond) = child_by_field(stmt, "condition") {
                    self.eval_expr(cond, env, depth + 1);
                }
                let before = env.clone();
                let mut body_env = env.clone();
                if let Some(body) = child_by_field(stmt, "body") {
                    self.walk_statement(body, &mut body_env, depth + 1);
                }
                if let Some(inc) = child_by_field(stmt, "increment") {
                    self.eval_expr(inc, &mut body_env, depth + 1);
                }
                *env = merge_envs(&before, &body_env);
                false
            }
            "for_in_statement" => {
                let iter_val = child_by_field(stmt, "right")
                    .map(|r| self.eval_expr(r, env, depth + 1))
                    .unwrap_or_default();
                let assigned = collect_assigned_idents(self.source, stmt);
                invalidate_constants(env, &assigned);
                let before = env.clone();
                let mut body_env = env.clone();
                let elem_val = if iter_val.kind == ValueKind::UrlAllowlist {
                    Value::kind(ValueKind::UrlAllowlistItem)
                } else {
                    Value {
                        tainted_http: iter_val.tainted_http,
                        tainted_browser: iter_val.tainted_browser,
                        ..Value::default()
                    }
                };
                if let Some(left) = child_by_field(stmt, "left") {
                    self.bind_for_in_left(left, elem_val, &mut body_env);
                }
                if let Some(body) = child_by_field(stmt, "body") {
                    self.walk_statement(body, &mut body_env, depth + 1);
                }
                *env = merge_envs(&before, &body_env);
                false
            }
            "while_statement" | "do_statement" => {
                let assigned = collect_assigned_idents(self.source, stmt);
                invalidate_constants(env, &assigned);
                if let Some(cond) = child_by_field(stmt, "condition") {
                    self.eval_expr(cond, env, depth + 1);
                }
                let before = env.clone();
                let mut body_env = env.clone();
                if let Some(body) = child_by_field(stmt, "body") {
                    self.walk_statement(body, &mut body_env, depth + 1);
                }
                *env = merge_envs(&before, &body_env);
                false
            }
            "switch_statement" => {
                if let Some(val) = child_by_field(stmt, "value") {
                    self.eval_expr(val, env, depth + 1);
                }
                let before = env.clone();
                let mut merged = env.clone();
                if let Some(body) = child_by_field(stmt, "body") {
                    let mut cursor = body.walk();
                    for clause in body.named_children(&mut cursor) {
                        if matches!(clause.kind(), "switch_case" | "switch_default") {
                            let mut case_env = before.clone();
                            let mut c2 = clause.walk();
                            for item in clause.named_children(&mut c2) {
                                if Some(item) != child_by_field(clause, "value") {
                                    self.walk_statement(item, &mut case_env, depth + 1);
                                }
                            }
                            merged = merge_envs(&merged, &case_env);
                        }
                    }
                }
                *env = merged;
                false
            }
            "try_statement" => {
                let before = env.clone();
                let mut try_env = env.clone();
                if let Some(body) = child_by_field(stmt, "body") {
                    self.walk_statement(body, &mut try_env, depth + 1);
                }
                let mut catch_env = merge_envs(&before, &try_env);
                if let Some(handler) = child_by_field(stmt, "handler") {
                    if let Some(body) = child_by_field(handler, "body") {
                        self.walk_statement(body, &mut catch_env, depth + 1);
                    }
                }
                *env = merge_envs(&try_env, &catch_env);
                if let Some(fin) = child_by_field(stmt, "finalizer") {
                    self.walk_statement(fin, env, depth + 1);
                }
                false
            }
            "function_declaration" | "generator_function_declaration" => {
                self.analyze_function(stmt, env, None, depth + 1);
                false
            }
            "class_declaration" | "abstract_class_declaration" => {
                self.analyze_class(stmt, env, depth + 1);
                false
            }
            "labeled_statement" => {
                if let Some(body) = child_by_field(stmt, "body") {
                    self.walk_statement(body, env, depth + 1)
                } else {
                    false
                }
            }
            _ => {
                // Skip type-only / import declarations.
                false
            }
        }
    }

    fn analyze_class(&mut self, class_node: Node<'a>, outer_env: &Env, depth: usize) {
        if !self.enter(depth) {
            return;
        }
        let Some(body) = child_by_field(class_node, "body") else {
            return;
        };
        let saved_fields = std::mem::take(&mut self.class_fields);
        let mut cursor = body.walk();
        let members: Vec<Node<'a>> = body.named_children(&mut cursor).collect();

        // Pass 1: collect class fields and constructor parameter properties (Angular DI).
        let mut field_env = outer_env.clone();
        for member in &members {
            match member.kind() {
                "public_field_definition" | "field_definition" => {
                    if let Some(name_node) = child_by_field(*member, "name") {
                        let name = expr_text(self.source, name_node).to_string();
                        let mut val = child_by_field(*member, "value")
                            .map(|v| self.eval_expr(v, &mut field_env, depth + 1))
                            .unwrap_or_default();
                        if val.kind == ValueKind::Unknown {
                            if let Some(ty) = child_by_field(*member, "type") {
                                if let Some(k) = self.type_annotation_kind(ty) {
                                    val.kind = k;
                                }
                            }
                        }
                        self.class_fields.insert(name, val);
                    }
                }
                "method_definition"
                    if child_by_field(*member, "name")
                        .is_some_and(|n| expr_text(self.source, n) == "constructor") =>
                {
                    if let Some(params) = child_by_field(*member, "parameters") {
                        let mut pc = params.walk();
                        for p in params.named_children(&mut pc) {
                            if matches!(p.kind(), "required_parameter" | "optional_parameter") {
                                let is_prop = has_accessibility_or_readonly(self.source, p);
                                if is_prop {
                                    if let Some(ty) = child_by_field(p, "type") {
                                        if let Some(k) = self.type_annotation_kind(ty) {
                                            if let Some(pname) = param_ident_name(self.source, p) {
                                                self.class_fields
                                                    .insert(pname.to_string(), Value::kind(k));
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        // Pass 2: analyze class methods.
        for member in members {
            if self.budget_exhausted {
                break;
            }
            if member.kind() == "method_definition" {
                self.analyze_function(member, outer_env, None, depth + 1);
            }
        }

        self.class_fields = saved_fields;
    }

    fn analyze_function(
        &mut self,
        func: Node<'a>,
        outer_env: &Env,
        callback_hint: Option<CallbackHint>,
        depth: usize,
    ) {
        if !self.enter(depth) {
            return;
        }
        let mut fn_env = outer_env.clone();
        self.bind_function_parameters(func, &mut fn_env, callback_hint);

        let Some(body) = child_by_field(func, "body") else {
            return;
        };
        if body.kind() == "statement_block" {
            self.walk_block_statements(body, &mut fn_env, depth + 1);
            if !self.budget_exhausted {
                auth_nosql::check_webauthn_block(self, body, depth + 1);
            }
        } else {
            // Expression-body arrow function: `x => expr`
            self.eval_expr(body, &mut fn_env, depth + 1);
        }
    }

    fn bind_function_parameters(
        &mut self,
        func: Node<'a>,
        fn_env: &mut Env,
        callback_hint: Option<CallbackHint>,
    ) {
        // Single unparenthesized arrow parameter: `x => ...`
        if let Some(param) = child_by_field(func, "parameter") {
            let val = match callback_hint {
                Some(CallbackHint::UrlAllowlistItem) => Value::kind(ValueKind::UrlAllowlistItem),
                Some(CallbackHint::BrowserTainted) => Value::browser_tainted(),
                Some(CallbackHint::RouteHandler) => Value::kind(ValueKind::HttpRequest),
                None => Value::default(),
            };
            self.bind_pattern(param, val, fn_env);
            return;
        }

        let Some(params_node) = child_by_field(func, "parameters") else {
            return;
        };
        let mut cursor = params_node.walk();
        let params: Vec<Node<'a>> = params_node
            .named_children(&mut cursor)
            .filter(|n| matches!(n.kind(), "required_parameter" | "optional_parameter"))
            .collect();

        // Check conventional `(req, res)` / `(req, res, next)` / `(err, req, res, next)` signature.
        let names: Vec<Option<&str>> = params
            .iter()
            .map(|p| param_ident_name(self.source, *p))
            .collect();
        let types: Vec<Option<ValueKind>> = params
            .iter()
            .map(|p| child_by_field(*p, "type").and_then(|t| self.type_annotation_kind(t)))
            .collect();

        let looks_like_express_pair = |req_idx: usize, res_idx: usize| -> bool {
            let req_ok = types.get(req_idx).copied().flatten() == Some(ValueKind::HttpRequest)
                || matches!(
                    names.get(req_idx).copied().flatten(),
                    Some("req" | "request" | "_req")
                );
            let res_ok = matches!(
                names.get(res_idx).copied().flatten(),
                Some("res" | "response" | "reply" | "_res")
            ) || params
                .get(res_idx)
                .and_then(|p| child_by_field(*p, "type"))
                .is_some_and(|t| is_response_type(self.source, t));
            req_ok && res_ok
        };

        let express_req_index = if params.len() == 4 && looks_like_express_pair(1, 2) {
            Some(1)
        } else if (2..=3).contains(&params.len()) && looks_like_express_pair(0, 1) {
            Some(0)
        } else if callback_hint == Some(CallbackHint::RouteHandler) {
            if params.len() == 4 {
                Some(1)
            } else {
                Some(0)
            }
        } else {
            None
        };

        for (idx, param) in params.iter().enumerate() {
            let mut val = Value::default();
            if let Some(k) = types[idx] {
                val.kind = k;
            } else if express_req_index == Some(idx) {
                val.kind = ValueKind::HttpRequest;
            } else if idx == 0 {
                match callback_hint {
                    Some(CallbackHint::UrlAllowlistItem) => val.kind = ValueKind::UrlAllowlistItem,
                    Some(CallbackHint::BrowserTainted) => val.tainted_browser = true,
                    Some(CallbackHint::RouteHandler) => val.kind = ValueKind::HttpRequest,
                    None => {}
                }
            }
            // NestJS parameter decorators: `@Body()`, `@Query()`, `@Param()`, `@Headers()`, `@Req()`.
            if let Some(nest_val) = nestjs_param_decorator(self.source, *param) {
                val = nest_val;
            }
            // Type annotation `: number` or `: boolean` is safe against string injection if enforced,
            // wait: TS types are erased at runtime for raw JS callers, so keep taint unless coerced!
            self.bind_parameter_pattern(*param, val, fn_env);
        }
    }

    pub(super) fn bind_parameter_pattern(&self, param: Node<'a>, val: Value, env: &mut Env) {
        if let Some(pat) =
            child_by_field(param, "pattern").or_else(|| child_by_field(param, "name"))
        {
            self.bind_pattern(pat, val, env);
        }
    }

    pub(super) fn bind_pattern(&self, pat: Node<'a>, val: Value, env: &mut Env) {
        match pat.kind() {
            "identifier" | "shorthand_property_identifier_pattern" => {
                env.insert(expr_text(self.source, pat).to_string(), val);
            }
            "assignment_pattern" | "object_assignment_pattern" => {
                if let Some(left) = child_by_field(pat, "left") {
                    self.bind_pattern(left, val, env);
                }
            }
            "rest_pattern" => {
                if let Some(child) = pat.named_child(0) {
                    self.bind_pattern(child, val, env);
                }
            }
            "object_pattern" => {
                let mut cursor = pat.walk();
                for child in pat.named_children(&mut cursor) {
                    match child.kind() {
                        "shorthand_property_identifier_pattern" => {
                            let key = expr_text(self.source, child);
                            let prop_val = self.read_property_value(&val, key);
                            env.insert(key.to_string(), prop_val);
                        }
                        "object_assignment_pattern" => {
                            if let Some(left) = child_by_field(child, "left") {
                                let key = expr_text(self.source, left);
                                let prop_val = self.read_property_value(&val, key);
                                self.bind_pattern(left, prop_val, env);
                            }
                        }
                        "pair_pattern" => {
                            if let (Some(k_node), Some(v_node)) =
                                (child_by_field(child, "key"), child_by_field(child, "value"))
                            {
                                let key = extract_string_literal(self.source, k_node)
                                    .unwrap_or_else(|| expr_text(self.source, k_node).to_string());
                                let prop_val = self.read_property_value(&val, &key);
                                self.bind_pattern(v_node, prop_val, env);
                            }
                        }
                        "rest_pattern" => {
                            if let Some(inner) = child.named_child(0) {
                                self.bind_pattern(inner, val.clone(), env);
                            }
                        }
                        _ => {}
                    }
                }
            }
            "array_pattern" => {
                let mut cursor = pat.walk();
                for (i, child) in pat
                    .named_children(&mut cursor)
                    .filter(|c| c.kind() != "comment")
                    .enumerate()
                {
                    let elem = if i < 64 {
                        let th = match val.elements_http {
                            Some(mask) => (mask >> i) & 1 == 1,
                            None => val.tainted_http,
                        };
                        let tb = match val.elements_browser {
                            Some(mask) => (mask >> i) & 1 == 1,
                            None => val.tainted_browser,
                        };
                        Value {
                            kind: if val.kind == ValueKind::UrlAllowlist {
                                ValueKind::UrlAllowlistItem
                            } else {
                                ValueKind::Unknown
                            },
                            tainted_http: th,
                            tainted_browser: tb,
                            ..Value::default()
                        }
                    } else {
                        Value {
                            tainted_http: val.tainted_http,
                            tainted_browser: val.tainted_browser,
                            ..Value::default()
                        }
                    };
                    self.bind_pattern(child, elem, env);
                }
            }
            _ => {}
        }
    }

    fn bind_for_in_left(&self, left: Node<'a>, val: Value, env: &mut Env) {
        match left.kind() {
            "lexical_declaration" | "variable_declaration" => {
                let mut cursor = left.walk();
                for child in left.named_children(&mut cursor) {
                    if child.kind() == "variable_declarator" {
                        if let Some(name) = child_by_field(child, "name") {
                            self.bind_pattern(name, val.clone(), env);
                        }
                    }
                }
            }
            _ => self.bind_pattern(left, val, env),
        }
    }

    /// Evaluates an expression for its abstract value WITHOUT mutating state or emitting findings.
    pub(super) fn eval_expr_readonly(&self, node: Node<'a>, env: &Env) -> Value {
        self.eval_expr_pure(node, env, 0)
    }

    fn eval_expr_pure(&self, node: Node<'a>, env: &Env, depth: usize) -> Value {
        if depth > self.max_depth {
            return Value::default();
        }
        let node = strip_parens_and_ts(node);
        match node.kind() {
            "identifier" => self.lookup_ident(expr_text(self.source, node), env),
            "this" => Value::kind(ValueKind::This),
            "number" | "true" | "false" | "null" | "undefined" => Value::safe(),
            "string" => extract_string_literal(self.source, node)
                .map(Value::constant_str)
                .unwrap_or_default(),
            "regex" => regex_literal_value(self.source, node),
            "template_string" => {
                let mut static_text = String::new();
                let mut all_const = Some(String::new());
                let mut th = false;
                let mut tb = false;
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    match child.kind() {
                        "string_fragment" | "escape_sequence" => {
                            let part = expr_text(self.source, child);
                            static_text.push_str(part);
                            if let Some(ref mut c) = all_const {
                                if c.len() + part.len() <= MAX_CONST_LEN {
                                    c.push_str(part);
                                } else {
                                    all_const = None;
                                }
                            }
                        }
                        "template_substitution" => {
                            static_text.push(' ');
                            if let Some(expr) = first_code_child(child) {
                                let v = self.eval_expr_pure(expr, env, depth + 1);
                                th |= v.tainted_http;
                                tb |= v.tainted_browser;
                                match (&mut all_const, v.constant) {
                                    (Some(c), Some(part))
                                        if c.len() + part.len() <= MAX_CONST_LEN =>
                                    {
                                        c.push_str(&part);
                                    }
                                    _ => all_const = None,
                                }
                            } else {
                                all_const = None;
                            }
                        }
                        _ => {}
                    }
                }
                Value {
                    tainted_http: th,
                    tainted_browser: tb,
                    has_sql_clause: rules::has_sql_statement_syntax(&static_text),
                    constant: all_const,
                    ..Value::default()
                }
            }
            "member_expression" => {
                if let Some(key) = dotted_expr_key(self.source, node) {
                    if let Some(v) = env.get(&key) {
                        return v.clone();
                    }
                }
                let Some(obj) = child_by_field(node, "object") else {
                    return Value::default();
                };
                let Some(prop) = member_property_name(self.source, node) else {
                    return Value::default();
                };
                let obj_val = self.eval_expr_pure(obj, env, depth + 1);
                self.read_property_value(&obj_val, prop)
            }
            "subscript_expression" => {
                let Some(obj) = child_by_field(node, "object") else {
                    return Value::default();
                };
                let obj_val = self.eval_expr_pure(obj, env, depth + 1);
                let idx = child_by_field(node, "index");
                obj_val.element_value(idx, self.source)
            }
            "binary_expression" => {
                let op = child_by_field(node, "operator")
                    .map(|n| expr_text(self.source, n))
                    .unwrap_or("");
                let left = child_by_field(node, "left")
                    .map(|n| self.eval_expr_pure(n, env, depth + 1))
                    .unwrap_or_default();
                let right = child_by_field(node, "right")
                    .map(|n| self.eval_expr_pure(n, env, depth + 1))
                    .unwrap_or_default();
                combine_binary(op, &left, &right)
            }
            "unary_expression" => Value::safe(),
            "ternary_expression" => {
                let cons = child_by_field(node, "consequence")
                    .map(|n| self.eval_expr_pure(n, env, depth + 1))
                    .unwrap_or_default();
                let alt = child_by_field(node, "alternative")
                    .map(|n| self.eval_expr_pure(n, env, depth + 1))
                    .unwrap_or_default();
                cons.merge(&alt)
            }
            "array" => self.eval_array_pure(node, env, depth + 1),
            "object" => self.eval_object_pure(node, env, depth + 1),
            "new_expression" => {
                let ctor = child_by_field(node, "constructor")
                    .map(|n| expr_text(self.source, strip_parens_and_ts(n)))
                    .unwrap_or("");
                let args = call_arguments(node);
                let arg_vals: Vec<Value> = args
                    .iter()
                    .map(|a| self.eval_expr_pure(*a, env, depth + 1))
                    .collect();
                eval_new_result(ctor, &arg_vals)
            }
            "call_expression" => {
                let Some(callee) = child_by_field(node, "function") else {
                    return Value::default();
                };
                let args = call_arguments(node);
                let arg_vals: Vec<Value> = args
                    .iter()
                    .map(|a| self.eval_expr_pure(*a, env, depth + 1))
                    .collect();
                self.eval_call_result(callee, &args, &arg_vals, env, depth + 1)
            }
            _ => Value::default(),
        }
    }

    /// Evaluates an expression, walks nested callbacks/sub-expressions, updates `env` for
    /// assignments, and checks security rules at call sites.
    fn eval_expr(&mut self, node: Node<'a>, env: &mut Env, depth: usize) -> Value {
        if !self.enter(depth) {
            return Value::default();
        }
        match node.kind() {
            "parenthesized_expression"
            | "as_expression"
            | "satisfies_expression"
            | "non_null_expression"
            | "await_expression"
            | "type_assertion" => {
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if !matches!(
                        child.kind(),
                        "type_annotation"
                            | "type_identifier"
                            | "predefined_type"
                            | "generic_type"
                            | "union_type"
                            | "intersection_type"
                            | "array_type"
                            | "object_type"
                    ) {
                        return self.eval_expr(child, env, depth + 1);
                    }
                }
                Value::default()
            }
            "sequence_expression" => {
                let mut last = Value::default();
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    last = self.eval_expr(child, env, depth + 1);
                }
                last
            }
            "identifier" => self.lookup_ident(expr_text(self.source, node), env),
            "this" => Value::kind(ValueKind::This),
            "number" | "true" | "false" | "null" | "undefined" => Value::safe(),
            "string" => extract_string_literal(self.source, node)
                .map(Value::constant_str)
                .unwrap_or_default(),
            "regex" => regex_literal_value(self.source, node),
            "template_string" => {
                let mut static_text = String::new();
                let mut all_const = Some(String::new());
                let mut th = false;
                let mut tb = false;
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    match child.kind() {
                        "string_fragment" | "escape_sequence" => {
                            let part = expr_text(self.source, child);
                            static_text.push_str(part);
                            if let Some(ref mut c) = all_const {
                                if c.len() + part.len() <= MAX_CONST_LEN {
                                    c.push_str(part);
                                } else {
                                    all_const = None;
                                }
                            }
                        }
                        "template_substitution" => {
                            static_text.push(' ');
                            if let Some(expr) = first_code_child(child) {
                                let v = self.eval_expr(expr, env, depth + 1);
                                th |= v.tainted_http;
                                tb |= v.tainted_browser;
                                match (&mut all_const, v.constant) {
                                    (Some(c), Some(part))
                                        if c.len() + part.len() <= MAX_CONST_LEN =>
                                    {
                                        c.push_str(&part);
                                    }
                                    _ => all_const = None,
                                }
                            } else {
                                all_const = None;
                            }
                        }
                        _ => {}
                    }
                }
                Value {
                    tainted_http: th,
                    tainted_browser: tb,
                    has_sql_clause: rules::has_sql_statement_syntax(&static_text),
                    constant: all_const,
                    ..Value::default()
                }
            }
            "assignment_expression" => {
                let val = child_by_field(node, "right")
                    .map(|r| self.eval_expr(r, env, depth + 1))
                    .unwrap_or_default();
                if let Some(left) = child_by_field(node, "left") {
                    self.assign_target(left, val.clone(), env);
                }
                val
            }
            "augmented_assignment_expression" => {
                let op = child_by_field(node, "operator")
                    .map(|n| expr_text(self.source, n))
                    .unwrap_or("");
                let left_node = child_by_field(node, "left");
                let left_val = left_node
                    .map(|l| self.eval_expr_readonly(l, env))
                    .unwrap_or_default();
                let right_val = child_by_field(node, "right")
                    .map(|r| self.eval_expr(r, env, depth + 1))
                    .unwrap_or_default();
                let bin_op = op.strip_suffix('=').unwrap_or(op);
                let combined = combine_binary(bin_op, &left_val, &right_val);
                if let Some(left) = left_node {
                    self.assign_target(left, combined.clone(), env);
                }
                combined
            }
            "binary_expression" => {
                let op = child_by_field(node, "operator")
                    .map(|n| expr_text(self.source, n))
                    .unwrap_or("");
                let left = child_by_field(node, "left")
                    .map(|n| self.eval_expr(n, env, depth + 1))
                    .unwrap_or_default();
                let right = child_by_field(node, "right")
                    .map(|n| self.eval_expr(n, env, depth + 1))
                    .unwrap_or_default();
                combine_binary(op, &left, &right)
            }
            "unary_expression" => {
                if let Some(arg) = child_by_field(node, "argument") {
                    self.eval_expr(arg, env, depth + 1);
                }
                Value::safe()
            }
            "ternary_expression" => {
                let cond = child_by_field(node, "condition");
                if let Some(c) = cond {
                    self.eval_expr(c, env, depth + 1);
                }
                let (then_narrowings, else_narrowings) = cond
                    .map(|c| self.extract_guard_narrowings(c, env))
                    .unwrap_or_default();
                let mut cons_env = env.clone();
                let mut alt_env = env.clone();
                for (key, narrowed) in &then_narrowings {
                    if key.contains('.') || cons_env.contains_key(key) {
                        cons_env.insert(key.clone(), narrowed.clone());
                    }
                }
                for (key, narrowed) in &else_narrowings {
                    if key.contains('.') || alt_env.contains_key(key) {
                        alt_env.insert(key.clone(), narrowed.clone());
                    }
                }
                let cons = child_by_field(node, "consequence")
                    .map(|n| self.eval_expr(n, &mut cons_env, depth + 1))
                    .unwrap_or_default();
                let alt = child_by_field(node, "alternative")
                    .map(|n| self.eval_expr(n, &mut alt_env, depth + 1))
                    .unwrap_or_default();
                cons.merge(&alt)
            }
            "member_expression" => {
                if let Some(key) = dotted_expr_key(self.source, node) {
                    if let Some(v) = env.get(&key) {
                        return v.clone();
                    }
                }
                let Some(obj) = child_by_field(node, "object") else {
                    return Value::default();
                };
                let obj_val = self.eval_expr(obj, env, depth + 1);
                let Some(prop) = member_property_name(self.source, node) else {
                    return Value::default();
                };
                xml_jwt::check_xxe_member(self, node, prop);
                self.read_property_value(&obj_val, prop)
            }
            "subscript_expression" => {
                let Some(obj) = child_by_field(node, "object") else {
                    return Value::default();
                };
                let obj_val = self.eval_expr(obj, env, depth + 1);
                let idx = child_by_field(node, "index");
                if let Some(i) = idx {
                    self.eval_expr(i, env, depth + 1);
                }
                obj_val.element_value(idx, self.source)
            }
            "array" => {
                let mut elements_http = Some(0_u64);
                let mut elements_browser = Some(0_u64);
                let mut th = false;
                let mut tr = false;
                let mut tb = false;
                let mut all_const = true;
                let mut url_count = 0_usize;
                let mut str_count = 0_usize;
                let mut cursor = node.walk();
                for (i, child) in node
                    .named_children(&mut cursor)
                    .filter(|c| c.kind() != "comment")
                    .enumerate()
                {
                    if child.kind() == "spread_element" {
                        let inner = first_code_child(child)
                            .map(|c| self.eval_expr(c, env, depth + 1))
                            .unwrap_or_default();
                        th |= inner.tainted_http;
                        tr |= inner.tainted_raw_obj || value_has_tainted_filter_prop(&inner);
                        tb |= inner.tainted_browser;
                        elements_http = None;
                        elements_browser = None;
                        all_const = false;
                        continue;
                    }
                    let v = self.eval_expr(child, env, depth + 1);
                    th |= v.tainted_http;
                    tr |= v.tainted_raw_obj || value_has_tainted_filter_prop(&v);
                    tb |= v.tainted_browser;
                    if i < 64 {
                        if v.tainted_http {
                            if let Some(ref mut m) = elements_http {
                                *m |= 1_u64 << i;
                            }
                        }
                        if v.tainted_browser {
                            if let Some(ref mut m) = elements_browser {
                                *m |= 1_u64 << i;
                            }
                        }
                    } else {
                        elements_http = None;
                        elements_browser = None;
                    }
                    if let Some(ref c) = v.constant {
                        str_count += 1;
                        if rules::is_http_url_literal(c) {
                            url_count += 1;
                        }
                    } else {
                        all_const = false;
                    }
                }
                let kind = if all_const && str_count > 0 && url_count == str_count {
                    ValueKind::UrlAllowlist
                } else if all_const && str_count > 0 {
                    ValueKind::ConstantAllowlist
                } else {
                    ValueKind::Unknown
                };
                Value {
                    kind,
                    tainted_http: th,
                    tainted_raw_obj: tr,
                    tainted_browser: tb,
                    elements_http,
                    elements_browser,
                    ..Value::default()
                }
            }
            "object" => {
                let mut props = Vec::new();
                let mut track_props = true;
                let mut th = false;
                let mut tb = false;
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    match child.kind() {
                        "pair" => {
                            let val = child_by_field(child, "value")
                                .map(|v| self.eval_expr(v, env, depth + 1))
                                .unwrap_or_default();
                            th |= val.tainted_http;
                            tb |= val.tainted_browser;
                            if track_props && props.len() < MAX_OBJ_PROPS {
                                if let Some(k) = child_by_field(child, "key") {
                                    let key = extract_string_literal(self.source, k)
                                        .unwrap_or_else(|| expr_text(self.source, k).to_string());
                                    props.push((key, val));
                                }
                            } else {
                                track_props = false;
                            }
                        }
                        "shorthand_property_identifier" => {
                            let key = expr_text(self.source, child);
                            let val = self.lookup_ident(key, env);
                            th |= val.tainted_http;
                            tb |= val.tainted_browser;
                            if track_props && props.len() < MAX_OBJ_PROPS {
                                props.push((key.to_string(), val));
                            } else {
                                track_props = false;
                            }
                        }
                        "method_definition" => {
                            self.analyze_function(child, env, None, depth + 1);
                        }
                        "spread_element" => {
                            track_props = false;
                            if let Some(inner) = child.named_child(0) {
                                let v = self.eval_expr(inner, env, depth + 1);
                                th |= v.tainted_http;
                                tb |= v.tainted_browser;
                            }
                        }
                        _ => {}
                    }
                }
                Value {
                    tainted_http: th,
                    tainted_browser: tb,
                    props: (track_props && !props.is_empty()).then_some(props),
                    ..Value::default()
                }
            }
            "arrow_function" | "function_expression" | "generator_function" => {
                self.analyze_function(node, env, None, depth + 1);
                Value::default()
            }
            "class" => {
                self.analyze_class(node, env, depth + 1);
                Value::default()
            }
            "new_expression" => {
                let ctor_node = child_by_field(node, "constructor");
                let ctor = ctor_node
                    .map(|n| expr_text(self.source, strip_parens_and_ts(n)))
                    .unwrap_or("");
                let args = call_arguments(node);
                let arg_vals: Vec<Value> = args
                    .iter()
                    .map(|a| self.eval_expr(*a, env, depth + 1))
                    .collect();
                if let Some(c) = ctor_node {
                    auth_nosql::check_code_injection_new(self, node, c, &arg_vals, env);
                }
                eval_new_result(ctor, &arg_vals)
            }
            "call_expression" => {
                let Some(callee) = child_by_field(node, "function") else {
                    return Value::default();
                };
                let callee_val = self.eval_expr(callee, env, depth + 1);
                let args = call_arguments(node);
                let cb_hint = self.callback_hint_for_call(callee, env);

                // Evaluate arguments, passing callback hints to function/arrow arguments.
                let mut arg_vals = Vec::with_capacity(args.len());
                for arg in &args {
                    let inner = strip_parens_and_ts(*arg);
                    if matches!(inner.kind(), "arrow_function" | "function_expression") {
                        self.analyze_function(inner, env, cb_hint, depth + 1);
                        arg_vals.push(Value::default());
                    } else if inner.kind() == "object"
                        && cb_hint == Some(CallbackHint::BrowserTainted)
                    {
                        // RxJS `.subscribe({ next: (val) => ... })`
                        let mut c = inner.walk();
                        for child in inner.named_children(&mut c) {
                            if child.kind() == "pair" {
                                if let (Some(k), Some(v)) =
                                    (child_by_field(child, "key"), child_by_field(child, "value"))
                                {
                                    let v_inner = strip_parens_and_ts(v);
                                    if expr_text(self.source, k) == "next"
                                        && matches!(
                                            v_inner.kind(),
                                            "arrow_function" | "function_expression"
                                        )
                                    {
                                        self.analyze_function(v_inner, env, cb_hint, depth + 1);
                                        continue;
                                    }
                                    self.eval_expr(v, env, depth + 1);
                                }
                            } else if child.kind() == "method_definition" {
                                let hint = child_by_field(child, "name")
                                    .is_some_and(|n| expr_text(self.source, n) == "next")
                                    .then_some(CallbackHint::BrowserTainted);
                                self.analyze_function(child, env, hint, depth + 1);
                            }
                        }
                        arg_vals.push(Value::default());
                    } else {
                        arg_vals.push(self.eval_expr(*arg, env, depth + 1));
                    }
                }

                if self.budget_exhausted {
                    return Value::default();
                }

                // Evaluate security rules for this call expression.
                xml_jwt::check_call(self, node, callee, &callee_val, &args, &arg_vals, env);
                rules::check_serve_index(self, node, callee, &callee_val);
                rules::check_sql_injection(self, node, callee, &args, &arg_vals, env);
                rules::check_angular_bypass_security_trust(self, node, callee, &arg_vals, env);
                rules::check_url_substring_check(self, node, callee, &args, &arg_vals, env);
                if self.budget_exhausted {
                    return Value::default();
                }
                rules::check_rate_limit_call(self, callee, &callee_val, &args, env);
                auth_nosql::check_nosql_injection(self, callee, &args, env);
                auth_nosql::check_weak_password_hash(self, node, callee, &args, env);
                auth_nosql::check_command_injection(
                    self,
                    node,
                    callee,
                    &callee_val,
                    &args,
                    &arg_vals,
                    env,
                );
                auth_nosql::check_code_injection_call(self, node, callee, &callee_val, &arg_vals);

                // Also walk template string arguments of a tagged template literal (`tag\`...\``).
                if let Some(raw_args) = child_by_field(node, "arguments") {
                    if raw_args.kind() == "template_string" {
                        self.eval_expr(raw_args, env, depth + 1);
                    }
                }

                self.eval_call_result(callee, &args, &arg_vals, env, depth + 1)
            }
            _ => {
                // Walk JSX expressions or any compound expression children so nested calls are seen.
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    self.eval_expr(child, env, depth + 1);
                }
                Value::default()
            }
        }
    }

    fn assign_target(&mut self, left: Node<'a>, val: Value, env: &mut Env) {
        let inner = strip_parens_and_ts(left);
        match inner.kind() {
            "identifier" => {
                let name = expr_text(self.source, inner);
                env.retain(|k, _| {
                    !k.starts_with(name)
                        || !k.as_bytes().get(name.len()).is_some_and(|&b| b == b'.')
                });
                env.insert(name.to_string(), val);
            }
            "member_expression" => {
                if let Some(key) = dotted_expr_key(self.source, inner) {
                    env.remove(&key);
                }
                if let (Some(obj), Some(prop)) = (
                    child_by_field(inner, "object"),
                    member_property_name(self.source, inner),
                ) {
                    if strip_parens_and_ts(obj).kind() == "this" {
                        // Preserve DI field kind if overwriting an uninitialized field, otherwise update.
                        self.class_fields.insert(prop.to_string(), val);
                    }
                }
            }
            "object_pattern" | "array_pattern" => {
                self.bind_pattern(inner, val, env);
            }
            _ => {}
        }
    }

    pub(super) fn lookup_ident(&self, name: &str, env: &Env) -> Value {
        if let Some(v) = env.get(name) {
            return v.clone();
        }
        if let Some(v) = self.module.values.get(name) {
            return v.clone();
        }
        match name {
            "location" => Value::kind(ValueKind::BrowserLocation),
            "document" => Value::kind(ValueKind::BrowserDocument),
            "window" | "self" | "globalThis" => Value::kind(ValueKind::BrowserWindow),
            _ => Value::default(),
        }
    }

    fn read_property_value(&self, obj: &Value, prop: &str) -> Value {
        if prop == "length" {
            return Value::safe();
        }
        match obj.kind {
            ValueKind::This => self.class_fields.get(prop).cloned().unwrap_or_default(),
            ValueKind::HttpRequest => match prop {
                "headers" | "rawHeaders" => Value {
                    kind: ValueKind::RequestHeaders,
                    tainted_http: true,
                    ..Value::default()
                },
                "body" | "query" => Value::http_raw_input(),
                "params" | "cookies" | "signedCookies" | "url" | "originalUrl" | "path"
                | "baseUrl" | "hostname" | "host" | "trailers" => Value::http_tainted(),
                _ => Value::default(),
            },
            ValueKind::KoaContext => match prop {
                "request" => Value::kind(ValueKind::HttpRequest),
                "headers" | "header" => Value {
                    kind: ValueKind::RequestHeaders,
                    tainted_http: true,
                    ..Value::default()
                },
                "query" => Value::http_raw_input(),
                "params" | "url" | "originalUrl" | "path" | "querystring" => Value::http_tainted(),
                _ => Value::default(),
            },
            ValueKind::ActivatedRoute => match prop {
                "snapshot" => Value::kind(ValueKind::ActivatedRouteSnapshot),
                "queryParams" | "params" | "paramMap" | "queryParamMap" | "fragment" | "url" => {
                    Value::kind(ValueKind::ActivatedRouteObservable)
                }
                _ => Value::default(),
            },
            ValueKind::ActivatedRouteSnapshot => match prop {
                "queryParams" | "params" | "paramMap" | "queryParamMap" | "fragment" | "url" => {
                    Value::browser_tainted()
                }
                _ => Value::default(),
            },
            ValueKind::BrowserWindow => match prop {
                "location" => Value::kind(ValueKind::BrowserLocation),
                "document" => Value::kind(ValueKind::BrowserDocument),
                "name" => Value::browser_tainted(),
                _ => Value::default(),
            },
            ValueKind::BrowserDocument => match prop {
                "location" => Value::kind(ValueKind::BrowserLocation),
                "URL" | "documentURI" | "referrer" => Value::browser_tainted(),
                _ => Value::default(),
            },
            ValueKind::BrowserLocation => match prop {
                "search" | "hash" | "href" | "pathname" => Value::browser_tainted(),
                _ => Value::default(),
            },
            ValueKind::ServeIndexNs if prop == "default" => Value::kind(ValueKind::ServeIndexFn),
            ValueKind::RateLimitNs if matches!(prop, "default" | "rateLimit" | "slowDown") => {
                Value::kind(ValueKind::RateLimitFn)
            }
            ValueKind::CryptoNs if prop == "createHash" => Value::kind(ValueKind::CreateHashFn),
            ValueKind::ChildProcessNs if matches!(prop, "exec" | "execSync") => {
                Value::kind(ValueKind::ChildProcessExecFn)
            }
            ValueKind::ChildProcessNs
                if matches!(prop, "spawn" | "spawnSync" | "execFile" | "execFileSync") =>
            {
                Value::kind(ValueKind::ChildProcessSpawnFn)
            }
            ValueKind::VmNs
                if matches!(
                    prop,
                    "runInContext" | "runInNewContext" | "runInThisContext" | "compileFunction"
                ) =>
            {
                Value::kind(ValueKind::VmRunFn)
            }
            ValueKind::JwtNs if prop == "verify" => Value::kind(ValueKind::JwtVerifyFn),
            ValueKind::VmNs if prop == "Script" => Value::kind(ValueKind::VmScriptCtor),
            _ => {
                if let Some(ref props) = obj.props {
                    if let Some((_, v)) = props.iter().find(|(k, _)| k == prop) {
                        return v.clone();
                    }
                    return Value::default();
                }
                Value {
                    tainted_http: obj.tainted_http,
                    tainted_raw_obj: obj.tainted_raw_obj,
                    tainted_browser: obj.tainted_browser,
                    ..Value::default()
                }
            }
        }
    }

    fn eval_call_result(
        &self,
        callee: Node<'a>,
        args: &[Node<'a>],
        arg_vals: &[Value],
        env: &Env,
        depth: usize,
    ) -> Value {
        let inner = strip_parens_and_ts(callee);
        match inner.kind() {
            "identifier" => {
                let name = expr_text(self.source, inner);
                match name {
                    "Number" | "parseInt" | "parseFloat" | "BigInt" | "Boolean" | "isNaN"
                    | "isFinite" => Value::safe(),
                    "String" | "decodeURIComponent" | "decodeURI" | "encodeURI" => arg_vals
                        .first()
                        .cloned()
                        .map(Value::without_raw_obj)
                        .unwrap_or_default(),
                    "sanitizeHtml" | "sanitize" | "escapeHtml" | "escape" | "escapeId" => {
                        Value::safe()
                    }
                    "inject" => {
                        if let Some(&first) = args.first() {
                            let token = expr_text(self.source, strip_parens_and_ts(first));
                            if self.module.dom_sanitizer_types.contains(token)
                                || token == "DomSanitizer"
                            {
                                return Value::kind(ValueKind::DomSanitizer);
                            }
                            if self.module.activated_route_types.contains(token)
                                || token == "ActivatedRoute"
                            {
                                return Value::kind(ValueKind::ActivatedRoute);
                            }
                        }
                        Value::default()
                    }
                    "require" => {
                        if let Some(&first) = args.first() {
                            if let Some(pkg) = extract_string_literal(self.source, first) {
                                return package_default_value(&pkg);
                            }
                        }
                        Value::default()
                    }
                    _ => {
                        let callee_val = self.lookup_ident(name, env);
                        if callee_val.kind == ValueKind::CreateHashFn
                            && arg_vals
                                .first()
                                .and_then(|v| v.constant.as_deref())
                                .is_some_and(auth_nosql::is_fast_hash_algorithm)
                        {
                            return Value::kind(ValueKind::FastHashObject);
                        }
                        Value::default()
                    }
                }
            }
            "member_expression" => {
                let Some(obj) = child_by_field(inner, "object") else {
                    return Value::default();
                };
                let Some(method) = member_property_name(self.source, inner) else {
                    return Value::default();
                };
                let obj_text = expr_text(self.source, strip_parens_and_ts(obj));
                if obj_text == "Math"
                    || (obj_text == "Number"
                        && matches!(method, "parseInt" | "parseFloat" | "isInteger" | "isFinite"))
                {
                    return Value::safe();
                }
                if matches!(
                    obj_text.to_ascii_lowercase().as_str(),
                    "dompurify" | "sqlstring" | "pgformat"
                ) && matches!(method, "sanitize" | "escape" | "escapeId" | "literal")
                {
                    return Value::safe();
                }
                if matches!(method, "escape" | "escapeId" | "sanitize" | "sanitizeHtml") {
                    return Value::safe();
                }
                if matches!(
                    method,
                    "indexOf"
                        | "lastIndexOf"
                        | "includes"
                        | "startsWith"
                        | "endsWith"
                        | "search"
                        | "charCodeAt"
                        | "codePointAt"
                ) {
                    return Value::safe();
                }
                let obj_val = self.eval_expr_pure(obj, env, depth + 1);
                if obj_val.kind == ValueKind::CryptoNs
                    && method == "createHash"
                    && arg_vals
                        .first()
                        .and_then(|v| v.constant.as_deref())
                        .is_some_and(auth_nosql::is_fast_hash_algorithm)
                {
                    return Value::kind(ValueKind::FastHashObject);
                }
                if obj_val.kind == ValueKind::FastHashObject && method == "update" {
                    return Value::kind(ValueKind::FastHashObject);
                }
                if method == "ObjectId" {
                    return Value::safe();
                }
                match obj_val.kind {
                    ValueKind::HttpRequest if matches!(method, "header" | "get" | "param") => {
                        return Value::http_tainted();
                    }
                    ValueKind::KoaContext if matches!(method, "get" | "header") => {
                        return Value::http_tainted();
                    }
                    ValueKind::UrlSearchParams if matches!(method, "get" | "getAll") => {
                        return Value {
                            tainted_browser: obj_val.tainted_browser,
                            tainted_http: obj_val.tainted_http,
                            ..Value::default()
                        };
                    }
                    _ => {}
                }
                if obj_val.tainted_browser && matches!(method, "get" | "getAll") {
                    return Value::browser_tainted();
                }
                if matches!(
                    method,
                    "trim"
                        | "trimStart"
                        | "trimEnd"
                        | "trimLeft"
                        | "trimRight"
                        | "toLowerCase"
                        | "toUpperCase"
                        | "substring"
                        | "substr"
                        | "slice"
                        | "replace"
                        | "replaceAll"
                        | "split"
                        | "join"
                        | "padStart"
                        | "padEnd"
                        | "repeat"
                        | "normalize"
                        | "toString"
                        | "valueOf"
                        | "at"
                ) {
                    return Value {
                        tainted_http: obj_val.tainted_http,
                        tainted_browser: obj_val.tainted_browser,
                        has_sql_clause: obj_val.has_sql_clause,
                        ..Value::default()
                    };
                }
                if method == "concat" {
                    let mut th = obj_val.tainted_http;
                    let mut tb = obj_val.tainted_browser;
                    let mut sql = obj_val.has_sql_clause;
                    let mut combined = obj_val.constant.clone().unwrap_or_default();
                    for a in arg_vals {
                        th |= a.tainted_http;
                        tb |= a.tainted_browser;
                        sql |= a.has_sql_clause;
                        if let Some(ref c) = a.constant {
                            combined.push_str(c);
                        }
                    }
                    sql |= rules::has_sql_statement_syntax(&combined);
                    return Value {
                        tainted_http: th,
                        tainted_browser: tb,
                        has_sql_clause: sql,
                        ..Value::default()
                    };
                }
                Value::default()
            }
            _ => Value::default(),
        }
    }

    fn callback_hint_for_call(&self, callee: Node<'a>, env: &Env) -> Option<CallbackHint> {
        let inner = strip_parens_and_ts(callee);
        if inner.kind() != "member_expression" {
            return None;
        }
        let method = member_property_name(self.source, inner)?;
        let obj = child_by_field(inner, "object")?;
        let obj_val = self.eval_expr_readonly(obj, env);

        if obj_val.kind == ValueKind::UrlAllowlist
            && matches!(
                method,
                "some" | "every" | "find" | "filter" | "forEach" | "map"
            )
        {
            return Some(CallbackHint::UrlAllowlistItem);
        }
        if obj_val.kind == ValueKind::ActivatedRouteObservable && method == "subscribe" {
            return Some(CallbackHint::BrowserTainted);
        }
        if matches!(
            method,
            "get" | "post" | "put" | "patch" | "delete" | "all" | "use" | "options" | "head"
        ) {
            let obj_name = if obj.kind() == "member_expression" {
                member_property_name(self.source, obj).unwrap_or("")
            } else {
                expr_text(self.source, strip_parens_and_ts(obj))
            };
            let lower = obj_name.to_ascii_lowercase();
            if lower == "app"
                || lower == "router"
                || lower == "fastify"
                || lower == "server"
                || lower.ends_with("router")
            {
                return Some(CallbackHint::RouteHandler);
            }
        }
        None
    }

    /// Recognizes runtime type, validator, allowlist, and strict anchored regex checks in `if`
    /// conditions, including compound `&&`, `||`, and `!` combinations.
    /// Returns `(then_narrowings, else_narrowings)` to apply to `then_env` and `else_env`.
    fn extract_guard_narrowings(&self, cond: Node<'a>, env: &Env) -> GuardNarrowings {
        let inner = strip_parens_and_ts(cond);
        match inner.kind() {
            "unary_expression"
                if child_by_field(inner, "operator")
                    .is_some_and(|op| expr_text(self.source, op) == "!") =>
            {
                let Some(arg) = child_by_field(inner, "argument") else {
                    return (Vec::new(), Vec::new());
                };
                let (t, e) = self.extract_guard_narrowings(arg, env);
                (e, t)
            }
            "binary_expression" => {
                let Some(op) = child_by_field(inner, "operator").map(|n| expr_text(self.source, n))
                else {
                    return (Vec::new(), Vec::new());
                };
                let (Some(left), Some(right)) = (
                    child_by_field(inner, "left").map(strip_parens_and_ts),
                    child_by_field(inner, "right").map(strip_parens_and_ts),
                ) else {
                    return (Vec::new(), Vec::new());
                };
                if op == "&&" {
                    let (mut lt, _) = self.extract_guard_narrowings(left, env);
                    let (rt, _) = self.extract_guard_narrowings(right, env);
                    lt.extend(rt);
                    return (lt, Vec::new());
                }
                if op == "||" {
                    let (_, mut le) = self.extract_guard_narrowings(left, env);
                    let (_, re) = self.extract_guard_narrowings(right, env);
                    le.extend(re);
                    return (Vec::new(), le);
                }
                let is_eq = matches!(op, "===" | "==");
                let is_neq = matches!(op, "!==" | "!=");
                if !is_eq && !is_neq {
                    return (Vec::new(), Vec::new());
                }
                let (typeof_node, str_node) = if is_typeof(self.source, left) {
                    (left, right)
                } else if is_typeof(self.source, right) {
                    (right, left)
                } else {
                    return (Vec::new(), Vec::new());
                };
                let Some(ty_str) = extract_string_literal(self.source, str_node) else {
                    return (Vec::new(), Vec::new());
                };
                let string_only = match ty_str.as_str() {
                    "number" | "boolean" | "bigint" => false,
                    "string" => true,
                    _ => return (Vec::new(), Vec::new()),
                };
                let Some(arg) = child_by_field(typeof_node, "argument").map(strip_parens_and_ts)
                else {
                    return (Vec::new(), Vec::new());
                };
                let Some(key) = dotted_expr_key(self.source, arg) else {
                    return (Vec::new(), Vec::new());
                };
                let base = self.eval_expr_readonly(arg, env);
                let narrowed = if string_only {
                    base.without_raw_obj()
                } else {
                    base.without_taint()
                };
                if is_eq {
                    (vec![(key, narrowed)], Vec::new())
                } else {
                    (Vec::new(), vec![(key, narrowed)])
                }
            }
            "call_expression" => {
                let Some(callee) = child_by_field(inner, "function").map(strip_parens_and_ts)
                else {
                    return (Vec::new(), Vec::new());
                };
                let args = call_arguments(inner);
                let Some(&arg0) = args.first() else {
                    return (Vec::new(), Vec::new());
                };
                let arg0 = strip_parens_and_ts(arg0);

                match callee.kind() {
                    "identifier" => {
                        let name = expr_text(self.source, callee);
                        let Some(key) = dotted_expr_key(self.source, arg0) else {
                            return (Vec::new(), Vec::new());
                        };
                        let base = self.eval_expr_readonly(arg0, env);
                        if matches!(
                            name,
                            "isValidObjectId"
                                | "isUUID"
                                | "isMongoId"
                                | "isAlphanumeric"
                                | "isNumeric"
                                | "isInt"
                                | "isHexadecimal"
                                | "isSlug"
                                | "isBoolean"
                                | "isPort"
                                | "isIP"
                        ) {
                            return (vec![(key, base.without_taint())], Vec::new());
                        }
                        if matches!(name, "isEmail" | "isFQDN" | "isURL" | "isISO8601") {
                            return (vec![(key, base.without_raw_obj())], Vec::new());
                        }
                        (Vec::new(), Vec::new())
                    }
                    "member_expression" => {
                        let Some(obj) = child_by_field(callee, "object") else {
                            return (Vec::new(), Vec::new());
                        };
                        let Some(method) = member_property_name(self.source, callee) else {
                            return (Vec::new(), Vec::new());
                        };

                        // `str.match(/^[a-zA-Z0-9._-]+$/)`
                        if method == "match" {
                            let arg_val = self.eval_expr_readonly(arg0, env);
                            if arg_val.kind == ValueKind::SafeRegex {
                                if let Some(key) = dotted_expr_key(self.source, obj) {
                                    let base = self.eval_expr_readonly(obj, env);
                                    return (vec![(key, base.without_taint())], Vec::new());
                                }
                            }
                            return (Vec::new(), Vec::new());
                        }

                        let Some(key) = dotted_expr_key(self.source, arg0) else {
                            return (Vec::new(), Vec::new());
                        };
                        let base = self.eval_expr_readonly(arg0, env);
                        let obj_text = expr_text(self.source, strip_parens_and_ts(obj));
                        let obj_val = self.eval_expr_readonly(obj, env);

                        // Strict anchored full-match regex: `/^[a-zA-Z0-9._-]+$/.test(x)`
                        if method == "test" && obj_val.kind == ValueKind::SafeRegex {
                            return (vec![(key, base.without_taint())], Vec::new());
                        }
                        if obj_text == "Number"
                            && matches!(method, "isInteger" | "isFinite" | "isSafeInteger")
                        {
                            return (vec![(key, base.without_taint())], Vec::new());
                        }
                        if obj_text == "Array" && method == "isArray" {
                            return (vec![(key, base.without_raw_obj())], Vec::new());
                        }
                        if method == "isValidObjectId"
                            || (method == "isValid"
                                && (obj_text == "ObjectId" || obj_text.ends_with(".ObjectId")))
                        {
                            return (vec![(key, base.without_taint())], Vec::new());
                        }
                        if matches!(
                            method,
                            "isUUID"
                                | "isMongoId"
                                | "isAlphanumeric"
                                | "isAlpha"
                                | "isInt"
                                | "isNumeric"
                                | "isHexadecimal"
                                | "isSlug"
                                | "isBoolean"
                                | "isDecimal"
                                | "isFloat"
                                | "isPort"
                                | "isIP"
                                | "isJWT"
                                | "isHexColor"
                                | "isMD5"
                                | "isHash"
                        ) {
                            return (vec![(key, base.without_taint())], Vec::new());
                        }
                        if matches!(
                            method,
                            "isEmail"
                                | "isFQDN"
                                | "isURL"
                                | "isAscii"
                                | "isLength"
                                | "isISO8601"
                                | "isDate"
                                | "isJSON"
                                | "isMobilePhone"
                                | "isStrongPassword"
                        ) {
                            return (vec![(key, base.without_raw_obj())], Vec::new());
                        }
                        if matches!(
                            obj_val.kind,
                            ValueKind::ConstantAllowlist | ValueKind::UrlAllowlist
                        ) && matches!(method, "includes" | "has")
                        {
                            return (vec![(key, base.without_taint())], Vec::new());
                        }
                        (Vec::new(), Vec::new())
                    }
                    _ => (Vec::new(), Vec::new()),
                }
            }
            _ => (Vec::new(), Vec::new()),
        }
    }

    fn eval_array_pure(&self, node: Node<'a>, env: &Env, depth: usize) -> Value {
        let mut elements_http = Some(0_u64);
        let mut elements_browser = Some(0_u64);
        let mut th = false;
        let mut tr = false;
        let mut tb = false;
        let mut all_const = true;
        let mut url_count = 0_usize;
        let mut str_count = 0_usize;
        let mut cursor = node.walk();
        for (i, child) in node
            .named_children(&mut cursor)
            .filter(|c| c.kind() != "comment")
            .enumerate()
        {
            if child.kind() == "spread_element" {
                let inner = first_code_child(child)
                    .map(|c| self.eval_expr_pure(c, env, depth + 1))
                    .unwrap_or_default();
                th |= inner.tainted_http;
                tr |= inner.tainted_raw_obj || value_has_tainted_filter_prop(&inner);
                tb |= inner.tainted_browser;
                elements_http = None;
                elements_browser = None;
                all_const = false;
                continue;
            }
            let v = self.eval_expr_pure(child, env, depth + 1);
            th |= v.tainted_http;
            tr |= v.tainted_raw_obj || value_has_tainted_filter_prop(&v);
            tb |= v.tainted_browser;
            if i < 64 {
                if v.tainted_http {
                    if let Some(ref mut m) = elements_http {
                        *m |= 1_u64 << i;
                    }
                }
                if v.tainted_browser {
                    if let Some(ref mut m) = elements_browser {
                        *m |= 1_u64 << i;
                    }
                }
            } else {
                elements_http = None;
                elements_browser = None;
            }
            if let Some(ref c) = v.constant {
                str_count += 1;
                if rules::is_http_url_literal(c) {
                    url_count += 1;
                }
            } else {
                all_const = false;
            }
        }
        let kind = if all_const && str_count > 0 && url_count == str_count {
            ValueKind::UrlAllowlist
        } else if all_const && str_count > 0 {
            ValueKind::ConstantAllowlist
        } else {
            ValueKind::Unknown
        };
        Value {
            kind,
            tainted_http: th,
            tainted_raw_obj: tr,
            tainted_browser: tb,
            elements_http,
            elements_browser,
            ..Value::default()
        }
    }

    fn eval_object_pure(&self, node: Node<'a>, env: &Env, depth: usize) -> Value {
        let mut props = Vec::new();
        let mut track_props = true;
        let mut th = false;
        let mut tb = false;
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            match child.kind() {
                "pair" => {
                    let val = child_by_field(child, "value")
                        .map(|v| self.eval_expr_pure(v, env, depth + 1))
                        .unwrap_or_default();
                    th |= val.tainted_http;
                    tb |= val.tainted_browser;
                    if track_props && props.len() < MAX_OBJ_PROPS {
                        if let Some(k) = child_by_field(child, "key") {
                            let key = extract_string_literal(self.source, k)
                                .unwrap_or_else(|| expr_text(self.source, k).to_string());
                            props.push((key, val));
                        }
                    } else {
                        track_props = false;
                    }
                }
                "shorthand_property_identifier" => {
                    let key = expr_text(self.source, child);
                    let val = self.lookup_ident(key, env);
                    th |= val.tainted_http;
                    tb |= val.tainted_browser;
                    if track_props && props.len() < MAX_OBJ_PROPS {
                        props.push((key.to_string(), val));
                    } else {
                        track_props = false;
                    }
                }
                "spread_element" => {
                    track_props = false;
                    if let Some(inner) = child.named_child(0) {
                        let v = self.eval_expr_pure(inner, env, depth + 1);
                        th |= v.tainted_http;
                        tb |= v.tainted_browser;
                    }
                }
                _ => {}
            }
        }
        Value {
            tainted_http: th,
            tainted_browser: tb,
            props: (track_props && !props.is_empty()).then_some(props),
            ..Value::default()
        }
    }

    fn type_annotation_kind(&self, ty: Node<'a>) -> Option<ValueKind> {
        let text = expr_text(self.source, ty);
        for ident in type_identifiers(text) {
            if self.module.dom_sanitizer_types.contains(ident) || ident == "DomSanitizer" {
                return Some(ValueKind::DomSanitizer);
            }
            if self.module.activated_route_types.contains(ident) || ident == "ActivatedRoute" {
                return Some(ValueKind::ActivatedRoute);
            }
            if matches!(
                ident,
                "Request"
                    | "FastifyRequest"
                    | "NextRequest"
                    | "NextApiRequest"
                    | "IncomingMessage"
                    | "HttpRequest"
                    | "AuthenticatedRequest"
            ) {
                return Some(ValueKind::HttpRequest);
            }
            if matches!(ident, "Context" | "ParameterizedContext" | "RouterContext") {
                return Some(ValueKind::KoaContext);
            }
            if matches!(
                ident,
                "Sequelize" | "Knex" | "Pool" | "Client" | "QueryRunner" | "EntityManager"
            ) {
                return Some(ValueKind::SqlClient);
            }
        }
        None
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CallbackHint {
    RouteHandler,
    UrlAllowlistItem,
    BrowserTainted,
}

fn collect_module_info<'a>(source: &'a str, root: Node<'a>) -> ModuleInfo<'a> {
    let mut info = ModuleInfo {
        values: HashMap::new(),
        functions: HashMap::new(),
        dom_sanitizer_types: HashSet::new(),
        activated_route_types: HashSet::new(),
        imports_angular_dom_sanitizer: false,
        imports_nosql: false,
        webauthn_verify_fns: HashSet::new(),
        webauthn_namespaces: HashSet::new(),
        relative_imports: HashMap::new(),
        local_weak_hash_fns: auth_nosql::collect_same_file_weak_hash_fns(source, root),
    };

    let mut cursor = root.walk();
    for stmt in root.named_children(&mut cursor) {
        match stmt.kind() {
            "import_statement" => collect_import(source, stmt, &mut info),
            "function_declaration" | "generator_function_declaration" => {
                if let Some(name) = child_by_field(stmt, "name") {
                    info.functions
                        .insert(expr_text(source, name).to_string(), stmt);
                }
            }
            "lexical_declaration" | "variable_declaration" => {
                collect_top_level_decl(source, stmt, &mut info);
            }
            "export_statement" => {
                let mut c = stmt.walk();
                for child in stmt.named_children(&mut c) {
                    match child.kind() {
                        "function_declaration" | "generator_function_declaration" => {
                            if let Some(name) = child_by_field(child, "name") {
                                info.functions
                                    .insert(expr_text(source, name).to_string(), child);
                            }
                        }
                        "lexical_declaration" | "variable_declaration" => {
                            collect_top_level_decl(source, child, &mut info);
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    info
}

fn collect_import<'a>(source: &'a str, stmt: Node<'a>, info: &mut ModuleInfo<'a>) {
    // Ignore `import type ...` for runtime bindings, though Angular DI types may use `import { type ... }`
    // or regular imports; check package name first.
    let Some(src_node) = child_by_field(stmt, "source") else {
        // Also handle TS `import x = require('pkg')`
        let mut cursor = stmt.walk();
        for child in stmt.named_children(&mut cursor) {
            if child.kind() == "import_require_clause" {
                let mut c2 = child.walk();
                let children: Vec<Node<'a>> = child.named_children(&mut c2).collect();
                if children.len() >= 2 {
                    let local = expr_text(source, children[0]);
                    if let Some(pkg) = extract_string_literal(source, children[1]) {
                        let val = package_default_value(&pkg);
                        if val.kind != ValueKind::Unknown {
                            info.values.insert(local.to_string(), val);
                        }
                    }
                }
            }
        }
        return;
    };
    let Some(pkg) = extract_string_literal(source, src_node) else {
        return;
    };
    let stmt_text = expr_text(source, stmt);
    let is_type_only_stmt = stmt_text.trim_start().starts_with("import type ");

    if auth_nosql::is_nosql_module_specifier(&pkg) {
        info.imports_nosql = true;
    }

    let mut cursor = stmt.walk();
    for child in stmt.named_children(&mut cursor) {
        if child.kind() != "import_clause" {
            continue;
        }
        let mut ic = child.walk();
        for part in child.named_children(&mut ic) {
            match part.kind() {
                "identifier" if !is_type_only_stmt => {
                    let local = expr_text(source, part);
                    if pkg == "@simplewebauthn/server" {
                        info.webauthn_namespaces.insert(local.to_string());
                    }
                    if pkg.starts_with("./") || pkg.starts_with("../") {
                        info.relative_imports.insert(
                            local.to_string(),
                            auth_nosql::RelativeImport::Namespace(pkg.clone()),
                        );
                    }
                    let val = package_default_value(&pkg);
                    if val.kind != ValueKind::Unknown {
                        info.values.insert(local.to_string(), val);
                    }
                }
                "namespace_import" if !is_type_only_stmt => {
                    let mut nc = part.walk();
                    let found = part
                        .named_children(&mut nc)
                        .find(|n| n.kind() == "identifier");
                    if let Some(id) = found {
                        let local = expr_text(source, id);
                        if pkg == "@simplewebauthn/server" {
                            info.webauthn_namespaces.insert(local.to_string());
                        }
                        if pkg.starts_with("./") || pkg.starts_with("../") {
                            info.relative_imports.insert(
                                local.to_string(),
                                auth_nosql::RelativeImport::Namespace(pkg.clone()),
                            );
                        }
                        let val = package_namespace_value(&pkg);
                        if val.kind != ValueKind::Unknown {
                            info.values.insert(local.to_string(), val);
                        }
                    }
                }
                "named_imports" => {
                    let mut nc = part.walk();
                    for spec in part.named_children(&mut nc) {
                        if spec.kind() != "import_specifier" {
                            continue;
                        }
                        let Some(orig_node) = child_by_field(spec, "name") else {
                            continue;
                        };
                        let orig = expr_text(source, orig_node);
                        let local = child_by_field(spec, "alias")
                            .map(|a| expr_text(source, a))
                            .unwrap_or(orig);
                        if pkg == "@angular/platform-browser" && orig == "DomSanitizer" {
                            info.dom_sanitizer_types.insert(local.to_string());
                            info.imports_angular_dom_sanitizer = true;
                        }
                        if pkg == "@angular/router" && orig == "ActivatedRoute" {
                            info.activated_route_types.insert(local.to_string());
                        }
                        if pkg == "@simplewebauthn/server"
                            && matches!(
                                orig,
                                "verifyAuthenticationResponse" | "verifyRegistrationResponse"
                            )
                        {
                            info.webauthn_verify_fns.insert(local.to_string());
                        }
                        if !is_type_only_stmt {
                            if pkg.starts_with("./") || pkg.starts_with("../") {
                                info.relative_imports.insert(
                                    local.to_string(),
                                    auth_nosql::RelativeImport::Named(
                                        pkg.clone(),
                                        orig.to_string(),
                                    ),
                                );
                            }
                            let val = package_named_value(&pkg, orig);
                            if val.kind != ValueKind::Unknown {
                                info.values.insert(local.to_string(), val);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

fn collect_top_level_decl<'a>(source: &'a str, decl: Node<'a>, info: &mut ModuleInfo<'a>) {
    let mut cursor = decl.walk();
    for child in decl.named_children(&mut cursor) {
        if child.kind() != "variable_declarator" {
            continue;
        }
        let (Some(name_node), Some(val_node)) = (
            child_by_field(child, "name"),
            child_by_field(child, "value"),
        ) else {
            continue;
        };
        let inner = strip_parens_and_ts(val_node);

        // Save top-level function expressions / arrow functions by name for keyGenerator resolution.
        if name_node.kind() == "identifier"
            && matches!(inner.kind(), "arrow_function" | "function_expression")
        {
            info.functions
                .insert(expr_text(source, name_node).to_string(), inner);
        }

        // CJS require(...)
        if inner.kind() == "call_expression" {
            if let Some(req_fn) = child_by_field(inner, "function") {
                if expr_text(source, strip_parens_and_ts(req_fn)) == "require" {
                    let args = call_arguments(inner);
                    if let Some(&first) = args.first() {
                        if let Some(pkg) = extract_string_literal(source, first) {
                            bind_cjs_require(source, name_node, &pkg, info);
                            continue;
                        }
                    }
                }
            }
        }

        // Top-level constant string, safe regex, or URL allowlist
        if name_node.kind() == "identifier" {
            let name = expr_text(source, name_node).to_string();
            if let Some(s) = extract_string_literal(source, inner) {
                let mut value = Value::constant_str(s);
                if decl.child(0).is_some_and(|k| k.kind() == "const") {
                    value.config = xml_jwt::config(source, inner, &info.values);
                }
                info.values.insert(name, value);
            } else if inner.kind() == "regex" {
                let v = regex_literal_value(source, inner);
                if v.kind != ValueKind::Unknown {
                    info.values.insert(name, v);
                }
            } else if inner.kind() == "new_expression"
                && child_by_field(inner, "constructor")
                    .is_some_and(|c| expr_text(source, strip_parens_and_ts(c)) == "RegExp")
            {
                let args = call_arguments(inner);
                if args
                    .first()
                    .and_then(|&a| extract_string_literal(source, a))
                    .is_some_and(|p| is_strict_safe_full_match_regex(&p))
                {
                    info.values.insert(name, Value::kind(ValueKind::SafeRegex));
                }
            } else if let Some(kind) = static_allowlist_kind(source, inner) {
                info.values.insert(name, Value::kind(kind));
            }
        }
    }
}

fn bind_cjs_require(source: &str, name_node: Node<'_>, pkg: &str, info: &mut ModuleInfo<'_>) {
    if auth_nosql::is_nosql_module_specifier(pkg) {
        info.imports_nosql = true;
    }
    match name_node.kind() {
        "identifier" => {
            let local = expr_text(source, name_node);
            if pkg == "@simplewebauthn/server" {
                info.webauthn_namespaces.insert(local.to_string());
            }
            if pkg.starts_with("./") || pkg.starts_with("../") {
                info.relative_imports.insert(
                    local.to_string(),
                    auth_nosql::RelativeImport::Namespace(pkg.to_string()),
                );
            }
            let val = package_default_value(pkg);
            if val.kind != ValueKind::Unknown {
                info.values.insert(local.to_string(), val);
            }
        }
        "object_pattern" => {
            let mut cursor = name_node.walk();
            for child in name_node.named_children(&mut cursor) {
                match child.kind() {
                    "shorthand_property_identifier_pattern" => {
                        let key = expr_text(source, child);
                        if pkg == "@simplewebauthn/server"
                            && matches!(
                                key,
                                "verifyAuthenticationResponse" | "verifyRegistrationResponse"
                            )
                        {
                            info.webauthn_verify_fns.insert(key.to_string());
                        }
                        if pkg.starts_with("./") || pkg.starts_with("../") {
                            info.relative_imports.insert(
                                key.to_string(),
                                auth_nosql::RelativeImport::Named(pkg.to_string(), key.to_string()),
                            );
                        }
                        let val = package_named_value(pkg, key);
                        if val.kind != ValueKind::Unknown {
                            info.values.insert(key.to_string(), val);
                        }
                    }
                    "pair_pattern" => {
                        if let (Some(k), Some(v)) =
                            (child_by_field(child, "key"), child_by_field(child, "value"))
                        {
                            if v.kind() == "identifier" {
                                let orig = expr_text(source, k);
                                let local = expr_text(source, v);
                                if pkg == "@simplewebauthn/server"
                                    && matches!(
                                        orig,
                                        "verifyAuthenticationResponse"
                                            | "verifyRegistrationResponse"
                                    )
                                {
                                    info.webauthn_verify_fns.insert(local.to_string());
                                }
                                if pkg.starts_with("./") || pkg.starts_with("../") {
                                    info.relative_imports.insert(
                                        local.to_string(),
                                        auth_nosql::RelativeImport::Named(
                                            pkg.to_string(),
                                            orig.to_string(),
                                        ),
                                    );
                                }
                                let val = package_named_value(pkg, orig);
                                if val.kind != ValueKind::Unknown {
                                    info.values.insert(local.to_string(), val);
                                }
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

fn static_allowlist_kind(source: &str, node: Node<'_>) -> Option<ValueKind> {
    let arr = match node.kind() {
        "array" => node,
        "new_expression" => {
            let ctor = child_by_field(node, "constructor")
                .map(|n| expr_text(source, strip_parens_and_ts(n)))?;
            if ctor != "Set" {
                return None;
            }
            let args = call_arguments(node);
            let first = strip_parens_and_ts(*args.first()?);
            if first.kind() != "array" {
                return None;
            }
            first
        }
        _ => return None,
    };
    let mut cursor = arr.walk();
    let mut total = 0_usize;
    let mut urls = 0_usize;
    for child in arr.named_children(&mut cursor) {
        if child.kind() == "comment" {
            continue;
        }
        let s = extract_string_literal(source, child)?;
        total += 1;
        if rules::is_http_url_literal(&s) {
            urls += 1;
        }
    }
    if total == 0 {
        return None;
    }
    if urls == total {
        Some(ValueKind::UrlAllowlist)
    } else {
        Some(ValueKind::ConstantAllowlist)
    }
}

fn package_default_value(pkg: &str) -> Value {
    match pkg {
        "serve-index" => Value::kind(ValueKind::ServeIndexFn),
        "express-rate-limit" | "express-slow-down" => Value::kind(ValueKind::RateLimitFn),
        "crypto" | "node:crypto" => Value::kind(ValueKind::CryptoNs),
        "child_process" | "node:child_process" => Value::kind(ValueKind::ChildProcessNs),
        "jsonwebtoken" => Value::kind(ValueKind::JwtNs),
        "vm" | "node:vm" => Value::kind(ValueKind::VmNs),
        "sequelize" | "knex" | "pg" | "mysql" | "mysql2" | "mysql2/promise" | "sqlite3"
        | "better-sqlite3" | "typeorm" | "@prisma/client" | "mssql" => {
            Value::kind(ValueKind::SqlClient)
        }
        _ => Value::default(),
    }
}

fn package_namespace_value(pkg: &str) -> Value {
    match pkg {
        "serve-index" => Value::kind(ValueKind::ServeIndexNs),
        "express-rate-limit" | "express-slow-down" => Value::kind(ValueKind::RateLimitNs),
        _ => package_default_value(pkg),
    }
}

fn package_named_value(pkg: &str, orig: &str) -> Value {
    match (pkg, orig) {
        ("serve-index", "default") => Value::kind(ValueKind::ServeIndexFn),
        ("express-rate-limit", "rateLimit" | "default")
        | ("express-slow-down", "slowDown" | "default") => Value::kind(ValueKind::RateLimitFn),
        ("crypto" | "node:crypto", "createHash") => Value::kind(ValueKind::CreateHashFn),
        ("child_process" | "node:child_process", "exec" | "execSync") => {
            Value::kind(ValueKind::ChildProcessExecFn)
        }
        (
            "child_process" | "node:child_process",
            "spawn" | "spawnSync" | "execFile" | "execFileSync",
        ) => Value::kind(ValueKind::ChildProcessSpawnFn),
        (
            "vm" | "node:vm",
            "runInContext" | "runInNewContext" | "runInThisContext" | "compileFunction",
        ) => Value::kind(ValueKind::VmRunFn),
        ("jsonwebtoken", "verify") => Value::kind(ValueKind::JwtVerifyFn),
        ("vm" | "node:vm", "Script") => Value::kind(ValueKind::VmScriptCtor),
        _ => Value::default(),
    }
}

fn eval_new_result(ctor: &str, arg_vals: &[Value]) -> Value {
    match ctor {
        "Set" => match arg_vals.first().map(|v| v.kind) {
            Some(ValueKind::UrlAllowlist) => Value::kind(ValueKind::UrlAllowlist),
            Some(ValueKind::ConstantAllowlist) => Value::kind(ValueKind::ConstantAllowlist),
            _ => Value::default(),
        },
        "ObjectId" | "Types.ObjectId" | "mongoose.Types.ObjectId" => Value::safe(),
        "RegExp" => {
            if arg_vals
                .first()
                .and_then(|v| v.constant.as_deref())
                .is_some_and(is_strict_safe_full_match_regex)
            {
                Value::kind(ValueKind::SafeRegex)
            } else {
                Value::default()
            }
        }
        "URLSearchParams" => {
            let arg0 = arg_vals.first();
            Value {
                kind: ValueKind::UrlSearchParams,
                tainted_browser: arg0.is_some_and(|v| v.tainted_browser),
                tainted_http: arg0.is_some_and(|v| v.tainted_http),
                ..Value::default()
            }
        }
        "Sequelize" | "Pool" | "Client" | "Database" => Value::kind(ValueKind::SqlClient),
        _ => Value::default(),
    }
}

fn combine_binary(op: &str, left: &Value, right: &Value) -> Value {
    match op {
        "+" => {
            let constant = match (&left.constant, &right.constant) {
                (Some(a), Some(b)) if a.len() + b.len() <= MAX_CONST_LEN => {
                    let mut s = String::with_capacity(a.len() + b.len());
                    s.push_str(a);
                    s.push_str(b);
                    Some(s)
                }
                _ => None,
            };
            let mut joined_static = String::new();
            if let Some(ref a) = left.constant {
                joined_static.push_str(a);
            }
            joined_static.push(' ');
            if let Some(ref b) = right.constant {
                joined_static.push_str(b);
            }
            Value {
                tainted_http: left.tainted_http || right.tainted_http,
                tainted_browser: left.tainted_browser || right.tainted_browser,
                has_sql_clause: left.has_sql_clause
                    || right.has_sql_clause
                    || rules::has_sql_statement_syntax(&joined_static),
                constant,
                ..Value::default()
            }
        }
        "||" | "??" => left.merge(right),
        "&&" => right.clone(),
        "-" | "*" | "/" | "%" | "**" | "|" | "&" | "^" | "<<" | ">>" | ">>>" | "===" | "!=="
        | "==" | "!=" | "<" | "<=" | ">" | ">=" | "instanceof" | "in" => Value::safe(),
        _ => left.merge(right),
    }
}

fn merge_envs(a: &Env, b: &Env) -> Env {
    let mut out = HashMap::with_capacity(a.len().max(b.len()));
    for (k, va) in a {
        match b.get(k) {
            Some(vb) => {
                out.insert(k.clone(), va.merge(vb));
            }
            None => {
                // Dotted-path entries are guard narrowings; a narrowing that only held on one
                // branch must not leak past the join point.
                if !k.contains('.') {
                    out.insert(k.clone(), va.clone());
                }
            }
        }
    }
    for (k, vb) in b {
        if !out.contains_key(k) && !k.contains('.') {
            out.insert(k.clone(), vb.clone());
        }
    }
    out
}

fn collect_assigned_idents(source: &str, root: Node<'_>) -> HashSet<String> {
    let mut out = HashSet::new();
    let mut stack = vec![root];
    let mut seen = 0;
    while let Some(node) = stack.pop() {
        seen += 1;
        if seen > 2_048 {
            break;
        }
        match node.kind() {
            "assignment_expression" | "augmented_assignment_expression" => {
                if let Some(left) = child_by_field(node, "left") {
                    collect_pattern_idents(source, left, &mut out);
                }
            }
            "update_expression" => {
                if let Some(arg) = child_by_field(node, "argument") {
                    collect_pattern_idents(source, arg, &mut out);
                }
            }
            _ => {}
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            stack.push(child);
        }
    }
    out
}

fn collect_pattern_idents(source: &str, node: Node<'_>, out: &mut HashSet<String>) {
    match node.kind() {
        "identifier" | "shorthand_property_identifier_pattern" => {
            out.insert(expr_text(source, node).to_string());
        }
        "object_pattern" | "array_pattern" | "rest_pattern" => {
            let mut cursor = node.walk();
            for c in node.named_children(&mut cursor) {
                collect_pattern_idents(source, c, out);
            }
        }
        "pair_pattern" => {
            if let Some(v) = child_by_field(node, "value") {
                collect_pattern_idents(source, v, out);
            }
        }
        "assignment_pattern" | "object_assignment_pattern" => {
            if let Some(l) = child_by_field(node, "left") {
                collect_pattern_idents(source, l, out);
            }
        }
        _ => {}
    }
}

fn invalidate_constants(env: &mut Env, assigned: &HashSet<String>) {
    for name in assigned {
        if let Some(v) = env.get_mut(name) {
            v.constant = None;
        }
    }
}

fn nestjs_param_decorator(source: &str, param: Node<'_>) -> Option<Value> {
    let mut cursor = param.walk();
    for child in param.named_children(&mut cursor) {
        if child.kind() != "decorator" {
            continue;
        }
        let text = expr_text(source, child);
        let name = text
            .trim_start_matches('@')
            .split(['(', '.', '<', ' '])
            .next()
            .unwrap_or("");
        match name {
            "Body" | "Query" => return Some(Value::http_raw_input()),
            "Param" | "Headers" => return Some(Value::http_tainted()),
            "Req" | "Request" => return Some(Value::kind(ValueKind::HttpRequest)),
            _ => {}
        }
    }
    None
}

fn has_accessibility_or_readonly(source: &str, param: Node<'_>) -> bool {
    let mut cursor = param.walk();
    for child in param.children(&mut cursor) {
        if child.kind() == "accessibility_modifier" || expr_text(source, child) == "readonly" {
            return true;
        }
    }
    false
}

fn param_ident_name<'a>(source: &'a str, param: Node<'a>) -> Option<&'a str> {
    let pat = child_by_field(param, "pattern").or_else(|| child_by_field(param, "name"))?;
    (pat.kind() == "identifier").then(|| expr_text(source, pat))
}

fn is_response_type(source: &str, ty: Node<'_>) -> bool {
    type_identifiers(expr_text(source, ty))
        .into_iter()
        .any(|id| {
            matches!(
                id,
                "Response"
                    | "FastifyReply"
                    | "ServerResponse"
                    | "NextApiResponse"
                    | "NextResponse"
                    | "HttpResponse"
            )
        })
}

fn type_identifiers(text: &str) -> Vec<&str> {
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '$')
        .filter(|s| !s.is_empty())
        .collect()
}

fn is_typeof(source: &str, node: Node<'_>) -> bool {
    node.kind() == "unary_expression"
        && child_by_field(node, "operator").is_some_and(|op| expr_text(source, op) == "typeof")
}

/// Returns a canonical dotted key (`id` or `req.body.id`) for an identifier or pure member chain.
fn dotted_expr_key(source: &str, node: Node<'_>) -> Option<String> {
    let inner = strip_parens_and_ts(node);
    match inner.kind() {
        "identifier" => Some(expr_text(source, inner).to_string()),
        "member_expression" => {
            let obj = child_by_field(inner, "object")?;
            let prop = member_property_name(source, inner)?;
            let mut prefix = dotted_expr_key(source, obj)?;
            if prefix.len() + 1 + prop.len() > 128 {
                return None;
            }
            prefix.push('.');
            prefix.push_str(prop);
            Some(prefix)
        }
        _ => None,
    }
}

fn parse_nonneg_int_literal(source: &str, node: Node<'_>) -> Option<usize> {
    let inner = strip_parens_and_ts(node);
    if inner.kind() != "number" {
        return None;
    }
    let text = expr_text(source, inner).replace('_', "");
    text.parse::<usize>().ok()
}

pub(super) fn node_line(node: Node<'_>) -> usize {
    node.start_position().row + 1
}

pub(super) fn expr_text<'a>(source: &'a str, node: Node<'_>) -> &'a str {
    source.get(node.byte_range()).unwrap_or("")
}

pub(super) fn child_by_field<'a>(node: Node<'a>, field: &str) -> Option<Node<'a>> {
    node.child_by_field_name(field)
}

pub(super) fn strip_parens_and_ts(mut node: Node<'_>) -> Node<'_> {
    loop {
        match node.kind() {
            "parenthesized_expression"
            | "as_expression"
            | "satisfies_expression"
            | "non_null_expression"
            | "await_expression"
            | "type_assertion" => {
                if let Some(expr) = node.child_by_field_name("expression") {
                    node = expr;
                } else {
                    let mut cursor = node.walk();
                    let next = node.named_children(&mut cursor).find(|c| {
                        !matches!(
                            c.kind(),
                            "comment"
                                | "type_annotation"
                                | "type_identifier"
                                | "predefined_type"
                                | "generic_type"
                                | "union_type"
                                | "intersection_type"
                                | "array_type"
                                | "object_type"
                                | "type_arguments"
                        )
                    });
                    if let Some(next) = next {
                        node = next;
                    } else {
                        return node;
                    }
                }
            }
            _ => return node,
        }
    }
}

pub(super) fn member_property_name<'a>(source: &'a str, member: Node<'a>) -> Option<&'a str> {
    let prop = child_by_field(member, "property")?;
    Some(expr_text(source, prop))
}

pub(super) fn call_arguments(call: Node<'_>) -> Vec<Node<'_>> {
    let Some(args) = child_by_field(call, "arguments") else {
        return Vec::new();
    };
    if args.kind() != "arguments" {
        return Vec::new();
    }
    let mut cursor = args.walk();
    args.named_children(&mut cursor)
        .filter(|n| n.kind() != "comment")
        .collect()
}

fn first_code_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    let found = node
        .named_children(&mut cursor)
        .find(|n| n.kind() != "comment");
    found
}

/// Extracts the unquoted contents of a simple single/double-quoted or static template string literal.
pub(super) fn extract_string_literal(source: &str, node: Node<'_>) -> Option<String> {
    let inner = strip_parens_and_ts(node);
    match inner.kind() {
        "string" => {
            let raw = expr_text(source, inner);
            if raw.len() >= 2
                && ((raw.starts_with('\'') && raw.ends_with('\''))
                    || (raw.starts_with('"') && raw.ends_with('"')))
            {
                Some(raw[1..raw.len() - 1].to_string())
            } else {
                None
            }
        }
        "template_string" => {
            let mut out = String::new();
            let mut cursor = inner.walk();
            for child in inner.named_children(&mut cursor) {
                match child.kind() {
                    "string_fragment" | "escape_sequence" => {
                        out.push_str(expr_text(source, child));
                    }
                    "template_substitution" => return None,
                    _ => {}
                }
            }
            Some(out)
        }
        _ => None,
    }
}

/// Returns true if `node` sits directly inside a test assertion (`assert(...)`, `expect(...)`).
pub(super) fn is_within_test_assertion(source: &str, mut node: Node<'_>) -> bool {
    let mut steps = 0;
    while let Some(parent) = node.parent() {
        steps += 1;
        if steps > 12 {
            break;
        }
        if parent.kind() == "call_expression" {
            if let Some(callee) = child_by_field(parent, "function") {
                let text = expr_text(source, strip_parens_and_ts(callee));
                let head = text.split('.').next().unwrap_or("");
                if matches!(head, "assert" | "expect") {
                    return true;
                }
            }
        }
        node = parent;
    }
    false
}

/// Returns true if `value` represents an object literal with a tainted NoSQL filter property.
fn value_has_tainted_filter_prop(value: &Value) -> bool {
    value.props.as_ref().is_some_and(|props| {
        props.iter().any(|(k, v)| {
            (k == "$where" && v.tainted_http)
                || (matches!(k.as_str(), "$or" | "$and" | "$nor") && v.tainted_raw_obj)
                || (!k.starts_with('$') && v.tainted_raw_obj)
        })
    })
}

/// Evaluates a regex literal AST node (`/pattern/flags`), returning `ValueKind::SafeRegex` when it
/// is an anchored full-match allowlist over safe non-metacharacters (without the multiline `m` flag).
fn regex_literal_value(source: &str, node: Node<'_>) -> Value {
    let text = expr_text(source, node);
    let Some(rest) = text.strip_prefix('/') else {
        return Value::default();
    };
    let Some(end_slash) = rest.rfind('/') else {
        return Value::default();
    };
    let pattern = &rest[..end_slash];
    let flags = &rest[end_slash + 1..];
    // Multiline `m` allows `^`/`$` to match interior newlines, defeating full-string anchoring.
    if flags.contains('m') {
        return Value::default();
    }
    if is_strict_safe_full_match_regex(pattern) {
        Value::kind(ValueKind::SafeRegex)
    } else {
        Value::default()
    }
}

/// Returns true if `pattern` is anchored (`^...$`) with no top-level alternation and only matches
/// safe non-shell/non-SQL/non-NoSQL-metacharacter classes (alphanumerics, `_`, `-`, `.`, `:`, `/`, `@`).
fn is_strict_safe_full_match_regex(pattern: &str) -> bool {
    let Some(inner) = pattern.strip_prefix('^').and_then(|s| s.strip_suffix('$')) else {
        return false;
    };
    if inner.is_empty() || inner.ends_with('\\') {
        return false;
    }
    let bytes = inner.as_bytes();
    let mut i = 0;
    let mut in_class = false;
    let mut paren_depth: usize = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_class {
            if b == b'\\' {
                i += 1;
                if i >= bytes.len() {
                    return false;
                }
                if !matches!(
                    bytes[i],
                    b'w' | b'd' | b'-' | b'.' | b'_' | b'/' | b':' | b'@' | b'+'
                ) {
                    return false;
                }
            } else if b == b']' {
                in_class = false;
            } else if b.is_ascii_alphanumeric()
                || matches!(b, b'-' | b'_' | b'.' | b':' | b'/' | b'@')
            {
                // safe literal inside [...]
            } else {
                return false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\\' => {
                i += 1;
                if i >= bytes.len() {
                    return false;
                }
                if !matches!(
                    bytes[i],
                    b'w' | b'd' | b'-' | b'.' | b'_' | b'/' | b':' | b'@' | b'+'
                ) {
                    return false;
                }
            }
            b'[' => {
                // Reject negated character classes `[^...]` since they allow metacharacters.
                if bytes.get(i + 1) == Some(&b'^') {
                    return false;
                }
                in_class = true;
            }
            b'(' => {
                paren_depth += 1;
                if bytes.get(i + 1) == Some(&b'?') {
                    if bytes.get(i + 2) == Some(&b':') {
                        i += 2;
                    } else {
                        return false;
                    }
                }
            }
            b')' => {
                if paren_depth == 0 {
                    return false;
                }
                paren_depth -= 1;
            }
            b'|' => {
                // Top-level alternation breaks `^...$` anchoring (e.g. `^a|b$`).
                if paren_depth == 0 {
                    return false;
                }
            }
            b'{' => {
                let Some(rel_close) = bytes[i + 1..].iter().position(|&c| c == b'}') else {
                    return false;
                };
                let quant = &bytes[i + 1..i + 1 + rel_close];
                if quant.is_empty() || !quant.iter().all(|c| c.is_ascii_digit() || *c == b',') {
                    return false;
                }
                i += 1 + rel_close;
            }
            b'+' | b'*' | b'?' => {}
            c if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b':' | b'/' | b'@') => {}
            _ => return false,
        }
        i += 1;
    }
    !in_class && paren_depth == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use tree_sitter::Parser;

    #[test]
    fn analyze_with_budget_fails_closed_when_step_or_depth_limit_exceeded() {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .unwrap();
        let src = r#"import type { Request, Response } from 'express'
export function f1() { return 1 + 2 }
export function f2() { return 3 + 4 }
export function handler(req: Request, res: Response, db: any) {
  db.query(`SELECT * FROM users WHERE id = '${req.query.id}'`)
}
"#;
        let tree = parser.parse(src, None).unwrap();
        // Normal budget finds the SQL injection.
        let mut helpers = HelperCache::default();
        let hits = analyze(src, tree.root_node(), None, None, &mut helpers).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule, TsRule::SqlInjection);

        // Tight step budget fails closed rather than silently returning 0 findings.
        let err = analyze_with_budget(
            src,
            tree.root_node(),
            None,
            None,
            &mut helpers,
            5,
            MAX_DEPTH,
        )
        .unwrap_err();
        assert!(err.to_string().contains("step or depth limit"), "{err}");

        // Tight depth budget fails closed as well.
        let err = analyze_with_budget(
            src,
            tree.root_node(),
            None,
            None,
            &mut helpers,
            MAX_STEPS,
            2,
        )
        .unwrap_err();
        assert!(err.to_string().contains("step or depth limit"), "{err}");
    }

    #[test]
    fn url_substring_lookahead_budget_exhaustion_fails_closed() {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .unwrap();
        let mut helpers = HelperCache::default();

        // Forward sink look-ahead exhausting the step budget must fail closed, never silently clean.
        let mut guard_src =
            String::from("export function signIn(returnTo: string, res: any, audit: any) {\n");
        guard_src.push_str("  if (!returnTo.includes('https://example.com')) { return }\n");
        for i in 0..80 {
            guard_src.push_str(&format!("  audit.log('step_{i}', returnTo.length)\n"));
        }
        guard_src.push_str("  res.redirect(returnTo)\n}\n");
        let guard_tree = parser.parse(&guard_src, None).unwrap();
        let hits = analyze(&guard_src, guard_tree.root_node(), None, None, &mut helpers).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule, TsRule::UrlSubstringCheck);
        // Tight budget reaches the URL check (~20 steps) then runs out during the forward sink scan.
        let err = analyze_with_budget(
            &guard_src,
            guard_tree.root_node(),
            None,
            None,
            &mut helpers,
            80,
            MAX_DEPTH,
        )
        .unwrap_err();
        assert!(err.to_string().contains("step or depth limit"), "{err}");

        // Same-file validator caller scan exhausting the step budget must also fail closed.
        let mut helper_src = String::from(
            "function isAllowed(u: string) { return u.includes('https://example.com') }\n",
        );
        for i in 0..80 {
            helper_src.push_str(&format!("function pad{i}() {{ return {i} }}\n"));
        }
        helper_src.push_str(
            "export function go(returnTo: string, res: any) { if (isAllowed(returnTo)) { res.redirect(returnTo) } }\n",
        );
        let helper_tree = parser.parse(&helper_src, None).unwrap();
        let hits = analyze(
            &helper_src,
            helper_tree.root_node(),
            None,
            None,
            &mut helpers,
        )
        .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule, TsRule::UrlSubstringCheck);
        let err = analyze_with_budget(
            &helper_src,
            helper_tree.root_node(),
            None,
            None,
            &mut helpers,
            80,
            MAX_DEPTH,
        )
        .unwrap_err();
        assert!(err.to_string().contains("step or depth limit"), "{err}");
    }

    #[test]
    fn webauthn_scan_budget_exhaustion_fails_closed() {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .unwrap();
        let mut helpers = HelperCache::default();

        // Build a handler with a large unguarded statement after verifyAuthenticationResponse.
        let mut body = String::from("export async function handler(req: any, res: any) {\n");
        body.push_str("  const v = await verifyAuthenticationResponse({ response: req.body })\n");
        body.push_str("  res.json({\n");
        for i in 0..80 {
            body.push_str(&format!("    k{i}: {i},\n"));
        }
        body.push_str("  })\n}\n");

        // Without the @simplewebauthn/server import, only the main AST pass runs; measure a tight
        // budget that suffices for the main pass alone.
        let plain_tree = parser.parse(&body, None).unwrap();
        let mut budget = 100usize;
        while analyze_with_budget(
            &body,
            plain_tree.root_node(),
            None,
            None,
            &mut helpers,
            budget,
            MAX_DEPTH,
        )
        .is_err()
        {
            budget += 20;
            assert!(budget < 5_000, "unexpectedly large main-pass budget");
        }

        // With the @simplewebauthn/server import, check_webauthn_block runs on the same AST and
        // charges the shared step budget, causing the exact same budget to fail closed.
        let with_import = format!(
            "import {{ verifyAuthenticationResponse }} from '@simplewebauthn/server'\n{body}"
        );
        let import_tree = parser.parse(&with_import, None).unwrap();
        let hits = analyze(
            &with_import,
            import_tree.root_node(),
            None,
            None,
            &mut helpers,
        )
        .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule, TsRule::WebAuthnUnverified);

        let err = analyze_with_budget(
            &with_import,
            import_tree.root_node(),
            None,
            None,
            &mut helpers,
            budget + 5,
            MAX_DEPTH,
        )
        .unwrap_err();
        assert!(err.to_string().contains("step or depth limit"), "{err}");
    }
}
