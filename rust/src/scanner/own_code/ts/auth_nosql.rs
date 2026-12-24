//! NoSQL injection, WebAuthn verification bypass, weak password hashing, command injection,
//! and dynamic code evaluation checks for TypeScript and JavaScript.

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
};

use tree_sitter::{Node, Parser};

use super::{
    call_arguments, child_by_field, expr_text, extract_string_literal, is_ts_or_js,
    member_property_name, strip_parens_and_ts, uses_tsx, Analyzer, Env, TsRule, Value, ValueKind,
};
use crate::scanner::input;

const MAX_HELPER_SOURCE: u64 = 1_048_576;

/// MongoDB / NeDB / MarsDB / Mongoose query methods whose first argument is a filter object.
const NOSQL_QUERY_METHODS: &[&str] = &[
    "find",
    "findOne",
    "findOneAndUpdate",
    "findOneAndDelete",
    "findOneAndRemove",
    "findOneAndReplace",
    "update",
    "updateOne",
    "updateMany",
    "deleteOne",
    "deleteMany",
    "remove",
    "count",
    "countDocuments",
    "replaceOne",
];

/// Fast, unsalted digest algorithms unsuitable for password hashing (CWE-916).
const FAST_HASH_ALGORITHMS: &[&str] = &[
    "md4",
    "md5",
    "sha1",
    "sha-1",
    "ripemd160",
    "sha256",
    "sha-256",
    "sha512",
    "sha-512",
];

/// Shell executables for detecting shell-wrapped `spawn`/`execFile` command injection.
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

/// Database, ORM, repository, and password persistence methods that store or query a password field.
const CREDENTIAL_STORE_METHODS: &[&str] = &[
    "create",
    "createOne",
    "createMany",
    "insert",
    "insertOne",
    "insertMany",
    "bulkCreate",
    "save",
    "upsert",
    "update",
    "updateOne",
    "updateMany",
    "findOneAndUpdate",
    "replaceOne",
    "find",
    "findOne",
    "findFirst",
    "findUnique",
    "findMany",
    "findAll",
    "where",
    "andWhere",
    "hset",
    "put",
    "persist",
    "createUser",
    "saveUser",
    "updateUser",
    "updatePassword",
    "setPassword",
    "changePassword",
    "resetPassword",
];

/// Relative module import tracked for bounded 1-hop helper inspection.
#[derive(Clone, Debug)]
pub(super) enum RelativeImport {
    Namespace(String),
    Named(String, String),
}

/// Per-scan cache mapping canonical helper file path -> (exported name -> hashed parameter index)
/// for exported functions that directly return a fast unsalted `crypto.createHash(...)` digest.
#[derive(Default)]
pub(in crate::scanner::own_code) struct HelperCache {
    files: HashMap<PathBuf, HashMap<String, usize>>,
}

impl HelperCache {
    /// Returns the hashed parameter index if `export_name` exported by the module referenced by
    /// `specifier` (relative to `current_file`, staying inside `scan_root`) directly returns a
    /// fast unsalted `crypto.createHash` digest of that parameter.
    pub(super) fn weak_hash_export_param(
        &mut self,
        scan_root: Option<&Path>,
        current_file: Option<&Path>,
        specifier: &str,
        export_name: &str,
    ) -> Option<usize> {
        let (Some(root), Some(cur)) = (scan_root, current_file) else {
            return None;
        };
        let target = resolve_local_module(root, cur, specifier)?;
        if let Some(exports) = self.files.get(&target) {
            return exports.get(export_name).copied();
        }
        let exports = parse_weak_hash_exports(root, &target);
        let hit = exports.get(export_name).copied();
        self.files.insert(target, exports);
        hit
    }
}

fn with_appended_ext(base: &Path, ext: &str) -> PathBuf {
    let mut s = base.as_os_str().to_os_string();
    s.push(ext);
    PathBuf::from(s)
}

/// Resolves a relative JS/TS import specifier strictly inside `scan_root` without following symlinks.
fn resolve_local_module(scan_root: &Path, current_file: &Path, specifier: &str) -> Option<PathBuf> {
    if !specifier.starts_with("./") && !specifier.starts_with("../") {
        return None;
    }
    let dir = current_file.parent()?;
    let base = dir.join(specifier);
    let candidates = [
        base.clone(),
        with_appended_ext(&base, ".ts"),
        with_appended_ext(&base, ".mts"),
        with_appended_ext(&base, ".cts"),
        with_appended_ext(&base, ".js"),
        with_appended_ext(&base, ".mjs"),
        with_appended_ext(&base, ".cjs"),
        base.join("index.ts"),
        base.join("index.js"),
    ];
    let abs_root = input::absolute(scan_root).ok()?;
    for cand in candidates {
        if !cand.is_file() || !is_ts_or_js(&cand) {
            continue;
        }
        let Ok(abs) = input::absolute(&cand) else {
            continue;
        };
        if abs.starts_with(&abs_root) {
            return Some(abs);
        }
    }
    None
}

/// Collects same-file top-level functions that directly return a fast `crypto.createHash` digest
/// of one of their parameters (mapped as `fn_name -> param_index`).
pub(super) fn collect_same_file_weak_hash_fns(
    source: &str,
    root: Node<'_>,
) -> HashMap<String, usize> {
    let mut crypto_ns = HashSet::new();
    let mut create_hash_fns = HashSet::new();
    collect_crypto_bindings(source, root, &mut crypto_ns, &mut create_hash_fns);
    if crypto_ns.is_empty() && create_hash_fns.is_empty() {
        return HashMap::new();
    }
    collect_local_fast_hash_fns(source, root, &crypto_ns, &create_hash_fns)
}

/// Parses one local helper module and returns exported function names mapped to the parameter
/// index that is hashed and directly returned as a fast unsalted `crypto.createHash` digest.
fn parse_weak_hash_exports(scan_root: &Path, path: &Path) -> HashMap<String, usize> {
    let mut out = HashMap::new();
    let Ok(bytes) = input::read_regular(path, Some(scan_root), MAX_HELPER_SOURCE, false) else {
        return out;
    };
    let Ok(source) = std::str::from_utf8(&bytes) else {
        return out;
    };
    let mut parser = Parser::new();
    let lang = if uses_tsx(path) {
        tree_sitter_typescript::LANGUAGE_TSX
    } else {
        tree_sitter_typescript::LANGUAGE_TYPESCRIPT
    };
    if parser.set_language(&lang.into()).is_err() {
        return out;
    }
    let Ok((source, tree)) = super::parse(&mut parser, source) else {
        return out;
    };
    let source = source.as_ref();
    let root = tree.root_node();

    let mut crypto_ns = HashSet::new();
    let mut create_hash_fns = HashSet::new();
    collect_crypto_bindings(source, root, &mut crypto_ns, &mut create_hash_fns);
    if crypto_ns.is_empty() && create_hash_fns.is_empty() {
        return out;
    }

    let local_fns = collect_local_fast_hash_fns(source, root, &crypto_ns, &create_hash_fns);

    let mut cursor = root.walk();
    for stmt in root.named_children(&mut cursor) {
        match stmt.kind() {
            "export_statement" => {
                let is_default = expr_text(source, stmt)
                    .trim_start()
                    .starts_with("export default");
                let mut c = stmt.walk();
                for child in stmt.named_children(&mut c) {
                    match child.kind() {
                        "function_declaration" => {
                            if let Some(idx) = fn_returns_fast_hash_param(
                                source,
                                child,
                                &crypto_ns,
                                &create_hash_fns,
                            ) {
                                if is_default {
                                    out.insert("default".to_string(), idx);
                                }
                                if let Some(name) = child_by_field(child, "name") {
                                    out.insert(expr_text(source, name).to_string(), idx);
                                }
                            }
                        }
                        "arrow_function" | "function_expression" if is_default => {
                            if let Some(idx) = fn_returns_fast_hash_param(
                                source,
                                child,
                                &crypto_ns,
                                &create_hash_fns,
                            ) {
                                out.insert("default".to_string(), idx);
                            }
                        }
                        "identifier" if is_default => {
                            if let Some(&idx) = local_fns.get(expr_text(source, child)) {
                                out.insert("default".to_string(), idx);
                            }
                        }
                        "lexical_declaration" | "variable_declaration" => {
                            let mut vc = child.walk();
                            for decl in child.named_children(&mut vc) {
                                if decl.kind() == "variable_declarator" {
                                    if let (Some(name), Some(val)) = (
                                        child_by_field(decl, "name"),
                                        child_by_field(decl, "value"),
                                    ) {
                                        let inner = strip_parens_and_ts(val);
                                        if name.kind() == "identifier"
                                            && matches!(
                                                inner.kind(),
                                                "arrow_function" | "function_expression"
                                            )
                                        {
                                            if let Some(idx) = fn_returns_fast_hash_param(
                                                source,
                                                inner,
                                                &crypto_ns,
                                                &create_hash_fns,
                                            ) {
                                                out.insert(
                                                    expr_text(source, name).to_string(),
                                                    idx,
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        "export_clause" => {
                            let mut ec = child.walk();
                            for spec in child.named_children(&mut ec) {
                                if spec.kind() == "export_specifier" {
                                    if let Some(orig) = child_by_field(spec, "name") {
                                        let orig_name = expr_text(source, orig);
                                        if let Some(&idx) = local_fns.get(orig_name) {
                                            let exported = child_by_field(spec, "alias")
                                                .map(|a| expr_text(source, a))
                                                .unwrap_or(orig_name);
                                            out.insert(exported.to_string(), idx);
                                        }
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            "expression_statement" => {
                // CJS `exports.hash = ...`, `module.exports.hash = ...`, `module.exports = { hash }`
                if let Some(expr) = stmt.named_child(0) {
                    if expr.kind() == "assignment_expression" {
                        if let (Some(left), Some(right)) =
                            (child_by_field(expr, "left"), child_by_field(expr, "right"))
                        {
                            let l = strip_parens_and_ts(left);
                            let r = strip_parens_and_ts(right);
                            let l_text = expr_text(source, l);
                            if l_text == "module.exports" {
                                match r.kind() {
                                    "object" => {
                                        let mut oc = r.walk();
                                        for entry in r.named_children(&mut oc) {
                                            match entry.kind() {
                                                "shorthand_property_identifier" => {
                                                    let name = expr_text(source, entry);
                                                    if let Some(&idx) = local_fns.get(name) {
                                                        out.insert(name.to_string(), idx);
                                                    }
                                                }
                                                "pair" => {
                                                    if let (Some(k), Some(v)) = (
                                                        child_by_field(entry, "key"),
                                                        child_by_field(entry, "value"),
                                                    ) {
                                                        let key = extract_string_literal(source, k)
                                                            .unwrap_or_else(|| {
                                                                expr_text(source, k).to_string()
                                                            });
                                                        let vi = strip_parens_and_ts(v);
                                                        if let Some(idx) = resolve_fn_export_idx(
                                                            source,
                                                            vi,
                                                            &local_fns,
                                                            &crypto_ns,
                                                            &create_hash_fns,
                                                        ) {
                                                            out.insert(key, idx);
                                                        }
                                                    }
                                                }
                                                _ => {}
                                            }
                                        }
                                    }
                                    _ => {
                                        if let Some(idx) = resolve_fn_export_idx(
                                            source,
                                            r,
                                            &local_fns,
                                            &crypto_ns,
                                            &create_hash_fns,
                                        ) {
                                            out.insert("default".to_string(), idx);
                                        }
                                    }
                                }
                            } else if l.kind() == "member_expression" {
                                let obj = child_by_field(l, "object")
                                    .map(|o| expr_text(source, o))
                                    .unwrap_or("");
                                if matches!(obj, "exports" | "module.exports") {
                                    if let Some(prop) = member_property_name(source, l) {
                                        if let Some(idx) = resolve_fn_export_idx(
                                            source,
                                            r,
                                            &local_fns,
                                            &crypto_ns,
                                            &create_hash_fns,
                                        ) {
                                            out.insert(prop.to_string(), idx);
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
    out
}

fn resolve_fn_export_idx(
    source: &str,
    node: Node<'_>,
    local_fns: &HashMap<String, usize>,
    crypto_ns: &HashSet<String>,
    create_hash_fns: &HashSet<String>,
) -> Option<usize> {
    match node.kind() {
        "identifier" => local_fns.get(expr_text(source, node)).copied(),
        "arrow_function" | "function_expression" => {
            fn_returns_fast_hash_param(source, node, crypto_ns, create_hash_fns)
        }
        _ => None,
    }
}

fn collect_local_fast_hash_fns(
    source: &str,
    root: Node<'_>,
    crypto_ns: &HashSet<String>,
    create_hash_fns: &HashSet<String>,
) -> HashMap<String, usize> {
    let mut out = HashMap::new();
    let mut cursor = root.walk();
    for stmt in root.named_children(&mut cursor) {
        collect_local_fast_hash_stmt(source, stmt, crypto_ns, create_hash_fns, &mut out);
    }
    out
}

fn collect_local_fast_hash_stmt(
    source: &str,
    stmt: Node<'_>,
    crypto_ns: &HashSet<String>,
    create_hash_fns: &HashSet<String>,
    out: &mut HashMap<String, usize>,
) {
    match stmt.kind() {
        "function_declaration" => {
            if let Some(name) = child_by_field(stmt, "name") {
                if let Some(idx) =
                    fn_returns_fast_hash_param(source, stmt, crypto_ns, create_hash_fns)
                {
                    out.insert(expr_text(source, name).to_string(), idx);
                }
            }
        }
        "lexical_declaration" | "variable_declaration" => {
            let mut vc = stmt.walk();
            for decl in stmt.named_children(&mut vc) {
                if decl.kind() == "variable_declarator" {
                    if let (Some(name), Some(val)) =
                        (child_by_field(decl, "name"), child_by_field(decl, "value"))
                    {
                        let inner = strip_parens_and_ts(val);
                        if name.kind() == "identifier"
                            && matches!(inner.kind(), "arrow_function" | "function_expression")
                        {
                            if let Some(idx) = fn_returns_fast_hash_param(
                                source,
                                inner,
                                crypto_ns,
                                create_hash_fns,
                            ) {
                                out.insert(expr_text(source, name).to_string(), idx);
                            }
                        }
                    }
                }
            }
        }
        "export_statement" => {
            let mut c = stmt.walk();
            for child in stmt.named_children(&mut c) {
                collect_local_fast_hash_stmt(source, child, crypto_ns, create_hash_fns, out);
            }
        }
        _ => {}
    }
}

fn collect_crypto_bindings(
    source: &str,
    root: Node<'_>,
    crypto_ns: &mut HashSet<String>,
    create_hash_fns: &mut HashSet<String>,
) {
    let mut cursor = root.walk();
    for stmt in root.named_children(&mut cursor) {
        if stmt.kind() == "import_statement" {
            let Some(src) = child_by_field(stmt, "source") else {
                continue;
            };
            let Some(pkg) = extract_string_literal(source, src) else {
                continue;
            };
            if !matches!(pkg.as_str(), "crypto" | "node:crypto") {
                continue;
            }
            let mut c = stmt.walk();
            for child in stmt.named_children(&mut c) {
                if child.kind() != "import_clause" {
                    continue;
                }
                let mut ic = child.walk();
                for part in child.named_children(&mut ic) {
                    match part.kind() {
                        "identifier" => {
                            crypto_ns.insert(expr_text(source, part).to_string());
                        }
                        "namespace_import" => {
                            let mut nc = part.walk();
                            let id = part
                                .named_children(&mut nc)
                                .find(|n| n.kind() == "identifier");
                            if let Some(id) = id {
                                crypto_ns.insert(expr_text(source, id).to_string());
                            }
                        }
                        "named_imports" => {
                            let mut nc = part.walk();
                            for spec in part.named_children(&mut nc) {
                                if spec.kind() == "import_specifier" {
                                    if let Some(orig) = child_by_field(spec, "name") {
                                        if expr_text(source, orig) == "createHash" {
                                            let local = child_by_field(spec, "alias")
                                                .map(|a| expr_text(source, a))
                                                .unwrap_or("createHash");
                                            create_hash_fns.insert(local.to_string());
                                        }
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        } else if matches!(stmt.kind(), "lexical_declaration" | "variable_declaration") {
            let mut c = stmt.walk();
            for decl in stmt.named_children(&mut c) {
                if decl.kind() != "variable_declarator" {
                    continue;
                }
                let (Some(name), Some(val)) =
                    (child_by_field(decl, "name"), child_by_field(decl, "value"))
                else {
                    continue;
                };
                let inner = strip_parens_and_ts(val);
                if inner.kind() == "call_expression"
                    && child_by_field(inner, "function")
                        .is_some_and(|f| expr_text(source, strip_parens_and_ts(f)) == "require")
                {
                    let args = call_arguments(inner);
                    if args
                        .first()
                        .and_then(|&a| extract_string_literal(source, a))
                        .is_some_and(|p| matches!(p.as_str(), "crypto" | "node:crypto"))
                    {
                        if name.kind() == "identifier" {
                            crypto_ns.insert(expr_text(source, name).to_string());
                        } else if name.kind() == "object_pattern" {
                            let mut pc = name.walk();
                            for p in name.named_children(&mut pc) {
                                if p.kind() == "shorthand_property_identifier_pattern"
                                    && expr_text(source, p) == "createHash"
                                {
                                    create_hash_fns.insert("createHash".to_string());
                                } else if p.kind() == "pair_pattern" {
                                    if let (Some(k), Some(v)) =
                                        (child_by_field(p, "key"), child_by_field(p, "value"))
                                    {
                                        if expr_text(source, k) == "createHash"
                                            && v.kind() == "identifier"
                                        {
                                            create_hash_fns
                                                .insert(expr_text(source, v).to_string());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn extract_func_param_names(source: &str, func: Node<'_>) -> Vec<String> {
    if let Some(param) = child_by_field(func, "parameter") {
        let p = strip_parens_and_ts(param);
        if p.kind() == "identifier" {
            return vec![expr_text(source, p).to_string()];
        }
        return Vec::new();
    }
    let Some(params) = child_by_field(func, "parameters") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut cursor = params.walk();
    for p in params.named_children(&mut cursor) {
        if !matches!(p.kind(), "required_parameter" | "optional_parameter") {
            continue;
        }
        let pat = child_by_field(p, "pattern").or_else(|| child_by_field(p, "name"));
        if let Some(pat) = pat {
            let inner = strip_parens_and_ts(pat);
            if inner.kind() == "identifier" {
                out.push(expr_text(source, inner).to_string());
            } else {
                out.push(String::new());
            }
        } else {
            out.push(String::new());
        }
    }
    out
}

/// Returns `Some(param_idx)` only when `func` directly returns a fast unsalted
/// `crypto.createHash(FAST_ALG).update(params[param_idx]).digest(...)` result without applying a
/// slow KDF or delegating to a worker/breach lookup.
fn fn_returns_fast_hash_param(
    source: &str,
    func: Node<'_>,
    crypto_ns: &HashSet<String>,
    create_hash_fns: &HashSet<String>,
) -> Option<usize> {
    let params = extract_func_param_names(source, func);
    if params.is_empty() {
        return None;
    }
    let body = child_by_field(func, "body")?;
    let lower_body = expr_text(source, body).to_ascii_lowercase();
    if lower_body.contains("scrypt")
        || lower_body.contains("pbkdf2")
        || lower_body.contains("bcrypt")
        || lower_body.contains("argon2")
    {
        return None;
    }

    if body.kind() != "statement_block" {
        return expr_fast_hash_digest_param_idx(
            source,
            body,
            &params,
            crypto_ns,
            create_hash_fns,
            &HashSet::new(),
            &HashMap::new(),
            &HashMap::new(),
        );
    }

    let mut hash_objs: HashSet<String> = HashSet::new();
    let mut hash_obj_param: HashMap<String, usize> = HashMap::new();
    let mut digest_vars: HashMap<String, usize> = HashMap::new();
    let mut steps = 0usize;
    scan_helper_block_for_return(
        source,
        body,
        &params,
        crypto_ns,
        create_hash_fns,
        &mut hash_objs,
        &mut hash_obj_param,
        &mut digest_vars,
        &mut steps,
    )
}

#[allow(clippy::too_many_arguments)]
fn scan_helper_block_for_return(
    source: &str,
    block: Node<'_>,
    params: &[String],
    crypto_ns: &HashSet<String>,
    create_hash_fns: &HashSet<String>,
    hash_objs: &mut HashSet<String>,
    hash_obj_param: &mut HashMap<String, usize>,
    digest_vars: &mut HashMap<String, usize>,
    steps: &mut usize,
) -> Option<usize> {
    let mut cursor = block.walk();
    for stmt in block.named_children(&mut cursor) {
        *steps += 1;
        if *steps > 65_536 {
            return None;
        }
        match stmt.kind() {
            "lexical_declaration" | "variable_declaration" => {
                let mut dc = stmt.walk();
                for decl in stmt.named_children(&mut dc) {
                    if decl.kind() != "variable_declarator" {
                        continue;
                    }
                    let (Some(name), Some(val)) =
                        (child_by_field(decl, "name"), child_by_field(decl, "value"))
                    else {
                        continue;
                    };
                    if name.kind() != "identifier" {
                        continue;
                    }
                    let var = expr_text(source, name).to_string();
                    if let Some(idx) = expr_fast_hash_digest_param_idx(
                        source,
                        val,
                        params,
                        crypto_ns,
                        create_hash_fns,
                        hash_objs,
                        hash_obj_param,
                        digest_vars,
                    ) {
                        digest_vars.insert(var, idx);
                    } else if let Some(idx) = expr_fast_hash_update_param_idx(
                        source,
                        val,
                        params,
                        crypto_ns,
                        create_hash_fns,
                        hash_objs,
                        hash_obj_param,
                    ) {
                        hash_objs.insert(var.clone());
                        hash_obj_param.insert(var, idx);
                    } else if is_fast_create_hash_call(source, val, crypto_ns, create_hash_fns) {
                        hash_objs.insert(var);
                    }
                }
            }
            "expression_statement" => {
                if let Some(expr) = stmt.named_child(0).map(strip_parens_and_ts) {
                    if expr.kind() == "assignment_expression" {
                        if let (Some(left), Some(right)) =
                            (child_by_field(expr, "left"), child_by_field(expr, "right"))
                        {
                            let l = strip_parens_and_ts(left);
                            if l.kind() == "identifier" {
                                let var = expr_text(source, l).to_string();
                                if let Some(idx) = expr_fast_hash_digest_param_idx(
                                    source,
                                    right,
                                    params,
                                    crypto_ns,
                                    create_hash_fns,
                                    hash_objs,
                                    hash_obj_param,
                                    digest_vars,
                                ) {
                                    digest_vars.insert(var, idx);
                                } else {
                                    digest_vars.remove(&var);
                                }
                            }
                        }
                    } else if expr.kind() == "call_expression" {
                        if let Some(callee) =
                            child_by_field(expr, "function").map(strip_parens_and_ts)
                        {
                            if callee.kind() == "member_expression"
                                && member_property_name(source, callee) == Some("update")
                            {
                                if let Some(obj) =
                                    child_by_field(callee, "object").map(strip_parens_and_ts)
                                {
                                    if obj.kind() == "identifier" {
                                        let obj_name = expr_text(source, obj);
                                        if hash_objs.contains(obj_name) {
                                            let args = call_arguments(expr);
                                            if let Some(idx) = args.first().and_then(|&a| {
                                                expr_matches_param_idx(source, a, params)
                                            }) {
                                                hash_obj_param.insert(obj_name.to_string(), idx);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            "return_statement" => {
                if let Some(ret) = stmt.named_child(0) {
                    if let Some(idx) = expr_fast_hash_digest_param_idx(
                        source,
                        ret,
                        params,
                        crypto_ns,
                        create_hash_fns,
                        hash_objs,
                        hash_obj_param,
                        digest_vars,
                    ) {
                        return Some(idx);
                    }
                }
            }
            "if_statement" => {
                if let Some(cons) = child_by_field(stmt, "consequence") {
                    if cons.kind() == "statement_block" {
                        if let Some(idx) = scan_helper_block_for_return(
                            source,
                            cons,
                            params,
                            crypto_ns,
                            create_hash_fns,
                            hash_objs,
                            hash_obj_param,
                            digest_vars,
                            steps,
                        ) {
                            return Some(idx);
                        }
                    } else if cons.kind() == "return_statement" {
                        if let Some(ret) = cons.named_child(0) {
                            if let Some(idx) = expr_fast_hash_digest_param_idx(
                                source,
                                ret,
                                params,
                                crypto_ns,
                                create_hash_fns,
                                hash_objs,
                                hash_obj_param,
                                digest_vars,
                            ) {
                                return Some(idx);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    None
}

fn is_fast_create_hash_call(
    source: &str,
    node: Node<'_>,
    crypto_ns: &HashSet<String>,
    create_hash_fns: &HashSet<String>,
) -> bool {
    let inner = strip_parens_and_ts(node);
    if inner.kind() != "call_expression" {
        return false;
    }
    let Some(callee) = child_by_field(inner, "function").map(strip_parens_and_ts) else {
        return false;
    };
    let is_create_hash = match callee.kind() {
        "identifier" => create_hash_fns.contains(expr_text(source, callee)),
        "member_expression" => {
            member_property_name(source, callee) == Some("createHash")
                && child_by_field(callee, "object")
                    .is_some_and(|o| crypto_ns.contains(expr_text(source, strip_parens_and_ts(o))))
        }
        _ => false,
    };
    if !is_create_hash {
        return false;
    }
    call_arguments(inner)
        .first()
        .and_then(|&a| extract_string_literal(source, a))
        .is_some_and(|alg| is_fast_hash_algorithm(&alg))
}

fn expr_matches_param_idx(source: &str, node: Node<'_>, params: &[String]) -> Option<usize> {
    let inner = strip_parens_and_ts(node);
    match inner.kind() {
        "identifier" => {
            let name = expr_text(source, inner);
            params.iter().position(|p| !p.is_empty() && p == name)
        }
        "binary_expression" => {
            let op = child_by_field(inner, "operator")
                .map(|n| expr_text(source, n))
                .unwrap_or("");
            if matches!(op, "||" | "??") {
                child_by_field(inner, "left")
                    .and_then(|l| expr_matches_param_idx(source, l, params))
            } else {
                None
            }
        }
        "call_expression" => {
            let callee = child_by_field(inner, "function").map(strip_parens_and_ts)?;
            let ctext = expr_text(source, callee);
            if matches!(ctext, "String" | "Buffer.from") {
                call_arguments(inner)
                    .first()
                    .and_then(|&a| expr_matches_param_idx(source, a, params))
            } else {
                None
            }
        }
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn expr_fast_hash_update_param_idx(
    source: &str,
    node: Node<'_>,
    params: &[String],
    crypto_ns: &HashSet<String>,
    create_hash_fns: &HashSet<String>,
    hash_objs: &HashSet<String>,
    hash_obj_param: &HashMap<String, usize>,
) -> Option<usize> {
    let inner = strip_parens_and_ts(node);
    if inner.kind() == "identifier" {
        return hash_obj_param.get(expr_text(source, inner)).copied();
    }
    if inner.kind() != "call_expression" {
        return None;
    }
    let callee = child_by_field(inner, "function").map(strip_parens_and_ts)?;
    if callee.kind() != "member_expression"
        || member_property_name(source, callee) != Some("update")
    {
        return None;
    }
    let obj = child_by_field(callee, "object").map(strip_parens_and_ts)?;
    let args = call_arguments(inner);
    let this_param = args
        .first()
        .and_then(|&a| expr_matches_param_idx(source, a, params));

    if is_fast_create_hash_call(source, obj, crypto_ns, create_hash_fns) {
        return this_param;
    }
    if obj.kind() == "identifier" {
        let name = expr_text(source, obj);
        if hash_objs.contains(name) {
            return this_param.or_else(|| hash_obj_param.get(name).copied());
        }
    }
    if let Some(prev_param) = expr_fast_hash_update_param_idx(
        source,
        obj,
        params,
        crypto_ns,
        create_hash_fns,
        hash_objs,
        hash_obj_param,
    ) {
        return this_param.or(Some(prev_param));
    }
    if this_param.is_some()
        && expr_is_fast_hash_chain(source, obj, crypto_ns, create_hash_fns, hash_objs)
    {
        return this_param;
    }
    None
}

fn expr_is_fast_hash_chain(
    source: &str,
    node: Node<'_>,
    crypto_ns: &HashSet<String>,
    create_hash_fns: &HashSet<String>,
    hash_objs: &HashSet<String>,
) -> bool {
    let inner = strip_parens_and_ts(node);
    if is_fast_create_hash_call(source, inner, crypto_ns, create_hash_fns) {
        return true;
    }
    if inner.kind() == "identifier" {
        return hash_objs.contains(expr_text(source, inner));
    }
    if inner.kind() == "call_expression" {
        if let Some(callee) = child_by_field(inner, "function").map(strip_parens_and_ts) {
            if callee.kind() == "member_expression"
                && member_property_name(source, callee) == Some("update")
            {
                if let Some(obj) = child_by_field(callee, "object") {
                    return expr_is_fast_hash_chain(
                        source,
                        obj,
                        crypto_ns,
                        create_hash_fns,
                        hash_objs,
                    );
                }
            }
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn expr_fast_hash_digest_param_idx(
    source: &str,
    node: Node<'_>,
    params: &[String],
    crypto_ns: &HashSet<String>,
    create_hash_fns: &HashSet<String>,
    hash_objs: &HashSet<String>,
    hash_obj_param: &HashMap<String, usize>,
    digest_vars: &HashMap<String, usize>,
) -> Option<usize> {
    let inner = strip_parens_and_ts(node);
    if inner.kind() == "identifier" {
        return digest_vars.get(expr_text(source, inner)).copied();
    }
    if inner.kind() != "call_expression" {
        return None;
    }
    let callee = child_by_field(inner, "function").map(strip_parens_and_ts)?;
    if callee.kind() != "member_expression" {
        return None;
    }
    let method = member_property_name(source, callee)?;
    let obj = child_by_field(callee, "object")?;
    match method {
        "digest" => expr_fast_hash_update_param_idx(
            source,
            obj,
            params,
            crypto_ns,
            create_hash_fns,
            hash_objs,
            hash_obj_param,
        ),
        "toString" | "toLowerCase" | "toUpperCase" => expr_fast_hash_digest_param_idx(
            source,
            obj,
            params,
            crypto_ns,
            create_hash_fns,
            hash_objs,
            hash_obj_param,
            digest_vars,
        ),
        _ => None,
    }
}

pub(super) fn is_fast_hash_algorithm(alg: &str) -> bool {
    let trimmed = alg.trim();
    FAST_HASH_ALGORITHMS
        .iter()
        .any(|a| a.eq_ignore_ascii_case(trimmed))
}

/// Returns true if an expression clearly represents a plaintext user password (and not a token,
/// already-hashed/encrypted password, salt, key, or derived cipher material).
fn is_password_expr(source: &str, node: Node<'_>) -> bool {
    let inner = strip_parens_and_ts(node);
    match inner.kind() {
        "identifier" => is_password_name(expr_text(source, inner)),
        "member_expression" => member_property_name(source, inner).is_some_and(is_password_name),
        "binary_expression" => {
            let op = child_by_field(inner, "operator")
                .map(|n| expr_text(source, n))
                .unwrap_or("");
            if matches!(op, "||" | "??") {
                child_by_field(inner, "left").is_some_and(|l| is_password_expr(source, l))
            } else {
                false
            }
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
        || lower.contains("hint")
        || lower.contains("url")
        || lower.contains("header")
        || lower.contains("reset")
        || lower.contains("encrypted")
        || lower.contains("cipher")
        || lower.contains("encoded")
        || lower.contains("derived")
        || lower.contains("stored")
    {
        return false;
    }
    lower == "password"
        || lower == "passwd"
        || lower == "pwd"
        || lower.ends_with("password")
        || lower.ends_with("passwd")
}

/// Property or column name used to store a password credential in a database or model.
fn is_storage_password_field(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "password"
            | "passwd"
            | "pwd"
            | "passwordhash"
            | "password_hash"
            | "hashedpassword"
            | "hashed_password"
            | "passhash"
            | "pass_hash"
    )
}

/// Returns true if the other side of a `===` / `!==` / `timingSafeEqual` check looks like a
/// stored password or password hash (rather than a literal constant or unrelated flag).
fn looks_like_stored_password_operand(source: &str, node: Node<'_>) -> bool {
    let inner = strip_parens_and_ts(node);
    match inner.kind() {
        "string" | "number" | "true" | "false" | "null" | "undefined" | "template_string" => false,
        "identifier" => {
            let lower = expr_text(source, inner).to_ascii_lowercase();
            lower.contains("password")
                || lower.contains("passwd")
                || lower.contains("pwd")
                || lower.contains("hash")
                || lower.contains("digest")
                || lower.contains("stored")
                || lower.contains("expected")
        }
        "member_expression" => {
            if let Some(prop) = member_property_name(source, inner) {
                let lower = prop.to_ascii_lowercase();
                if lower.contains("password")
                    || lower.contains("passwd")
                    || lower.contains("pwd")
                    || lower.contains("hash")
                    || lower.contains("digest")
                {
                    return true;
                }
            }
            false
        }
        "subscript_expression" => child_by_field(inner, "index")
            .and_then(|idx| extract_string_literal(source, idx))
            .is_some_and(|k| is_storage_password_field(&k)),
        "call_expression" => {
            let args = call_arguments(inner);
            args.first()
                .is_some_and(|&a| looks_like_stored_password_operand(source, a))
        }
        _ => false,
    }
}

/// Returns true if an import/require specifier references a MongoDB / NeDB / Mongoose driver or module.
pub(super) fn is_nosql_module_specifier(spec: &str) -> bool {
    let lower = spec.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "mongodb"
            | "mongoose"
            | "nedb"
            | "nedb-promises"
            | "@seald-io/nedb"
            | "marsdb"
            | "monk"
            | "tingodb"
            | "@nestjs/mongoose"
            | "@typegoose/typegoose"
    ) || lower.contains("mongodb")
        || lower.contains("mongoose")
        || lower.contains("nedb")
        || lower.contains("marsdb")
}

fn receiver_looks_like_nosql_collection(source: &str, obj: Node<'_>) -> bool {
    let inner = strip_parens_and_ts(obj);
    let text = expr_text(source, inner).to_ascii_lowercase();
    let prop = if inner.kind() == "member_expression" {
        member_property_name(source, inner)
            .unwrap_or("")
            .to_ascii_lowercase()
    } else {
        text.clone()
    };
    prop.ends_with("collection")
        || prop == "coll"
        || prop.contains("mongo")
        || prop.contains("nedb")
        || text.contains(".collection(")
}

fn object_has_where_key(source: &str, node: Node<'_>) -> bool {
    let obj = strip_parens_and_ts(node);
    if obj.kind() != "object" {
        return false;
    }
    let mut cursor = obj.walk();
    let has = obj.named_children(&mut cursor).any(|p| match p.kind() {
        "pair" => child_by_field(p, "key").is_some_and(|k| {
            let key = extract_string_literal(source, k)
                .unwrap_or_else(|| expr_text(source, k).to_string());
            key == "where"
        }),
        "shorthand_property_identifier" => expr_text(source, p) == "where",
        _ => false,
    });
    has
}

/// Checks NoSQL injection in MongoDB/NeDB/MarsDB/Mongoose queries (`ts-nosql-injection`).
pub(super) fn check_nosql_injection<'a>(
    analyzer: &mut Analyzer<'a>,
    callee_node: Node<'a>,
    args: &[Node<'a>],
    env: &Env,
) {
    let callee = strip_parens_and_ts(callee_node);
    if callee.kind() != "member_expression" {
        return;
    }
    let Some(method) = member_property_name(analyzer.source, callee) else {
        return;
    };
    if !NOSQL_QUERY_METHODS.contains(&method) {
        return;
    }
    // MongoDB/NeDB update/replace calls take `(filter, updateDoc, ...)`; 1-arg `instance.update({ col: val })`
    // is a Sequelize / ORM instance update, not a NoSQL query filter.
    if matches!(
        method,
        "update"
            | "updateOne"
            | "updateMany"
            | "findOneAndUpdate"
            | "findOneAndReplace"
            | "replaceOne"
    ) && args.len() < 2
    {
        return;
    }
    // Sequelize `Model.update({ col: val }, { where: ... })` places `{ where }` in the second arg.
    if method == "update"
        && args
            .get(1)
            .is_some_and(|&a| object_has_where_key(analyzer.source, a))
    {
        return;
    }
    let obj = child_by_field(callee, "object");
    // Skip known SQL ORM clients (Sequelize, Knex, TypeORM, Prisma, pg).
    if let Some(obj) = obj {
        let obj_val = analyzer.eval_expr_readonly(obj, env);
        if obj_val.kind == ValueKind::SqlClient {
            return;
        }
    }
    let Some(&first_arg) = args.first() else {
        return;
    };
    let filter_obj = strip_parens_and_ts(first_arg);

    let is_mongo_specific_method = matches!(
        method,
        "findOneAndUpdate"
            | "findOneAndDelete"
            | "findOneAndRemove"
            | "findOneAndReplace"
            | "updateOne"
            | "updateMany"
            | "deleteOne"
            | "deleteMany"
            | "countDocuments"
            | "replaceOne"
    );
    let has_nosql_receiver =
        obj.is_some_and(|o| receiver_looks_like_nosql_collection(analyzer.source, o));

    if filter_obj.kind() != "object" {
        // Handle whole `req.body`/`req.query` filters (`collection.find(req.body)`) and filters
        // built in a local variable (`const filter = { email: req.body.email }; collection.findOne(filter)`).
        let first_val = analyzer.eval_expr_readonly(filter_obj, env);
        if let Some(ref props) = first_val.props {
            if props.iter().any(|(k, _)| k == "where") {
                return;
            }
            let has_mongo_key = props
                .iter()
                .any(|(k, _)| matches!(k.as_str(), "_id" | "$where" | "$or" | "$and" | "$nor"));
            if !is_mongo_specific_method
                && !analyzer.module.imports_nosql
                && !has_nosql_receiver
                && !has_mongo_key
            {
                return;
            }
            let tainted = props.iter().any(|(k, v)| {
                (k == "$where" && v.tainted_http)
                    || (matches!(k.as_str(), "$or" | "$and" | "$nor") && v.tainted_raw_obj)
                    || (!k.starts_with('$') && v.tainted_raw_obj)
            });
            if tainted {
                analyzer.record(TsRule::NoSqlInjection, first_arg);
            }
        } else if first_val.kind == ValueKind::HttpRequestBody
            && first_val.tainted_raw_obj
            && (analyzer.module.imports_nosql || has_nosql_receiver)
        {
            analyzer.record(TsRule::NoSqlInjection, first_arg);
        }
        return;
    }

    // Sequelize / TypeORM / Prisma use `{ where: { ... } }` options objects rather than MongoDB filters.
    if object_has_where_key(analyzer.source, filter_obj) {
        return;
    }

    let mut cursor = filter_obj.walk();
    let pairs: Vec<Node<'a>> = filter_obj
        .named_children(&mut cursor)
        .filter(|c| c.kind() == "pair" || c.kind() == "shorthand_property_identifier")
        .collect();

    let has_mongo_key = pairs.iter().any(|p| {
        if p.kind() == "pair" {
            child_by_field(*p, "key").is_some_and(|k| {
                let key = extract_string_literal(analyzer.source, k)
                    .unwrap_or_else(|| expr_text(analyzer.source, k).to_string());
                matches!(key.as_str(), "_id" | "$where" | "$or" | "$and" | "$nor")
            })
        } else {
            expr_text(analyzer.source, *p) == "_id"
        }
    });
    // For generic names like `find`/`findOne`/`update`/`remove`/`count`, require NoSQL context
    // (MongoDB/Mongoose/NeDB import, collection receiver, or MongoDB filter key) so unrelated
    // services such as gRPC stubs (`svc.find({ id })`) or SQL ORMs (`db.users.update(...)`) stay clean.
    if !is_mongo_specific_method
        && !analyzer.module.imports_nosql
        && !has_nosql_receiver
        && !has_mongo_key
    {
        return;
    }

    check_nosql_filter_object_entries(analyzer, &pairs, env, 0);
}

fn check_nosql_filter_object_entries<'a>(
    analyzer: &mut Analyzer<'a>,
    pairs: &[Node<'a>],
    env: &Env,
    depth: usize,
) {
    if !analyzer.enter(depth) {
        return;
    }
    for &entry in pairs {
        match entry.kind() {
            "pair" => {
                let Some(key_node) = child_by_field(entry, "key") else {
                    continue;
                };
                let Some(val_node) = child_by_field(entry, "value") else {
                    continue;
                };
                let key = extract_string_literal(analyzer.source, key_node)
                    .unwrap_or_else(|| expr_text(analyzer.source, key_node).to_string());
                if key == "$where" {
                    let val = analyzer.eval_expr_readonly(val_node, env);
                    if val.tainted_http {
                        analyzer.record(TsRule::NoSqlInjection, entry);
                    }
                } else if matches!(key.as_str(), "$or" | "$and" | "$nor") {
                    let inner_val = strip_parens_and_ts(val_node);
                    if inner_val.kind() == "array" {
                        let mut ac = inner_val.walk();
                        for elem in inner_val.named_children(&mut ac) {
                            let elem_inner = strip_parens_and_ts(elem);
                            if elem_inner.kind() == "object" {
                                let mut ec = elem_inner.walk();
                                let sub_pairs: Vec<Node<'a>> = elem_inner
                                    .named_children(&mut ec)
                                    .filter(|c| {
                                        c.kind() == "pair"
                                            || c.kind() == "shorthand_property_identifier"
                                    })
                                    .collect();
                                check_nosql_filter_object_entries(
                                    analyzer,
                                    &sub_pairs,
                                    env,
                                    depth + 1,
                                );
                            } else {
                                let ev = analyzer.eval_expr_readonly(elem_inner, env);
                                if let Some(ref props) = ev.props {
                                    if props.iter().any(|(k, v)| {
                                        (k == "$where" && v.tainted_http)
                                            || (!k.starts_with('$') && v.tainted_raw_obj)
                                    }) {
                                        analyzer.record(TsRule::NoSqlInjection, elem);
                                    }
                                }
                            }
                        }
                    } else {
                        let val = analyzer.eval_expr_readonly(val_node, env);
                        if val.tainted_raw_obj {
                            analyzer.record(TsRule::NoSqlInjection, entry);
                        }
                    }
                } else if !key.starts_with('$') {
                    let val = analyzer.eval_expr_readonly(val_node, env);
                    if val.tainted_raw_obj {
                        analyzer.record(TsRule::NoSqlInjection, entry);
                    }
                }
            }
            "shorthand_property_identifier" => {
                let key = expr_text(analyzer.source, entry);
                let val = analyzer.lookup_ident(key, env);
                if val.tainted_raw_obj {
                    analyzer.record(TsRule::NoSqlInjection, entry);
                }
            }
            _ => {}
        }
    }
}

/// Checks weak password hashing (`ts-weak-password-hash`), both direct `crypto.createHash` and
/// same-file / bounded 1-hop local helper modules, reporting only when the fast digest is itself
/// stored or compared as a password credential.
pub(super) fn check_weak_password_hash<'a>(
    analyzer: &mut Analyzer<'a>,
    call: Node<'a>,
    callee_node: Node<'a>,
    args: &[Node<'a>],
    env: &Env,
) {
    let inner = strip_parens_and_ts(callee_node);
    let mut hash_obj_var: Option<String> = None;
    let matched_pw = match inner.kind() {
        "member_expression" => {
            let Some(obj) = child_by_field(inner, "object") else {
                return;
            };
            let Some(method) = member_property_name(analyzer.source, inner) else {
                return;
            };
            let obj_val = analyzer.eval_expr_readonly(obj, env);
            if method == "update" && obj_val.kind == ValueKind::FastHashObject {
                let Some(&first_arg) = args.first() else {
                    return;
                };
                if !is_password_expr(analyzer.source, first_arg) {
                    return;
                }
                let obj_inner = strip_parens_and_ts(obj);
                if obj_inner.kind() == "identifier" {
                    hash_obj_var = Some(expr_text(analyzer.source, obj_inner).to_string());
                }
                true
            } else {
                let obj_inner = strip_parens_and_ts(obj);
                if obj_inner.kind() != "identifier" {
                    return;
                }
                let ns = expr_text(analyzer.source, obj_inner);
                let Some(RelativeImport::Namespace(spec)) =
                    analyzer.module.relative_imports.get(ns).cloned()
                else {
                    return;
                };
                let Some(param_idx) = analyzer.check_local_weak_hash_helper(&spec, method) else {
                    return;
                };
                args.get(param_idx)
                    .is_some_and(|&a| is_password_expr(analyzer.source, a))
            }
        }
        "identifier" => {
            let name = expr_text(analyzer.source, inner);
            let param_idx = match analyzer.module.relative_imports.get(name).cloned() {
                Some(RelativeImport::Named(spec, orig)) => {
                    analyzer.check_local_weak_hash_helper(&spec, &orig)
                }
                Some(RelativeImport::Namespace(spec)) => {
                    analyzer.check_local_weak_hash_helper(&spec, "default")
                }
                None => analyzer.module.local_weak_hash_fns.get(name).copied(),
            };
            let Some(param_idx) = param_idx else {
                return;
            };
            args.get(param_idx)
                .is_some_and(|&a| is_password_expr(analyzer.source, a))
        }
        _ => false,
    };

    if !matched_pw {
        return;
    }

    if digest_used_as_password_credential(analyzer, call, hash_obj_var.as_deref()) {
        analyzer.record(TsRule::WeakPasswordHash, call);
    }
}

enum DigestUse<'a> {
    Credential,
    Safe,
    AssignedTo(String, Node<'a>),
    Other,
}

fn digest_used_as_password_credential<'a>(
    analyzer: &mut Analyzer<'a>,
    call: Node<'a>,
    hash_obj_var: Option<&str>,
) -> bool {
    let Some(digest_expr) = climb_digest_chain(analyzer.source, call) else {
        // Immediate `.slice`/`.substring`/`.substr` on the digest -> breach prefix lookup -> SAFE.
        return false;
    };

    match classify_digest_use(analyzer.source, digest_expr) {
        DigestUse::Credential => true,
        DigestUse::Safe => false,
        DigestUse::AssignedTo(var_name, stmt) => {
            let is_hash_obj = digest_expr == call
                && child_by_field(call, "function")
                    .map(strip_parens_and_ts)
                    .is_some_and(|f| {
                        f.kind() == "member_expression"
                            && member_property_name(analyzer.source, f) == Some("update")
                    });
            following_block_uses_digest_as_credential(analyzer, stmt, var_name, is_hash_obj)
        }
        DigestUse::Other => {
            // Standalone `h.update(password);` where `h` is a local hash object variable used later.
            if let Some(hvar) = hash_obj_var {
                if let Some(stmt) = enclosing_block_stmt(digest_expr) {
                    return following_block_uses_digest_as_credential(
                        analyzer,
                        stmt,
                        hvar.to_string(),
                        true,
                    );
                }
            }
            false
        }
    }
}

/// Climbs from `call` through immediate `.update(...)`/`.digest(...)`/`.toString(...)`/case calls.
/// Returns `None` if the chain immediately calls `.slice`/`.substring`/`.substr` (breach lookup).
fn climb_digest_chain<'a>(source: &str, mut node: Node<'a>) -> Option<Node<'a>> {
    while let Some(parent) = node.parent() {
        match parent.kind() {
            "parenthesized_expression"
            | "as_expression"
            | "non_null_expression"
            | "satisfies_expression"
            | "await_expression" => {
                node = parent;
            }
            "member_expression" if child_by_field(parent, "object") == Some(node) => {
                let method = member_property_name(source, parent).unwrap_or("");
                if matches!(method, "slice" | "substring" | "substr") {
                    return None;
                }
                if matches!(
                    method,
                    "update" | "digest" | "toString" | "toLowerCase" | "toUpperCase"
                ) {
                    if let Some(call) = parent.parent() {
                        if call.kind() == "call_expression"
                            && child_by_field(call, "function") == Some(parent)
                        {
                            node = call;
                            continue;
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

fn enclosing_block_stmt<'a>(mut node: Node<'a>) -> Option<Node<'a>> {
    while let Some(parent) = node.parent() {
        if matches!(
            parent.kind(),
            "statement_block" | "program" | "switch_case" | "switch_default"
        ) {
            return Some(node);
        }
        node = parent;
    }
    None
}

fn is_http_client_call(source: &str, callee: Node<'_>) -> bool {
    let inner = strip_parens_and_ts(callee);
    match inner.kind() {
        "identifier" => matches!(
            expr_text(source, inner).to_ascii_lowercase().as_str(),
            "fetch" | "axios" | "got" | "superagent" | "request" | "post" | "put" | "patch"
        ),
        "member_expression" => {
            let method = member_property_name(source, inner).unwrap_or("");
            if matches!(method, "send" | "post" | "patch" | "fetch") {
                return true;
            }
            if let Some(obj) = child_by_field(inner, "object") {
                let obj_text = expr_text(source, strip_parens_and_ts(obj)).to_ascii_lowercase();
                if matches!(
                    obj_text.as_str(),
                    "request"
                        | "req"
                        | "api"
                        | "axios"
                        | "http"
                        | "https"
                        | "superagent"
                        | "got"
                        | "ky"
                        | "agent"
                        | "client"
                ) || obj_text.contains(".post(")
                    || obj_text.contains(".put(")
                    || obj_text.contains(".patch(")
                    || obj_text.starts_with("request.")
                    || obj_text.starts_with("axios.")
                    || obj_text.starts_with("api.")
                {
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

fn is_kdf_or_safe_digest_consumer(source: &str, callee: Node<'_>) -> bool {
    let inner = strip_parens_and_ts(callee);
    let full = expr_text(source, inner).to_ascii_lowercase();
    if full.contains("bcrypt")
        || full.contains("argon2")
        || full.contains("scrypt")
        || full.contains("pbkdf2")
        || full.contains("createcipher")
        || full.contains("createdecipher")
        || full.contains("createhmac")
        || full == "buffer.concat"
        || (full.ends_with(".exec") && full.contains("pool"))
    {
        return true;
    }
    let name = match inner.kind() {
        "identifier" => expr_text(source, inner),
        "member_expression" => member_property_name(source, inner).unwrap_or(""),
        _ => "",
    };
    matches!(
        name,
        "hash"
            | "hashSync"
            | "compare"
            | "compareSync"
            | "verify"
            | "verifyPassword"
            | "comparePassword"
    )
}

fn sql_string_mentions_password(source: &str, node: Node<'_>) -> bool {
    let lower = expr_text(source, node).to_ascii_lowercase();
    (lower.contains("select ")
        || lower.contains("insert ")
        || lower.contains("update ")
        || lower.contains("where "))
        && (lower.contains("password") || lower.contains("passwd"))
}

fn classify_digest_use<'a>(source: &str, expr: Node<'a>) -> DigestUse<'a> {
    let mut current = expr;
    let mut in_password_prop = false;
    let mut in_sql_template = false;
    let mut obj_wrap_depth = 0usize;

    while let Some(parent) = current.parent() {
        match parent.kind() {
            "parenthesized_expression"
            | "as_expression"
            | "non_null_expression"
            | "satisfies_expression"
            | "await_expression"
            | "array"
            | "template_substitution" => {
                current = parent;
            }
            "template_string" => {
                if sql_string_mentions_password(source, parent) {
                    in_sql_template = true;
                }
                current = parent;
            }
            "member_expression" if child_by_field(parent, "object") == Some(current) => {
                let method = member_property_name(source, parent).unwrap_or("");
                if matches!(method, "slice" | "substring" | "substr") {
                    return DigestUse::Safe;
                }
                if matches!(method, "toString" | "toLowerCase" | "toUpperCase") {
                    if let Some(call) = parent.parent() {
                        if call.kind() == "call_expression" {
                            current = call;
                            continue;
                        }
                    }
                }
                return DigestUse::Other;
            }
            "binary_expression" => {
                let op = child_by_field(parent, "operator")
                    .map(|n| expr_text(source, n))
                    .unwrap_or("");
                if matches!(op, "===" | "!==" | "==" | "!=") {
                    let left = child_by_field(parent, "left");
                    let right = child_by_field(parent, "right");
                    let other = if left == Some(current) { right } else { left };
                    if other.is_some_and(|o| looks_like_stored_password_operand(source, o)) {
                        return DigestUse::Credential;
                    }
                    return DigestUse::Other;
                }
                if op == "+" {
                    if sql_string_mentions_password(source, parent) {
                        in_sql_template = true;
                    }
                    current = parent;
                    continue;
                }
                return DigestUse::Other;
            }
            "assignment_expression" if child_by_field(parent, "right") == Some(current) => {
                let Some(left) = child_by_field(parent, "left").map(strip_parens_and_ts) else {
                    return DigestUse::Other;
                };
                match left.kind() {
                    "member_expression" => {
                        if member_property_name(source, left).is_some_and(is_storage_password_field)
                        {
                            return DigestUse::Credential;
                        }
                    }
                    "subscript_expression" => {
                        if child_by_field(left, "index")
                            .and_then(|idx| extract_string_literal(source, idx))
                            .is_some_and(|k| is_storage_password_field(&k))
                        {
                            return DigestUse::Credential;
                        }
                    }
                    "identifier" if !in_password_prop => {
                        if let Some(stmt) = enclosing_block_stmt(parent) {
                            return DigestUse::AssignedTo(
                                expr_text(source, left).to_string(),
                                stmt,
                            );
                        }
                    }
                    _ => {}
                }
                return DigestUse::Other;
            }
            "variable_declarator" if child_by_field(parent, "value") == Some(current) => {
                if !in_password_prop {
                    if let Some(name) = child_by_field(parent, "name") {
                        if name.kind() == "identifier" {
                            if let Some(stmt) = enclosing_block_stmt(parent) {
                                return DigestUse::AssignedTo(
                                    expr_text(source, name).to_string(),
                                    stmt,
                                );
                            }
                        }
                    }
                }
                return DigestUse::Other;
            }
            "pair" if child_by_field(parent, "value") == Some(current) => {
                if let Some(k) = child_by_field(parent, "key") {
                    let key = extract_string_literal(source, k)
                        .unwrap_or_else(|| expr_text(source, k).to_string());
                    if !in_password_prop && is_storage_password_field(&key) {
                        in_password_prop = true;
                        current = parent;
                        continue;
                    }
                    if in_password_prop
                        && obj_wrap_depth < 2
                        && matches!(key.as_str(), "data" | "where" | "$set" | "values" | "item")
                    {
                        obj_wrap_depth += 1;
                        current = parent;
                        continue;
                    }
                }
                return DigestUse::Other;
            }
            "object" => {
                if !in_password_prop && current.kind() == "shorthand_property_identifier" {
                    let key = expr_text(source, current);
                    if is_storage_password_field(key) {
                        in_password_prop = true;
                    }
                }
                if in_password_prop {
                    current = parent;
                    continue;
                }
                return DigestUse::Other;
            }
            "arguments" => {
                let Some(call) = parent.parent() else {
                    return DigestUse::Other;
                };
                if call.kind() != "call_expression" {
                    return DigestUse::Other;
                }
                let Some(callee) = child_by_field(call, "function").map(strip_parens_and_ts) else {
                    return DigestUse::Other;
                };
                let callee_text = expr_text(source, callee);
                if !in_password_prop && matches!(callee_text, "Buffer.from" | "String") {
                    current = call;
                    continue;
                }
                if is_kdf_or_safe_digest_consumer(source, callee) {
                    return DigestUse::Safe;
                }
                if is_http_client_call(source, callee) {
                    return DigestUse::Safe;
                }
                let args = call_arguments(call);
                let method = match callee.kind() {
                    "identifier" => expr_text(source, callee),
                    "member_expression" => member_property_name(source, callee).unwrap_or(""),
                    _ => "",
                };
                if method == "timingSafeEqual" {
                    let other_is_pw = args
                        .iter()
                        .any(|&a| a != current && looks_like_stored_password_operand(source, a));
                    if other_is_pw {
                        return DigestUse::Credential;
                    }
                    return DigestUse::Other;
                }
                if matches!(method, "setDataValue" | "set" | "setAttribute")
                    && args.len() >= 2
                    && args[1] == current
                    && extract_string_literal(source, args[0])
                        .is_some_and(|k| is_storage_password_field(&k))
                {
                    return DigestUse::Credential;
                }
                if matches!(
                    method,
                    "query" | "execute" | "raw" | "run" | "get" | "all" | "prepare"
                ) && (in_sql_template
                    || args
                        .first()
                        .is_some_and(|&q| sql_string_mentions_password(source, q)))
                {
                    return DigestUse::Credential;
                }
                if in_password_prop && CREDENTIAL_STORE_METHODS.contains(&method) {
                    return DigestUse::Credential;
                }
                return DigestUse::Other;
            }
            _ => return DigestUse::Other,
        }
    }
    DigestUse::Other
}

fn following_block_uses_digest_as_credential<'a>(
    analyzer: &mut Analyzer<'a>,
    start_stmt: Node<'a>,
    initial_var: String,
    initial_is_hash_obj: bool,
) -> bool {
    let Some(container) = start_stmt.parent() else {
        return false;
    };
    if !matches!(
        container.kind(),
        "statement_block" | "program" | "switch_case" | "switch_default"
    ) {
        return false;
    }

    let mut digest_vars: HashSet<String> = HashSet::new();
    let mut hash_obj_vars: HashSet<String> = HashSet::new();
    if initial_is_hash_obj {
        hash_obj_vars.insert(initial_var);
    } else {
        digest_vars.insert(initial_var);
    }

    let mut after = false;
    let mut cursor = container.walk();
    for sibling in container.named_children(&mut cursor) {
        if sibling == start_stmt {
            after = true;
            continue;
        }
        if !after {
            continue;
        }
        if digest_vars.is_empty() && hash_obj_vars.is_empty() {
            return false;
        }
        match scan_stmt_for_digest_use(analyzer, sibling, &mut digest_vars, &mut hash_obj_vars) {
            Some(true) => return true,
            Some(false) => return false,
            None => {
                if analyzer.budget_exhausted {
                    return false;
                }
            }
        }
    }
    false
}

/// Scans a statement for uses of tracked digest / hash-object variables.
/// Returns `Some(true)` on credential use, `Some(false)` on explicit safe consumer, `None` to continue.
fn scan_stmt_for_digest_use<'a>(
    analyzer: &mut Analyzer<'a>,
    node: Node<'a>,
    digest_vars: &mut HashSet<String>,
    hash_obj_vars: &mut HashSet<String>,
) -> Option<bool> {
    if !analyzer.spend_step() {
        return Some(false);
    }
    let source = analyzer.source;
    match node.kind() {
        "function_declaration" | "class_declaration" | "abstract_class_declaration" => {
            return None;
        }
        "identifier" | "shorthand_property_identifier" => {
            if let Some(parent) = node.parent() {
                if parent.kind() == "variable_declarator"
                    && child_by_field(parent, "name") == Some(node)
                {
                    return None;
                }
                if parent.kind() == "assignment_expression"
                    && child_by_field(parent, "left") == Some(node)
                {
                    let name = expr_text(source, node);
                    digest_vars.remove(name);
                    hash_obj_vars.remove(name);
                    return None;
                }
                if parent.kind() == "pair" && child_by_field(parent, "key") == Some(node) {
                    return None;
                }
                if parent.kind() == "member_expression"
                    && child_by_field(parent, "property") == Some(node)
                {
                    return None;
                }
            }
            let name = expr_text(source, node);
            if hash_obj_vars.contains(name) {
                if let Some(parent) = node.parent() {
                    if parent.kind() == "member_expression"
                        && child_by_field(parent, "object") == Some(node)
                        && member_property_name(source, parent) == Some("digest")
                    {
                        if let Some(call) = parent.parent() {
                            if call.kind() == "call_expression" {
                                let Some(chained) = climb_digest_chain(source, call) else {
                                    return Some(false);
                                };
                                match classify_digest_use(source, chained) {
                                    DigestUse::Credential => return Some(true),
                                    DigestUse::Safe => return Some(false),
                                    DigestUse::AssignedTo(new_var, _) => {
                                        digest_vars.insert(new_var);
                                    }
                                    DigestUse::Other => {}
                                }
                            }
                        }
                    }
                }
                return None;
            }
            if digest_vars.contains(name) {
                match classify_digest_use(source, node) {
                    DigestUse::Credential => return Some(true),
                    DigestUse::Safe => return Some(false),
                    DigestUse::AssignedTo(new_var, _) => {
                        digest_vars.insert(new_var);
                    }
                    DigestUse::Other => {}
                }
            }
            return None;
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if let Some(res) = scan_stmt_for_digest_use(analyzer, child, digest_vars, hash_obj_vars) {
            return Some(res);
        }
        if analyzer.budget_exhausted {
            return Some(false);
        }
    }
    None
}

/// Checks command injection via `child_process` (`ts-command-injection`).
pub(super) fn check_command_injection<'a>(
    analyzer: &mut Analyzer<'a>,
    call: Node<'a>,
    callee_node: Node<'a>,
    callee_val: &Value,
    args: &[Node<'a>],
    arg_vals: &[Value],
    env: &Env,
) {
    let Some(first_val) = arg_vals.first() else {
        return;
    };
    match callee_val.kind {
        ValueKind::ChildProcessExecFn => {
            if first_val.tainted_http {
                analyzer.record(TsRule::CommandInjection, call);
            }
        }
        ValueKind::ChildProcessSpawnFn => {
            if first_val.tainted_http {
                analyzer.record(TsRule::CommandInjection, call);
                return;
            }
            let has_shell_opt = args.get(2).or_else(|| args.get(1)).is_some_and(|&opt| {
                let o = strip_parens_and_ts(opt);
                o.kind() == "object" && object_has_truthy_shell(analyzer.source, o)
            });
            let second_tainted = arg_vals.get(1).is_some_and(|v| v.tainted_http);
            if has_shell_opt && second_tainted {
                analyzer.record(TsRule::CommandInjection, call);
                return;
            }
            // Shell wrapper: `spawn('sh', ['-c', tainted])` / `execFile('cmd.exe', ['/c', tainted])`
            if second_tainted {
                if let Some(bin) = first_val.constant.as_deref() {
                    let base = bin.rsplit(['/', '\\']).next().unwrap_or(bin);
                    let is_shell = SHELL_EXECUTABLES
                        .iter()
                        .any(|s| s.eq_ignore_ascii_case(base));
                    if is_shell
                        && args
                            .get(1)
                            .is_some_and(|&a| has_shell_cmd_flag(analyzer.source, a))
                    {
                        analyzer.record(TsRule::CommandInjection, call);
                    }
                }
            }
        }
        _ => {
            // Also handle `require('child_process').exec(tainted)` inline
            let inner = strip_parens_and_ts(callee_node);
            if inner.kind() == "member_expression" {
                let method = member_property_name(analyzer.source, inner).unwrap_or("");
                if matches!(method, "exec" | "execSync") {
                    if let Some(obj) = child_by_field(inner, "object") {
                        let obj_val = analyzer.eval_expr_readonly(obj, env);
                        if obj_val.kind == ValueKind::ChildProcessNs && first_val.tainted_http {
                            analyzer.record(TsRule::CommandInjection, call);
                        }
                    }
                }
            }
        }
    }
}

fn object_has_truthy_shell(source: &str, obj: Node<'_>) -> bool {
    let mut cursor = obj.walk();
    for child in obj.named_children(&mut cursor) {
        if child.kind() == "pair" {
            if let (Some(k), Some(v)) =
                (child_by_field(child, "key"), child_by_field(child, "value"))
            {
                let key = extract_string_literal(source, k)
                    .unwrap_or_else(|| expr_text(source, k).to_string());
                if key == "shell" {
                    let v_inner = strip_parens_and_ts(v);
                    if v_inner.kind() == "true" || extract_string_literal(source, v_inner).is_some()
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn has_shell_cmd_flag(source: &str, arg_node: Node<'_>) -> bool {
    let arr = strip_parens_and_ts(arg_node);
    if arr.kind() != "array" {
        return false;
    }
    let mut cursor = arr.walk();
    for child in arr.named_children(&mut cursor) {
        if let Some(s) = extract_string_literal(source, child) {
            let lower = s.to_ascii_lowercase();
            if matches!(lower.as_str(), "-c" | "/c" | "-command" | "-encodedcommand") {
                return true;
            }
        }
    }
    false
}

/// Checks dynamic code evaluation (`eval`, `new Function`, `vm.runIn*`) with HTTP request input
/// (`ts-code-injection`).
pub(super) fn check_code_injection_call<'a>(
    analyzer: &mut Analyzer<'a>,
    call: Node<'a>,
    callee_node: Node<'a>,
    callee_val: &Value,
    arg_vals: &[Value],
) {
    let inner = strip_parens_and_ts(callee_node);
    if inner.kind() == "identifier"
        && expr_text(analyzer.source, inner) == "eval"
        && arg_vals.first().is_some_and(|v| v.tainted_http)
    {
        analyzer.record(TsRule::CodeInjection, call);
        return;
    }
    if callee_val.kind == ValueKind::VmRunFn && arg_vals.first().is_some_and(|v| v.tainted_http) {
        analyzer.record(TsRule::CodeInjection, call);
    }
}

pub(super) fn check_code_injection_new<'a>(
    analyzer: &mut Analyzer<'a>,
    new_node: Node<'a>,
    ctor: Node<'a>,
    arg_vals: &[Value],
    env: &Env,
) {
    if !arg_vals.iter().any(|v| v.tainted_http) {
        return;
    }
    let inner = strip_parens_and_ts(ctor);
    if inner.kind() == "identifier" && expr_text(analyzer.source, inner) == "Function" {
        analyzer.record(TsRule::CodeInjection, new_node);
        return;
    }
    let ctor_val = analyzer.eval_expr_readonly(ctor, env);
    if ctor_val.kind == ValueKind::VmScriptCtor {
        analyzer.record(TsRule::CodeInjection, new_node);
    }
}

enum WebAuthnState {
    NotSeen,
    Guarded,
    Flagged,
    Active {
        result_var: Option<String>,
        verified_vars: HashSet<String>,
    },
}

/// Checks a function body for unchecked `@simplewebauthn/server` `verifyAuthenticationResponse` or
/// `verifyRegistrationResponse` results (`ts-webauthn-unverified`).
pub(super) fn check_webauthn_block<'a>(analyzer: &mut Analyzer<'a>, block: Node<'a>, depth: usize) {
    if (analyzer.module.webauthn_verify_fns.is_empty()
        && analyzer.module.webauthn_namespaces.is_empty())
        || analyzer.budget_exhausted
    {
        return;
    }
    let _ = scan_webauthn_statements(analyzer, block, depth);
}

fn scan_webauthn_statements<'a>(
    analyzer: &mut Analyzer<'a>,
    block: Node<'a>,
    depth: usize,
) -> WebAuthnState {
    if !analyzer.enter(depth) {
        return WebAuthnState::NotSeen;
    }
    let mut cursor = block.walk();
    let stmts: Vec<Node<'a>> = block
        .named_children(&mut cursor)
        .filter(|n| n.kind() != "comment")
        .collect();

    let mut result_var: Option<String> = None;
    let mut verified_vars: HashSet<String> = HashSet::new();
    let mut active = false;

    for stmt in stmts {
        if analyzer.budget_exhausted {
            return WebAuthnState::NotSeen;
        }
        if !active {
            if stmt.kind() == "try_statement" {
                if let Some(body) = child_by_field(stmt, "body") {
                    match scan_webauthn_statements(analyzer, body, depth + 1) {
                        WebAuthnState::NotSeen => {}
                        WebAuthnState::Guarded => return WebAuthnState::Guarded,
                        WebAuthnState::Flagged => return WebAuthnState::Flagged,
                        WebAuthnState::Active {
                            result_var: rv,
                            verified_vars: vv,
                        } => {
                            result_var = rv;
                            verified_vars = vv;
                            active = true;
                        }
                    }
                }
                continue;
            }
            if stmt.kind() == "if_statement" {
                if let Some(cons) = child_by_field(stmt, "consequence") {
                    if cons.kind() == "statement_block" {
                        let _ = scan_webauthn_statements(analyzer, cons, depth + 1);
                    }
                }
                if let Some(alt) = child_by_field(stmt, "alternative") {
                    let mut ac = alt.walk();
                    for inner in alt.named_children(&mut ac) {
                        if inner.kind() == "statement_block" {
                            let _ = scan_webauthn_statements(analyzer, inner, depth + 1);
                        }
                    }
                }
                continue;
            }
            if let Some((rv, vv)) = find_webauthn_verify_binding(
                analyzer.source,
                stmt,
                &analyzer.module.webauthn_verify_fns,
                &analyzer.module.webauthn_namespaces,
            ) {
                result_var = rv;
                verified_vars.extend(vv);
                active = true;
            }
            continue;
        }

        // Track destructured and combined boolean aliases (e.g. `const ok = verification.verified && user`).
        collect_verified_aliases(
            analyzer.source,
            stmt,
            result_var.as_deref(),
            &mut verified_vars,
        );

        // Assertion guards such as `assert(verification.verified)` / `assert.ok(verified)` / `invariant(verified)`
        // throw on failure -> SAFE.
        if stmt_asserts_verified(analyzer.source, stmt, result_var.as_deref(), &verified_vars) {
            return WebAuthnState::Guarded;
        }

        // Returning the verification object/flag directly delegates checking to the caller.
        if stmt.kind() == "return_statement"
            && stmt_references_verified(analyzer, stmt, result_var.as_deref(), &verified_vars)
        {
            return WebAuthnState::Guarded;
        }
        if analyzer.budget_exhausted {
            return WebAuthnState::NotSeen;
        }

        // Check `if` guards on `verification.verified` / `verified`.
        if stmt.kind() == "if_statement" {
            if let Some(cond) = child_by_field(stmt, "condition") {
                if cond_checks_not_verified(
                    analyzer.source,
                    cond,
                    result_var.as_deref(),
                    &verified_vars,
                ) && child_by_field(stmt, "consequence").is_some_and(block_definitely_exits)
                {
                    // Rejects unverified assertions with early return/throw -> SAFE.
                    return WebAuthnState::Guarded;
                }
                if cond_checks_is_verified(
                    analyzer.source,
                    cond,
                    result_var.as_deref(),
                    &verified_vars,
                ) && (child_by_field(stmt, "alternative").is_some_and(block_definitely_exits)
                    || child_by_field(stmt, "consequence").is_some_and(block_definitely_exits))
                {
                    // Either `else` rejects unverified assertions, or the verified branch handles
                    // login and returns so following statements run only when `!verified` -> SAFE.
                    return WebAuthnState::Guarded;
                }
            }
            continue;
        }

        // Unguarded statement after verification: check if it issues a session/token/response
        // without rejecting unverified assertions or passing `verified` in the payload.
        if is_unguarded_auth_completion(analyzer, stmt, result_var.as_deref(), &verified_vars) {
            analyzer.record(TsRule::WebAuthnUnverified, stmt);
            return WebAuthnState::Flagged;
        }
        if analyzer.budget_exhausted {
            return WebAuthnState::NotSeen;
        }
    }

    if active {
        WebAuthnState::Active {
            result_var,
            verified_vars,
        }
    } else {
        WebAuthnState::NotSeen
    }
}

fn find_webauthn_verify_binding(
    source: &str,
    stmt: Node<'_>,
    verify_fns: &HashSet<String>,
    verify_ns: &HashSet<String>,
) -> Option<(Option<String>, Vec<String>)> {
    match stmt.kind() {
        "lexical_declaration" | "variable_declaration" => {
            let mut cursor = stmt.walk();
            for decl in stmt.named_children(&mut cursor) {
                if decl.kind() == "variable_declarator" {
                    if let (Some(name), Some(val)) =
                        (child_by_field(decl, "name"), child_by_field(decl, "value"))
                    {
                        if expr_is_webauthn_verify_call(source, val, verify_fns, verify_ns) {
                            return Some(extract_verify_lhs(source, name));
                        }
                    }
                }
            }
            None
        }
        "expression_statement" => {
            let expr = strip_parens_and_ts(stmt.named_child(0)?);
            if expr.kind() == "assignment_expression" {
                let left = child_by_field(expr, "left")?;
                let right = child_by_field(expr, "right")?;
                if expr_is_webauthn_verify_call(source, right, verify_fns, verify_ns) {
                    return Some(extract_verify_lhs(source, left));
                }
            } else if expr_is_webauthn_verify_call(source, expr, verify_fns, verify_ns) {
                return Some((None, Vec::new()));
            }
            None
        }
        "try_statement" => {
            let body = child_by_field(stmt, "body")?;
            let mut cursor = body.walk();
            for inner in body.named_children(&mut cursor) {
                if let Some(found) =
                    find_webauthn_verify_binding(source, inner, verify_fns, verify_ns)
                {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

fn expr_is_webauthn_verify_call(
    source: &str,
    node: Node<'_>,
    verify_fns: &HashSet<String>,
    verify_ns: &HashSet<String>,
) -> bool {
    let inner = strip_parens_and_ts(node);
    if inner.kind() != "call_expression" {
        return false;
    }
    let Some(callee) = child_by_field(inner, "function") else {
        return false;
    };
    let c = strip_parens_and_ts(callee);
    match c.kind() {
        "identifier" => verify_fns.contains(expr_text(source, c)),
        "member_expression" => {
            let method_ok = member_property_name(source, c).is_some_and(|m| {
                matches!(
                    m,
                    "verifyAuthenticationResponse" | "verifyRegistrationResponse"
                )
            });
            if !method_ok {
                return false;
            }
            if verify_ns.is_empty() {
                return true;
            }
            child_by_field(c, "object")
                .map(strip_parens_and_ts)
                .is_some_and(|o| verify_ns.contains(expr_text(source, o)))
                || !verify_fns.is_empty()
        }
        _ => false,
    }
}

fn extract_verify_lhs(source: &str, lhs: Node<'_>) -> (Option<String>, Vec<String>) {
    let inner = strip_parens_and_ts(lhs);
    match inner.kind() {
        "identifier" => (Some(expr_text(source, inner).to_string()), Vec::new()),
        "object_pattern" => {
            let mut vv = Vec::new();
            collect_destructured_verified(source, inner, &mut vv);
            (None, vv)
        }
        _ => (None, Vec::new()),
    }
}

fn collect_destructured_verified(source: &str, pat: Node<'_>, out: &mut Vec<String>) {
    let mut cursor = pat.walk();
    for child in pat.named_children(&mut cursor) {
        match child.kind() {
            "shorthand_property_identifier_pattern" if expr_text(source, child) == "verified" => {
                out.push("verified".to_string());
            }
            "pair_pattern" => {
                if let (Some(k), Some(v)) =
                    (child_by_field(child, "key"), child_by_field(child, "value"))
                {
                    if expr_text(source, k) == "verified" && v.kind() == "identifier" {
                        out.push(expr_text(source, v).to_string());
                    }
                }
            }
            _ => {}
        }
    }
}

fn collect_verified_aliases(
    source: &str,
    stmt: Node<'_>,
    result_var: Option<&str>,
    verified_vars: &mut HashSet<String>,
) {
    if !matches!(stmt.kind(), "lexical_declaration" | "variable_declaration") {
        return;
    }
    let mut cursor = stmt.walk();
    for decl in stmt.named_children(&mut cursor) {
        if decl.kind() != "variable_declarator" {
            continue;
        }
        let (Some(name), Some(val)) = (child_by_field(decl, "name"), child_by_field(decl, "value"))
        else {
            continue;
        };
        let v = strip_parens_and_ts(val);
        if name.kind() == "object_pattern"
            && v.kind() == "identifier"
            && result_var == Some(expr_text(source, v))
        {
            let mut found = Vec::new();
            collect_destructured_verified(source, name, &mut found);
            verified_vars.extend(found);
        } else if name.kind() == "identifier"
            && cond_checks_is_verified(source, v, result_var, verified_vars)
        {
            verified_vars.insert(expr_text(source, name).to_string());
        }
    }
}

fn stmt_asserts_verified(
    source: &str,
    stmt: Node<'_>,
    result_var: Option<&str>,
    verified_vars: &HashSet<String>,
) -> bool {
    if stmt.kind() != "expression_statement" {
        return false;
    }
    let Some(expr) = stmt.named_child(0).map(strip_parens_and_ts) else {
        return false;
    };
    if expr.kind() != "call_expression" {
        return false;
    }
    let Some(callee) = child_by_field(expr, "function").map(strip_parens_and_ts) else {
        return false;
    };
    let callee_text = expr_text(source, callee);
    let args = call_arguments(expr);
    let Some(&arg0) = args.first() else {
        return false;
    };
    match callee_text {
        "assert" | "assert.ok" | "invariant" | "ok" => {
            cond_checks_is_verified(source, arg0, result_var, verified_vars)
        }
        "assert.strictEqual" | "assert.equal" | "strictEqual" => args.get(1).is_some_and(|&arg1| {
            (is_verified_expr(source, arg0, result_var, verified_vars)
                && expr_text(source, strip_parens_and_ts(arg1)) == "true")
                || (is_verified_expr(source, arg1, result_var, verified_vars)
                    && expr_text(source, strip_parens_and_ts(arg0)) == "true")
        }),
        _ => false,
    }
}

fn is_verified_expr(
    source: &str,
    node: Node<'_>,
    result_var: Option<&str>,
    verified_vars: &HashSet<String>,
) -> bool {
    let inner = strip_parens_and_ts(node);
    match inner.kind() {
        "identifier" => verified_vars.contains(expr_text(source, inner)),
        "member_expression" => {
            member_property_name(source, inner) == Some("verified")
                && result_var.is_some_and(|rv| {
                    child_by_field(inner, "object")
                        .is_some_and(|o| expr_text(source, strip_parens_and_ts(o)) == rv)
                })
        }
        _ => false,
    }
}

fn cond_checks_not_verified(
    source: &str,
    cond: Node<'_>,
    result_var: Option<&str>,
    verified_vars: &HashSet<String>,
) -> bool {
    let inner = strip_parens_and_ts(cond);
    match inner.kind() {
        "unary_expression"
            if child_by_field(inner, "operator").is_some_and(|op| expr_text(source, op) == "!") =>
        {
            child_by_field(inner, "argument")
                .is_some_and(|a| cond_checks_is_verified(source, a, result_var, verified_vars))
        }
        "binary_expression" => {
            let op = child_by_field(inner, "operator")
                .map(|n| expr_text(source, n))
                .unwrap_or("");
            let left = child_by_field(inner, "left");
            let right = child_by_field(inner, "right");
            match op {
                "||" => {
                    left.is_some_and(|l| {
                        cond_checks_not_verified(source, l, result_var, verified_vars)
                    }) || right.is_some_and(|r| {
                        cond_checks_not_verified(source, r, result_var, verified_vars)
                    })
                }
                "!==" | "!=" => {
                    (left.is_some_and(|l| is_verified_expr(source, l, result_var, verified_vars))
                        && right
                            .is_some_and(|r| expr_text(source, strip_parens_and_ts(r)) == "true"))
                        || (right.is_some_and(|r| {
                            is_verified_expr(source, r, result_var, verified_vars)
                        }) && left
                            .is_some_and(|l| expr_text(source, strip_parens_and_ts(l)) == "true"))
                }
                "===" | "==" => {
                    (left.is_some_and(|l| is_verified_expr(source, l, result_var, verified_vars))
                        && right
                            .is_some_and(|r| expr_text(source, strip_parens_and_ts(r)) == "false"))
                        || (right.is_some_and(|r| {
                            is_verified_expr(source, r, result_var, verified_vars)
                        }) && left
                            .is_some_and(|l| expr_text(source, strip_parens_and_ts(l)) == "false"))
                }
                _ => false,
            }
        }
        _ => false,
    }
}

fn cond_checks_is_verified(
    source: &str,
    cond: Node<'_>,
    result_var: Option<&str>,
    verified_vars: &HashSet<String>,
) -> bool {
    let inner = strip_parens_and_ts(cond);
    if is_verified_expr(source, inner, result_var, verified_vars) {
        return true;
    }
    if inner.kind() == "call_expression"
        && child_by_field(inner, "function")
            .is_some_and(|f| expr_text(source, strip_parens_and_ts(f)) == "Boolean")
    {
        return call_arguments(inner)
            .first()
            .is_some_and(|&a| cond_checks_is_verified(source, a, result_var, verified_vars));
    }
    if inner.kind() == "unary_expression"
        && child_by_field(inner, "operator").is_some_and(|op| expr_text(source, op) == "!")
    {
        if let Some(arg) = child_by_field(inner, "argument").map(strip_parens_and_ts) {
            if arg.kind() == "unary_expression"
                && child_by_field(arg, "operator").is_some_and(|op| expr_text(source, op) == "!")
            {
                return child_by_field(arg, "argument").is_some_and(|a| {
                    cond_checks_is_verified(source, a, result_var, verified_vars)
                });
            }
        }
    }
    if inner.kind() == "binary_expression" {
        let op = child_by_field(inner, "operator")
            .map(|n| expr_text(source, n))
            .unwrap_or("");
        let left = child_by_field(inner, "left");
        let right = child_by_field(inner, "right");
        match op {
            "&&" => {
                return left.is_some_and(|l| {
                    cond_checks_is_verified(source, l, result_var, verified_vars)
                }) || right.is_some_and(|r| {
                    cond_checks_is_verified(source, r, result_var, verified_vars)
                });
            }
            "===" | "==" => {
                return (left
                    .is_some_and(|l| is_verified_expr(source, l, result_var, verified_vars))
                    && right.is_some_and(|r| expr_text(source, strip_parens_and_ts(r)) == "true"))
                    || (right
                        .is_some_and(|r| is_verified_expr(source, r, result_var, verified_vars))
                        && left
                            .is_some_and(|l| expr_text(source, strip_parens_and_ts(l)) == "true"));
            }
            _ => {}
        }
    }
    false
}

fn block_definitely_exits(node: Node<'_>) -> bool {
    match node.kind() {
        "return_statement" | "throw_statement" => true,
        "else_clause" => {
            let mut cursor = node.walk();
            let exited = node.named_children(&mut cursor).any(block_definitely_exits);
            exited
        }
        "statement_block" => {
            let mut cursor = node.walk();
            let exited = node.named_children(&mut cursor).any(block_definitely_exits);
            exited
        }
        "if_statement" => {
            child_by_field(node, "consequence").is_some_and(block_definitely_exits)
                && child_by_field(node, "alternative").is_some_and(block_definitely_exits)
        }
        _ => false,
    }
}

fn stmt_references_verified<'a>(
    analyzer: &mut Analyzer<'a>,
    stmt: Node<'a>,
    result_var: Option<&str>,
    verified_vars: &HashSet<String>,
) -> bool {
    let source = analyzer.source;
    let mut stack = vec![stmt];
    while let Some(node) = stack.pop() {
        if !analyzer.spend_step() {
            return false;
        }
        if is_verified_expr(source, node, result_var, verified_vars) {
            return true;
        }
        if node.kind() == "identifier" && result_var == Some(expr_text(source, node)) {
            return true;
        }
        if node.kind() == "shorthand_property_identifier"
            && verified_vars.contains(expr_text(source, node))
        {
            return true;
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            stack.push(child);
        }
    }
    false
}

fn is_readonly_or_cleanup_call(lower: &str) -> bool {
    (lower.starts_with("log") && lower != "login")
        || lower.starts_with("debug")
        || lower.starts_with("info")
        || lower.starts_with("warn")
        || lower.starts_with("error")
        || lower.starts_with("clear")
        || lower.starts_with("delete")
        || lower.starts_with("remove")
        || lower.starts_with("destroy")
        || lower.starts_with("revoke")
        || lower.starts_with("invalidate")
        || lower.starts_with("get")
        || lower.starts_with("find")
        || lower.starts_with("load")
        || lower.starts_with("read")
        || lower.starts_with("fetch")
        || lower.starts_with("lookup")
        || lower.starts_with("has")
        || (lower.starts_with("is") && !lower.starts_with("issue"))
        || lower.starts_with("check")
        || lower.starts_with("verify")
        || lower.starts_with("validate")
        || lower.starts_with("count")
        || lower.starts_with("list")
}

fn is_unguarded_auth_completion<'a>(
    analyzer: &mut Analyzer<'a>,
    stmt: Node<'a>,
    result_var: Option<&str>,
    verified_vars: &HashSet<String>,
) -> bool {
    // If the statement itself passes/returns `verified` (e.g. `res.send({ verified })`), it is
    // reporting the verification status rather than blindly granting a session.
    if stmt_references_verified(analyzer, stmt, result_var, verified_vars) {
        return false;
    }
    if analyzer.budget_exhausted {
        return false;
    }
    let source = analyzer.source;
    let text = expr_text(source, stmt);
    // Sending an error HTTP status is safe.
    if text.contains(".status(4") || text.contains(".status(5") || text.contains("sendStatus(4") {
        return false;
    }
    // Look for a call expression performing session/auth issuance or sending an unguarded response.
    let mut stack = vec![stmt];
    while let Some(node) = stack.pop() {
        if !analyzer.spend_step() {
            return false;
        }
        if node.kind() == "call_expression" {
            if let Some(callee) = child_by_field(node, "function") {
                let inner = strip_parens_and_ts(callee);
                let name = match inner.kind() {
                    "identifier" => expr_text(source, inner),
                    "member_expression" => member_property_name(source, inner).unwrap_or(""),
                    _ => "",
                };
                let lower = name.to_ascii_lowercase();
                // Ignore logging, telemetry, read/lookup queries, and cleanup helpers.
                if is_readonly_or_cleanup_call(&lower) {
                    continue;
                }
                // Direct session/token/response sinks, or helper passing the HTTP response object.
                let passes_res = call_arguments(node).iter().any(|&a| {
                    let t = expr_text(source, strip_parens_and_ts(a)).to_ascii_lowercase();
                    matches!(t.as_str(), "res" | "response" | "reply" | "ctx")
                });
                if matches!(
                    name,
                    "signIn"
                        | "signin"
                        | "login"
                        | "logIn"
                        | "authorize"
                        | "createSession"
                        | "issueSession"
                        | "issueToken"
                        | "sign"
                        | "cookie"
                        | "json"
                        | "send"
                        | "redirect"
                ) || lower.contains("session")
                    || lower.contains("signin")
                    || lower.contains("login")
                    || lower.contains("issuetoken")
                    || passes_res
                {
                    if matches!(name, "json" | "send" | "redirect" | "cookie") {
                        let recv = child_by_field(inner, "object")
                            .map(|o| expr_text(source, strip_parens_and_ts(o)).to_ascii_lowercase())
                            .unwrap_or_default();
                        if recv == "res"
                            || recv == "response"
                            || recv == "reply"
                            || recv.starts_with("res.")
                        {
                            return true;
                        }
                    } else if matches!(name, "sign") {
                        let recv = child_by_field(inner, "object")
                            .map(|o| expr_text(source, strip_parens_and_ts(o)).to_ascii_lowercase())
                            .unwrap_or_default();
                        if recv.contains("jwt") || recv.contains("jws") || recv.contains("token") {
                            return true;
                        }
                    } else {
                        return true;
                    }
                }
            }
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            stack.push(child);
        }
    }
    false
}
