//! Rule metadata and table-driven security matchers for TypeScript and JavaScript own-code checks.

use std::collections::HashSet;

use tree_sitter::Node;

use super::{
    call_arguments, child_by_field, expr_text, extract_string_literal, is_within_test_assertion,
    member_property_name, strip_parens_and_ts, Analyzer, Env, Hit, Value, ValueKind,
};

/// Rule metadata emitted in JSON, text, and SARIF output.
#[derive(Clone, Copy)]
pub(in crate::scanner::own_code) struct RuleInfo {
    pub id: &'static str,
    pub cwe: u32,
    pub message: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(in crate::scanner::own_code) enum TsRule {
    SqlInjection,
    ExpressDirectoryListing,
    AngularBypassSecurityTrust,
    UrlSubstringCheck,
    RateLimitForwardedHeader,
    NoSqlInjection,
    WebAuthnUnverified,
    WeakPasswordHash,
    CommandInjection,
    CodeInjection,
    Xxe,
    JwtUnsafeVerify,
}

impl TsRule {
    pub(in crate::scanner::own_code) const ALL: [Self; 12] = [
        Self::SqlInjection,
        Self::ExpressDirectoryListing,
        Self::AngularBypassSecurityTrust,
        Self::UrlSubstringCheck,
        Self::RateLimitForwardedHeader,
        Self::NoSqlInjection,
        Self::WebAuthnUnverified,
        Self::WeakPasswordHash,
        Self::CommandInjection,
        Self::CodeInjection,
        Self::Xxe,
        Self::JwtUnsafeVerify,
    ];

    pub(in crate::scanner::own_code) const fn info(self) -> RuleInfo {
        match self {
            Self::SqlInjection => RuleInfo {
                id: "ts-sql-injection",
                cwe: 89,
                message: "User input from a web request is built directly into a SQL query string. An attacker can change the query to read, alter, or delete database records. Pass user values as query parameters (such as ? or $1 with a separate values or replacements list) instead of joining them into SQL text.",
            },
            Self::ExpressDirectoryListing => RuleInfo {
                id: "ts-express-directory-listing",
                cwe: 548,
                message: "This route uses serve-index to publish a browsable directory listing to visitors. Anyone who visits the URL can see every file in that folder and may discover sensitive files or logs. Remove serve-index and serve only specific allowed files instead.",
            },
            Self::AngularBypassSecurityTrust => RuleInfo {
                id: "ts-angular-bypass-security-trust",
                cwe: 79,
                message: "Untrusted input from the page URL or route is passed to Angular's bypassSecurityTrust helper, which turns off built-in cross-site scripting protection. An attacker can craft a link that runs malicious scripts in a visitor's browser. Let Angular escape the value automatically, or sanitize it with a trusted HTML sanitizer such as DOMPurify before trusting it.",
            },
            Self::UrlSubstringCheck => RuleInfo {
                id: "ts-url-substring-check",
                cwe: 601,
                message: "A URL check uses substring matching instead of parsing the address. An attacker can place the allowed address inside a query string or path on their own domain and slip past the check. Parse the URL with new URL(...) and compare its exact origin or hostname instead.",
            },
            Self::RateLimitForwardedHeader => RuleInfo {
                id: "ts-rate-limit-forwarded-header",
                cwe: 290,
                message: "This rate limiter builds its client key from a request forwarding header such as X-Forwarded-For. Any caller can send a different fake header on each request to bypass the rate limit. Remove the forwarding-header read and rely on req.ip with Express trust proxy configured for your proxies.",
            },
            Self::NoSqlInjection => RuleInfo {
                id: "ts-nosql-injection",
                cwe: 943,
                message: "User input from a web request is placed directly into a NoSQL query filter without checking that it is a plain value. An attacker can send query operators such as $ne or $where to bypass filters or modify other records. Validate that the value is a string or number (such as typeof value === 'string' or String(value)) and avoid dynamic $where queries.",
            },
            Self::WebAuthnUnverified => RuleInfo {
                id: "ts-webauthn-unverified",
                cwe: 287,
                message: "This passkey handler verifies a WebAuthn response but continues signing the user in or completing the request even when verification.verified is false. An attacker with an invalid signature can bypass passkey authentication. Check if (!verification.verified) and return an error response or throw before issuing a session or saving credentials.",
            },
            Self::WeakPasswordHash => RuleInfo {
                id: "ts-weak-password-hash",
                cwe: 916,
                message: "A password is hashed with a fast, unsalted digest algorithm (such as MD5, SHA-1, or plain SHA-256) instead of a slow password-hashing function. If password hashes leak, attackers can crack them rapidly. Hash passwords with Argon2, bcrypt, or crypto.scrypt using a unique per-password salt.",
            },
            Self::CommandInjection => RuleInfo {
                id: "ts-command-injection",
                cwe: 78,
                message: "User input from a web request reaches a shell command. An attacker can inject shell operators such as ;, |, or $() to run arbitrary commands on the server. Use execFile or spawn with a fixed program path, keep shell disabled, and pass user values as separate array arguments.",
            },
            Self::CodeInjection => RuleInfo {
                id: "ts-code-injection",
                cwe: 94,
                message: "User input from a web request is evaluated as JavaScript code via eval, new Function, or Node's vm module. An attacker can run arbitrary code inside the server process. Replace dynamic code evaluation with a safe data parser or an explicit allowlist of operations.",
            },
            Self::Xxe => RuleInfo {
                id: "ts-xxe",
                cwe: 611,
                message: "This code requests XML entity substitution. Untrusted XML input can read local server files or make internal network requests. Disable external entity resolution when parsing XML.",
            },
            Self::JwtUnsafeVerify => RuleInfo {
                id: "ts-jwt-unsafe-verify",
                cwe: 347,
                message: "JWT verification specifies the unsigned 'none' algorithm or an empty secret. Depending on library version and key settings, verification may fail or accept forged tokens. Remove 'none' from the algorithms list and verify tokens with a non-empty secret or public key.",
            },
        }
    }
}

/// Forwarding headers that clients can spoof directly when read in a rate-limit key generator.
const SPOOFABLE_FORWARDING_HEADERS: &[&str] = &[
    "x-forwarded-for",
    "x-real-ip",
    "client-ip",
    "x-client-ip",
    "forwarded",
    "cf-connecting-ip",
    "true-client-ip",
    "x-cluster-client-ip",
    "fastly-client-ip",
];

/// Angular DomSanitizer methods that disable built-in sanitization.
const ANGULAR_BYPASS_METHODS: &[&str] = &[
    "bypassSecurityTrustHtml",
    "bypassSecurityTrustScript",
    "bypassSecurityTrustUrl",
    "bypassSecurityTrustResourceUrl",
    "bypassSecurityTrustStyle",
];

/// General SQL driver/ORM query execution method names.
const SQL_QUERY_METHODS: &[&str] = &[
    "query",
    "execute",
    "exec",
    "prepare",
    "all",
    "get",
    "run",
    "raw",
    "each",
    "one",
    "many",
    "any",
    "none",
    "oneOrNone",
    "manyOrNone",
];

/// Unconditional raw-SQL ORM methods whose first string argument is always SQL.
const RAW_SQL_ORM_METHODS: &[&str] = &["$queryRawUnsafe", "$executeRawUnsafe"];

/// Receiver names that identify a Sequelize / Knex / TypeORM SQL execution object.
const SQL_ORM_RECEIVERS: &[&str] = &[
    "sequelize",
    "knex",
    "queryrunner",
    "entitymanager",
    "datasource",
];

/// Rate-limit options that identify an express-rate-limit / express-slow-down options object.
const RATE_LIMIT_OPTION_KEYS: &[&str] = &[
    "windowMs",
    "max",
    "limit",
    "delayAfter",
    "delayMs",
    "standardHeaders",
    "legacyHeaders",
];

/// Returns true if a header name (case-insensitive) is a client-spoofable forwarding header.
pub(super) fn is_spoofable_forwarding_header(header: &str) -> bool {
    let trimmed = header.trim();
    SPOOFABLE_FORWARDING_HEADERS
        .iter()
        .any(|h| h.eq_ignore_ascii_case(trimmed))
}

/// Returns true if `text` is a literal HTTP(S) URL with a non-empty host component.
pub(super) fn is_http_url_literal(text: &str) -> bool {
    let rest = if let Some(r) = text.strip_prefix("https://") {
        r
    } else if let Some(r) = text.strip_prefix("http://") {
        r
    } else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    !host.is_empty()
        && !host.chars().any(char::is_whitespace)
        && (host.contains('.') || host.starts_with("localhost"))
}

/// Returns true when the static text of a query string contains a recognizable SQL clause.
pub(super) fn has_sql_statement_syntax(text: &str) -> bool {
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
        || has_pair("MERGE", "INTO")
}

/// Returns true if an expression is plainly non-URL text such as an error message or log body.
fn is_excluded_non_url_expr(source: &str, node: Node<'_>) -> bool {
    let inner = strip_parens_and_ts(node);
    let name = match inner.kind() {
        "identifier" => expr_text(source, inner),
        "member_expression" => {
            if let Some(obj) = child_by_field(inner, "object") {
                let obj_text = expr_text(source, obj).to_ascii_lowercase();
                if obj_text.ends_with("error")
                    || obj_text.ends_with("err")
                    || obj_text.contains("message")
                {
                    return true;
                }
            }
            member_property_name(source, inner).unwrap_or("")
        }
        _ => return false,
    };
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "message" | "msg" | "error" | "err" | "text" | "body" | "html" | "content" | "output"
    )
}

/// Checks `serve-index` directory-listing calls (`ts-express-directory-listing`).
pub(super) fn check_serve_index<'a>(
    analyzer: &mut Analyzer<'a>,
    call: Node<'a>,
    callee_node: Node<'a>,
    callee_val: &Value,
) {
    if callee_val.kind == ValueKind::ServeIndexFn {
        analyzer.record(TsRule::ExpressDirectoryListing, call);
        return;
    }
    // Inline CJS call: `require('serve-index')('public', ...)`
    let inner = strip_parens_and_ts(callee_node);
    if inner.kind() == "call_expression" {
        if let Some(req_fn) = child_by_field(inner, "function") {
            if expr_text(analyzer.source, req_fn) == "require" {
                let req_args = call_arguments(inner);
                if let Some(&first) = req_args.first() {
                    if extract_string_literal(analyzer.source, first).as_deref()
                        == Some("serve-index")
                    {
                        analyzer.record(TsRule::ExpressDirectoryListing, call);
                    }
                }
            }
        }
    }
}

/// Checks SQL injection at database query calls (`ts-sql-injection`).
pub(super) fn check_sql_injection<'a>(
    analyzer: &mut Analyzer<'a>,
    call: Node<'a>,
    callee_node: Node<'a>,
    args: &[Node<'a>],
    arg_vals: &[Value],
    env: &Env,
) {
    // Tagged template literals (e.g. `sql\`SELECT ... ${x}\``) are parameterized, not raw concat.
    if let Some(raw_args) = child_by_field(call, "arguments") {
        if raw_args.kind() == "template_string" {
            return;
        }
    }
    let callee = strip_parens_and_ts(callee_node);
    if callee.kind() != "member_expression" {
        return;
    }
    let Some(method) = member_property_name(analyzer.source, callee) else {
        return;
    };
    let Some(first_arg) = args.first().copied() else {
        return;
    };
    let Some(first_val) = arg_vals.first() else {
        return;
    };

    let is_raw_orm = RAW_SQL_ORM_METHODS.contains(&method);
    let receiver_is_orm = child_by_field(callee, "object").is_some_and(|obj| {
        let obj_val = analyzer.eval_expr_readonly(obj, env);
        if obj_val.kind == ValueKind::SqlClient {
            return true;
        }
        let prop = if obj.kind() == "member_expression" {
            member_property_name(analyzer.source, obj).unwrap_or("")
        } else {
            expr_text(analyzer.source, obj)
        };
        let lower = prop.to_ascii_lowercase();
        SQL_ORM_RECEIVERS.iter().any(|r| lower == *r)
    });

    if !is_raw_orm && !SQL_QUERY_METHODS.contains(&method) {
        return;
    }

    // Check direct SQL string argument (first_arg).
    let direct_sqli = if is_raw_orm {
        first_val.tainted_http
    } else if receiver_is_orm && matches!(method, "query" | "raw") {
        first_val.tainted_http
            && (first_val.has_sql_clause
                || first_val
                    .constant
                    .as_deref()
                    .is_some_and(has_sql_statement_syntax)
                || !is_static_only_query(analyzer.source, first_arg))
    } else {
        first_val.tainted_http && first_val.has_sql_clause
    };

    if direct_sqli {
        analyzer.record(TsRule::SqlInjection, call);
        return;
    }

    // Check pg/mysql query config object: `pool.query({ text: `SELECT ... ${x}` })`
    let first_inner = strip_parens_and_ts(first_arg);
    if first_inner.kind() == "object" {
        let mut cursor = first_inner.walk();
        for child in first_inner.named_children(&mut cursor) {
            if child.kind() != "pair" {
                continue;
            }
            let Some(key_node) = child_by_field(child, "key") else {
                continue;
            };
            let key = extract_string_literal(analyzer.source, key_node)
                .unwrap_or_else(|| expr_text(analyzer.source, key_node).to_string());
            if matches!(key.as_str(), "text" | "sql") {
                if let Some(val_node) = child_by_field(child, "value") {
                    let val = analyzer.eval_expr_readonly(val_node, env);
                    if val.tainted_http && (val.has_sql_clause || receiver_is_orm) {
                        analyzer.record(TsRule::SqlInjection, call);
                        return;
                    }
                }
            }
        }
    }
}

/// Returns true if an expression is plainly a static string literal with no interpolation/concat.
fn is_static_only_query(source: &str, node: Node<'_>) -> bool {
    let inner = strip_parens_and_ts(node);
    extract_string_literal(source, inner).is_some()
}

/// Checks Angular `DomSanitizer.bypassSecurityTrust*` with untrusted URL/route input (`ts-angular-bypass-security-trust`).
pub(super) fn check_angular_bypass_security_trust<'a>(
    analyzer: &mut Analyzer<'a>,
    call: Node<'a>,
    callee_node: Node<'a>,
    arg_vals: &[Value],
    env: &Env,
) {
    let callee = strip_parens_and_ts(callee_node);
    if callee.kind() != "member_expression" {
        return;
    }
    let Some(method) = member_property_name(analyzer.source, callee) else {
        return;
    };
    if !ANGULAR_BYPASS_METHODS.contains(&method) {
        return;
    }
    let Some(first_val) = arg_vals.first() else {
        return;
    };
    if !(first_val.tainted_browser || first_val.tainted_http) {
        return;
    }
    // Verify receiver is a DomSanitizer binding/field, or file imports DomSanitizer from Angular.
    let receiver_is_sanitizer = child_by_field(callee, "object").is_some_and(|obj| {
        let recv_val = analyzer.eval_expr_readonly(obj, env);
        recv_val.kind == ValueKind::DomSanitizer || analyzer.module.imports_angular_dom_sanitizer
    });
    if receiver_is_sanitizer {
        analyzer.record(TsRule::AngularBypassSecurityTrust, call);
    }
}

/// Checks URL substring validation via `.includes()` or `.indexOf()` (`ts-url-substring-check`).
pub(super) fn check_url_substring_check<'a>(
    analyzer: &mut Analyzer<'a>,
    call: Node<'a>,
    callee_node: Node<'a>,
    args: &[Node<'a>],
    arg_vals: &[Value],
    env: &Env,
) {
    if is_within_test_assertion(analyzer.source, call) {
        return;
    }
    let callee = strip_parens_and_ts(callee_node);
    if callee.kind() != "member_expression" {
        return;
    }
    let Some(method) = member_property_name(analyzer.source, callee) else {
        return;
    };
    let Some((check_expr, positive)) = (match method {
        "includes" => Some((call, true)),
        "indexOf" => substring_indexof_check(analyzer.source, call),
        _ => None,
    }) else {
        return;
    };
    let Some(obj_node) = child_by_field(callee, "object") else {
        return;
    };
    let obj_val = analyzer.eval_expr_readonly(obj_node, env);
    // `allowlist.includes(url)` is exact array membership (safe), NOT substring matching!
    if obj_val.kind == ValueKind::UrlAllowlist {
        return;
    }
    let Some(needle_val) = arg_vals.first() else {
        return;
    };
    // Case A: needle comes from iterating over a URL-literal allowlist (`for (const u of allowlist)`).
    if needle_val.kind == ValueKind::UrlAllowlistItem {
        // Also ignore empty/non-string receivers if obviously constant.
        if obj_val.constant.is_none() {
            analyzer.record(TsRule::UrlSubstringCheck, call);
        }
        return;
    }
    // Case B: needle is a literal `http(s)://host...` string checked against a dynamic URL,
    // and the substring check guards a redirect, navigation, or fetch sink on that URL.
    if obj_val.constant.is_some() {
        return;
    }
    let needle_is_url = needle_val
        .constant
        .as_deref()
        .is_some_and(is_http_url_literal)
        || args
            .first()
            .and_then(|&n| extract_string_literal(analyzer.source, n))
            .is_some_and(|s| is_http_url_literal(&s));
    if needle_is_url
        && !is_excluded_non_url_expr(analyzer.source, obj_node)
        && guards_url_sink(analyzer, check_expr, positive, obj_node, &obj_val, env)
    {
        analyzer.record(TsRule::UrlSubstringCheck, call);
    }
}

/// Checks whether an `.indexOf(...)` call is used in a substring presence comparison
/// (`!== -1`, `!= -1`, `>= 0`, `> -1`, `~x.indexOf(...)`, or their negated forms `=== -1`, `< 0`).
/// Returns `Some((expr, is_positive))` where `is_positive` is `true` when the expression tests
/// that the substring IS present.
fn substring_indexof_check<'a>(source: &str, call: Node<'a>) -> Option<(Node<'a>, bool)> {
    let mut current = call;
    while let Some(parent) = current.parent() {
        match parent.kind() {
            "parenthesized_expression" => current = parent,
            "unary_expression" => {
                return child_by_field(parent, "operator")
                    .is_some_and(|op| expr_text(source, op) == "~")
                    .then_some((parent, true));
            }
            "binary_expression" => {
                let op = child_by_field(parent, "operator")
                    .map(|n| expr_text(source, n))
                    .unwrap_or("");
                let left = child_by_field(parent, "left");
                let right = child_by_field(parent, "right");
                let other = if left == Some(current) {
                    right
                } else if right == Some(current) {
                    left
                } else {
                    None
                };
                let other_text = other
                    .map(|n| expr_text(source, strip_parens_and_ts(n)).trim())
                    .unwrap_or("");
                let positive = match op {
                    "!==" | "!=" if other_text == "-1" => true,
                    "===" | "==" if other_text == "-1" => false,
                    ">" if left == Some(current) && other_text == "-1" => true,
                    "<" if right == Some(current) && other_text == "-1" => true,
                    ">=" if left == Some(current) && other_text == "0" => true,
                    "<=" if right == Some(current) && other_text == "0" => true,
                    "<" if left == Some(current) && other_text == "0" => false,
                    ">" if right == Some(current) && other_text == "0" => false,
                    "<=" if left == Some(current) && other_text == "-1" => false,
                    ">=" if right == Some(current) && other_text == "-1" => false,
                    _ => return None,
                };
                return Some((parent, positive));
            }
            _ => return None,
        }
    }
    None
}

const MAX_FLAG_FOLLOW_DEPTH: usize = 8;

struct GuardTarget<'a> {
    subject_text: &'a str,
    subject_is_ident: bool,
    tainted_http: bool,
    tainted_browser: bool,
}

/// Unwraps string-preserving wrappers like `.toLowerCase()`, `.trim()`, `String(x)`,
/// or `(x || '')` to find the underlying URL expression being checked.
fn extract_url_subject<'a>(source: &str, mut node: Node<'a>) -> Node<'a> {
    loop {
        node = strip_parens_and_ts(node);
        match node.kind() {
            "call_expression" => {
                let Some(callee) = child_by_field(node, "function") else {
                    break;
                };
                let inner = strip_parens_and_ts(callee);
                if inner.kind() == "member_expression" {
                    let method = member_property_name(source, inner).unwrap_or("");
                    if matches!(
                        method,
                        "toLowerCase"
                            | "toUpperCase"
                            | "trim"
                            | "trimStart"
                            | "trimEnd"
                            | "toString"
                            | "slice"
                            | "substring"
                            | "normalize"
                    ) {
                        if let Some(obj) = child_by_field(inner, "object") {
                            node = obj;
                            continue;
                        }
                    }
                } else if inner.kind() == "identifier"
                    && matches!(
                        expr_text(source, inner),
                        "String" | "decodeURI" | "decodeURIComponent" | "encodeURI"
                    )
                {
                    let args = call_arguments(node);
                    if let Some(&first) = args.first() {
                        node = first;
                        continue;
                    }
                }
                break;
            }
            "binary_expression" => {
                let op = child_by_field(node, "operator")
                    .map(|n| expr_text(source, n))
                    .unwrap_or("");
                if matches!(op, "||" | "??") {
                    if let (Some(left), Some(right)) =
                        (child_by_field(node, "left"), child_by_field(node, "right"))
                    {
                        if extract_string_literal(source, right).is_some() {
                            node = left;
                            continue;
                        }
                    }
                }
                break;
            }
            _ => break,
        }
    }
    strip_parens_and_ts(node)
}

/// Returns true if a URL substring check guards a redirect, navigation, or fetch sink
/// whose target is derived from the checked URL.
/// Look-ahead work is charged to the file's step budget so exhaustion fails closed.
fn guards_url_sink<'a>(
    analyzer: &mut Analyzer<'a>,
    check_expr: Node<'a>,
    positive: bool,
    obj_node: Node<'a>,
    obj_val: &Value,
    env: &Env,
) -> bool {
    let subject = extract_url_subject(analyzer.source, obj_node);
    let subject_text = expr_text(analyzer.source, subject).trim();
    if subject_text.is_empty() {
        return false;
    }
    let target = GuardTarget {
        subject_text,
        subject_is_ident: subject.kind() == "identifier",
        tainted_http: obj_val.tainted_http,
        tainted_browser: obj_val.tainted_browser,
    };
    expr_guards_url_sink(analyzer, check_expr, positive, &target, env, 0)
}

fn expr_guards_url_sink<'a>(
    analyzer: &mut Analyzer<'a>,
    expr: Node<'a>,
    initial_positive: bool,
    target: &GuardTarget<'a>,
    env: &Env,
    follow_depth: usize,
) -> bool {
    let source = analyzer.source;
    let mut current = expr;
    let mut positive = initial_positive;

    while let Some(parent) = current.parent() {
        if analyzer.budget_exhausted {
            return false;
        }
        match parent.kind() {
            "parenthesized_expression"
            | "as_expression"
            | "non_null_expression"
            | "satisfies_expression" => {
                current = parent;
            }
            "unary_expression" => {
                if child_by_field(parent, "operator").is_some_and(|op| expr_text(source, op) == "!")
                {
                    positive = !positive;
                    current = parent;
                } else {
                    break;
                }
            }
            "binary_expression" => {
                let op = child_by_field(parent, "operator")
                    .map(|n| expr_text(source, n))
                    .unwrap_or("");
                let left = child_by_field(parent, "left");
                let right = child_by_field(parent, "right");
                match op {
                    "&&" => {
                        if left == Some(current) && positive {
                            if let Some(rhs) = right {
                                if subtree_has_matching_sink(analyzer, rhs, target, env) {
                                    return true;
                                }
                                if analyzer.budget_exhausted {
                                    return false;
                                }
                            }
                        }
                        current = parent;
                    }
                    "||" => {
                        if left == Some(current) && !positive {
                            if let Some(rhs) = right {
                                if subtree_has_matching_sink(analyzer, rhs, target, env) {
                                    return true;
                                }
                                if analyzer.budget_exhausted {
                                    return false;
                                }
                            }
                        }
                        current = parent;
                    }
                    "===" | "==" | "!==" | "!=" => {
                        let other = if left == Some(current) { right } else { left };
                        let other_kind = other.map(|n| strip_parens_and_ts(n).kind());
                        let is_eq = matches!(op, "===" | "==");
                        match other_kind {
                            Some("true") => {
                                if !is_eq {
                                    positive = !positive;
                                }
                                current = parent;
                            }
                            Some("false") => {
                                if is_eq {
                                    positive = !positive;
                                }
                                current = parent;
                            }
                            _ => break,
                        }
                    }
                    _ => break,
                }
            }
            "if_statement" => {
                if child_by_field(parent, "condition") == Some(current) {
                    if positive {
                        if let Some(cons) = child_by_field(parent, "consequence") {
                            if subtree_has_matching_sink(analyzer, cons, target, env) {
                                return true;
                            }
                        }
                    } else {
                        if let Some(alt) = child_by_field(parent, "alternative") {
                            if subtree_has_matching_sink(analyzer, alt, target, env) {
                                return true;
                            }
                            if analyzer.budget_exhausted {
                                return false;
                            }
                        }
                        if let Some(cons) = child_by_field(parent, "consequence") {
                            if stmt_definitely_exits(cons)
                                && following_siblings_have_matching_sink(
                                    analyzer,
                                    parent,
                                    target,
                                    env,
                                    stmt_definitely_returns_or_throws(cons),
                                )
                            {
                                return true;
                            }
                        }
                    }
                }
                break;
            }
            "ternary_expression" => {
                if child_by_field(parent, "condition") == Some(current) {
                    let branch = if positive {
                        child_by_field(parent, "consequence")
                    } else {
                        child_by_field(parent, "alternative")
                    };
                    if let Some(branch) = branch {
                        if subtree_has_matching_sink(analyzer, branch, target, env) {
                            return true;
                        }
                        if analyzer.budget_exhausted {
                            return false;
                        }
                        let aliases = initial_aliases(target);
                        if expr_matches_target(analyzer, branch, target, &aliases, env)
                            && value_feeds_url_sink(analyzer, parent, env)
                        {
                            return true;
                        }
                    }
                }
                break;
            }
            "variable_declarator" => {
                if child_by_field(parent, "value") == Some(current) {
                    if let Some(name_node) = child_by_field(parent, "name") {
                        if name_node.kind() == "identifier" {
                            if follow_depth >= MAX_FLAG_FOLLOW_DEPTH {
                                analyzer.budget_exhausted = true;
                                return false;
                            }
                            let flag_name = expr_text(source, name_node);
                            if let Some(decl_stmt) = enclosing_statement(parent) {
                                if flag_uses_guard_sink(
                                    analyzer,
                                    decl_stmt,
                                    flag_name,
                                    positive,
                                    target,
                                    env,
                                    follow_depth + 1,
                                ) {
                                    return true;
                                }
                            }
                        }
                    }
                }
                break;
            }
            "assignment_expression" => {
                if child_by_field(parent, "right") == Some(current) {
                    if let Some(left) = child_by_field(parent, "left") {
                        let left_inner = strip_parens_and_ts(left);
                        if left_inner.kind() == "identifier" {
                            if follow_depth >= MAX_FLAG_FOLLOW_DEPTH {
                                analyzer.budget_exhausted = true;
                                return false;
                            }
                            let flag_name = expr_text(source, left_inner);
                            if let Some(stmt) = enclosing_statement(parent) {
                                if flag_uses_guard_sink(
                                    analyzer,
                                    stmt,
                                    flag_name,
                                    positive,
                                    target,
                                    env,
                                    follow_depth + 1,
                                ) {
                                    return true;
                                }
                            }
                        }
                    }
                }
                break;
            }
            "return_statement" => {
                if follow_depth == 0
                    && target.subject_is_ident
                    && helper_return_guards_sink(analyzer, parent, target.subject_text, positive)
                {
                    return true;
                }
                break;
            }
            "arrow_function" => {
                if follow_depth == 0
                    && target.subject_is_ident
                    && child_by_field(parent, "body") == Some(current)
                    && helper_fn_guards_sink(analyzer, parent, target.subject_text, positive)
                {
                    return true;
                }
                break;
            }
            _ => break,
        }
    }
    false
}

/// Checks if a local boolean flag assigned from a URL substring check is subsequently tested
/// to guard a redirect, navigation, or fetch sink in the same block.
fn flag_uses_guard_sink<'a>(
    analyzer: &mut Analyzer<'a>,
    decl_stmt: Node<'a>,
    flag_name: &str,
    positive: bool,
    target: &GuardTarget<'a>,
    env: &Env,
    follow_depth: usize,
) -> bool {
    let Some(container) = decl_stmt.parent() else {
        return false;
    };
    if !is_statement_container(container.kind()) {
        return false;
    }
    let source = analyzer.source;
    let mut cursor = container.walk();
    let mut after = false;
    for stmt in container.named_children(&mut cursor) {
        if stmt == decl_stmt {
            after = true;
            continue;
        }
        if !after {
            continue;
        }
        let mut stack = vec![stmt];
        while let Some(node) = stack.pop() {
            if !analyzer.spend_step() {
                return false;
            }
            if node.kind() == "identifier" && expr_text(source, node) == flag_name {
                let is_lhs = node.parent().is_some_and(|p| {
                    matches!(
                        p.kind(),
                        "assignment_expression" | "augmented_assignment_expression"
                    ) && child_by_field(p, "left") == Some(node)
                });
                if is_lhs {
                    return false;
                }
                if expr_guards_url_sink(analyzer, node, positive, target, env, follow_depth) {
                    return true;
                }
                if analyzer.budget_exhausted {
                    return false;
                }
            }
            let mut c = node.walk();
            let children: Vec<Node<'a>> = node.named_children(&mut c).collect();
            for child in children.into_iter().rev() {
                stack.push(child);
            }
        }
    }
    false
}

/// Checks if a `return <check>` inside a named same-file helper function is called as a guard
/// for a redirect, navigation, or fetch sink in the same file.
fn helper_return_guards_sink<'a>(
    analyzer: &mut Analyzer<'a>,
    return_stmt: Node<'a>,
    param_name: &str,
    positive: bool,
) -> bool {
    let mut cur = return_stmt.parent();
    while let Some(node) = cur {
        if matches!(
            node.kind(),
            "function_declaration" | "function_expression" | "arrow_function"
        ) {
            return helper_fn_guards_sink(analyzer, node, param_name, positive);
        }
        if matches!(node.kind(), "class_declaration" | "program") {
            break;
        }
        cur = node.parent();
    }
    false
}

fn helper_fn_guards_sink<'a>(
    analyzer: &mut Analyzer<'a>,
    func: Node<'a>,
    param_name: &str,
    positive: bool,
) -> bool {
    let source = analyzer.source;
    let fn_name = match func.kind() {
        "function_declaration" => child_by_field(func, "name").map(|n| expr_text(source, n)),
        "arrow_function" | "function_expression" => func.parent().and_then(|p| {
            (p.kind() == "variable_declarator" && child_by_field(p, "value") == Some(func))
                .then(|| child_by_field(p, "name"))
                .flatten()
                .filter(|n| n.kind() == "identifier")
                .map(|n| expr_text(source, n))
        }),
        _ => None,
    };
    let Some(fn_name) = fn_name else {
        return false;
    };
    let Some(param_idx) = find_param_index(source, func, param_name) else {
        return false;
    };

    // Walk up to the file root and inspect calls to `fn_name`, charging the file step budget.
    let caller_env = analyzer.module.values.clone();
    let mut root = func;
    while let Some(p) = root.parent() {
        root = p;
    }
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if !analyzer.spend_step() {
            return false;
        }
        if node.kind() == "call_expression" {
            if let Some(callee) = child_by_field(node, "function") {
                let inner = strip_parens_and_ts(callee);
                if inner.kind() == "identifier" && expr_text(source, inner) == fn_name {
                    let args = call_arguments(node);
                    if let Some(&arg) = args.get(param_idx) {
                        let arg_subject = extract_url_subject(source, arg);
                        let arg_text = expr_text(source, arg_subject).trim();
                        if !arg_text.is_empty() && extract_string_literal(source, arg).is_none() {
                            let arg_target = GuardTarget {
                                subject_text: arg_text,
                                subject_is_ident: arg_subject.kind() == "identifier",
                                tainted_http: false,
                                tainted_browser: false,
                            };
                            if expr_guards_url_sink(
                                analyzer,
                                node,
                                positive,
                                &arg_target,
                                &caller_env,
                                1,
                            ) {
                                return true;
                            }
                            if analyzer.budget_exhausted {
                                return false;
                            }
                        }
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

fn find_param_index(source: &str, func: Node<'_>, param_name: &str) -> Option<usize> {
    if let Some(param) = child_by_field(func, "parameter") {
        return (param.kind() == "identifier" && expr_text(source, param) == param_name)
            .then_some(0);
    }
    let params = child_by_field(func, "parameters")?;
    let mut cursor = params.walk();
    for (idx, p) in params
        .named_children(&mut cursor)
        .filter(|n| matches!(n.kind(), "required_parameter" | "optional_parameter"))
        .enumerate()
    {
        if let Some(pat) = child_by_field(p, "pattern").or_else(|| child_by_field(p, "name")) {
            if pat.kind() == "identifier" && expr_text(source, pat) == param_name {
                return Some(idx);
            }
        }
    }
    None
}

fn is_statement_container(kind: &str) -> bool {
    matches!(
        kind,
        "statement_block" | "program" | "switch_case" | "switch_default"
    )
}

fn enclosing_statement<'a>(mut node: Node<'a>) -> Option<Node<'a>> {
    while let Some(parent) = node.parent() {
        if is_statement_container(parent.kind()) {
            return Some(node);
        }
        node = parent;
    }
    None
}

/// Returns true if a statement or block unconditionally exits normal fallthrough control flow.
fn stmt_definitely_exits(node: Node<'_>) -> bool {
    match node.kind() {
        "return_statement" | "throw_statement" | "break_statement" | "continue_statement" => true,
        "statement_block" => {
            let mut cursor = node.walk();
            let exits = node.named_children(&mut cursor).any(stmt_definitely_exits);
            exits
        }
        "if_statement" => {
            child_by_field(node, "consequence").is_some_and(stmt_definitely_exits)
                && child_by_field(node, "alternative").is_some_and(|alt| {
                    let mut c = alt.walk();
                    let exits = alt.named_children(&mut c).any(stmt_definitely_exits);
                    exits
                })
        }
        "labeled_statement" => child_by_field(node, "body").is_some_and(stmt_definitely_exits),
        _ => false,
    }
}

/// Returns true if a statement or block unconditionally returns or throws out of the enclosing
/// function (rather than merely breaking or continuing an inner loop or switch).
fn stmt_definitely_returns_or_throws(node: Node<'_>) -> bool {
    match node.kind() {
        "return_statement" | "throw_statement" => true,
        "statement_block" => {
            let mut cursor = node.walk();
            let exits = node
                .named_children(&mut cursor)
                .any(stmt_definitely_returns_or_throws);
            exits
        }
        "if_statement" => {
            child_by_field(node, "consequence").is_some_and(stmt_definitely_returns_or_throws)
                && child_by_field(node, "alternative").is_some_and(|alt| {
                    let mut c = alt.walk();
                    let exits = alt
                        .named_children(&mut c)
                        .any(stmt_definitely_returns_or_throws);
                    exits
                })
        }
        "labeled_statement" => {
            child_by_field(node, "body").is_some_and(stmt_definitely_returns_or_throws)
        }
        _ => false,
    }
}

fn is_function_or_module_boundary(kind: &str) -> bool {
    matches!(
        kind,
        "program"
            | "function_declaration"
            | "function_expression"
            | "arrow_function"
            | "method_definition"
            | "generator_function_declaration"
            | "generator_function"
            | "class_body"
            | "class_declaration"
            | "abstract_class_declaration"
            | "class"
    )
}

fn initial_aliases(target: &GuardTarget<'_>) -> HashSet<String> {
    let mut aliases = HashSet::new();
    if target.subject_is_ident {
        aliases.insert(target.subject_text.to_string());
    }
    aliases
}

/// Checks if a single expression (such as a ternary selecting a URL) flows directly
/// into a redirect, navigation, or fetch sink or into a local variable used in one.
fn value_feeds_url_sink<'a>(analyzer: &mut Analyzer<'a>, expr: Node<'a>, env: &Env) -> bool {
    let source = analyzer.source;
    let mut current = expr;
    while let Some(parent) = current.parent() {
        match parent.kind() {
            "parenthesized_expression"
            | "as_expression"
            | "non_null_expression"
            | "satisfies_expression"
            | "await_expression" => {
                current = parent;
            }
            "arguments" => {
                if let Some(call) = parent.parent() {
                    if call.kind() == "call_expression" {
                        let targets = sink_target_nodes(source, call);
                        if targets.into_iter().any(|t| node_contains_exact(t, current)) {
                            return true;
                        }
                    }
                }
                break;
            }
            "new_expression" => {
                current = parent;
            }
            "assignment_expression" => {
                if child_by_field(parent, "right") == Some(current) {
                    if !sink_target_nodes(source, parent).is_empty() {
                        return true;
                    }
                    if let Some(left) = child_by_field(parent, "left") {
                        let inner = strip_parens_and_ts(left);
                        if inner.kind() == "identifier" {
                            let dest = expr_text(source, inner);
                            if let Some(stmt) = enclosing_statement(parent) {
                                let dest_target = GuardTarget {
                                    subject_text: dest,
                                    subject_is_ident: true,
                                    tainted_http: false,
                                    tainted_browser: false,
                                };
                                return following_siblings_have_matching_sink(
                                    analyzer,
                                    stmt,
                                    &dest_target,
                                    env,
                                    false,
                                );
                            }
                        }
                    }
                }
                break;
            }
            "variable_declarator" => {
                if child_by_field(parent, "value") == Some(current) {
                    if let Some(name_node) = child_by_field(parent, "name") {
                        if name_node.kind() == "identifier" {
                            let dest = expr_text(source, name_node);
                            if let Some(decl_stmt) = enclosing_statement(parent) {
                                let dest_target = GuardTarget {
                                    subject_text: dest,
                                    subject_is_ident: true,
                                    tainted_http: false,
                                    tainted_browser: false,
                                };
                                return following_siblings_have_matching_sink(
                                    analyzer,
                                    decl_stmt,
                                    &dest_target,
                                    env,
                                    false,
                                );
                            }
                        }
                    }
                }
                break;
            }
            _ => break,
        }
    }
    false
}

fn node_contains_exact(haystack: Node<'_>, needle: Node<'_>) -> bool {
    haystack.start_byte() <= needle.start_byte() && needle.end_byte() <= haystack.end_byte()
}

fn following_siblings_have_matching_sink<'a>(
    analyzer: &mut Analyzer<'a>,
    stmt: Node<'a>,
    target: &GuardTarget<'a>,
    env: &Env,
    climb_blocks: bool,
) -> bool {
    let mut aliases = initial_aliases(target);
    let mut current = stmt;
    loop {
        let Some(parent) = current.parent() else {
            return false;
        };
        if is_statement_container(parent.kind()) {
            let mut after = false;
            let mut cursor = parent.walk();
            for sibling in parent.named_children(&mut cursor) {
                if sibling == current {
                    after = true;
                    continue;
                }
                if !after {
                    continue;
                }
                if scan_region_for_sink(analyzer, sibling, target, &mut aliases, env) {
                    return true;
                }
                if analyzer.budget_exhausted {
                    return false;
                }
            }
            if !climb_blocks {
                return false;
            }
        } else if !climb_blocks {
            return false;
        }
        if is_function_or_module_boundary(parent.kind()) {
            return false;
        }
        current = parent;
    }
}

fn subtree_has_matching_sink<'a>(
    analyzer: &mut Analyzer<'a>,
    root: Node<'a>,
    target: &GuardTarget<'a>,
    env: &Env,
) -> bool {
    let mut aliases = initial_aliases(target);
    scan_region_for_sink(analyzer, root, target, &mut aliases, env)
}

fn scan_region_for_sink<'a>(
    analyzer: &mut Analyzer<'a>,
    node: Node<'a>,
    target: &GuardTarget<'a>,
    aliases: &mut HashSet<String>,
    env: &Env,
) -> bool {
    if !analyzer.spend_step() {
        return false;
    }
    let source = analyzer.source;
    match node.kind() {
        "variable_declarator" => {
            if let (Some(name_node), Some(val_node)) =
                (child_by_field(node, "name"), child_by_field(node, "value"))
            {
                if scan_region_for_sink(analyzer, val_node, target, aliases, env) {
                    return true;
                }
                if analyzer.budget_exhausted {
                    return false;
                }
                if name_node.kind() == "identifier"
                    && expr_matches_target(analyzer, val_node, target, aliases, env)
                {
                    aliases.insert(expr_text(source, name_node).to_string());
                }
            }
            return false;
        }
        "assignment_expression" => {
            for sink_target in sink_target_nodes(source, node) {
                if expr_matches_target(analyzer, sink_target, target, aliases, env) {
                    return true;
                }
                if analyzer.budget_exhausted {
                    return false;
                }
            }
            if let (Some(left), Some(right)) =
                (child_by_field(node, "left"), child_by_field(node, "right"))
            {
                let left_inner = strip_parens_and_ts(left);
                if left_inner.kind() == "identifier"
                    && expr_matches_target(analyzer, right, target, aliases, env)
                {
                    aliases.insert(expr_text(source, left_inner).to_string());
                }
            }
        }
        "call_expression" => {
            for sink_target in sink_target_nodes(source, node) {
                if expr_matches_target(analyzer, sink_target, target, aliases, env) {
                    return true;
                }
                if analyzer.budget_exhausted {
                    return false;
                }
            }
        }
        "function_declaration" | "class_declaration" | "abstract_class_declaration" => {
            return false;
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if scan_region_for_sink(analyzer, child, target, aliases, env) {
            return true;
        }
        if analyzer.budget_exhausted {
            return false;
        }
    }
    false
}

/// Returns the URL target argument/RHS expression(s) when `node` is a redirect, navigation,
/// or fetch sink; returns an empty vector otherwise.
fn sink_target_nodes<'a>(source: &str, node: Node<'a>) -> Vec<Node<'a>> {
    match node.kind() {
        "call_expression" => {
            let Some(callee) = child_by_field(node, "function") else {
                return Vec::new();
            };
            let inner = strip_parens_and_ts(callee);
            let args = call_arguments(node);
            if args.is_empty() {
                return Vec::new();
            }
            match inner.kind() {
                "identifier" => {
                    let name = expr_text(source, inner);
                    match name {
                        "fetch" | "got" | "superagent" | "redirect" | "permanentRedirect"
                        | "temporaryRedirect" => vec![args[0]],
                        "axios" => {
                            let mut out = vec![args[0]];
                            if let Some(url_prop) = object_url_property(source, args[0]) {
                                out.push(url_prop);
                            }
                            out
                        }
                        _ => Vec::new(),
                    }
                }
                "member_expression" => {
                    let Some(method) = member_property_name(source, inner) else {
                        return Vec::new();
                    };
                    let obj = child_by_field(inner, "object").map(strip_parens_and_ts);
                    let obj_leaf = obj
                        .map(|o| {
                            if o.kind() == "member_expression" {
                                member_property_name(source, o).unwrap_or("")
                            } else {
                                expr_text(source, o)
                            }
                            .to_ascii_lowercase()
                        })
                        .unwrap_or_default();
                    match method {
                        "redirect" | "redirectTo" => args,
                        "location"
                            if matches!(
                                obj_leaf.as_str(),
                                "res" | "response" | "reply" | "ctx"
                            ) =>
                        {
                            vec![args[0]]
                        }
                        "setHeader" | "header" | "set" | "append" if args.len() >= 2 => {
                            if extract_string_literal(source, args[0])
                                .is_some_and(|h| h.eq_ignore_ascii_case("location"))
                            {
                                vec![args[1]]
                            } else {
                                Vec::new()
                            }
                        }
                        "writeHead" => args
                            .iter()
                            .skip(1)
                            .filter_map(|&a| object_header_property(source, a, "location"))
                            .collect(),
                        "assign" | "replace" if obj_leaf == "location" => vec![args[0]],
                        "open" if matches!(obj_leaf.as_str(), "window" | "self" | "globalthis") => {
                            vec![args[0]]
                        }
                        "open" if args.len() >= 2 => {
                            if extract_string_literal(source, args[0]).is_some_and(|m| {
                                matches!(
                                    m.to_ascii_uppercase().as_str(),
                                    "GET"
                                        | "POST"
                                        | "PUT"
                                        | "PATCH"
                                        | "DELETE"
                                        | "HEAD"
                                        | "OPTIONS"
                                )
                            }) {
                                vec![args[1]]
                            } else {
                                Vec::new()
                            }
                        }
                        "navigateByUrl" => vec![args[0]],
                        "push" | "replace" | "navigate"
                            if matches!(
                                obj_leaf.as_str(),
                                "router" | "history" | "navigation" | "navigator"
                            ) || obj_leaf.ends_with("router") =>
                        {
                            vec![args[0]]
                        }
                        "fetch"
                            if matches!(
                                obj_leaf.as_str(),
                                "window" | "self" | "globalthis" | "undici"
                            ) =>
                        {
                            vec![args[0]]
                        }
                        "get" | "post" | "put" | "patch" | "delete" | "head" | "request"
                        | "stream"
                            if matches!(
                                obj_leaf.as_str(),
                                "axios"
                                    | "http"
                                    | "https"
                                    | "got"
                                    | "superagent"
                                    | "ky"
                                    | "undici"
                                    | "httpclient"
                                    | "needle"
                                    | "phin"
                                    | "bent"
                            ) =>
                        {
                            let mut out = vec![args[0]];
                            if let Some(url_prop) = object_url_property(source, args[0]) {
                                out.push(url_prop);
                            }
                            out
                        }
                        _ => Vec::new(),
                    }
                }
                _ => Vec::new(),
            }
        }
        "assignment_expression" => {
            let (Some(left), Some(right)) =
                (child_by_field(node, "left"), child_by_field(node, "right"))
            else {
                return Vec::new();
            };
            let left = strip_parens_and_ts(left);
            match left.kind() {
                "identifier" if expr_text(source, left) == "location" => vec![right],
                "member_expression" => {
                    let prop = member_property_name(source, left).unwrap_or("");
                    let obj = child_by_field(left, "object").map(strip_parens_and_ts);
                    let obj_leaf = obj
                        .map(|o| {
                            if o.kind() == "member_expression" {
                                member_property_name(source, o).unwrap_or("")
                            } else {
                                expr_text(source, o)
                            }
                            .to_ascii_lowercase()
                        })
                        .unwrap_or_default();
                    if (prop == "location"
                        && matches!(
                            obj_leaf.as_str(),
                            "window" | "document" | "self" | "top" | "parent" | "globalthis"
                        ))
                        || (prop == "href" && obj_leaf == "location")
                    {
                        vec![right]
                    } else {
                        Vec::new()
                    }
                }
                _ => Vec::new(),
            }
        }
        _ => Vec::new(),
    }
}

fn object_url_property<'a>(source: &str, node: Node<'a>) -> Option<Node<'a>> {
    object_header_property(source, node, "url")
        .or_else(|| object_header_property(source, node, "uri"))
}

fn object_header_property<'a>(source: &str, node: Node<'a>, wanted: &str) -> Option<Node<'a>> {
    let inner = strip_parens_and_ts(node);
    if inner.kind() != "object" {
        return None;
    }
    let mut cursor = inner.walk();
    for child in inner.named_children(&mut cursor) {
        match child.kind() {
            "pair" => {
                if let (Some(k), Some(v)) =
                    (child_by_field(child, "key"), child_by_field(child, "value"))
                {
                    let key = extract_string_literal(source, k)
                        .unwrap_or_else(|| expr_text(source, k).to_string());
                    if key.eq_ignore_ascii_case(wanted) {
                        return Some(v);
                    }
                }
            }
            "shorthand_property_identifier"
                if expr_text(source, child).eq_ignore_ascii_case(wanted) =>
            {
                return Some(child);
            }
            _ => {}
        }
    }
    None
}

/// Returns true when a sink's URL target expression is dynamic and references or derives from
/// the checked URL expression.
fn expr_matches_target<'a>(
    analyzer: &mut Analyzer<'a>,
    expr: Node<'a>,
    target: &GuardTarget<'a>,
    aliases: &HashSet<String>,
    env: &Env,
) -> bool {
    let source = analyzer.source;
    let inner = strip_parens_and_ts(expr);
    if extract_string_literal(source, inner).is_some() {
        return false;
    }
    let val = analyzer.eval_expr_readonly(inner, env);
    if val.constant.is_some() {
        return false;
    }
    if expr_text(source, inner).trim() == target.subject_text {
        return true;
    }
    if (target.tainted_http && val.tainted_http) || (target.tainted_browser && val.tainted_browser)
    {
        return true;
    }
    let mut stack = vec![inner];
    while let Some(node) = stack.pop() {
        if !analyzer.spend_step() {
            return false;
        }
        match node.kind() {
            "identifier" | "shorthand_property_identifier"
                if aliases.contains(expr_text(source, node)) =>
            {
                return true;
            }
            "member_expression" | "subscript_expression"
                if !target.subject_is_ident
                    && expr_text(source, node).trim() == target.subject_text =>
            {
                return true;
            }
            _ => {}
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            stack.push(child);
        }
    }
    false
}

/// Checks `rateLimit({ keyGenerator: ... })` for reads of spoofable forwarding headers
/// (`ts-rate-limit-forwarded-header`).
pub(super) fn check_rate_limit_call<'a>(
    analyzer: &mut Analyzer<'a>,
    callee_node: Node<'a>,
    callee_val: &Value,
    args: &[Node<'a>],
    env: &Env,
) {
    let Some(&first_arg) = args.first() else {
        return;
    };
    let opts = strip_parens_and_ts(first_arg);
    if opts.kind() != "object" {
        return;
    }

    let is_imported_rate_limit = callee_val.kind == ValueKind::RateLimitFn
        || is_inline_rate_limit_require(analyzer.source, callee_node);
    let is_named_rate_limit = {
        let inner = strip_parens_and_ts(callee_node);
        let name = match inner.kind() {
            "identifier" => expr_text(analyzer.source, inner),
            "member_expression" => member_property_name(analyzer.source, inner).unwrap_or(""),
            _ => "",
        };
        matches!(name, "rateLimit" | "rateLimiter" | "slowDown")
            && object_has_any_key(analyzer.source, opts, RATE_LIMIT_OPTION_KEYS)
    };

    if !is_imported_rate_limit && !is_named_rate_limit {
        return;
    }

    let mut cursor = opts.walk();
    for child in opts.named_children(&mut cursor) {
        match child.kind() {
            "method_definition" => {
                if child_by_field(child, "name")
                    .is_some_and(|n| expr_text(analyzer.source, n) == "keyGenerator")
                {
                    inspect_key_generator(analyzer, child, env);
                }
            }
            "pair" => {
                let Some(key_node) = child_by_field(child, "key") else {
                    continue;
                };
                let key = extract_string_literal(analyzer.source, key_node)
                    .unwrap_or_else(|| expr_text(analyzer.source, key_node).to_string());
                if key == "keyGenerator" {
                    if let Some(val) = child_by_field(child, "value") {
                        let inner = strip_parens_and_ts(val);
                        match inner.kind() {
                            "arrow_function" | "function_expression" => {
                                inspect_key_generator(analyzer, inner, env);
                            }
                            "identifier" => {
                                let fn_name = expr_text(analyzer.source, inner);
                                if let Some(target_fn) =
                                    analyzer.module.functions.get(fn_name).copied()
                                {
                                    inspect_key_generator(analyzer, target_fn, env);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            "shorthand_property_identifier"
                if expr_text(analyzer.source, child) == "keyGenerator" =>
            {
                if let Some(target_fn) = analyzer.module.functions.get("keyGenerator").copied() {
                    inspect_key_generator(analyzer, target_fn, env);
                }
            }
            _ => {}
        }
    }
}

fn is_inline_rate_limit_require(source: &str, callee: Node<'_>) -> bool {
    let inner = strip_parens_and_ts(callee);
    if inner.kind() == "call_expression" {
        if let Some(req_fn) = child_by_field(inner, "function") {
            if expr_text(source, req_fn) == "require" {
                let req_args = call_arguments(inner);
                if let Some(&first) = req_args.first() {
                    return matches!(
                        extract_string_literal(source, first).as_deref(),
                        Some("express-rate-limit" | "express-slow-down")
                    );
                }
            }
        }
    }
    false
}

fn object_has_any_key(source: &str, obj: Node<'_>, keys: &[&str]) -> bool {
    let mut cursor = obj.walk();
    for child in obj.named_children(&mut cursor) {
        let name = match child.kind() {
            "pair" => child_by_field(child, "key").map(|k| {
                extract_string_literal(source, k)
                    .unwrap_or_else(|| expr_text(source, k).to_string())
            }),
            "shorthand_property_identifier" => Some(expr_text(source, child).to_string()),
            "method_definition" => {
                child_by_field(child, "name").map(|n| expr_text(source, n).to_string())
            }
            _ => None,
        };
        if let Some(name) = name {
            if keys.contains(&name.as_str()) {
                return true;
            }
        }
    }
    false
}

/// Inspects a `keyGenerator` function/method/arrow body for reads of spoofable forwarding headers.
fn inspect_key_generator<'a>(analyzer: &mut Analyzer<'a>, func: Node<'a>, outer_env: &Env) {
    let mut env = outer_env.clone();
    // Bind first parameter of keyGenerator as HttpRequest (handling destructuring like `{ headers, ip }`).
    if let Some(params) = child_by_field(func, "parameters") {
        let mut cursor = params.walk();
        let first = params
            .named_children(&mut cursor)
            .find(|n| matches!(n.kind(), "required_parameter" | "optional_parameter"));
        if let Some(first_param) = first {
            analyzer.bind_parameter_pattern(
                first_param,
                Value::kind(ValueKind::HttpRequest),
                &mut env,
            );
        }
    } else if let Some(param) = child_by_field(func, "parameter") {
        if param.kind() == "identifier" {
            env.insert(
                expr_text(analyzer.source, param).to_string(),
                Value::kind(ValueKind::HttpRequest),
            );
        }
    }

    let Some(body) = child_by_field(func, "body") else {
        return;
    };
    let mut hits = Vec::new();
    scan_key_generator_body(analyzer, body, &mut env, &mut hits, 0);
    for node in hits {
        analyzer.record(TsRule::RateLimitForwardedHeader, node);
    }
}

fn scan_key_generator_body<'a>(
    analyzer: &Analyzer<'a>,
    node: Node<'a>,
    env: &mut Env,
    hits: &mut Vec<Node<'a>>,
    depth: usize,
) {
    if depth > analyzer.max_depth {
        return;
    }
    match node.kind() {
        "variable_declarator" => {
            if let (Some(name), Some(val_node)) =
                (child_by_field(node, "name"), child_by_field(node, "value"))
            {
                scan_key_generator_body(analyzer, val_node, env, hits, depth + 1);
                let val = analyzer.eval_expr_readonly(val_node, env);
                analyzer.bind_pattern(name, val, env);
            }
            return;
        }
        "subscript_expression" => {
            if let (Some(obj), Some(index)) = (
                child_by_field(node, "object"),
                child_by_field(node, "index"),
            ) {
                let obj_val = analyzer.eval_expr_readonly(obj, env);
                if obj_val.kind == ValueKind::RequestHeaders {
                    let key_val = analyzer.eval_expr_readonly(index, env);
                    if key_val
                        .constant
                        .as_deref()
                        .is_some_and(is_spoofable_forwarding_header)
                    {
                        hits.push(node);
                        return;
                    }
                }
            }
        }
        "call_expression" => {
            if let Some(callee) = child_by_field(node, "function") {
                let inner = strip_parens_and_ts(callee);
                if inner.kind() == "member_expression" {
                    let method = member_property_name(analyzer.source, inner).unwrap_or("");
                    if matches!(method, "header" | "get") {
                        if let Some(obj) = child_by_field(inner, "object") {
                            let obj_val = analyzer.eval_expr_readonly(obj, env);
                            if matches!(
                                obj_val.kind,
                                ValueKind::HttpRequest
                                    | ValueKind::RequestHeaders
                                    | ValueKind::KoaContext
                            ) {
                                let args = call_arguments(node);
                                if let Some(&first) = args.first() {
                                    let arg_val = analyzer.eval_expr_readonly(first, env);
                                    if arg_val
                                        .constant
                                        .as_deref()
                                        .is_some_and(is_spoofable_forwarding_header)
                                    {
                                        hits.push(node);
                                        return;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        "member_expression" => {
            if let Some(obj) = child_by_field(node, "object") {
                let obj_val = analyzer.eval_expr_readonly(obj, env);
                if obj_val.kind == ValueKind::RequestHeaders {
                    if let Some(prop) = member_property_name(analyzer.source, node) {
                        if is_spoofable_forwarding_header(prop) {
                            hits.push(node);
                            return;
                        }
                    }
                }
            }
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        scan_key_generator_body(analyzer, child, env, hits, depth + 1);
    }
}

/// Deduplicates hits on the same `(rule, line)` keeping the earliest byte span.
pub(super) fn dedupe_hits(hits: &mut Vec<Hit>) {
    hits.sort_by_key(|h| (h.line, h.rule as u8, h.start, h.end));
    hits.dedup_by(|a, b| a.line == b.line && a.rule == b.rule);
}
