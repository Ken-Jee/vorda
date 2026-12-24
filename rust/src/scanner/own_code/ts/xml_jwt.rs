//! XML and JWT configuration checks. Keep these facts independent of request taint.
use super::{
    child_by_field, expr_text, extract_string_literal, member_property_name, strip_parens_and_ts,
    Analyzer, Env, Node, TsRule, Value, ValueKind,
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum Config {
    #[default]
    Unknown,
    Empty,
    True,
    NoneAlgorithm,
    AlgorithmsWithNone,
    UnsafeJwt,
    ExpandEntities,
}

/// Checks member access to `XML_PARSE_NOENT` (`ts-xxe`), ignoring bitwise-NOT masks
/// (`~ParseOption.XML_PARSE_NOENT`), bitwise-AND flag checks (`opts & ParseOption.XML_PARSE_NOENT`),
/// and test assertions.
pub(super) fn check_xxe_member<'a>(analyzer: &mut Analyzer<'a>, node: Node<'a>, prop: &str) {
    if prop != "XML_PARSE_NOENT" {
        return;
    }
    if is_flag_test_or_mask(analyzer.source, node)
        || is_within_test_assertion(analyzer.source, node)
    {
        return;
    }
    analyzer.record(TsRule::Xxe, node);
}

fn is_flag_test_or_mask(source: &str, mut node: Node<'_>) -> bool {
    while let Some(parent) = node.parent() {
        match parent.kind() {
            "parenthesized_expression" | "as_expression" | "non_null_expression" => {
                node = parent;
            }
            "unary_expression" => {
                return child_by_field(parent, "operator")
                    .is_some_and(|op| expr_text(source, op) == "~");
            }
            "binary_expression" => {
                match child_by_field(parent, "operator").map(|op| expr_text(source, op)) {
                    Some("|") => node = parent,
                    Some("&" | "===" | "!==" | "==" | "!=") => return true,
                    _ => return false,
                }
            }
            _ => return false,
        }
    }
    false
}

// Inspect only one object and its immediate algorithm list. Never descend into
// arbitrary nested objects or re-evaluate expressions against the file budget.
fn scalar(source: &str, node: Node<'_>, env: &Env) -> Config {
    let node = strip_parens_and_ts(node);
    match node.kind() {
        "identifier" | "shorthand_property_identifier" => env
            .get(expr_text(source, node))
            .map(|v| v.config)
            .unwrap_or_default(),
        "true" => Config::True,
        "string" | "template_string" if node.end_byte() - node.start_byte() <= 6 => {
            match extract_string_literal(source, node).as_deref() {
                Some("") => Config::Empty,
                Some(s) if s.eq_ignore_ascii_case("none") => Config::NoneAlgorithm,
                _ => Config::Unknown,
            }
        }
        _ => Config::Unknown,
    }
}

fn algorithms(source: &str, node: Node<'_>, env: &Env) -> Config {
    let node = strip_parens_and_ts(node);
    if node.kind() != "array" {
        return scalar(source, node, env);
    }
    let mut cursor = node.walk();
    if node
        .named_children(&mut cursor)
        .take(64)
        .any(|item| scalar(source, item, env) == Config::NoneAlgorithm)
    {
        return Config::AlgorithmsWithNone;
    }
    Config::Unknown
}

pub(super) fn config(source: &str, node: Node<'_>, env: &Env) -> Config {
    let node = strip_parens_and_ts(node);
    if node.kind() != "object" {
        return algorithms(source, node, env);
    }
    for i in (0..node.named_child_count()).rev().take(32) {
        let Some(field) = node.named_child(i) else {
            continue;
        };
        // Walk backwards so an explicit setting after a spread wins. An
        // unknown later write could replace the setting, even via shorthand.
        let (k, v) = match field.kind() {
            "shorthand_property_identifier" => (field, field),
            "pair" => {
                let (Some(key), Some(value)) =
                    (child_by_field(field, "key"), child_by_field(field, "value"))
                else {
                    return Config::Unknown;
                };
                (key, value)
            }
            "method_definition" => {
                let Some(name) = child_by_field(field, "name") else {
                    continue;
                };
                (name, field)
            }
            "spread_element" => return Config::Unknown,
            _ => continue,
        };
        if k.kind() == "computed_property_name" {
            return Config::Unknown;
        }
        match expr_text(source, k).trim_matches(['\'', '"']) {
            "algorithms" => {
                return if algorithms(source, v, env) == Config::AlgorithmsWithNone {
                    Config::UnsafeJwt
                } else {
                    Config::Unknown
                }
            }
            "noent" | "replaceEntities" => {
                return if scalar(source, v, env) == Config::True {
                    Config::ExpandEntities
                } else {
                    Config::Unknown
                }
            }
            _ => {}
        }
    }
    Config::Unknown
}

pub(super) fn check_call<'a>(
    analyzer: &mut Analyzer<'a>,
    call: Node<'a>,
    callee: Node<'a>,
    callee_val: &Value,
    args: &[Node<'a>],
    values: &[Value],
    env: &Env,
) {
    let Some(&second) = args.get(1) else {
        return;
    };
    let source = analyzer.source;
    if callee_val.kind == ValueKind::JwtVerifyFn {
        if (scalar(source, second, env) == Config::Empty
            || args
                .get(2)
                .is_some_and(|&opts| config(source, opts, env) == Config::UnsafeJwt))
            && !is_within_test_assertion(source, call)
        {
            analyzer.record(TsRule::JwtUnsafeVerify, call);
        }
        return;
    }
    let inner = strip_parens_and_ts(callee);
    let method = match inner.kind() {
        "identifier" => expr_text(source, inner),
        "member_expression" => member_property_name(source, inner).unwrap_or(""),
        _ => return,
    };
    if matches!(
        method,
        "parseXml"
            | "parseXmlString"
            | "parseXmlAsync"
            | "parseXmlFile"
            | "fromString"
            | "fromBuffer"
    ) && !values
        .first()
        .is_some_and(|v| v.constant.is_some() && !v.tainted_http)
        && config(source, second, env) == Config::ExpandEntities
        && !is_within_test_assertion(source, call)
    {
        analyzer.record(TsRule::Xxe, call);
    }
}

// Include chained matchers such as expect(opts).toBe(flag) here only.
// Other rules have their own assertion handling.
fn is_within_test_assertion(source: &str, node: Node<'_>) -> bool {
    std::iter::successors(node.parent(), |n| n.parent())
        .take(12)
        .any(|parent| {
            parent.kind() == "call_expression"
                && child_by_field(parent, "function").is_some_and(|callee| {
                    let text = expr_text(source, strip_parens_and_ts(callee));
                    matches!(
                        text.split(['.', '(']).next().unwrap_or("").trim(),
                        "assert" | "expect"
                    )
                })
        })
}
