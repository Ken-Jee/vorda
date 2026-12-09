use super::expr::Expr;
use super::{cut, Place, Report};
use serde_json::{json, Value};

pub(super) const RULE: &str = "obfuscation";

fn format_indexes(template: &str, arguments: usize) -> bool {
    let mut chars = template.chars().peekable();
    while let Some(c) = chars.next() {
        if matches!(c, '{' | '}') && chars.next_if_eq(&c).is_some() {
            continue;
        }
        match c {
            '{' => {
                let mut index = String::new();
                while let Some(digit) = chars.next_if(char::is_ascii_digit) {
                    index.push(digit);
                }
                if chars.next() != Some('}') || !index.parse::<usize>().is_ok_and(|i| i < arguments)
                {
                    return false;
                }
            }
            '}' => return false,
            _ => {}
        }
    }
    true
}

fn constant(expression: &Expr) -> bool {
    match expression {
        Expr::Text(text) => !text.contains(['$', '{', '}']),
        Expr::Literal(_) => true,
        Expr::Not(inner) => constant(inner),
        Expr::And(items) | Expr::Or(items) | Expr::Compare(items, _) => items.iter().all(constant),
        Expr::Call(name, args) if name.eq_ignore_ascii_case("format") => {
            matches!(args.split_first(), Some((Expr::Text(template), args))
                if !template.contains('$') && !template.contains("{{")
                    && format_indexes(template, args.len()) && args.iter().all(constant))
        }
        Expr::Call(name, args)
            if name.eq_ignore_ascii_case("startsWith")
                || name.eq_ignore_ascii_case("endsWith")
                || name.eq_ignore_ascii_case("contains") =>
        {
            args.len() == 2 && args.iter().all(constant)
        }
        _ => false,
    }
}

pub(super) fn constant_expression(expression: &Expr) -> bool {
    constant(expression)
        || expression
            .walk(true)
            .into_iter()
            .any(|inner| !matches!(inner, Expr::Text(_) | Expr::Literal(_)) && constant(inner))
}

pub(super) fn expression_fields(text: &str) -> Value {
    json!({
        "rule": RULE,
        "severity": "low",
        "expression": cut(text),
        "message": "this expression contains a value that can be simplified to a constant",
    })
}

impl Report {
    pub(super) fn obfuscated_reference(
        &mut self,
        place: &Place,
        node: usize,
        uses: &str,
        target: &str,
    ) {
        let mut parts = target.split('/');
        let valid_repo = parts.next().is_some_and(|part| !part.is_empty())
            && parts.next().is_some_and(|part| !part.is_empty());
        if valid_repo && parts.any(|part| matches!(part, "" | "." | "..")) {
            self.finding(place, place.tree.mark(node), json!({
                "rule": RULE,
                "severity": "low",
                "uses": cut(uses),
                "message": "this action path contains an empty, dot or parent component; use the canonical action path",
            }));
        }
    }

    pub(super) fn opaque_inputs(&mut self, place: Place, step: usize) {
        let tree = place.tree;
        let Some(inputs) = tree.get(step, "with") else {
            return;
        };
        if let Some(text) = tree.str(inputs).filter(|text| {
            let text = text.trim();
            text.starts_with("${{") && text.ends_with("}}")
        }) {
            let (_, alias) = tree.resolve(inputs);
            self.finding(&place.through(alias), tree.mark(inputs), json!({
                "rule": RULE,
                "severity": "low",
                "expression": cut(text),
                "message": "this action builds all its inputs from an expression; explicit input keys let the scanner check each one",
            }));
        }
    }
}
