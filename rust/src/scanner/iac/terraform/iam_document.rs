use super::{direct_resource_attribute, label, setting, unparen};
use hcl_edit::{
    expr::{Expression, ObjectKey, TraversalOperator},
    structure::{Block, Body},
    Span,
};
use serde::{de, Deserialize, Deserializer};
use serde_json::{value::RawValue, Map, Value};
use std::collections::{HashMap, HashSet};

const DATA: &str = "aws_iam_policy_document";
// Keep computed operands distinct from literal nulls and malformed list members.
const COMPUTED: &str = "\0";
pub(super) const RECIPIENT_ARN: &str = "\0recipient-arn";
type Documents<'a> = HashMap<&'a str, Option<&'a Body>>;
type Locals<'a> = HashMap<&'a str, Option<&'a Expression>>;

#[derive(Default)]
pub(super) struct Provenance<'a> {
    documents: Documents<'a>,
    locals: Locals<'a>,
}

impl<'a> Provenance<'a> {
    pub(super) fn index(&mut self, block: &'a Block) {
        match block.ident.as_str() {
            "locals" if block.labels.is_empty() => {
                for attr in block.body.attributes() {
                    self.locals
                        .entry(attr.key.as_str())
                        .and_modify(|entry| *entry = None)
                        .or_insert(Some(&attr.value));
                }
            }
            "data" if block.labels.len() == 2 && label(block, 0) == Some(DATA) => {
                if let Some(name) = label(block, 1) {
                    self.documents
                        .entry(name)
                        .and_modify(|entry| *entry = None)
                        .or_insert(Some(&block.body));
                }
            }
            _ => {}
        }
    }

    pub(super) fn statements(&self, expression: &Expression) -> Result<Vec<Value>, &'static str> {
        self.resolve_statements(expression, None, PolicyKind::Iam)
    }

    pub(super) fn resource_statements(
        &self,
        expression: &Expression,
        recipient: Option<(&str, &str)>,
    ) -> Result<Vec<Value>, &'static str> {
        self.resolve_statements(expression, recipient, PolicyKind::Resource)
    }

    fn resolve_statements(
        &self,
        expression: &Expression,
        recipient: Option<(&str, &str)>,
        kind: PolicyKind,
    ) -> Result<Vec<Value>, &'static str> {
        let statements = self.resolve(
            expression,
            false,
            32,
            &mut Budget {
                remaining: 8192,
                bytes: 4 << 20,
                recipient,
                kind,
            },
        )?;
        if statements.is_empty() {
            return Err("expected at least one IAM policy statement");
        }
        if matches!(kind, PolicyKind::Iam) {
            unique_sids(&statements, false, kind)?;
        }
        Ok(statements)
    }

    fn resolve(
        &self,
        expression: &Expression,
        composed: bool,
        depth: u8,
        budget: &mut Budget<'_>,
    ) -> Result<Vec<Value>, &'static str> {
        budget.spend(1)?;
        let depth = next_depth(depth)?;
        let expression = unparen(expression);
        if let Some(traversal) = expression.as_traversal() {
            match (
                traversal.expr.as_variable().map(|name| name.as_str()),
                traversal.operators.as_slice(),
            ) {
                (Some("local"), [name]) => {
                    self.resolve(self.local(name.value())?, composed, depth, budget)
                }
                (Some("data"), [kind, name, field])
                    if attr(kind.value())? == DATA && attr(field.value())? == "json" =>
                {
                    let body = self
                        .documents
                        .get(attr(name.value())?)
                        .copied()
                        .flatten()
                        .ok_or("missing or duplicate IAM policy document data source")?;
                    self.data(body, depth, budget)
                }
                _ => {
                    Err("expected an IAM policy local or an unindexed data policy .json reference")
                }
            }
        } else {
            budget.read(expression.span())?;
            let document = parse(expression, budget.recipient)?;
            let mut statements = document_statements(document, composed)?;
            budget.spend(statements.len())?;
            if matches!(budget.kind, PolicyKind::Resource) {
                mark_duplicate_resource_sids(&mut statements);
            }
            Ok(statements)
        }
    }

    fn data(
        &self,
        body: &Body,
        depth: u8,
        budget: &mut Budget<'_>,
    ) -> Result<Vec<Value>, &'static str> {
        const SOURCE: &str = "source_policy_documents";
        const OVERRIDE: &str = "override_policy_documents";
        for attribute in body.attributes() {
            match attribute.key.as_str() {
                SOURCE | OVERRIDE => {}
                // The document is built locally; the provider it names never changes the JSON.
                "provider" => {}
                "version"
                    if matches!(
                        unparen(&attribute.value).as_str(),
                        Some("2012-10-17" | "2008-10-17")
                    ) => {}
                "policy_id" if unparen(&attribute.value).as_str().is_some() => {}
                _ => return Err("unsupported or computed IAM policy document setting"),
            }
        }

        let mut own = body
            .blocks()
            .map(|block| {
                budget.read(block.span())?;
                data_statement(block, budget.recipient)
            })
            .collect::<Result<Vec<_>, _>>()?;
        budget.spend(own.len())?;
        match budget.kind {
            PolicyKind::Iam => unique_sids(&own, true, budget.kind)?,
            PolicyKind::Resource => mark_duplicate_resource_sids(&mut own),
        }
        let mut merged = Vec::new();
        let mut positions = HashMap::new();
        let mut own = own.into_iter();
        for key in [SOURCE, OVERRIDE] {
            if key == OVERRIDE {
                for statement in own.by_ref() {
                    merge(&mut merged, &mut positions, statement, false, budget.kind)?;
                }
            }
            if let Some(attribute) = setting(body, key).map_err(|(_, reason)| reason)? {
                let (inputs, depth) = self.document_list(&attribute.value, depth, budget)?;
                for input in inputs.iter() {
                    for statement in self.resolve(input, true, depth, budget)? {
                        merge(
                            &mut merged,
                            &mut positions,
                            statement,
                            key == SOURCE,
                            budget.kind,
                        )?;
                    }
                }
            }
        }
        Ok(merged)
    }
    fn local(&self, operator: &TraversalOperator) -> Result<&'a Expression, &'static str> {
        self.locals
            .get(attr(operator)?)
            .copied()
            .flatten()
            .ok_or("missing or duplicate IAM policy local")
    }

    fn document_list<'b>(
        &'b self,
        mut expression: &'b Expression,
        mut depth: u8,
        budget: &mut Budget<'_>,
    ) -> Result<(&'b hcl_edit::expr::Array, u8), &'static str> {
        loop {
            let value = unparen(expression);
            if let Some(items) = value.as_array() {
                return Ok((items, depth));
            }
            let traversal = value
                .as_traversal()
                .filter(|traversal| {
                    traversal
                        .expr
                        .as_variable()
                        .is_some_and(|name| name.as_str() == "local")
                })
                .ok_or("expected a literal IAM document list or local list alias")?;
            let [name] = traversal.operators.as_slice() else {
                return Err("expected an unindexed IAM document list alias");
            };
            budget.spend(1)?;
            depth = next_depth(depth)?;
            expression = self.local(name.value())?;
        }
    }
}

#[derive(Clone, Copy)]
enum PolicyKind {
    Iam,
    Resource,
}

struct Budget<'a> {
    kind: PolicyKind,
    remaining: usize,
    bytes: usize,
    recipient: Option<(&'a str, &'a str)>,
}

impl Budget<'_> {
    fn read(&mut self, span: Option<std::ops::Range<usize>>) -> Result<(), &'static str> {
        self.bytes = self
            .bytes
            .checked_sub(span.map_or(0, |span| span.len()))
            .ok_or("IAM document exceeds scan size")?;
        Ok(())
    }

    fn spend(&mut self, count: usize) -> Result<(), &'static str> {
        self.remaining = self
            .remaining
            .checked_sub(count)
            .ok_or("IAM document exceeds scan size")?;
        Ok(())
    }
}

fn next_depth(depth: u8) -> Result<u8, &'static str> {
    depth
        .checked_sub(1)
        .ok_or("IAM document references exceed scan depth or form a cycle")
}

fn attr(operator: &TraversalOperator) -> Result<&str, &'static str> {
    match operator {
        TraversalOperator::GetAttr(name) => Ok(name.as_str()),
        _ => Err("indexed or splatted IAM policy provenance is not checked"),
    }
}

fn sid(statement: &Value, kind: PolicyKind) -> Result<Option<&str>, &'static str> {
    match statement.get("Sid") {
        None => Ok(None),
        Some(Value::String(sid))
            if match kind {
                PolicyKind::Iam => sid.bytes().all(|byte| byte.is_ascii_alphanumeric()),
                PolicyKind::Resource => !sid.chars().any(char::is_control),
            } =>
        {
            Ok(Some(sid))
        }
        _ => Err("computed or invalid IAM statement Sid"),
    }
}

pub(super) fn invalid_resource_sid(statement: &Value) -> bool {
    sid(statement, PolicyKind::Resource).is_err()
}

fn mark_duplicate_resource_sids(statements: &mut [Value]) {
    let mut seen = HashSet::new();
    let mut duplicates = HashSet::new();
    for statement in statements.iter() {
        if let Ok(Some(sid)) = sid(statement, PolicyKind::Resource) {
            if !sid.is_empty() && !seen.insert(sid) {
                duplicates.insert(sid.to_owned());
            }
        }
    }
    for statement in statements {
        if let Ok(Some(sid)) = sid(statement, PolicyKind::Resource) {
            if duplicates.contains(sid) {
                statement["Sid"] = Value::Null;
            }
        }
    }
}

fn unique_sids(
    statements: &[Value],
    ignore_empty: bool,
    kind: PolicyKind,
) -> Result<(), &'static str> {
    let mut seen = HashSet::new();
    for statement in statements {
        if sid(statement, kind)?
            .is_some_and(|sid| !(ignore_empty && sid.is_empty()) && !seen.insert(sid))
        {
            return Err("duplicate IAM statement Sid");
        }
    }
    Ok(())
}

fn merge(
    statements: &mut Vec<Value>,
    positions: &mut HashMap<String, usize>,
    statement: Value,
    source: bool,
    kind: PolicyKind,
) -> Result<(), &'static str> {
    if !statement.is_object() {
        return Err("unresolved statement in an IAM document merge");
    }
    let key = match sid(&statement, kind) {
        Ok(key) => key,
        Err(_) if matches!(kind, PolicyKind::Resource) => {
            if !source && statement["Sid"] == COMPUTED {
                // A computed override may replace a named grant. Sid-less grants are independent.
                for &index in positions.values() {
                    statements[index]["Sid"] = Value::Null;
                }
            }
            statements.push(statement);
            return Ok(());
        }
        Err(reason) => return Err(reason),
    };
    if let Some(sid) = key.filter(|sid| !sid.is_empty()) {
        if let Some(index) = positions.get(sid) {
            if source {
                if matches!(kind, PolicyKind::Iam) {
                    return Err("duplicate IAM statement Sid in source policy documents");
                }
                statements[*index]["Sid"] = Value::Null;
                let mut statement = statement;
                statement["Sid"] = Value::Null;
                statements.push(statement);
                return Ok(());
            }
            statements[*index] = statement;
            return Ok(());
        }
        positions.insert(sid.to_owned(), statements.len());
    } else if statement.get("Sid").is_some() {
        let mut statement = statement;
        statement.as_object_mut().unwrap().remove("Sid");
        statements.push(statement);
        return Ok(());
    }
    statements.push(statement);
    Ok(())
}

fn data_statement(block: &Block, recipient: Option<(&str, &str)>) -> Result<Value, &'static str> {
    if block.ident.as_str() != "statement" || !block.labels.is_empty() {
        return Err("expected literal IAM policy statement blocks");
    }
    let mut statement = Map::new();
    for attr in block.body.attributes() {
        let key = match attr.key.as_str() {
            "sid" => "Sid",
            "effect" => "Effect",
            "actions" => "Action",
            "not_actions" => "NotAction",
            "resources" => "Resource",
            "not_resources" => "NotResource",
            _ => return Err("unsupported IAM data statement setting"),
        };
        let expr = unparen(&attr.value);
        let value = if matches!(key, "Sid" | "Effect") {
            expr.as_str().map_or_else(
                || {
                    if key == "Sid"
                        && !expr.is_null()
                        && expr.as_number().is_none()
                        && expr.as_bool().is_none()
                    {
                        Value::from(COMPUTED)
                    } else {
                        Value::Null
                    }
                },
                Value::from,
            )
        } else if let Some(values) = data_operands(expr, recipient.filter(|_| key == "Resource")) {
            if values.is_empty() {
                continue;
            }
            Value::Array(values)
        } else {
            Value::Null
        };
        statement.insert(key.into(), value);
    }
    statement.entry("Effect").or_insert_with(|| "Allow".into());

    let (mut principals, mut not_principals, mut conditions) = (Map::new(), Map::new(), Map::new());
    for child in block.body.blocks() {
        if child.ident.as_str() == "dynamic" {
            statement.insert("Unsupported".into(), Value::Null);
            continue;
        }
        let parsed = match child.ident.as_str() {
            "principals" => append_principal(child, &mut principals),
            "not_principals" => append_principal(child, &mut not_principals),
            "condition" => append_condition(child, &mut conditions),
            _ => return Err("expected literal IAM principals and condition blocks"),
        };
        if parsed.is_none() {
            let key = match child.ident.as_str() {
                "principals" => "Principal",
                "not_principals" => "NotPrincipal",
                _ => "Condition",
            };
            statement.insert(key.into(), Value::Null);
        }
    }
    for (key, values) in [("Principal", principals), ("NotPrincipal", not_principals)] {
        if !values.is_empty() {
            let sole_star = values.len() == 1
                && values
                    .get("*")
                    .and_then(Value::as_array)
                    .is_some_and(|ids| ids.len() == 1 && ids[0] == "*");
            statement.entry(key).or_insert_with(|| {
                if sole_star {
                    Value::from("*")
                } else {
                    Value::Object(values)
                }
            });
        }
    }
    if !conditions.is_empty() {
        statement
            .entry("Condition")
            .or_insert(Value::Object(conditions));
    }
    Ok(Value::Object(statement))
}

fn append_principal(block: &Block, output: &mut Map<String, Value>) -> Option<()> {
    let [kind, identifiers] = block_arguments(block, ["type", "identifiers"])?;
    append_values(output, unparen(kind).as_str()?, identifiers)
}

fn append_condition(block: &Block, output: &mut Map<String, Value>) -> Option<()> {
    let [test, variable, values] = block_arguments(block, ["test", "variable", "values"])?;
    let keys = output
        .entry(unparen(test).as_str()?)
        .or_insert_with(|| Value::Object(Map::new()));
    append_values(keys.as_object_mut()?, unparen(variable).as_str()?, values)
}

fn block_arguments<'a, const N: usize>(
    block: &'a Block,
    names: [&'static str; N],
) -> Option<[&'a Expression; N]> {
    if !block.labels.is_empty()
        || block.body.blocks().next().is_some()
        || block.body.attributes().count() != N
    {
        return None;
    }
    let args = names.map(|key| {
        setting(&block.body, key)
            .ok()
            .flatten()
            .map(|attr| &attr.value)
    });
    if args.iter().any(Option::is_none) {
        return None;
    }
    Some(args.map(Option::unwrap))
}

fn append_values(output: &mut Map<String, Value>, key: &str, values: &Expression) -> Option<()> {
    let values = data_operands(values, None)?;
    if values.is_empty() {
        return None;
    }
    let target = output
        .entry(key)
        .or_insert_with(|| Value::Array(Vec::new()));
    target.as_array_mut()?.extend(values);
    Some(())
}

fn data_operands(expression: &Expression, recipient: Option<(&str, &str)>) -> Option<Vec<Value>> {
    if let Some(values) = unparen(expression).as_array() {
        return Some(
            values
                .iter()
                .map(|value| string_operand(value, recipient))
                .collect(),
        );
    }
    let value = string_operand(expression, recipient);
    (value.as_str() == Some(COMPUTED)).then(|| vec![value])
}

fn string_operand(expression: &Expression, recipient: Option<(&str, &str)>) -> Value {
    match unparen(expression) {
        Expression::String(text) if !text.value().starts_with('\0') => {
            Value::from(text.value().as_str())
        }
        Expression::String(_)
        | Expression::Null(_)
        | Expression::Bool(_)
        | Expression::Number(_)
        | Expression::Array(_)
        | Expression::Object(_) => Value::Null,
        _ => symbolic_operand(expression, recipient),
    }
}

pub(super) fn operands(
    value: Option<&Value>,
    valid: impl Fn(&str) -> bool,
) -> Option<(Vec<&str>, bool)> {
    let value = value?;
    let items = match value {
        Value::Array(items) if !items.is_empty() => items.as_slice(),
        Value::String(_) => std::slice::from_ref(value),
        _ => return None,
    };
    let mut literals = Vec::new();
    let mut unchecked = false;
    for item in items {
        match item.as_str()? {
            COMPUTED => unchecked = true,
            literal if valid(literal) => literals.push(literal),
            _ => return None,
        }
    }
    Some((literals, unchecked))
}

fn document_statements(document: Value, composed: bool) -> Result<Vec<Value>, &'static str> {
    let Value::Object(mut fields) = document else {
        return Err("expected an IAM policy object");
    };
    if fields
        .remove("Version")
        .is_some_and(|version| !matches!(version.as_str(), Some("2012-10-17" | "2008-10-17")))
        || fields
            .remove("Id")
            .is_some_and(|id| id.as_str().is_none_or(|id| id.starts_with('\0')))
    {
        return Err("invalid or unresolved IAM policy metadata");
    }
    let statements = fields.remove("Statement");
    if !fields.is_empty() {
        return Err("unsupported IAM policy document fields");
    }
    match statements {
        Some(Value::Array(statements)) => Ok(statements),
        Some(statement @ Value::Object(_)) if !composed => Ok(vec![statement]),
        None if composed => Ok(Vec::new()),
        _ => Err("expected literal IAM policy statements"),
    }
}

fn parse(expression: &Expression, recipient: Option<(&str, &str)>) -> Result<Value, &'static str> {
    if let Some(call) = expression.as_func_call().filter(|call| {
        !call.name.is_namespaced()
            && call.name.name.as_str() == "jsonencode"
            && call.args.len() == 1
            && !call.args.expand_final()
    }) {
        return literal(call.args.get(0).unwrap(), 64, recipient)
            .ok_or("duplicate or computed key in jsonencode IAM policy");
    }
    if let Some(heredoc) = expression.as_heredoc_template() {
        let mut text = String::new();
        for element in heredoc.template.iter() {
            text.push_str(
                element
                    .as_literal()
                    .ok_or("templated IAM policy heredoc")?
                    .value(),
            );
        }
        return parse_json(&text, 64);
    }
    if let Some(text) = expression.as_str() {
        return parse_json(text, 64);
    }
    Err("expected literal IAM JSON, jsonencode, or same-module policy provenance")
}

// Keep unknown operands at their own statement, without treating them as literals.
fn literal(expression: &Expression, depth: u8, recipient: Option<(&str, &str)>) -> Option<Value> {
    let depth = depth.checked_sub(1)?;
    match unparen(expression) {
        Expression::Object(object) => {
            let mut fields = Map::new();
            for (key, value) in object.iter() {
                let key = match key {
                    ObjectKey::Ident(ident) => ident.as_str(),
                    ObjectKey::Expression(expr) => match unparen(expr).as_str() {
                        Some(key) => key,
                        None => return Some(Value::Null),
                    },
                };
                let value = if key == "Sid"
                    && unparen(value.expr())
                        .as_str()
                        .is_some_and(|sid| sid.starts_with('\0'))
                {
                    Value::Null
                } else {
                    literal(value.expr(), depth, recipient)?
                };
                if fields.insert(key.into(), value).is_some() {
                    return None;
                }
            }
            Some(Value::Object(fields))
        }
        Expression::Array(items) => items
            .iter()
            .map(|item| literal(item, depth, recipient))
            .collect::<Option<Vec<_>>>()
            .map(Value::Array),
        Expression::String(text) if !text.value().starts_with('\0') => {
            Some(Value::from(text.value().as_str()))
        }
        Expression::String(_) => None,
        Expression::Null(_) => Some(Value::Null),
        Expression::Bool(value) => Some(Value::Bool(*value.value())),
        Expression::Number(value) => serde_json::from_str(&value.value().to_string()).ok(),
        _ => Some(symbolic_operand(expression, recipient)),
    }
}

fn symbolic_operand(expression: &Expression, recipient: Option<(&str, &str)>) -> Value {
    if let Some((kind, name)) = recipient {
        if direct_resource_attribute(expression) == Some((kind, name, "arn")) {
            return Value::from(RECIPIENT_ARN);
        }
    }
    Value::from(COMPUTED)
}

fn parse_json(text: &str, depth: u8) -> Result<Value, &'static str> {
    let depth = depth.checked_sub(1).ok_or("IAM JSON exceeds scan depth")?;
    const INVALID: &str = "invalid IAM JSON or duplicate JSON key";
    match text.trim_start().as_bytes().first() {
        Some(b'{') => {
            let fields: UniqueFields<'_> = serde_json::from_str(text).map_err(|_| INVALID)?;
            fields
                .0
                .into_iter()
                .map(|(key, raw)| {
                    let value = if key == "Sid"
                        && serde_json::from_str::<String>(raw.get())
                            .is_ok_and(|sid| sid.starts_with('\0'))
                    {
                        Value::Null
                    } else {
                        parse_json(raw.get(), depth)?
                    };
                    Ok((key, value))
                })
                .collect::<Result<_, _>>()
                .map(Value::Object)
        }
        Some(b'[') => {
            let values: Vec<&RawValue> = serde_json::from_str(text).map_err(|_| INVALID)?;
            values
                .into_iter()
                .map(|raw| parse_json(raw.get(), depth))
                .collect::<Result<_, _>>()
                .map(Value::Array)
        }
        _ => {
            let value: Value = serde_json::from_str(text).map_err(|_| INVALID)?;
            if value.as_str().is_some_and(|value| value.starts_with('\0')) {
                return Err(INVALID);
            }
            Ok(value)
        }
    }
}

struct UniqueFields<'a>(Vec<(String, &'a RawValue)>);

impl<'de> Deserialize<'de> for UniqueFields<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = UniqueFields<'de>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an IAM object with distinct keys")
            }

            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut seen = HashSet::new();
                let mut fields = Vec::new();
                while let Some((key, value)) = map.next_entry::<String, &RawValue>()? {
                    if !seen.insert(key.clone()) {
                        return Err(de::Error::custom("duplicate IAM JSON key"));
                    }
                    fields.push((key, value));
                }
                Ok(UniqueFields(fields))
            }
        }
        deserializer.deserialize_map(Visitor)
    }
}
