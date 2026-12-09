use super::{function, unparen, Bucket, Expression, Unchecked};
use hcl_edit::template::{Directive, Element, Strip};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};

const SYMBOLIC_ARN: &str = "\0";
/// Stands in for a value Terraform computes, so that only the statement holding it is
/// unreadable.
const COMPUTED: &str = "\u{1}";

const UNKNOWN: Unchecked = (
    "policy",
    "could not determine public access from the S3 policy",
);
/// JSON policy text with an interpolation or template directive is not evaluated: the
/// text Terraform inserts can change the JSON structure around it.
const TEMPLATED: Unchecked = (
    "policy",
    "the S3 policy text has a Terraform interpolation or template directive, which is not evaluated",
);
pub(super) const UNREAD: Unchecked = (
    "policy",
    "could not determine public access from every S3 policy statement",
);
pub(super) const DENY: Unchecked = (
    "policy",
    "a Deny statement may narrow the public grant; Deny statements are not assessed",
);

fn nonnull<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMore<T> {
    One(T),
    Many(Vec<T>),
}

impl<T> OneOrMore<T> {
    fn items(&self) -> &[T] {
        match self {
            Self::One(value) => std::slice::from_ref(value),
            Self::Many(values) => values,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Document {
    #[serde(rename = "Version")]
    _version: Option<String>,
    #[serde(rename = "Id")]
    _id: Option<String>,
    statement: Value,
}

#[derive(Deserialize)]
enum Effect {
    Allow,
    Deny,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Statement {
    #[serde(rename = "Sid")]
    _sid: Option<String>,
    effect: Effect,
    principal: Principal,
    action: OneOrMore<String>,
    resource: OneOrMore<String>,
    #[serde(default, deserialize_with = "nonnull")]
    condition: Option<Map<String, Value>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrincipalFields {
    #[serde(rename = "AWS")]
    #[serde(default, deserialize_with = "nonnull")]
    aws: Option<OneOrMore<String>>,
    #[serde(rename = "Service")]
    #[serde(default, deserialize_with = "nonnull")]
    service: Option<OneOrMore<String>>,
    #[serde(rename = "CanonicalUser")]
    #[serde(default, deserialize_with = "nonnull")]
    canonical_user: Option<OneOrMore<String>>,
    #[serde(rename = "Federated")]
    #[serde(default, deserialize_with = "nonnull")]
    federated: Option<OneOrMore<String>>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Principal {
    Wildcard(String),
    Named(PrincipalFields),
}

impl Principal {
    fn public(&self) -> Result<bool, Unchecked> {
        match self {
            Self::Wildcard(value) if value == "*" => Ok(true),
            Self::Wildcard(_) => Err(UNKNOWN),
            Self::Named(fields) => {
                // Principals are a union: one wildcard AWS principal is public even when
                // another entry cannot be read.
                let mut present = false;
                let mut public = false;
                let mut unread = false;
                for (values, aws) in [
                    (&fields.aws, true),
                    (&fields.service, false),
                    (&fields.canonical_user, false),
                    (&fields.federated, false),
                ] {
                    if let Some(values) = values {
                        present = true;
                        unread |= values.items().is_empty();
                        for value in values.items() {
                            if aws && value == "*" {
                                public = true;
                            } else if value.is_empty()
                                || value.contains(['*', '?', '$', '{', '}', '\u{1}'])
                            {
                                unread = true;
                            }
                        }
                    }
                }
                if public {
                    Ok(true)
                } else if unread || !present {
                    Err(UNKNOWN)
                } else {
                    Ok(false)
                }
            }
        }
    }
}

/// The public statements of a policy, whether other statements could not be read, and
/// whether it has a Deny statement.
///
/// Each statement is read on its own. A confirmed public Allow is reported whatever its
/// siblings contain: an unreadable statement or a Deny only adds an unchecked row.
pub(super) fn public<'a>(
    expr: &'a Expression,
    target: Bucket<'a>,
    bucket_arn: impl Fn(&'a Expression) -> Option<Bucket<'a>>,
) -> Result<Option<(String, bool, bool)>, Unchecked> {
    let arn = |expr| match bucket_arn(expr) {
        Some(Bucket::Name(name)) => Some(format!("arn:aws:s3:::{name}")),
        Some(other @ Bucket::Address(..)) if other == target => Some(SYMBOLIC_ARN.into()),
        _ => None,
    };
    let expr = transparent(expr);
    let document: Document = if let Some(argument) = function(expr, "jsonencode") {
        let text = literal(argument, &arn, 0);
        serde_json::from_value(text).map_err(|_| UNKNOWN)?
    } else {
        if expr
            .as_template()
            .is_some_and(|template| template.iter().any(|part| !part.is_literal()))
        {
            return Err(TEMPLATED);
        }
        let text = string(expr, &arn).ok_or(UNKNOWN)?;
        serde_json::from_str(&text).map_err(|_| UNKNOWN)?
    };
    let statements = match &document.statement {
        Value::Array(statements) => statements.as_slice(),
        Value::Object(_) => std::slice::from_ref(&document.statement),
        _ => return Err(UNKNOWN),
    };
    if statements.is_empty() {
        return Err(UNKNOWN);
    }
    let mut matches = Vec::new();
    let mut deny = false;
    let mut unread = false;
    for value in statements {
        let Ok(statement) = Statement::deserialize(value) else {
            unread = true;
            continue;
        };
        match statement.effect {
            Effect::Deny => deny = true,
            Effect::Allow => match statement.public(target) {
                Ok(Some(grant)) => {
                    unread |= grant.partial;
                    matches.push(format!("{:?}:{:?}", grant.actions, grant.resources));
                }
                Ok(None) => {}
                Err(_) => unread = true,
            },
        }
    }
    if matches.is_empty() {
        return if unread { Err(UNKNOWN) } else { Ok(None) };
    }
    matches.sort_unstable();
    matches.dedup();
    Ok(Some((matches.join("\n"), unread, deny)))
}

/// Parentheses and a template that is one interpolation, such as `"${jsonencode(...)}"`,
/// give Terraform the inner value unchanged. JSON ignores whitespace around it, such as a
/// heredoc's final newline.
fn transparent(mut expr: &Expression) -> &Expression {
    loop {
        expr = unparen(expr);
        let Some(template) = expr.as_template() else {
            return expr;
        };
        let mut parts = template.iter().filter(|element| {
            !matches!(element, Element::Literal(text)
                if text.value().trim_matches([' ', '\t', '\n', '\r']).is_empty())
        });
        match (parts.next(), parts.next()) {
            (Some(Element::Interpolation(part)), None) => expr = &part.expr,
            _ => return expr,
        }
    }
}

/// The confirmed public actions and resources of an Allow statement.
struct Grant {
    actions: Vec<String>,
    resources: Vec<String>,
    /// Some of the statement's actions or resources could not be read.
    partial: bool,
}

impl Statement {
    /// The confirmed public grant of an Allow statement.
    fn public(&self, target: Bucket<'_>) -> Result<Option<Grant>, Unchecked> {
        if !self.principal.public()? {
            return Ok(None);
        }
        if self
            .condition
            .as_ref()
            .is_some_and(|condition| !condition.is_empty())
        {
            return Err(UNKNOWN);
        }
        let mut partial = false;
        let mut scopes = [false; 3];
        let mut resources = Vec::new();
        for resource in self.resource.items() {
            match resource_scope(resource, target) {
                Some(scope) => {
                    scopes[scope as usize] = true;
                    resources.push(resource.clone());
                }
                None => partial = true,
            }
        }
        let mut actions = Vec::new();
        for action in self.action.items() {
            match action_scope(action) {
                Some(scope)
                    if [
                        ActionScope::Bucket,
                        ActionScope::Object,
                        ActionScope::Either,
                    ]
                    .into_iter()
                    .any(|other| scopes[other as usize] && scope.matches(other)) =>
                {
                    actions.push(action.to_ascii_lowercase());
                }
                _ => partial = true,
            }
        }
        if actions.is_empty() {
            return Err(UNKNOWN);
        }
        actions.sort_unstable();
        actions.dedup();
        resources.sort_unstable();
        resources.dedup();
        Ok(Some(Grant {
            actions,
            resources,
            partial,
        }))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActionScope {
    Bucket,
    Object,
    Either,
}

impl ActionScope {
    fn matches(self, other: Self) -> bool {
        self == Self::Either || other == Self::Either || self == other
    }
}

fn action_scope(action: &str) -> Option<ActionScope> {
    match action.to_ascii_lowercase().as_str() {
        "*" | "s3:*" => Some(ActionScope::Either),
        "s3:listbucket" | "s3:listbucketversions" | "s3:getbucketlocation" => {
            Some(ActionScope::Bucket)
        }
        "s3:getobject"
        | "s3:getobjectversion"
        | "s3:putobject"
        | "s3:deleteobject"
        | "s3:deleteobjectversion"
        | "s3:getobjectacl"
        | "s3:putobjectacl"
        | "s3:getobject*" => Some(ActionScope::Object),
        _ => None,
    }
}

fn resource_scope(resource: &str, target: Bucket<'_>) -> Option<ActionScope> {
    if resource == "*" {
        return Some(ActionScope::Either);
    }
    let (bucket, object) = resource
        .split_once('/')
        .map_or((resource, None), |(bucket, object)| (bucket, Some(object)));
    let matches = match target {
        Bucket::Address(..) => bucket == SYMBOLIC_ARN,
        Bucket::Name(name) => {
            ["arn:aws:s3:::", "arn:aws-us-gov:s3:::", "arn:aws-cn:s3:::"]
                .iter()
                .find_map(|prefix| bucket.strip_prefix(prefix))
                == Some(name)
        }
    };
    if !matches
        || object.is_some_and(|object| {
            object.is_empty()
                || object.contains("${")
                || object.contains(SYMBOLIC_ARN)
                || object.contains(COMPUTED)
        })
    {
        return None;
    }
    Some(if object.is_some() {
        ActionScope::Object
    } else {
        ActionScope::Bucket
    })
}

fn literal_text(value: &str) -> Option<&str> {
    // The internal markers can only come from Terraform references.
    // In JSON text they would be written as escapes.
    (![SYMBOLIC_ARN, COMPUTED, r"\u0000", r"\u0001"]
        .iter()
        .any(|marker| value.contains(marker)))
    .then_some(value)
}

/// The text of a string expression. A part Terraform computes becomes a marker.
fn string<'a>(
    expr: &'a Expression,
    arn: &impl Fn(&'a Expression) -> Option<String>,
) -> Option<String> {
    if let Some(value) = expr.as_str() {
        return literal_text(value).map(str::to_owned);
    }
    let Some(template) = expr.as_template() else {
        return Some(arn(expr).unwrap_or_else(|| COMPUTED.to_owned()));
    };
    let mut value = String::new();
    // Whether the previous interpolation or directive strips the whitespace after it.
    let mut trim = false;
    for element in template.iter() {
        // A trim marker strips the whitespace beside an interpolation or directive. A
        // directive is read as one computed value.
        let (strip, arn) = match element {
            Element::Literal(part) => {
                let mut part = literal_text(part.value())?;
                if trim {
                    part = part.trim_start();
                }
                value.push_str(part);
                // Nothing to strip and nothing more to add.
                (Strip::None, Some(String::new()))
            }
            Element::Interpolation(part) => (part.strip, arn(&part.expr)),
            Element::Directive(directive) => {
                let (start, end) = match directive.as_ref() {
                    Directive::If(part) => (part.if_expr.strip, part.endif_expr.strip),
                    Directive::For(part) => (part.for_expr.strip, part.endfor_expr.strip),
                };
                (Strip::from((start.strip_start(), end.strip_end())), None)
            }
        };
        if strip.strip_start() {
            value.truncate(value.trim_end().len());
        }
        trim = strip.strip_end();
        value.push_str(arn.as_deref().unwrap_or(COMPUTED));
        if value.len() > 2 << 20 {
            return None;
        }
    }
    Some(value)
}

/// The JSON value of a `jsonencode` argument. A part Terraform computes becomes a
/// computed string, so it only makes its own statement unreadable.
fn literal<'a>(
    expr: &'a Expression,
    arn: &impl Fn(&'a Expression) -> Option<String>,
    depth: usize,
) -> Value {
    let computed = || Value::String(COMPUTED.into());
    if depth >= 32 {
        return computed();
    }
    let nested = |value| literal(value, arn, depth + 1);
    match unparen(expr) {
        Expression::Null(_) => Value::Null,
        Expression::Bool(value) => Value::Bool(*value.value()),
        Expression::Number(value) => {
            serde_json::from_str(&value.value().to_string()).unwrap_or_else(|_| computed())
        }
        Expression::Array(values) => Value::Array(values.iter().map(nested).collect()),
        Expression::Object(object) => {
            let mut values = Map::new();
            for (key, value) in object.iter() {
                let Some(key) = key
                    .as_ident()
                    .map(|id| id.as_str())
                    .or_else(|| key.as_expr().and_then(Expression::as_str))
                    .and_then(literal_text)
                else {
                    return computed();
                };
                if values
                    .insert(key.to_owned(), nested(value.expr()))
                    .is_some()
                {
                    return computed();
                }
            }
            Value::Object(values)
        }
        Expression::FuncCall(call)
            if !call.name.is_namespaced()
                && call.name.name.as_str() == "concat"
                && !call.args.expand_final() =>
        {
            // Statement lists are often joined; an unknown list adds unknown statements.
            let mut values = Vec::new();
            for argument in call.args.iter() {
                match nested(argument) {
                    Value::Array(items) => values.extend(items),
                    _ => values.push(computed()),
                }
            }
            Value::Array(values)
        }
        expr => Value::String(string(expr, arn).unwrap_or_else(|| COMPUTED.into())),
    }
}
