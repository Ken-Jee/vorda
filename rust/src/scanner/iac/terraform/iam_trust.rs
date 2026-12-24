use super::{
    iam_attachment::{declared_principal, ROLE},
    iam_document::{operands, Provenance},
    iam_identity::{finding, matches_action, valid_action},
    setting, Anchor, Check, Checked, Rule, Unchecked,
};
use hcl_edit::structure::Body;
use regex::Regex;
use serde_json::{Map, Value};
use std::{collections::HashSet, sync::LazyLock};

pub(super) const PUBLIC: Rule = Rule {
    id: "tf-aws-iam-role-trust-public",
    message: "declares IAM role trust allowing a wildcard principal to assume the role without a narrowing condition",
    resources: &["aws_iam_role"],
    anchor: Anchor::Attribute,
    check: Check::IamTrust,
};

const POLICY: &str = "assume_role_policy";

pub(super) fn check<'a>(
    body: &'a Body,
    address: &str,
    provenance: &Provenance<'_>,
) -> Result<Checked<'a>, Unchecked> {
    let attribute = setting(body, POLICY)?.ok_or((POLICY, "expected an IAM role trust policy"))?;
    let statements = provenance
        .statements(&attribute.value)
        .map_err(|reason| (POLICY, reason))?;
    let mut public = false;
    let mut deny = false;
    let mut unchecked = None;
    for statement in statements {
        let effect = statement.get("Effect").and_then(Value::as_str);
        match effect {
            Some("Allow") => {}
            Some("Deny") => deny = true,
            _ => return Err((POLICY, "unknown IAM trust effect may constrain the grant")),
        }
        match classify(&statement) {
            Ok((exposed, partial)) => {
                public |= exposed && effect == Some("Allow");
                if partial {
                    unchecked = Some((POLICY, "computed IAM trust Action or Principal operand"));
                }
            }
            Err(reason) => unchecked = Some((POLICY, reason)),
        }
    }
    if deny && public {
        return Err((POLICY, "IAM Deny statements may constrain this trust grant"));
    }
    let finding = if public {
        let recipient = declared_principal(
            body,
            ROLE,
            address,
            ("name", "expected a supported IAM role name or name prefix"),
        )?;
        finding(Some(&PUBLIC), attribute, recipient)
    } else {
        None
    };
    Ok(Checked {
        finding,
        unchecked: unchecked.into_iter().collect(),
        ..Default::default()
    })
}

// STS operations that establish a session, indexed by the applicable principal.
const ASSUME_ACTIONS: [(u8, &[u8]); 3] = [
    (AWS_OR_SERVICE, b"assumerole"),
    (SAML, b"assumerolewithsaml"),
    (OIDC, b"assumerolewithwebidentity"),
];
const AWS_OR_SERVICE: u8 = 1;
const SAML: u8 = 2;
const OIDC: u8 = 4;

static AWS_ARN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"\Aarn:aws(?:-[a-z0-9-]+)?:(?:iam::[0-9]{12}:(?:root|(?:user|role)/[^\s*?]+)|sts::[0-9]{12}:(?:assumed-role|federated-user)/[^\s*?]+)\z"
).unwrap()
});
static FEDERATED_ARN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\Aarn:aws(?:-[a-z0-9-]+)?:iam::[0-9]{12}:(oidc-provider|saml-provider)/[^\s*?]+\z")
        .unwrap()
});
static SERVICE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\A(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+amazonaws\.com(?:\.cn)?\z").unwrap()
});

fn classify(statement: &Value) -> Result<(bool, bool), &'static str> {
    const UNSUPPORTED: &str = "unsupported IAM trust statement fields";
    let fields = statement.as_object().ok_or(UNSUPPORTED)?;
    if fields.keys().any(|key| {
        !matches!(
            key.as_str(),
            "Sid" | "Effect" | "Action" | "Principal" | "Condition"
        )
    }) {
        return Err(UNSUPPORTED);
    }
    let action_error = "unsupported IAM trust Action";
    let (actions, computed_action) =
        operands(fields.get("Action"), valid_action).ok_or(action_error)?;
    let (principals, wildcard, computed_principal) = principal_types(fields.get("Principal"))
        .ok_or("unsupported or unresolved IAM trust Principal")?;
    let mut sessions = 0;
    for action in actions {
        if action == "*" {
            sessions |= AWS_OR_SERVICE | SAML | OIDC;
            continue;
        }
        let (service, operation) = action.split_once(':').ok_or(action_error)?;
        if !service.eq_ignore_ascii_case("sts") {
            return Err(action_error);
        }
        let mut assume = 0;
        for (principal, target) in ASSUME_ACTIONS {
            if matches_action(operation, target) {
                assume |= principal;
            }
        }
        if assume == 0
            && ![
                b"tagsession".as_slice(),
                b"setsourceidentity",
                b"setcontext",
            ]
            .iter()
            .any(|target| matches_action(operation, target))
        {
            return Err(action_error);
        }
        sessions |= assume;
    }
    if sessions != 0 && (principals == 0 || principals & !sessions != 0) {
        return Err("IAM trust Action and Principal types do not match");
    }
    let narrowed = match fields.get("Condition") {
        None => false,
        Some(value) => narrowing_condition(value, condition_test)
            .ok_or("unsupported or unresolved IAM trust Condition")?,
    };
    Ok((
        wildcard && !narrowed && sessions & AWS_OR_SERVICE != 0,
        computed_action || computed_principal,
    ))
}

pub(super) fn principal_types(value: Option<&Value>) -> Option<(u8, bool, bool)> {
    let fields = nonempty_object(value?)?;
    let mut wildcard = false;
    let mut computed = false;
    let mut types = 0;
    for (kind, value) in fields {
        let (ids, partial) = operands(Some(value), |id| {
            literal_text(id) && !id.chars().any(char::is_whitespace)
        })?;
        computed |= partial;
        for id in ids {
            types |= match kind.as_str() {
                "AWS" if id == "*" || account_id(id) || AWS_ARN.is_match(id) => {
                    wildcard |= id == "*";
                    AWS_OR_SERVICE
                }
                "Service" if SERVICE.is_match(id) => AWS_OR_SERVICE,
                "Federated"
                    if matches!(
                        id,
                        "accounts.google.com"
                            | "www.amazon.com"
                            | "graph.facebook.com"
                            | "cognito-identity.amazonaws.com"
                    ) =>
                {
                    OIDC
                }
                "Federated" => match FEDERATED_ARN.captures(id)?.get(1)?.as_str() {
                    "saml-provider" => SAML,
                    "oidc-provider" => OIDC,
                    _ => return None,
                },
                _ => return None,
            };
        }
        if !matches!(kind.as_str(), "AWS" | "Service" | "Federated") {
            return None;
        }
    }
    Some((types, wildcard, computed))
}

pub(super) fn literal_text(value: &str) -> bool {
    !value.is_empty()
        && !value.contains("${")
        && !value.contains("&{")
        && !value.chars().any(char::is_control)
}

pub(super) fn narrowing_condition(
    condition: &Value,
    test: impl Fn(&str, &str, &Value) -> Option<bool>,
) -> Option<bool> {
    let tests = nonempty_object(condition)?;
    let mut narrowing = false;
    for (operator, keys) in tests {
        let keys = nonempty_object(keys)?;
        let mut normalized = HashSet::new();
        for (key, value) in keys {
            let lower = key.to_ascii_lowercase();
            if key.is_empty()
                || key.contains(['*', '?', '$', '&'])
                || !normalized.insert(lower.clone())
            {
                return None;
            }
            narrowing |= test(operator, &lower, value)?;
        }
    }
    Some(narrowing)
}

pub(super) fn bool_condition(value: &Value) -> Option<bool> {
    let scalar = match value.as_array().map(Vec::as_slice) {
        Some([value]) => value,
        Some(_) => return None,
        None => value,
    };
    match scalar.as_str() {
        Some("true") => Some(true),
        Some("false") => Some(false),
        _ => scalar.as_bool(),
    }
}

pub(super) fn condition_test(operator: &str, key: &str, value: &Value) -> Option<bool> {
    if key == "aws:multifactorauthpresent" {
        return (operator == "Bool" && bool_condition(value).is_some()).then_some(false);
    }
    let (values, false) = operands(Some(value), literal_text)? else {
        return None;
    };
    if key == "sts:externalid" {
        return external_id_condition(operator, &values);
    }
    let kind = match key {
        "aws:principalaccount" => ConditionKind::Account,
        "aws:principalorgid" => ConditionKind::Organization,
        "aws:principalarn" => ConditionKind::Arn,
        _ => return None,
    };
    caller_scope(operator, kind, &values)
}

pub(super) fn caller_scope(operator: &str, kind: ConditionKind, values: &[&str]) -> Option<bool> {
    let universal = values
        .iter()
        .any(|value| value.bytes().all(|byte| byte == b'*'));
    if universal
        && (operator == "StringLikeIfExists"
            || (operator == "StringLike" && kind == ConditionKind::Account))
    {
        return Some(false);
    }
    let narrows = match operator {
        "StringEquals" | "StringEqualsIgnoreCase" => values
            .iter()
            .all(|value| !value.contains(['*', '?']) && kind.fixed_value(value)),
        "StringLike" if kind == ConditionKind::Arn => {
            values.iter().all(|value| scoped_arn(value, false))
        }
        "StringLike" => values.iter().all(|value| kind.fixed_value(value)),
        "ArnLike" | "ArnEquals" if kind == ConditionKind::Arn => {
            values.iter().all(|value| scoped_arn(value, true))
        }
        _ => false,
    };
    narrows.then_some(true)
}

// AssumeRole accepts an ExternalId from the caller, regardless of caller identity.
fn external_id_condition(operator: &str, values: &[&str]) -> Option<bool> {
    let pattern = match operator.strip_suffix("IfExists").unwrap_or(operator) {
        "StringEquals" | "StringEqualsIgnoreCase" => false,
        "StringLike" => true,
        _ => return None,
    };
    values
        .iter()
        .all(|value| {
            ((2..=1224).contains(&value.len()) || (pattern && *value == "*"))
                && value.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric()
                        || b"_+=,.@:/-".contains(&byte)
                        || (pattern && b"*?".contains(&byte))
                })
        })
        .then_some(false)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ConditionKind {
    Account,
    Organization,
    Arn,
}

impl ConditionKind {
    fn fixed_value(self, value: &str) -> bool {
        match self {
            Self::Account => account_id(value),
            Self::Organization => value.strip_prefix("o-").is_some_and(|id| {
                (10..=32).contains(&id.len())
                    && id
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            }),
            Self::Arn => scoped_arn(value, false),
        }
    }
}

pub(super) fn account_id(value: &str) -> bool {
    value.len() == 12 && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn scoped_arn(value: &str, segmented: bool) -> bool {
    let parts: Vec<_> = value.splitn(6, ':').collect();
    let ["arn", partition, service, region, account, resource] = parts.as_slice() else {
        return false;
    };
    !partition.is_empty() && !service.is_empty() && !resource.is_empty()
        && account_id(account)
        && !value.chars().any(char::is_whitespace)
        // Only ARN operators keep a wildcard in the prefix from crossing the account field.
        && (segmented || ![partition, service, region].iter().any(|part| part.contains(['*', '?'])))
}

fn nonempty_object(value: &Value) -> Option<&Map<String, Value>> {
    value.as_object().filter(|fields| !fields.is_empty())
}
