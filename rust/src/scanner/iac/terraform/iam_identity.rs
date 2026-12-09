use super::iam_attachment::{self, declared_principal, recipient_name, GROUP, ROLE, USER};
use super::{
    iam_document::{operands, Provenance},
    setting, unparen, Anchor, Check, Checked, MatchedSetting, Resources, Rule, Unchecked,
};
use hcl_edit::structure::{Attribute, Block, Body};
use regex::Regex;
use serde_json::{json, Value};
use std::sync::LazyLock;

pub(super) const ADMIN: Rule = Rule {
    id: "tf-aws-iam-admin-policy",
    message: "declares an IAM identity policy allowing all actions on all resources",
    resources: &[],
    anchor: Anchor::Attribute,
    check: Check::IamIdentity,
};
pub(super) const FULL_IAM: Rule = Rule {
    id: "tf-aws-iam-full-iam-access",
    message: "declares an IAM identity policy allowing all IAM actions on all resources",
    resources: &[],
    anchor: Anchor::Attribute,
    check: Check::IamIdentity,
};
pub(super) const PASS_ROLE: Rule = Rule {
    id: "tf-aws-iam-passrole-any-resource",
    message: "declares an IAM identity policy allowing iam:PassRole on all resources",
    resources: &[],
    anchor: Anchor::Attribute,
    check: Check::IamIdentity,
};

const POLICY: &str = "policy";
const BAD_DOCUMENT: Unchecked = (POLICY, "expected a valid literal IAM identity policy");
const BAD_RECIPIENT: Unchecked = ("name", "expected a supported IAM role name or name prefix");

static ACTION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A[A-Za-z0-9-]+:[A-Za-z0-9*?]+\z").unwrap());
static ARN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\Aarn:[a-z0-9-]+:[a-z0-9-]+:[a-z0-9*-]*:[0-9*]*:[!-~]+\z").unwrap()
});

pub(super) fn supports(kind: &str) -> bool {
    matches!(
        kind,
        "aws_iam_policy" | "aws_iam_role_policy" | "aws_iam_user_policy" | "aws_iam_group_policy"
    )
}

pub(super) fn check<'a>(
    body: &'a Body,
    (kind, address): (&str, &str),
    resources: &Resources<'_>,
    provenance: &Provenance<'_>,
) -> Result<Checked<'a>, Unchecked> {
    if body.blocks().next().is_some() {
        return Err((
            POLICY,
            "nested identity policy resource settings are not yet checked",
        ));
    }
    let attribute = required(body, POLICY)?;
    let (rule, unchecked) = classify(attribute, provenance)?;
    let recipient = match kind {
        "aws_iam_policy" => {
            if rule.is_none() {
                return Ok(Checked {
                    unchecked,
                    ..Default::default()
                });
            }
            iam_attachment::managed_policy_identity(body, address, resources)?
        }
        _ => {
            let (key, principal) = match kind {
                "aws_iam_role_policy" => ("role", ROLE),
                "aws_iam_user_policy" => ("user", USER),
                "aws_iam_group_policy" => ("group", GROUP),
                _ => unreachable!("unsupported identity policy resource"),
            };
            recipient_name(&required(body, key)?.value, key, principal, resources)?
        }
    };
    Ok(Checked {
        finding: finding(rule, attribute, recipient),
        unchecked,
        ..Default::default()
    })
}

pub(super) fn inline<'a>(
    block: &'a Block,
    role: &Body,
    address: &str,
    provenance: &Provenance<'_>,
) -> Result<Checked<'a>, Unchecked> {
    let body = &block.body;
    if !block.labels.is_empty() || body.blocks().next().is_some() {
        return Err((POLICY, "unsupported inline IAM policy block"));
    }
    if body.attributes().next().is_none() {
        return Ok(Checked::default());
    }
    let name = unparen(&required(body, "name")?.value)
        .as_str()
        .filter(|name| iam_attachment::valid_name(name, 128))
        .ok_or(("name", "expected a literal inline policy name"))?;
    let attribute = required(body, POLICY)?;
    let (rule, unchecked) = classify(attribute, provenance)?;
    let recipient = declared_principal(role, ROLE, address, BAD_RECIPIENT)?;
    Ok(Checked {
        finding: finding(rule, attribute, json!([recipient, name])),
        unchecked,
        ..Default::default()
    })
}

pub(super) fn finding<'a>(
    rule: Option<&'static Rule>,
    attribute: &'a Attribute,
    recipient: Value,
) -> Option<(&'static Rule, MatchedSetting<'a>)> {
    rule.map(|rule| {
        (
            rule,
            MatchedSetting {
                attribute,
                fingerprint_value: recipient.to_string().into(),
                baseline_eligible: true,
            },
        )
    })
}

fn required<'a>(body: &'a Body, key: &'static str) -> Result<&'a Attribute, Unchecked> {
    setting(body, key)?.ok_or((key, "expected an IAM identity policy setting"))
}

fn classify(
    attribute: &Attribute,
    provenance: &Provenance<'_>,
) -> Result<(Option<&'static Rule>, Option<Unchecked>), Unchecked> {
    let statements = provenance
        .statements(&attribute.value)
        .map_err(|reason| (POLICY, reason))?;
    let mut deny = false;
    let mut strongest = None;
    let mut unchecked = None;
    for statement in statements {
        let allow = match statement.get("Effect").and_then(Value::as_str) {
            Some("Allow") => true,
            Some("Deny") => {
                deny = true;
                false
            }
            _ => {
                return Err((
                    POLICY,
                    "unknown IAM statement effect may constrain the grant",
                ))
            }
        };
        match classify_statement(&statement, allow) {
            Ok((grant, partial)) => {
                strongest = strongest.max(grant);
                if partial {
                    unchecked = Some((POLICY, "computed IAM Action or Resource operand"));
                }
            }
            Err(reason) => unchecked = Some(reason),
        }
    }
    if deny && strongest.is_some() {
        return Err((POLICY, "IAM Deny statements may constrain this grant"));
    }
    let rule = strongest.map(|grant| match grant {
        Grant::PassRole => &PASS_ROLE,
        Grant::FullIam => &FULL_IAM,
        Grant::Admin => &ADMIN,
    });
    Ok((rule, unchecked))
}

fn classify_statement(statement: &Value, allow: bool) -> Result<(Option<Grant>, bool), Unchecked> {
    let fields = statement.as_object().ok_or(BAD_DOCUMENT)?;
    if fields.keys().any(|key| {
        !matches!(
            key.as_str(),
            "Sid"
                | "Effect"
                | "Action"
                | "Resource"
                | "NotAction"
                | "NotResource"
                | "Condition"
                | "Principal"
                | "NotPrincipal"
        )
    }) {
        return Err(BAD_DOCUMENT);
    }
    if fields.contains_key("Principal") || fields.contains_key("NotPrincipal") {
        return Err((
            POLICY,
            "principal elements are outside IAM identity policy coverage",
        ));
    }
    if fields.contains_key("NotAction") || fields.contains_key("NotResource") {
        return Err((
            POLICY,
            "IAM NotAction and NotResource semantics are not yet checked",
        ));
    }
    if fields.contains_key("Condition") {
        return Err((POLICY, "IAM Condition operands are not yet checked"));
    }
    let unsupported = (POLICY, "unsupported IAM Action or Resource operand");
    let (actions, computed_action) =
        operands(fields.get("Action"), valid_action).ok_or(unsupported)?;
    let (resources, computed_resource) = operands(fields.get("Resource"), |resource| {
        resource == "*"
            || (ARN.is_match(resource) && !resource.contains("${") && !resource.contains("&{"))
    })
    .ok_or(unsupported)?;
    let partial = computed_action || computed_resource;
    if !allow {
        return Ok((None, partial));
    }
    let grant = actions.into_iter().filter_map(broad_action).max();
    if resources.contains(&"*") {
        return Ok((grant, partial));
    }
    if grant.is_some() && resources.into_iter().any(unproven_iam_scope) {
        return Err((
            POLICY,
            "IAM Resource ARN does not establish a restricted scope",
        ));
    }
    Ok((None, partial))
}

pub(super) fn valid_action(action: &str) -> bool {
    action == "*" || ACTION.is_match(action)
}

fn unproven_iam_scope(resource: &str) -> bool {
    let mut parts = resource.splitn(6, ':').skip(2);
    let (Some("iam"), Some(region), Some(account), Some(target)) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if !region.is_empty()
        || account.len() != 12
        || !account.bytes().all(|byte| byte.is_ascii_digit())
    {
        return true;
    }
    let Some((kind, name)) = target.split_once('/') else {
        return true;
    };
    kind.is_empty()
        || kind.contains(['*', '?'])
        || name.bytes().all(|byte| matches!(byte, b'/' | b'*' | b'?'))
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Grant {
    PassRole,
    FullIam,
    Admin,
}

fn broad_action(action: &str) -> Option<Grant> {
    if action == "*" {
        return Some(Grant::Admin);
    }
    let (service, operation) = action.split_once(':')?;
    if !service.eq_ignore_ascii_case("iam") {
        return None;
    }
    if operation.bytes().all(|byte| byte == b'*') {
        return Some(Grant::FullIam);
    }

    matches_action(operation, b"passrole").then_some(Grant::PassRole)
}

pub(super) fn matches_action(pattern: &str, operation: &[u8]) -> bool {
    // IAM action names fit in this fixed workspace at the callers.
    let mut positions = [false; 64];
    let matched = &mut positions[..=operation.len()];
    matched[0] = true;
    for token in pattern.bytes() {
        if token == b'*' {
            for index in 1..matched.len() {
                matched[index] |= matched[index - 1];
            }
        } else {
            for (index, expected) in operation.iter().enumerate().rev() {
                matched[index + 1] =
                    matched[index] && (token == b'?' || token.eq_ignore_ascii_case(expected));
            }
            matched[0] = false;
        }
    }
    matched[operation.len()]
}
