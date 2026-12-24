use super::iam_attachment::{self, declared_principal, recipient_name, GROUP, ROLE, USER};
use super::{
    iam_document::{operands, Provenance},
    iam_reads, setting, unparen, Anchor, Check, Checked, MatchedSetting, Resources, Rule,
    Unchecked,
};
use hcl_edit::{
    expr::Expression,
    structure::{Attribute, Block, Body},
};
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
    let mut policy = classify(attribute, provenance)?;
    let recipient = match kind {
        "aws_iam_policy" => {
            if !policy.reads.is_empty() && iam_attachment::boundary_only(body, address, resources) {
                policy.reads.clear();
                policy.unchecked.get_or_insert((
                    POLICY,
                    "used as a permissions boundary with no direct attachment found",
                ));
            }
            if policy.rule.is_none() && policy.reads.is_empty() {
                return Ok(Checked {
                    unchecked: policy.unchecked.into_iter().collect(),
                    ..Default::default()
                });
            }
            iam_attachment::managed_policy_identity(body, address, resources)
                .map(|(identity, _)| identity)
        }
        _ => {
            let (key, principal) = match kind {
                "aws_iam_role_policy" => ("role", ROLE),
                "aws_iam_user_policy" => ("user", USER),
                "aws_iam_group_policy" => ("group", GROUP),
                _ => unreachable!("unsupported identity policy resource"),
            };
            let target = &required(body, key)?.value;
            let recipient = recipient_name(target, key, principal, resources);
            // A reference can point outside the scanned files. Only report the
            // document when it is fully understood and has no read warning.
            match (recipient, policy.rule) {
                (Err(reason), Some(rule))
                    if policy.unchecked.is_none()
                        && policy.reads.is_empty()
                        && matches!(unparen(target), Expression::Traversal(_)) =>
                {
                    return Ok(Checked {
                        finding: Some((
                            rule,
                            MatchedSetting {
                                attribute,
                                fingerprint_value: "unresolved".into(),
                                message: Some(format!(
                                    "{}. The policy recipient could not be resolved.",
                                    rule.message
                                )),
                                baseline_eligible: false,
                            },
                        )),
                        unchecked: vec![reason],
                        ..Default::default()
                    });
                }
                (recipient, _) => recipient,
            }
        }
    };
    policy.checked(attribute, recipient)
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
    let policy = classify(attribute, provenance)?;
    let recipient = declared_principal(role, ROLE, address, BAD_RECIPIENT);
    policy.checked(
        attribute,
        recipient.map(|recipient| json!([recipient, name])),
    )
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
                message: None,
                baseline_eligible: true,
            },
        )
    })
}

fn required<'a>(body: &'a Body, key: &'static str) -> Result<&'a Attribute, Unchecked> {
    setting(body, key)?.ok_or((key, "expected an IAM identity policy setting"))
}

pub(super) struct Classification {
    pub(super) rule: Option<&'static Rule>,
    pub(super) unchecked: Option<Unchecked>,
    reads: iam_reads::Reads,
}

impl Classification {
    fn checked<'a>(
        self,
        attribute: &'a Attribute,
        recipient: Result<Value, Unchecked>,
    ) -> Result<Checked<'a>, Unchecked> {
        // With an unchecked sibling and an unknown recipient, we cannot emit
        // the administrator warning. A separate proven read still stands.
        let admin_reported = recipient.is_ok() && self.rule.is_some_and(|rule| rule.id == ADMIN.id);
        if !self.reads.is_empty() && !admin_reported {
            // IAM permissions and data reads need separate approvals. An unknown
            // recipient still allows a read warning, but never an approval.
            let read = MatchedSetting {
                attribute,
                fingerprint_value: json!([recipient.as_ref().ok(), self.reads])
                    .to_string()
                    .into(),
                message: None,
                baseline_eligible: recipient.is_ok(),
            };
            return Ok(Checked {
                unchecked: recipient
                    .as_ref()
                    .err()
                    .copied()
                    .into_iter()
                    .chain(self.unchecked)
                    .collect(),
                finding: recipient
                    .ok()
                    .and_then(|identity| finding(self.rule, attribute, identity)),
                more: vec![(&iam_reads::READ, read)],
            });
        }
        Ok(Checked {
            finding: finding(self.rule, attribute, recipient?),
            unchecked: self.unchecked.into_iter().collect(),
            ..Default::default()
        })
    }
}

pub(super) fn classify(
    attribute: &Attribute,
    provenance: &Provenance<'_>,
) -> Result<Classification, Unchecked> {
    let statements = provenance
        .statements(&attribute.value)
        .map_err(|reason| (POLICY, reason))?;
    let mut reads = iam_reads::Reads::default();
    // Partial grants still matter for Deny coverage, never for a read warning.
    let mut partial_reads = iam_reads::Reads::default();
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
        match classify_statement(&statement, allow, &mut reads, &mut partial_reads) {
            Ok((grant, partial)) => {
                strongest = strongest.max(grant);
                if partial {
                    unchecked = Some((POLICY, "computed IAM Action or Resource operand"));
                }
            }
            Err(reason) => unchecked = Some(reason),
        }
    }
    if deny && (strongest.is_some() || !reads.is_empty() || !partial_reads.is_empty()) {
        return Err((POLICY, "IAM Deny statements may constrain this grant"));
    }
    let rule = strongest.map(|grant| match grant {
        Grant::PassRole => &PASS_ROLE,
        Grant::FullIam => &FULL_IAM,
        Grant::Admin => &ADMIN,
    });
    // A complete administrator policy already covers every read.
    if strongest == Some(Grant::Admin) && unchecked.is_none() {
        reads.clear();
    }
    Ok(Classification {
        rule,
        unchecked,
        reads,
    })
}

struct Operands<'a> {
    actions: Vec<&'a str>,
    resources: Vec<&'a str>,
    partial: bool,
}

fn identity_operands(statement: &Value) -> Result<Operands<'_>, Unchecked> {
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
    Ok(Operands {
        actions,
        resources,
        partial: computed_action || computed_resource,
    })
}

fn classify_statement(
    statement: &Value,
    allow: bool,
    reads: &mut iam_reads::Reads,
    partial_reads: &mut iam_reads::Reads,
) -> Result<(Option<Grant>, bool), Unchecked> {
    let Operands {
        actions,
        resources,
        partial,
    } = identity_operands(statement)?;
    if !allow {
        return Ok((None, partial));
    }
    let grant = actions.iter().copied().filter_map(broad_action).max();
    if resources.contains(&"*") {
        iam_reads::record(if partial { partial_reads } else { reads }, &actions);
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

// Split grants need complete evidence from both policies. A sibling statement
// that cannot be classified disqualifies the whole policy for this join.
pub(super) fn complete_grants(statements: &[Value]) -> Option<Vec<&str>> {
    let mut actions = Vec::new();
    for statement in statements {
        let fields = identity_operands(statement).ok()?;
        if statement.get("Effect")? != "Allow" || fields.partial {
            return None;
        }
        if fields.resources.contains(&"*") {
            actions.extend(fields.actions);
        }
    }
    Some(actions)
}

// A Deny or unknown effect can restrict a sibling grant. An Allow can
// only add permissions, so keep proven grants beside unsupported Allows.
// The policy checker still records the unsupported statement as unchecked.
pub(super) fn unrestricted_actions(statements: &[Value]) -> Option<Vec<&str>> {
    let mut actions = Vec::new();
    for statement in statements {
        if statement.get("Effect")?.as_str()? != "Allow" {
            return None;
        }
        let Ok(fields) = identity_operands(statement) else {
            continue;
        };
        if !fields.partial && fields.resources.contains(&"*") {
            actions.extend(fields.actions);
        }
    }
    // The full IAM warning covers only IAM operations, even when the
    // document also allows changes to other services.
    match actions.iter().copied().filter_map(broad_action).max() {
        Some(Grant::Admin) => return None,
        Some(Grant::FullIam) => actions.retain(|action| {
            !action
                .split_once(':')
                .is_some_and(|(service, _)| service.eq_ignore_ascii_case("iam"))
        }),
        _ => {}
    }
    Some(actions)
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
