//! Attribute a proven policy grant to the Lambda function configured to use it.
//! An unresolved role or a policy outside this directory stays unchecked.
use super::{
    direct_resource_attribute, iam_attachment, iam_document::Provenance, iam_identity, setting,
    unexpanded_default_resource, unparen, Anchor, Body, Check, Expression, HashMap, MatchedSetting,
    Resources, Rule,
};
use std::collections::BTreeSet;

pub(super) const RULE: Rule = Rule {
    id: "tf-aws-lambda-administrative-role",
    message: "uses a role with a policy granting full control over account permissions. A compromised function could give someone access to private data. Give the function a separate role with only the permissions it needs.",
    resources: &["aws_lambda_function"],
    anchor: Anchor::Attribute,
    check: Check::LambdaRole,
};

pub(super) type Grants<'a> = HashMap<&'a str, BTreeSet<(&'a str, &'a str, &'a str, &'a str)>>;

fn administrative(body: &Body, provenance: &Provenance<'_>) -> Option<&'static str> {
    let policy = setting(body, "policy").ok()??;
    let iam_identity::Classification {
        rule: Some(rule),
        unchecked: None,
        ..
    } = iam_identity::classify(policy, provenance).ok()?
    else {
        return None;
    };
    (rule.id == iam_identity::ADMIN.id || rule.id == iam_identity::FULL_IAM.id).then_some(rule.id)
}

fn role_name(expr: &Expression) -> Option<&str> {
    // The AWS provider stores the role name as the role's Terraform ID.
    match direct_resource_attribute(expr)? {
        ("aws_iam_role", name, "name" | "id") => Some(name),
        _ => None,
    }
}

fn recipients<'a>(kind: &str, body: &'a Body, resources: &Resources<'_>) -> Option<Vec<&'a str>> {
    if kind == "aws_iam_policy_attachment" {
        iam_attachment::aggregate_recipients(body, resources).ok()?;
        let roles = unparen(&setting(body, "roles").ok()??.value).as_array()?;
        return roles.iter().map(role_name).collect();
    }
    Some(vec![role_name(&setting(body, "role").ok()??.value)?])
}

pub(super) fn index<'a>(resources: &Resources<'a>, provenance: &Provenance<'_>) -> Grants<'a> {
    let mut grants = Grants::new();
    // Parse each policy once, even if many functions share a role.
    let mut policies = HashMap::new();
    for &(kind, name) in resources.keys() {
        if !matches!(kind, "aws_iam_policy" | "aws_iam_role") {
            continue;
        }
        let Some(body) = unexpanded_default_resource(resources, kind, name) else {
            continue;
        };
        if kind == "aws_iam_role" {
            for block in body
                .blocks()
                .filter(|b| b.ident.as_str() == "inline_policy")
            {
                let Ok(checked) = iam_identity::inline(block, body, name, provenance) else {
                    continue;
                };
                let (Some((rule, _)), []) = (checked.finding, checked.unchecked.as_slice()) else {
                    continue;
                };
                if rule.id != iam_identity::ADMIN.id && rule.id != iam_identity::FULL_IAM.id {
                    continue;
                }
                if let Ok(Some(label)) = setting(&block.body, "name") {
                    if let Some(source) = unparen(&label.value).as_str() {
                        grants
                            .entry(name)
                            .or_default()
                            .insert((kind, name, source, rule.id));
                    }
                }
            }
        } else if body.blocks().next().is_none() {
            if let Some(grant) = administrative(body, provenance) {
                policies.insert(name, grant);
            }
        }
    }
    for &(kind, name) in resources.keys() {
        if !matches!(
            kind,
            "aws_iam_role_policy" | "aws_iam_role_policy_attachment" | "aws_iam_policy_attachment"
        ) {
            continue;
        }
        let Some(body) = unexpanded_default_resource(resources, kind, name) else {
            continue;
        };
        if body.blocks().next().is_some() {
            continue;
        }
        let Some(targets) = recipients(kind, body, resources) else {
            continue;
        };
        let (source, grant) = if kind == "aws_iam_role_policy" {
            let Some(grant) = administrative(body, provenance) else {
                continue;
            };
            (name, grant)
        } else {
            let Ok(Some(policy)) = setting(body, "policy_arn") else {
                continue;
            };
            if let Some(("aws_iam_policy", source, "arn" | "id")) =
                direct_resource_attribute(&policy.value)
            {
                let Some(&grant) = policies.get(source) else {
                    continue;
                };
                (source, grant)
            } else {
                let Ok(Some(_)) = iam_attachment::check(body, (kind, name), resources) else {
                    continue;
                };
                let Some(arn) = unparen(&policy.value).as_str() else {
                    continue;
                };
                (arn, "aws-managed")
            }
        };
        for role in targets {
            grants
                .entry(role)
                .or_default()
                .insert((kind, name, source, grant));
        }
    }
    grants
}

pub(super) fn check<'a>(
    body: &'a Body,
    resources: &Resources<'_>,
    grants: &Grants<'_>,
) -> Option<MatchedSetting<'a>> {
    let role = setting(body, "role").ok()??;
    let ("aws_iam_role", name, "arn") = direct_resource_attribute(&role.value)? else {
        return None;
    };
    let grants = grants.get(name)?;
    let declaration = unexpanded_default_resource(resources, "aws_iam_role", name)?;
    let identity = iam_attachment::declared_principal(
        declaration,
        iam_attachment::ROLE,
        name,
        ("role", "could not identify the Lambda execution role"),
    )
    .ok()?;
    let function = unparen(&setting(body, "function_name").ok()??.value).as_str()?;
    if function.is_empty() {
        return None;
    }
    Some(MatchedSetting {
        attribute: role,
        fingerprint_value: serde_json::json!([function, identity, grants])
            .to_string()
            .into(),
        message: None,
        baseline_eligible: true,
    })
}
