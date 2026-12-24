//! Join explicit managed PassRole grants to a separate service policy by
//! Terraform address. A name that happens to match is insufficient.
use super::{
    direct_resource_attribute,
    iam_attachment::{aggregate_recipients, configured_value, managed_policy_identity},
    iam_document::Provenance,
    iam_identity::{complete_grants, matches_action},
    iam_writes, unexpanded_default_resource, HashMap, Resources,
};
use hcl_edit::structure::Body;
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub(super) const RULES: [(&str, &str); 4] = [
    ("tf-aws-iam-passrole-cloudformation", "has policies that allow iam:PassRole and cloudformation:CreateStack on all resources. Limit which roles can be passed to CloudFormation."),
    ("tf-aws-iam-passrole-ec2", "has policies that allow iam:PassRole and ec2:RunInstances on all resources. Limit which roles can be passed to EC2."),
    ("tf-aws-iam-passrole-glue", "has policies that allow iam:PassRole and glue:CreateDevEndpoint on all resources. Limit which roles can be passed to Glue."),
    ("tf-aws-iam-passrole-lambda", "has policies that allow iam:PassRole, lambda:CreateFunction and lambda:InvokeFunction on all resources. Limit which roles can be passed to Lambda."),
];

// A wildcard that also covers a write reported by its own rule keeps that
// finding alone, so `glue:*` and `lambda:*` are not reported twice.
fn covers(action: &str, required: &str) -> bool {
    action
        .split_once(':')
        .zip(required.split_once(':'))
        .is_some_and(|((service, pattern), (namespace, operation))| {
            service.eq_ignore_ascii_case(namespace)
                && matches_action(pattern, operation.as_bytes())
                && iam_writes::matching(action).next().is_none()
        })
}

pub(super) fn services(statements: &[Value]) -> impl Iterator<Item = usize> + '_ {
    let actions = complete_grants(statements).unwrap_or_default();
    [
        &["cloudformation:CreateStack"][..],
        &["ec2:RunInstances"],
        &["glue:CreateDevEndpoint"],
        &["lambda:CreateFunction", "lambda:InvokeFunction"],
    ]
    .into_iter()
    .enumerate()
    .filter_map(move |(index, required)| {
        required
            .iter()
            .all(|op| actions.iter().any(|action| covers(action, op)))
            .then_some(index)
    })
}

type Address<'a> = (&'a str, &'a str);

fn recipient<'a>(body: &'a Body, resources: &Resources<'a>) -> Option<Address<'a>> {
    aggregate_recipients(body, resources).ok()?;
    let mut recipient = None;
    for key in ["groups", "roles", "users"] {
        let Some(value) = configured_value(body, key).ok()? else {
            continue;
        };
        for item in value.as_array()?.iter() {
            let (kind, owner, "name") = direct_resource_attribute(item)? else {
                return None;
            };
            if recipient.is_some() || key == "users" {
                return None;
            }
            let principal = unexpanded_default_resource(resources, kind, owner)?;
            if configured_value(principal, "permissions_boundary")
                .ok()?
                .is_some()
            {
                return None;
            }
            recipient = Some((kind, owner));
        }
    }
    recipient
}

pub(super) fn index<'a>(
    resources: &Resources<'a>,
    provenance: &Provenance<'_>,
) -> HashMap<Address<'a>, BTreeSet<String>> {
    let mut grants = HashMap::new();
    let mut checked = BTreeSet::new();
    for &(kind, attachment) in resources.keys() {
        if kind != "aws_iam_policy_attachment" {
            continue;
        }
        let Some(body) = unexpanded_default_resource(resources, kind, attachment) else {
            continue;
        };
        let Some(("aws_iam_policy", policy, "arn")) = configured_value(body, "policy_arn")
            .ok()
            .flatten()
            .and_then(direct_resource_attribute)
        else {
            continue;
        };
        let Some(owner) = recipient(body, resources) else {
            continue;
        };
        // The managed policy resolver counts all attachments. If it finds
        // more than one, no attachment can qualify, regardless of order.
        if !checked.insert(policy) {
            continue;
        }
        let Some(managed) = unexpanded_default_resource(resources, "aws_iam_policy", policy) else {
            continue;
        };
        if body.blocks().next().is_some() || managed.blocks().next().is_some() {
            continue;
        }
        let Ok(Some(document)) = configured_value(managed, "policy") else {
            continue;
        };
        let Ok(statements) = provenance.statements(document) else {
            continue;
        };
        if !complete_grants(&statements).is_some_and(|actions| {
            actions
                .iter()
                .any(|action| action.eq_ignore_ascii_case("iam:PassRole"))
        }) {
            continue;
        }
        let Ok((identity, 1)) = managed_policy_identity(managed, policy, resources) else {
            continue;
        };
        grants
            .entry(owner)
            .or_insert_with(BTreeSet::new)
            .insert(json!([policy, attachment, identity]).to_string());
    }
    grants
}
