//! Unrestricted writes granted to a local IAM user, group or role by a separate
//! inline policy. Identify the recipient even when its policy is in a sibling file.
use super::{
    direct_resource_attribute,
    iam_attachment::{recipient_name, GROUP, ROLE, USER},
    iam_document::Provenance,
    iam_identity::{matches_action, unrestricted_actions},
    iam_passrole, setting, unexpanded_default_resource, BTreeMap, HashMap, Resources,
};
use hcl_edit::structure::Attribute;
use serde_json::Value;
use std::collections::BTreeSet;

pub(super) const RULES: [(&str, &str); 4] = [
    ("tf-aws-iam-unrestricted-permission-changes", "has an inline policy that allows permission changes without a resource limit. Someone could give other identities wider access. Limit the policy to the users, groups, roles or policies it needs to manage."),
    ("tf-aws-iam-unrestricted-credential-changes", "has an inline policy that allows changes to sign-in credentials for any user. Someone could sign in as another user. Limit the policy to the users whose credentials it needs to manage."),
    ("tf-aws-lambda-unrestricted-code-update", "has an inline policy that allows code changes to any Lambda function. Someone could replace code that runs with wider access. Limit updates to the functions this identity maintains."),
    ("tf-aws-glue-unrestricted-endpoint-update", "has an inline policy that allows changes to any Glue development endpoint. Someone could change who can connect to private data. Limit updates to the endpoints this identity maintains."),
];

// IAM actions, grouped by the permission the holder could exercise. Record
// the actual operations so a new grant cannot reuse an earlier approval.
const WRITES: [(&str, &[&str]); 4] = [
    (
        "iam",
        &[
            "addusertogroup",
            "attachgrouppolicy",
            "attachrolepolicy",
            "attachuserpolicy",
            "createpolicyversion",
            "putgrouppolicy",
            "putrolepolicy",
            "putuserpolicy",
            "setdefaultpolicyversion",
            "updateassumerolepolicy",
        ],
    ),
    (
        "iam",
        &[
            "createaccesskey",
            "createloginprofile",
            "updateloginprofile",
        ],
    ),
    ("lambda", &["updatefunctioncode"]),
    ("glue", &["updatedevendpoint"]),
];

pub(super) struct Grants<'a> {
    pub(super) name: &'a Attribute,
    pub(super) identity: Value,
    pub(super) passrole: BTreeSet<String>,
    pub(super) services: BTreeMap<usize, BTreeSet<&'a str>>,
    pub(super) by_rule: BTreeMap<usize, BTreeSet<(&'a str, &'static str)>>,
}

pub(super) fn matching(action: &str) -> impl Iterator<Item = (usize, &'static str)> + '_ {
    let (service, pattern) = action.split_once(':').unwrap_or_default();
    WRITES
        .iter()
        .enumerate()
        .filter(move |(_, (namespace, _))| service.eq_ignore_ascii_case(namespace))
        .flat_map(move |(id, (_, operations))| {
            operations
                .iter()
                .copied()
                .filter(move |op| matches_action(pattern, op.as_bytes()))
                .map(move |op| (id, op))
        })
}

pub(super) fn index<'a>(
    resources: &Resources<'a>,
    provenance: &Provenance<'_>,
) -> HashMap<(&'a str, &'a str), Grants<'a>> {
    let mut index = HashMap::new();
    let mut managed = iam_passrole::index(resources, provenance);
    for &address in resources.keys() {
        let (key, principal) = match address.0 {
            "aws_iam_role_policy" => ("role", ROLE),
            "aws_iam_user_policy" => ("user", USER),
            "aws_iam_group_policy" => ("group", GROUP),
            _ => continue,
        };
        let Some(body) = unexpanded_default_resource(resources, address.0, address.1) else {
            continue;
        };
        if body.blocks().next().is_some() {
            continue;
        }
        let (Ok(Some(target)), Ok(Some(document))) = (setting(body, key), setting(body, "policy"))
        else {
            continue;
        };
        let Some((kind, owner, attribute)) = direct_resource_attribute(&target.value) else {
            continue;
        };
        let Ok(identity) = recipient_name(&target.value, key, principal, resources) else {
            continue;
        };
        let Some(recipient) = unexpanded_default_resource(resources, kind, owner) else {
            continue;
        };
        let Ok(Some(name)) = setting(recipient, "name") else {
            continue;
        };
        let Ok(statements) = provenance.statements(&document.value) else {
            continue;
        };
        let Some(actions) = unrestricted_actions(&statements) else {
            continue;
        };
        let grants = index.entry((kind, owner)).or_insert_with(|| Grants {
            name,
            identity,
            by_rule: BTreeMap::new(),
            passrole: managed.remove(&(kind, owner)).unwrap_or_default(),
            services: BTreeMap::new(),
        });
        if attribute == "name" && !grants.passrole.is_empty() {
            for service in iam_passrole::services(&statements) {
                grants
                    .services
                    .entry(service)
                    .or_default()
                    .insert(address.1);
            }
        }
        for (id, operation) in actions.into_iter().flat_map(matching) {
            grants
                .by_rule
                .entry(id)
                .or_default()
                .insert((address.1, operation));
        }
    }
    index
}
