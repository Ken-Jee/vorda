//! Identify unrestricted reads in the policy document itself. The recipient
//! can be unknown even when the policy text is fully resolved.
use super::{iam_identity::matches_action, Anchor, Check, Rule};
use std::collections::BTreeSet;

pub(super) const READ: Rule = Rule {
    id: "tf-aws-iam-sensitive-read-any-resource",
    message: "includes a policy that allows sensitive data reads without limiting the resources. Anyone given this policy could copy private files, settings or secrets outside their job. Limit the read permissions to the specific resources the job needs.",
    resources: &[],
    anchor: Anchor::Attribute,
    check: Check::IamIdentity,
};

// Fingerprint the permissions granted, independent of spelling and order.
const READS: &[(&str, &[&str])] = &[
    ("s3", &["getobject", "getobjectversion"]),
    (
        "ssm",
        &[
            "getparameter",
            "getparameters",
            "getparametersbypath",
            "getparameterhistory",
        ],
    ),
    ("secretsmanager", &["getsecretvalue"]),
];

pub(super) type Reads = BTreeSet<(&'static str, &'static str)>;

pub(super) fn record(reads: &mut Reads, actions: &[&str]) {
    for action in actions {
        // The all-actions wildcard is already covered by the admin rule.
        let Some((service, pattern)) = action.split_once(':') else {
            continue;
        };
        let Some(&(namespace, names)) = READS.iter().find(|(s, _)| service.eq_ignore_ascii_case(s))
        else {
            continue;
        };
        for &name in names {
            if matches_action(pattern, name.as_bytes()) {
                reads.insert((namespace, name));
            }
        }
    }
}
