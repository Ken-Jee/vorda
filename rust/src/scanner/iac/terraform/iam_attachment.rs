use super::{
    direct_resource_attribute, setting, unexpanded_default_resource, unparen, MatchedSetting,
    Resources, Unchecked,
};
use hcl_edit::{
    expr::Expression,
    structure::{Attribute, Body},
};
use regex::Regex;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::LazyLock,
};

// The provider reserves 26 of the role name's 64 characters for the generated suffix.
const ROLE_PREFIX_MAX_LEN: usize = 38;

static POLICY_ARN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\Aarn:(?P<partition>aws|aws-cn|aws-us-gov):iam::(?P<owner>aws|[0-9]{12}):policy/(?P<policy>(?:[A-Za-z0-9_+=,.@-]+/)*[A-Za-z0-9_+=,.@-]{1,128})\z",
    )
    .unwrap()
});

#[derive(Clone, Copy)]
pub(super) struct Principal {
    resource: &'static str,
    max_name_len: usize,
}

pub(super) const ROLE: Principal = Principal {
    resource: "aws_iam_role",
    max_name_len: 64,
};
pub(super) const USER: Principal = Principal {
    resource: "aws_iam_user",
    max_name_len: 64,
};
pub(super) const GROUP: Principal = Principal {
    resource: "aws_iam_group",
    max_name_len: 128,
};

#[derive(Clone, Copy)]
enum Form {
    Dedicated(&'static str, Principal),
    Exclusive(&'static str, Principal),
    Aggregate,
    Role,
    PermissionSet,
    ExclusivePermissionSet,
}

impl Form {
    fn for_resource(resource_type: &str) -> Option<Self> {
        Some(match resource_type {
            "aws_iam_role_policy_attachment" => Self::Dedicated("role", ROLE),
            "aws_iam_user_policy_attachment" => Self::Dedicated("user", USER),
            "aws_iam_group_policy_attachment" => Self::Dedicated("group", GROUP),
            "aws_iam_role_policy_attachments_exclusive" => Self::Exclusive("role_name", ROLE),
            "aws_iam_user_policy_attachments_exclusive" => Self::Exclusive("user_name", USER),
            "aws_iam_group_policy_attachments_exclusive" => Self::Exclusive("group_name", GROUP),
            "aws_iam_policy_attachment" => Self::Aggregate,
            "aws_iam_role" => Self::Role,
            "aws_ssoadmin_managed_policy_attachment" => Self::PermissionSet,
            "aws_ssoadmin_managed_policy_attachments_exclusive" => Self::ExclusivePermissionSet,
            _ => return None,
        })
    }

    fn policy(self) -> (&'static str, bool) {
        match self {
            Self::Dedicated(..) | Self::Aggregate => ("policy_arn", false),
            Self::Exclusive(..) => ("policy_arns", true),
            Self::Role | Self::ExclusivePermissionSet => ("managed_policy_arns", true),
            Self::PermissionSet => ("managed_policy_arn", false),
        }
    }
}

static INSTANCE_ARN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\Aarn:(?P<partition>aws|aws-cn|aws-us-gov):sso:::instance/(?P<instance>(?:sso)?ins-[A-Za-z0-9.-]{16})\z",
    )
    .unwrap()
});

static PERMISSION_SET_ARN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\Aarn:(?P<partition>aws|aws-cn|aws-us-gov):sso:::permissionSet/(?P<instance>(?:sso)?ins-[A-Za-z0-9.-]{16})/ps-[A-Za-z0-9./-]{16}\z",
    )
    .unwrap()
});

pub(super) fn supports(resource_type: &str) -> bool {
    Form::for_resource(resource_type).is_some()
}

pub(super) fn check<'a>(
    body: &'a Body,
    (resource_type, address): (&str, &str),
    resources: &Resources<'_>,
) -> Result<Option<MatchedSetting<'a>>, Unchecked> {
    let form =
        Form::for_resource(resource_type).ok_or(("resource", "unsupported IAM attachment type"))?;
    let (key, multiple) = form.policy();
    if body.blocks().next().is_some() {
        return Err((
            "resource",
            "nested IAM attachment settings are not yet checked",
        ));
    }

    let attribute = required(body, key)?;
    let value = unparen(&attribute.value);
    let (list, single) = if multiple {
        (Some(literal_tuple(value, key)?), None)
    } else {
        (None, Some(value))
    };
    let (recipient, sso_partition) = match form {
        Form::Dedicated(target, principal) | Form::Exclusive(target, principal) => (
            recipient_name(&required(body, target)?.value, target, principal, resources)?,
            None,
        ),
        Form::Aggregate => (aggregate_recipients(body, resources)?, None),
        Form::Role => (
            declared_principal(
                body,
                ROLE,
                address,
                ("name", "expected a supported IAM role name or name prefix"),
            )?,
            None,
        ),
        Form::PermissionSet | Form::ExclusivePermissionSet => {
            let (recipient, partition) = permission_set_recipient(body, resources)?;
            (recipient, Some(partition))
        }
    };
    let mut administrative = BTreeSet::new();
    for value in list
        .into_iter()
        .flat_map(|items| items.iter())
        .chain(single)
    {
        let arn = unparen(value)
            .as_str()
            .ok_or((key, "expected a literal policy ARN"))?;
        let parts = POLICY_ARN
            .captures(arn)
            .ok_or((key, "unsupported IAM policy ARN"))?;
        let partition = parts.name("partition").unwrap().as_str();
        let aws_owned = &parts["owner"] == "aws";
        if sso_partition.is_some_and(|sso| sso != partition || !aws_owned) {
            return Err((
                key,
                "expected an AWS-managed policy ARN in the permission set partition",
            ));
        }
        if aws_owned {
            // AWS IAM resolves managed policy names case-insensitively.
            if let Some(policy) = ["AdministratorAccess", "IAMFullAccess"]
                .into_iter()
                .find(|name| parts["policy"].eq_ignore_ascii_case(name))
            {
                administrative.insert((partition, policy));
            }
        }
    }
    let Some((partition, policy)) = administrative.first() else {
        return Ok(None);
    };
    let fingerprint = if multiple {
        serde_json::json!([administrative, recipient])
    } else {
        serde_json::json!([partition, policy, recipient])
    };
    Ok(Some(MatchedSetting {
        attribute,
        fingerprint_value: fingerprint.to_string().into(),
        message: None,
        baseline_eligible: true,
    }))
}

fn matching_policy_arn(value: &Expression, policy_name: Option<&str>) -> Option<bool> {
    let parts = POLICY_ARN.captures(unparen(value).as_str()?)?;
    Some(
        &parts["owner"] != "aws"
            && policy_name.is_some_and(|name| parts["policy"].eq_ignore_ascii_case(name)),
    )
}

pub(super) fn managed_policy_identity(
    body: &Body,
    address: &str,
    resources: &Resources<'_>,
) -> Result<(Value, usize), Unchecked> {
    let name = declared_name(body, "name", 128)
        .ok_or(("name", "expected a literal managed IAM policy name"))?;
    let prefix = declared_name(body, "name_prefix", 102).ok_or((
        "name_prefix",
        "expected a literal managed IAM policy name prefix",
    ))?;
    if name.is_some() && prefix.is_some() {
        return Err((
            "name",
            "managed IAM policy name and prefix are mutually exclusive",
        ));
    }
    let path = iam_path(body)?;
    let mut recipients = BTreeSet::new();
    let policy_name = name.map(|name| format!("{}{name}", path.trim_start_matches('/')));
    let attachments = resources
        .iter()
        .filter_map(|(&(kind, target_address), block)| {
            let form = Form::for_resource(kind)?;
            (!matches!(form, Form::PermissionSet | Form::ExclusivePermissionSet))
                .then_some(((kind, target_address), (form, block)))
        })
        .collect::<BTreeMap<_, _>>();
    for ((kind, target_address), (form, block)) in attachments {
        let (key, multiple) = form.policy();
        let uncertain = (
            key,
            "could not identify local managed IAM policy attachment recipients",
        );
        let target_body = &block.ok_or(uncertain)?.body;
        let Some(value) = configured_value(target_body, key)? else {
            continue;
        };
        let mut attaches = false;
        let (list, single) = if multiple {
            (Some(literal_tuple(value, key)?), None)
        } else {
            (None, Some(value))
        };
        for value in list
            .into_iter()
            .flat_map(|items| items.iter())
            .chain(single)
        {
            if let Some(("aws_iam_policy", target, "arn" | "id")) = direct_resource_attribute(value)
            {
                attaches |= target == address;
            } else if matching_policy_arn(value, policy_name.as_deref()).ok_or(uncertain)? {
                return Err(uncertain);
            }
        }
        if !attaches {
            continue;
        }
        let target_body = unexpanded_default_resource(resources, kind, target_address).ok_or((
            key,
            "managed IAM policy attachment recipient is not yet checked",
        ))?;
        let recipient = match form {
            Form::Dedicated(target, principal) | Form::Exclusive(target, principal) => {
                recipient_name(
                    &required(target_body, target)?.value,
                    target,
                    principal,
                    resources,
                )?
            }
            Form::Aggregate => aggregate_recipients(target_body, resources)?,
            Form::Role => declared_principal(
                target_body,
                ROLE,
                target_address,
                ("name", "expected a supported IAM role name or name prefix"),
            )?,
            Form::PermissionSet | Form::ExclusivePermissionSet => unreachable!(),
        };
        recipients.insert(serde_json::json!([kind, target_address, recipient]).to_string());
    }
    add_identity_center_recipients(&mut recipients, (address, name, prefix, path), resources)?;
    Ok((
        serde_json::json!([name, prefix, path, recipients]),
        recipients.len(),
    ))
}

const CUSTOMER_REFERENCE: &str = "customer_managed_policy_reference";
const BOUNDARY: &str = "permissions_boundary";
const UNKNOWN_CUSTOMER_REFERENCE: Unchecked = (
    CUSTOMER_REFERENCE,
    "could not resolve a local Identity Center customer-managed policy reference",
);

fn customer_policy_shape(kind: &str) -> Option<(Option<&'static str>, usize, usize)> {
    let shape = match kind {
        "aws_ssoadmin_customer_managed_policy_attachment" => (None, 1, 1),
        "aws_ssoadmin_customer_managed_policy_attachments_exclusive" => (None, 0, usize::MAX),
        "aws_ssoadmin_permissions_boundary_attachment" => (Some(BOUNDARY), 0, 1),
        _ => return None,
    };
    Some(shape)
}

// Resolve uses independently of recipient identities. An unknown role name
// must not hide an attachment, or make an unrelated boundary into a grant.
pub(super) fn boundary_only(body: &Body, address: &str, resources: &Resources<'_>) -> bool {
    let name = declared_name(body, "name", 128).flatten();
    let prefix = declared_name(body, "name_prefix", 102).flatten();
    let path = iam_path(body);
    let policy_name = name
        .zip(path.ok())
        .map(|(name, path)| format!("{}{name}", path.trim_start_matches('/')));
    let points_here = |value: &Expression| {
        matches!(direct_resource_attribute(value),
        Some(("aws_iam_policy", target, "arn" | "id")) if target == address)
    };
    let mut boundary = false;
    for (&(kind, _), block) in resources {
        let Some(block) = block else { continue };
        let body = &block.body;
        if matches!(kind, "aws_iam_user" | "aws_iam_role") {
            boundary |= configured_value(body, BOUNDARY)
                .ok()
                .flatten()
                .is_some_and(points_here);
        }
        if let (Some(shape), Ok(path)) = (customer_policy_shape(kind), path) {
            if matches_customer_policy(body, shape, (address, name, prefix, path), resources)
                == Ok(true)
            {
                if shape.0.is_none() {
                    return false;
                }
                boundary = true;
            }
        } else if let Some(form) = Form::for_resource(kind) {
            let (key, multiple) = form.policy();
            let Ok(Some(value)) = configured_value(body, key) else {
                continue;
            };
            let attaches = |value: &Expression| {
                points_here(value)
                    || matching_policy_arn(value, policy_name.as_deref()) == Some(true)
            };
            if attaches(value)
                || (multiple
                    && literal_tuple(value, key).is_ok_and(|items| items.iter().any(attaches)))
            {
                return false;
            }
        }
    }
    boundary
}

fn add_identity_center_recipients(
    recipients: &mut BTreeSet<String>,
    (address, name, prefix, path): (&str, Option<&str>, Option<&str>, &str),
    resources: &Resources<'_>,
) -> Result<(), Unchecked> {
    let attachments = resources
        .iter()
        .filter_map(|(&(kind, target), block)| {
            Some(((kind, target), (block, customer_policy_shape(kind)?)))
        })
        .collect::<BTreeMap<_, _>>();
    for ((kind, target), (block, (wrapper, min, max))) in attachments {
        let body = &block.ok_or(UNKNOWN_CUSTOMER_REFERENCE)?.body;
        let attaches = matches_customer_policy(
            body,
            (wrapper, min, max),
            (address, name, prefix, path),
            resources,
        )?;
        if attaches {
            let body = unexpanded_default_resource(resources, kind, target)
                .ok_or(UNKNOWN_CUSTOMER_REFERENCE)?;
            let (recipient, _) = permission_set_recipient(body, resources)?;
            recipients.insert(serde_json::json!([kind, target, recipient]).to_string());
        }
    }
    Ok(())
}

fn matches_customer_policy(
    body: &Body,
    (wrapper, min, max): (Option<&'static str>, usize, usize),
    (address, name, prefix, path): (&str, Option<&str>, Option<&str>, &str),
    resources: &Resources<'_>,
) -> Result<bool, Unchecked> {
    let selectors = match wrapper {
        Some(wrapper) => selector_blocks(body, wrapper, 1, 1)?[0],
        None => body,
    };
    let references = selector_blocks(selectors, CUSTOMER_REFERENCE, min, max)?;
    let mut attaches = false;
    for reference in references {
        let expression = unparen(&required(reference, "name")?.value);
        let selector_name = match direct_resource_attribute(expression) {
            Some(("aws_iam_policy", target, "name")) if target == address => None,
            Some(("aws_iam_policy", target, "name")) => Some(
                unexpanded_default_resource(resources, "aws_iam_policy", target)
                    .and_then(|body| declared_name(body, "name", 128).flatten())
                    .ok_or(UNKNOWN_CUSTOMER_REFERENCE)?,
            ),
            _ => Some(
                expression
                    .as_str()
                    .filter(|name| valid_name(name, 128))
                    .ok_or(UNKNOWN_CUSTOMER_REFERENCE)?,
            ),
        };
        if let (Some(selector), Some(name)) = (selector_name, name) {
            if !selector.eq_ignore_ascii_case(name) {
                continue;
            }
        }
        let selector_path =
            match configured_value(reference, "path")?.and_then(direct_resource_attribute) {
                Some(("aws_iam_policy", target, "path")) => iam_path(
                    unexpanded_default_resource(resources, "aws_iam_policy", target)
                        .ok_or(UNKNOWN_CUSTOMER_REFERENCE)?,
                )?,
                _ => iam_path(reference)?,
            };
        if selector_path != path {
            continue;
        }
        if let Some(selector) = selector_name.filter(|_| name.is_none()) {
            if prefix.is_some_and(|prefix| {
                selector
                    .get(..prefix.len())
                    .is_none_or(|head| !head.eq_ignore_ascii_case(prefix))
            }) {
                continue;
            }
            return Err(UNKNOWN_CUSTOMER_REFERENCE);
        }
        attaches = true;
    }
    Ok(attaches)
}

fn selector_blocks<'a>(
    body: &'a Body,
    key: &'static str,
    min: usize,
    max: usize,
) -> Result<Vec<&'a Body>, Unchecked> {
    if setting(body, key)?.is_some() {
        return Err(UNKNOWN_CUSTOMER_REFERENCE);
    }
    let mut blocks = Vec::new();
    for block in body.blocks() {
        if block.ident.as_str() == "dynamic" {
            if block
                .labels
                .first()
                .is_none_or(|label| label.as_str() == key)
            {
                return Err(UNKNOWN_CUSTOMER_REFERENCE);
            }
        } else if block.ident.as_str() == key {
            if !block.labels.is_empty() {
                return Err(UNKNOWN_CUSTOMER_REFERENCE);
            }
            blocks.push(&block.body);
        }
    }
    if !(min..=max).contains(&blocks.len()) {
        return Err(UNKNOWN_CUSTOMER_REFERENCE);
    }
    Ok(blocks)
}

fn required<'a>(body: &'a Body, key: &'static str) -> Result<&'a Attribute, Unchecked> {
    setting(body, key)?.ok_or((key, "expected an IAM attachment setting"))
}

fn literal_tuple<'a>(
    value: &'a Expression,
    key: &'static str,
) -> Result<&'a hcl_edit::expr::Array, Unchecked> {
    unparen(value)
        .as_array()
        .ok_or((key, "expected a literal list for the IAM attachment"))
}

pub(super) fn aggregate_recipients(
    body: &Body,
    resources: &Resources<'_>,
) -> Result<Value, Unchecked> {
    if !unparen(&required(body, "name")?.value)
        .as_str()
        .is_some_and(|name| !name.is_empty())
    {
        return Err(("name", "expected a nonempty literal attachment name"));
    }
    let mut recipients = BTreeMap::new();
    for (key, principal) in [("roles", ROLE), ("users", USER), ("groups", GROUP)] {
        let Some(targets) = setting(body, key)? else {
            continue;
        };
        if unparen(&targets.value).is_null() {
            continue;
        }
        let names = literal_tuple(&targets.value, key)?
            .iter()
            .map(|value| {
                recipient_name(value, key, principal, resources).map(|name| name.to_string())
            })
            .collect::<Result<BTreeSet<_>, _>>()?;
        if !names.is_empty() {
            recipients.insert(key, names);
        }
    }
    if recipients.is_empty() {
        return Err(("resource", "expected at least one IAM attachment recipient"));
    }
    Ok(serde_json::json!(recipients))
}

pub(super) fn recipient_name(
    value: &Expression,
    key: &'static str,
    principal: Principal,
    resources: &Resources<'_>,
) -> Result<Value, Unchecked> {
    let expression = unparen(value);
    if let Some(name) = expression
        .as_str()
        .filter(|name| valid_name(name, principal.max_name_len))
    {
        return Ok(serde_json::json!(["literal", name]));
    }
    let unknown_target = (
        key,
        "expected an IAM name or a supported resource name reference",
    );
    let (kind, address, attribute) = direct_resource_attribute(expression).ok_or(unknown_target)?;
    // The AWS provider sets the Terraform ID of a role to its name.
    if attribute != "name" && !(kind == ROLE.resource && attribute == "id") {
        return Err(unknown_target);
    }
    let declaration = unexpanded_default_resource(resources, kind, address)
        .filter(|_| kind == principal.resource)
        .ok_or(unknown_target)?;
    declared_principal(declaration, principal, address, unknown_target)
}

pub(super) fn declared_principal(
    body: &Body,
    principal: Principal,
    address: &str,
    bad_name: Unchecked,
) -> Result<Value, Unchecked> {
    let name = declared_name(body, "name", principal.max_name_len).ok_or(bad_name)?;
    let is_role = principal.resource == ROLE.resource;
    let prefix = match principal.resource {
        "aws_iam_role" => declared_name(body, "name_prefix", ROLE_PREFIX_MAX_LEN),
        _ if name.is_some() && matches!(setting(body, "name_prefix"), Ok(None)) => Some(None),
        _ => None,
    }
    .ok_or(bad_name)?;
    if name.is_some() && prefix.is_some() {
        return Err(bad_name);
    }
    let path = iam_path(body)?;
    let identity = serde_json::json!(["reference", principal.resource, address, name, prefix]);
    // Only IAM roles are replaced when the path changes.
    Ok(if is_role {
        serde_json::json!([identity, path])
    } else {
        identity
    })
}

fn iam_path(body: &Body) -> Result<&str, Unchecked> {
    Ok(match configured_value(body, "path")? {
        None => "/",
        Some(value) => value
            .as_str()
            .filter(|path| {
                *path == "/"
                    || ((3..=512).contains(&path.len())
                        && path.starts_with('/')
                        && path.ends_with('/')
                        && path.bytes().all(|byte| (b'!'..=b'~').contains(&byte)))
            })
            .ok_or(("path", "expected a supported literal IAM path"))?,
    })
}

pub(super) fn configured_value<'a>(
    body: &'a Body,
    key: &'static str,
) -> Result<Option<&'a Expression>, Unchecked> {
    Ok(setting(body, key)?
        .map(|attribute| unparen(&attribute.value))
        .filter(|value| !value.is_null()))
}

fn require_default_region(body: &Body) -> Result<(), Unchecked> {
    if configured_value(body, "region")?.is_some() {
        return Err((
            "region",
            "explicit Identity Center regions are not yet checked",
        ));
    }
    Ok(())
}

fn permission_set_recipient<'a>(
    body: &'a Body,
    resources: &Resources<'a>,
) -> Result<(Value, &'a str), Unchecked> {
    let set = unparen(&required(body, "permission_set_arn")?.value);
    let instance = unparen(&required(body, "instance_arn")?.value);
    let bad_set = (
        "permission_set_arn",
        "expected a supported permission set ARN or resource reference",
    );
    let bad_instance = (
        "instance_arn",
        "expected a matching Identity Center instance",
    );
    require_default_region(body)?;
    if let Some(arn) = set.as_str() {
        let parts = PERMISSION_SET_ARN.captures(arn).ok_or(bad_set)?;
        let partition = parts.name("partition").unwrap().as_str();
        let target = instance.as_str().ok_or(bad_instance)?;
        let parent = INSTANCE_ARN.captures(target).ok_or(bad_instance)?;
        if parent["partition"] != parts["partition"] || parent["instance"] != parts["instance"] {
            return Err(bad_instance);
        }
        return Ok((serde_json::json!(["literal", target, arn]), partition));
    }
    let ("aws_ssoadmin_permission_set", address, "arn") =
        direct_resource_attribute(set).ok_or(bad_set)?
    else {
        return Err(bad_set);
    };
    let declaration =
        unexpanded_default_resource(resources, "aws_ssoadmin_permission_set", address)
            .filter(|body| body.blocks().next().is_none())
            .ok_or(bad_set)?;
    require_default_region(declaration)?;
    let name = declared_name(declaration, "name", 32)
        .flatten()
        .ok_or(bad_set)?;
    let target = unparen(&required(declaration, "instance_arn")?.value)
        .as_str()
        .ok_or(bad_instance)?;
    let parent = INSTANCE_ARN.captures(target).ok_or(bad_instance)?;
    if instance.as_str() != Some(target)
        && direct_resource_attribute(instance)
            != Some(("aws_ssoadmin_permission_set", address, "instance_arn"))
    {
        return Err(bad_instance);
    }
    Ok((
        serde_json::json!(["reference", target, address, name]),
        parent.name("partition").unwrap().as_str(),
    ))
}

pub(super) fn valid_name(name: &str, max_len: usize) -> bool {
    (1..=max_len).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_+=,.@-".contains(&byte))
}

fn declared_name<'a>(body: &'a Body, key: &'static str, max_len: usize) -> Option<Option<&'a str>> {
    let expression = configured_value(body, key).ok()?;
    match expression {
        None => Some(None),
        Some(value) => value
            .as_str()
            .filter(|name| valid_name(name, max_len))
            .map(Some),
    }
}
