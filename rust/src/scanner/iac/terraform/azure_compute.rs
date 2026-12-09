//! Azure compute access: Linux virtual machines that accept SSH password logins, AKS
//! clusters with Kubernetes RBAC turned off, and container registries with the shared admin
//! account or anonymous pull turned on.
//!
//! A setting left out counts as its provider default, which is the safe value for each of
//! these (azurerm 3.0 and later).

use super::{
    azure_provider, label,
    s3::{Assessment, Match},
    setting, unexpanded, unparen, Resources, Unchecked,
};
use hcl_edit::{
    structure::{Attribute, Block, Body},
    Span,
};

const PASSWORD: (&str, &str) = (
    "tf-azure-vm-password-login",
    "allows SSH password logins to a Linux virtual machine (disable_password_authentication is false)",
);
const RBAC: (&str, &str) = (
    "tf-azure-aks-rbac-disabled",
    "turns off Kubernetes RBAC on an AKS cluster, so any authenticated user has full access",
);
const ACR_ADMIN: (&str, &str) = (
    "tf-azure-acr-admin-user",
    "turns on the shared admin account of an Azure container registry (admin_enabled is true)",
);

const ACR_ANONYMOUS: (&str, &str) = (
    "tf-azure-acr-anonymous-pull",
    "lets anyone pull images from an Azure container registry without signing in (anonymous_pull_enabled is true)",
);

pub(super) const RULES: [(&str, &str); 4] = [PASSWORD, RBAC, ACR_ADMIN, ACR_ANONYMOUS];

const LINUX_VM: &[&str] = &[
    "azurerm_linux_virtual_machine",
    "azurerm_linux_virtual_machine_scale_set",
];
const LEGACY_VM: &[&str] = &[
    "azurerm_virtual_machine",
    "azurerm_virtual_machine_scale_set",
];
const AKS: &str = "azurerm_kubernetes_cluster";
const ACR: &str = "azurerm_container_registry";

pub(super) fn supports(resource: &str) -> bool {
    LINUX_VM.contains(&resource)
        || LEGACY_VM.contains(&resource)
        || resource == AKS
        || resource == ACR
}

/// Checks one supported Azure resource.
pub(super) fn check<'a>(
    block: &'a Block,
    address: (&str, &str),
    azurerm: bool,
    resources: &Resources<'_>,
) -> Result<Assessment<'a>, Unchecked> {
    if !supports(address.0) {
        return Err(("resource", "resource type is not yet checked"));
    }
    unexpanded(block, address, resources)?;
    if !azurerm || !azure_provider::default_or_aliased(&block.body)? {
        return Err(("provider", "only the HashiCorp azurerm provider is checked"));
    }
    let body = &block.body;
    let mut assessment = Assessment::default();
    let outcome = if LINUX_VM.contains(&address.0) {
        flagged(body, "disable_password_authentication", false, PASSWORD)
    } else if LEGACY_VM.contains(&address.0) {
        // Only a Linux configuration has the setting, and it is required there.
        nested(body, "os_profile_linux_config").and_then(|config| {
            let Some(config) = config else {
                return Ok(None);
            };
            assessment.consumed = Some(config);
            const KEY: &str = "disable_password_authentication";
            if setting(&config.body, KEY)?.is_none() {
                return Err((KEY, "expected the setting os_profile_linux_config requires"));
            }
            flagged(&config.body, KEY, false, PASSWORD)
        })
    } else if address.0 == AKS {
        aks_rbac(body, &mut assessment)
    } else {
        record(
            &mut assessment,
            flagged(body, "anonymous_pull_enabled", true, ACR_ANONYMOUS),
        );
        flagged(body, "admin_enabled", true, ACR_ADMIN)
    };
    record(&mut assessment, outcome);
    Ok(assessment)
}

fn record(assessment: &mut Assessment<'_>, outcome: Result<Option<Match>, Unchecked>) {
    match outcome {
        Ok(Some(finding)) => assessment.matches.push(finding),
        Ok(None) => {}
        Err(reason) => {
            assessment.unchecked.insert(reason);
        }
    }
}

/// `role_based_access_control_enabled` (azurerm 3.0 and later), or the older
/// `role_based_access_control { enabled = ... }` block, where `enabled` is required.
fn aks_rbac<'a>(
    body: &'a Body,
    assessment: &mut Assessment<'a>,
) -> Result<Option<Match>, Unchecked> {
    const BLOCK: &str = "role_based_access_control";
    if let Some(finding) = flagged(body, "role_based_access_control_enabled", false, RBAC)? {
        return Ok(Some(finding));
    }
    let Some(rbac) = nested(body, BLOCK)? else {
        return Ok(None);
    };
    assessment.consumed = Some(rbac);
    if setting(&rbac.body, "enabled")?.is_none() {
        return Err((BLOCK, "expected the enabled setting the block requires"));
    }
    flagged(&rbac.body, "enabled", false, RBAC)
}

/// The single literal nested block named `key`, `None` when there is none, or the reason it
/// cannot be read.
fn nested<'a>(body: &'a Body, key: &'static str) -> Result<Option<&'a Block>, Unchecked> {
    if body.get_attribute(key).is_some()
        || body
            .blocks()
            .any(|block| block.ident.as_str() == "dynamic" && label(block, 0) == Some(key))
    {
        return Err((key, "expected a literal block"));
    }
    let mut blocks = body.blocks().filter(|block| block.ident.as_str() == key);
    let found = blocks.next();
    if blocks.next().is_some() {
        return Err((key, "expected at most one block"));
    }
    Ok(found)
}

/// A finding when the literal boolean `key` equals `exposed`; a setting left out is the safe
/// default.
fn flagged(
    body: &Body,
    key: &'static str,
    exposed: bool,
    rule: (&'static str, &'static str),
) -> Result<Option<Match>, Unchecked> {
    let Some(attr) = setting(body, key)? else {
        return Ok(None);
    };
    let value = boolean(attr).ok_or((key, "expected a literal boolean"))?;
    Ok((value == exposed).then(|| Match {
        rule,
        attribute: key,
        span: attr.span().expect("parsed Terraform has source spans"),
        identity: format!("{key}={value}"),
    }))
}

/// A literal boolean, or a literal string Terraform converts to one.
fn boolean(attr: &Attribute) -> Option<bool> {
    let value = unparen(&attr.value);
    value.as_bool().or_else(|| match value.as_str()? {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    })
}
