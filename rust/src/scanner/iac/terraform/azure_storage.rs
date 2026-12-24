//! Azure public blob containers: a storage container whose access level lets anyone on the
//! internet read its blobs without signing in.
//!
//! The container's own setting decides, unless its storage account provably blocks it. The
//! account is read only when the container names a unique, unexpanded account in the same
//! module; an account or control the scan cannot prove leaves the finding standing with an
//! unchecked row.

use super::{
    azure_provider, direct_resource_attribute, label,
    s3::{Assessment, Match},
    setting, unexpanded, unparen, Resources, Unchecked,
};
use hcl_edit::{
    expr::Expression,
    structure::{Block, Body},
    Span,
};
use std::collections::HashSet;

const PUBLIC: (&str, &str) = (
    "tf-azure-storage-container-public",
    "This Azure storage container allows public read access without signing in, so anyone on the internet can download its files. Set its access level to private or turn off public container access on its storage account.",
);

pub(super) const RULES: [(&str, &str); 1] = [PUBLIC];

const CONTAINER: &str = "azurerm_storage_container";
const ACCOUNT: &str = "azurerm_storage_account";
const NETWORK_RULES: &str = "azurerm_storage_account_network_rules";

const UNREAD: Unchecked = (
    "storage_account",
    "could not read the storage account settings that can block public containers",
);

pub(super) fn supports(resource: &str) -> bool {
    resource == CONTAINER
}

/// Checks one storage container.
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
    const KEY: &str = "container_access_type";
    let mut assessment = Assessment::default();
    let Some(attr) = setting(&block.body, KEY)? else {
        return Ok(assessment);
    };
    let value = unparen(&attr.value);
    if value.is_null() {
        return Ok(assessment);
    }
    let level = match value.as_str() {
        Some("private") => return Ok(assessment),
        Some(level @ ("blob" | "container")) => level,
        _ => return Err((KEY, "expected private, blob or container")),
    };
    match account_blocks(&block.body, azurerm, resources) {
        Ok(true) => return Ok(assessment),
        Ok(false) => {}
        Err(reason) => {
            assessment.unchecked.insert(reason);
        }
    }
    let target = account_target_identity(&block.body);
    assessment.matches.push(Match {
        rule: PUBLIC,
        attribute: KEY,
        span: attr.span().expect("parsed Terraform has source spans"),
        identity: format!("{KEY}={level};{target}"),
    });
    Ok(assessment)
}

/// True when the container's storage account provably refuses public access: it turns off
/// public containers, its public network endpoint, or denies network access by default with
/// no allowed IP rules, and Terraform is not configured to ignore changes to that setting.
fn account_blocks(
    container: &Body,
    azurerm: bool,
    resources: &Resources<'_>,
) -> Result<bool, Unchecked> {
    let name = account_reference(container).ok_or(UNREAD)?;
    let account = resources
        .get(&(ACCOUNT, name))
        .copied()
        .flatten()
        .filter(|account| is_unexpanded(&account.body))
        .ok_or(UNREAD)?;
    if !azurerm || !azure_provider::default_or_aliased(&account.body).map_err(|_| UNREAD)? {
        return Err(UNREAD);
    }
    // Any one control that provably blocks settles it; otherwise an unreadable control
    // leaves the finding standing with an unchecked row. Order never changes the outcome.
    let body = &account.body;
    let ignored = ignored_changes(body);
    let mut controls: Vec<Result<bool, Unchecked>> = Vec::new();
    for key in [
        "allow_nested_items_to_be_public",
        "allow_blob_public_access",
        "public_network_access_enabled",
    ] {
        if ignored.covers(key) {
            controls.push(Err(UNREAD));
        } else {
            controls.push(
                flag(body, key)
                    .map(|value| value == Some(false))
                    .map_err(|_| UNREAD),
            );
        }
    }
    if body.get_attribute("network_rules").is_some()
        || body.blocks().any(|block| {
            block.ident.as_str() == "dynamic" && label(block, 0) == Some("network_rules")
        })
    {
        controls.push(Err(UNREAD));
    }
    for rules in body
        .blocks()
        .filter(|block| block.ident.as_str() == "network_rules")
    {
        if ignored.covers("network_rules") {
            controls.push(Err(UNREAD));
        } else {
            controls.push(denies(&rules.body));
        }
    }
    // A standalone network rules resource can name the account from anywhere in the module.
    for ((kind, _), rules) in resources {
        if *kind != NETWORK_RULES {
            continue;
        }
        let Some(rules) = rules else {
            controls.push(Err(UNREAD));
            continue;
        };
        match standalone_rules_target(&rules.body) {
            Some(other) if other != name => continue,
            None => {
                controls.push(Err(UNREAD));
                continue;
            }
            Some(_) => {}
        }
        if !is_unexpanded(&rules.body)
            || !azure_provider::default_or_aliased(&rules.body)
                .ok()
                .unwrap_or(false)
        {
            controls.push(Err(UNREAD));
            continue;
        }
        let rules_ignored = ignored_changes(&rules.body);
        if rules_ignored.covers("default_action") || rules_ignored.covers("ip_rules") {
            controls.push(Err(UNREAD));
            continue;
        }
        controls.push(denies(&rules.body));
    }
    if controls.iter().any(|control| matches!(control, Ok(true))) {
        return Ok(true);
    }
    controls
        .into_iter()
        .find(Result::is_err)
        .unwrap_or(Ok(false))
}

fn is_unexpanded(body: &Body) -> bool {
    ["count", "for_each"]
        .into_iter()
        .all(|key| body.get_attribute(key).is_none())
}

/// The local account name referenced by `azurerm_storage_account_network_rules` through
/// `storage_account_id` (3.x/4.x) or `storage_account_name` (legacy 2.x/3.x).
fn standalone_rules_target(body: &Body) -> Option<&str> {
    let mut matched = None;
    for (key, expected_attr) in [
        ("storage_account_id", "id"),
        ("storage_account_name", "name"),
    ] {
        let Some(attr) = setting(body, key).ok()? else {
            continue;
        };
        if unparen(&attr.value).is_null() {
            continue;
        }
        let (ACCOUNT, name, used) = direct_resource_attribute(&attr.value)? else {
            return None;
        };
        if used != expected_attr {
            return None;
        }
        if let Some(prev) = matched {
            if prev != name {
                return None;
            }
        }
        matched = Some(name);
    }
    matched
}

/// The local account name in `storage_account_name = azurerm_storage_account.NAME.name`
/// (provider 3.x) or `storage_account_id = azurerm_storage_account.NAME.id` (4.x).
fn account_reference(container: &Body) -> Option<&str> {
    let mut names = [
        ("storage_account_name", "name"),
        ("storage_account_id", "id"),
    ]
    .into_iter()
    .filter_map(|(key, attribute)| {
        let attr = setting(container, key).ok()??;
        if unparen(&attr.value).is_null() {
            return None;
        }
        match direct_resource_attribute(&attr.value) {
            Some((ACCOUNT, name, used)) if used == attribute => Some(Some(name)),
            _ => Some(None),
        }
    });
    let name = names.next()??;
    names.next().is_none().then_some(name)
}

/// Stable representation of the container's storage-account binding for the finding
/// fingerprint, so moving the container to another storage account reopens a reviewed
/// baseline entry.
fn account_target_identity(container: &Body) -> String {
    let mut parts = Vec::new();
    for key in ["storage_account_name", "storage_account_id"] {
        if let Ok(Some(attr)) = setting(container, key) {
            let value = unparen(&attr.value);
            if value.is_null() {
                continue;
            }
            let rendered = if let Some((kind, name, field)) = direct_resource_attribute(value) {
                format!("{kind}.{name}.{field}")
            } else if let Some(text) = value.as_str() {
                format!("\"{text}\"")
            } else {
                value
                    .to_string()
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            parts.push(format!("{key}={rendered}"));
        }
    }
    if parts.is_empty() {
        "account=unset".to_owned()
    } else {
        parts.join(",")
    }
}

/// `default_action = "Deny"` with no `ip_rules` allows no public IP addresses to reach the
/// account anonymously. When `ip_rules` allows one or more public IP addresses, anonymous
/// reads from those addresses still succeed; an unreadable `ip_rules` expression stays
/// unchecked.
fn denies(rules: &Body) -> Result<bool, Unchecked> {
    let action = setting(rules, "default_action")
        .ok()
        .flatten()
        .and_then(|attr| unparen(&attr.value).as_str());
    match action {
        Some("Allow") => Ok(false),
        Some("Deny") => match setting(rules, "ip_rules").map_err(|_| UNREAD)? {
            None => Ok(true),
            Some(attr) => {
                let value = unparen(&attr.value);
                if value.is_null() {
                    return Ok(true);
                }
                let Some(items) = value.as_array() else {
                    return Err(UNREAD);
                };
                if items.is_empty() {
                    return Ok(true);
                }
                if items.iter().all(|item| unparen(item).as_str().is_some()) {
                    Ok(false)
                } else {
                    Err(UNREAD)
                }
            }
        },
        _ => Err((
            "storage_account",
            "could not read the storage account network default action",
        )),
    }
}

enum Ignored {
    All,
    Fields(HashSet<String>),
}

impl Ignored {
    fn covers(&self, field: &str) -> bool {
        match self {
            Self::All => true,
            Self::Fields(fields) => fields.contains(field),
        }
    }
}

/// Top-level fields named in `lifecycle { ignore_changes = ... }`. Any unreadable
/// `lifecycle` block or `ignore_changes` entry fails closed to `Ignored::All` so an ignored
/// setting is never credited as a proven blocker.
fn ignored_changes(body: &Body) -> Ignored {
    if body.get_attribute("lifecycle").is_some()
        || body
            .blocks()
            .any(|block| block.ident.as_str() == "dynamic" && label(block, 0) == Some("lifecycle"))
    {
        return Ignored::All;
    }
    let mut lifecycles = body
        .blocks()
        .filter(|block| block.ident.as_str() == "lifecycle");
    let Some(lifecycle) = lifecycles.next() else {
        return Ignored::Fields(HashSet::new());
    };
    if lifecycles.next().is_some() || !lifecycle.labels.is_empty() {
        return Ignored::All;
    }
    let Ok(attr) = setting(&lifecycle.body, "ignore_changes") else {
        return Ignored::All;
    };
    let Some(attr) = attr else {
        return Ignored::Fields(HashSet::new());
    };
    let value = unparen(&attr.value);
    if value.is_null() {
        return Ignored::Fields(HashSet::new());
    }
    if value.as_variable().is_some_and(|v| v.as_str() == "all") || value.as_str() == Some("all") {
        return Ignored::All;
    }
    let Some(items) = value.as_array() else {
        return Ignored::All;
    };
    let mut fields = HashSet::new();
    for item in items.iter() {
        let Some(root) = ignore_root(item) else {
            return Ignored::All;
        };
        fields.insert(root);
    }
    Ignored::Fields(fields)
}

fn ignore_root(expr: &Expression) -> Option<String> {
    match unparen(expr) {
        Expression::Variable(var) => Some(var.as_str().to_owned()),
        Expression::Traversal(traversal) => {
            traversal.expr.as_variable().map(|v| v.as_str().to_owned())
        }
        Expression::String(text) => {
            let raw = text.value();
            let root = raw.split(['.', '[']).next().unwrap_or("");
            (!root.is_empty()).then(|| root.to_owned())
        }
        _ => None,
    }
}

/// A literal boolean, or a literal string Terraform converts to one; `None` when left out or null.
fn flag(body: &Body, key: &'static str) -> Result<Option<bool>, Unchecked> {
    let Some(attr) = setting(body, key)? else {
        return Ok(None);
    };
    let value = unparen(&attr.value);
    if value.is_null() {
        return Ok(None);
    }
    value
        .as_bool()
        .or_else(|| match value.as_str()? {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        })
        .map(Some)
        .ok_or((key, "expected a literal boolean"))
}
