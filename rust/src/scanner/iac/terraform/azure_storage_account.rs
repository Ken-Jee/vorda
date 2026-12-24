//! Azure Storage Account hardening: public network access, wide IP rules, explicit public blob
//! access, outdated SMB protocol versions, weak SMB channel encryption, missing soft-delete
//! retention policies, shared-key authentication, cross-tenant replication, and excluded trusted
//! Microsoft services.
//!
//! Omitted settings use their HashiCorp `azurerm` (v3/v4) defaults: unsafe defaults are reported,
//! while unreadable, computed, dynamic, or unknown shapes fail closed to `unchecked`.

use super::{
    azure_provider, direct_resource_attribute, label, setting, unexpanded, unparen, Resources,
    Unchecked,
};
use hcl_edit::{
    expr::Expression,
    structure::{Attribute, Block, Body},
    Span,
};
use std::{collections::BTreeSet, net::IpAddr, ops::Range};

pub(super) struct Rule {
    pub id: &'static str,
    pub message: &'static str,
    pub severity: &'static str,
}

pub(super) struct Match {
    pub rule: &'static Rule,
    pub setting: &'static str,
    pub span: Range<usize>,
    pub identity: String,
}

#[derive(Default)]
pub(super) struct Assessment<'a> {
    pub matches: Vec<Match>,
    pub unchecked: BTreeSet<Unchecked>,
    pub consumed: Vec<&'a Block>,
}

const NETWORK_PERMISSIVE: Rule = Rule {
    id: "tf-azure-storage-network-permissive",
    message: "This Azure storage account accepts traffic from public networks, exposing its endpoint to anyone on the internet. Turn off public network access or deny network traffic by default without wide public IP ranges.",
    severity: "high",
};

const PUBLIC_BLOB: Rule = Rule {
    id: "tf-azure-storage-public-blob-allowed",
    message: "This Azure storage account allows anonymous public access to its blob containers, so a public container can expose files without signing in. Turn off public blob access on the storage account.",
    severity: "high",
};

const SMB_OUTDATED: Rule = Rule {
    id: "tf-azure-storage-smb-outdated",
    message: "This Azure storage account allows older SMB file-sharing versions that lack modern security protections. Restrict SMB protocol versions to SMB 3.1.1 only.",
    severity: "high",
};

const SMB_ENCRYPTION: Rule = Rule {
    id: "tf-azure-storage-smb-weak-encryption",
    message: "This Azure storage account allows weaker SMB channel encryption instead of requiring AES-256-GCM. Restrict SMB channel encryption to AES-256-GCM only.",
    severity: "high",
};

const BLOB_SOFT_DELETE: Rule = Rule {
    id: "tf-azure-storage-blob-soft-delete-disabled",
    message: "This Azure storage account does not keep deleted blobs for at least 7 days, leaving data vulnerable to accidental loss or ransomware deletion. Enable blob soft delete with a retention period of at least 7 days.",
    severity: "high",
};

const CONTAINER_SOFT_DELETE: Rule = Rule {
    id: "tf-azure-storage-container-soft-delete-disabled",
    message: "This Azure storage account does not keep deleted blob containers for at least 7 days, leaving entire containers vulnerable to permanent loss or ransomware. Enable container soft delete with a retention period of at least 7 days.",
    severity: "high",
};

const SHARE_SOFT_DELETE: Rule = Rule {
    id: "tf-azure-storage-share-soft-delete-disabled",
    message: "This Azure storage account does not enable soft delete for file shares, leaving shared files vulnerable to permanent deletion. Add a file-share retention policy to keep deleted shares recoverable.",
    severity: "high",
};

const SHARED_KEY: Rule = Rule {
    id: "tf-azure-storage-shared-key-enabled",
    message: "This Azure storage account allows shared-key access, which grants full account access through static keys that are harder to audit and rotate. Disable shared access keys and use Azure identity-based access.",
    severity: "medium",
};

const CROSS_TENANT: Rule = Rule {
    id: "tf-azure-storage-cross-tenant-replication",
    message: "This Azure storage account allows data replication to another Azure tenant, creating a data exfiltration path outside your organization. Turn off cross-tenant replication.",
    severity: "medium",
};

const TRUSTED_SERVICES: Rule = Rule {
    id: "tf-azure-storage-trusted-services-disabled",
    message: "This Azure storage account network rule excludes trusted Microsoft services from its bypass list, which can break platform logging, backup, and security monitoring. Include AzureServices in the network bypass list.",
    severity: "medium",
};

pub(super) const RULES: [&Rule; 10] = [
    &NETWORK_PERMISSIVE,
    &PUBLIC_BLOB,
    &SMB_OUTDATED,
    &SMB_ENCRYPTION,
    &BLOB_SOFT_DELETE,
    &CONTAINER_SOFT_DELETE,
    &SHARE_SOFT_DELETE,
    &SHARED_KEY,
    &CROSS_TENANT,
    &TRUSTED_SERVICES,
];

const ACCOUNT: &str = "azurerm_storage_account";
const NETWORK_RULES: &str = "azurerm_storage_account_network_rules";

pub(super) fn rule_catalogue() -> impl Iterator<Item = (&'static str, &'static str)> {
    RULES.iter().map(|rule| (rule.id, rule.message))
}

pub(super) fn supports(resource: &str) -> bool {
    matches!(resource, ACCOUNT | NETWORK_RULES)
}

/// Checks one `azurerm_storage_account` or `azurerm_storage_account_network_rules` resource.
pub(super) fn check<'a>(
    block: &'a Block,
    address: (&str, &str),
    azurerm: bool,
    resources: &Resources<'_>,
) -> Assessment<'a> {
    let mut assessment = Assessment::default();
    if !supports(address.0) {
        assessment
            .unchecked
            .insert(("resource", "resource type is not yet checked"));
        return assessment;
    }
    if let Err(reason) = unexpanded(block, address, resources) {
        assessment.unchecked.insert(reason);
        return assessment;
    }
    match azure_provider::default_or_aliased(&block.body) {
        Ok(true) if azurerm => {}
        Ok(_) => {
            assessment
                .unchecked
                .insert(("provider", "only the HashiCorp azurerm provider is checked"));
            return assessment;
        }
        Err(reason) => {
            assessment.unchecked.insert(reason);
            return assessment;
        }
    }
    if address.0 == NETWORK_RULES {
        check_network_rules_body(block, &block.body, &mut assessment);
        return assessment;
    }
    check_account(block, address.1, azurerm, resources, &mut assessment);
    assessment
}

fn check_account<'a>(
    block: &'a Block,
    name: &str,
    azurerm: bool,
    resources: &Resources<'_>,
    assessment: &mut Assessment<'a>,
) {
    let body = &block.body;
    let public_net = match flag(body, "public_network_access_enabled") {
        Ok(v) => Some(v),
        Err(reason) => {
            assessment.unchecked.insert(reason);
            None
        }
    };
    let public_disabled = matches!(public_net, Some(Some((_, false))));

    // Network exposure & trusted Microsoft services
    match single_block(body, "network_rules") {
        Ok(Some(rules)) => {
            assessment.consumed.push(rules);
            if !public_disabled && public_net.is_some() {
                check_network_rules_body(rules, &rules.body, assessment);
            } else {
                // Still check bypass if explicitly set on network_rules.
                check_bypass(&rules.body, assessment);
            }
        }
        Ok(None) => {
            if !public_disabled && public_net.is_some() {
                let (managed, unreadable) = standalone_rules_state(name, azurerm, resources);
                if unreadable {
                    assessment.unchecked.insert((
                        "network_rules",
                        "could not read standalone storage account network rules",
                    ));
                }
                if !managed && !unreadable {
                    let (span, id) = match public_net {
                        Some(Some((attr, true))) => {
                            (span(attr), "public_network_access_enabled=true")
                        }
                        _ => (span(block), "network_rules unset"),
                    };
                    assessment.matches.push(Match {
                        rule: &NETWORK_PERMISSIVE,
                        setting: "public_network_access_enabled",
                        span,
                        identity: id.to_owned(),
                    });
                }
            }
        }
        Err(reason) => {
            assessment.unchecked.insert(reason);
        }
    }

    // Explicit public blob access
    if !public_disabled {
        for key in [
            "allow_nested_items_to_be_public",
            "allow_blob_public_access",
        ] {
            match flag(body, key) {
                Ok(Some((attr, true))) => {
                    assessment.matches.push(Match {
                        rule: &PUBLIC_BLOB,
                        setting: key,
                        span: span(attr),
                        identity: format!("{key}=true"),
                    });
                }
                Ok(_) => {}
                Err(reason) => {
                    assessment.unchecked.insert(reason);
                }
            }
        }
    }

    // Shared access key (defaults to true in azurerm v3/v4)
    match flag(body, "shared_access_key_enabled") {
        Ok(Some((_, false))) => {}
        Ok(Some((attr, true))) => {
            assessment.matches.push(Match {
                rule: &SHARED_KEY,
                setting: "shared_access_key_enabled",
                span: span(attr),
                identity: "shared_access_key_enabled=true".to_owned(),
            });
        }
        Ok(None) => {
            assessment.matches.push(Match {
                rule: &SHARED_KEY,
                setting: "shared_access_key_enabled",
                span: span(block),
                identity: "shared_access_key_enabled unset".to_owned(),
            });
        }
        Err(reason) => {
            assessment.unchecked.insert(reason);
        }
    }

    // Cross-tenant replication (explicit true only)
    match flag(body, "cross_tenant_replication_enabled") {
        Ok(Some((attr, true))) => {
            assessment.matches.push(Match {
                rule: &CROSS_TENANT,
                setting: "cross_tenant_replication_enabled",
                span: span(attr),
                identity: "cross_tenant_replication_enabled=true".to_owned(),
            });
        }
        Ok(_) => {}
        Err(reason) => {
            assessment.unchecked.insert(reason);
        }
    }

    // Account kind, tier, and (for legacy Storage) replication type determine whether blob and
    // file-share features apply, matching azurerm's `availableFunctionalityForAccount`.
    let (supports_blobs, supports_files) = match account_kind(body) {
        Ok(kind) => {
            let blobs = Some(kind != "FileStorage");
            let files = match kind {
                "FileStorage" => Some(true),
                "BlobStorage" | "BlockBlobStorage" => Some(false),
                "StorageV2" => match account_tier(body) {
                    Ok("Standard") => Some(true),
                    Ok("Premium") => Some(false),
                    Ok(_) => unreachable!(),
                    Err(reason) => {
                        assessment.unchecked.insert(reason);
                        None
                    }
                },
                "Storage" => match account_tier(body) {
                    Ok("Premium") => Some(false),
                    Ok("Standard") => match account_replication_type(body) {
                        Ok("LRS" | "GRS" | "RAGRS") => Some(true),
                        Ok(_) => Some(false),
                        Err(reason) => {
                            assessment.unchecked.insert(reason);
                            None
                        }
                    },
                    Ok(_) => unreachable!(),
                    Err(reason) => {
                        assessment.unchecked.insert(reason);
                        None
                    }
                },
                _ => unreachable!(),
            };
            (blobs, files)
        }
        Err(reason) => {
            assessment.unchecked.insert(reason);
            (None, None)
        }
    };

    check_blob_properties(block, supports_blobs, assessment);
    check_share_properties(block, supports_files, assessment);
}

fn standalone_rules_state(
    account_name: &str,
    azurerm: bool,
    resources: &Resources<'_>,
) -> (bool, bool) {
    let mut managed = false;
    let mut unreadable = false;
    for ((kind, _), rules) in resources {
        if *kind != NETWORK_RULES {
            continue;
        }
        let Some(rules) = rules else {
            unreadable = true;
            continue;
        };
        match standalone_target(&rules.body) {
            Some(other) if other != account_name => continue,
            None => {
                unreadable = true;
                continue;
            }
            Some(_) => {}
        }
        let unexpanded = ["count", "for_each"]
            .into_iter()
            .all(|k| rules.body.get_attribute(k).is_none());
        let provider_ok =
            azurerm && azure_provider::default_or_aliased(&rules.body).unwrap_or(false);
        if unexpanded && provider_ok {
            managed = true;
        } else {
            unreadable = true;
        }
    }
    (managed, unreadable)
}

fn standalone_target(body: &Body) -> Option<&str> {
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

fn check_network_rules_body(anchor_block: &Block, body: &Body, assessment: &mut Assessment<'_>) {
    let mut reported_wide_ip = false;
    match setting(body, "ip_rules") {
        Ok(Some(attr)) => {
            let value = unparen(&attr.value);
            if !value.is_null() {
                match string_list(value) {
                    Some(ips) => {
                        let mut invalid = false;
                        for ip in &ips {
                            match classify_ip_rule(ip) {
                                Some(true) if !reported_wide_ip => {
                                    reported_wide_ip = true;
                                    assessment.matches.push(Match {
                                        rule: &NETWORK_PERMISSIVE,
                                        setting: "ip_rules",
                                        span: span(attr),
                                        identity: format!("ip_rules={ip}"),
                                    });
                                }
                                Some(_) => {}
                                None => invalid = true,
                            }
                        }
                        if invalid {
                            assessment.unchecked.insert((
                                "ip_rules",
                                "expected literal IP addresses or CIDR ranges",
                            ));
                        }
                    }
                    None => {
                        assessment
                            .unchecked
                            .insert(("ip_rules", "expected a literal list of IP rules"));
                    }
                }
            }
        }
        Ok(None) => {}
        Err(reason) => {
            assessment.unchecked.insert(reason);
        }
    }

    match setting(body, "default_action") {
        Ok(Some(attr)) => match unparen(&attr.value).as_str() {
            Some("Allow") => {
                if !reported_wide_ip {
                    assessment.matches.push(Match {
                        rule: &NETWORK_PERMISSIVE,
                        setting: "default_action",
                        span: span(anchor_block),
                        identity: "default_action=Allow".to_owned(),
                    });
                }
            }
            Some("Deny") => {}
            _ => {
                assessment
                    .unchecked
                    .insert(("default_action", "expected Allow or Deny"));
            }
        },
        Ok(None) => {
            assessment
                .unchecked
                .insert(("default_action", "expected a literal default_action"));
        }
        Err(reason) => {
            assessment.unchecked.insert(reason);
        }
    }

    check_bypass(body, assessment);
}

fn check_bypass(body: &Body, assessment: &mut Assessment<'_>) {
    const VALID: &[&str] = &["AzureServices", "Logging", "Metrics", "None"];
    match setting(body, "bypass") {
        Ok(None) => {}
        Ok(Some(attr)) => {
            let value = unparen(&attr.value);
            if value.is_null() {
                return;
            }
            let Some(items) = string_list(value) else {
                assessment
                    .unchecked
                    .insert(("bypass", "expected a literal list of bypass values"));
                return;
            };
            if !items.iter().all(|item| VALID.contains(&item.as_str())) {
                assessment
                    .unchecked
                    .insert(("bypass", "expected AzureServices, Logging, Metrics or None"));
                return;
            }
            if !items.iter().any(|item| item == "AzureServices") {
                assessment.matches.push(Match {
                    rule: &TRUSTED_SERVICES,
                    setting: "bypass",
                    span: span(attr),
                    identity: format!("bypass={}", items.join(",")),
                });
            }
        }
        Err(reason) => {
            assessment.unchecked.insert(reason);
        }
    }
}

fn check_blob_properties<'a>(
    account: &'a Block,
    supports_blobs: Option<bool>,
    assessment: &mut Assessment<'a>,
) {
    let bp = match single_block(&account.body, "blob_properties") {
        Ok(b) => b,
        Err(reason) => {
            assessment.unchecked.insert(reason);
            return;
        }
    };
    let Some(bp) = bp else {
        if supports_blobs == Some(true) {
            assessment.matches.push(Match {
                rule: &BLOB_SOFT_DELETE,
                setting: "blob_properties.delete_retention_policy",
                span: span(account),
                identity: "blob_properties unset".to_owned(),
            });
            assessment.matches.push(Match {
                rule: &CONTAINER_SOFT_DELETE,
                setting: "blob_properties.container_delete_retention_policy",
                span: span(account),
                identity: "blob_properties unset".to_owned(),
            });
        }
        return;
    };
    assessment.consumed.push(bp);

    check_retention_policy(
        bp,
        "delete_retention_policy",
        7,
        &BLOB_SOFT_DELETE,
        "blob_properties.delete_retention_policy",
        supports_blobs == Some(true),
        assessment,
    );
    check_retention_policy(
        bp,
        "container_delete_retention_policy",
        7,
        &CONTAINER_SOFT_DELETE,
        "blob_properties.container_delete_retention_policy",
        supports_blobs == Some(true),
        assessment,
    );
}

fn check_share_properties<'a>(
    account: &'a Block,
    supports_files: Option<bool>,
    assessment: &mut Assessment<'a>,
) {
    let sp = match single_block(&account.body, "share_properties") {
        Ok(b) => b,
        Err(reason) => {
            assessment.unchecked.insert(reason);
            return;
        }
    };
    let Some(sp) = sp else {
        // When `share_properties` is omitted entirely, azurerm does not call the file service API
        // and Azure's service defaults apply: SMB allows older versions/ciphers, while file-share
        // soft delete is enabled by default (7 days), so only the SMB findings fire here.
        if supports_files == Some(true) {
            assessment.matches.push(Match {
                rule: &SMB_OUTDATED,
                setting: "share_properties.smb.versions",
                span: span(account),
                identity: "share_properties unset".to_owned(),
            });
            assessment.matches.push(Match {
                rule: &SMB_ENCRYPTION,
                setting: "share_properties.smb.channel_encryption_type",
                span: span(account),
                identity: "share_properties unset".to_owned(),
            });
        }
        return;
    };
    assessment.consumed.push(sp);

    let files_ok = supports_files == Some(true);
    match single_block(&sp.body, "smb") {
        Ok(Some(smb)) => {
            check_smb_list(
                smb,
                "versions",
                &["SMB2.1", "SMB3.0", "SMB3.1.1"],
                "SMB3.1.1",
                &SMB_OUTDATED,
                "share_properties.smb.versions",
                files_ok,
                assessment,
            );
            check_smb_list(
                smb,
                "channel_encryption_type",
                &["AES-128-CCM", "AES-128-GCM", "AES-256-GCM"],
                "AES-256-GCM",
                &SMB_ENCRYPTION,
                "share_properties.smb.channel_encryption_type",
                files_ok,
                assessment,
            );
        }
        Ok(None) => {
            if files_ok {
                assessment.matches.push(Match {
                    rule: &SMB_OUTDATED,
                    setting: "share_properties.smb.versions",
                    span: span(sp),
                    identity: "smb unset".to_owned(),
                });
                assessment.matches.push(Match {
                    rule: &SMB_ENCRYPTION,
                    setting: "share_properties.smb.channel_encryption_type",
                    span: span(sp),
                    identity: "smb unset".to_owned(),
                });
            }
        }
        Err(reason) => {
            assessment.unchecked.insert(reason);
        }
    }

    check_retention_policy(
        sp,
        "retention_policy",
        1,
        &SHARE_SOFT_DELETE,
        "share_properties.retention_policy",
        files_ok,
        assessment,
    );
}

#[allow(clippy::too_many_arguments)]
fn check_smb_list(
    smb: &Block,
    key: &'static str,
    valid: &[&str],
    required_only: &str,
    rule: &'static Rule,
    setting_path: &'static str,
    report_missing: bool,
    assessment: &mut Assessment<'_>,
) {
    match setting(&smb.body, key) {
        Ok(None) => {
            if report_missing {
                assessment.matches.push(Match {
                    rule,
                    setting: setting_path,
                    span: span(smb),
                    identity: format!("{key} unset"),
                });
            }
        }
        Ok(Some(attr)) => {
            let value = unparen(&attr.value);
            if value.is_null() {
                if report_missing {
                    assessment.matches.push(Match {
                        rule,
                        setting: setting_path,
                        span: span(smb),
                        identity: format!("{key} unset"),
                    });
                }
                return;
            }
            let Some(items) = string_list(value) else {
                assessment
                    .unchecked
                    .insert((key, "expected a literal list of SMB values"));
                return;
            };
            if !items.iter().all(|item| valid.contains(&item.as_str())) {
                assessment
                    .unchecked
                    .insert((key, "expected supported Azure Files SMB values"));
                return;
            }
            let secure = !items.is_empty() && items.iter().all(|item| item == required_only);
            if !secure {
                assessment.matches.push(Match {
                    rule,
                    setting: setting_path,
                    span: span(attr),
                    identity: format!("{key}=[{}]", items.join(",")),
                });
            }
        }
        Err(reason) => {
            assessment.unchecked.insert(reason);
        }
    }
}

fn check_retention_policy(
    parent: &Block,
    block_name: &'static str,
    min_days: i64,
    rule: &'static Rule,
    setting_path: &'static str,
    report_missing: bool,
    assessment: &mut Assessment<'_>,
) {
    match single_block(&parent.body, block_name) {
        Ok(None) => {
            if report_missing {
                assessment.matches.push(Match {
                    rule,
                    setting: setting_path,
                    span: span(parent),
                    identity: format!("{block_name} unset"),
                });
            }
        }
        Ok(Some(policy)) => match setting(&policy.body, "days") {
            Ok(None) => {
                // Omitting `days` inside a retention_policy block defaults to 7 days in azurerm.
            }
            Ok(Some(attr)) => {
                let value = unparen(&attr.value);
                if value.is_null() {
                    return;
                }
                let Some(days) = integer(value) else {
                    assessment
                        .unchecked
                        .insert(("days", "expected a literal integer retention period"));
                    return;
                };
                if days < min_days {
                    assessment.matches.push(Match {
                        rule,
                        setting: setting_path,
                        span: span(attr),
                        identity: format!("{block_name}.days={days}"),
                    });
                }
            }
            Err(reason) => {
                assessment.unchecked.insert(reason);
            }
        },
        Err(reason) => {
            assessment.unchecked.insert(reason);
        }
    }
}

fn account_kind(body: &Body) -> Result<&'static str, Unchecked> {
    const KNOWN: &[&str] = &[
        "StorageV2",
        "Storage",
        "FileStorage",
        "BlobStorage",
        "BlockBlobStorage",
    ];
    let Some(attr) = setting(body, "account_kind")? else {
        return Ok("StorageV2");
    };
    let value = unparen(&attr.value);
    if value.is_null() {
        return Ok("StorageV2");
    }
    let text = value
        .as_str()
        .ok_or(("account_kind", "expected a literal storage account kind"))?;
    KNOWN
        .iter()
        .copied()
        .find(|&kind| kind == text)
        .ok_or(("account_kind", "expected a supported storage account kind"))
}

fn account_tier(body: &Body) -> Result<&'static str, Unchecked> {
    const KNOWN: &[&str] = &["Standard", "Premium"];
    let Some(attr) = setting(body, "account_tier")? else {
        return Err(("account_tier", "expected Standard or Premium"));
    };
    let value = unparen(&attr.value);
    let text = value
        .as_str()
        .ok_or(("account_tier", "expected a literal storage account tier"))?;
    KNOWN
        .iter()
        .copied()
        .find(|&tier| tier == text)
        .ok_or(("account_tier", "expected Standard or Premium"))
}

fn account_replication_type(body: &Body) -> Result<&'static str, Unchecked> {
    const KNOWN: &[&str] = &["LRS", "ZRS", "GRS", "RAGRS", "GZRS", "RAGZRS"];
    let Some(attr) = setting(body, "account_replication_type")? else {
        return Err((
            "account_replication_type",
            "expected a literal storage replication type",
        ));
    };
    let value = unparen(&attr.value);
    let text = value.as_str().ok_or((
        "account_replication_type",
        "expected a literal storage replication type",
    ))?;
    KNOWN.iter().copied().find(|&repl| repl == text).ok_or((
        "account_replication_type",
        "expected a supported storage replication type",
    ))
}

fn single_block<'a>(body: &'a Body, key: &'static str) -> Result<Option<&'a Block>, Unchecked> {
    if body.get_attribute(key).is_some() {
        return Err((key, "expected a literal nested block, not an attribute"));
    }
    if body
        .blocks()
        .any(|block| block.ident.as_str() == "dynamic" && label(block, 0) == Some(key))
    {
        return Err((key, "dynamic blocks are not yet checked"));
    }
    let mut blocks = body.blocks().filter(|block| block.ident.as_str() == key);
    let found = blocks.next();
    if blocks.next().is_some() {
        return Err((key, "expected at most one block"));
    }
    if let Some(block) = found {
        if !block.labels.is_empty() {
            return Err((key, "expected an unlabelled block"));
        }
    }
    Ok(found)
}

fn flag<'a>(body: &'a Body, key: &'static str) -> Result<Option<(&'a Attribute, bool)>, Unchecked> {
    let Some(attr) = setting(body, key)? else {
        return Ok(None);
    };
    let value = unparen(&attr.value);
    if value.is_null() {
        return Ok(None);
    }
    let flag = value
        .as_bool()
        .or_else(|| match value.as_str()? {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        })
        .ok_or((key, "expected a literal boolean"))?;
    Ok(Some((attr, flag)))
}

fn string_list(value: &Expression) -> Option<Vec<String>> {
    let array = value.as_array()?;
    array
        .iter()
        .map(|item| unparen(item).as_str().map(str::to_owned))
        .collect()
}

fn integer(value: &Expression) -> Option<i64> {
    let n = if let Some(number) = value.as_number() {
        number.as_i64()?
    } else {
        value.as_str()?.parse().ok()?
    };
    (n >= 0).then_some(n)
}

/// `Some(true)` for a CIDR block that opens most or all of the public internet (IPv4 /7 or
/// wider, IPv6 /3 or wider); `Some(false)` for a valid narrower IP or CIDR; `None` for
/// malformed text or unspecified bare addresses like `0.0.0.0`.
fn classify_ip_rule(text: &str) -> Option<bool> {
    if let Some((addr, len)) = text.split_once('/') {
        let ip: IpAddr = addr.parse().ok()?;
        let canonical = len == "0" || !len.starts_with('0');
        if !canonical || len.is_empty() || !len.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let prefix: u8 = len.parse().ok()?;
        let (bits, widest) = if ip.is_ipv4() { (32, 7) } else { (128, 3) };
        return (prefix <= bits).then_some(prefix <= widest);
    }
    let ip: IpAddr = text.parse().ok()?;
    (!ip.is_unspecified()).then_some(false)
}

fn span(node: &impl Span) -> Range<usize> {
    node.span().expect("parsed Terraform has source spans")
}
