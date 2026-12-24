//! Azure Key Vault, Managed Disk, Recovery Services Vault, and Backup Vault security checks.
//!
//! Omitted settings use their HashiCorp `azurerm` (v3/v4) defaults: unsafe defaults are reported,
//! while unreadable, computed, dynamic, or unknown shapes fail closed to `unchecked`.

use super::{
    azure_provider, direct_resource_attribute, label, setting, unexpanded, unparen, Resources,
    Unchecked,
};
use hcl_edit::{
    expr::{Expression, TraversalOperator},
    structure::{Attribute, Block, Body},
    Span,
};
use std::{collections::BTreeSet, ops::Range};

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

const KV_PURGE_PROTECTION: Rule = Rule {
    id: "tf-azure-key-vault-purge-protection-disabled",
    message: "This Azure Key Vault leaves purge protection turned off, allowing a caller with purge permission to permanently destroy keys and secrets before the retention period ends. Set purge_protection_enabled = true on the vault.",
    severity: "high",
};

const KV_EXPIRATION: Rule = Rule {
    id: "tf-azure-key-vault-expiration-not-set",
    message: "This Azure Key Vault key or secret has no expiration date, so compromised credentials can remain valid indefinitely. Set expiration_date (or rotation_policy.expire_after on a key) to enforce regular rotation.",
    severity: "medium",
};

const MANAGED_DISK_NO_CMK: Rule = Rule {
    id: "tf-azure-managed-disk-no-cmk",
    message: "This Azure managed disk relies on default platform-managed encryption without a customer-managed Disk Encryption Set or explicit Azure Disk Encryption settings, leaving key rotation and revocation under Microsoft's control. Configure disk_encryption_set_id (or secure_vm_disk_encryption_set_id) or an enabled encryption_settings block.",
    severity: "medium",
};

const MANAGED_DISK_NO_CMK_LOW: Rule = Rule {
    id: MANAGED_DISK_NO_CMK.id,
    message: MANAGED_DISK_NO_CMK.message,
    severity: "low",
};

const RECOVERY_VAULT_PUBLIC: Rule = Rule {
    id: "tf-azure-recovery-vault-public-network",
    message: "This Azure Recovery Services vault allows access from public networks, making its backup management endpoint reachable over the internet (authentication is still required). Set public_network_access_enabled = false and use a private endpoint.",
    severity: "high",
};

const RECOVERY_VAULT_IMMUTABLE: Rule = Rule {
    id: "tf-azure-recovery-vault-not-immutable",
    message: "This Azure Recovery Services vault leaves backup immutability disabled, allowing attackers with administrative access to delete or shorten backup retention during a ransomware attack. Set immutability to Locked or Unlocked.",
    severity: "high",
};

const RECOVERY_VAULT_SOFT_DELETE: Rule = Rule {
    id: "tf-azure-recovery-vault-soft-delete-disabled",
    message: "This Azure Recovery Services vault turns off soft delete, so deleted backups are destroyed immediately without a recovery window. Keep soft_delete_enabled set to true.",
    severity: "high",
};

const BACKUP_VAULT_IMMUTABLE: Rule = Rule {
    id: "tf-azure-backup-vault-not-immutable",
    message: "This Azure Backup vault leaves immutability disabled, allowing deleted or modified recovery points to be lost during an attack. Set immutability to Locked or Unlocked.",
    severity: "high",
};

const BACKUP_VAULT_SOFT_DELETE: Rule = Rule {
    id: "tf-azure-backup-vault-soft-delete-disabled",
    message: "This Azure Backup vault turns off soft delete, removing the recovery grace period if backups are erased. Set soft_delete to On or AlwaysOn.",
    severity: "high",
};

pub(super) const RULES: [&Rule; 8] = [
    &KV_PURGE_PROTECTION,
    &KV_EXPIRATION,
    &MANAGED_DISK_NO_CMK,
    &RECOVERY_VAULT_PUBLIC,
    &RECOVERY_VAULT_IMMUTABLE,
    &RECOVERY_VAULT_SOFT_DELETE,
    &BACKUP_VAULT_IMMUTABLE,
    &BACKUP_VAULT_SOFT_DELETE,
];

const KEY_VAULT: &str = "azurerm_key_vault";
const KEY_VAULT_KEY: &str = "azurerm_key_vault_key";
const KEY_VAULT_SECRET: &str = "azurerm_key_vault_secret";
const MANAGED_DISK: &str = "azurerm_managed_disk";
const RECOVERY_VAULT: &str = "azurerm_recovery_services_vault";
const BACKUP_VAULT: &str = "azurerm_data_protection_backup_vault";
const DISK_ENCRYPTION_SET: &str = "azurerm_disk_encryption_set";

pub(super) fn rule_catalogue() -> impl Iterator<Item = (&'static str, &'static str)> {
    RULES.iter().map(|rule| (rule.id, rule.message))
}

pub(super) fn supports(resource: &str) -> bool {
    matches!(
        resource,
        KEY_VAULT | KEY_VAULT_KEY | KEY_VAULT_SECRET | MANAGED_DISK | RECOVERY_VAULT | BACKUP_VAULT
    )
}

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
    match address.0 {
        KEY_VAULT => check_key_vault(block, &mut assessment),
        KEY_VAULT_KEY => check_expiration(block, true, &mut assessment),
        KEY_VAULT_SECRET => check_expiration(block, false, &mut assessment),
        MANAGED_DISK => check_managed_disk(block, &mut assessment),
        RECOVERY_VAULT => check_recovery_vault(block, &mut assessment),
        BACKUP_VAULT => check_backup_vault(block, &mut assessment),
        _ => {}
    }
    assessment
}

fn check_key_vault(block: &Block, assessment: &mut Assessment<'_>) {
    const KEY: &str = "purge_protection_enabled";
    match flag(&block.body, KEY) {
        Ok(Some((_, true))) => {}
        Ok(Some((attr, false))) => {
            assessment.matches.push(Match {
                rule: &KV_PURGE_PROTECTION,
                setting: KEY,
                span: span(attr),
                identity: format!("{KEY}=false"),
            });
        }
        Ok(None) => {
            assessment.matches.push(Match {
                rule: &KV_PURGE_PROTECTION,
                setting: KEY,
                span: span(block),
                identity: format!("{KEY} unset"),
            });
        }
        Err(reason) => {
            assessment.unchecked.insert(reason);
        }
    }
}

fn check_expiration<'a>(block: &'a Block, is_key: bool, assessment: &mut Assessment<'a>) {
    let mut rot_state = EncryptionSetState::Unset;
    if is_key {
        if block.body.get_attribute("rotation_policy").is_some() {
            assessment.unchecked.insert((
                "rotation_policy",
                "expected rotation_policy as a literal block",
            ));
            rot_state = EncryptionSetState::Unknown;
        } else {
            match single_block(&block.body, "rotation_policy") {
                Ok(Some(rot)) => {
                    assessment.consumed.push(rot);
                    match setting(&rot.body, "expire_after") {
                        Ok(None) => {}
                        Ok(Some(attr)) => {
                            let value = unparen(&attr.value);
                            if value.is_null() {
                                // unset
                            } else if let Some(text) = value.as_str() {
                                if !text.trim().is_empty() {
                                    rot_state = EncryptionSetState::Set;
                                }
                            } else {
                                assessment.unchecked.insert((
                                    "expire_after",
                                    "computed or non-string rotation_policy.expire_after is not checked",
                                ));
                                rot_state = EncryptionSetState::Unknown;
                            }
                        }
                        Err(reason) => {
                            assessment.unchecked.insert(reason);
                            rot_state = EncryptionSetState::Unknown;
                        }
                    }
                }
                Ok(None) => {}
                Err(reason) => {
                    assessment.unchecked.insert(reason);
                    rot_state = EncryptionSetState::Unknown;
                }
            }
        }
    }

    const KEY: &str = "expiration_date";
    match setting(&block.body, KEY) {
        Ok(None) => {
            if rot_state == EncryptionSetState::Unset {
                assessment.matches.push(Match {
                    rule: &KV_EXPIRATION,
                    setting: KEY,
                    span: span(block),
                    identity: format!("{KEY} unset"),
                });
            }
        }
        Ok(Some(attr)) => {
            let value = unparen(&attr.value);
            if value.is_null() {
                if rot_state == EncryptionSetState::Unset {
                    assessment.matches.push(Match {
                        rule: &KV_EXPIRATION,
                        setting: KEY,
                        span: span(attr),
                        identity: format!("{KEY}=null"),
                    });
                }
            } else if let Some(text) = value.as_str() {
                if text.trim().is_empty() && rot_state == EncryptionSetState::Unset {
                    assessment.matches.push(Match {
                        rule: &KV_EXPIRATION,
                        setting: KEY,
                        span: span(attr),
                        identity: format!("{KEY}=empty"),
                    });
                }
            } else if rot_state != EncryptionSetState::Set {
                assessment
                    .unchecked
                    .insert((KEY, "computed or non-string expiration date is not checked"));
            }
        }
        Err(reason) => {
            assessment.unchecked.insert(reason);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EncryptionSetState {
    Set,
    Unset,
    Unknown,
}

fn check_managed_disk<'a>(block: &'a Block, assessment: &mut Assessment<'a>) {
    let des = encryption_set_attr(&block.body, "disk_encryption_set_id");
    let secure_des = encryption_set_attr(&block.body, "secure_vm_disk_encryption_set_id");
    let des_set = des == EncryptionSetState::Set || secure_des == EncryptionSetState::Set;
    let des_unknown =
        des == EncryptionSetState::Unknown || secure_des == EncryptionSetState::Unknown;

    let settings_attr = setting(&block.body, "encryption_settings");
    let settings_block = single_block(&block.body, "encryption_settings");

    match (settings_attr, settings_block) {
        (Err(reason), _) | (_, Err(reason)) => {
            assessment.unchecked.insert(reason);
            return;
        }
        (Ok(Some(_)), Ok(Some(_))) => {
            assessment.unchecked.insert((
                "encryption_settings",
                "encryption_settings appeared as both an attribute and a block",
            ));
            return;
        }
        (Ok(None), Ok(Some(enc))) => {
            assessment.consumed.push(enc);
            match flag(&enc.body, "enabled") {
                Ok(Some((_, false))) if des_set => return,
                Ok(Some((_, false))) if des_unknown => {
                    let key = if des == EncryptionSetState::Unknown {
                        "disk_encryption_set_id"
                    } else {
                        "secure_vm_disk_encryption_set_id"
                    };
                    assessment
                        .unchecked
                        .insert((key, "computed disk encryption set reference is not checked"));
                    return;
                }
                Ok(Some((attr, false))) => {
                    assessment.matches.push(Match {
                        rule: &MANAGED_DISK_NO_CMK,
                        setting: "encryption_settings.enabled",
                        span: span(attr),
                        identity: "encryption_settings.enabled=false".to_owned(),
                    });
                    return;
                }
                Ok(Some((_, true))) => return,
                Err(reason) => {
                    assessment.unchecked.insert(reason);
                    return;
                }
                Ok(None) => {}
            }
            if has_dynamic_block(&enc.body, "disk_encryption_key")
                || has_dynamic_block(&enc.body, "key_encryption_key")
                || enc.body.get_attribute("disk_encryption_key").is_some()
                || enc.body.get_attribute("key_encryption_key").is_some()
            {
                assessment.unchecked.insert((
                    "encryption_settings",
                    "dynamic or attribute-form disk encryption key blocks are not checked",
                ));
                return;
            }
            let has_key_block = enc.body.blocks().any(|child| {
                matches!(
                    child.ident.as_str(),
                    "disk_encryption_key" | "key_encryption_key"
                ) && child.labels.is_empty()
            });
            if has_key_block || des_set {
                return;
            }
            if des_unknown {
                assessment.unchecked.insert((
                    "disk_encryption_set_id",
                    "computed disk encryption set reference is not checked",
                ));
                return;
            }
            assessment.matches.push(Match {
                rule: &MANAGED_DISK_NO_CMK_LOW,
                setting: "encryption_settings",
                span: span(enc),
                identity: "encryption_settings empty".to_owned(),
            });
            return;
        }
        (Ok(Some(attr)), Ok(None)) => {
            let value = unparen(&attr.value);
            if let Some(items) = value.as_array() {
                if items.is_empty() {
                    if des_set {
                        return;
                    }
                    if des_unknown {
                        assessment.unchecked.insert((
                            "disk_encryption_set_id",
                            "computed disk encryption set reference is not checked",
                        ));
                        return;
                    }
                    assessment.matches.push(Match {
                        rule: &MANAGED_DISK_NO_CMK_LOW,
                        setting: "encryption_settings",
                        span: span(attr),
                        identity: "encryption_settings=[]".to_owned(),
                    });
                    return;
                }
                assessment.unchecked.insert((
                    "encryption_settings",
                    "expected encryption_settings as a literal block",
                ));
                return;
            }
            if !value.is_null() {
                assessment.unchecked.insert((
                    "encryption_settings",
                    "expected encryption_settings as a literal block",
                ));
                return;
            }
        }
        (Ok(None), Ok(None)) => {}
    }

    if des_set {
        return;
    }
    if des_unknown {
        let key = if des == EncryptionSetState::Unknown {
            "disk_encryption_set_id"
        } else {
            "secure_vm_disk_encryption_set_id"
        };
        assessment
            .unchecked
            .insert((key, "computed disk encryption set reference is not checked"));
        return;
    }
    assessment.matches.push(Match {
        rule: &MANAGED_DISK_NO_CMK_LOW,
        setting: "encryption_settings",
        span: span(block),
        identity: "encryption_settings unset".to_owned(),
    });
}

fn check_recovery_vault(block: &Block, assessment: &mut Assessment<'_>) {
    // 1. public_network_access_enabled (defaults to true)
    const PUB_KEY: &str = "public_network_access_enabled";
    match flag(&block.body, PUB_KEY) {
        Ok(Some((_, false))) => {}
        Ok(Some((attr, true))) => {
            assessment.matches.push(Match {
                rule: &RECOVERY_VAULT_PUBLIC,
                setting: PUB_KEY,
                span: span(attr),
                identity: format!("{PUB_KEY}=true"),
            });
        }
        Ok(None) => {
            assessment.matches.push(Match {
                rule: &RECOVERY_VAULT_PUBLIC,
                setting: PUB_KEY,
                span: span(block),
                identity: format!("{PUB_KEY} unset"),
            });
        }
        Err(reason) => {
            assessment.unchecked.insert(reason);
        }
    }

    // 2. immutability (defaults to "Disabled")
    check_immutability(block, &RECOVERY_VAULT_IMMUTABLE, assessment);

    // 3. soft_delete_enabled (defaults to true; only explicit false fires)
    const SOFT_KEY: &str = "soft_delete_enabled";
    match flag(&block.body, SOFT_KEY) {
        Ok(Some((attr, false))) => {
            assessment.matches.push(Match {
                rule: &RECOVERY_VAULT_SOFT_DELETE,
                setting: SOFT_KEY,
                span: span(attr),
                identity: format!("{SOFT_KEY}=false"),
            });
        }
        Ok(_) => {}
        Err(reason) => {
            assessment.unchecked.insert(reason);
        }
    }
}

fn check_backup_vault(block: &Block, assessment: &mut Assessment<'_>) {
    // 1. immutability (defaults to "Disabled")
    check_immutability(block, &BACKUP_VAULT_IMMUTABLE, assessment);

    // 2. soft_delete (defaults to "On"; only explicit "Off" fires)
    const SOFT_KEY: &str = "soft_delete";
    match text_setting(&block.body, SOFT_KEY) {
        Ok(None) => {}
        Ok(Some((_, text)))
            if text.eq_ignore_ascii_case("On") || text.eq_ignore_ascii_case("AlwaysOn") => {}
        Ok(Some((attr, text))) if text.eq_ignore_ascii_case("Off") => {
            assessment.matches.push(Match {
                rule: &BACKUP_VAULT_SOFT_DELETE,
                setting: SOFT_KEY,
                span: span(attr),
                identity: format!("{SOFT_KEY}=Off"),
            });
        }
        Ok(Some(_)) => {
            assessment
                .unchecked
                .insert((SOFT_KEY, "unknown soft_delete value for Azure Backup vault"));
        }
        Err(reason) => {
            assessment.unchecked.insert(reason);
        }
    }
}

fn check_immutability(block: &Block, rule: &'static Rule, assessment: &mut Assessment<'_>) {
    const KEY: &str = "immutability";
    match text_setting(&block.body, KEY) {
        Ok(Some((_, text)))
            if text.eq_ignore_ascii_case("Locked") || text.eq_ignore_ascii_case("Unlocked") => {}
        Ok(Some((attr, text))) if text.eq_ignore_ascii_case("Disabled") => {
            assessment.matches.push(Match {
                rule,
                setting: KEY,
                span: span(attr),
                identity: format!("{KEY}=Disabled"),
            });
        }
        Ok(None) => {
            assessment.matches.push(Match {
                rule,
                setting: KEY,
                span: span(block),
                identity: format!("{KEY} unset"),
            });
        }
        Ok(Some(_)) => {
            assessment
                .unchecked
                .insert((KEY, "unknown immutability value for Azure vault"));
        }
        Err(reason) => {
            assessment.unchecked.insert(reason);
        }
    }
}

fn encryption_set_attr(body: &Body, key: &'static str) -> EncryptionSetState {
    match setting(body, key) {
        Ok(None) => EncryptionSetState::Unset,
        Ok(Some(attr)) => {
            let value = unparen(&attr.value);
            if value.is_null() {
                return EncryptionSetState::Unset;
            }
            if let Some(text) = value.as_str() {
                return if text.trim().is_empty() {
                    EncryptionSetState::Unset
                } else {
                    EncryptionSetState::Set
                };
            }
            if is_disk_encryption_set_ref(value) {
                return EncryptionSetState::Set;
            }
            EncryptionSetState::Unknown
        }
        Err(_) => EncryptionSetState::Unknown,
    }
}

fn is_disk_encryption_set_ref(value: &Expression) -> bool {
    if let Some((kind, _, attr)) = direct_resource_attribute(value) {
        return kind == DISK_ENCRYPTION_SET && attr == "id";
    }
    let Expression::Traversal(traversal) = unparen(value) else {
        return false;
    };
    let Some(root) = traversal.expr.as_variable() else {
        return false;
    };
    if root.as_str() != "data" || traversal.operators.len() != 3 {
        return false;
    }
    let attr_at = |index: usize| match traversal.operators[index].value() {
        TraversalOperator::GetAttr(ident) => Some(ident.as_str()),
        _ => None,
    };
    attr_at(0) == Some(DISK_ENCRYPTION_SET) && attr_at(1).is_some() && attr_at(2) == Some("id")
}

fn has_dynamic_block(body: &Body, name: &str) -> bool {
    body.blocks()
        .any(|block| block.ident.as_str() == "dynamic" && label(block, 0) == Some(name))
}

fn single_block<'a>(body: &'a Body, name: &'static str) -> Result<Option<&'a Block>, Unchecked> {
    if has_dynamic_block(body, name) {
        return Err((name, "dynamic Terraform blocks are not checked"));
    }
    let mut found = None;
    for block in body.blocks().filter(|block| block.ident.as_str() == name) {
        if !block.labels.is_empty() {
            return Err((name, "expected an unlabeled block"));
        }
        if found.is_some() {
            return Err((name, "expected at most one block of this type"));
        }
        found = Some(block);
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
    if let Some(boolean) = value.as_bool() {
        return Ok(Some((attr, boolean)));
    }
    if let Some(text) = value.as_str() {
        if text == "true" {
            return Ok(Some((attr, true)));
        }
        if text == "false" {
            return Ok(Some((attr, false)));
        }
    }
    Err((key, "expected a literal boolean"))
}

fn text_setting<'a>(
    body: &'a Body,
    key: &'static str,
) -> Result<Option<(&'a Attribute, &'a str)>, Unchecked> {
    let Some(attr) = setting(body, key)? else {
        return Ok(None);
    };
    let value = unparen(&attr.value);
    if value.is_null() {
        return Ok(None);
    }
    match value.as_str() {
        Some(text) => Ok(Some((attr, text))),
        None => Err((key, "expected a literal string")),
    }
}

fn span<T: Span>(node: &T) -> Range<usize> {
    node.span().unwrap_or(0..0)
}
