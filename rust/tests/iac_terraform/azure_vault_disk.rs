use super::{scan, write};
use serde_json::Value;
use std::collections::BTreeSet;
use tempfile::TempDir;

const KV_PURGE: &str = "tf-azure-key-vault-purge-protection-disabled";
const KV_EXP: &str = "tf-azure-key-vault-expiration-not-set";
const DISK_ENC: &str = "tf-azure-managed-disk-no-cmk";
const RSV_PUBLIC: &str = "tf-azure-recovery-vault-public-network";
const RSV_IMMUT: &str = "tf-azure-recovery-vault-not-immutable";
const RSV_SOFT: &str = "tf-azure-recovery-vault-soft-delete-disabled";
const BV_IMMUT: &str = "tf-azure-backup-vault-not-immutable";
const BV_SOFT: &str = "tf-azure-backup-vault-soft-delete-disabled";

fn rules(result: &Value) -> Vec<(String, String, usize)> {
    result["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .map(|f| {
            (
                f["rule"].as_str().expect("rule").to_owned(),
                f["severity"].as_str().expect("severity").to_owned(),
                f["line"].as_u64().expect("line") as usize,
            )
        })
        .collect()
}

fn unchecked(result: &Value) -> Vec<(String, String)> {
    result["unchecked"]
        .as_array()
        .expect("unchecked")
        .iter()
        .map(|row| {
            (
                row["object"].as_str().expect("object").to_owned(),
                row["value"].as_str().expect("value").to_owned(),
            )
        })
        .collect()
}

fn expect_rules(tf: &str, expected: &[(&str, &str)], expected_unchecked: &[(&str, &str)]) {
    let dir = TempDir::new().expect("tempdir");
    write(dir.path(), "main.tf", tf);
    let (code, result) = scan(dir.path(), &["."], "--json");
    let expected_code = if !expected.is_empty() { 3 } else { 0 };
    assert_eq!(code, expected_code, "exit code for:\n{tf}\n{result}");
    if expected.is_empty() && !expected_unchecked.is_empty() {
        assert_eq!(
            result["status"], "incomplete",
            "status for:\n{tf}\n{result}"
        );
    }
    let got: Vec<(String, String)> = rules(&result).into_iter().map(|(r, s, _)| (r, s)).collect();
    let want: Vec<(String, String)> = expected
        .iter()
        .map(|(r, s)| ((*r).to_owned(), (*s).to_owned()))
        .collect();
    assert_eq!(got, want, "findings for:\n{tf}\n{result}");
    let got_u: BTreeSet<_> = unchecked(&result).into_iter().collect();
    let want_u: BTreeSet<_> = expected_unchecked
        .iter()
        .map(|(o, v)| ((*o).to_owned(), (*v).to_owned()))
        .collect();
    assert_eq!(got_u, want_u, "unchecked for:\n{tf}\n{result}");
}

#[test]
fn key_vault_purge_protection_and_expiration() {
    expect_rules(
        r#"
resource "azurerm_key_vault" "kv" {
  name                     = "kv1"
  purge_protection_enabled = true
}
"#,
        &[],
        &[],
    );
    expect_rules(
        r#"
resource "azurerm_key_vault" "kv" {
  name                     = "kv1"
  purge_protection_enabled = false
}
"#,
        &[(KV_PURGE, "high")],
        &[],
    );
    expect_rules(
        r#"
resource "azurerm_key_vault" "kv" {
  name = "kv1"
}
"#,
        &[(KV_PURGE, "high")],
        &[],
    );
    expect_rules(
        r#"
resource "azurerm_key_vault" "kv" {
  name                     = "kv1"
  purge_protection_enabled = var.purge
}
"#,
        &[],
        &[("azurerm_key_vault.kv", "purge_protection_enabled")],
    );

    // Key Vault key and secret expiration_date
    for kind in ["azurerm_key_vault_key", "azurerm_key_vault_secret"] {
        let ok = format!(
            "resource \"{kind}\" \"item\" {{\n  expiration_date = \"2027-01-01T00:00:00Z\"\n}}\n"
        );
        expect_rules(&ok, &[], &[]);

        for bad in [
            "",
            "  expiration_date = null\n",
            "  expiration_date = \"\"\n",
        ] {
            let tf = format!("resource \"{kind}\" \"item\" {{\n{bad}}}\n");
            expect_rules(&tf, &[(KV_EXP, "medium")], &[]);
        }

        let computed =
            format!("resource \"{kind}\" \"item\" {{\n  expiration_date = var.exp\n}}\n");
        expect_rules(
            &computed,
            &[],
            &[(&format!("{kind}.item"), "expiration_date")],
        );
        let template =
            format!("resource \"{kind}\" \"item\" {{\n  expiration_date = \"${{var.exp}}\"\n}}\n");
        expect_rules(
            &template,
            &[],
            &[(&format!("{kind}.item"), "expiration_date")],
        );
    }

    // Key Vault key rotation_policy.expire_after satisfies key expiration; computed/dynamic fails closed
    expect_rules(
        r#"
resource "azurerm_key_vault_key" "k" {
  rotation_policy {
    expire_after = "P90D"
  }
}
"#,
        &[],
        &[],
    );
    expect_rules(
        r#"
resource "azurerm_key_vault_key" "k" {
  rotation_policy {
    notify_before_expiry = "P29D"
  }
}
"#,
        &[(KV_EXP, "medium")],
        &[],
    );
    expect_rules(
        r#"
resource "azurerm_key_vault_key" "k" {
  rotation_policy {
    expire_after = var.exp
  }
}
"#,
        &[],
        &[("azurerm_key_vault_key.k", "expire_after")],
    );
    expect_rules(
        r#"
resource "azurerm_key_vault_key" "k" {
  expiration_date = var.date
  rotation_policy {
    expire_after = var.exp
  }
}
"#,
        &[],
        &[
            ("azurerm_key_vault_key.k", "expiration_date"),
            ("azurerm_key_vault_key.k", "expire_after"),
        ],
    );
    expect_rules(
        r#"
resource "azurerm_key_vault_key" "k" {
  dynamic "rotation_policy" {
    for_each = var.rot
    content {}
  }
}
"#,
        &[],
        &[
            ("azurerm_key_vault_key.k", "rotation_policy"),
            ("azurerm_key_vault_key.k.dynamic.rotation_policy", "dynamic"),
            ("azurerm_key_vault_key.k.content", "content"),
        ],
    );
    expect_rules(
        r#"
resource "azurerm_key_vault_key" "k" {
  rotation_policy = var.rot
}
"#,
        &[],
        &[("azurerm_key_vault_key.k", "rotation_policy")],
    );
}

#[test]
fn managed_disk_encryption_variants() {
    let disk = |body: &str| format!("resource \"azurerm_managed_disk\" \"d\" {{\n{body}\n}}\n");

    // Clean forms: DES id, secure VM DES id, data DES id, literal DES id, legacy enabled=true, key blocks
    for ok in [
        "  disk_encryption_set_id = azurerm_disk_encryption_set.des.id",
        "  secure_vm_disk_encryption_set_id = data.azurerm_disk_encryption_set.des.id",
        "  disk_encryption_set_id = \"/subscriptions/0/resourceGroups/rg/providers/Microsoft.Compute/diskEncryptionSets/des\"",
        "  encryption_settings {\n    enabled = true\n  }",
        "  encryption_settings {\n    disk_encryption_key {\n      secret_url = \"u\"\n      source_vault_id = \"v\"\n    }\n  }",
        "  encryption_settings {\n    key_encryption_key {\n      key_url = \"u\"\n      source_vault_id = \"v\"\n    }\n  }",
        "  disk_encryption_set_id = azurerm_disk_encryption_set.des.id\n  encryption_settings {}",
        "  disk_encryption_set_id = azurerm_disk_encryption_set.des.id\n  encryption_settings = []",
        "  disk_encryption_set_id = azurerm_disk_encryption_set.des.id\n  encryption_settings {\n    enabled = false\n  }",
    ] {
        expect_rules(&disk(ok), &[], &[]);
    }

    // Explicit enabled=false without a Disk Encryption Set stays medium
    expect_rules(
        &disk("  encryption_settings {\n    enabled = false\n  }"),
        &[(DISK_ENC, "medium")],
        &[],
    );

    // Omitted, null, or empty encryption_settings without a Disk Encryption Set are low
    for low_case in [
        "",
        "  disk_encryption_set_id = null",
        "  disk_encryption_set_id = \"\"",
        "  encryption_settings {}",
        "  encryption_settings = []",
        "  encryption_settings = null",
    ] {
        expect_rules(&disk(low_case), &[(DISK_ENC, "low")], &[]);
    }

    // Fail-closed unchecked forms: computed DES id, wrong-type .id ref, computed enabled, dynamic block, duplicate block, attr+block
    expect_rules(
        &disk("  disk_encryption_set_id = var.des_id"),
        &[],
        &[("azurerm_managed_disk.d", "disk_encryption_set_id")],
    );
    expect_rules(
        &disk(
            "  disk_encryption_set_id = var.des_id\n  encryption_settings {\n    enabled = false\n  }",
        ),
        &[],
        &[("azurerm_managed_disk.d", "disk_encryption_set_id")],
    );
    expect_rules(
        &disk(
            "  secure_vm_disk_encryption_set_id = var.sdes_id\n  encryption_settings {\n    enabled = false\n  }",
        ),
        &[],
        &[("azurerm_managed_disk.d", "secure_vm_disk_encryption_set_id")],
    );
    expect_rules(
        &disk("  disk_encryption_set_id = azurerm_key_vault.kv.id"),
        &[],
        &[("azurerm_managed_disk.d", "disk_encryption_set_id")],
    );
    expect_rules(
        &disk("  disk_encryption_set_id = data.azurerm_key_vault.kv.id"),
        &[],
        &[("azurerm_managed_disk.d", "disk_encryption_set_id")],
    );
    expect_rules(
        &disk("  secure_vm_disk_encryption_set_id = var.sdes_id"),
        &[],
        &[("azurerm_managed_disk.d", "secure_vm_disk_encryption_set_id")],
    );
    expect_rules(
        &disk("  encryption_settings {\n    enabled = var.enc\n  }"),
        &[],
        &[("azurerm_managed_disk.d", "enabled")],
    );
    expect_rules(
        &disk("  encryption_settings {\n    dynamic \"disk_encryption_key\" {\n      for_each = var.k\n      content {}\n    }\n  }"),
        &[],
        &[("azurerm_managed_disk.d", "encryption_settings")],
    );
    expect_rules(
        &disk("  dynamic \"encryption_settings\" {\n    for_each = var.e\n    content {}\n  }"),
        &[],
        &[
            ("azurerm_managed_disk.d", "encryption_settings"),
            (
                "azurerm_managed_disk.d.dynamic.encryption_settings",
                "dynamic",
            ),
            ("azurerm_managed_disk.d.content", "content"),
        ],
    );
    expect_rules(
        &disk("  encryption_settings = var.enc"),
        &[],
        &[("azurerm_managed_disk.d", "encryption_settings")],
    );
    expect_rules(
        &disk("  encryption_settings = [{}]"),
        &[],
        &[("azurerm_managed_disk.d", "encryption_settings")],
    );
    expect_rules(
        &disk("  encryption_settings {\n    disk_encryption_key = var.k\n  }"),
        &[],
        &[("azurerm_managed_disk.d", "encryption_settings")],
    );
    expect_rules(
        &disk("  encryption_settings {}\n  encryption_settings {}"),
        &[],
        &[
            ("azurerm_managed_disk.d", "encryption_settings"),
            (
                "azurerm_managed_disk.d.encryption_settings",
                "encryption_settings",
            ),
        ],
    );
    expect_rules(
        &disk("  disk_encryption_set_id = local.des"),
        &[],
        &[("azurerm_managed_disk.d", "disk_encryption_set_id")],
    );
}

#[test]
fn recovery_services_and_backup_vault_hardening() {
    // Recovery Services Vault: hardened
    for imm in ["Locked", "Unlocked"] {
        let tf = format!(
            r#"
resource "azurerm_recovery_services_vault" "v" {{
  public_network_access_enabled = false
  immutability                  = "{imm}"
}}
"#
        );
        expect_rules(&tf, &[], &[]);
    }
    expect_rules(
        r#"
resource "azurerm_recovery_services_vault" "v" {
  public_network_access_enabled = false
  immutability                  = "Locked"
  soft_delete_enabled           = true
}
"#,
        &[],
        &[],
    );

    // Recovery Services Vault: all defaults unset -> public network + immutability (soft_delete defaults true)
    expect_rules(
        "resource \"azurerm_recovery_services_vault\" \"v\" {}\n",
        &[(RSV_PUBLIC, "high"), (RSV_IMMUT, "high")],
        &[],
    );

    // Recovery Services Vault: all three explicitly disabled/exposed
    expect_rules(
        r#"
resource "azurerm_recovery_services_vault" "v" {
  public_network_access_enabled = true
  immutability                  = "Disabled"
  soft_delete_enabled           = false
}
"#,
        &[
            (RSV_PUBLIC, "high"),
            (RSV_IMMUT, "high"),
            (RSV_SOFT, "high"),
        ],
        &[],
    );

    // Recovery Services Vault: unknown/computed values -> unchecked
    expect_rules(
        r#"
resource "azurerm_recovery_services_vault" "v" {
  public_network_access_enabled = var.pub
  immutability                  = "CustomMode"
  soft_delete_enabled           = var.soft
}
"#,
        &[],
        &[
            ("azurerm_recovery_services_vault.v", "immutability"),
            (
                "azurerm_recovery_services_vault.v",
                "public_network_access_enabled",
            ),
            ("azurerm_recovery_services_vault.v", "soft_delete_enabled"),
        ],
    );

    // Backup Vault: hardened
    for (imm, soft) in [
        ("Locked", ""),
        ("Unlocked", "  soft_delete = \"On\"\n"),
        ("Locked", "  soft_delete = \"AlwaysOn\"\n"),
    ] {
        let tf = format!(
            "resource \"azurerm_data_protection_backup_vault\" \"b\" {{\n  immutability = \"{imm}\"\n{soft}}}\n"
        );
        expect_rules(&tf, &[], &[]);
    }

    // Backup Vault: defaults unset -> immutability only (soft_delete defaults On)
    expect_rules(
        "resource \"azurerm_data_protection_backup_vault\" \"b\" {}\n",
        &[(BV_IMMUT, "high")],
        &[],
    );

    // Backup Vault: explicit Disabled + off (case-insensitive)
    expect_rules(
        r#"
resource "azurerm_data_protection_backup_vault" "b" {
  immutability = "Disabled"
  soft_delete  = "off"
}
"#,
        &[(BV_IMMUT, "high"), (BV_SOFT, "high")],
        &[],
    );

    // Backup Vault: unknown soft_delete / computed immutability -> unchecked
    expect_rules(
        r#"
resource "azurerm_data_protection_backup_vault" "b" {
  immutability = var.imm
  soft_delete  = "Maybe"
}
"#,
        &[],
        &[
            ("azurerm_data_protection_backup_vault.b", "immutability"),
            ("azurerm_data_protection_backup_vault.b", "soft_delete"),
        ],
    );

    // Explicit null values match omitted defaults (soft_delete stays clean; immutability fires)
    expect_rules(
        r#"
resource "azurerm_recovery_services_vault" "v" {
  public_network_access_enabled = false
  immutability                  = "Locked"
  soft_delete_enabled           = null
}
"#,
        &[],
        &[],
    );
    expect_rules(
        r#"
resource "azurerm_data_protection_backup_vault" "b" {
  immutability = "Locked"
  soft_delete  = null
}
"#,
        &[],
        &[],
    );
}

#[test]
fn vault_disk_provider_expansion_and_sarif_catalogue() {
    // Expanded count / for_each and foreign provider stay unchecked
    expect_rules(
        r#"
resource "azurerm_key_vault" "kv" {
  count = 1
}
"#,
        &[],
        &[("azurerm_key_vault.kv", "count")],
    );
    expect_rules(
        r#"
terraform {
  required_providers {
    azurerm = { source = "fork/azurerm" }
  }
}
resource "azurerm_key_vault" "kv" {}
"#,
        &[],
        &[
            ("terraform", "terraform"),
            ("required_providers", "required_providers"),
            ("azurerm_key_vault.kv", "provider"),
        ],
    );

    // Verify all 8 rules are in SARIF catalogue with plain-English messages
    let dir = TempDir::new().expect("tempdir");
    write(
        dir.path(),
        "main.tf",
        "resource \"azurerm_key_vault\" \"kv\" {}\n",
    );
    let (code, sarif) = scan(dir.path(), &["."], "--sarif");
    assert_eq!(code, 3);
    let sarif_rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .expect("sarif rules");
    let ids: BTreeSet<&str> = sarif_rules
        .iter()
        .filter_map(|r| r["id"].as_str())
        .collect();
    for expected in [
        KV_PURGE, KV_EXP, DISK_ENC, RSV_PUBLIC, RSV_IMMUT, RSV_SOFT, BV_IMMUT, BV_SOFT,
    ] {
        assert!(ids.contains(expected), "missing SARIF rule {expected}");
        let entry = sarif_rules
            .iter()
            .find(|r| r["id"].as_str() == Some(expected))
            .unwrap();
        let text = entry["shortDescription"]["text"].as_str().unwrap();
        assert!(
            !text.contains(expected),
            "rule ID leaked in message: {text}"
        );
        assert!(text.len() > 40, "message too terse: {text}");
    }
}
