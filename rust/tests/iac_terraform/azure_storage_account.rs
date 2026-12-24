use super::{assert_unchecked, scan, write};
use serde_json::{json, Value};

const NET: &str = "tf-azure-storage-network-permissive";
const BLOB_PUB: &str = "tf-azure-storage-public-blob-allowed";
const SMB_VER: &str = "tf-azure-storage-smb-outdated";
const SMB_ENC: &str = "tf-azure-storage-smb-weak-encryption";
const BLOB_SD: &str = "tf-azure-storage-blob-soft-delete-disabled";
const CONT_SD: &str = "tf-azure-storage-container-soft-delete-disabled";
const SHARE_SD: &str = "tf-azure-storage-share-soft-delete-disabled";
const SHARED_KEY: &str = "tf-azure-storage-shared-key-enabled";
const CROSS_TENANT: &str = "tf-azure-storage-cross-tenant-replication";
const TRUSTED: &str = "tf-azure-storage-trusted-services-disabled";

const ACCT: &str = "azurerm_storage_account.s";
const RULES_RES: &str = "azurerm_storage_account_network_rules.r";

const HARDENED: &str = r#"
  public_network_access_enabled = false
  shared_access_key_enabled     = false
  blob_properties {
    delete_retention_policy {
      days = 7
    }
    container_delete_retention_policy {
      days = 7
    }
  }
  share_properties {
    retention_policy {
      days = 7
    }
    smb {
      versions                = ["SMB3.1.1"]
      channel_encryption_type = ["AES-256-GCM"]
    }
  }
"#;

fn run(text: &str) -> (i32, Value) {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "main.tf", text);
    let (exit, result) = scan(dir.path(), &["main.tf"], "--json");
    assert_eq!(result["errors"], json!([]), "{text}\n{result}");
    (exit, result)
}

fn rules_of(result: &Value) -> Vec<(&str, &str, u64)> {
    let mut rows: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["rule"].as_str().unwrap(),
                f["severity"].as_str().unwrap(),
                f["line"].as_u64().unwrap(),
            )
        })
        .collect();
    rows.sort();
    rows
}

fn expect_rules(text: &str, expected: &[(&str, &str)], unchecked: &[(&str, &str)]) {
    let (exit, result) = run(text);
    let got: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (f["rule"].as_str().unwrap(), f["severity"].as_str().unwrap()))
        .collect();
    let mut got_sorted = got.clone();
    got_sorted.sort();
    let mut exp_sorted = expected.to_vec();
    exp_sorted.sort();
    assert_eq!(
        exit,
        if expected.is_empty() { 0 } else { 3 },
        "{text}\n{result}"
    );
    assert_eq!(got_sorted, exp_sorted, "{text}\n{result}");
    assert_unchecked(&result, unchecked);
}

fn raw_acct(body: &str) -> String {
    format!("resource \"azurerm_storage_account\" \"s\" {{\n  name = \"s\"\n{body}\n}}\n")
}

fn acct(body: &str) -> String {
    raw_acct(&format!("  account_tier = \"Standard\"\n{body}"))
}

#[test]
fn hardened_storage_account_is_clean() {
    expect_rules(&acct(HARDENED), &[], &[]);

    // Empty delete_retention_policy / container_delete_retention_policy / retention_policy default to 7 days.
    let empty_policies = acct(
        r#"
  public_network_access_enabled = false
  shared_access_key_enabled     = false
  blob_properties {
    delete_retention_policy {}
    container_delete_retention_policy {}
  }
  share_properties {
    retention_policy {}
    smb {
      versions                = ["SMB3.1.1"]
      channel_encryption_type = ["AES-256-GCM"]
    }
  }
"#,
    );
    expect_rules(&empty_policies, &[], &[]);

    // Network rules with Deny + narrow IP + AzureServices bypass is clean.
    let deny_rules = acct(
        r#"
  shared_access_key_enabled = false
  network_rules {
    default_action = "Deny"
    ip_rules       = ["203.0.113.10"]
    bypass         = ["AzureServices", "Logging"]
  }
  blob_properties {
    delete_retention_policy {}
    container_delete_retention_policy {}
  }
  share_properties {
    retention_policy {}
    smb {
      versions                = ["SMB3.1.1"]
      channel_encryption_type = ["AES-256-GCM"]
    }
  }
"#,
    );
    expect_rules(&deny_rules, &[], &[]);
}

#[test]
fn bare_storage_account_reports_every_unsafe_default() {
    // Omitted `share_properties` keeps Azure's file-share soft-delete default (enabled, 7 days),
    // so a bare Standard StorageV2 account reports 6 findings (not `SHARE_SD`).
    let text = acct("");
    expect_rules(
        &text,
        &[
            (NET, "high"),
            (SMB_VER, "high"),
            (SMB_ENC, "high"),
            (BLOB_SD, "high"),
            (CONT_SD, "high"),
            (SHARED_KEY, "medium"),
        ],
        &[],
    );

    // Omitting the required `account_tier` fails closed to unchecked for file-share checks.
    expect_rules(
        &raw_acct(""),
        &[
            (NET, "high"),
            (BLOB_SD, "high"),
            (CONT_SD, "high"),
            (SHARED_KEY, "medium"),
        ],
        &[(ACCT, "account_tier")],
    );
}

#[test]
fn account_kind_scopes_blob_and_file_share_rules() {
    let blobs_hardened = r#"
  public_network_access_enabled = false
  shared_access_key_enabled     = false
  blob_properties {
    delete_retention_policy {}
    container_delete_retention_policy {}
  }
"#;
    // BlobStorage and BlockBlobStorage do not support Azure Files (share_properties).
    for (kind, tier) in [("BlobStorage", "Standard"), ("BlockBlobStorage", "Premium")] {
        let text = raw_acct(&format!(
            "  account_kind = \"{kind}\"\n  account_tier = \"{tier}\"\n{blobs_hardened}"
        ));
        expect_rules(&text, &[], &[]);
    }

    // Premium StorageV2 (explicit or defaulted kind) cannot hold file shares; provider rejects share_properties.
    for kind_line in ["", "  account_kind = \"StorageV2\"\n"] {
        let text = raw_acct(&format!(
            "{kind_line}  account_tier = \"Premium\"\n  account_replication_type = \"LRS\"\n{blobs_hardened}"
        ));
        expect_rules(&text, &[], &[]);
    }

    // Legacy Storage v1 supports file shares only on Standard with LRS, GRS, or RAGRS.
    for repl in ["ZRS", "GZRS", "RAGZRS"] {
        let text = raw_acct(&format!(
            "  account_kind = \"Storage\"\n  account_tier = \"Standard\"\n  account_replication_type = \"{repl}\"\n{blobs_hardened}"
        ));
        expect_rules(&text, &[], &[]);
    }
    let storage_v1_premium = raw_acct(&format!(
        "  account_kind = \"Storage\"\n  account_tier = \"Premium\"\n  account_replication_type = \"LRS\"\n{blobs_hardened}"
    ));
    expect_rules(&storage_v1_premium, &[], &[]);
    for repl in ["LRS", "GRS", "RAGRS"] {
        let text = raw_acct(&format!(
            "  account_kind = \"Storage\"\n  account_tier = \"Standard\"\n  account_replication_type = \"{repl}\"\n{blobs_hardened}"
        ));
        expect_rules(&text, &[(SMB_VER, "high"), (SMB_ENC, "high")], &[]);
    }
    for bad_repl in ["var.repl", "\"INVALID\"", "null"] {
        let text = raw_acct(&format!(
            "  account_kind = \"Storage\"\n  account_tier = \"Standard\"\n  account_replication_type = {bad_repl}\n{blobs_hardened}"
        ));
        expect_rules(&text, &[], &[(ACCT, "account_replication_type")]);
    }
    let storage_v1_missing_repl = raw_acct(&format!(
        "  account_kind = \"Storage\"\n  account_tier = \"Standard\"\n{blobs_hardened}"
    ));
    expect_rules(
        &storage_v1_missing_repl,
        &[],
        &[(ACCT, "account_replication_type")],
    );

    // Unknown, computed, null, or omitted account_tier fails closed to unchecked (never clean, no false share findings).
    for kind_line in ["", "  account_kind = \"Storage\"\n"] {
        for bad_tier in ["var.tier", "\"Gold\"", "null"] {
            let text = raw_acct(&format!(
                "{kind_line}  account_tier = {bad_tier}\n{blobs_hardened}"
            ));
            expect_rules(&text, &[], &[(ACCT, "account_tier")]);
        }
        let missing_tier = raw_acct(&format!("{kind_line}{blobs_hardened}"));
        expect_rules(&missing_tier, &[], &[(ACCT, "account_tier")]);
    }

    // FileStorage does not support blob_properties, and supports file shares in Premium tier.
    let file_only = raw_acct(
        r#"
  account_kind                  = "FileStorage"
  account_tier                  = "Premium"
  public_network_access_enabled = false
  shared_access_key_enabled     = false
  share_properties {
    retention_policy {
      days = 5
    }
    smb {
      versions                = ["SMB3.1.1"]
      channel_encryption_type = ["AES-256-GCM"]
    }
  }
"#,
    );
    expect_rules(&file_only, &[], &[]);

    let file_only_omitted_share = raw_acct(
        r#"
  account_kind                  = "FileStorage"
  account_tier                  = "Premium"
  public_network_access_enabled = false
  shared_access_key_enabled     = false
"#,
    );
    expect_rules(
        &file_only_omitted_share,
        &[(SMB_VER, "high"), (SMB_ENC, "high")],
        &[],
    );

    // Unknown or computed account_kind fails closed to unchecked without false-reporting missing blocks.
    for kind in ["\"UnknownKind\"", "var.kind"] {
        let text = acct(&format!(
            "  account_kind = {kind}\n  public_network_access_enabled = false\n  shared_access_key_enabled = false\n"
        ));
        expect_rules(&text, &[], &[(ACCT, "account_kind")]);
    }
}

#[test]
fn network_rules_inline_and_standalone_variants() {
    let base_ok = r#"
  shared_access_key_enabled = false
  blob_properties {
    delete_retention_policy {}
    container_delete_retention_policy {}
  }
  share_properties {
    retention_policy {}
    smb {
      versions                = ["SMB3.1.1"]
      channel_encryption_type = ["AES-256-GCM"]
    }
  }
"#;
    // Inline default_action = "Allow" anchors on network_rules block.
    let inline_allow = acct(&format!(
        "{base_ok}\n  network_rules {{\n    default_action = \"Allow\"\n  }}"
    ));
    let (_, res) = run(&inline_allow);
    let rows = rules_of(&res);
    assert_eq!(rows.len(), 1, "{res}");
    assert_eq!(rows[0].0, NET);
    assert_eq!(rows[0].1, "high");

    // Inline Deny with 0.0.0.0/0 or wide /7 CIDR is reported at ip_rules.
    for wide in ["0.0.0.0/0", "1.0.0.0/7", "::/0", "2000::/3"] {
        let text = acct(&format!(
            "{base_ok}\n  network_rules {{\n    default_action = \"Deny\"\n    ip_rules = [\"{wide}\"]\n  }}"
        ));
        expect_rules(&text, &[(NET, "high")], &[]);
    }

    // Inline Deny with invalid / malformed / computed ip_rules is unchecked.
    for bad in [
        "[\"not-an-ip\"]",
        "[\"0.0.0.0/33\"]",
        "[\"0.0.0.0/00\"]",
        "[\"0.0.0.0\"]",
        "var.ips",
    ] {
        let text = acct(&format!(
            "{base_ok}\n  network_rules {{\n    default_action = \"Deny\"\n    ip_rules = {bad}\n  }}"
        ));
        expect_rules(&text, &[], &[(ACCT, "ip_rules")]);
    }

    // Explicit public_network_access_enabled = true anchors on that attribute.
    let explicit_pub = acct(&format!(
        "{base_ok}\n  public_network_access_enabled = true"
    ));
    let (_, res) = run(&explicit_pub);
    let line = explicit_pub
        .lines()
        .position(|l| l.contains("public_network_access_enabled"))
        .unwrap() as u64
        + 1;
    assert_eq!(rules_of(&res), [(NET, "high", line)]);

    // Standalone Deny clears the account; standalone Allow / 0.0.0.0/0 reports on the standalone resource.
    for target in [
        "storage_account_id = azurerm_storage_account.s.id",
        "storage_account_name = azurerm_storage_account.s.name",
    ] {
        let deny = acct(base_ok)
            + &format!(
                "resource \"azurerm_storage_account_network_rules\" \"r\" {{\n  {target}\n  default_action = \"Deny\"\n  ip_rules = [\"203.0.113.5\"]\n}}\n"
            );
        expect_rules(&deny, &[], &[]);

        let allow = acct(base_ok)
            + &format!(
                "resource \"azurerm_storage_account_network_rules\" \"r\" {{\n  {target}\n  default_action = \"Allow\"\n}}\n"
            );
        expect_rules(&allow, &[(NET, "high")], &[]);
    }

    // Standalone Deny targeting another account clears only that account, never `s`.
    for target in [
        "storage_account_id = azurerm_storage_account.other.id",
        "storage_account_name = azurerm_storage_account.other.name",
    ] {
        let two_accounts = acct(base_ok)
            + &format!(
                "resource \"azurerm_storage_account\" \"other\" {{\n  name = \"other\"\n  account_tier = \"Standard\"\n{base_ok}\n}}\n"
            )
            + &format!(
                "resource \"azurerm_storage_account_network_rules\" \"r\" {{\n  {target}\n  default_action = \"Deny\"\n  ip_rules = [\"203.0.113.5\"]\n}}\n"
            );
        let (exit, res) = run(&two_accounts);
        assert_eq!(exit, 3, "{two_accounts}\n{res}");
        let findings = res["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 1, "{two_accounts}\n{res}");
        assert_eq!(findings[0]["rule"], NET);
        assert_eq!(findings[0]["object"], ACCT);
        assert_unchecked(&res, &[]);
    }

    // Standalone wide IP rule with Deny still reports.
    let wide_standalone = acct(base_ok)
        + "resource \"azurerm_storage_account_network_rules\" \"r\" {\n  storage_account_id = azurerm_storage_account.s.id\n  default_action = \"Deny\"\n  ip_rules = [\"0.0.0.0/0\"]\n}\n";
    expect_rules(&wide_standalone, &[(NET, "high")], &[]);

    // Expanded standalone network rules never clear the account and leave network_rules unchecked.
    let expanded_rules = acct(base_ok)
        + "resource \"azurerm_storage_account_network_rules\" \"r\" {\n  count = 0\n  storage_account_id = azurerm_storage_account.s.id\n  default_action = \"Deny\"\n}\n";
    expect_rules(
        &expanded_rules,
        &[],
        &[(ACCT, "network_rules"), (RULES_RES, "count")],
    );

    // An unreadable standalone rule beside a valid denying rule still leaves network_rules unchecked.
    let mixed_standalone = acct(base_ok)
        + "resource \"azurerm_storage_account_network_rules\" \"r1\" {\n  storage_account_id = var.account_id\n  default_action = \"Deny\"\n}\n"
        + "resource \"azurerm_storage_account_network_rules\" \"r2\" {\n  storage_account_id = azurerm_storage_account.s.id\n  default_action = \"Deny\"\n}\n";
    expect_rules(&mixed_standalone, &[], &[(ACCT, "network_rules")]);

    // Trusted Microsoft services bypass check (inline and standalone).
    for bypass in ["[\"None\"]", "[\"Metrics\"]", "[\"Logging\", \"Metrics\"]"] {
        let inline = acct(&format!(
            "{base_ok}\n  network_rules {{\n    default_action = \"Deny\"\n    bypass = {bypass}\n  }}"
        ));
        expect_rules(&inline, &[(TRUSTED, "medium")], &[]);

        let standalone = acct(base_ok)
            + &format!(
                "resource \"azurerm_storage_account_network_rules\" \"r\" {{\n  storage_account_id = azurerm_storage_account.s.id\n  default_action = \"Deny\"\n  bypass = {bypass}\n}}\n"
            );
        expect_rules(&standalone, &[(TRUSTED, "medium")], &[]);
    }

    // Invalid or computed bypass is unchecked.
    for bad in ["[\"Unknown\"]", "var.bypass"] {
        let text = acct(&format!(
            "{base_ok}\n  network_rules {{\n    default_action = \"Deny\"\n    bypass = {bad}\n  }}"
        ));
        expect_rules(&text, &[], &[(ACCT, "bypass")]);
    }
}

#[test]
fn smb_versions_and_channel_encryption_variants() {
    let base = r#"
  public_network_access_enabled = false
  shared_access_key_enabled     = false
  blob_properties {
    delete_retention_policy {}
    container_delete_retention_policy {}
  }
"#;
    // Empty share_properties (missing smb and retention_policy)
    expect_rules(
        &acct(&format!("{base}\n  share_properties {{}}")),
        &[(SMB_VER, "high"), (SMB_ENC, "high"), (SHARE_SD, "high")],
        &[],
    );

    // Empty smb block
    expect_rules(
        &acct(&format!(
            "{base}\n  share_properties {{\n    retention_policy {{}}\n    smb {{}}\n  }}"
        )),
        &[(SMB_VER, "high"), (SMB_ENC, "high")],
        &[],
    );

    // Outdated or empty SMB versions
    for bad_ver in [
        "[]",
        "[\"SMB2.1\", \"SMB3.0\"]",
        "[\"SMB3.1.1\", \"SMB2.1\"]",
        "[\"SMB3.0\"]",
    ] {
        let text = acct(&format!(
            "{base}\n  share_properties {{\n    retention_policy {{}}\n    smb {{\n      versions = {bad_ver}\n      channel_encryption_type = [\"AES-256-GCM\"]\n    }}\n  }}"
        ));
        expect_rules(&text, &[(SMB_VER, "high")], &[]);
    }

    // Weak or empty SMB channel encryption
    for bad_enc in [
        "[]",
        "[\"AES-128-CCM\", \"AES-128-GCM\"]",
        "[\"AES-256-GCM\", \"AES-128-CCM\"]",
        "[\"AES-128-GCM\"]",
    ] {
        let text = acct(&format!(
            "{base}\n  share_properties {{\n    retention_policy {{}}\n    smb {{\n      versions = [\"SMB3.1.1\"]\n      channel_encryption_type = {bad_enc}\n    }}\n  }}"
        ));
        expect_rules(&text, &[(SMB_ENC, "high")], &[]);
    }

    // Unknown or computed SMB values stay unchecked.
    let unclear = acct(&format!(
        "{base}\n  share_properties {{\n    retention_policy {{}}\n    smb {{\n      versions = [\"SMB9\"]\n      channel_encryption_type = var.enc\n    }}\n  }}"
    ));
    expect_rules(
        &unclear,
        &[],
        &[(ACCT, "channel_encryption_type"), (ACCT, "versions")],
    );
}

#[test]
fn soft_delete_retention_policies_variants() {
    let base = r#"
  public_network_access_enabled = false
  shared_access_key_enabled     = false
  share_properties {
    retention_policy {}
    smb {
      versions                = ["SMB3.1.1"]
      channel_encryption_type = ["AES-256-GCM"]
    }
  }
"#;
    // Empty blob_properties reports both blob and container soft delete on blob_properties line.
    expect_rules(
        &acct(&format!("{base}\n  blob_properties {{}}")),
        &[(BLOB_SD, "high"), (CONT_SD, "high")],
        &[],
    );

    // Retention < 7 days reports finding; >= 7 is clean.
    for days in ["0", "5", "6", "\"5\""] {
        let text = acct(&format!(
            "{base}\n  blob_properties {{\n    delete_retention_policy {{ days = {days} }}\n    container_delete_retention_policy {{ days = 7 }}\n  }}"
        ));
        expect_rules(&text, &[(BLOB_SD, "high")], &[]);

        let text = acct(&format!(
            "{base}\n  blob_properties {{\n    delete_retention_policy {{ days = 7 }}\n    container_delete_retention_policy {{ days = {days} }}\n  }}"
        ));
        expect_rules(&text, &[(CONT_SD, "high")], &[]);
    }

    // Omitted share_properties keeps Azure's file-share soft-delete default (7 days), so only SMB fires.
    let share_omitted = acct(
        r#"
  public_network_access_enabled = false
  shared_access_key_enabled     = false
  blob_properties {
    delete_retention_policy {}
    container_delete_retention_policy {}
  }
"#,
    );
    expect_rules(&share_omitted, &[(SMB_VER, "high"), (SMB_ENC, "high")], &[]);

    // Present share_properties without retention_policy disables file-share soft delete and reports SHARE_SD.
    let share_present_no_retention = acct(
        r#"
  public_network_access_enabled = false
  shared_access_key_enabled     = false
  blob_properties {
    delete_retention_policy {}
    container_delete_retention_policy {}
  }
  share_properties {
    smb {
      versions                = ["SMB3.1.1"]
      channel_encryption_type = ["AES-256-GCM"]
    }
  }
"#,
    );
    expect_rules(&share_present_no_retention, &[(SHARE_SD, "high")], &[]);

    // File share retention_policy with days = 0 reports; days = 1 is clean.
    let share_zero = acct(
        r#"
  public_network_access_enabled = false
  shared_access_key_enabled     = false
  blob_properties {
    delete_retention_policy {}
    container_delete_retention_policy {}
  }
  share_properties {
    retention_policy { days = 0 }
    smb {
      versions                = ["SMB3.1.1"]
      channel_encryption_type = ["AES-256-GCM"]
    }
  }
"#,
    );
    expect_rules(&share_zero, &[(SHARE_SD, "high")], &[]);

    let share_one = acct(
        r#"
  public_network_access_enabled = false
  shared_access_key_enabled     = false
  blob_properties {
    delete_retention_policy {}
    container_delete_retention_policy {}
  }
  share_properties {
    retention_policy { days = 1 }
    smb {
      versions                = ["SMB3.1.1"]
      channel_encryption_type = ["AES-256-GCM"]
    }
  }
"#,
    );
    expect_rules(&share_one, &[], &[]);

    // Non-literal, float, or negative days stays unchecked.
    for bad in ["var.days", "3.5", "\"-1\"", "-5"] {
        let text = acct(&format!(
            "{base}\n  blob_properties {{\n    delete_retention_policy {{ days = {bad} }}\n    container_delete_retention_policy {{ days = 7 }}\n  }}"
        ));
        expect_rules(&text, &[], &[(ACCT, "days")]);
    }
}

#[test]
fn explicit_public_blob_shared_key_and_cross_tenant_flags() {
    // Public blob access only when explicit true and public network access is not false.
    let base_deny = r#"
  shared_access_key_enabled = false
  network_rules {
    default_action = "Deny"
  }
  blob_properties {
    delete_retention_policy {}
    container_delete_retention_policy {}
  }
  share_properties {
    retention_policy {}
    smb {
      versions                = ["SMB3.1.1"]
      channel_encryption_type = ["AES-256-GCM"]
    }
  }
"#;
    for key in [
        "allow_blob_public_access",
        "allow_nested_items_to_be_public",
    ] {
        expect_rules(
            &acct(&format!("{base_deny}\n  {key} = true")),
            &[(BLOB_PUB, "high")],
            &[],
        );
        expect_rules(&acct(&format!("{base_deny}\n  {key} = false")), &[], &[]);
        expect_rules(
            &acct(&format!("{base_deny}\n  {key} = var.pub")),
            &[],
            &[(ACCT, key)],
        );
    }

    // Explicit shared_access_key_enabled = true and cross_tenant_replication_enabled = true.
    let both = acct(&format!(
        "{base_deny}\n  cross_tenant_replication_enabled = true"
    ));
    expect_rules(&both, &[(CROSS_TENANT, "medium")], &[]);

    let shared_true = acct(
        r#"
  public_network_access_enabled = false
  shared_access_key_enabled     = true
  blob_properties {
    delete_retention_policy {}
    container_delete_retention_policy {}
  }
  share_properties {
    retention_policy {}
    smb {
      versions                = ["SMB3.1.1"]
      channel_encryption_type = ["AES-256-GCM"]
    }
  }
"#,
    );
    expect_rules(&shared_true, &[(SHARED_KEY, "medium")], &[]);
}

#[test]
fn dynamic_duplicate_and_provider_shapes_are_unchecked() {
    let dyn_blocks = acct(
        r#"
  public_network_access_enabled = false
  shared_access_key_enabled     = false
  dynamic "blob_properties" {
    for_each = [1]
    content {}
  }
  dynamic "share_properties" {
    for_each = [1]
    content {}
  }
"#,
    );
    expect_rules(
        &dyn_blocks,
        &[],
        &[
            (ACCT, "blob_properties"),
            (ACCT, "share_properties"),
            (
                "azurerm_storage_account.s.dynamic.blob_properties",
                "dynamic",
            ),
            ("azurerm_storage_account.s.content", "content"),
            (
                "azurerm_storage_account.s.dynamic.share_properties",
                "dynamic",
            ),
            ("azurerm_storage_account.s.content", "content"),
        ],
    );

    // Foreign provider or expansion stays unchecked for both account and standalone network rules.
    for extra in ["count = 2", "for_each = var.xs", "provider = google"] {
        let key = extra.split(' ').next().unwrap();
        expect_rules(&acct(extra), &[], &[(ACCT, key)]);
        let standalone = format!(
            "resource \"azurerm_storage_account_network_rules\" \"r\" {{\n  default_action = \"Allow\"\n  {extra}\n}}\n"
        );
        expect_rules(&standalone, &[], &[(RULES_RES, key)]);
    }
}

#[test]
fn storage_account_rules_are_in_the_sarif_catalogue_with_plain_messages() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "main.tf",
        "resource \"azurerm_storage_account\" \"s\" {}\n",
    );
    let (_, sarif) = scan(dir.path(), &["main.tf"], "--sarif");
    let expected = [
        NET,
        BLOB_PUB,
        SMB_VER,
        SMB_ENC,
        BLOB_SD,
        CONT_SD,
        SHARE_SD,
        SHARED_KEY,
        CROSS_TENANT,
        TRUSTED,
    ];
    let rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    let mut found = Vec::new();
    for rule in rules {
        let id = rule["id"].as_str().unwrap();
        if expected.contains(&id) {
            found.push(id);
            let msg = rule["shortDescription"]["text"].as_str().unwrap();
            assert!(
                !msg.contains("tf-azure-"),
                "rule id leaked in message: {msg}"
            );
            assert!(msg.len() > 40, "message too short: {msg}");
        }
    }
    assert_eq!(found, expected);
}
