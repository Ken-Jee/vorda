use super::{iam_resource, scan, write};
use serde_json::{json, Value};

const UNIFORM_ACCESS: &str = "tf-gcp-storage-bucket-uniform-access-disabled";
const VERSIONING: &str = "tf-gcp-storage-bucket-versioning-disabled";
const BUCKET_LOGGING: &str = "tf-gcp-storage-bucket-logging-disabled";
const BUCKET_PUBLIC: &str = "tf-gcp-storage-bucket-public-access";
const KMS_ROTATION: &str = "tf-gcp-kms-key-rotation-disabled";
const KMS_PUBLIC: &str = "tf-gcp-kms-key-public-access";
const BIGQUERY_PUBLIC: &str = "tf-gcp-bigquery-dataset-public";

type Case<'a> = (&'a str, &'a [(&'a str, &'a str)], &'a [&'a str]);

fn marker_line(source: &str, marker: &str) -> u64 {
    source
        .lines()
        .enumerate()
        .find_map(|(idx, line)| line.contains(marker).then_some((idx + 1) as u64))
        .unwrap_or_else(|| panic!("missing marker {marker}"))
}

fn check_case(source: &str, expected: &[(&str, &str)], unchecked_values: &[&str]) {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "main.tf", source);
    let (_, report) = scan(dir.path(), &["main.tf"], "--json");
    assert!(report["errors"].as_array().unwrap().is_empty(), "{source}");
    let got_findings: Vec<(String, u64)> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["rule"].as_str().unwrap().to_owned(),
                f["line"].as_u64().unwrap(),
            )
        })
        .collect();
    let want_findings: Vec<(String, u64)> = expected
        .iter()
        .map(|&(rule, marker)| (rule.to_owned(), marker_line(source, marker)))
        .collect();
    assert_eq!(got_findings, want_findings, "findings mismatch:\n{source}");

    let mut got_unchecked: Vec<String> = report["unchecked"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|u| {
            u["object"]
                .as_str()
                .unwrap_or_default()
                .starts_with("google_")
        })
        .map(|u| u["value"].as_str().unwrap().to_owned())
        .collect();
    got_unchecked.sort();
    let mut want_unchecked: Vec<String> =
        unchecked_values.iter().map(|s| (*s).to_owned()).collect();
    want_unchecked.sort();
    assert_eq!(
        got_unchecked, want_unchecked,
        "unchecked mismatch:\n{source}\nreport={report}"
    );
}

#[test]
fn storage_bucket_checks_and_exact_lines() {
    let cases: &[Case] = &[
        // Hardened bucket (block versioning): clean
        (
            r#"resource "google_storage_bucket" "ok" {
  name                        = "clean-bucket"
  location                    = "US"
  uniform_bucket_level_access = true
  versioning {
    enabled = true
  }
  logging {
    log_bucket = "logs-bucket"
  }
}"#,
            &[],
            &[],
        ),
        // Hardened bucket (legacy bucket_policy_only + attribute-object versioning): clean
        (
            r#"resource "google_storage_bucket" "ok_legacy" {
  name               = "clean-bucket"
  location           = "EU"
  bucket_policy_only = true
  versioning = {
    enabled = true
  }
  logging {
    log_bucket = "logs-bucket"
  }
}"#,
            &[],
            &[],
        ),
        // Bare bucket: uniform access, versioning, logging all reported on resource line
        (
            r#"resource "google_storage_bucket" "bare" { #RES
  name     = "bare-bucket"
  location = "US"
}"#,
            &[
                (UNIFORM_ACCESS, "#RES"),
                (VERSIONING, "#RES"),
                (BUCKET_LOGGING, "#RES"),
            ],
            &[],
        ),
        // Explicit false uniform access and attribute-object versioning = { enabled = false }
        (
            r#"resource "google_storage_bucket" "bad_obj" {
  name                        = "bad-bucket"
  location                    = "US"
  uniform_bucket_level_access = false #UBA
  versioning = { #VER
    enabled = false
  }
  logging {
    log_bucket = "logs"
  }
}"#,
            &[(UNIFORM_ACCESS, "#UBA"), (VERSIONING, "#VER")],
            &[],
        ),
        // Block versioning { enabled = false } and legacy bucket_policy_only = false
        (
            r#"resource "google_storage_bucket" "bad_blk" {
  name               = "bad-bucket"
  location           = "US"
  bucket_policy_only = false #BPO
  versioning {
    enabled = false #VER
  }
  logging {
    log_bucket = "logs"
  }
}"#,
            &[(UNIFORM_ACCESS, "#BPO"), (VERSIONING, "#VER")],
            &[],
        ),
    ];
    for &(source, expected, unchecked) in cases {
        check_case(source, expected, unchecked);
    }
}

#[test]
fn kms_crypto_key_rotation_rules() {
    let cases: &[Case] = &[
        // Symmetric key rotating within 90 days: clean
        (
            r#"resource "google_kms_crypto_key" "ok" {
  name            = "k"
  key_ring        = "ring"
  purpose         = "ENCRYPT_DECRYPT"
  rotation_period = "7776000s"
}"#,
            &[],
            &[],
        ),
        // Asymmetric signing key without rotation_period: clean (not rotatable in KMS)
        (
            r#"resource "google_kms_crypto_key" "asym" {
  name     = "k"
  key_ring = "ring"
  purpose  = "ASYMMETRIC_SIGN"
}"#,
            &[],
            &[],
        ),
        // MAC key without rotation_period: clean
        (
            r#"resource "google_kms_crypto_key" "mac" {
  name     = "k"
  key_ring = "ring"
  purpose  = "MAC"
}"#,
            &[],
            &[],
        ),
        // Imported symmetric key without rotation_period: clean
        (
            r#"resource "google_kms_crypto_key" "imported" {
  name        = "k"
  key_ring    = "ring"
  import_only = true
}"#,
            &[],
            &[],
        ),
        // Omitted rotation_period on symmetric key
        (
            r#"resource "google_kms_crypto_key" "missing" { #RES
  name     = "k"
  key_ring = "ring"
}"#,
            &[(KMS_ROTATION, "#RES")],
            &[],
        ),
        // Rotation period over 90 days
        (
            r#"resource "google_kms_crypto_key" "slow" {
  name            = "k"
  key_ring        = "ring"
  rotation_period = "7776001s" #ROT
}"#,
            &[(KMS_ROTATION, "#ROT")],
            &[],
        ),
    ];
    for &(source, expected, unchecked) in cases {
        check_case(source, expected, unchecked);
    }
}

#[test]
fn storage_kms_and_bigquery_public_access_rules() {
    let cases: &[Case] = &[
        // Private bucket IAM binding, member, and empty members list: clean
        (
            r#"resource "google_storage_bucket_iam_binding" "ok1" {
  bucket  = "b"
  role    = "roles/storage.objectViewer"
  members = ["user:jane@example.com"]
}
resource "google_storage_bucket_iam_binding" "empty" {
  bucket  = "b"
  role    = "roles/storage.objectViewer"
  members = []
}
resource "google_storage_bucket_iam_member" "ok2" {
  bucket = "b"
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:app@example.com"
}"#,
            &[],
            &[],
        ),
        // Public bucket IAM binding & member
        (
            r#"resource "google_storage_bucket_iam_binding" "pub1" {
  bucket  = "b"
  role    = "roles/storage.objectViewer"
  members = ["user:jane@example.com", "allUsers"] #B1
}
resource "google_storage_bucket_iam_member" "pub2" {
  bucket = "b"
  role   = "roles/storage.objectViewer"
  member = "allAuthenticatedUsers" #B2
}"#,
            &[(BUCKET_PUBLIC, "#B1"), (BUCKET_PUBLIC, "#B2")],
            &[],
        ),
        // Bucket IAM policy referencing data.google_iam_policy (private vs public)
        (
            r#"data "google_iam_policy" "priv" {
  binding {
    role    = "roles/storage.objectViewer"
    members = ["user:jane@example.com"]
  }
}
resource "google_storage_bucket_iam_policy" "ok" {
  bucket      = "b"
  policy_data = data.google_iam_policy.priv.policy_data
}
data "google_iam_policy" "pub" {
  binding {
    role    = "roles/storage.objectViewer"
    members = ["allUsers"]
  }
}
resource "google_storage_bucket_iam_policy" "bad" {
  bucket      = "b"
  policy_data = data.google_iam_policy.pub.policy_data #POL
}"#,
            &[(BUCKET_PUBLIC, "#POL")],
            &[],
        ),
        // KMS key IAM binding, member, and policy (including singular member in binding)
        (
            r#"data "google_iam_policy" "kms_pub" {
  binding {
    role   = "roles/cloudkms.cryptoKeyEncrypter"
    member = "allAuthenticatedUsers"
  }
}
resource "google_kms_crypto_key_iam_policy" "bad_pol" {
  crypto_key_id = "k"
  policy_data   = data.google_iam_policy.kms_pub.policy_data #KPOL
}
resource "google_kms_crypto_key_iam_binding" "bad_bind" {
  crypto_key_id = "k"
  role          = "roles/cloudkms.cryptoKeyDecrypter"
  members       = ["allUsers"] #KBIND
}
resource "google_kms_crypto_key_iam_member" "bad_mem" {
  crypto_key_id = "k"
  role          = "roles/cloudkms.cryptoKeyDecrypter"
  member        = "allUsers" #KMEM
}"#,
            &[
                (KMS_PUBLIC, "#KPOL"),
                (KMS_PUBLIC, "#KBIND"),
                (KMS_PUBLIC, "#KMEM"),
            ],
            &[],
        ),
        // BigQuery dataset: private with computed user_by_email is clean; allUsers/allAuthenticatedUsers flagged
        (
            r#"resource "google_bigquery_dataset" "ok" {
  dataset_id = "private_ds"
  access {
    role          = "OWNER"
    user_by_email = google_service_account.owner.email
  }
  access {
    role          = "READER"
    special_group = "projectReaders"
  }
}
resource "google_bigquery_dataset" "bad" {
  dataset_id = "public_ds"
  access {
    role          = "READER"
    special_group = "allAuthenticatedUsers" #BQ1
  }
  access {
    role       = "READER"
    iam_member = "allUsers" #BQ2
  }
}"#,
            &[(BIGQUERY_PUBLIC, "#BQ1"), (BIGQUERY_PUBLIC, "#BQ2")],
            &[],
        ),
    ];
    for &(source, expected, unchecked) in cases {
        check_case(source, expected, unchecked);
    }
}

#[test]
fn data_adversarial_and_unchecked_cases() {
    let cases: &[Case] = &[
        // Dynamic versioning & logging, computed uniform access
        (
            r#"resource "google_storage_bucket" "dyn" {
  name                        = "b"
  location                    = "US"
  uniform_bucket_level_access = var.uba
  dynamic "versioning" {
    for_each = var.ver
    content {
      enabled = true
    }
  }
  dynamic "logging" {
    for_each = var.log
    content {
      log_bucket = "logs"
    }
  }
}"#,
            &[],
            &["logging", "uniform_bucket_level_access", "versioning"],
        ),
        // Computed versioning attribute object
        (
            r#"resource "google_storage_bucket" "comp_ver" {
  name                        = "b"
  location                    = "US"
  uniform_bucket_level_access = true
  versioning                  = var.ver_obj
  logging {
    log_bucket = "logs"
  }
}"#,
            &[],
            &["versioning"],
        ),
        // Computed KMS purpose, import_only, and invalid duration
        (
            r#"resource "google_kms_crypto_key" "bad_dur" {
  name            = "k"
  key_ring        = "r"
  rotation_period = "90d"
}"#,
            &[],
            &["rotation_period"],
        ),
        // Computed member alongside confirmed public member: report finding AND unchecked
        (
            r#"resource "google_storage_bucket_iam_binding" "mixed" {
  bucket  = "b"
  role    = "roles/storage.objectViewer"
  members = [var.user, "allUsers"] #MIX
}"#,
            &[(BUCKET_PUBLIC, "#MIX")],
            &["members"],
        ),
        // Unresolved / expanded data.google_iam_policy stays unchecked
        (
            r#"data "google_iam_policy" "exp" {
  count = 1
  binding {
    role    = "roles/storage.objectViewer"
    members = ["allUsers"]
  }
}
resource "google_storage_bucket_iam_policy" "pol" {
  bucket      = "b"
  policy_data = data.google_iam_policy.exp.policy_data
}"#,
            &[],
            &["policy_data"],
        ),
        // Dynamic BigQuery access block stays unchecked
        (
            r#"resource "google_bigquery_dataset" "dyn" {
  dataset_id = "ds"
  dynamic "access" {
    for_each = var.acl
    content {
      role = "READER"
    }
  }
}"#,
            &[],
            &["access"],
        ),
        // Non-HashiCorp google provider stays unchecked
        (
            r#"terraform {
  required_providers {
    google = {
      source = "example.com/custom/google"
    }
  }
}
resource "google_kms_crypto_key" "k" {
  name     = "k"
  key_ring = "r"
}"#,
            &[],
            &["provider"],
        ),
    ];
    for &(source, expected, unchecked) in cases {
        check_case(source, expected, unchecked);
    }
}

#[test]
fn sarif_catalogue_lists_all_data_rules() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "main.tf",
        r#"resource "google_kms_crypto_key" "k" {
  name     = "k"
  key_ring = "r"
}
"#,
    );
    let (_, sarif) = scan(dir.path(), &["main.tf"], "--sarif");
    let driver = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    let ids: Vec<_> = driver
        .iter()
        .filter_map(|rule| rule["id"].as_str())
        .filter(|id| {
            id.starts_with("tf-gcp-storage-")
                || id.starts_with("tf-gcp-kms-")
                || id.starts_with("tf-gcp-bigquery-")
        })
        .collect();
    assert_eq!(
        ids,
        [
            UNIFORM_ACCESS,
            VERSIONING,
            BUCKET_LOGGING,
            BUCKET_PUBLIC,
            KMS_ROTATION,
            KMS_PUBLIC,
            BIGQUERY_PUBLIC,
        ]
    );
}

#[test]
fn public_iam_and_dataset_grants_cannot_be_baseline_approved() {
    // 1. Storage bucket IAM member widened across bucket, role, and principal.
    let single_file_cases = [
        (
            "storage_iam_member",
            r#"resource "google_storage_bucket_iam_member" "m" {
  bucket = "site"
  role   = "roles/storage.objectViewer"
  member = "allAuthenticatedUsers"
}
"#,
            r#"resource "google_storage_bucket_iam_member" "m" {
  bucket = "payroll-exports"
  role   = "roles/storage.admin"
  member = "allUsers"
}
"#,
        ),
        (
            "kms_iam_binding",
            r#"resource "google_kms_crypto_key_iam_binding" "b" {
  crypto_key_id = "k"
  role          = "roles/cloudkms.publicKeyViewer"
  members       = ["allAuthenticatedUsers"]
}
"#,
            r#"resource "google_kms_crypto_key_iam_binding" "b" {
  crypto_key_id = "k"
  role          = "roles/cloudkms.cryptoKeyDecrypter"
  members       = ["allAuthenticatedUsers", "allUsers"]
}
"#,
        ),
        (
            "bigquery_special_group",
            r#"resource "google_bigquery_dataset" "ds" {
  dataset_id = "ds"
  access {
    role          = "READER"
    special_group = "allAuthenticatedUsers"
  }
}
"#,
            r#"resource "google_bigquery_dataset" "ds" {
  dataset_id = "ds"
  access {
    role          = "OWNER"
    special_group = "allAuthenticatedUsers"
  }
}
"#,
        ),
        (
            "bigquery_iam_member",
            r#"resource "google_bigquery_dataset" "ds" {
  dataset_id = "ds"
  access {
    role       = "READER"
    iam_member = "allUsers"
  }
}
"#,
            r#"resource "google_bigquery_dataset" "ds" {
  dataset_id = "ds"
  access {
    role       = "OWNER"
    iam_member = "allUsers"
  }
}
"#,
        ),
    ];

    for (name, initial, widened) in single_file_cases {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "main.tf", initial);
        let (exit, result) = scan(
            dir.path(),
            &["main.tf", "--write-baseline", "baseline.json"],
            "--json",
        );
        assert_eq!(exit, 3, "{name}: {result}");
        assert_eq!(
            result["findings"][0]["baseline_eligible"], false,
            "{name}: {result}"
        );
        let baseline: Value =
            serde_json::from_slice(&std::fs::read(dir.path().join("baseline.json")).unwrap())
                .unwrap();
        assert_eq!(baseline["accepted"], json!([]), "{name}: {baseline}");

        iam_resource::forge_baseline(dir.path(), &result);
        write(dir.path(), "main.tf", widened);
        iam_resource::assert_never_accepted(dir.path(), &["main.tf"], name);
    }

    // 2. Policy data source widened in a separate file (iam.tf) while main.tf is untouched.
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "main.tf",
        r#"resource "google_storage_bucket_iam_policy" "p" {
  bucket      = "site"
  policy_data = data.google_iam_policy.pub.policy_data
}
"#,
    );
    write(
        dir.path(),
        "iam.tf",
        r#"data "google_iam_policy" "pub" {
  binding {
    role    = "roles/storage.objectViewer"
    members = ["allUsers"]
  }
}
"#,
    );
    let (exit, result) = scan(
        dir.path(),
        &[".", "--write-baseline", "baseline.json"],
        "--json",
    );
    assert_eq!(exit, 3, "policy_separate_file: {result}");
    assert_eq!(
        result["findings"][0]["baseline_eligible"], false,
        "policy_separate_file: {result}"
    );
    let baseline: Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("baseline.json")).unwrap()).unwrap();
    assert_eq!(baseline["accepted"], json!([]), "{baseline}");

    iam_resource::forge_baseline(dir.path(), &result);
    write(
        dir.path(),
        "iam.tf",
        r#"data "google_iam_policy" "pub" {
  binding {
    role    = "roles/storage.objectViewer"
    members = ["allUsers"]
  }
  binding {
    role    = "roles/storage.admin"
    members = ["allUsers"]
  }
}
"#,
    );
    iam_resource::assert_never_accepted(dir.path(), &["."], "policy_separate_file");

    // 3. Regular bucket setting findings remain baseline-approvable.
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "main.tf",
        r#"resource "google_storage_bucket" "b" {
  name     = "b"
  location = "US"
}
"#,
    );
    let (exit, result) = scan(
        dir.path(),
        &["main.tf", "--write-baseline", "baseline.json"],
        "--json",
    );
    assert_eq!(exit, 3, "{result}");
    let mut baseline: Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("baseline.json")).unwrap()).unwrap();
    let entries = baseline["accepted"].as_array_mut().unwrap();
    assert_eq!(entries.len(), 3);
    for entry in entries {
        entry["reason"] = json!("Reviewed");
    }
    write(dir.path(), "baseline.json", baseline.to_string());
    let (rescan_exit, rescan) = scan(
        dir.path(),
        &["main.tf", "--baseline", "baseline.json"],
        "--json",
    );
    assert_eq!(rescan_exit, 0, "{rescan}");
    assert_eq!(rescan["baseline"]["accepted"], 3, "{rescan}");
}

#[test]
fn hierarchical_namespace_and_soft_delete_versioning_behavior() {
    let cases: &[Case] = &[
        // Hierarchical namespace enabled + omitted versioning -> clean (object versioning unsupported)
        (
            r#"resource "google_storage_bucket" "hns_omitted" {
  name                        = "hns"
  location                    = "US"
  uniform_bucket_level_access = true
  hierarchical_namespace {
    enabled = true
  }
  logging {
    log_bucket = "logs"
  }
}"#,
            &[],
            &[],
        ),
        // Hierarchical namespace enabled + explicit versioning disabled -> clean
        (
            r#"resource "google_storage_bucket" "hns_false" {
  name                        = "hns"
  location                    = "US"
  uniform_bucket_level_access = true
  hierarchical_namespace {
    enabled = true
  }
  versioning {
    enabled = false
  }
  logging {
    log_bucket = "logs"
  }
}"#,
            &[],
            &[],
        ),
        // Hierarchical namespace enabled still preserves other bucket findings (uniform access)
        (
            r#"resource "google_storage_bucket" "hns_ubla_off" {
  name                        = "hns"
  location                    = "US"
  uniform_bucket_level_access = false #UBLA
  hierarchical_namespace {
    enabled = true
  }
  logging {
    log_bucket = "logs"
  }
}"#,
            &[(UNIFORM_ACCESS, "#UBLA")],
            &[],
        ),
        // Hierarchical namespace explicitly false -> still reports versioning disabled
        (
            r#"resource "google_storage_bucket" "hns_disabled" { #RES
  name                        = "hns"
  location                    = "US"
  uniform_bucket_level_access = true
  hierarchical_namespace {
    enabled = false
  }
  logging {
    log_bucket = "logs"
  }
}"#,
            &[(VERSIONING, "#RES")],
            &[],
        ),
        // Computed hierarchical_namespace.enabled -> unchecked, no versioning finding
        (
            r#"resource "google_storage_bucket" "hns_var" {
  name                        = "hns"
  location                    = "US"
  uniform_bucket_level_access = true
  hierarchical_namespace {
    enabled = var.hns
  }
  logging {
    log_bucket = "logs"
  }
}"#,
            &[],
            &["hierarchical_namespace"],
        ),
        // Empty hierarchical_namespace block -> unchecked, no versioning finding
        (
            r#"resource "google_storage_bucket" "hns_empty" {
  name                        = "hns"
  location                    = "US"
  uniform_bucket_level_access = true
  hierarchical_namespace {}
  logging {
    log_bucket = "logs"
  }
}"#,
            &[],
            &["hierarchical_namespace"],
        ),
        // Dynamic hierarchical_namespace block -> unchecked, no versioning finding
        (
            r#"resource "google_storage_bucket" "hns_dyn" {
  name                        = "hns"
  location                    = "US"
  uniform_bucket_level_access = true
  dynamic "hierarchical_namespace" {
    for_each = var.hns
    content {
      enabled = true
    }
  }
  logging {
    log_bucket = "logs"
  }
}"#,
            &[],
            &["hierarchical_namespace"],
        ),
    ];
    for &(source, expected, unchecked) in cases {
        check_case(source, expected, unchecked);
    }

    // Versioning message reflects default 7-day soft delete rather than claiming files cannot be recovered.
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "main.tf",
        r#"resource "google_storage_bucket" "b" {
  name                        = "b"
  location                    = "US"
  uniform_bucket_level_access = true
  logging {
    log_bucket = "logs"
  }
}
"#,
    );
    let (exit, result) = scan(dir.path(), &["main.tf"], "--json");
    assert_eq!(exit, 3, "{result}");
    let msg = result["findings"][0]["message"].as_str().unwrap();
    assert!(
        msg.contains("soft-delete") && msg.contains("7 days"),
        "expected soft-delete wording, got: {msg}"
    );
    assert!(
        !msg.contains("cannot be recovered"),
        "stale message wording remained: {msg}"
    );
}

#[test]
fn kms_external_and_protection_level_rotation_rules() {
    let cases: &[Case] = &[
        // EXTERNAL keys cannot rotate automatically -> clean when rotation_period is omitted
        (
            r#"resource "google_kms_crypto_key" "ext" {
  name     = "ext"
  key_ring = "r"
  version_template {
    algorithm        = "EXTERNAL_SYMMETRIC_ENCRYPTION"
    protection_level = "EXTERNAL"
  }
}"#,
            &[],
            &[],
        ),
        // EXTERNAL_VPC keys depend on EKM connection coordination mode -> unchecked
        (
            r#"resource "google_kms_crypto_key" "ext_vpc" {
  name     = "ext-vpc"
  key_ring = "r"
  crypto_key_backend = "projects/p/locations/us/ekmConnections/c"
  version_template {
    algorithm        = "EXTERNAL_SYMMETRIC_ENCRYPTION"
    protection_level = "EXTERNAL_VPC"
  }
}"#,
            &[],
            &["protection_level"],
        ),
        // Computed protection_level -> unchecked
        (
            r#"resource "google_kms_crypto_key" "var_level" {
  name     = "var-level"
  key_ring = "r"
  version_template {
    algorithm        = "GOOGLE_SYMMETRIC_ENCRYPTION"
    protection_level = var.level
  }
}"#,
            &[],
            &["protection_level"],
        ),
        // Dynamic version_template -> unchecked
        (
            r#"resource "google_kms_crypto_key" "dyn_tpl" {
  name     = "dyn-tpl"
  key_ring = "r"
  dynamic "version_template" {
    for_each = var.tpl
    content {
      algorithm = "GOOGLE_SYMMETRIC_ENCRYPTION"
    }
  }
}"#,
            &[],
            &["version_template"],
        ),
        // SOFTWARE, HSM, and omitted protection_level still report missing rotation_period
        (
            r#"resource "google_kms_crypto_key" "sw" { #RES
  name     = "sw"
  key_ring = "r"
  version_template {
    algorithm        = "GOOGLE_SYMMETRIC_ENCRYPTION"
    protection_level = "SOFTWARE"
  }
}"#,
            &[(KMS_ROTATION, "#RES")],
            &[],
        ),
        (
            r#"resource "google_kms_crypto_key" "hsm" { #RES
  name     = "hsm"
  key_ring = "r"
  version_template {
    algorithm        = "GOOGLE_SYMMETRIC_ENCRYPTION"
    protection_level = "HSM"
  }
}"#,
            &[(KMS_ROTATION, "#RES")],
            &[],
        ),
        (
            r#"resource "google_kms_crypto_key" "default_level" { #RES
  name     = "def"
  key_ring = "r"
  version_template {
    algorithm = "GOOGLE_SYMMETRIC_ENCRYPTION"
  }
}"#,
            &[(KMS_ROTATION, "#RES")],
            &[],
        ),
        // Explicit excessive rotation_period on EXTERNAL_VPC still reports rotation_period
        (
            r#"resource "google_kms_crypto_key" "ext_vpc_long" {
  name            = "ext-vpc-long"
  key_ring        = "r"
  rotation_period = "31536000s" #ROT
  version_template {
    algorithm        = "EXTERNAL_SYMMETRIC_ENCRYPTION"
    protection_level = "EXTERNAL_VPC"
  }
}"#,
            &[(KMS_ROTATION, "#ROT")],
            &[],
        ),
    ];
    for &(source, expected, unchecked) in cases {
        check_case(source, expected, unchecked);
    }
}
