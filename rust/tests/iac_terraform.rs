#[path = "iac_terraform/aws_db_access.rs"]
mod aws_db_access;
#[path = "iac_terraform/aws_db_auth.rs"]
mod aws_db_auth;
#[path = "iac_terraform/aws_default_sg.rs"]
mod aws_default_sg;
#[path = "iac_terraform/aws_gateway.rs"]
mod aws_gateway;
#[path = "iac_terraform/aws_glue.rs"]
mod aws_glue;
#[path = "iac_terraform/aws_lb.rs"]
mod aws_lb;
#[path = "iac_terraform/aws_literals.rs"]
mod aws_literals;
#[path = "iac_terraform/aws_messages.rs"]
mod aws_messages;
#[path = "iac_terraform/aws_s3_module.rs"]
mod aws_s3_module;
#[path = "iac_terraform/aws_sns_module.rs"]
mod aws_sns_module;
#[path = "iac_terraform/aws_stream.rs"]
mod aws_stream;
#[path = "iac_terraform/aws_vpc.rs"]
mod aws_vpc;
#[path = "iac_terraform/azure_compute.rs"]
mod azure_compute;
#[path = "iac_terraform/azure_data.rs"]
mod azure_data;
#[path = "iac_terraform/azure_network.rs"]
mod azure_network;
#[path = "iac_terraform/azure_storage.rs"]
mod azure_storage;
#[path = "iac_terraform/azure_storage_account.rs"]
mod azure_storage_account;
#[path = "iac_terraform/azure_transport.rs"]
mod azure_transport;
#[path = "iac_terraform/azure_vault_disk.rs"]
mod azure_vault_disk;
#[path = "iac_terraform/ebs.rs"]
mod ebs;
#[path = "iac_terraform/encryption.rs"]
mod encryption;
#[path = "iac_terraform/google_compute.rs"]
mod google_compute;
#[path = "iac_terraform/google_data.rs"]
mod google_data;
#[path = "iac_terraform/google_gke.rs"]
mod google_gke;
#[path = "iac_terraform/google_network.rs"]
mod google_network;
#[path = "iac_terraform/google_sql.rs"]
mod google_sql;
#[path = "iac_terraform/iam_attachment.rs"]
mod iam_attachment;
#[path = "iac_terraform/iam_identity.rs"]
mod iam_identity;
#[path = "iac_terraform/iam_passrole.rs"]
mod iam_passrole;
#[path = "iac_terraform/iam_provenance.rs"]
mod iam_provenance;
#[path = "iac_terraform/iam_reads.rs"]
mod iam_reads;
#[path = "iac_terraform/iam_resource.rs"]
mod iam_resource;
#[path = "iac_terraform/iam_writes.rs"]
mod iam_writes;
#[path = "iac_terraform/kubernetes.rs"]
mod kubernetes;
#[path = "iac_terraform/lambda.rs"]
mod lambda;
#[path = "iac_terraform/lambda_role.rs"]
mod lambda_role;
#[path = "iac_terraform/s3.rs"]
mod s3;
#[path = "iac_terraform/s3_independence.rs"]
mod s3_independence;
mod secrets_support;

use secrets_support::write;
use serde_json::Value;
use std::{path::Path, process::Command};

fn scan(cwd: &Path, paths: &[&str], format: &str) -> (i32, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .current_dir(cwd)
        .arg("iac")
        .args(paths)
        .arg(format)
        .output()
        .unwrap();
    let json = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&output.stderr)));
    (output.status.code().unwrap(), json)
}

fn assert_unchecked(result: &Value, expected: &[(&str, &str)]) {
    let rows = result["unchecked"].as_array().unwrap();
    let selected: Vec<_> = rows
        .iter()
        .filter(|row| row["format"] == "terraform")
        .map(|row| {
            (
                row["object"].as_str().unwrap(),
                row["value"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(selected, expected);
    assert_eq!(selected.len(), rows.len());
}

#[test]
fn literal_rule_pairs_and_sarif_catalogue() {
    let dir = tempfile::tempdir().unwrap();
    let cases = [
        (
            "aws_db_instance",
            "publicly_accessible",
            "true",
            "false",
            "tf-aws-rds-public",
        ),
        (
            "aws_rds_cluster_instance",
            "publicly_accessible",
            "true",
            "false",
            "tf-aws-rds-public",
        ),
        (
            "aws_redshift_cluster",
            "publicly_accessible",
            "true",
            "false",
            "tf-aws-redshift-public",
        ),
        (
            "aws_mq_broker",
            "publicly_accessible",
            "true",
            "false",
            "tf-aws-mq-public",
        ),
        (
            "aws_dms_replication_instance",
            "publicly_accessible",
            "true",
            "false",
            "tf-aws-dms-public",
        ),
        (
            "aws_lambda_function_url",
            "authorization_type",
            "\"NONE\"",
            "\"AWS_IAM\"",
            "tf-aws-lambda-url-no-auth",
        ),
    ];
    let mut source = String::from("terraform {\n  required_providers {\n    aws = { \"source\" = \"hashicorp/aws\" }\n  }\n}\n");
    for (rtype, attr, unsafe_value, safe_value, _) in cases {
        source.push_str(&format!(
            "resource \"{rtype}\" \"open\" {{ {attr} = {unsafe_value} }}\nresource \"{rtype}\" \"closed\" {{ {attr} = {safe_value} }}\n"
        ));
    }
    write(dir.path(), "main.tf", &source);
    let (exit, result) = scan(dir.path(), &["main.tf"], "--json");
    assert_eq!(exit, 3);
    assert_eq!(result["status"], "issues-found");
    assert_eq!(result["files_scanned"], 1);
    assert_eq!(result["errors"], serde_json::json!([]));
    assert_unchecked(
        &result,
        &[
            ("terraform", "terraform"),
            ("required_providers", "required_providers"),
            // Both Redshift clusters leave `encrypted` out, which depends on their age.
            ("aws_redshift_cluster.open", "encrypted"),
            ("aws_redshift_cluster.closed", "encrypted"),
        ],
    );
    // Both RDS instances also leave storage encryption out; that rule has its own tests.
    let (encryption, findings): (Vec<_>, Vec<_>) = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .partition(|finding| finding["rule"] == "tf-aws-rds-not-encrypted");
    assert_eq!(encryption.len(), 2);
    assert_eq!(findings.len(), cases.len());
    for ((rtype, attr, _, _, rule), (i, finding)) in cases.iter().zip(findings.iter().enumerate()) {
        assert_eq!(finding["format"], "terraform");
        assert_eq!(finding["rule"], *rule);
        assert_eq!(finding["object"], format!("{rtype}.open"));
        assert_eq!(finding["attribute"], *attr);
        assert_eq!(finding["line"], 6 + i * 2);
        assert_eq!(finding["path"], "main.tf");
    }
    let (_, sarif) = scan(dir.path(), &["main.tf"], "--sarif");
    let driver = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    let ids: Vec<_> = driver
        .iter()
        .filter_map(|rule| rule["id"].as_str())
        .filter(|id| id.starts_with("tf-aws-"))
        .collect();
    assert_eq!(
        ids,
        [
            "tf-aws-rds-public",
            "tf-aws-redshift-public",
            "tf-aws-mq-public",
            "tf-aws-dms-public",
            "tf-aws-lambda-url-no-auth",
            "tf-aws-sg-admin-port-open",
            "tf-aws-lambda-permission-public",
            "tf-aws-iam-admin-managed-policy-attached",
            "tf-aws-lambda-administrative-role",
            "tf-aws-iam-admin-policy",
            "tf-aws-iam-full-iam-access",
            "tf-aws-iam-passrole-any-resource",
            "tf-aws-iam-sensitive-read-any-resource",
            "tf-aws-iam-role-trust-public",
            "tf-aws-ecr-policy-public",
            "tf-aws-sqs-policy-public",
            "tf-aws-sns-policy-public",
            "tf-aws-kms-key-policy-public",
            "tf-aws-ebs-not-encrypted",
            "tf-aws-rds-not-encrypted",
            "tf-aws-docdb-not-encrypted",
            "tf-aws-neptune-not-encrypted",
            "tf-aws-elasticache-not-encrypted",
            "tf-aws-dax-not-encrypted",
            "tf-aws-redshift-not-encrypted",
            "tf-aws-opensearch-not-encrypted",
            "tf-aws-sns-not-encrypted",
            "tf-aws-sqs-not-encrypted",
            "tf-aws-s3-public-acl",
            "tf-aws-s3-policy-public",
            "tf-aws-s3-public-access-block-disabled",
            "tf-aws-instance-volume-not-encrypted",
            "tf-aws-sg-all-ports-open",
            "tf-aws-sg-database-port-open",
            "tf-aws-sg-service-port-open",
            "tf-aws-sg-port-open",
            "tf-aws-default-sg-allows-traffic",
            "tf-aws-kinesis-not-encrypted",
            "tf-aws-firehose-not-encrypted",
            "tf-aws-msk-client-plaintext",
            "tf-aws-msk-internal-plaintext",
            "tf-aws-db-security-group-public",
            "tf-aws-neptune-public",
            "tf-aws-iam-unrestricted-permission-changes",
            "tf-aws-iam-unrestricted-credential-changes",
            "tf-aws-lambda-unrestricted-code-update",
            "tf-aws-glue-unrestricted-endpoint-update",
            "tf-aws-iam-passrole-cloudformation",
            "tf-aws-iam-passrole-ec2",
            "tf-aws-iam-passrole-glue",
            "tf-aws-iam-passrole-lambda",
            "tf-aws-network-acl-public-admin",
            "tf-aws-vpc-peering-default-route",
            "tf-aws-glue-readable-password",
            "tf-aws-glue-catalog-encryption-disabled",
            "tf-aws-glue-log-encryption-disabled",
            "tf-aws-glue-bookmark-encryption-disabled",
            "tf-aws-neptune-iam-auth-disabled",
            "tf-aws-rds-cluster-iam-auth-disabled",
            "tf-aws-api-gateway-cache-not-encrypted",
            "tf-aws-lb-deletion-unprotected",
            "tf-aws-alb-access-logs-disabled",
            "tf-aws-guardduty-suspended",
            "tf-aws-ebs-default-encryption-disabled",
            "tf-aws-elb-legacy-protocols",
            "tf-aws-elb-3des",
            "tf-aws-s3-versioning-off",
            "tf-aws-api-gateway-tls-1-0",
            "tf-aws-cloudfront-sslv3",
        ]
    );
}

#[test]
fn expressions_expansion_and_deferred_rules_are_exit_neutral_and_filterable() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "main.tf",
        r#"
resource "aws_mq_broker" "missing" {}
resource "aws_mq_broker" "expression" { publicly_accessible = var.public }
resource "aws_mq_broker" "null_value" { publicly_accessible = null }
resource "aws_mq_broker" "maybe" {
  count = var.create ? 1 : 0
  publicly_accessible = true
}
resource "aws_mq_broker" "empty" {
  for_each = {}
  publicly_accessible = true
}
resource "aws_lambda_function_url" "bad_enum" { authorization_type = "INVALID" }
resource "aws_lambda_function_url" "template" { authorization_type = "${var.mode}" }
resource "aws_secretsmanager_secret_policy" "deferred" {}
resource "aws_lambda_permission" "missing_principal" {}
provider "aws" {}
module "remote" { source = "example/remote/aws" }
"#,
    );
    let (exit, result) = scan(dir.path(), &["."], "--json");
    assert_eq!(exit, 0);
    assert_eq!(result["status"], "incomplete");
    assert_eq!(result["findings"], serde_json::json!([]));
    assert_eq!(result["errors"], serde_json::json!([]));
    assert_unchecked(
        &result,
        &[
            ("aws_mq_broker.missing", "publicly_accessible"),
            ("aws_mq_broker.expression", "publicly_accessible"),
            ("aws_mq_broker.null_value", "publicly_accessible"),
            ("aws_mq_broker.maybe", "count"),
            ("aws_mq_broker.empty", "for_each"),
            ("aws_lambda_function_url.bad_enum", "authorization_type"),
            ("aws_lambda_function_url.template", "authorization_type"),
            ("aws_secretsmanager_secret_policy.deferred", "resource"),
            ("aws_lambda_permission.missing_principal", "principal"),
            ("provider.aws", "provider"),
            ("module.remote", "module"),
        ],
    );
    let (exit, sarif) = scan(dir.path(), &["."], "--sarif");
    assert_eq!(exit, 0);
    assert_eq!(
        sarif["runs"][0]["invocations"][0]["properties"]["terraformUnchecked"],
        11
    );
}

#[test]
fn cyclic_calls_stay_visible_alongside_an_independent_checked_folder() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "a/main.tf", r#"module "b" { source = "../b" }"#);
    write(dir.path(), "b/main.tf", r#"module "a" { source = "../a" }"#);
    write(
        dir.path(),
        "good/main.tf",
        r#"resource "aws_mq_broker" "closed" { publicly_accessible = false }"#,
    );
    let (exit, result) = scan(dir.path(), &["."], "--json");
    assert_eq!(exit, 0);
    assert_eq!(result["status"], "incomplete");
    assert_eq!(result["files_scanned"], 3);
    assert_eq!(result["findings"], serde_json::json!([]));
    assert_unchecked(&result, &[("module.b", "module"), ("module.a", "module")]);
    let (exit, only_good) = scan(dir.path(), &["good"], "--json");
    assert_eq!(exit, 0);
    assert_eq!(only_good["status"], "no-issues-found");
    assert_unchecked(&only_good, &[]);
}

#[test]
fn explicit_scope_keeps_siblings_out_but_reads_provider_and_duplicate_context() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let public = r#"resource "aws_mq_broker" "open" { publicly_accessible = true }"#;
    write(root, "main.tf", public);
    write(
        root,
        "other.tf",
        r#"resource "aws_mq_broker" "sibling" { publicly_accessible = true }"#,
    );
    write(
        root,
        "nested/main.tf",
        r#"resource "aws_mq_broker" "nested" { publicly_accessible = true }"#,
    );
    let (exit, result) = scan(root, &["main.tf", "nested"], "--json");
    assert_eq!(exit, 3);
    let objects: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["object"].as_str().unwrap())
        .collect();
    assert_eq!(objects, ["aws_mq_broker.open", "aws_mq_broker.nested"]);
    assert_eq!(result["files_scanned"], 2);

    write(root, "context.tf", public);
    let (exit, result) = scan(root, &["main.tf"], "--json");
    assert_eq!(exit, 0);
    assert_eq!(result["findings"], serde_json::json!([]));
    assert_unchecked(&result, &[("aws_mq_broker.open", "resource")]);
    write(
        root,
        "context.tf",
        r#"
terraform {
  required_providers {
    aws = { source = "example/aws" }
  }
}
"#,
    );
    let (exit, result) = scan(root, &["main.tf"], "--json");
    assert_eq!(exit, 0);
    assert_eq!(result["findings"], serde_json::json!([]));
    assert_unchecked(&result, &[("aws_mq_broker.open", "provider")]);
    write(root, "context.tf", "");
    write(
        root,
        "main.tf",
        r#"
resource "aws_mq_broker" "open" {
  provider = aws.alias
  publicly_accessible = true
}
"#,
    );
    let (exit, result) = scan(root, &["main.tf"], "--json");
    assert_eq!(exit, 0);
    assert_eq!(result["findings"], serde_json::json!([]));
    assert_unchecked(&result, &[("aws_mq_broker.open", "provider")]);
}

#[test]
fn an_unsupported_or_invalid_sibling_blocks_a_conclusion_about_the_folder() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "main.tf",
        r#"resource "aws_mq_broker" "open" { publicly_accessible = true }"#,
    );
    for (name, contents, code, status) in [
        ("override.tf", "", 0, "incomplete"),
        ("a_override.tf", "", 0, "incomplete"),
        ("other.tf.json", "{}", 0, "incomplete"),
        ("invalid.tf", "resource {", 2, "unknown"),
    ] {
        write(dir.path(), name, contents);
        let (exit, result) = scan(dir.path(), &["main.tf"], "--json");
        assert_eq!(exit, code, "{name}");
        assert_eq!(result["status"], status, "{name}");
        assert_eq!(result["findings"], serde_json::json!([]), "{name}");
        assert_eq!(result["files_scanned"], 1, "{name}");
        assert!(
            result["unchecked"].as_array().unwrap().iter().any(|row| {
                row["object"] == "aws_mq_broker.open"
                    && row["reason"].as_str().unwrap().contains("context")
            }),
            "{name}"
        );
        std::fs::remove_file(dir.path().join(name)).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn linked_terraform_file_makes_the_folder_unknown_once() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "main.tf",
        r#"resource "aws_mq_broker" "closed" { publicly_accessible = false }"#,
    );
    std::os::unix::fs::symlink("main.tf", dir.path().join("link.tf")).unwrap();
    let (exit, result) = scan(dir.path(), &[".", "main.tf"], "--json");
    assert_eq!(exit, 2);
    assert_eq!(result["status"], "unknown");
    let errors = result["errors"].as_array().unwrap();
    assert_eq!(errors.len(), 1);
    assert!(errors[0]["path"].as_str().unwrap().ends_with("link.tf"));
}

#[test]
fn each_unevaluated_block_makes_the_scan_incomplete() {
    let cases: &[(&str, &[&str])] = &[
        (
            r#"data "aws_iam_policy_document" "example" {}"#,
            &["data.aws_iam_policy_document.example"],
        ),
        (
            "data aws_mq_broker copy { publicly_accessible = true }",
            &["data.aws_mq_broker.copy"],
        ),
        ("locals { public = false }", &["locals"]),
        (
            r#"module "remote" { source = "example/remote/aws" }"#,
            &["module.remote"],
        ),
        (r#"provider "aws" { alias = "other" }"#, &["provider.aws"]),
        (
            r#"resource "aws_iam_role" "deferred" {}"#,
            &["aws_iam_role.deferred"],
        ),
        (
            r#"resource "aws_mq_broker" {}"#,
            &["resource.aws_mq_broker"],
        ),
        (r#"output "example" { value = 1 }"#, &["output.example"]),
        (
            r#"variable "example" { default = 1 }"#,
            &["variable.example"],
        ),
        ("terraform {}\n", &["terraform"]),
        ("unknown custom {}\n", &["unknown.custom"]),
        ("# comment only\n", &["configuration"]),
        (
            "data aws_iam_policy_document example {\n  statement {\n    condition {}\n  }\n}\n",
            &[
                "data.aws_iam_policy_document.example",
                "statement",
                "condition",
            ],
        ),
        (
            "resource aws_mq_broker safe {\n  publicly_accessible = false\n  lifecycle {}\n}\n",
            &["aws_mq_broker.safe.lifecycle"],
        ),
    ];
    for (source, objects) in cases {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "main.tf", source);
        let (exit, result) = scan(dir.path(), &["."], "--json");
        assert_eq!(exit, 0, "{source}");
        assert_eq!(result["status"], "incomplete", "{source}");
        assert_eq!(result["files_scanned"], 1, "{source}");
        assert_eq!(result["findings"], serde_json::json!([]), "{source}");
        assert_eq!(result["errors"], serde_json::json!([]), "{source}");
        let rows = result["unchecked"].as_array().unwrap();
        assert_eq!(rows.len(), objects.len(), "{source}");
        for (row, object) in rows.iter().zip(*objects) {
            assert_eq!(row["object"], *object, "{source}");
            assert_eq!(row["format"], "terraform", "{source}");
            assert!(!row["reason"].as_str().unwrap().is_empty(), "{source}");
        }
    }
}

#[test]
fn named_file_counts_and_reports_only_selected_blocks() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "main.tf",
        "resource aws_mq_broker safe { publicly_accessible = false }",
    );
    write(
        dir.path(),
        "sibling.tf",
        "data aws_iam_policy_document deferred {}",
    );
    let (exit, selected) = scan(dir.path(), &["main.tf"], "--json");
    assert_eq!(exit, 0);
    assert_eq!(selected["status"], "no-issues-found");
    assert_eq!(selected["files_scanned"], 1);
    assert_unchecked(&selected, &[]);

    let (exit, whole) = scan(dir.path(), &["."], "--json");
    assert_eq!(exit, 0);
    assert_eq!(whole["status"], "incomplete");
    assert_eq!(whole["files_scanned"], 2);
    assert_unchecked(&whole, &[("data.aws_iam_policy_document.deferred", "data")]);
}

#[test]
fn discovery_excludes_backups_and_vendored_folders() {
    let open = "resource aws_mq_broker open { publicly_accessible = true }";
    let closed = "resource aws_mq_broker closed { publicly_accessible = false }";
    let cases = [
        (".backup.tf", open),
        (".copy.tf", closed),
        (".backup.tf.json", "{}"),
        (".copy_override.tf", open),
        (".terraform.tf", "not HCL!"),
        ("main.tf~", open),
        ("#main.tf#", open),
        ("main.tf.bak", open),
        ("vendor/main.tf", open),
        ("node_modules/main.tf", open),
        (".terraform/main.tf", open),
        (".git/main.tf", open),
    ];
    for (path, source) in cases {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "main.tf", closed);
        write(dir.path(), path, source);
        for selection in [".", "main.tf"] {
            let (exit, result) = scan(dir.path(), &[selection], "--json");
            assert_eq!(exit, 0, "{selection} with {path}: {result}");
            assert_eq!(
                result["status"], "no-issues-found",
                "{selection} with {path}"
            );
            assert_eq!(result["files_scanned"], 1, "{selection} with {path}");
            assert_unchecked(&result, &[]);
        }
    }
}

const SAFE_MQ: &str = "resource aws_mq_broker safe { publicly_accessible = false }";
const VALID_TERRAFORM_JSON: &str =
    r#"{"resource":{"aws_mq_broker":{"public":{"publicly_accessible":true}}}}"#;
const NODE_PORT_YAML: &str =
    "apiVersion: v1\nkind: Service\nmetadata: {name: backup}\nspec: {type: NodePort}\n";
const NODE_PORT_JSON: &str = r#"{"apiVersion":"v1","kind":"Service","metadata":{"name":"backup"},"spec":{"type":"NodePort"}}"#;

fn assert_clean_discovery(dir: &Path, case: &str) {
    let (exit, result) = scan(dir, &["."], "--json");
    assert_eq!(exit, 0, "{case}: {result}");
    assert_eq!(result["status"], "no-issues-found", "{case}: {result}");
    assert_eq!(result["files_scanned"], 1, "{case}: {result}");
    assert_eq!(result["errors"], serde_json::json!([]), "{case}: {result}");
}

#[test]
fn discovery_ignores_truncated_hidden_terraform_json() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "main.tf", SAFE_MQ);
    let path = ".cdktf.tf.json";
    write(
        dir.path(),
        path,
        r#"{"apiVersion":"v1","kind":"Service","spec":{"#,
    );
    assert_clean_discovery(dir.path(), path);
    let (exit, result) = scan(dir.path(), &[path], "--json");
    assert_eq!(exit, 2, "{result}");
    assert_eq!(result["unchecked"][0]["path"], path, "{result}");
}

#[cfg(unix)]
#[test]
fn discovery_ignores_unreadable_hidden_terraform_json() {
    use std::{fs, os::unix::fs::PermissionsExt};

    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "main.tf", SAFE_MQ);
    let path = ".cdktf.tf.json";
    write(dir.path(), path, NODE_PORT_JSON);
    let backup = dir.path().join(path);
    fs::set_permissions(&backup, fs::Permissions::from_mode(0o000)).unwrap();
    assert_clean_discovery(dir.path(), path);
}

#[test]
fn discovery_skips_only_hidden_terraform_configurations() {
    let public_mq = "resource aws_mq_broker public { publicly_accessible = true }";
    let cases = [
        (".valid.tf.json", NODE_PORT_JSON),
        (".generated.tf.json", VALID_TERRAFORM_JSON),
        (".main.tf.swp", public_mq),
        (".backup.tf", public_mq),
        ("infra/.backup.tf", public_mq),
        ("infra/.backup.tf.json", NODE_PORT_JSON),
        (".infra/.backup.tf", public_mq),
        (".infra/.backup.tf.json", NODE_PORT_JSON),
        (".infra/nested/.~stack.tf.json", NODE_PORT_JSON),
        (".infra/.main.tf.swp", public_mq),
    ];
    for (path, source) in cases {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "main.tf", SAFE_MQ);
        write(dir.path(), path, source);
        assert_clean_discovery(dir.path(), path);
    }
}

#[test]
fn discovery_checks_hidden_directories_and_non_terraform_dotfiles() {
    let dir = tempfile::tempdir().unwrap();
    let cases: &[(&str, &str, &[&str])] = &[
        (
            ".devcontainer/Dockerfile",
            "FROM ubuntu:latest\n",
            &["root-user", "unpinned-image"],
        ),
        (
            ".github/actions/release/Dockerfile",
            "FROM ubuntu:latest\n",
            &["root-user", "unpinned-image"],
        ),
        (".devcontainer/service.yaml", NODE_PORT_YAML, &["node-port"]),
        (
            ".github/actions/release/service.json",
            NODE_PORT_JSON,
            &["node-port"],
        ),
        (".devcontainer/.service.YML", NODE_PORT_YAML, &["node-port"]),
        (".service.yaml", NODE_PORT_YAML, &["node-port"]),
        (".service.json", NODE_PORT_JSON, &["node-port"]),
        (
            ".container.dockerfile",
            "FROM ubuntu:latest\n",
            &["root-user", "unpinned-image"],
        ),
        (
            ".config.tf/main.tf",
            "resource aws_mq_broker public { publicly_accessible = true }",
            &["tf-aws-mq-public"],
        ),
        (
            ".config.tf.json/service.yaml",
            NODE_PORT_YAML,
            &["node-port"],
        ),
        (
            ".github/actions/release/.draft.tf.json",
            NODE_PORT_JSON,
            &[],
        ),
        (".git/objects/service.yaml", NODE_PORT_YAML, &[]),
        (".terraform/providers/service.yaml", NODE_PORT_YAML, &[]),
    ];
    let mut expected = Vec::new();
    for (path, source, rules) in cases {
        write(dir.path(), path, source);
        expected.extend(rules.iter().map(|rule| (*path, *rule)));
    }
    expected.sort_unstable();

    for paths in [&["."][..], &[".", ".devcontainer", ".github"][..]] {
        let (exit, result) = scan(dir.path(), paths, "--json");
        assert_eq!(exit, 3, "{result}");
        assert_eq!(result["files_scanned"], 10, "{result}");
        assert_eq!(result["errors"], serde_json::json!([]), "{result}");
        assert_unchecked(&result, &[]);
        let mut found: Vec<_> = result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| {
                let path = row["path"].as_str().unwrap();
                (
                    path.strip_prefix("./").unwrap_or(path),
                    row["rule"].as_str().unwrap(),
                )
            })
            .collect();
        found.sort_unstable();
        assert_eq!(found, expected, "{result}");
    }
}

#[test]
fn explicitly_named_hidden_terraform_files_are_checked_once() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "main.tf", SAFE_MQ);
    let json = ".infra/.cdktf.tf.json";
    write(dir.path(), json, VALID_TERRAFORM_JSON);
    let native = ".infra/.backup.tf";
    write(
        dir.path(),
        native,
        "resource aws_mq_broker public { publicly_accessible = true }",
    );
    let (exit, result) = scan(dir.path(), &[".", json, native], "--json");
    assert_eq!(exit, 3, "{result}");
    assert_eq!(result["files_scanned"], 2, "{result}");
    assert_unchecked(&result, &[("module", "configuration")]);
    assert_eq!(result["unchecked"][0]["path"], json);

    let findings = result["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{result}");
    assert_eq!(findings[0]["path"], native, "{result}");
    assert_eq!(findings[0]["rule"], "tf-aws-mq-public", "{result}");
}

#[cfg(unix)]
#[test]
fn links_to_checked_files_in_hidden_directories_are_covered() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), ".github/.service.yaml", NODE_PORT_YAML);
    write(
        dir.path(),
        ".devcontainer/Dockerfile",
        "FROM ubuntu:latest\n",
    );
    for (target, link) in [
        (".github/.service.yaml", "service.yaml"),
        (".devcontainer/Dockerfile", "Dockerfile"),
    ] {
        std::os::unix::fs::symlink(target, dir.path().join(link)).unwrap();
    }
    let (exit, result) = scan(dir.path(), &["."], "--json");
    assert_eq!(exit, 3, "{result}");
    assert_eq!(result["files_scanned"], 2, "{result}");
    assert_eq!(result["errors"], serde_json::json!([]), "{result}");
    assert_eq!(result["skipped"].as_array().unwrap().len(), 2, "{result}");
}

#[test]
fn ignored_duplicates_do_not_hide_a_finding_and_can_be_named() {
    let dir = tempfile::tempdir().unwrap();
    let open = "resource aws_mq_broker open { publicly_accessible = true }";
    write(dir.path(), "main.tf", open);
    write(dir.path(), ".backup.tf", open);
    write(dir.path(), "vendor/main.tf", open);
    let cases: &[(&[&str], &[&str])] = &[
        (&["."], &["main.tf"]),
        (&["main.tf"], &["main.tf"]),
        (&[".backup.tf"], &[".backup.tf"]),
        (&["vendor/main.tf"], &["vendor/main.tf"]),
        (&[".", ".backup.tf"], &[".backup.tf", "main.tf"]),
    ];
    for (paths, expected) in cases {
        let (exit, result) = scan(dir.path(), paths, "--json");
        assert_eq!(exit, 3, "{paths:?}");
        assert_eq!(result["files_scanned"], expected.len(), "{paths:?}");
        assert_unchecked(&result, &[]);
        let findings: Vec<_> = result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| {
                let path = row["path"].as_str().unwrap();
                path.strip_prefix("./").unwrap_or(path)
            })
            .collect();
        assert_eq!(findings, *expected, "{paths:?}");
    }
}

#[cfg(unix)]
#[test]
fn a_hidden_link_never_blocks_a_visible_terraform_file() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "main.tf",
        "resource aws_mq_broker open { publicly_accessible = true }",
    );
    std::os::unix::fs::symlink("absent.tf", dir.path().join(".link.tf")).unwrap();
    for selection in [".", "main.tf"] {
        let (exit, result) = scan(dir.path(), &[selection], "--json");
        assert_eq!(exit, 3, "{selection}");
        assert_eq!(result["files_scanned"], 1, "{selection}");
        assert_eq!(result["errors"], serde_json::json!([]), "{selection}");
        assert_eq!(
            result["findings"].as_array().unwrap().len(),
            1,
            "{selection}"
        );
    }
}

#[derive(Clone, Copy)]
enum IngressOutcome {
    /// One administrative-port finding on this attribute.
    Finding(&'static str),
    /// These rules, in order, each reported on the attribute.
    Found(&'static [&'static str], &'static str),
    Checked,
    Unchecked(&'static str),
}

const ADMIN: &str = "tf-aws-sg-admin-port-open";
const ALL_PORTS: &str = "tf-aws-sg-all-ports-open";
const DATABASE: &str = "tf-aws-sg-database-port-open";
const SERVICE: &str = "tf-aws-sg-service-port-open";
const PORT: &str = "tf-aws-sg-port-open";
/// What a rule that opens every port to the internet reports.
const EVERY_PORT: &[&str] = &[ALL_PORTS, ADMIN, DATABASE];

fn write_ingress(dir: &Path, resource: &str, settings: &str) {
    let body = if resource == "aws_security_group" {
        format!("ingress {{\n{settings}\n}}")
    } else {
        format!("security_group_id = aws_security_group.example.id\n{settings}")
    };
    write(
        dir,
        "main.tf",
        format!("resource \"{resource}\" \"example\" {{\n{body}\n}}\n"),
    );
}

fn ingress_cases(resource: &str, cases: &[(&str, &str, IngressOutcome)]) {
    let dir = tempfile::tempdir().unwrap();
    let object = if resource == "aws_security_group" {
        "aws_security_group.example.ingress".to_owned()
    } else {
        format!("{resource}.example")
    };
    for &(name, fields, expected) in cases {
        let settings = fields.replace(';', "\n");
        write_ingress(dir.path(), resource, &settings);
        let (exit, result) = scan(dir.path(), &["main.tf"], "--json");
        let findings = result["findings"].as_array().unwrap();
        assert_eq!(result["errors"], serde_json::json!([]), "{name}: {result}");
        let expected = match expected {
            IngressOutcome::Finding(attribute) => IngressOutcome::Found(&[ADMIN], attribute),
            other => other,
        };
        match expected {
            IngressOutcome::Finding(_) => unreachable!(),
            IngressOutcome::Found(rules, attribute) => {
                assert_eq!(exit, 3, "{name}: {result}");
                assert_eq!(result["status"], "issues-found", "{name}");
                assert_unchecked(&result, &[]);
                let reported: Vec<_> = findings.iter().map(|f| f["rule"].clone()).collect();
                assert_eq!(reported, rules, "{name}: {result}");
                for finding in findings {
                    let severity = if finding["rule"] == PORT {
                        "medium"
                    } else {
                        "high"
                    };
                    assert_eq!(finding["object"], object, "{name}");
                    assert_eq!(finding["attribute"], attribute, "{name}");
                    assert_eq!(finding["format"], "terraform", "{name}");
                    assert_eq!(finding["severity"], severity, "{name}");
                    assert_eq!(finding["path"], "main.tf", "{name}");
                    let inline = resource == "aws_security_group";
                    assert_eq!(finding["line"], if inline { 2 } else { 1 }, "{name}");
                    assert_eq!(finding["end_line"], 3 + settings.lines().count(), "{name}");
                }
            }
            IngressOutcome::Checked => {
                assert_eq!(exit, 0, "{name}: {result}");
                assert_eq!(result["status"], "no-issues-found", "{name}");
                assert!(findings.is_empty(), "{name}: {result}");
                assert_unchecked(&result, &[]);
            }
            IngressOutcome::Unchecked(field) => {
                assert_eq!(exit, 0, "{name}: {result}");
                assert_eq!(result["status"], "incomplete", "{name}");
                assert!(findings.is_empty(), "{name}: {result}");
                assert_unchecked(&result, &[(object.as_str(), field)]);
            }
        }
    }
}

#[test]
fn inline_security_group_ingress_checks_only_supported_literal_sources_and_ports() {
    use IngressOutcome::{Checked, Finding, Found, Unchecked};
    ingress_cases(
        "aws_security_group",
        &[
            (
                "SSH at range start",
                r#"from_port=22;to_port=22;protocol="tcp";cidr_blocks=["0.0.0.0/0"]"#,
                Finding("cidr_blocks"),
            ),
            (
                "RDP at range end",
                r#"ipv6_cidr_blocks=["0:0:0:0:0:0:0:0/0"];to_port=3389;protocol="tcp";from_port=3300"#,
                Found(&[ADMIN, DATABASE], "ipv6_cidr_blocks"),
            ),
            (
                "all protocols and both families",
                r#"from_port=0;to_port=0;protocol="-1";cidr_blocks=["0.0.0.0/0"];ipv6_cidr_blocks=["::/0"]"#,
                Found(EVERY_PORT, "cidr_blocks"),
            ),
            (
                "mixed literal CIDRs",
                r#"protocol="tcp";from_port=22;to_port=22;cidr_blocks=["10.0.0.0/8", "0.0.0.0/0"];self=false;security_groups=[];prefix_list_ids=[]"#,
                Finding("cidr_blocks"),
            ),
            (
                "public HTTPS",
                r#"protocol="tcp";from_port=443;to_port=443;cidr_blocks=["0.0.0.0/0"]"#,
                Checked,
            ),
            (
                "private SSH",
                r#"protocol="tcp";from_port=22;to_port=22;cidr_blocks=["10.0.0.0/8"];ipv6_cidr_blocks=["fd00::/8"]"#,
                Checked,
            ),
            (
                "TCP zero is not all ports",
                r#"protocol="tcp";from_port=0;to_port=0;cidr_blocks=["0.0.0.0/0"]"#,
                Checked,
            ),
            (
                "variable in otherwise public list",
                r#"protocol="tcp";from_port=22;to_port=22;cidr_blocks=["0.0.0.0/0", var.other]"#,
                Unchecked("cidr_blocks"),
            ),
            (
                "computed IPv6 source",
                r#"protocol="tcp";from_port=22;to_port=22;cidr_blocks=["0.0.0.0/0"];ipv6_cidr_blocks=var.ipv6"#,
                Unchecked("ipv6_cidr_blocks"),
            ),
            (
                "unknown additional source",
                r#"protocol="tcp";from_port=22;to_port=22;cidr_blocks=["0.0.0.0/0"];self=var.self"#,
                Unchecked("self"),
            ),
            (
                "network bits are required",
                r#"protocol="tcp";from_port=22;to_port=22;cidr_blocks=["10.0.0.1/8"]"#,
                Unchecked("cidr_blocks"),
            ),
            (
                "numeric protocol is deferred",
                r#"protocol=6;from_port=22;to_port=22;cidr_blocks=["0.0.0.0/0"]"#,
                Unchecked("protocol"),
            ),
            (
                "reversed range",
                r#"protocol="tcp";from_port=23;to_port=22;cidr_blocks=["0.0.0.0/0"]"#,
                Unchecked("protocol"),
            ),
            (
                "variable port is deferred",
                r#"protocol="tcp";from_port=var.from;to_port=22;cidr_blocks=["0.0.0.0/0"]"#,
                Unchecked("from_port"),
            ),
        ],
    );
}

/// Spellings the check resolves as Terraform does (an integral float is that port), and the
/// ones it leaves unchecked instead of guessing: fractional ports, other letter cases and
/// non-canonical prefix lengths.
#[test]
fn ingress_literal_spellings_are_pinned() {
    use IngressOutcome::{Finding, Unchecked};
    ingress_cases(
        "aws_security_group",
        &[
            (
                "integral float ports",
                r#"protocol="tcp";from_port=22.0;to_port=2.2e1;cidr_blocks=["0.0.0.0/0"]"#,
                Finding("cidr_blocks"),
            ),
            (
                "fractional port",
                r#"protocol="tcp";from_port=21.5;to_port=22;cidr_blocks=["0.0.0.0/0"]"#,
                Unchecked("from_port"),
            ),
            (
                "upper-case protocol",
                r#"protocol="TCP";from_port=22;to_port=22;cidr_blocks=["0.0.0.0/0"]"#,
                Unchecked("protocol"),
            ),
            (
                "leading-zero IPv4 prefix",
                r#"protocol="tcp";from_port=22;to_port=22;cidr_blocks=["0.0.0.0/00"]"#,
                Unchecked("cidr_blocks"),
            ),
            (
                "leading-zero IPv6 prefix",
                r#"protocol="tcp";from_port=22;to_port=22;ipv6_cidr_blocks=["::/000"]"#,
                Unchecked("ipv6_cidr_blocks"),
            ),
        ],
    );
}

#[test]
fn legacy_standalone_security_group_rule_checks_ingress_only() {
    use IngressOutcome::{Checked, Finding, Found, Unchecked};
    ingress_cases(
        "aws_security_group_rule",
        &[
            (
                "WinRM HTTP",
                r#"type="ingress";protocol="tcp";from_port=5985;to_port=5985;cidr_blocks=["0.0.0.0/0"]"#,
                Finding("cidr_blocks"),
            ),
            (
                "WinRM HTTPS",
                r#"type="ingress";protocol="tcp";from_port=5986;to_port=5986;ipv6_cidr_blocks=["::/0"]"#,
                Finding("ipv6_cidr_blocks"),
            ),
            (
                "all keyword",
                r#"type="ingress";protocol="all";from_port=1;to_port=2;cidr_blocks=["0.0.0.0/0"]"#,
                Found(EVERY_PORT, "cidr_blocks"),
            ),
            (
                "all protocols",
                r#"type="ingress";protocol="-1";from_port=0;to_port=0;cidr_blocks=["0.0.0.0/0"]"#,
                Found(EVERY_PORT, "cidr_blocks"),
            ),
            (
                "Telnet",
                r#"type="ingress";protocol="tcp";from_port=23;to_port=23;cidr_blocks=["0.0.0.0/0"]"#,
                Finding("cidr_blocks"),
            ),
            (
                "egress",
                r#"type="egress";protocol="tcp";from_port=22;to_port=22;cidr_blocks=["0.0.0.0/0"]"#,
                Checked,
            ),
            (
                "private CIDR",
                r#"type="ingress";protocol="tcp";from_port=22;to_port=22;cidr_blocks=["172.16.0.0/12"]"#,
                Checked,
            ),
            (
                "computed direction",
                r#"type=var.direction;protocol="tcp";from_port=22;to_port=22;cidr_blocks=["0.0.0.0/0"]"#,
                Unchecked("type"),
            ),
            (
                "computed protocol",
                r#"type="ingress";protocol=local.protocol;from_port=22;to_port=22;cidr_blocks=["0.0.0.0/0"]"#,
                Unchecked("protocol"),
            ),
            (
                "non-CIDR source",
                r#"type="ingress";protocol="tcp";from_port=22;to_port=22;prefix_list_ids=["pl-0123"]"#,
                Unchecked("prefix_list_ids"),
            ),
            (
                "family mismatch",
                r#"type="ingress";protocol="tcp";from_port=22;to_port=22;cidr_blocks=["::/0"]"#,
                Unchecked("cidr_blocks"),
            ),
            (
                "malformed CIDR",
                r#"type="ingress";protocol="tcp";from_port=22;to_port=22;cidr_blocks=["0.0.0.0/33"]"#,
                Unchecked("cidr_blocks"),
            ),
        ],
    );
}

#[test]
fn vpc_security_group_ingress_rule_requires_a_single_literal_cidr() {
    use IngressOutcome::{Checked, Finding, Found, Unchecked};
    ingress_cases(
        "aws_vpc_security_group_ingress_rule",
        &[
            (
                "public IPv4",
                r#"ip_protocol="tcp";from_port=21;to_port=22;cidr_ipv4="0.0.0.0/0""#,
                Finding("cidr_ipv4"),
            ),
            (
                "public IPv6",
                r#"ip_protocol="tcp";from_port=3389;to_port=3390;cidr_ipv6="::/0""#,
                Finding("cidr_ipv6"),
            ),
            (
                "no ports for all protocols",
                r#"ip_protocol="-1";cidr_ipv6="::/0""#,
                Found(EVERY_PORT, "cidr_ipv6"),
            ),
            (
                "private IPv6",
                r#"ip_protocol="-1";cidr_ipv6="fd00::/8""#,
                Checked,
            ),
            (
                "public HTTP",
                r#"cidr_ipv4="0.0.0.0/0";to_port=80;from_port=80;ip_protocol="tcp""#,
                Found(&[PORT], "cidr_ipv4"),
            ),
            (
                "both address families",
                r#"ip_protocol="-1";cidr_ipv4="0.0.0.0/0";cidr_ipv6="::/0""#,
                Unchecked("cidr_ipv4"),
            ),
            (
                "group and CIDR",
                r#"ip_protocol="-1";cidr_ipv4="0.0.0.0/0";referenced_security_group_id=var.peer"#,
                Unchecked("referenced_security_group_id"),
            ),
            (
                "computed CIDR",
                r#"ip_protocol="-1";cidr_ipv4=var.cidr"#,
                Unchecked("cidr_ipv4"),
            ),
            (
                "signed CIDR prefix",
                r#"ip_protocol="-1";cidr_ipv4="0.0.0.0/+0""#,
                Unchecked("cidr_ipv4"),
            ),
            (
                "missing CIDR",
                r#"ip_protocol="-1""#,
                Unchecked("cidr_ipv4"),
            ),
            (
                "omitted TCP end port",
                r#"ip_protocol="tcp";from_port=22;cidr_ipv4="0.0.0.0/0""#,
                Unchecked("ip_protocol"),
            ),
            (
                "noninteger port",
                r#"ip_protocol="tcp";from_port=21.5;to_port=22;cidr_ipv4="0.0.0.0/0""#,
                Unchecked("from_port"),
            ),
            (
                "invalid port",
                r#"ip_protocol="tcp";from_port=22;to_port=65536;cidr_ipv4="0.0.0.0/0""#,
                Unchecked("to_port"),
            ),
        ],
    );
}

#[test]
fn only_direct_ingress_in_an_unexpanded_default_provider_group_is_checked() {
    let dir = tempfile::tempdir().unwrap();
    let source = r#"
resource "aws_security_group" "counted" {
  count = 0
  ingress {
    from_port = 22
    to_port = 22
    protocol = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_security_group" "alternate" {
  provider = aws.other
  ingress {
    from_port = 22
    to_port = 22
    protocol = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_security_group" "computed" {
  ingress = var.ingress
}
resource "aws_security_group" "mixed" {
  dynamic "ingress" {
    for_each = var.rules
    content {
      from_port = 22
      to_port = 22
      protocol = "tcp"
      cidr_blocks = ["0.0.0.0/0"]
    }
  }
  ingress {
    from_port = 443
    to_port = 443
    protocol = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port = 22
    to_port = 22
    protocol = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
"#;
    write(dir.path(), "main.tf", source);
    let (exit, result) = scan(dir.path(), &["main.tf"], "--json");
    assert_eq!(exit, 3, "{result}");
    assert_unchecked(
        &result,
        &[
            ("aws_security_group.counted", "count"),
            ("aws_security_group.counted.ingress", "ingress"),
            ("aws_security_group.alternate", "provider"),
            ("aws_security_group.alternate.ingress", "ingress"),
            ("aws_security_group.computed", "ingress"),
            ("aws_security_group.mixed.dynamic.ingress", "dynamic"),
            ("aws_security_group.mixed.content", "content"),
        ],
    );
    let findings = result["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{result}");
    assert_eq!(findings[0]["object"], "aws_security_group.mixed.ingress");

    let duplicate = r#"resource "aws_security_group" "mixed" {}"#;
    write(dir.path(), "sibling.tf", duplicate);
    let (exit, result) = scan(dir.path(), &["main.tf"], "--json");
    assert_eq!(exit, 0, "{result}");
    assert_eq!(result["status"], "incomplete");
    assert_eq!(result["findings"], serde_json::json!([]));
    assert!(result["unchecked"].as_array().unwrap().iter().any(|row| {
        row["object"] == "aws_security_group.mixed" && row["reason"] == "duplicate resource address"
    }));
}

#[test]
fn rows_for_blocks_nested_in_a_security_group_name_the_group() {
    let dir = tempfile::tempdir().unwrap();
    let source = r#"
resource "aws_security_group" "web" {
  ingress {
    from_port = 443
    to_port = 443
    protocol = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    from_port = 0
    to_port = 0
    protocol = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
  timeouts {
    delete = "2m"
  }
}
"#;
    write(dir.path(), "main.tf", source);
    let (exit, result) = scan(dir.path(), &["main.tf"], "--json");
    assert_eq!(exit, 0, "{result}");
    assert_eq!(result["status"], "incomplete", "{result}");
    assert_eq!(result["findings"], serde_json::json!([]), "{result}");
    // Egress is outside the ingress rule: it stays visible as unchecked, never silently clean.
    assert_unchecked(
        &result,
        &[
            ("aws_security_group.web.egress", "egress"),
            ("aws_security_group.web.timeouts", "timeouts"),
        ],
    );
}

#[test]
fn sarif_line_ranges_do_not_depend_on_the_rule() {
    let dir = tempfile::tempdir().unwrap();
    let source = r#"
resource "aws_mq_broker" "public" {
  publicly_accessible = true
}
resource "aws_security_group_rule" "ssh" {
  type = "ingress"
  security_group_id = "sg-123"
  protocol = "tcp"
  from_port = 22
  to_port = 22
  cidr_blocks = ["0.0.0.0/0"]
}
"#;
    write(dir.path(), "main.tf", source);
    let (exit, json) = scan(dir.path(), &["main.tf"], "--json");
    assert_eq!(exit, 3, "{json}");
    let rules: Vec<_> = json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule"].clone())
        .collect();
    assert_eq!(rules.len(), 2, "{json}");
    assert_ne!(rules[0], rules[1], "{json}");
    let (_, sarif) = scan(dir.path(), &["main.tf"], "--sarif");
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 2, "{sarif}");
    // Shared SARIF output treats every rule alike: each region spans the finding's own
    // line..end_line from --json (endLine only when it is past the start line).
    for (result, finding) in results.iter().zip(json["findings"].as_array().unwrap()) {
        let region = &result["locations"][0]["physicalLocation"]["region"];
        assert_eq!(region["startLine"], finding["line"], "{sarif}");
        let end = finding["end_line"].as_u64().unwrap();
        let want = (end > finding["line"].as_u64().unwrap()).then_some(end);
        assert_eq!(region["endLine"].as_u64(), want, "{sarif}");
    }
}

/// Which port rule a public ingress rule breaks: every port, administrative, database and the
/// other service ports are reported on their own; any other port but 443 is a medium finding.
#[test]
fn public_ingress_ports_are_classified_by_service() {
    use IngressOutcome::{Checked, Found, Unchecked};
    const OPEN: &str = r#"cidr_blocks=["0.0.0.0/0"]"#;
    let rows: Vec<(&str, String, IngressOutcome)> = [
        ("HTTP", "tcp", 80, 80, Found(&[PORT], "cidr_blocks")),
        ("HTTPS only", "tcp", 443, 443, Checked),
        ("HTTP/3 over UDP", "udp", 443, 443, Checked),
        (
            "HTTPS and one more",
            "tcp",
            443,
            444,
            Found(&[PORT], "cidr_blocks"),
        ),
        (
            "generic application port",
            "tcp",
            8080,
            8080,
            Found(&[PORT], "cidr_blocks"),
        ),
        (
            "port zero and one",
            "tcp",
            0,
            1,
            Found(&[PORT], "cidr_blocks"),
        ),
        (
            "MySQL",
            "tcp",
            3306,
            3306,
            Found(&[DATABASE], "cidr_blocks"),
        ),
        (
            "SQL Server range",
            "tcp",
            1430,
            1435,
            Found(&[DATABASE], "cidr_blocks"),
        ),
        (
            "etcd and Analysis Services",
            "tcp",
            2300,
            2400,
            Found(&[DATABASE], "cidr_blocks"),
        ),
        (
            "Redis at range end",
            "tcp",
            6000,
            6379,
            Found(&[DATABASE], "cidr_blocks"),
        ),
        (
            "Docker API",
            "tcp",
            2375,
            2376,
            Found(&[SERVICE], "cidr_blocks"),
        ),
        ("SMB", "tcp", 445, 445, Found(&[SERVICE], "cidr_blocks")),
        (
            "FTP beside SSH reports only SSH",
            "tcp",
            20,
            22,
            Found(&[ADMIN], "cidr_blocks"),
        ),
        (
            "SSH to PostgreSQL",
            "tcp",
            22,
            5432,
            Found(&[ADMIN, DATABASE], "cidr_blocks"),
        ),
        ("UDP DNS", "udp", 53, 53, Found(&[PORT], "cidr_blocks")),
        (
            "UDP SNMP",
            "udp",
            161,
            161,
            Found(&[SERVICE], "cidr_blocks"),
        ),
        (
            "UDP Memcached",
            "udp",
            11211,
            11211,
            Found(&[DATABASE], "cidr_blocks"),
        ),
        (
            "UDP 3389 is not an admin port",
            "udp",
            3389,
            3389,
            Found(&[PORT], "cidr_blocks"),
        ),
        (
            "UDP MongoDB port is not MongoDB",
            "udp",
            27017,
            27017,
            Found(&[PORT], "cidr_blocks"),
        ),
        (
            "full UDP range",
            "udp",
            0,
            65535,
            Found(&[ALL_PORTS, DATABASE], "cidr_blocks"),
        ),
        (
            "TCP from port 1 is every port",
            "tcp",
            1,
            65535,
            Found(EVERY_PORT, "cidr_blocks"),
        ),
        ("upper-case UDP", "UDP", 53, 53, Unchecked("protocol")),
    ]
    .into_iter()
    .map(|(name, protocol, from, to, outcome)| {
        let fields = format!(r#"protocol="{protocol}";from_port={from};to_port={to};{OPEN}"#);
        (name, fields, outcome)
    })
    .collect();
    let inline: Vec<_> = rows
        .iter()
        .map(|(name, fields, outcome)| (*name, fields.as_str(), *outcome))
        .collect();
    ingress_cases("aws_security_group", &inline);
    ingress_cases(
        "aws_security_group",
        &[
            (
                "ICMP echo",
                r#"protocol="icmp";from_port=-1;to_port=-1;cidr_blocks=["0.0.0.0/0"]"#,
                Checked,
            ),
            (
                "ICMPv6",
                r#"protocol="icmpv6";from_port=128;to_port=0;ipv6_cidr_blocks=["::/0"]"#,
                Checked,
            ),
            (
                "private MySQL",
                r#"protocol="tcp";from_port=3306;to_port=3306;cidr_blocks=["10.0.0.0/8"]"#,
                Checked,
            ),
            (
                "inline all keyword",
                r#"protocol="all";from_port=0;to_port=0;ipv6_cidr_blocks=["0000:0000:0000:0000:0000:0000:0000:0000/0"]"#,
                Found(EVERY_PORT, "ipv6_cidr_blocks"),
            ),
            (
                "inline all protocols with ports",
                r#"protocol="-1";from_port=22;to_port=22;cidr_blocks=["0.0.0.0/0"]"#,
                Unchecked("protocol"),
            ),
            (
                "UDP with a computed port",
                r#"protocol="udp";from_port=var.port;to_port=53;cidr_blocks=["0.0.0.0/0"]"#,
                Unchecked("from_port"),
            ),
        ],
    );
    ingress_cases(
        "aws_security_group_rule",
        &[
            (
                "egress to a database",
                r#"type="egress";protocol="tcp";from_port=3306;to_port=3306;cidr_blocks=["0.0.0.0/0"]"#,
                Checked,
            ),
            (
                "legacy SNMP",
                r#"type="ingress";protocol="udp";from_port=161;to_port=162;ipv6_cidr_blocks=["::/0"]"#,
                Found(&[SERVICE], "ipv6_cidr_blocks"),
            ),
            (
                "legacy ICMP",
                r#"type="ingress";protocol="icmp";from_port=8;to_port=0;cidr_blocks=["0.0.0.0/0"]"#,
                Checked,
            ),
            (
                "legacy HTTP",
                r#"type="ingress";protocol="tcp";from_port=80;to_port=80;cidr_blocks=["0.0.0.0/0"]"#,
                Found(&[PORT], "cidr_blocks"),
            ),
        ],
    );
    ingress_cases(
        "aws_vpc_security_group_ingress_rule",
        &[
            (
                "all protocols ignore the port range",
                r#"ip_protocol="-1";from_port=3389;to_port=3389;cidr_ipv6="::/0""#,
                Found(EVERY_PORT, "cidr_ipv6"),
            ),
            (
                "standalone Redis",
                r#"ip_protocol="tcp";from_port=6379;to_port=6379;cidr_ipv4="0.0.0.0/0""#,
                Found(&[DATABASE], "cidr_ipv4"),
            ),
            (
                "standalone Kibana",
                r#"ip_protocol="tcp";from_port=5601;to_port=5601;cidr_ipv4="0.0.0.0/0""#,
                Found(&[SERVICE], "cidr_ipv4"),
            ),
            (
                "standalone ICMP",
                r#"ip_protocol="icmp";from_port=8;to_port=0;cidr_ipv4="0.0.0.0/0""#,
                Checked,
            ),
            (
                "private UDP",
                r#"ip_protocol="udp";from_port=53;to_port=53;cidr_ipv4="192.168.0.0/16""#,
                Checked,
            ),
        ],
    );
}

#[test]
fn public_admin_ports_strictly_inside_tcp_ranges_are_findings() {
    use IngressOutcome::{Finding, Found};

    ingress_cases(
        "aws_security_group",
        &[
            (
                "SSH and Telnet",
                r#"protocol = "tcp"; from_port = 20; to_port = 25; cidr_blocks = ["0.0.0.0/0"]"#,
                Finding("cidr_blocks"),
            ),
            (
                "full TCP range",
                r#"protocol = "tcp"; from_port = 0; to_port = 65535; ipv6_cidr_blocks = ["::/0"]"#,
                Found(EVERY_PORT, "ipv6_cidr_blocks"),
            ),
            (
                "RDP",
                r#"protocol = "tcp"; from_port = 3000; to_port = 4000; cidr_blocks = ["0.0.0.0/0"]"#,
                Found(&[ADMIN, DATABASE], "cidr_blocks"),
            ),
            (
                "both WinRM ports",
                r#"protocol = "tcp"; from_port = 5984; to_port = 5987; ipv6_cidr_blocks = ["::/0"]"#,
                Found(&[ADMIN, DATABASE], "ipv6_cidr_blocks"),
            ),
            (
                "inline all protocols",
                r#"protocol = "-1"; from_port = 0; to_port = 0; cidr_blocks = ["0.0.0.0/0"]"#,
                Found(EVERY_PORT, "cidr_blocks"),
            ),
        ],
    );
    ingress_cases(
        "aws_security_group_rule",
        &[
            (
                "SSH and Telnet on legacy",
                r#"type = "ingress"; protocol = "tcp"; from_port = 20; to_port = 24; cidr_blocks = ["0.0.0.0/0"]"#,
                Finding("cidr_blocks"),
            ),
            (
                "unprivileged ports",
                r#"type = "ingress"; protocol = "tcp"; from_port = 1024; to_port = 65535; ipv6_cidr_blocks = ["::/0"]"#,
                Found(&[ADMIN, DATABASE], "ipv6_cidr_blocks"),
            ),
            (
                "RDP on dual stack",
                r#"type = "ingress"; protocol = "tcp"; from_port = 3388; to_port = 3390; ipv6_cidr_blocks = ["::/0"]; cidr_blocks = ["0.0.0.0/0"]"#,
                Finding("cidr_blocks"),
            ),
            (
                "legacy all protocols",
                r#"type = "ingress"; protocol = "-1"; from_port = 0; to_port = 0; ipv6_cidr_blocks = ["::/0"]"#,
                Found(EVERY_PORT, "ipv6_cidr_blocks"),
            ),
        ],
    );
    ingress_cases(
        "aws_vpc_security_group_ingress_rule",
        &[
            (
                "narrow Telnet overlap",
                r#"ip_protocol = "tcp"; from_port = 21; to_port = 24; cidr_ipv6 = "::/0""#,
                Finding("cidr_ipv6"),
            ),
            (
                "RDP and WinRM",
                r#"ip_protocol = "tcp"; from_port = 3000; to_port = 6000; cidr_ipv4 = "0.0.0.0/0""#,
                Found(&[ADMIN, DATABASE], "cidr_ipv4"),
            ),
            (
                "full standalone TCP range",
                r#"ip_protocol = "tcp"; from_port = 0; to_port = 65535; cidr_ipv6 = "::/0""#,
                Found(EVERY_PORT, "cidr_ipv6"),
            ),
            (
                "standalone all protocols",
                r#"ip_protocol = "-1"; cidr_ipv4 = "0.0.0.0/0""#,
                Found(EVERY_PORT, "cidr_ipv4"),
            ),
        ],
    );
}

#[test]
fn ingress_baseline_requires_review_when_exposure_changes() {
    const INLINE: &str = "aws_security_group";
    const LEGACY: &str = "aws_security_group_rule";
    const VPC: &str = "aws_vpc_security_group_ingress_rule";
    const SSH: &str =
        r#"protocol = "tcp"; from_port = 22; to_port = 22; cidr_blocks = ["0.0.0.0/0"]"#;
    const TCP_ALL: &str =
        r#"protocol = "tcp"; from_port = 0; to_port = 65535; cidr_blocks = ["0.0.0.0/0"]"#;
    const LEGACY_ALL: &str = r#"type = "ingress"; protocol = "-1"; from_port = 0; to_port = 0; ipv6_cidr_blocks = ["::/0"]"#;
    for (name, resource, reviewed, changed, accepted) in [
        (
            "moved and reformatted SSH",
            INLINE,
            SSH,
            r#";; # approved rule; cidr_blocks = ["0.0.0.0/0"]; to_port=22; protocol="tcp"; from_port=22"#,
            true,
        ),
        (
            "SSH to RDP",
            INLINE,
            SSH,
            r#"protocol = "tcp"; from_port = 3389; to_port = 3389; cidr_blocks = ["0.0.0.0/0"]"#,
            false,
        ),
        (
            "SSH to Telnet",
            INLINE,
            SSH,
            r#"protocol = "tcp"; from_port = 23; to_port = 23; cidr_blocks = ["0.0.0.0/0"]"#,
            false,
        ),
        (
            "lower bound only",
            INLINE,
            SSH,
            r#"protocol = "tcp"; from_port = 20; to_port = 22; cidr_blocks = ["0.0.0.0/0"]"#,
            false,
        ),
        (
            "upper bound only",
            INLINE,
            SSH,
            r#"protocol = "tcp"; from_port = 22; to_port = 25; cidr_blocks = ["0.0.0.0/0"]"#,
            false,
        ),
        ("SSH to full TCP range", INLINE, SSH, TCP_ALL, false),
        (
            "SSH to all protocols",
            INLINE,
            SSH,
            r#"protocol = "-1"; from_port = 0; to_port = 0; cidr_blocks = ["0.0.0.0/0"]"#,
            false,
        ),
        (
            "full TCP range to all protocols",
            INLINE,
            TCP_ALL,
            r#"protocol = "-1"; from_port = 0; to_port = 0; cidr_blocks = ["0.0.0.0/0"]"#,
            false,
        ),
        (
            "IPv4 to dual stack",
            INLINE,
            SSH,
            r#"ipv6_cidr_blocks = ["::/0"]; protocol = "tcp"; from_port = 22; to_port = 22; cidr_blocks = ["0.0.0.0/0"]"#,
            false,
        ),
        (
            "IPv6 to dual stack",
            LEGACY,
            LEGACY_ALL,
            r#"type = "ingress"; protocol = "all"; from_port = 22; to_port = 22; ipv6_cidr_blocks = ["::/0"]; cidr_blocks = ["0.0.0.0/0"]"#,
            false,
        ),
        (
            "IPv4 to IPv6",
            VPC,
            r#"ip_protocol = "tcp"; from_port = 22; to_port = 22; cidr_ipv4 = "0.0.0.0/0""#,
            r#"ip_protocol = "tcp"; from_port = 22; to_port = 22; cidr_ipv6 = "::/0""#,
            false,
        ),
        (
            "standalone SSH to all protocols",
            VPC,
            r#"ip_protocol = "tcp"; from_port = 22; to_port = 22; cidr_ipv6 = "::/0""#,
            r#"ip_protocol = "-1"; cidr_ipv6 = "::/0""#,
            false,
        ),
        (
            "legacy all-protocol alias and ignored bounds",
            LEGACY,
            LEGACY_ALL,
            r#"type = "ingress"; protocol = "all"; from_port = 22; to_port = 3389; ipv6_cidr_blocks = ["0:0:0:0:0:0:0:0/0"]"#,
            true,
        ),
        (
            "CIDR order and narrow sources",
            INLINE,
            SSH,
            r#"protocol = "tcp"; from_port = 22; to_port = 22; ipv6_cidr_blocks = ["2001:db8::/32"]; cidr_blocks = ["10.0.0.0/8", "0.0.0.0/0", "0.0.0.0/0"]"#,
            true,
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        write_ingress(dir.path(), resource, &reviewed.replace(';', "\n"));
        let (exit, result) = scan(
            dir.path(),
            &["main.tf", "--write-baseline", "baseline.json"],
            "--json",
        );
        assert_eq!(exit, 3, "{name}: {result}");
        let baseline_path = dir.path().join("baseline.json");
        let mut baseline: Value =
            serde_json::from_slice(&std::fs::read(&baseline_path).unwrap()).unwrap();
        for entry in baseline["accepted"].as_array_mut().unwrap() {
            entry["reason"] = "Reviewed ingress exposure".into();
        }
        write(dir.path(), "baseline.json", baseline.to_string());
        let admin = |entries: &Value| -> Vec<Value> {
            entries
                .as_array()
                .unwrap()
                .iter()
                .filter(|entry| entry["rule"] == ADMIN)
                .cloned()
                .collect()
        };
        let reviewed = admin(&baseline["accepted"]);
        assert_eq!(reviewed.len(), 1, "{name}: {baseline}");
        let original = &reviewed[0]["fingerprint"];

        write_ingress(dir.path(), resource, &changed.replace(';', "\n"));
        if name == "moved and reformatted SSH" {
            let path = dir.path().join("main.tf");
            let input = std::fs::read_to_string(path).unwrap();
            write(dir.path(), "main.tf", format!("\n\n{input}"));
        }
        let (exit, result) = scan(
            dir.path(),
            &["main.tf", "--baseline", "baseline.json"],
            "--json",
        );
        assert_eq!(exit, if accepted { 0 } else { 3 }, "{name}: {result}");
        assert_unchecked(&result, &[]);
        let findings = admin(&result["findings"]);
        assert_eq!(findings.len(), 1, "{name}: {result}");
        let finding = &findings[0];
        assert_eq!(finding["accepted"], accepted, "{name}: {finding}");
        assert_eq!(
            &finding["fingerprint"] == original,
            accepted,
            "{name}: {finding}"
        );
        assert_eq!(
            admin(&result["baseline"]["stale"]).len(),
            usize::from(!accepted),
            "{name}: {result}"
        );
    }
}

#[test]
fn inline_block_state_does_not_leak_into_following_resources() {
    type Case<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)]);
    let cases: [Case<'_>; 9] = [
        (
            "nsg into s3 bucket",
            r#"
resource "azurerm_network_security_group" "a" {}
resource "aws_s3_bucket" "b" {
  security_rule {
    direction              = "Inbound"
    access                 = "Allow"
    protocol               = "Tcp"
    destination_port_range = "22"
    source_address_prefix  = "*"
  }
}
"#,
            &[("aws_s3_bucket.b.security_rule", "security_rule")],
        ),
        (
            "nsg into azure storage account",
            r#"
resource "azurerm_network_security_group" "a" {}
resource "azurerm_storage_account" "b" {
  account_tier                  = "Standard"
  min_tls_version               = "TLS1_2"
  https_traffic_only_enabled    = true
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
  security_rule {
    direction              = "Inbound"
    access                 = "Allow"
    protocol               = "Tcp"
    destination_port_range = "3389"
    source_address_prefix  = "*"
  }
}
"#,
            &[("azurerm_storage_account.b.security_rule", "security_rule")],
        ),
        (
            "ec2 instance into s3 bucket",
            r#"
resource "aws_instance" "a" {
  root_block_device {
    encrypted = true
  }
}
resource "aws_s3_bucket" "b" {
  ebs_block_device {
    encrypted = false
  }
  root_block_device {
    encrypted = false
  }
}
"#,
            &[
                ("aws_s3_bucket.b.ebs_block_device", "ebs_block_device"),
                ("aws_s3_bucket.b.root_block_device", "root_block_device"),
            ],
        ),
        (
            "launch configuration into azure linux vm",
            r#"
resource "aws_launch_configuration" "a" {
  root_block_device {
    encrypted = true
  }
}
resource "azurerm_linux_virtual_machine" "b" {
  disable_password_authentication = true
  ebs_block_device {
    encrypted = false
  }
}
"#,
            &[(
                "azurerm_linux_virtual_machine.b.ebs_block_device",
                "ebs_block_device",
            )],
        ),
        (
            "nsg across kubernetes pod into s3 bucket",
            r#"
resource "azurerm_network_security_group" "a" {}
resource "kubernetes_pod" "mid" {
  metadata { name = "p" }
  spec {
    automount_service_account_token = false
    container {
      name  = "c"
      image = "alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
      security_context {
        allow_privilege_escalation = false
        read_only_root_filesystem  = true
        run_as_non_root            = true
        capabilities { drop = ["ALL"] }
        seccomp_profile { type = "RuntimeDefault" }
      }
      resources { limits = { cpu = "100m", memory = "128Mi" } }
    }
  }
}
resource "aws_s3_bucket" "b" {
  security_rule {
    direction              = "Inbound"
    access                 = "Allow"
    protocol               = "Tcp"
    destination_port_range = "22"
    source_address_prefix  = "*"
  }
}
"#,
            &[("aws_s3_bucket.b.security_rule", "security_rule")],
        ),
        (
            "ec2 instance across google sql into s3 bucket",
            r#"
resource "aws_instance" "a" {
  root_block_device {
    encrypted = true
  }
}
resource "google_sql_database_instance" "mid" {
  database_version = "MYSQL_8_0"
  settings {
    ip_configuration {
      ipv4_enabled = false
      require_ssl  = true
    }
    backup_configuration { enabled = true }
    database_flags {
      name  = "skip_show_database"
      value = "on"
    }
  }
}
resource "aws_s3_bucket" "b" {
  ebs_block_device {
    encrypted = false
  }
}
"#,
            &[("aws_s3_bucket.b.ebs_block_device", "ebs_block_device")],
        ),
        (
            "ec2 instance across disabled module into s3 bucket",
            r#"
resource "aws_instance" "a" {
  root_block_device {
    encrypted = true
  }
}
module "off" {
  source = "./child"
  count  = 0
}
resource "aws_s3_bucket" "b" {
  ebs_block_device {
    encrypted = false
  }
}
"#,
            &[("aws_s3_bucket.b.ebs_block_device", "ebs_block_device")],
        ),
        (
            "security group into s3 bucket with ingress block",
            r#"
resource "aws_security_group" "a" {
  ingress {
    protocol    = "tcp"
    from_port   = 443
    to_port     = 443
    cidr_blocks = ["10.0.0.0/8"]
  }
}
resource "aws_s3_bucket" "b" {
  ingress {
    protocol    = "tcp"
    from_port   = 22
    to_port     = 22
    cidr_blocks = ["0.0.0.0/0"]
  }
}
"#,
            &[("aws_s3_bucket.b.ingress", "ingress")],
        ),
        (
            "iam role into s3 bucket with inline_policy block",
            r#"
resource "aws_iam_role" "a" {
  name = "r"
}
resource "aws_s3_bucket" "b" {
  inline_policy {
    name   = "p"
    policy = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}"
  }
}
"#,
            &[
                ("aws_iam_role.a", "managed_policy_arns"),
                ("aws_s3_bucket.b.inline_policy", "inline_policy"),
            ],
        ),
    ];

    for (name, source, expected_unchecked) in cases {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "main.tf", source);
        let (exit, result) = scan(dir.path(), &["main.tf"], "--json");
        assert_eq!(result["errors"], serde_json::json!([]), "{name}: {result}");
        assert_eq!(exit, 0, "{name}: {result}");
        assert_eq!(result["status"], "incomplete", "{name}: {result}");
        assert_eq!(
            result["findings"],
            serde_json::json!([]),
            "{name}: {result}"
        );
        assert_unchecked(&result, expected_unchecked);
    }

    // Positive control: real inline rules after an early-continue resource still fire.
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "main.tf",
        r#"
resource "aws_s3_bucket" "first" {}
resource "azurerm_network_security_group" "nsg" {
  security_rule {
    direction              = "Inbound"
    access                 = "Allow"
    protocol               = "Tcp"
    destination_port_range = "22"
    source_address_prefix  = "*"
  }
}
resource "aws_instance" "web" {
  root_block_device {
    encrypted = true
  }
  ebs_block_device {
    encrypted = false
  }
}
"#,
    );
    let (exit, result) = scan(dir.path(), &["main.tf"], "--json");
    assert_eq!(exit, 3, "{result}");
    assert_eq!(result["status"], "issues-found", "{result}");
    assert_unchecked(&result, &[]);
    let mut found: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["rule"].as_str().unwrap().to_owned(),
                f["object"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    found.sort();
    assert_eq!(
        found,
        vec![
            (
                "tf-aws-instance-volume-not-encrypted".to_owned(),
                "aws_instance.web.ebs_block_device".to_owned(),
            ),
            (
                "tf-azure-nsg-sensitive-port-open".to_owned(),
                "azurerm_network_security_group.nsg.security_rule".to_owned(),
            ),
        ],
        "{result}"
    );
}
