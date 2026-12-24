use super::{scan, write};
use serde_json::{json, Value};

const STREAM: &str = "aws_kinesis_stream";
const DELIVERY: &str = "aws_kinesis_firehose_delivery_stream";
const CLUSTER: &str = "aws_msk_cluster";

fn check(resource: &str, args: &str, expected: &[(&str, u64)], gaps: &[&str]) {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "main.tf",
        format!("resource {resource} example {{\n{args}\n}}"),
    );
    let (code, report) = scan(dir.path(), &["main.tf"], "--json");
    assert_eq!(report["errors"], json!([]), "{args}: {report}");
    assert_eq!(
        code,
        if expected.is_empty() { 0 } else { 3 },
        "{args}: {report}"
    );
    let rows = report["findings"].as_array().unwrap();
    assert_eq!(rows.len(), expected.len(), "{args}: {report}");
    for (finding, (rule, line)) in rows.iter().zip(expected) {
        assert_eq!(finding["rule"], *rule, "{args}: {report}");
        assert_eq!(finding["line"], *line, "{args}: {report}");
        assert_eq!(finding["severity"], "high");
    }
    let unchecked = report["unchecked"].as_array().unwrap();
    if gaps.is_empty() {
        assert!(unchecked.is_empty(), "{args}: {report}");
    }
    for field in gaps {
        assert!(
            unchecked.iter().any(|u: &Value| u["value"] == *field),
            "{args}: {report}"
        );
    }
}

#[test]
fn kinesis_storage_settings() {
    const RULE: &str = "tf-aws-kinesis-not-encrypted";
    check(STREAM, "shard_count = 1", &[(RULE, 1)], &[]);
    check(STREAM, "encryption_type = \"NONE\"", &[(RULE, 2)], &[]);
    check(
        STREAM,
        "encryption_type = \"KMS\"\nkms_key_id = \"alias/aws/kinesis\"",
        &[],
        &[],
    );
    for mode in ["null", "var.mode", "\"AES256\"", "false"] {
        check(
            STREAM,
            &format!("encryption_type = {mode}"),
            &[],
            &["encryption_type"],
        );
    }
    for args in [
        "encryption_type = \"KMS\"",
        "kms_key_id = var.key",
        "encryption_type = \"KMS\"\nkms_key_id = null",
        "encryption_type = \"NONE\"\nkms_key_id = \"alias/aws/kinesis\"",
    ] {
        check(STREAM, args, &[], &["kms_key_id"]);
    }
}

#[test]
fn firehose_encryption_is_only_for_direct_delivery() {
    const RULE: &str = "tf-aws-firehose-not-encrypted";
    check(DELIVERY, "", &[(RULE, 1)], &[]);
    check(DELIVERY, "server_side_encryption {}", &[(RULE, 2)], &[]);
    check(
        DELIVERY,
        "server_side_encryption {\n enabled = false\n}",
        &[(RULE, 3)],
        &[],
    );
    check(
        DELIVERY,
        "server_side_encryption { enabled = true }",
        &[],
        &[],
    );
    check(
        DELIVERY,
        "server_side_encryption {\n enabled = true\n key_type = \"AWS_OWNED_CMK\"\n}",
        &[],
        &[],
    );
    for source in ["kinesis_source_configuration", "msk_source_configuration"] {
        check(DELIVERY, &format!("{source} {{}}"), &[], &[source]);
        check(
            DELIVERY,
            &format!("dynamic \"{source}\" {{}}"),
            &[],
            &[source],
        );
    }
    for (body, gap) in [
        ("enabled = null", "enabled"),
        ("enabled = var.on", "enabled"),
        ("enabled = \"false\"", "enabled"),
        ("enabled = true\nkey_type = \"UNKNOWN\"", "key_type"),
        (
            "enabled = true\nkey_type = \"CUSTOMER_MANAGED_CMK\"",
            "key_arn",
        ),
        ("key_arn = var.key", "key_arn"),
    ] {
        check(
            DELIVERY,
            &format!("server_side_encryption {{\n{body}\n}}"),
            &[],
            &[gap],
        );
    }
    for body in [
        "dynamic \"server_side_encryption\" {}",
        "server_side_encryption {}\nserver_side_encryption {}",
        "server_side_encryption = var.config",
        "server_side_encryption \"extra\" {}",
    ] {
        check(DELIVERY, body, &[], &["server_side_encryption"]);
    }
}

#[test]
fn msk_checks_both_connections_independently() {
    const CLIENT: &str = "tf-aws-msk-client-plaintext";
    const INTERNAL: &str = "tf-aws-msk-internal-plaintext";
    let transit =
        |args: &str| format!("encryption_info {{\n encryption_in_transit {{\n{args}\n }}\n}}");
    check(CLUSTER, "", &[], &[]);
    check(CLUSTER, "encryption_info {}", &[], &[]);
    check(
        CLUSTER,
        &transit("client_broker = \"TLS\"\nin_cluster = true"),
        &[],
        &[],
    );
    for mode in ["PLAINTEXT", "TLS_PLAINTEXT"] {
        check(
            CLUSTER,
            &transit(&format!("client_broker = \"{mode}\"\nin_cluster = false")),
            &[(CLIENT, 4), (INTERNAL, 5)],
            &[],
        );
    }
    check(
        CLUSTER,
        &transit("client_broker = var.mode\nin_cluster = false"),
        &[(INTERNAL, 5)],
        &["client_broker"],
    );
    check(
        CLUSTER,
        &transit("client_broker = \"PLAINTEXT\"\nin_cluster = null"),
        &[(CLIENT, 4)],
        &["in_cluster"],
    );
    check(
        CLUSTER,
        "encryption_info {\n dynamic \"encryption_in_transit\" {}\n}",
        &[],
        &["encryption_in_transit"],
    );
    check(
        CLUSTER,
        "encryption_info {}\nencryption_info {}",
        &[],
        &["encryption_info"],
    );
    for (args, key) in [
        ("count = 1", "count"),
        ("for_each = var.clusters", "for_each"),
        ("provider = aws.alias", "provider"),
    ] {
        check(
            CLUSTER,
            &format!("{args}\n{}", transit("in_cluster = false")),
            &[],
            &[key],
        );
    }
}

#[test]
fn customer_keys_must_match_the_requested_encryption_mode() {
    let arn = "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789abc";
    let stream = |key: &str| format!("encryption_type = \"KMS\"\nkms_key_id = \"{key}\"");
    let delivery = |key: &str| {
        format!("server_side_encryption {{\n enabled = true\n key_type = \"CUSTOMER_MANAGED_CMK\"\n key_arn = \"{key}\"\n}}")
    };
    check(STREAM, &stream(arn), &[], &[]);
    check(DELIVERY, &delivery(arn), &[], &[]);
    for invalid in [
        "",
        "arn:example:key/unknown",
        "bad-key",
        &arn.replace("arn:aws:", "arn:aws-cn:"),
    ] {
        check(STREAM, &stream(invalid), &[], &["kms_key_id"]);
        check(DELIVERY, &delivery(invalid), &[], &["key_arn"]);
    }
}
