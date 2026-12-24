use super::{scan, write};
use serde_json::{json, Value};

const TOPIC: &str = "aws_sns_topic";
const QUEUE: &str = "aws_sqs_queue";
const TOPIC_RULE: &str = "tf-aws-sns-not-encrypted";
const QUEUE_RULE: &str = "tf-aws-sqs-not-encrypted";

fn inspect(kind: &str, args: &str) -> Value {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "messages.tf",
        format!("resource {kind} inbox {{\n name = \"inbox\"\n {args}\n}}"),
    );
    let (code, result) = scan(dir.path(), &["messages.tf"], "--json");
    assert_eq!(result["errors"], json!([]), "{args} {result}");
    assert_eq!(
        code,
        if result["findings"] == json!([]) {
            0
        } else {
            3
        }
    );
    result
}

fn check(kind: &str, args: &str, expected: Option<(&str, u64)>, gap: Option<&str>) {
    let result = inspect(kind, args);
    let findings = result["findings"].as_array().unwrap();
    assert_eq!(
        findings.len(),
        expected.iter().count(),
        "{kind} {args} {result}"
    );
    if let Some((rule, line)) = expected {
        assert_eq!(findings[0]["rule"], rule, "{args} {result}");
        assert_eq!(findings[0]["line"], line);
        assert_eq!(findings[0]["severity"], "medium");
    }
    let gaps = result["unchecked"].as_array().unwrap();
    if let Some(field) = gap {
        assert!(gaps.iter().any(|r| r["value"] == field), "{args} {result}");
    } else {
        assert!(gaps.is_empty(), "{args} {result}");
    }
}

#[test]
fn sqs_warning_explains_how_to_switch_to_a_kms_key() {
    let result = inspect(QUEUE, "sqs_managed_sse_enabled = false");
    let warning = &result["findings"][0];
    assert_eq!(warning["rule"], QUEUE_RULE);
    let message = warning["message"].as_str().unwrap();
    assert!(
        message.contains("remove sqs_managed_sse_enabled"),
        "{message}"
    );
    assert!(message.contains("kms_master_key_id"), "{message}");
}

#[test]
fn sns_needs_a_key_but_a_queue_can_use_managed_encryption() {
    check(TOPIC, "", Some((TOPIC_RULE, 1)), None);
    check(
        TOPIC,
        "kms_master_key_id = \"\"",
        Some((TOPIC_RULE, 3)),
        None,
    );
    check(
        QUEUE,
        "sqs_managed_sse_enabled = false",
        Some((QUEUE_RULE, 3)),
        None,
    );
    check(QUEUE, "sqs_managed_sse_enabled = true", None, None);
    check(QUEUE, "", None, Some("sqs_managed_sse_enabled"));
    for key in [
        "alias/aws/sns",
        "alias/team/data",
        "12345678-1234-1234-1234-123456789abc",
        "arn:aws:kms:us-east-1:111122223333:key/12345678-1234-1234-1234-123456789abc",
    ] {
        check(TOPIC, &format!("kms_master_key_id = \"{key}\""), None, None);
    }
    check(QUEUE, "kms_master_key_id = \"alias/aws/sqs\"", None, None);
}

#[test]
fn unknown_keys_and_conflicting_controls_are_not_assumed_safe() {
    for kind in [TOPIC, QUEUE] {
        for key in [
            "null",
            "var.key",
            "123",
            "\"alias/\"",
            "\"alias/bad key\"",
            "\"broken\"",
        ] {
            check(
                kind,
                &format!("kms_master_key_id = {key}"),
                None,
                Some("kms_master_key_id"),
            );
        }
        for (meta, field) in [
            ("provider = aws.west", "provider"),
            ("count = 1", "count"),
            ("for_each = var.names", "for_each"),
            ("lifecycle { ignore_changes = all }", "lifecycle"),
        ] {
            check(kind, meta, None, Some(field));
        }
    }
    for value in ["null", "var.enabled", "\"false\"", "1"] {
        check(
            QUEUE,
            &format!("sqs_managed_sse_enabled = {value}"),
            None,
            Some("sqs_managed_sse_enabled"),
        );
    }
    for key in ["\"\"", "var.key", "\"alias/aws/sqs\""] {
        check(
            QUEUE,
            &format!("sqs_managed_sse_enabled = false\nkms_master_key_id = {key}"),
            None,
            Some("kms_master_key_id"),
        );
    }
}

#[test]
fn topic_policy_and_message_encryption_are_checked_independently() {
    let policy = r#"policy = jsonencode({ Statement = [{ Effect = "Allow", Principal = "*", Action = "sns:Publish", Resource = "*" }] })"#;
    let result = inspect(TOPIC, policy);
    let rules = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["rule"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(rules.len(), 2, "{result}");
    assert!(rules.contains(&TOPIC_RULE));
    assert!(rules.contains(&"tf-aws-sns-policy-public"));
    let unresolved = inspect(TOPIC, &format!("{policy}\nkms_master_key_id = var.key"));
    assert_eq!(
        unresolved["findings"][0]["rule"],
        "tf-aws-sns-policy-public"
    );
    assert_eq!(unresolved["unchecked"][0]["value"], "kms_master_key_id");
}

#[test]
fn message_encryption_distinguishes_empty_keys_and_service_aliases() {
    for (kind, key) in [
        (QUEUE, ""),
        (QUEUE, "alias/aws/sns"),
        (TOPIC, "alias/aws/sqs"),
        (TOPIC, "alias/team@prod"),
        (QUEUE, "alias/team.prod"),
    ] {
        check(
            kind,
            &format!("kms_master_key_id = \"{key}\""),
            None,
            Some("kms_master_key_id"),
        );
    }
    for len in [256, 257] {
        let alias = format!("alias/{}", "a".repeat(len - "alias/".len()));
        check(
            TOPIC,
            &format!("kms_master_key_id = \"{alias}\""),
            None,
            (len > 256).then_some("kms_master_key_id"),
        );
    }
    check(
        TOPIC,
        r#"kms_master_key_id = ("alias/team/prod")"#,
        None,
        None,
    );
    check(
        QUEUE,
        "sqs_managed_sse_enabled = (false)",
        Some((QUEUE_RULE, 3)),
        None,
    );
}

#[test]
fn foreign_provider_leaves_one_unchecked_row_per_resource() {
    for kind in [TOPIC, QUEUE] {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "provider.tf",
            "terraform {\n required_providers {\n aws = { source = \"other/aws\" }\n }\n}",
        );
        write(
            dir.path(),
            "messages.tf",
            format!("resource {kind} inbox {{}}"),
        );
        let (code, result) = scan(dir.path(), &["messages.tf"], "--json");
        assert_eq!(code, 0, "{result}");
        assert_eq!(result["errors"], json!([]));
        assert_eq!(result["findings"], json!([]));
        let rows = result["unchecked"].as_array().unwrap();
        assert_eq!(rows.len(), 1, "{result}");
        assert_eq!(rows[0]["object"], format!("{kind}.inbox"));
        assert_eq!(rows[0]["value"], "provider");
    }
}
