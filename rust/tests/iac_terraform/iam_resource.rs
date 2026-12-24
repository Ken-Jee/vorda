use super::{assert_unchecked, scan, write};
use serde_json::{json, Value};
use std::{path::Path, process::Command};

const PROVIDER: &str = r#"provider "aws" {
  region = "us-east-1"
  allowed_account_ids = ["123456789012"]
}"#;
const SQS: &str = "aws_sqs_queue";
const SQS_NAME: &str = r#"name = "example""#;
const SNS: &str = "aws_sns_topic";
const SNS_RULE: &str = "tf-aws-sns-policy-public";
const KMS: &str = "aws_kms_key";
const KMS_RULE: &str = "tf-aws-kms-key-policy-public";
const KMS_ARN: &str =
    r#"arn = "arn:aws:kms:us-east-1:123456789012:key/abcd1234-1234-1234-1234-123456789a01""#;
const SQS_RULE: &str = "tf-aws-sqs-policy-public";
const OPEN: &str =
    r#"Effect = "Allow", Principal = "*", Action = "sqs:SendMessage", Resource = "*""#;

// Keep encryption independent of the resource policy under test.
fn message_encryption(kind: &str) -> &'static str {
    match kind {
        SNS => "kms_master_key_id = \"alias/aws/sns\"\n  ",
        SQS => "sqs_managed_sse_enabled = true\n  ",
        _ => "",
    }
}

fn policy(kind: &str, target: &str, statements: &str) -> String {
    let encryption = message_encryption(kind);
    format!(
        "resource \"{kind}\" \"example\" {{\n  {target}\n  {encryption}policy = jsonencode({{Statement = [{statements}]}})\n}}\n"
    )
}

fn check(source: &str, context: &str, kind: &str, rule: Option<&str>, unchecked: Option<&str>) {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "context.tf", format!("{PROVIDER}\n{context}"));
    write(dir.path(), "policy.tf", source);
    let (exit, result) = scan(dir.path(), &["policy.tf"], "--json");
    assert_eq!(
        result["errors"],
        serde_json::json!([]),
        "{source}: {result}"
    );
    assert_eq!(
        exit,
        if rule.is_some() { 3 } else { 0 },
        "{source}: {result}"
    );
    let findings = result["findings"].as_array().unwrap();
    let object = format!("{kind}.example");
    assert_eq!(
        findings.len(),
        usize::from(rule.is_some()),
        "{source}: {result}"
    );
    if let Some(rule) = rule {
        assert_eq!(findings[0]["rule"], rule, "{source}: {result}");
        assert_eq!(findings[0]["object"], object, "{source}: {result}");
        assert_eq!(findings[0]["attribute"], "policy", "{source}: {result}");
        assert_eq!(
            findings[0]["baseline_eligible"], false,
            "{source}: {result}"
        );
    }
    let lifecycle = format!("{object}.lifecycle");
    let mut expected: Vec<_> = unchecked
        .into_iter()
        .map(|field| (object.as_str(), field))
        .collect();
    if source.contains("\nlifecycle {") {
        expected.push((lifecycle.as_str(), "lifecycle"));
    }
    assert_unchecked(&result, &expected);
}

#[test]
fn service_actions_and_policy_forms() {
    for (kind, target, namespace, actions, outside, rule) in [
        (
            "aws_ecr_repository_policy",
            r#"repository = "team/image""#,
            "ecr",
            ["BatchGetImage", "PutImage"],
            ["GetAuthorizationToken", "DescribeRegistries"],
            "tf-aws-ecr-policy-public",
        ),
        (
            "aws_sqs_queue_policy",
            r#"queue_url = "https://sqs.us-east-1.amazonaws.com/123456789012/test""#,
            "sqs",
            ["ReceiveMessage", "SendMessage"],
            ["AddPermission", "ListQueues"],
            SQS_RULE,
        ),
        (
            SQS,
            SQS_NAME,
            "sqs",
            ["GetQueueAttributes", "DeleteMessage"],
            ["CreateQueue", "SetQueueAttributes"],
            SQS_RULE,
        ),
        (
            "aws_sns_topic_policy",
            r#"arn = "arn:aws:sns:us-east-1:123456789012:test""#,
            "sns",
            ["Subscribe", "Publish"],
            ["ListTopics", "SetSMSAttributes"],
            "tf-aws-sns-policy-public",
        ),
        (
            SNS,
            r#"name = "example""#,
            "sns",
            ["Subscribe", "Publish"],
            ["CreateTopic", "SetSubscriptionAttributes"],
            "tf-aws-sns-policy-public",
        ),
        (
            "aws_kms_key_policy",
            r#"key_id = "abcd1234-1234-1234-1234-123456789a01""#,
            "kms",
            ["DescribeKey", "RevokeGrant"],
            ["ListKeys", "ScheduleKeyDeletion"],
            "tf-aws-kms-key-policy-public",
        ),
        (
            KMS,
            KMS_ARN,
            "kms",
            ["Decrypt", "CreateGrant"],
            ["CreateKey", "PutKeyPolicy"],
            "tf-aws-kms-key-policy-public",
        ),
    ] {
        let first = format!("{namespace}:{}", actions[0]);
        let second = format!("{namespace}:{}", actions[1]);
        let glob = format!("{namespace}:{}*", &actions[0][..3]);
        for (action, finding) in [
            (format!("\"{first}\""), true),
            (format!("\"{}\"", second.to_ascii_uppercase()), true),
            (format!("[\"{first}\", \"{second}\"]"), true),
            (format!("\"{glob}\""), true),
            (format!("\"{namespace}:*\""), true),
            ("\"*\"".into(), true),
            (
                format!(
                    "\"{namespace}:{}\"",
                    actions[1].replacen(&actions[1][..1], "?", 1)
                ),
                true,
            ),
            (format!("\"{namespace}:{}\"", outside[0]), false),
            (format!("\"{namespace}:{}\"", outside[1]), false),
            ("\"ec2:DescribeInstances\"".into(), false),
        ] {
            check(
                &policy(
                    kind,
                    target,
                    &format!(
                        r#"{{Effect = "Allow", Principal = "*", Action = {action}, Resource = "*"}}"#
                    ),
                ),
                "",
                kind,
                finding.then_some(rule),
                (!finding
                    || kind == "aws_kms_key_policy"
                        && matches!(action.as_str(), "\"kms:*\"" | "\"*\""))
                .then_some("policy"),
            );
        }
    }
}

#[test]
fn principal_forms_and_computed_unions() {
    for (principal, finding, partial) in [
        (r#""*""#, true, false),
        (r#"{ AWS = "*" }"#, true, false),
        (r#"{ AWS = ["*"] }"#, true, false),
        (r#"{ AWS = ["123456789012", "*"] }"#, true, false),
        (
            r#"{ AWS = ["*", "arn:aws:iam::123456789012:root"] }"#,
            true,
            false,
        ),
        (
            r#"{ AWS = "*", Service = "sns.amazonaws.com" }"#,
            true,
            false,
        ),
        (r#"{ Service = var.service, AWS = "*" }"#, true, true),
        (r#"{ Service = [var.service], AWS = "*" }"#, true, true),
        (r#"{ AWS = ["*", var.account] }"#, true, true),
        (r#"{ AWS = [var.account, "*"] }"#, true, true),
        (r#"{ AWS = var.account }"#, false, true),
        (r#"{ AWS = ["123456789012", var.account] }"#, false, true),
        (r#"{ AWS = "123456789012" }"#, false, false),
        (
            r#"{ Service = ["sns.amazonaws.com", "s3.amazonaws.com"] }"#,
            false,
            false,
        ),
        (r#"{ "*" = "*" }"#, false, true),
        (r#"{ Service = "*" }"#, false, true),
    ] {
        let statements = format!(
            r#"{{Effect = "Allow", Principal = {principal}, Action = "sqs:SendMessage", Resource = "*"}}"#
        );
        check(
            &policy(SQS, SQS_NAME, &statements),
            "",
            SQS,
            finding.then_some(SQS_RULE),
            partial.then_some("policy"),
        );
    }
}

#[test]
fn computed_action_resource_and_statement_alternatives() {
    for (action, resource, finding) in [
        (r#"["sqs:SendMessage", var.action]"#, r#""*""#, true),
        (r#"[var.action, "sqs:SendMessage"]"#, r#""*""#, true),
        (r#"["sqs:*", var.action]"#, r#"["*", var.resource]"#, true),
        (
            r#"["sqs:ReceiveMessage", var.action]"#,
            r#"[var.resource, "*"]"#,
            true,
        ),
        (r#""sqs:SendMessage""#, r#"["*", var.resource]"#, true),
        (r#""sqs:SendMessage""#, r#"[var.resource, "*"]"#, true),
        (r#""SQS:Send*""#, r#"[var.resource, "*"]"#, true),
        ("var.action", r#""*""#, false),
        (r#""sqs:SendMessage""#, "var.resource", false),
        ("var.action", "var.resource", false),
    ] {
        let statements = format!(
            r#"{{Effect = "Allow", Principal = "*", Action = {action}, Resource = {resource}}}"#
        );
        check(
            &policy(SQS, SQS_NAME, &statements),
            "",
            SQS,
            finding.then_some(SQS_RULE),
            Some("policy"),
        );
    }
    let unsupported = format!(r#"{{{OPEN}, Condition = var.condition}}"#);
    for statements in [
        format!("{{{OPEN}}}, {unsupported}"),
        format!("{unsupported}, {{{OPEN}}}"),
    ] {
        check(
            &policy(SQS, SQS_NAME, &statements),
            "",
            SQS,
            Some(SQS_RULE),
            Some("policy"),
        );
    }
    for deny in [
        r#"{Effect = "Deny", Principal = "*", Action = "sqs:SendMessage", Resource = "*"}"#,
        r#"{Effect = var.effect, Principal = "*", Action = "sqs:SendMessage", Resource = "*"}"#,
    ] {
        for statements in [format!("{{{OPEN}}}, {deny}"), format!("{deny}, {{{OPEN}}}")] {
            check(
                &policy(SQS, SQS_NAME, &statements),
                "",
                SQS,
                None,
                Some("policy"),
            );
        }
    }
}

#[test]
fn caller_conditions_and_source_conditions() {
    let principal_arn = r#"arn:aws:iam::123456789012:role/Consumer"#;
    for (test, key, values, restricted, partial) in [
        (
            "StringEquals",
            "aws:PrincipalAccount",
            r#""123456789012""#,
            true,
            false,
        ),
        (
            "StringEquals",
            "AWS:PRINCIPALACCOUNT",
            r#"["123456789012", "210987654321"]"#,
            true,
            false,
        ),
        (
            "StringLike",
            "aws:PrincipalAccount",
            r#"["123456789012", "*"]"#,
            false,
            false,
        ),
        (
            "StringLike",
            "aws:PrincipalAccount",
            r#"["**", "123456789012"]"#,
            false,
            false,
        ),
        (
            "StringLikeIfExists",
            "aws:PrincipalAccount",
            r#""*""#,
            false,
            false,
        ),
        (
            "StringEqualsIfExists",
            "aws:PrincipalAccount",
            r#""123456789012""#,
            false,
            true,
        ),
        (
            "StringNotEquals",
            "aws:PrincipalAccount",
            r#""123456789012""#,
            false,
            true,
        ),
        (
            "StringEquals",
            "aws:PrincipalOrgID",
            r#""o-123456789a""#,
            true,
            false,
        ),
        (
            "ArnLike",
            "aws:PrincipalArn",
            r#""arn:aws:iam::*:role/Consumer""#,
            false,
            true,
        ),
        (
            "ArnLike",
            "aws:PrincipalArn",
            r#""arn:aws:iam::123456789012:role/*""#,
            true,
            false,
        ),
        (
            "ArnEquals",
            "aws:PrincipalArn",
            &format!("\"{principal_arn}\""),
            true,
            false,
        ),
        (
            "StringEquals",
            "aws:PrincipalAccount",
            r#"["123456789012", var.account]"#,
            false,
            true,
        ),
        (
            "StringEquals",
            "aws:PrincipalAccount",
            r#"[var.account, "123456789012"]"#,
            false,
            true,
        ),
        ("Bool", "aws:SecureTransport", "true", false, false),
        (
            "Bool",
            "aws:MultiFactorAuthPresent",
            r#"["true"]"#,
            false,
            false,
        ),
        (
            "StringEquals",
            "sts:ExternalId",
            r#""tenant/example""#,
            false,
            true,
        ),
    ] {
        let statements =
            format!(r#"{{{OPEN}, Condition = {{ {test} = {{ "{key}" = {values} }} }} }}"#);
        check(
            &policy(SQS, SQS_NAME, &statements),
            "",
            SQS,
            (!restricted && !partial).then_some(SQS_RULE),
            partial.then_some("policy"),
        );
    }
    for principal in [
        r#""*""#,
        r#"{AWS = "*"}"#,
        r#"{AWS = ["123456789012", "*"]}"#,
        r#"{Service = "sns.amazonaws.com", AWS = "*"}"#,
        r#"{Service = ["sns.amazonaws.com", "s3.amazonaws.com"]}"#,
        r#"{Service = "lambda.amazonaws.com"}"#,
        r#"{Service = [var.service, "sns.amazonaws.com"]}"#,
        r#"{Service = "sns.amazonaws.com"}"#,
    ] {
        for (operator, key, value) in [
            (
                "ArnEquals",
                "aws:SourceArn",
                "arn:aws:sns:us-east-1:123456789012:test",
            ),
            ("StringEquals", "aws:SourceAccount", "123456789012"),
        ] {
            let statements = format!(
                r#"{{ Effect = "Allow", Principal = {principal}, Action = "sqs:SendMessage", Resource = "*",
                Condition = {{ {operator} = {{ "{key}" = "{value}" }} }} }}"#
            );
            let supported = principal == r#"{Service = "sns.amazonaws.com"}"#;
            check(
                &policy(SQS, SQS_NAME, &statements),
                "",
                SQS,
                None,
                (!supported).then_some("policy"),
            );
        }
    }
    let and = format!(
        r#"{{{OPEN}, Condition = {{ StringLike = {{ "aws:PrincipalAccount" = ["123456789012", "*"] }},
        ArnLike = {{ "aws:PrincipalArn" = "{principal_arn}" }} }} }}"#
    );
    check(&policy(SQS, SQS_NAME, &and), "", SQS, None, None);
}

#[test]
fn resource_operands_must_cover_the_policy_recipient() {
    const KIND: &str = "aws_sqs_queue_policy";
    const TARGET: &str = "queue_url = aws_sqs_queue.target.id";
    const CONTEXT: &str = r#"
resource "aws_sqs_queue" "target" { name = "target" }
resource "aws_sqs_queue" "other" { name = "other" }
"#;
    for (resource, finding, partial) in [
        (r#""*""#, true, false),
        ("aws_sqs_queue.target.arn", true, false),
        ("(aws_sqs_queue.target.arn)", true, false),
        ("[aws_sqs_queue.target.arn]", true, false),
        ("[aws_sqs_queue.target.arn, var.arn]", true, true),
        ("[var.arn, aws_sqs_queue.target.arn]", true, true),
        ("aws_sqs_queue.other.arn", false, true),
        ("aws_sqs_queue.target.id", false, true),
        ("aws_sqs_queue.target[0].arn", false, true),
        (r#""arn:aws:sqs:us-east-1:123456789012:other""#, false, true),
        (r#""\u0000recipient-arn""#, false, true),
    ] {
        let statements = format!(
            r#"{{Effect = "Allow", Principal = "*", Action = "sqs:SendMessage", Resource = {resource}}}"#
        );
        check(
            &policy(KIND, TARGET, &statements),
            CONTEXT,
            KIND,
            finding.then_some(SQS_RULE),
            partial.then_some("policy"),
        );
    }

    for target in [
        "queue_url = var.url",
        "queue_url = aws_sqs_queue.missing.id",
        "queue_url = aws_sqs_queue.target[0].id",
        "queue_url = aws_sqs_queue.target.arn",
        "queue_url = aws_sns_topic.target.id",
        "queue_url = local.url",
        "queue_url = null",
        "queue_url = \"target\"",
        "queue_url = aws_sqs_queue.target.name",
        "queue_url = \"https://example.com/target\"",
    ] {
        check(
            &policy(KIND, target, &format!("{{{OPEN}}}")),
            CONTEXT,
            KIND,
            None,
            Some("queue_url"),
        );
    }
}

#[test]
fn provider_policy_document_principal_and_resource_alternatives() {
    const KIND: &str = "aws_sqs_queue_policy";
    for (principals, resources, finding, partial) in [
        ("principals {\n type = \"*\"\n identifiers = [\"*\"]\n}", "aws_sqs_queue.target.arn", true, false),
        ("principals {\n type = \"AWS\"\n identifiers = [\"*\"]\n}", "aws_sqs_queue.target.arn", true, false),
        ("principals {\n type = \"AWS\"\n identifiers = [\"123456789012\", \"*\"]\n}", "aws_sqs_queue.target.arn", true, false),
        ("principals {\n type = \"AWS\"\n identifiers = [\"*\", var.account]\n}", "aws_sqs_queue.target.arn", true, true),
        ("principals {\n type = \"AWS\"\n identifiers = [var.account, \"*\"]\n}", "aws_sqs_queue.target.arn", true, true),
        ("principals {\n type = \"AWS\"\n identifiers = [\"*\"]\n}\nprincipals {\n type = \"Service\"\n identifiers = var.service\n}", "aws_sqs_queue.target.arn", true, true),
        ("principals {\n type = \"AWS\"\n identifiers = [\"*\"]\n}", "var.arn, aws_sqs_queue.target.arn", true, true),
        ("principals {\n type = \"AWS\"\n identifiers = [\"*\"]\n}", "aws_sqs_queue.target.arn, var.arn", true, true),
        ("principals {\n type = \"AWS\"\n identifiers = [\"*\"]\n}", "aws_sqs_queue.missing.arn", false, true),
        ("principals {\n type = \"AWS\"\n identifiers = var.accounts\n}", "aws_sqs_queue.target.arn", false, true),
    ] {
        let context = format!(r#"
resource "aws_sqs_queue" "target" {{ name = "target" }}
data "aws_iam_policy_document" "grant" {{
  statement {{
    actions = ["sqs:SendMessage"]
    resources = [{resources}]
    {principals}
  }}
}}
locals {{ grant = data.aws_iam_policy_document.grant.json }}
"#);
        let source = r#"
resource "aws_sqs_queue_policy" "example" {
  queue_url = aws_sqs_queue.target.id
  policy = local.grant
}
"#;
        check(source, &context, KIND, finding.then_some(SQS_RULE), partial.then_some("policy"));
    }
}

#[test]
fn standalone_policy_region_mismatches_keep_the_grant_visible() {
    const KIND: &str = "aws_ecr_repository_policy";
    const RULE: &str = "tf-aws-ecr-policy-public";
    const STATEMENT: &str = r#"{Effect = "Allow", Principal = "*", Action = "ecr:BatchGetImage", Resource = aws_ecr_repository.target.arn}"#;
    const EAST: &str = "region = \"us-east-1\"";
    const WEST: &str = "region = \"us-west-2\"";
    const COMPUTED: &str = "region = var.region";
    for (attachment, repository) in [
        ("", ""),
        ("region = null", ""),
        ("", "region = (null)"),
        (EAST, ""),
        (WEST, ""),
        (COMPUTED, ""),
        ("", EAST),
        ("", WEST),
        ("", COMPUTED),
        (EAST, WEST),
        (EAST, EAST),
        (WEST, WEST),
    ] {
        let context = format!("resource \"aws_ecr_repository\" \"target\" {{\n name = \"team/image\"\n {repository}\n}}");
        let target = format!("repository = aws_ecr_repository.target.name\n {attachment}");
        check(
            &policy(KIND, &target, STATEMENT),
            &context,
            KIND,
            Some(RULE),
            None,
        );
    }
}

#[test]
fn kms_public_operations_require_a_compatible_key() {
    for (spec, usage, positive, negative) in [
        (
            "SYMMETRIC_DEFAULT",
            "ENCRYPT_DECRYPT",
            &[
                "Encrypt",
                "Decrypt",
                "ReEncrypt*",
                "GenerateDataKey",
                "GenerateDataKeyPairWithoutPlaintext",
                "GetKeyRotationStatus",
            ][..],
            &[
                "GetPublicKey",
                "Sign",
                "Verify",
                "GenerateMac",
                "VerifyMac",
                "DeriveSharedSecret",
                "RetireGrant",
            ][..],
        ),
        (
            "RSA_2048",
            "SIGN_VERIFY",
            &["Sign", "Verify", "GetPublicKey", "RevokeGrant"],
            &[
                "Encrypt",
                "Decrypt",
                "GenerateDataKey",
                "ReEncryptFrom",
                "GetKeyRotationStatus",
                "RetireGrant",
            ],
        ),
        (
            "RSA_3072",
            "ENCRYPT_DECRYPT",
            &["Encrypt", "Decrypt", "ReEncryptTo", "GetPublicKey"],
            &[
                "Sign",
                "GenerateDataKey",
                "GenerateDataKeyPair",
                "GenerateMac",
                "RetireGrant",
            ],
        ),
        (
            "HMAC_256",
            "GENERATE_VERIFY_MAC",
            &["GenerateMac", "VerifyMac", "DescribeKey"],
            &[
                "Sign",
                "Verify",
                "GetPublicKey",
                "Decrypt",
                "GetKeyRotationStatus",
                "RetireGrant",
            ],
        ),
        (
            "ECC_NIST_P256",
            "KEY_AGREEMENT",
            &["DeriveSharedSecret", "GetPublicKey"],
            &["Sign", "Verify", "Decrypt", "RetireGrant"],
        ),
        (
            "ECC_NIST_P384",
            "SIGN_VERIFY",
            &["Sign", "GetPublicKey"],
            &["DeriveSharedSecret", "Encrypt", "RetireGrant"],
        ),
        (
            "ECC_SECG_P256K1",
            "KEY_AGREEMENT",
            &[],
            &["DeriveSharedSecret", "GetPublicKey"],
        ),
        (
            "FUTURE",
            "ENCRYPT_DECRYPT",
            &[],
            &["Encrypt", "GetPublicKey", "DescribeKey"],
        ),
    ] {
        let settings =
            format!("{KMS_ARN}\n customer_master_key_spec = \"{spec}\"\n key_usage = \"{usage}\"");
        for (actions, effective) in [(positive, true), (negative, false)] {
            for action in actions {
                let grant = format!(
                    r#"{{Effect = "Allow", Principal = "*", Action = "kms:{action}", Resource = "*"}},
                {{Sid = "Allow key administration", Effect = "Allow", Principal = {{AWS = "arn:aws:iam::123456789012:root"}}, Action = "kms:*", Resource = "*"}}"#
                );
                check(
                    &policy(KMS, &settings, &grant),
                    "",
                    KMS,
                    effective.then_some(KMS_RULE),
                    (!effective).then_some("policy"),
                );
            }
        }
    }
    for (action, finding, partial) in [
        (r#""kms:RetireGrant""#, false, true),
        (r#""KMS:RETIREGRANT""#, false, true),
        (r#""kms:Retire*""#, false, true),
        (r#""kms:RetireGran?""#, false, true),
        (r#"["kms:RetireGrant"]"#, false, true),
        (r#"["kms:RetireGrant", "kms:ListKeys"]"#, false, true),
        (r#"["kms:RetireGrant", "kms:RevokeGrant"]"#, true, true),
        (r#"["kms:RevokeGrant", "kms:RetireGrant"]"#, true, true),
        (r#""kms:RevokeGrant""#, true, false),
        (r#""kms:Rev*""#, true, false),
    ] {
        let grant =
            format!(r#"{{Effect = "Allow", Principal = "*", Action = {action}, Resource = "*"}}"#);
        check(
            &policy(KMS, KMS_ARN, &grant),
            "",
            KMS,
            finding.then_some(KMS_RULE),
            partial.then_some("policy"),
        );
    }
    let kind = "aws_kms_key_policy";
    for (target, spec, usage, finding) in [
        (
            "aws_kms_key.target.id",
            "\"RSA_2048\"",
            "\"SIGN_VERIFY\"",
            true,
        ),
        (
            "aws_kms_key.target.key_id",
            "var.spec",
            "\"SIGN_VERIFY\"",
            false,
        ),
        ("aws_kms_key.target.arn", "\"RSA_2048\"", "var.usage", false),
        ("aws_kms_key.target.id", "null", "null", false),
        (
            "\"abcd1234-1234-1234-1234-123456789a01\"",
            "null",
            "null",
            false,
        ),
    ] {
        let context = format!("resource \"{KMS}\" \"target\" {{\n {KMS_ARN}\n customer_master_key_spec = {spec}\n key_usage = {usage}\n}}");
        check(
            &policy(
                kind,
                &format!("key_id = {target}"),
                r#"{Effect = "Allow", Principal = "*", Action = "kms:Sign", Resource = "*"}"#,
            ),
            &context,
            kind,
            finding.then_some(KMS_RULE),
            (!finding).then_some("policy"),
        );
    }
}

#[test]
fn resource_policy_sids_follow_the_service_policy_grammar() {
    for (kind, settings, action, rule) in [
        (
            "aws_ecr_repository_policy",
            "repository = \"image\"",
            "ecr:BatchGetImage",
            "tf-aws-ecr-policy-public",
        ),
        (SQS, SQS_NAME, "sqs:SendMessage", SQS_RULE),
        (SNS, "name = \"example\"", "sns:Publish", SNS_RULE),
        (KMS, KMS_ARN, "kms:Decrypt", KMS_RULE),
    ] {
        for (sid, valid) in [
            (r#""Enable IAM User Permissions""#, true),
            (r#""pos1_1""#, true),
            (r#""__default_statement_ID""#, true),
            (r#""allow-public-read""#, true),
            (r#""allow public_grant-1""#, true),
            (r#""MixedCase19""#, true),
            (r#""""#, true),
            ("var.sid", false),
            ("123", false),
            ("null", false),
        ] {
            let grant = format!(
                r#"{{Sid = {sid}, Effect = "Allow", Principal = "*", Action = "{action}", Resource = "*"}}"#
            );
            check(
                &policy(kind, settings, &grant),
                "",
                kind,
                valid.then_some(rule),
                (!valid).then_some("policy"),
            );
        }
        let source = format!(
            r#"resource "{kind}" "example" {{
            {settings}
            {}policy = data.aws_iam_policy_document.public.json
        }}"#,
            message_encryption(kind)
        );
        let context = format!(
            r#"
data "aws_iam_policy_document" "source" {{
  statement {{
    sid = "allow public_grant-1"
    actions = ["{action}"]
    resources = ["*"]
    principals {{
      type = "AWS"
      identifiers = ["123456789012"]
    }}
  }}
}}
data "aws_iam_policy_document" "public" {{
  source_policy_documents = [data.aws_iam_policy_document.source.json]
  statement {{
    sid = "allow public_grant-1"
    actions = ["{action}"]
    resources = ["*"]
    principals {{
      type = "AWS"
      identifiers = ["*"]
    }}
  }}
}}"#
        );
        check(&source, &context, kind, Some(rule), None);
    }
    for sid in ["allows all", "allow_all", "allow-all"] {
        check(
            &policy(
                "aws_iam_policy",
                r#"name = "example""#,
                &format!(r#"{{Sid = "{sid}", Effect = "Allow", Action = "*", Resource = "*"}}"#),
            ),
            "",
            "aws_iam_policy",
            None,
            Some("policy"),
        );
    }
}

#[test]
fn policy_attachment_guards_detect_registry_and_lifecycle() {
    const KIND: &str = "aws_ecr_repository_policy";
    const RULE: &str = "tf-aws-ecr-policy-public";
    const GRANT: &str =
        r#"{Effect = "Allow", Principal = "*", Action = "ecr:BatchGetImage", Resource = "*"}"#;
    for (repository, context) in [
        (r#""image""#, ""),
        (
            "aws_ecr_repository.target.id",
            r#"resource "aws_ecr_repository" "target" { name = "image" }"#,
        ),
    ] {
        for extra in [
            "",
            "registry_id = \"123456789012\"",
            "registry_id = var.registry",
            "registry_id = null",
            "registry_id = (\"123456789012\")",
            "registry_id = local.registry",
            "lifecycle {\n ignore_changes = [policy]\n}",
            "lifecycle {\n prevent_destroy = true\n}",
            "lifecycle {\n create_before_destroy = true\n}",
            "lifecycle {\n replace_triggered_by = [terraform_data.replace]\n}",
            "lifecycle {\n ignore_changes = all\n}",
        ] {
            let target = format!("repository = {repository}\n{extra}");
            check(
                &policy(KIND, &target, GRANT),
                context,
                KIND,
                extra.is_empty().then_some(RULE),
                (!extra.is_empty()).then_some("policy"),
            );
        }
    }
}

#[test]
fn sns_literal_resource_must_match_the_attachment_arn() {
    const KIND: &str = "aws_sns_topic_policy";
    const ARN: &str = "arn:aws:sns:us-east-1:123456789012:events.fifo";
    for (resource, finding, partial) in [
        (format!("\"{ARN}\""), true, false),
        (format!("(\"{ARN}\")"), true, false),
        (format!("[\"{ARN}\"]"), true, false),
        (format!("[\"{ARN}\", var.other]"), true, true),
        (format!("[var.other, \"{ARN}\"]"), true, true),
        (
            format!("\"{}\"", ARN.replace("events.fifo", "events")),
            false,
            true,
        ),
        (
            format!("\"{}\"", ARN.replace("123456789012", "123456789013")),
            false,
            true,
        ),
        (
            format!("\"{}\"", ARN.replace("us-east-1", "us-west-2")),
            false,
            true,
        ),
        (
            format!("\"{}\"", ARN.replace("arn:aws:", "arn:aws-cn:")),
            false,
            true,
        ),
        ("\"*\"".to_owned(), true, false),
    ] {
        let grant = format!(
            r#"{{Effect = "Allow", Principal = "*", Action = "sns:Publish", Resource = {resource}}}"#
        );
        check(
            &policy(KIND, &format!("arn = \"{ARN}\""), &grant),
            "",
            KIND,
            finding.then_some(SNS_RULE),
            partial.then_some("policy"),
        );
    }
}

#[test]
fn only_ecr_policy_resource_can_be_omitted() {
    for (kind, settings, action, ecr) in [
        (
            "aws_ecr_repository_policy",
            "repository = \"image\"",
            "ecr:BatchGetImage",
            true,
        ),
        (
            "aws_ecr_repository_policy",
            "repository = \"other/image\"",
            "ecr:PutImage",
            true,
        ),
        (
            "aws_ecr_repository_policy",
            "repository = \"image\"",
            "ecr:*",
            true,
        ),
        (
            "aws_ecr_repository_policy",
            "repository = \"image\"",
            "ECR:BatchGet*",
            true,
        ),
        (
            "aws_ecr_repository_policy",
            "repository = \"image\"",
            "*",
            true,
        ),
        (SQS, SQS_NAME, "sqs:SendMessage", false),
        (
            "aws_sqs_queue_policy",
            "queue_url = \"https://sqs.us-east-1.amazonaws.com/123456789012/queue\"",
            "sqs:SendMessage",
            false,
        ),
        (SNS, "name = \"example\"", "sns:Publish", false),
        (
            "aws_sns_topic_policy",
            "arn = \"arn:aws:sns:us-east-1:123456789012:topic\"",
            "sns:Publish",
            false,
        ),
        (KMS, KMS_ARN, "kms:Decrypt", false),
        (
            "aws_kms_key_policy",
            "key_id = \"abcd1234-1234-1234-1234-123456789a01\"",
            "kms:DescribeKey",
            false,
        ),
    ] {
        let grant = format!(r#"{{Effect = "Allow", Principal = "*", Action = "{action}"}}"#);
        check(
            &policy(kind, settings, &grant),
            "",
            kind,
            ecr.then_some("tf-aws-ecr-policy-public"),
            (!ecr).then_some("policy"),
        );
    }
}

#[test]
fn kms_caller_account_is_a_kms_condition() {
    for (operator, key, value, public, partial) in [
        (
            "StringEquals",
            "kms:CallerAccount",
            r#""123456789012""#,
            false,
            false,
        ),
        (
            "StringEquals",
            "KMS:CALLERACCOUNT",
            r#""123456789012""#,
            false,
            false,
        ),
        (
            "StringEquals",
            "kms:CallerAccount",
            r#"["123456789012","123456789013"]"#,
            false,
            false,
        ),
        (
            "StringLike",
            "kms:CallerAccount",
            r#""123456789012""#,
            false,
            false,
        ),
        ("StringLike", "kms:CallerAccount", r#""*""#, true, false),
        (
            "StringLike",
            "kms:CallerAccount",
            r#"["123456789012","*"]"#,
            true,
            false,
        ),
        (
            "StringLike",
            "kms:CallerAccount",
            r#"["*","123456789012"]"#,
            true,
            false,
        ),
        ("StringLike", "kms:CallerAccount", r#""1234*""#, false, true),
        (
            "StringEquals",
            "kms:CallerAccount",
            "var.account",
            false,
            true,
        ),
        (
            "StringEqualsIfExists",
            "kms:CallerAccount",
            r#""123456789012""#,
            false,
            true,
        ),
    ] {
        let condition = format!(r#"Condition = {{ {operator} = {{ "{key}" = {value} }} }}"#);
        let grant = format!(
            r#"{{Effect = "Allow", Principal = "*", Action = "kms:Decrypt", Resource = "*", {condition}}}"#
        );
        check(
            &policy(KMS, KMS_ARN, &grant),
            "",
            KMS,
            public.then_some(KMS_RULE),
            partial.then_some("policy"),
        );
        check(
            &policy(SQS, SQS_NAME, &format!("{{{OPEN}, {condition}}}")),
            "",
            SQS,
            None,
            Some("policy"),
        );
    }
}

#[test]
fn explicit_unsupported_actions_remain_visible_beside_public_operations() {
    const KIND: &str = "aws_ecr_repository_policy";
    const RULE: &str = "tf-aws-ecr-policy-public";
    for (actions, public, partial) in [
        (r#"["ecr:BatchGetImage", "ecr:ListImages"]"#, true, true),
        (r#"["ecr:ListImages", "ecr:BatchGetImage"]"#, true, true),
        (r#"["ecr:ListImages", "ecr:PutImage"]"#, true, true),
        (r#"["ecr:ListImages", "ECR:BatchGet*"]"#, true, true),
        (r#"["ecr:ListImages", "ecr:*"]"#, true, true),
        (r#"["ecr:ListImages", "*"]"#, true, true),
        (
            r#"["ecr:BatchGetImage", "ecr:ListImages", "ecr:PutImage"]"#,
            true,
            true,
        ),
        (r#"["ecr:BatchGetImage", "ECR:ListImages"]"#, true, true),
        (r#"["ecr:BatchGetImage", "ecr:PutImage"]"#, true, false),
        (
            r#"["ecr:ListImages", "ecr:GetAuthorizationToken"]"#,
            false,
            true,
        ),
    ] {
        let grant =
            format!(r#"{{Effect = "Allow", Principal = "*", Action = {actions}, Resource = "*"}}"#);
        check(
            &policy(KIND, "repository = \"image\"", &grant),
            "",
            KIND,
            public.then_some(RULE),
            partial.then_some("policy"),
        );
    }
}

#[test]
fn resource_policy_sid_variants_leave_independent_public_grants_visible() {
    let public =
        r#"{Effect = "Allow", Principal = "*", Action = "sqs:ReceiveMessage", Resource = "*"}"#;
    for (sid, invalid) in [
        (
            r#""topic-subscription-arn:aws:sns:us-east-1:123456789012:events""#,
            false,
        ),
        (r#""__default_statement_ID""#, false),
        (
            r#""arn:aws-us-gov:sns:us-gov-west-1:123456789012:events:08e4""#,
            false,
        ),
        (r#""AWS:Allow/S3.events-01""#, false),
        (r#""Stmt1694023022453""#, false),
        (r#""87c8a5e1-26d4-4c7a-af55-43a94df74db7""#, false),
        (r#""Enable IAM User Permissions""#, false),
        ("var.sid", true),
        ("23", true),
        ("null", true),
        ("false", true),
        (r#""bad\nsid""#, true),
    ] {
        let subscription = format!(
            r#"{{Sid = {sid}, Effect = "Allow", Principal = {{Service = "sns.amazonaws.com"}},
                 Action = "sqs:SendMessage", Resource = "*",
                 Condition = {{ArnEquals = {{"aws:SourceArn" = "arn:aws:sns:us-east-1:123456789012:events"}}}}}}"#
        );
        for statements in [
            format!("{subscription}, {public}"),
            format!("{public}, {subscription}"),
        ] {
            check(
                &policy(SQS, SQS_NAME, &statements),
                "",
                SQS,
                Some(SQS_RULE),
                invalid.then_some("policy"),
            );
        }
    }
    let source = r#"
resource "aws_sqs_queue" "example" {
  name = "example"
  sqs_managed_sse_enabled = true
  policy = data.aws_iam_policy_document.queue.json
}"#;
    let context = r#"
data "aws_iam_policy_document" "queue" {
  source_policy_documents = [<<POLICY
{"Statement":[
  {"Sid":"topic-subscription-arn:aws:sns:us-east-1:123456789012:queue",
   "Effect":"Allow","Principal":{"AWS":"123456789012"},"Action":"sqs:SendMessage","Resource":"*"},
  {"Sid":"\u0000unreadable","Effect":"Allow","Principal":"*","Action":"sqs:ReceiveMessage","Resource":"*"},
  {"Effect":"Allow","Principal":"*","Action":"sqs:GetQueueUrl","Resource":"*"}
]}
POLICY
  ]
  statement {
    sid = "topic-subscription-arn:aws:sns:us-east-1:123456789012:queue"
    actions = ["sqs:SendMessage"]
    resources = ["*"]
    principals {
      type = "AWS"
      identifiers = ["*"]
    }
  }
}"#;
    check(source, context, SQS, Some(SQS_RULE), Some("policy"));
    let context = context.replace(
        r#"sid = "topic-subscription-arn:aws:sns:us-east-1:123456789012:queue""#,
        "sid = var.sid",
    );
    check(source, &context, SQS, Some(SQS_RULE), Some("policy"));

    let ambiguous = OPEN.replace("Effect =", r#"Sid = "same ID", Effect ="#);
    check(
        &policy(
            SQS,
            SQS_NAME,
            &format!("{{{ambiguous}}}, {{{ambiguous}}}, {public}"),
        ),
        "",
        SQS,
        Some(SQS_RULE),
        Some("policy"),
    );
}

#[test]
fn kms_operations_follow_the_spec_usage_and_origin_matrix() {
    const CLOUD: &str = r#"custom_key_store_id = "cks-1234567890abcdef0""#;
    const XKS: &str =
        "custom_key_store_id = \"cks-1234567890abcdef0\"\n xks_key_id = \"external-key\"";
    for (settings, actions, finding, partial) in [
        (CLOUD, r#""kms:GenerateDataKeyPair""#, false, true),
        (CLOUD, r#""KMS:GENERATEDATAKEYPAIRWITHOUTPLAINTEXT""#, false, true),
        (CLOUD, r#""kms:GenerateDataKeyPair*""#, false, true),
        (CLOUD, r#"["kms:GenerateDataKeyPair", "kms:GenerateDataKeyPairWithoutPlaintext"]"#, false, true),
        (CLOUD, r#"["kms:GenerateDataKeyPair", "kms:Decrypt"]"#, true, true),
        (CLOUD, r#"["kms:Encrypt", "kms:GenerateDataKeyWithoutPlaintext"]"#, true, false),
        (XKS, r#""kms:GenerateDataKeyPair""#, false, true),
        (XKS, r#""kms:GenerateDataKeyPairWithoutPlaintext""#, false, true),
        (XKS, r#""kms:GenerateDataKey""#, true, false),
        (XKS, r#""kms:ReEncrypt*""#, true, false),
        ("", r#"["kms:GenerateDataKeyPairWithoutPlaintext", "kms:GenerateDataKeyPair"]"#, true, false),
        (r#"origin = "EXTERNAL""#, r#""kms:GenerateDataKeyPair""#, true, false),
        ("custom_key_store_id = var.store", r#""kms:*""#, false, true),
        ("origin = var.origin", r#""kms:Decrypt""#, false, true),
        ("xks_key_id = \"external-key\"", r#""kms:Decrypt""#, false, true),
        ("custom_key_store_id = \"cks-1234567890abcdef0\"\n multi_region = true", r#""kms:Decrypt""#, false, true),
        ("custom_key_store_id = \"cks-1234567890abcdef0\"\n customer_master_key_spec = \"RSA_2048\"", r#""kms:DescribeKey""#, false, true),
        ("custom_key_store_id = \"cks-1234567890abcdef0\"\n key_usage = \"SIGN_VERIFY\"", r#""kms:Sign""#, false, true),
        ("origin = \"EXTERNAL\"\n customer_master_key_spec = \"ML_DSA_44\"\n key_usage = \"SIGN_VERIFY\"", r#""kms:Sign""#, false, true),
    ] {
        let settings = format!("{KMS_ARN}\n{settings}");
        let grant = format!(
            r#"{{Effect = "Allow", Principal = "*", Action = {actions}, Resource = "*"}},
            {{Sid = "Enable IAM User Permissions", Effect = "Allow", Principal = {{AWS = "arn:aws:iam::123456789012:root"}}, Action = "kms:*", Resource = "*"}}"#
        );
        check(&policy(KMS, &settings, &grant), "", KMS, finding.then_some(KMS_RULE), partial.then_some("policy"));
    }
}

fn public_grant(action: &str) -> String {
    format!(r#"{{Effect = "Allow", Principal = "*", Action = "{action}", Resource = "*"}}"#)
}

// Each recipient form the four checks read, with the operation its grant exposes.
const RECIPIENTS: [(&str, &str, &str, &str); 7] = [
    (SQS, r#"name = "inbox""#, "sqs:ReceiveMessage", ""),
    (KMS, KMS_ARN, "kms:Decrypt", ""),
    (
        "aws_ecr_repository_policy",
        r#"repository = "team/app""#,
        "ecr:BatchGetImage",
        "",
    ),
    (
        "aws_ecr_repository_policy",
        "repository = aws_ecr_repository.target.name",
        "ecr:BatchGetImage",
        r#"resource "aws_ecr_repository" "target" { name = "team/app" }"#,
    ),
    (
        "aws_sqs_queue_policy",
        "queue_url = aws_sqs_queue.target.id",
        "sqs:SendMessage",
        r#"resource "aws_sqs_queue" "target" { name = "inbox" }"#,
    ),
    (
        "aws_sns_topic_policy",
        r#"arn = "arn:aws:sns:us-east-1:123456789012:events""#,
        "sns:Publish",
        "",
    ),
    (
        "aws_sqs_queue_policy",
        r#"queue_url = "https://sqs.us-east-1.amazonaws.com/123456789012/inbox""#,
        "sqs:SendMessage",
        "",
    ),
];

const LITERAL: &str = " region = \"us-east-1\"\n allowed_account_ids = [\"123456789012\"]\n";

fn provider_with(settings: &str) -> String {
    format!("provider \"aws\" {{\n{LITERAL}{settings}\n}}")
}

/// The grant is reported with no note on its object, and a written baseline holds no entry for it.
fn assert_visible_unapproved(provider: &str, source: &str) {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "provider.tf", provider);
    write(dir.path(), "policy.tf", source);
    let (exit, result) = scan(dir.path(), &["policy.tf"], "--json");
    assert_eq!(exit, 3, "{provider}\n{source}: {result}");
    assert_eq!(
        result["findings"][0]["baseline_eligible"], false,
        "{provider}\n{source}: {result}"
    );
    assert_unchecked(&result, &[]);
    let (exit, _) = scan(
        dir.path(),
        &["policy.tf", "--write-baseline", "baseline.json"],
        "--json",
    );
    assert_eq!(exit, 3);
    let baseline: Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("baseline.json")).unwrap()).unwrap();
    assert_eq!(
        baseline["accepted"].as_array().unwrap().len(),
        0,
        "{provider}\n{source}: {baseline}"
    );
}

#[test]
fn provider_selection_never_hides_a_resource_policy_grant() {
    const PEER: &str = "provider \"aws\" {\n alias = \"peer\"\n region = \"us-east-1\"\n allowed_account_ids = [\"123456789012\"]\n}";
    const DOCUMENT: &str = "data.aws_iam_policy_document.grant.json";
    let document = |action: &str, extra: &str| {
        format!(
            "data \"aws_iam_policy_document\" \"grant\" {{\n{extra}\n statement {{\n actions = [\"{action}\"]\n resources = [\"*\"]\n principals {{\n type = \"AWS\"\n identifiers = [\"*\"]\n }}\n }}\n}}\n"
        )
    };
    let nested = |action: &str, extra: &str, key: &str| {
        format!(
            "{}data \"aws_iam_policy_document\" \"outer\" {{\n {key} = [data.aws_iam_policy_document.grant.json]\n}}\n",
            document(action, extra)
        )
    };
    // (provider on the policy document, provider on the policy resource).
    for (on_document, on_resource) in [
        ("provider = aws.peer", ""),
        ("provider = aws", ""),
        ("provider = (aws.peer)", ""),
        ("provider = \"aws.peer\"", ""),
        ("provider = aws.absent", ""),
        ("provider = aws.peer", "provider = aws.peer"),
        ("provider = aws", "provider = aws"),
        ("", "provider = aws.peer"),
        ("", "provider = \"aws.peer\""),
        ("", "provider = aws.absent"),
        ("", "provider = aws.peer.extra"),
    ] {
        for (kind, target, action, context) in RECIPIENTS {
            let target = format!("{target}\n {}{on_resource}", message_encryption(kind));
            let context_for_target = if on_resource.is_empty() {
                context.to_string()
            } else {
                context
                    .replace("{ name", &format!("{{\n {on_resource}\n name"))
                    .replace("\" }", "\"\n}")
            };
            let provider = format!("{PROVIDER}\n{PEER}\n{context_for_target}");
            // Definitions sit beside the named file, which holds only the policy resource.
            for (definitions, reference) in [
                (document(action, on_document), DOCUMENT.to_string()),
                (
                    nested(action, on_document, "source_policy_documents"),
                    DOCUMENT.replace("grant", "outer"),
                ),
                (
                    nested(action, on_document, "override_policy_documents"),
                    DOCUMENT.replace("grant", "outer"),
                ),
            ] {
                let source = format!(
                    "resource \"{kind}\" \"example\" {{\n  {target}\n  policy = {reference}\n}}\n"
                );
                let provider = format!("{provider}\n{definitions}");
                let dir = tempfile::tempdir().unwrap();
                write(dir.path(), "provider.tf", &provider);
                write(dir.path(), "policy.tf", &source);
                let (exit, result) = scan(dir.path(), &["policy.tf"], "--json");
                assert_eq!(exit, 3, "{provider}\n{source}: {result}");
                assert_eq!(result["findings"].as_array().unwrap().len(), 1, "{result}");
                assert_eq!(
                    result["findings"][0]["baseline_eligible"], false,
                    "{provider}\n{source}: {result}"
                );
                if matches!(kind, SNS | SQS) && !on_resource.is_empty() {
                    assert_unchecked(&result, &[(&format!("{kind}.example"), "provider")]);
                } else {
                    assert_unchecked(&result, &[]);
                }
            }
        }
    }
    // An attachment and recipient on different providers, or a provider region that
    // contradicts the recipient ARN, keep the grant visible.
    for (provider, source) in [
        (
            format!("{PROVIDER}\n{PEER}\nresource \"aws_sqs_queue\" \"target\" {{\n provider = aws.peer\n name = \"inbox\"\n}}"),
            policy("aws_sqs_queue_policy", "queue_url = aws_sqs_queue.target.id", &public_grant("sqs:SendMessage")),
        ),
        (
            provider_with("").replace("us-east-1", "eu-west-1"),
            policy("aws_sns_topic_policy", r#"arn = "arn:aws:sns:us-east-1:123456789012:events""#, &public_grant("sns:Publish")),
        ),
        (
            provider_with("").replace("123456789012", "210987654321"),
            policy("aws_sqs_queue_policy", r#"queue_url = "https://sqs.us-east-1.amazonaws.com/123456789012/inbox""#, &public_grant("sqs:SendMessage")),
        ),
        (
            provider_with("").replace("us-east-1", "eu-west-1"),
            policy(KMS, KMS_ARN, &public_grant("kms:Decrypt")),
        ),
    ] {
        assert_visible_unapproved(&provider, &source);
    }
}

/// A reviewed entry for each finding, as a reviewer could write by hand or keep from an older
/// Vorda, so a replay shows whether any entry can accept a resource-policy finding.
pub(super) fn forge_baseline(dir: &Path, result: &Value) {
    let accepted: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| {
            json!({
                "fingerprint": finding["fingerprint"],
                "path": finding["path"],
                "rule": finding["rule"],
                "reason": "Reviewed",
            })
        })
        .collect();
    write(
        dir,
        "baseline.json",
        json!({"schema": "vorda-iac-baseline/v1", "accepted": accepted}).to_string(),
    );
}

/// Replays `paths` against the forged baseline: the one finding stays shown and counted, and
/// its entry is listed as ignored, not stale.
pub(super) fn assert_never_accepted(dir: &Path, paths: &[&str], case: &str) {
    let mut args = paths.to_vec();
    args.extend(["--baseline", "baseline.json"]);
    let (exit, result) = scan(dir, &args, "--json");
    assert_eq!(exit, 3, "{case}: {result}");
    let findings = result["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{case}: {result}");
    assert_eq!(findings[0]["accepted"], false, "{case}: {result}");
    assert_eq!(result["baseline"]["accepted"], 0, "{case}: {result}");
    assert_eq!(
        result["baseline"]["ignored"].as_array().map_or(0, Vec::len),
        1,
        "{case}: {result}"
    );
    assert_eq!(result["baseline"]["stale"], json!([]), "{case}: {result}");
}

fn vorda(dir: &Path, args: &[&str]) -> (i32, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .current_dir(dir)
        .arg("iac")
        .args(args)
        .output()
        .unwrap();
    (
        output.status.code().unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

#[test]
fn resource_policy_findings_are_never_baseline_approved() {
    // From a fully literal local provider to none at all, no provider makes approval possible.
    for provider in [
        PROVIDER.to_string(),
        "provider \"aws\" {}".to_string(),
        String::new(),
        provider_with(" profile = \"dev\""),
        provider_with(" endpoints {\n sqs = \"http://localhost:4566\"\n }"),
        "provider \"aws\" {\n alias = \"peer\"\n region = \"us-east-1\"\n}".to_string(),
    ] {
        for (kind, target, action, context) in RECIPIENTS {
            let provider = format!("{provider}\n{context}");
            let source = policy(kind, target, &public_grant(action));
            assert_visible_unapproved(&provider, &source);
            let dir = tempfile::tempdir().unwrap();
            write(dir.path(), "provider.tf", &provider);
            write(dir.path(), "policy.tf", &source);
            let (_, result) = scan(dir.path(), &["policy.tf"], "--json");
            forge_baseline(dir.path(), &result);
            assert_never_accepted(dir.path(), &["policy.tf"], &format!("{provider}\n{source}"));
        }
    }
    // The text output says why nothing was written and why the entry has no effect.
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "provider.tf", PROVIDER);
    write(
        dir.path(),
        "policy.tf",
        policy(SQS, SQS_NAME, &public_grant("sqs:SendMessage")),
    );
    let (exit, stderr) = vorda(
        dir.path(),
        &["policy.tf", "--write-baseline", "baseline.json"],
    );
    assert_eq!(exit, 3, "{stderr}");
    assert!(stderr.contains("Wrote 0 baseline entries"), "{stderr}");
    assert!(
        stderr.contains("1 finding was not written: public resource policies cannot be baseline-approved and are always shown."),
        "{stderr}"
    );
    let (_, result) = scan(dir.path(), &["policy.tf"], "--json");
    forge_baseline(dir.path(), &result);
    let (exit, stderr) = vorda(dir.path(), &["policy.tf", "--baseline", "baseline.json"]);
    assert_eq!(exit, 3, "{stderr}");
    assert!(
        stderr.contains("1 baseline entry is ignored: it names a public resource policy, which cannot be baseline-approved; remove it (see --json)."),
        "{stderr}"
    );
    assert!(!stderr.contains("stale"), "{stderr}");
}

#[test]
fn an_empty_child_provider_block_never_approves_an_inherited_grant() {
    // Terraform lets a parent pass its own provider into a child's empty `provider "aws" {}`,
    // so a parent profile or endpoint change can move the grant without touching the child.
    const STAGING: &str = "provider \"aws\" {\n region = \"us-east-1\"\n profile = \"staging\"\n endpoints {\n sns = \"http://localhost:4566\"\n sqs = \"http://localhost:4566\"\n kms = \"http://localhost:4566\"\n }\n}";
    const PRODUCTION: &str =
        "provider \"aws\" {\n region = \"us-east-1\"\n profile = \"production\"\n}";
    const ALIASED: &str = "provider \"aws\" {\n region = \"us-east-1\"\n}\nprovider \"aws\" {\n alias = \"work\"\n region = \"us-east-1\"\n profile = \"staging\"\n}";
    for (parent, changed, call) in [
        (STAGING, PRODUCTION.to_string(), ""),
        (
            ALIASED,
            ALIASED.replace("staging", "production"),
            "\n providers = { aws = aws.work }",
        ),
    ] {
        for child_provider in ["provider \"aws\" {}", "provider \"aws\" {\n}", ""] {
            for (kind, target, action) in [
                (
                    "aws_sns_topic_policy",
                    r#"arn = "arn:aws:sns:us-east-1:123456789012:events""#,
                    "sns:Publish",
                ),
                (
                    "aws_sqs_queue_policy",
                    r#"queue_url = "https://sqs.us-east-1.amazonaws.com/123456789012/orders""#,
                    "sqs:SendMessage",
                ),
                (
                    "aws_kms_key_policy",
                    r#"key_id = "arn:aws:kms:us-east-1:123456789012:key/abcd1234-1234-1234-1234-123456789a01""#,
                    "kms:DescribeKey",
                ),
            ] {
                for paths in [&["."][..], &["child/policy.tf"]] {
                    let dir = tempfile::tempdir().unwrap();
                    let module = format!("module \"events\" {{\n source = \"./child\"{call}\n}}");
                    write(dir.path(), "main.tf", format!("{parent}\n{module}"));
                    let child = dir.path().join("child");
                    std::fs::create_dir(&child).unwrap();
                    write(&child, "provider.tf", child_provider);
                    write(
                        &child,
                        "policy.tf",
                        policy(kind, target, &public_grant(action)),
                    );
                    let case = format!("{paths:?} {parent} {child_provider:?} {kind}");
                    let (exit, result) = scan(dir.path(), paths, "--json");
                    assert_eq!(exit, 3, "{case}: {result}");
                    let findings = result["findings"].as_array().unwrap();
                    assert_eq!(findings.len(), 1, "{case}: {result}");
                    assert_eq!(findings[0]["baseline_eligible"], false, "{case}: {result}");
                    let mut args = paths.to_vec();
                    args.extend(["--write-baseline", "baseline.json"]);
                    scan(dir.path(), &args, "--json");
                    let written: Value = serde_json::from_slice(
                        &std::fs::read(dir.path().join("baseline.json")).unwrap(),
                    )
                    .unwrap();
                    assert_eq!(written["accepted"], json!([]), "{case}: {written}");
                    forge_baseline(dir.path(), &result);
                    write(dir.path(), "main.tf", format!("{changed}\n{module}"));
                    assert_never_accepted(dir.path(), paths, &case);
                }
            }
        }
    }
}

#[test]
fn removing_a_condition_from_a_public_grant_never_keeps_an_approval() {
    // Each condition leaves the grant public, so it is reported; dropping or weakening it
    // widens who can call, which the grant's fingerprint does not record.
    const MFA: &str = r#"Bool = { "aws:MultiFactorAuthPresent" = "true" }"#;
    for (condition, weakened) in [
        (
            MFA,
            vec![
                String::new(),
                format!(", Condition = {{ {} }}", MFA.replace("true", "false")),
            ],
        ),
        (
            r#"Bool = { "aws:SecureTransport" = "true" }"#,
            vec![String::new()],
        ),
        (
            r#"StringLike = { "aws:PrincipalAccount" = "*" }"#,
            vec![String::new()],
        ),
    ] {
        for (kind, target, action, context) in RECIPIENTS {
            let grant = |condition: &str| {
                format!(
                    r#"{{Effect = "Allow", Principal = "*", Action = "{action}", Resource = "*"{condition}}}"#
                )
            };
            let guarded = policy(
                kind,
                target,
                &grant(&format!(", Condition = {{ {condition} }}")),
            );
            for changed in &weakened {
                let dir = tempfile::tempdir().unwrap();
                write(dir.path(), "provider.tf", format!("{PROVIDER}\n{context}"));
                write(dir.path(), "policy.tf", &guarded);
                let case = format!("{guarded} -> {changed:?}");
                let (exit, result) = scan(dir.path(), &["policy.tf"], "--json");
                assert_eq!(exit, 3, "{case}: {result}");
                assert_eq!(
                    result["findings"].as_array().unwrap().len(),
                    1,
                    "{case}: {result}"
                );
                forge_baseline(dir.path(), &result);
                write(
                    dir.path(),
                    "policy.tf",
                    policy(kind, target, &grant(changed)),
                );
                assert_never_accepted(dir.path(), &["policy.tf"], &case);
            }
        }
    }
}
