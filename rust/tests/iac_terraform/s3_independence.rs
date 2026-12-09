//! An unreadable part of a Terraform S3 configuration must not hide a confirmed finding
//! elsewhere in it: forwarded providers, provider selections, null optional arguments, and
//! individual policy statements or ACL grants are each read on their own.

use super::{scan, write};
use serde_json::Value;
use std::path::Path;

const ACL: &str = "tf-aws-s3-public-acl";
const POLICY: &str = "tf-aws-s3-policy-public";
const PAB: &str = "tf-aws-s3-public-access-block-disabled";
const KEYS: [&str; 4] = [
    "block_public_acls",
    "ignore_public_acls",
    "block_public_policy",
    "restrict_public_buckets",
];
const BUCKET: &str = r#"resource "aws_s3_bucket" "site" { bucket = "example-assets" }"#;

fn rules(report: &Value) -> Vec<&str> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["rule"].as_str().unwrap())
        .collect()
}

fn unchecked<'a>(report: &'a Value, value: &str) -> Vec<&'a str> {
    report["unchecked"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["format"] == "terraform" && row["value"] == value)
        .map(|row| row["object"].as_str().unwrap())
        .collect()
}

/// Rows saying a module call's deployment or provider context could not be proven.
fn module_rows(report: &Value) -> usize {
    report["unchecked"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| {
            row["value"] == "module"
                && row["reason"]
                    == "could not prove the Terraform module deployment and provider context"
        })
        .count()
}

fn scan_dir(dir: &Path) -> (i32, Value) {
    let (code, report) = scan(dir, &["."], "--json");
    assert_eq!(report["errors"], serde_json::json!([]), "{report}");
    (code, report)
}

fn run(dir: &Path, source: &str) -> (i32, Value) {
    write(dir, "main.tf", source);
    let (code, report) = scan(dir, &["main.tf"], "--json");
    assert_eq!(report["errors"], serde_json::json!([]), "{report}");
    (code, report)
}

/// Flags for an access block: `key` gets `value` and the other three are true.
fn flags_with(key: &str, value: &str) -> String {
    KEYS.iter()
        .map(|other| {
            if *other == key {
                format!("  {other} = {value}\n")
            } else {
                format!("  {other} = true\n")
            }
        })
        .collect()
}

const GUARD: &str = r#"
variable "bucket" { type = string }
resource "aws_s3_bucket_public_access_block" "test" {
  bucket              = var.bucket
  block_public_acls   = true
  ignore_public_acls  = true
  block_public_policy = true
}
"#;

const ACCOUNT_GUARD: &str = r#"
resource "aws_s3_account_public_access_block" "test" {
  block_public_acls   = true
  ignore_public_acls  = true
  block_public_policy = true
}
"#;

/// Forwarding a known provider configuration keeps the child's scope.
#[test]
fn forwarding_a_provider_keeps_child_access_block_declarations_checked() {
    let required = r#"
terraform {
  required_providers {
    aws = {
      source                = "hashicorp/aws"
      configuration_aliases = [aws.east]
    }
  }
}
"#;
    // (root providers, module meta-arguments, child source, findings)
    let cases: Vec<(&str, &str, String, usize)> = vec![
        // The reviewer's case.
        ("", "providers = { aws = aws }", GUARD.into(), 1),
        // A declared alias.
        (
            r#"provider "aws" { alias = "west" }"#,
            "providers = { aws = aws.west }",
            GUARD.into(),
            1,
        ),
        // The reviewer's account-block reproduction.
        (
            r#"provider "aws" { alias = "west" }"#,
            "providers = { aws = aws.west }",
            ACCOUNT_GUARD.into(),
            1,
        ),
        // Alongside count and for_each.
        ("", "count = 1\n  providers = { aws = aws }", GUARD.into(), 1),
        (
            "",
            "for_each = { main = true }\n  providers = { aws = aws }",
            GUARD.into(),
            1,
        ),
        // A child configuration alias as the map key.
        (
            r#"provider "aws" { alias = "east" }"#,
            "providers = {\n    aws      = aws\n    aws.east = aws.east\n  }",
            format!("{required}{GUARD}"),
            1,
        ),
        // A multi-line map with a trailing comma.
        (
            "",
            "providers = {\n    aws = aws,\n  }",
            GUARD.into(),
            1,
        ),
        // An unrelated provider in the same map.
        (
            "",
            "providers = { aws = aws, random = random }",
            GUARD.into(),
            1,
        ),
        // Every flag omitted in the child.
        (
            "",
            "providers = { aws = aws }",
            "variable \"bucket\" {}\nresource \"aws_s3_bucket_public_access_block\" \"test\" { bucket = var.bucket }\n".into(),
            4,
        ),
        // An explicit false flag in the child, with a provider alias.
        (
            r#"provider "aws" { alias = "west" }"#,
            "providers = { aws = aws.west }",
            GUARD.replace(
                "block_public_policy = true",
                "block_public_policy = false\n  restrict_public_buckets = true",
            ),
            1,
        ),
        // The forwarded provider's region does not change the child's declarations.
        (
            r#"provider "aws" {
  alias  = "eu"
  region = "eu-west-1"
}"#,
            "providers = { aws = aws.eu }",
            ACCOUNT_GUARD.into(),
            1,
        ),
    ];
    for (root_providers, meta, child_source, findings) in &cases {
        let dir = tempfile::tempdir().unwrap();
        let child = dir.path().join("guard");
        std::fs::create_dir_all(&child).unwrap();
        let root = format!(
            "provider \"aws\" {{ region = \"us-east-1\" }}\n{root_providers}\nmodule \"guard\" {{\n  source = \"./guard\"\n  bucket = \"example-assets\"\n  {meta}\n}}\n"
        );
        write(dir.path(), "main.tf", root.as_str());
        write(&child, "main.tf", child_source.as_str());
        let (code, report) = scan_dir(dir.path());
        assert_eq!(
            (code, rules(&report)),
            (3, vec![PAB; *findings]),
            "{root}\n{child_source}\n{report}"
        );
        assert_eq!(module_rows(&report), 0, "{root}\n{child_source}\n{report}");
    }

    // Nested calls: forwarding at either level keeps the grandchild in scope.
    for (outer, inner) in [
        ("providers = { aws = aws }", ""),
        ("", "providers = { aws = aws }"),
        (
            "providers = { aws = aws.west }",
            "providers = { aws = aws }",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let child = dir.path().join("child");
        let grandchild = child.join("guard");
        std::fs::create_dir_all(&grandchild).unwrap();
        write(
            dir.path(),
            "main.tf",
            format!("provider \"aws\" {{ alias = \"west\" }}\nmodule \"child\" {{\n  source = \"./child\"\n  {outer}\n}}\n"),
        );
        write(
            &child,
            "main.tf",
            format!("module \"guard\" {{\n  source = \"./guard\"\n  bucket = \"example-assets\"\n  {inner}\n}}\n"),
        );
        write(&grandchild, "main.tf", GUARD);
        let (code, report) = scan_dir(dir.path());
        assert_eq!(
            (code, rules(&report)),
            (3, vec![PAB]),
            "{outer} {inner} {report}"
        );
        assert_eq!(module_rows(&report), 0, "{report}");
    }

    // An absolute source path.
    let dir = tempfile::tempdir().unwrap();
    let child = dir.path().join("guard");
    std::fs::create_dir_all(&child).unwrap();
    let absolute = serde_json::to_string(&child).unwrap();
    write(
        dir.path(),
        "main.tf",
        format!("module \"guard\" {{\n  source = {absolute}\n  bucket = \"example-assets\"\n  providers = {{ aws = aws }}\n}}\n"),
    );
    write(&child, "main.tf", GUARD);
    let (code, report) = scan_dir(dir.path());
    assert_eq!((code, rules(&report)), (3, vec![PAB]), "{report}");
}

/// Computed provider maps, child-owned provider blocks and unknown multiplicity stay
/// unresolved; a zero-count call stays absent.
#[test]
fn unprovable_provider_forwarding_stays_unchecked() {
    for (meta, child_extra, expect_rows) in [
        ("providers = var.providers", "", true),
        ("providers = local.providers", "", true),
        ("providers = { aws = module.other.provider }", "", true),
        ("providers = { aws = aws.west[0] }", "", true),
        ("providers = { (var.name) = aws }", "", true),
        (
            "providers = { aws = aws }",
            "provider \"aws\" { region = \"eu-west-1\" }\n",
            true,
        ),
        ("count = var.enabled\n  providers = { aws = aws }", "", true),
        ("count = 0\n  providers = { aws = aws }", "", false),
        ("for_each = {}\n  providers = { aws = aws.west }", "", false),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let child = dir.path().join("guard");
        std::fs::create_dir_all(&child).unwrap();
        let root = format!(
            "provider \"aws\" {{ alias = \"west\" }}\nmodule \"guard\" {{\n  source = \"./guard\"\n  bucket = \"example-assets\"\n  {meta}\n}}\n"
        );
        write(dir.path(), "main.tf", root.as_str());
        write(&child, "main.tf", format!("{child_extra}{GUARD}"));
        let (code, report) = scan_dir(dir.path());
        assert_eq!((code, rules(&report)), (0, vec![]), "{root} {report}");
        assert_eq!(module_rows(&report) > 0, expect_rows, "{root} {report}");
    }
}

/// An optional flag set to null is omitted and defaults to false, and
/// Terraform converts the strings "true" and "false".
#[test]
fn null_and_convertible_flags_read_like_terraform() {
    let dir = tempfile::tempdir().unwrap();
    let bucket_block = |settings: &str, flags: &str| {
        format!("\nresource \"aws_s3_bucket_public_access_block\" \"test\" {{\n  {settings}\n{flags}}}\n")
    };
    let account_block = |settings: &str, flags: &str| {
        format!("\nresource \"aws_s3_account_public_access_block\" \"test\" {{\n  {settings}\n{flags}}}\n")
    };
    type Block = dyn Fn(&str, &str) -> String;
    let blocks: [(&str, &Block, &str); 2] = [
        (
            "aws_s3_bucket_public_access_block.test",
            &bucket_block,
            r#"bucket = "example-assets""#,
        ),
        (
            "aws_s3_account_public_access_block.test",
            &account_block,
            "",
        ),
    ];
    for (object, block, target) in blocks {
        for key in KEYS {
            // Each disabled spelling reports the flag, with no unchecked row for it.
            for value in [
                "null",
                "(null)",
                r#""false""#,
                "(false)",
                r#"("false")"#,
                "false",
            ] {
                let source = format!("{BUCKET}{}", block(target, &flags_with(key, value)));
                let (code, report) = run(dir.path(), &source);
                assert_eq!((code, rules(&report)), (3, vec![PAB]), "{source} {report}");
                assert_eq!(report["findings"][0]["attribute"], key, "{source} {report}");
                assert!(unchecked(&report, key).is_empty(), "{source} {report}");
            }
            // Enabled spellings are clean.
            for value in ["true", r#""true""#, "(true)"] {
                let source = format!("{BUCKET}{}", block(target, &flags_with(key, value)));
                let (code, report) = run(dir.path(), &source);
                assert_eq!((code, rules(&report)), (0, vec![]), "{source} {report}");
                assert_eq!(report["status"], "no-issues-found", "{source} {report}");
            }
            // Other strings and computed values stay unchecked.
            for value in [r#""1""#, r#""False""#, "var.flag", r#""${var.flag}""#] {
                let source = format!("{BUCKET}{}", block(target, &flags_with(key, value)));
                let (code, report) = run(dir.path(), &source);
                assert_eq!((code, rules(&report)), (0, vec![]), "{source} {report}");
                assert_eq!(unchecked(&report, key), [object], "{source} {report}");
            }
        }
    }

    // Null takes the same exceptions as omission.
    let null_flag = flags_with("restrict_public_buckets", "null");
    for (settings, found) in [
        ("bucket = var.bucket", true),
        ("bucket = (var.bucket)", true),
        ("account_id = null", true),
        ("bucket = \"example-assets\"\n  region = null", true),
        ("bucket = null", false),
        ("bucket = (null)", false),
        (
            "bucket = var.bucket\n  lifecycle { ignore_changes = [restrict_public_buckets] }",
            false,
        ),
        ("bucket = var.bucket\n  count = 0", false),
    ] {
        let source = if settings.starts_with("account_id") {
            format!("{BUCKET}{}", account_block(settings, &null_flag))
        } else {
            format!("{BUCKET}{}", bucket_block(settings, &null_flag))
        };
        let (code, report) = run(dir.path(), &source);
        assert_eq!(
            (code, rules(&report)),
            if found { (3, vec![PAB]) } else { (0, vec![]) },
            "{source} {report}"
        );
        assert!(
            unchecked(&report, "account_id").is_empty(),
            "{source} {report}"
        );
        assert!(unchecked(&report, "region").is_empty(), "{source} {report}");
    }

    // A null flag disables the control it would have set.
    let source = format!(
        "{BUCKET}\nresource \"aws_s3_bucket_acl\" \"site\" {{\n  bucket = aws_s3_bucket.site.id\n  acl = \"public-read\"\n}}\n{}",
        bucket_block(
            "bucket = aws_s3_bucket.site.id",
            &flags_with("ignore_public_acls", "null")
        )
    );
    let (code, report) = run(dir.path(), &source);
    assert_eq!(
        (code, rules(&report)),
        (3, vec![ACL, PAB]),
        "{source} {report}"
    );

    // Null optional resource arguments are omitted too.
    for body in ["acl = null", "policy = null", "acl = null\n  policy = null"] {
        let source = format!(
            "resource \"aws_s3_bucket\" \"site\" {{\n  bucket = \"example-assets\"\n  {body}\n}}\n"
        );
        let (code, report) = run(dir.path(), &source);
        assert_eq!((code, rules(&report)), (0, vec![]), "{source} {report}");
        assert_eq!(
            report["unchecked"],
            serde_json::json!([]),
            "{source} {report}"
        );
    }
}

fn policy_resource(policy: &str) -> String {
    format!("{BUCKET}\nresource \"aws_s3_bucket_policy\" \"site\" {{\n  bucket = \"example-assets\"\n  policy = {policy}\n}}\n")
}

fn heredoc(statements: &[&str]) -> String {
    format!(
        "<<-POLICY\n  {{\"Version\":\"2012-10-17\",\"Statement\":[\n  {}\n  ]}}\n  POLICY",
        statements.join(",\n  ")
    )
}

const PUBLIC_PREFIX: &str = r#"{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::example-assets/public/*"}"#;

/// One unreadable Allow statement keeps the confirmed public statement.
#[test]
fn unreadable_allow_statements_keep_a_confirmed_public_statement() {
    let dir = tempfile::tempdir().unwrap();
    let others = [
        // The reviewer's conditional team-prefix grant.
        r#"{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::example-assets/team/*","Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-a1b2c3d4e5"}}}"#,
        // The same condition with an AWS wildcard principal.
        r#"{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::example-assets/team/*","Condition":{"Bool":{"aws:SecureTransport":"true"}}}"#,
        // An action outside the known S3 action table.
        r#"{"Effect":"Allow","Principal":"*","Action":"s3:GetObjectTagging","Resource":"arn:aws:s3:::example-assets/team/*"}"#,
        // NotPrincipal, which the statement model does not read.
        r#"{"Effect":"Allow","NotPrincipal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::example-assets/team/*"}"#,
        // NotResource.
        r#"{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","NotResource":"arn:aws:s3:::example-assets/team/*"}"#,
        // A principal that cannot be read.
        r#"{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::*:role/team"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::example-assets/team/*"}"#,
        // A resource on another bucket.
        r#"{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::other-bucket/*"}"#,
        // An unknown statement key.
        r#"{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::example-assets/team/*","Extra":true}"#,
        // An empty principal list.
        r#"{"Effect":"Allow","Principal":{"AWS":[]},"Action":"s3:GetObject","Resource":"arn:aws:s3:::example-assets/team/*"}"#,
        // An action that does not apply to the statement's resource.
        r#"{"Effect":"Allow","Principal":"*","Action":"s3:ListBucket","Resource":"arn:aws:s3:::example-assets/team/*"}"#,
    ];
    for other in others {
        for statements in [[PUBLIC_PREFIX, other], [other, PUBLIC_PREFIX]] {
            let source = policy_resource(&heredoc(&statements));
            let (code, report) = run(dir.path(), &source);
            assert_eq!(
                (code, rules(&report)),
                (3, vec![POLICY]),
                "{source} {report}"
            );
            assert_eq!(
                unchecked(&report, "policy"),
                ["aws_s3_bucket_policy.site"],
                "{source} {report}"
            );
        }
    }

    // A jsonencode policy with the reviewer's mixed statements.
    let source = policy_resource(
        r#"jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "arn:aws:s3:::example-assets/public/*"
      },
      {
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "arn:aws:s3:::example-assets/team/*"
        Condition = { StringEquals = { "aws:PrincipalOrgID" = "o-a1b2c3d4e5" } }
      },
    ]
  })"#,
    );
    let (code, report) = run(dir.path(), &source);
    assert_eq!((code, rules(&report)), (3, vec![POLICY]), "{report}");

    // Inside one statement, a readable action or resource is still a grant.
    for statement in [
        r#"{"Effect":"Allow","Principal":"*","Action":["s3:GetObject","s3:GetObjectTagging"],"Resource":"arn:aws:s3:::example-assets/public/*"}"#,
        r#"{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":["arn:aws:s3:::example-assets/public/*","arn:aws:s3:::other-bucket/*"]}"#,
    ] {
        let source = policy_resource(&heredoc(&[statement]));
        let (code, report) = run(dir.path(), &source);
        assert_eq!(
            (code, rules(&report)),
            (3, vec![POLICY]),
            "{source} {report}"
        );
        assert_eq!(unchecked(&report, "policy").len(), 1, "{source} {report}");
    }

    // A wildcard among unreadable principals is public on its own; the evidence of a
    // fully readable statement is unchanged.
    let source = policy_resource(&heredoc(&[
        r#"{"Effect":"Allow","Principal":{"AWS":["*","arn:aws:iam::*:root"]},"Action":"s3:GetObject","Resource":"arn:aws:s3:::example-assets/public/*"}"#,
    ]));
    let (code, report) = run(dir.path(), &source);
    assert_eq!((code, rules(&report)), (3, vec![POLICY]), "{report}");
    assert_eq!(report["unchecked"], serde_json::json!([]), "{report}");
}

/// A Deny never withdraws a public Allow.
/// A Deny adds a row beside the finding, and an unreadable statement adds its own row.
#[test]
fn a_deny_or_unreadable_sibling_only_adds_a_row() {
    const DENY_ROW: &str =
        "a Deny statement may narrow the public grant; Deny statements are not assessed";
    let dir = tempfile::tempdir().unwrap();
    let denies = [
        // The reviewer's Deny of another action on the same prefix.
        r#"{"Effect":"Deny","Principal":"*","Action":"s3:DeleteObject","Resource":"arn:aws:s3:::example-assets/public/*"}"#,
        // The reviewer's Deny of the same action on another prefix.
        r#"{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::example-assets/team/*"}"#,
        // A conditional Deny of the same grant.
        r#"{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::example-assets/public/*","Condition":{"Bool":{"aws:SecureTransport":"false"}}}"#,
        // A wildcard action, a covering prefix and another principal spelling.
        r#"{"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":"arn:aws:s3:::example-assets/public/*"}"#,
        r#"{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::example-assets/*"}"#,
        r#"{"Effect":"Deny","Principal":{"AWS":"*"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::example-assets/public/*"}"#,
        // Exact Denies: the same statement, a superset list, and another action case.
        r#"{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::example-assets/public/*"}"#,
        r#"{"Effect":"Deny","Principal":"*","Action":["s3:PutObject","s3:GetObject"],"Resource":["arn:aws:s3:::example-assets/team/*","arn:aws:s3:::example-assets/public/*"]}"#,
        r#"{"Effect":"Deny","Principal":"*","Action":"S3:getobject","Resource":"arn:aws:s3:::example-assets/public/*","Condition":{}}"#,
    ];
    let unreadable = [
        // A Deny the statement model cannot read.
        r#"{"Effect":"Deny","NotPrincipal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"s3:*","Resource":"arn:aws:s3:::example-assets/*"}"#,
        // Unknown or missing effects.
        r#"{"Effect":"Maybe","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::example-assets/public/*"}"#,
        r#"{"Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::example-assets/public/*"}"#,
        r#"{"Effect":"deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::example-assets/public/*"}"#,
    ];
    for (other, reason) in
        denies
            .into_iter()
            .map(|deny| (deny, DENY_ROW))
            .chain(unreadable.into_iter().map(|other| {
                (
                    other,
                    "could not determine public access from every S3 policy statement",
                )
            }))
    {
        for statements in [[PUBLIC_PREFIX, other], [other, PUBLIC_PREFIX]] {
            let source = policy_resource(&heredoc(&statements));
            let (code, report) = run(dir.path(), &source);
            assert_eq!(
                (code, rules(&report)),
                (3, vec![POLICY]),
                "{source} {report}"
            );
            let reasons: Vec<_> = report["unchecked"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|row| row["value"] == "policy")
                .map(|row| row["reason"].as_str().unwrap())
                .collect();
            assert_eq!(reasons, [reason], "{source} {report}");
        }
    }

    // A jsonencode Deny that names the bucket by reference, like its Allow.
    let statement = |effect: &str| {
        format!(
            r#"{{
        Effect    = "{effect}"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "${{aws_s3_bucket.site.arn}}/public/*"
      }}"#
        )
    };
    let source = format!(
        "{BUCKET}\nresource \"aws_s3_bucket_policy\" \"site\" {{\n  bucket = aws_s3_bucket.site.id\n  policy = jsonencode({{\n    Statement = [\n      {},\n      {},\n    ]\n  }})\n}}\n",
        statement("Allow"),
        statement("Deny")
    );
    let (code, report) = run(dir.path(), &source);
    assert_eq!(
        (code, rules(&report)),
        (3, vec![POLICY]),
        "{source} {report}"
    );

    // A policy holding only Denies grants nothing.
    let source = policy_resource(&heredoc(&[denies[6]]));
    let (code, report) = run(dir.path(), &source);
    assert_eq!((code, rules(&report)), (0, vec![]), "{report}");
    assert_eq!(report["status"], "no-issues-found", "{report}");

    // With no confirmed public statement, an unreadable one leaves the policy unchecked.
    let conditional = r#"{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::example-assets/team/*","Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-a1b2c3d4e5"}}}"#;
    for statements in [
        vec![conditional],
        vec![
            r#"{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::example-assets/*"}"#,
            conditional,
        ],
    ] {
        let source = policy_resource(&heredoc(&statements));
        let (code, report) = run(dir.path(), &source);
        assert_eq!((code, rules(&report)), (0, vec![]), "{source} {report}");
        assert_eq!(report["status"], "incomplete", "{source} {report}");
        assert_eq!(
            unchecked(&report, "policy"),
            ["aws_s3_bucket_policy.site"],
            "{source} {report}"
        );
    }

    // A literal access block on the same bucket that restricts public policies still
    // suppresses the finding, with no Deny row.
    let source = format!(
        "{}\nresource \"aws_s3_bucket_public_access_block\" \"site\" {{\n  bucket = \"example-assets\"\n{}}}\n",
        policy_resource(&heredoc(&[PUBLIC_PREFIX, denies[6]])),
        flags_with("restrict_public_buckets", "true")
    );
    let (code, report) = run(dir.path(), &source);
    assert_eq!((code, rules(&report)), (0, vec![]), "{source} {report}");
    assert_eq!(report["status"], "no-issues-found", "{source} {report}");
}

/// In a jsonencode policy, a value
/// Terraform computes only makes its own statement unreadable. A confirmed public
/// statement is reported whatever its siblings reference.
#[test]
fn computed_values_in_sibling_statements_keep_a_confirmed_public_statement() {
    let dir = tempfile::tempdir().unwrap();
    let public = r#"{
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "${aws_s3_bucket.site.arn}/public/*"
      }"#;
    let sibling = |field: &str| {
        format!(
            r#"{{
        Effect    = "Allow"
        Principal = {{ AWS = "arn:aws:iam::111122223333:root" }}
        Action    = "s3:PutObject"
        Resource  = "${{aws_s3_bucket.site.arn}}/uploads/*"
        {field}
      }}"#
        )
    };
    let others = [
        // A role reference in a sibling principal.
        r#"{
        Effect    = "Allow"
        Principal = { AWS = aws_iam_role.ci.arn }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.site.arn}/uploads/*"
      }"#
        .to_owned(),
        // A variable organization ID in a sibling conditional Allow.
        r#"{
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "${aws_s3_bucket.site.arn}/team/*"
        Condition = { StringEquals = { "aws:PrincipalOrgID" = var.org_id } }
      }"#
        .to_owned(),
        // A variable inside a sibling resource.
        r#"{
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "${aws_s3_bucket.site.arn}/${var.prefix}/*"
      }"#
        .to_owned(),
        // A variable effect, principal, action or condition.
        sibling("").replace(r#"Effect    = "Allow""#, "Effect = var.effect"),
        sibling("").replace(
            r#"Principal = { AWS = "arn:aws:iam::111122223333:root" }"#,
            "Principal = var.principal",
        ),
        sibling("")
            .replace(
                r#"Principal = { AWS = "arn:aws:iam::111122223333:root" }"#,
                r#"Principal = "*""#,
            )
            .replace(r#"Action    = "s3:PutObject""#, "Action = var.actions"),
        sibling("Condition = var.condition"),
        // A whole statement from a variable or a local.
        "var.extra_statement".to_owned(),
        "local.statements[0]".to_owned(),
        // A computed object key.
        sibling("Condition = { (var.operator) = { \"aws:SourceVpce\" = \"vpce-1a2b3c4d\" } }"),
        // A Deny whose resource is computed cannot be matched to the grant.
        r#"{
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "${var.denied_arn}"
      }"#
        .to_owned(),
        // The ARN of another bucket, whose name Terraform computes.
        r#"{
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "${aws_s3_bucket.other.arn}/*"
      }"#
        .to_owned(),
    ];
    for other in &others {
        for statements in [[public, other.as_str()], [other.as_str(), public]] {
            let source = format!(
                "{BUCKET}\nresource \"aws_s3_bucket\" \"other\" {{ bucket_prefix = \"other-\" }}\nresource \"aws_s3_bucket_policy\" \"site\" {{\n  bucket = aws_s3_bucket.site.id\n  policy = jsonencode({{\n    Version   = \"2012-10-17\"\n    Statement = [\n      {},\n      {},\n    ]\n  }})\n}}\n",
                statements[0], statements[1]
            );
            let (code, report) = run(dir.path(), &source);
            assert_eq!(
                (code, rules(&report)),
                (3, vec![POLICY]),
                "{source} {report}"
            );
            assert_eq!(
                unchecked(&report, "policy"),
                ["aws_s3_bucket_policy.site"],
                "{source} {report}"
            );
        }
    }

    let policy = |body: &str| {
        format!("{BUCKET}\nresource \"aws_s3_bucket_policy\" \"site\" {{\n  bucket = aws_s3_bucket.site.id\n  policy = jsonencode({body})\n}}\n")
    };
    // A variable action beside a readable one, in the public statement itself.
    let source = policy(&format!(
        "{{ Statement = [{}] }}",
        public.replace(
            r#"Action    = "s3:GetObject""#,
            r#"Action = ["s3:GetObject", var.extra_action]"#
        )
    ));
    let (code, report) = run(dir.path(), &source);
    assert_eq!(
        (code, rules(&report)),
        (3, vec![POLICY]),
        "{source} {report}"
    );
    assert_eq!(unchecked(&report, "policy").len(), 1, "{source} {report}");

    // Statement lists joined with a variable list.
    let source = policy(&format!(
        "{{ Statement = concat([{public}], var.extra_statements) }}"
    ));
    let (code, report) = run(dir.path(), &source);
    assert_eq!(
        (code, rules(&report)),
        (3, vec![POLICY]),
        "{source} {report}"
    );
    assert_eq!(unchecked(&report, "policy").len(), 1, "{source} {report}");

    // A variable Sid does not affect access, so the finding stands alone.
    let source = policy(&format!(
        "{{ Statement = [{}] }}",
        public.replace("Effect", "Sid = var.sid\n        Effect")
    ));
    let (code, report) = run(dir.path(), &source);
    assert_eq!(
        (code, rules(&report)),
        (3, vec![POLICY]),
        "{source} {report}"
    );
    assert_eq!(
        report["unchecked"],
        serde_json::json!([]),
        "{source} {report}"
    );

    // A heredoc policy with an interpolation, even inside a sibling's condition string,
    // is not evaluated.
    let source = policy_resource(&heredoc(&[
        PUBLIC_PREFIX,
        r#"{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::example-assets/team/*","Condition":{"StringEquals":{"aws:PrincipalOrgID":"${var.org_id}"}}}"#,
    ]));
    let (code, report) = run(dir.path(), &source);
    assert_eq!((code, rules(&report)), (0, vec![]), "{source} {report}");
    assert_eq!(unchecked(&report, "policy").len(), 1, "{source} {report}");

    // A computed value can never make a statement public: a variable principal, a
    // whole computed policy, and a computed statement list stay unchecked.
    for body in [
        public.replace(r#"Principal = "*""#, "Principal = var.principal"),
        public.replace(r#"Principal = "*""#, "Principal = { AWS = var.principal }"),
        "var.policy".to_owned(),
    ] {
        let source =
            policy(&format!("{{ Statement = [{body}] }}").replace("[var.policy]", "var.policy"));
        let (code, report) = run(dir.path(), &source);
        assert_eq!((code, rules(&report)), (0, vec![]), "{source} {report}");
        assert_eq!(unchecked(&report, "policy").len(), 1, "{source} {report}");
    }
}

/// A resource that selects a provider
/// configuration the module does not declare, such as one its caller passes in, is still
/// assessed. A note says controls in other configurations are not matched.
#[test]
fn resources_selecting_a_passed_in_provider_alias_are_assessed() {
    const NOTE: &str = "could not resolve the selected AWS provider configuration, so controls in other configurations are not matched";
    let required = |aliases: &str| {
        format!(
            "terraform {{\n  required_providers {{\n    aws = {{\n      source                = \"hashicorp/aws\"\n      configuration_aliases = [{aliases}]\n    }}\n  }}\n}}\nvariable \"bucket\" {{ type = string }}\n"
        )
    };
    let bucket_block = |provider: &str, omitted: &str| {
        let flags: String = KEYS
            .iter()
            .filter(|key| **key != omitted)
            .map(|key| format!("  {key} = true\n"))
            .collect();
        format!("resource \"aws_s3_bucket_public_access_block\" \"test\" {{\n  provider = {provider}\n  bucket   = var.bucket\n{flags}}}\n")
    };
    let account_block = |provider: &str, omitted: &str| {
        let flags: String = KEYS
            .iter()
            .filter(|key| **key != omitted)
            .map(|key| format!("  {key} = true\n"))
            .collect();
        format!("resource \"aws_s3_account_public_access_block\" \"test\" {{\n  provider = {provider}\n{flags}}}\n")
    };
    let public_bucket = |provider: &str| {
        format!(
            r#"resource "aws_s3_bucket" "site" {{
  provider = {provider}
  bucket   = var.bucket
}}
resource "aws_s3_bucket_acl" "site" {{
  provider = {provider}
  bucket   = aws_s3_bucket.site.id
  acl      = "public-read"
}}
"#
        )
    };
    let public_policy = |provider: &str| {
        format!(
            r#"resource "aws_s3_bucket_policy" "site" {{
  provider = {provider}
  bucket   = "example-assets"
  policy   = jsonencode({{
    Statement = [{{
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "arn:aws:s3:::example-assets/public/*"
    }}]
  }})
}}
"#
        )
    };
    let standalone_acl = |provider: &str| {
        format!("resource \"aws_s3_bucket_acl\" \"site\" {{\n  provider = {provider}\n  bucket   = \"example-assets\"\n  acl      = \"public-read\"\n}}\n")
    };
    let west = "providers = {\n    aws.west = aws.west\n  }";
    // (module providers map, child source, expected findings)
    let mut cases: Vec<(&str, String, Vec<&str>)> = Vec::new();
    for key in KEYS {
        cases.push((
            west,
            format!("{}{}", required("aws.west"), bucket_block("aws.west", key)),
            vec![PAB],
        ));
        cases.push((
            west,
            format!("{}{}", required("aws.west"), account_block("aws.west", key)),
            vec![PAB],
        ));
    }
    let east = "providers = {\n    aws      = aws\n    aws.east = aws.west\n  }";
    cases.extend([
        // A two-entry provider map with a second alias.
        (
            east,
            format!(
                "{}{}",
                required("aws.east"),
                bucket_block("aws.east", KEYS[3])
            ),
            vec![PAB],
        ),
        // A public bucket ACL, a public policy and a standalone ACL.
        (
            west,
            format!("{}{}", required("aws.west"), public_bucket("aws.west")),
            vec![ACL],
        ),
        (
            west,
            format!("{}{}", required("aws.west"), public_policy("aws.west")),
            vec![POLICY],
        ),
        (
            west,
            format!("{}{}", required("aws.west"), standalone_acl("aws.west")),
            vec![ACL],
        ),
        // A parenthesized selection is not read as a reference, but is still assessed.
        (
            west,
            format!(
                "{}{}",
                required("aws.west"),
                bucket_block("(aws.west)", KEYS[0])
            ),
            vec![PAB],
        ),
        // An unresolved provider mapping: an alias the child never declares.
        (
            west,
            format!(
                "{}{}",
                required("aws.west"),
                bucket_block("aws.undeclared", KEYS[1])
            ),
            vec![PAB],
        ),
        // A provider under another local name.
        (
            west,
            format!("{}{}", required("aws.west"), standalone_acl("other.west")),
            vec![ACL],
        ),
    ]);
    for (providers, child_source, findings) in &cases {
        let dir = tempfile::tempdir().unwrap();
        let child = dir.path().join("guard");
        std::fs::create_dir_all(&child).unwrap();
        let root = format!(
            "provider \"aws\" {{\n  alias  = \"west\"\n  region = \"us-west-2\"\n}}\nmodule \"guard\" {{\n  source = \"./guard\"\n  bucket = \"example-assets\"\n  {providers}\n}}\n"
        );
        write(dir.path(), "main.tf", root.as_str());
        write(&child, "main.tf", child_source.as_str());
        let (code, report) = scan_dir(dir.path());
        assert_eq!(
            (code, rules(&report)),
            (3, findings.clone()),
            "{root}\n{child_source}\n{report}"
        );
        assert_eq!(module_rows(&report), 0, "{report}");
        assert!(
            report["unchecked"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["value"] == "provider" && row["reason"] == NOTE),
            "{child_source}\n{report}"
        );
    }

    // In a root module, an undeclared alias is still assessed.
    let dir = tempfile::tempdir().unwrap();
    let source = format!(
        "variable \"bucket\" {{ default = \"example-assets\" }}\n{}",
        standalone_acl("aws.missing")
    );
    let (code, report) = run(dir.path(), &source);
    assert_eq!((code, rules(&report)), (3, vec![ACL]), "{report}");

    // Controls: an access block on the same passed-in alias blocks the ACL, because one
    // alias in one module is one configuration. One on another configuration cannot be
    // matched, so it counts as absent: the ACL is reported with a row naming the block.
    let blocks = |provider: &str| {
        format!(
            "resource \"aws_s3_bucket_public_access_block\" \"site\" {{\n  provider = {provider}\n  bucket   = aws_s3_bucket.site.id\n{}}}\n",
            flags_with("ignore_public_acls", "true")
        )
    };
    for (guard, expected) in [
        ("aws.west", "closed"),
        ("aws", "unknown"),
        ("aws.undeclared", "unknown"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let child = dir.path().join("guard");
        std::fs::create_dir_all(&child).unwrap();
        write(
            dir.path(),
            "main.tf",
            format!("provider \"aws\" {{ alias = \"west\" }}\nmodule \"guard\" {{\n  source = \"./guard\"\n  bucket = \"example-assets\"\n  {west}\n}}\n"),
        );
        let child_source = format!(
            "{}{}{}",
            required("aws.west"),
            public_bucket("aws.west"),
            blocks(guard)
        );
        write(&child, "main.tf", child_source.as_str());
        let (code, report) = scan_dir(dir.path());
        let unknown = expected == "unknown";
        assert_eq!(
            (code, rules(&report)),
            if unknown { (3, vec![ACL]) } else { (0, vec![]) },
            "{guard} {report}"
        );
        assert_eq!(
            unchecked(&report, "bucket").contains(&"aws_s3_bucket_acl.site"),
            unknown,
            "{guard} {report}"
        );
    }
}

fn acl_resource(grants: &[&str]) -> String {
    format!(
        r#"{BUCKET}
data "aws_canonical_user_id" "owner" {{}}
variable "team_permission" {{
  type    = string
  default = "READ"
}}
resource "aws_s3_bucket_acl" "site" {{
  bucket = aws_s3_bucket.site.id
  access_control_policy {{
    owner {{ id = data.aws_canonical_user_id.owner.id }}
{}
  }}
}}
"#,
        grants.join("\n")
    )
}

fn grant(permission: &str, grantee: &str) -> String {
    format!("    grant {{\n      permission = {permission}\n      grantee {{\n{grantee}\n      }}\n    }}")
}

const ALL_USERS: &str = r#"        type = "Group"
        uri  = "http://acs.amazonaws.com/groups/global/AllUsers""#;
const OWNER: &str = r#"        type = "CanonicalUser"
        id   = data.aws_canonical_user_id.owner.id"#;

/// One unreadable grant keeps an independent public grant.
#[test]
fn unreadable_acl_grants_keep_an_independent_public_grant() {
    let dir = tempfile::tempdir().unwrap();
    let public = grant(r#""READ""#, ALL_USERS);
    let others = [
        // The reviewer's variable permission.
        grant("var.team_permission", OWNER),
        // An unknown permission literal.
        grant(r#""LIST""#, OWNER),
        // A variable grantee type.
        grant(
            r#""READ""#,
            "        type = var.grantee_type\n        id   = data.aws_canonical_user_id.owner.id",
        ),
        // A variable group URI.
        grant(r#""WRITE""#, "        type = \"Group\"\n        uri  = var.group"),
        // An unknown group URI.
        grant(
            r#""READ""#,
            "        type = \"Group\"\n        uri  = \"http://example.invalid/group\"",
        ),
        // A canonical user without an id.
        grant(r#""READ""#, "        type = \"CanonicalUser\""),
        // A grantee with a nested block.
        grant(r#""READ""#, &format!("{OWNER}\n        extra {{}}")),
        // A grant without a grantee.
        "    grant {\n      permission = \"READ\"\n    }".into(),
        // A dynamic grant block.
        "    dynamic \"grant\" {\n      for_each = var.grants\n      content {\n        permission = grant.value\n      }\n    }".into(),
        // A null permission.
        grant("null", OWNER),
    ];
    for other in &others {
        for grants in [[public.as_str(), other], [other, public.as_str()]] {
            let source = acl_resource(&grants);
            let (code, report) = run(dir.path(), &source);
            assert_eq!((code, rules(&report)), (3, vec![ACL]), "{source} {report}");
            assert_eq!(
                unchecked(&report, "access_control_policy"),
                ["aws_s3_bucket_acl.site"],
                "{source} {report}"
            );
        }
    }

    // Two public grants keep both in the evidence beside an unreadable one.
    let authenticated = public.replace("AllUsers", "AuthenticatedUsers");
    let source = acl_resource(&[&public, &others[0], &authenticated]);
    let (code, report) = run(dir.path(), &source);
    assert_eq!((code, rules(&report)), (3, vec![ACL]), "{report}");

    // Without a confirmed public grant, or with an invalid policy shape, nothing is
    // reported and the ACL stays unchecked as before.
    for source in [
        acl_resource(&[&others[0]]),
        acl_resource(&[&others[0], &grant(r#""READ""#, OWNER)]),
        acl_resource(&[&public, &others[0]]).replace(
            "    owner { id = data.aws_canonical_user_id.owner.id }\n",
            "",
        ),
        acl_resource(&[&public, "    unexpected {}"]),
    ] {
        let (code, report) = run(dir.path(), &source);
        assert_eq!((code, rules(&report)), (0, vec![]), "{source} {report}");
        assert_eq!(report["status"], "incomplete", "{source} {report}");
        let reasons: Vec<_> = report["unchecked"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| {
                row["object"] == "aws_s3_bucket_acl.site" && row["value"] == "access_control_policy"
            })
            .map(|row| row["reason"].as_str().unwrap())
            .collect();
        assert_eq!(
            reasons,
            ["expected explicit S3 ACL grant types, permissions and group URIs"],
            "{source} {report}"
        );
    }

    // An access block that ignores public ACLs still suppresses the finding.
    let source = format!(
        "{}\nresource \"aws_s3_bucket_public_access_block\" \"site\" {{\n  bucket = aws_s3_bucket.site.id\n{}}}\n",
        acl_resource(&[&public, &others[0]]),
        flags_with("ignore_public_acls", "true")
    );
    let (code, report) = run(dir.path(), &source);
    assert_eq!((code, rules(&report)), (0, vec![]), "{source} {report}");
}

#[test]
fn readable_documents_keep_their_finding_identity() {
    // Fully readable policies and ACLs report the same evidence whether or not an
    // unreadable sibling is present, so baselines stay valid.
    let dir = tempfile::tempdir().unwrap();
    let alone = policy_resource(&heredoc(&[PUBLIC_PREFIX]));
    let (_, report) = run(dir.path(), &alone);
    let fingerprint = report["findings"][0]["fingerprint"].clone();
    assert!(fingerprint.is_string(), "{report}");
    let mixed = policy_resource(&heredoc(&[
        PUBLIC_PREFIX,
        r#"{"Effect":"Allow","Principal":"*","Action":"s3:GetObjectTagging","Resource":"arn:aws:s3:::example-assets/team/*"}"#,
    ]));
    let (_, report) = run(dir.path(), &mixed);
    assert_eq!(
        report["findings"][0]["fingerprint"], fingerprint,
        "{report}"
    );
}

/// Whether a `bucket` row says the named S3 access control could not be proved and so
/// counts as absent.
fn absent_control(report: &Value, control: &str) -> bool {
    report["unchecked"].as_array().unwrap().iter().any(|row| {
        row["format"] == "terraform"
            && row["value"] == "bucket"
            && row["reason"]
                .as_str()
                .is_some_and(|reason| reason.contains(control) && reason.contains("absent"))
    })
}

/// Scans a root module and one child module at `./m`.
fn scan_modules(root: &str, child: &str) -> (i32, Value) {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("m");
    std::fs::create_dir_all(&folder).unwrap();
    write(dir.path(), "main.tf", root);
    write(&folder, "main.tf", child);
    scan_dir(dir.path())
}

fn public_policy_on(provider: &str) -> String {
    format!(
        r#"resource "aws_s3_bucket" "site" {{
  provider = {provider}
  bucket   = "example-assets"
}}
resource "aws_s3_bucket_policy" "site" {{
  provider = {provider}
  bucket   = aws_s3_bucket.site.id
  policy = jsonencode({{
    Statement = [{{
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "${{aws_s3_bucket.site.arn}}/*"
    }}]
  }})
}}
"#
    )
}

const ALL_TRUE: &str = "  block_public_acls       = true\n  ignore_public_acls      = true\n  block_public_policy     = true\n  restrict_public_buckets = true\n";

/// An access control that is not
/// fully literal and on the same bucket through the same provider alias counts as absent.
/// The confirmed finding is shown, with a row naming the control.
#[test]
fn an_unproven_access_control_never_hides_a_confirmed_public_grant() {
    let required = |alias: &str| {
        format!(
            "terraform {{\n  required_providers {{\n    aws = {{\n      source                = \"hashicorp/aws\"\n      configuration_aliases = [{alias}]\n    }}\n  }}\n}}\n"
        )
    };
    let account_block =
        format!("resource \"aws_s3_account_public_access_block\" \"acct\" {{\n{ALL_TRUE}}}\n");

    // Two forwarded configurations in disjoint accounts, an account block on the
    // default one, and the bucket with its public policy on the other. The block is in
    // the child and then in the root.
    let accounts = "provider \"aws\" {\n  allowed_account_ids = [\"111111111111\"]\n}\nprovider \"aws\" {\n  alias               = \"east\"\n  allowed_account_ids = [\"222222222222\"]\n}\n";
    let call = "module \"m\" {\n  source = \"./m\"\n  providers = {\n    aws      = aws\n    aws.east = aws.east\n  }\n}\n";
    for (root, child) in [
        (
            format!("{accounts}{call}"),
            format!(
                "{}{}{account_block}",
                required("aws.east"),
                public_policy_on("aws.east")
            ),
        ),
        (
            format!("{accounts}{call}{account_block}"),
            format!("{}{}", required("aws.east"), public_policy_on("aws.east")),
        ),
    ] {
        let (code, report) = scan_modules(&root, &child);
        assert_eq!(
            (code, rules(&report)),
            (3, vec![POLICY]),
            "{root}\n{child}\n{report}"
        );
        assert!(
            absent_control(&report, "account public access block"),
            "{report}"
        );
    }

    // An account block in the root on the default provider, the bucket and its
    // public policy in a child on a forwarded alias.
    let root = format!(
        "provider \"aws\" {{\n  alias = \"west\"\n}}\n{account_block}module \"m\" {{\n  source = \"./m\"\n  providers = {{\n    aws.west = aws.west\n  }}\n}}\n"
    );
    let child = format!("{}{}", required("aws.west"), public_policy_on("aws.west"));
    let (code, report) = scan_modules(&root, &child);
    assert_eq!((code, rules(&report)), (3, vec![POLICY]), "{report}");
    assert!(
        absent_control(&report, "account public access block"),
        "{report}"
    );

    let dir = tempfile::tempdir().unwrap();
    let bucket_block = |extra: &str, flags: &str| {
        format!("resource \"aws_s3_bucket_public_access_block\" \"site\" {{\n{extra}  bucket = aws_s3_bucket.site.id\n{flags}}}\n")
    };
    let single = [
        // A variable flag on the same bucket, whatever its default.
        format!(
            "variable \"restrict\" {{ default = false }}\n{}",
            bucket_block("", &flags_with("restrict_public_buckets", "var.restrict"))
        ),
        format!(
            "variable \"restrict\" {{ default = true }}\n{}",
            bucket_block("", &flags_with("restrict_public_buckets", "var.restrict"))
        ),
        // A block that may not exist.
        format!(
            "variable \"enable\" {{ default = true }}\n{}",
            bucket_block("  count = var.enable ? 1 : 0\n", ALL_TRUE)
        ),
        // The same account through two aliases is not the same alias.
        format!(
            "provider \"aws\" {{\n  allowed_account_ids = [\"111111111111\"]\n}}\nprovider \"aws\" {{\n  alias               = \"b\"\n  allowed_account_ids = [\"111111111111\"]\n}}\n{}",
            bucket_block("  provider = aws.b\n", ALL_TRUE)
        ),
    ];
    for guard in &single {
        let source = format!("{}{guard}", public_policy_on("aws"));
        let (code, report) = run(dir.path(), &source);
        assert_eq!(code, 3, "{source}\n{report}");
        assert!(rules(&report).contains(&POLICY), "{source}\n{report}");
        assert!(
            absent_control(&report, "bucket public access block"),
            "{source}\n{report}"
        );
    }

    // A public ACL and an access block on two providers under another local name.
    let source = format!(
        "resource \"aws_s3_bucket\" \"site\" {{\n  provider = other.a\n  bucket   = \"example-assets\"\n}}\nresource \"aws_s3_bucket_acl\" \"site\" {{\n  provider = other.a\n  bucket   = aws_s3_bucket.site.id\n  acl      = \"public-read\"\n}}\n{}",
        bucket_block("  provider = other.b\n", ALL_TRUE)
    );
    let (code, report) = run(dir.path(), &source);
    assert_eq!((code, rules(&report)), (3, vec![ACL]), "{report}");
    assert!(
        absent_control(&report, "bucket public access block"),
        "{report}"
    );

    // Ownership controls with a variable setting.
    let source = format!(
        "{BUCKET}\nvariable \"ownership\" {{ default = \"BucketOwnerEnforced\" }}\nresource \"aws_s3_bucket_acl\" \"site\" {{\n  bucket = aws_s3_bucket.site.id\n  acl    = \"public-read\"\n}}\nresource \"aws_s3_bucket_ownership_controls\" \"site\" {{\n  bucket = aws_s3_bucket.site.id\n  rule {{\n    object_ownership = var.ownership\n  }}\n}}\n"
    );
    let (code, report) = run(dir.path(), &source);
    assert_eq!((code, rules(&report)), (3, vec![ACL]), "{report}");
    assert!(absent_control(&report, "ownership controls"), "{report}");

    // A literal control on the same bucket through the same alias still blocks.
    let source = format!("{}{}", public_policy_on("aws"), bucket_block("", ALL_TRUE));
    let (code, report) = run(dir.path(), &source);
    assert_eq!((code, rules(&report)), (0, vec![]), "{report}");
    assert_eq!(report["status"], "no-issues-found", "{report}");
}

/// A Deny never withdraws a confirmed public Allow, whether it
/// covers part of the grant or all of it. It only adds a row.
#[test]
fn a_deny_never_hides_a_confirmed_public_grant() {
    const DENY_GET: &str = r#"{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::example-assets/public/*"}"#;
    let dir = tempfile::tempdir().unwrap();
    let tagging = r#"{"Effect":"Allow","Principal":"*","Action":["s3:GetObject","s3:GetObjectTagging"],"Resource":"arn:aws:s3:::example-assets/public/*"}"#;
    for allow in [tagging, PUBLIC_PREFIX] {
        for statements in [[allow, DENY_GET], [DENY_GET, allow]] {
            let source = policy_resource(&heredoc(&statements));
            let (code, report) = run(dir.path(), &source);
            assert_eq!(
                (code, rules(&report)),
                (3, vec![POLICY]),
                "{source}\n{report}"
            );
            assert!(
                report["unchecked"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|row| row["value"] == "policy"
                        && row["reason"].as_str().unwrap().contains("Deny")),
                "{source}\n{report}"
            );
        }
    }

    // A variable second action, with the Deny naming only the readable one.
    let source = policy_resource(
        r#"jsonencode({
    Statement = [
      {
        Effect    = "Allow"
        Principal = "*"
        Action    = ["s3:GetObject", var.action]
        Resource  = "arn:aws:s3:::example-assets/public/*"
      },
      {
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "arn:aws:s3:::example-assets/public/*"
      },
    ]
  })"#,
    );
    let source = format!("variable \"action\" {{ default = \"s3:PutObject\" }}\n{source}");
    let (code, report) = run(dir.path(), &source);
    assert_eq!((code, rules(&report)), (3, vec![POLICY]), "{report}");
}

/// Parentheses and an interpolation-only string give Terraform
/// the `jsonencode` value unchanged, so the policy is read as if written directly.
#[test]
fn a_wrapped_jsonencode_policy_keeps_its_findings() {
    let direct = public_policy_on("aws");
    let computed = direct.replace(
        "    }]\n",
        "    }, {\n      Effect    = \"Allow\"\n      Principal = { AWS = var.role_arns }\n      Action    = \"s3:GetObject\"\n      Resource  = \"${aws_s3_bucket.site.arn}/team/*\"\n    }]\n",
    );
    assert_ne!(computed, direct);
    let dir = tempfile::tempdir().unwrap();
    for source in [&direct, &computed] {
        let open = "policy = jsonencode({";
        let close = "  })\n}\n";
        assert!(source.contains(open) && source.ends_with(close), "{source}");
        for (before, after) in [
            ("(", ")"),
            ("((", "))"),
            ("\"${", "}\""),
            ("(\"${", "}\")"),
            ("\"${~ ", " ~}\""),
            ("\"${(", ")}\""),
            // Whitespace around the interpolation.
            ("<<-EOF\n  ${", "}\n  EOF"),
            ("<<EOF\n${", "}\nEOF"),
            ("\" ${~ ", " ~} \""),
            ("\" ${", "} \""),
            ("<<-EOF\n  ${~ ", " ~}\n  EOF"),
            ("\"\\n${", "}\\n\""),
            ("\"\\t ${", "}\\r\""),
            ("<<EOF\n\n  ${", "}\n\nEOF"),
            ("(<<-EOF\n  ${", "}\n  EOF\n  )"),
            ("\"${\" ${", "} \"}\""),
        ] {
            let body = &source[..source.len() - close.len()];
            let wrapped = format!(
                "variable \"role_arns\" {{ default = [] }}\n{}  }}){after}\n}}\n",
                body.replace(open, &format!("policy = {before}jsonencode({{"))
            );
            let (code, report) = run(dir.path(), &wrapped);
            assert_eq!(
                (code, rules(&report)),
                (3, vec![POLICY]),
                "{wrapped}\n{report}"
            );
        }
    }

    // A wrapped value that cannot be read stays unchecked, never clean.
    for policy in [
        "(var.policy)",
        "\"${var.policy}\"",
        "(\"${var.policy}\")",
        "<<EOF\n${var.policy}\nEOF",
        "\" ${jsonencode(var.policy)} \"",
        "\"x ${jsonencode({ Statement = [] })}\"",
    ] {
        let source = format!(
            "variable \"policy\" {{ default = \"{{}}\" }}\n{}",
            policy_resource(policy)
        );
        let (code, report) = run(dir.path(), &source);
        assert_eq!((code, rules(&report)), (0, vec![]), "{source}\n{report}");
        assert_eq!(report["status"], "incomplete", "{source}\n{report}");
        assert_eq!(
            unchecked(&report, "policy"),
            ["aws_s3_bucket_policy.site"],
            "{source}\n{report}"
        );
    }
}

/// A module call Vorda cannot read only makes a bucket's access
/// controls uncertain when its arguments could name that bucket: a reference, a passed
/// provider, or a string holding the bucket name.
#[test]
fn an_unread_module_only_affects_buckets_its_arguments_can_reach() {
    const UNSEEN: &str = "could not see every S3 access control";
    let unseen =
        |report: &Value| {
            report["unchecked"].as_array().unwrap().iter().any(|row| {
                row["value"] == "bucket" && row["reason"].as_str().unwrap().contains(UNSEEN)
            })
        };
    let module = |source: &str, arguments: &str| {
        format!("module \"subnets\" {{\n  source  = \"{source}\"\n  version = \"1.0.0\"\n{arguments}}}\n")
    };
    let literal = "  base_cidr_block = \"10.0.0.0/16\"\n  networks        = []\n  count           = 1\n  tags            = { team = \"net\", size = 2, on = true, none = null }\n";
    let block = format!(
        "resource \"aws_s3_bucket_public_access_block\" \"site\" {{\n  bucket = aws_s3_bucket.site.id\n{ALL_TRUE}}}\n"
    );
    let guarded = [
        format!("{}{block}", public_policy_on("aws")),
        format!(
            "{BUCKET}\nresource \"aws_s3_bucket_acl\" \"site\" {{\n  bucket = aws_s3_bucket.site.id\n  acl    = \"public-read\"\n}}\n{block}"
        ),
    ];
    let dir = tempfile::tempdir().unwrap();
    for guarded in &guarded {
        for source in [
            "hashicorp/subnets/cidr",
            "git::https://example.com/subnets.git",
            "./absent",
        ] {
            let text = format!("{guarded}{}", module(source, literal));
            let (code, report) = run(dir.path(), &text);
            assert_eq!((code, rules(&report)), (0, vec![]), "{text}\n{report}");
            assert!(!unseen(&report), "{text}\n{report}");
            assert!(!unchecked(&report, "module").is_empty(), "{text}\n{report}");
        }
        for arguments in [
            "  bucket = aws_s3_bucket.site.id\n",
            "  bucket = \"example-assets\"\n",
            "  arns = [\"arn:aws:s3:::example-assets/*\"]\n",
            "  tags = { bucket = \"example-assets\" }\n",
            "  tags = { \"example-assets\" = true }\n",
            // An unquoted key is the same string.
            "  buckets = {\n    example-assets = {\n      block_public_policy = false\n    }\n  }\n",
            "  for_each = { example-assets = false }\n",
            "  tags = { prefix-example-assets-suffix = false }\n",
            "  tags = { example-assets = null }\n",
            "  tags = ({ example-assets = true })\n",
            "  tags = { team = \"net\", example-assets = 1 }\n",
            "  items = [{ example-assets = true }]\n",
            "  settings = { a = { b = { example-assets = true } } }\n",
            "  tags = {\n    # the bucket\n    example-assets = true\n  }\n",
            "  tags = { \"x\" = { example-assets = [] } }\n",
            "  tags = { example-assets: true }\n",
            "  providers = {\n    aws = aws\n  }\n",
            "  name = var.name\n",
            "  name = local.name\n",
            "  for_each = toset([\"a\"])\n",
            "  name = \"${var.name}\"\n",
            "  name = <<EOT\nnet\nEOT\n",
        ] {
            let text = format!(
                "variable \"name\" {{ default = \"x\" }}\nlocals {{ name = \"x\" }}\n{guarded}{}",
                module("hashicorp/subnets/cidr", arguments)
            );
            let (code, report) = run(dir.path(), &text);
            assert_eq!(code, 3, "{text}\n{report}");
            assert!(unseen(&report), "{text}\n{report}");
        }
        // The same unread module called from inside a local child module.
        let child = format!(
            "{guarded}{}",
            module(
                "org/s3-controls/aws",
                "  buckets = { example-assets = { block_public_policy = false } }\n"
            )
        );
        let (code, report) = scan_modules("module \"child\" {\n  source = \"./m\"\n}\n", &child);
        assert_eq!(code, 3, "{child}\n{report}");
        assert!(unseen(&report), "{child}\n{report}");
    }
}

const TEMPLATED: &str =
    "the S3 policy text has a Terraform interpolation or template directive, which is not evaluated";

/// Terraform inserts the text of an interpolation or
/// template directive into JSON policy text unescaped, so it can add or remove members,
/// statements, strings and brackets around it. Such a policy is never evaluated: it gets
/// an unchecked row naming the policy, never a clean result and never a finding guessed
/// from the rest of the text. `jsonencode` policies are not text and are still read.
#[test]
fn a_policy_text_with_an_interpolation_or_directive_is_unchecked() {
    const PRIVATE: &str = r#"{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111111111111:root"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::example-assets/*"}"#;
    const DENY: &str = r#"{"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":"arn:aws:s3:::example-assets/*","Condition":{"Bool":{"aws:SecureTransport":"false"}}}"#;
    let each = r#"{"Effect":"Allow","Principal":{"AWS":"${a}"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::example-assets/*"}"#;
    let json = |statements: &str| {
        format!("{{\"Version\":\"2012-10-17\",\"Statement\":[\n  {statements}\n  ]}}")
    };
    let document = |statements: &str| format!("<<-POLICY\n  {}\n  POLICY", json(statements));
    let plain = |statements: &str| format!("<<POLICY\n{}\nPOLICY", json(statements));
    // A quoted HCL string: every `"` in the JSON is written `\"`, also inside directives.
    let quoted = |statements: &str| serde_json::to_string(&json(statements)).unwrap();
    let with = |statement: &str, from: &str, to: &str| {
        assert!(statement.contains(from), "{statement} {from}");
        statement.replacen(from, to, 1)
    };
    let org = |value: &str| {
        format!(
            r#"{{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::example-assets/team/*","Condition":{{"StringEquals":{{"aws:PrincipalOrgID":{value}}}}}}}"#
        )
    };
    let optional = format!("%{{ if var.x }}{PRIVATE},%{{ endif }}\n  {PUBLIC_PREFIX}");
    let hidden = r#"{"Sid":"a%{ if terraform.workspace == "default" }","Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::example-assets/*"},{"Sid":"b%{ endif }","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111111111111:root"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::example-assets/*"}"#;
    let policies = [
        // Directives in a quoted-string policy, whose bodies
        // hold `\"` escapes.
        quoted(&optional),
        quoted(&with(
            PUBLIC_PREFIX,
            r#""Action":"s3:GetObject""#,
            r#""Action":[%{ if var.x }"s3:PutObject",%{ endif }"s3:GetObject"]"#,
        )),
        quoted(&format!("%{{ if var.x }}\"a\"%{{ endif }}{PUBLIC_PREFIX}")),
        quoted(&format!(
            "{},{PUBLIC_PREFIX}",
            with(PRIVATE, r#""Effect""#, r#"%{ if var.x }"Sid":"s",%{ endif }"Effect""#)
        )),
        quoted(&format!("%{{ if var.x }}1,%{{ endif }}{PUBLIC_PREFIX}")),
        // A directive inside a JSON string that closes it and
        // hides a public statement.
        document(hidden),
        document(&hidden.replace(r#"terraform.workspace == "default""#, "var.open")),
        document(&with(
            PRIVATE,
            r#""Resource":"arn:aws:s3:::example-assets/*""#,
            r#""Resource":"arn:aws:s3:::example-assets/*%{ for a in var.arns }"},{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::example-assets/${a}%{ endfor }""#,
        )),
        // A directive or interpolation choosing an object key.
        document(&format!(
            "{},\n  {PUBLIC_PREFIX}",
            with(
                PUBLIC_PREFIX,
                "}",
                r#","Condition":{%{ if var.x }"StringLike"%{ else }"StringEquals"%{ endif }:{"aws:PrincipalOrgID":"o-1234567890"}}}"#
            )
        )),
        document(&format!(
            "{},\n  {PUBLIC_PREFIX}",
            with(
                PRIVATE,
                r#"{"AWS":"arn:aws:iam::111111111111:root"}"#,
                r#"{%{ if var.x }"Service"%{ else }"AWS"%{ endif }:"arn:aws:iam::111111111111:root"}"#
            )
        )),
        document(&format!(
            "{},\n  {PUBLIC_PREFIX}",
            with(PRIVATE, r#""Action":"#, r#"${jsonencode(var.key)}:"#)
        )),
        document(&format!(
            "{},\n  {PUBLIC_PREFIX}",
            with(
                PRIVATE,
                r#""Action":"#,
                r#"%{ if var.x }"NotAction"%{ else }"Action"%{ endif }:"#
            )
        )),
        // A value after "Sid" that adds a member and a comma.
        document(&with(
            PUBLIC_PREFIX,
            r#"{"Effect""#,
            r#"{"Sid": %{ if var.x }"s1", "Condition": {"Bool": {"aws:SecureTransport": "true"}},%{ else }"s1",%{ endif } "Effect""#,
        )),
        // Mismatched brackets in a directive.
        document(&format!(
            "%{{ if var.x }}{{\"Effect\":\"Allow\"]%{{ else }}{PRIVATE},%{{ endif }}\n  {PUBLIC_PREFIX}"
        )),
        document(&format!("%{{ if var.x }}[}}%{{ endif }}{PUBLIC_PREFIX}")),
        document(&format!("%{{ if var.x }}{{]%{{ endif }}{PUBLIC_PREFIX}")),
        document(&format!("%{{ for a in var.arns }}[}}%{{ endfor }}{PUBLIC_PREFIX}")),
        document(&format!("%{{ if var.x }}\"%{{ endif }}{PUBLIC_PREFIX}")),
        document(&format!(
            "%{{ if var.x }}%{{ if var.y }}[%{{ endif }}%{{ endif }}{PUBLIC_PREFIX}"
        )),
        // A nested directive inside a JSON string.
        document(&format!(
            "%{{ if var.x }}{},%{{ endif }}{PUBLIC_PREFIX}",
            with(PRIVATE, r#"{"Effect""#, r#"{"Sid":"say %{ if var.y }\"hi\"%{ else }hi%{ endif }","Effect""#)
        )),
        // A directive spanning a Deny statement or splitting a JSON string value.
        document(&format!(
            "{PRIVATE},%{{ if var.x }}{PRIVATE}%{{ else }}{DENY}%{{ endif }},{PUBLIC_PREFIX}"
        )),
        document(&with(
            PUBLIC_PREFIX,
            r#""Action":"s3:GetObject""#,
            r#""Action":%{ if var.x }"s3:GetObject%{ else }"s3:GetObjectVersion%{ endif }""#,
        )),
        format!(
            "<<-POLICY\n  {{\"Version\":\"2012-10-17\",%{{ if var.id != \"\" }}\"Id\":\"${{var.id}}\",%{{ endif }}\"Statement\":[{PUBLIC_PREFIX}]}}\n  POLICY"
        ),
        document(&with(
            PUBLIC_PREFIX,
            r#""Principal":"*""#,
            r#""Principal":%{ if var.x }"*"%{ else }"*"%{ endif }"#,
        )),
        // Directive shapes read as whole values before this narrowing.
        document(&optional),
        document(&format!("{PUBLIC_PREFIX}%{{ if var.x }},{PRIVATE}%{{ endif }}")),
        document(&format!(
            "%{{~ if var.x ~}}\n  {PRIVATE},\n  %{{~ endif ~}}\n  {PUBLIC_PREFIX}"
        )),
        plain(&optional),
        document(&format!("%{{ for a in var.arns }}{each},%{{ endfor }}\n  {PUBLIC_PREFIX}")),
        document(&format!(
            "{},\n  {PUBLIC_PREFIX}",
            with(
                PRIVATE,
                r#""arn:aws:iam::111111111111:root""#,
                r#"[%{ for a in var.arns }"${a}",%{ endfor }"arn:aws:iam::222222222222:root"]"#
            )
        )),
        document(&format!(
            "%{{ if var.x }}{PRIVATE},%{{ else }}{DENY},%{{ endif }}{PUBLIC_PREFIX}"
        )),
        document(&format!("{PUBLIC_PREFIX}%{{ for a in var.arns }}, {each}%{{ endfor }}")),
        document(&format!("%{{ if var.x }}{DENY},%{{ endif }}{PUBLIC_PREFIX}")),
        document(&format!(
            "%{{ if var.x }}[%{{ endif }}{PUBLIC_PREFIX}%{{ if var.x }}]%{{ endif }}"
        )),
        "<<-POLICY\n  {\"Version\":\"2012-10-17\",%{ if var.x }\"Statement\":[]%{ else }\"Statement\":[{\"Effect\":\"Deny\",\"Principal\":\"*\",\"Action\":\"s3:*\",\"Resource\":\"*\"}]%{ endif }}\n  POLICY".to_owned(),
        // Interpolations, read as computed values before this narrowing: outside a JSON
        // string, with trim markers, inside a JSON string, and as the bucket ARN.
        document(&format!("{PUBLIC_PREFIX},\n  {}", org("${jsonencode(var.org_ids)}"))),
        document(&format!("{},\n  {PUBLIC_PREFIX}", org("${~ jsonencode(var.org_ids) ~}"))),
        plain(&format!("{},\n{PUBLIC_PREFIX}", org("${jsonencode(var.org_ids) ~}"))),
        document(&format!(
            "{PUBLIC_PREFIX},\n  {}",
            with(&org("true"), r#""StringEquals":{"aws:PrincipalOrgID":true}"#, r#""Bool":{"aws:SecureTransport":${var.tls}}"#)
        )),
        document(&format!(
            "{},\n  {PUBLIC_PREFIX}",
            with(PRIVATE, r#""arn:aws:iam::111111111111:root""#, "${jsonencode(var.role_arns)}")
        )),
        document(&format!("{PUBLIC_PREFIX},\n  {}", org(r#""${var.org_id}""#))),
        document(&with(
            PUBLIC_PREFIX,
            "arn:aws:s3:::example-assets/public/*",
            "${aws_s3_bucket.site.arn}/public/*",
        )),
        document(&with(
            PUBLIC_PREFIX,
            "arn:aws:s3:::example-assets/public/*",
            "  ${~ aws_s3_bucket.site.arn}/public/*",
        )),
        quoted(&with(
            PUBLIC_PREFIX,
            "arn:aws:s3:::example-assets/public/*",
            "${aws_s3_bucket.site.arn}/public/*",
        )),
        // Text beside a wrapped `jsonencode`.
        "\"x ${jsonencode({})}\"".to_owned(),
    ];
    let dir = tempfile::tempdir().unwrap();
    let variables = [
        "variable \"x\" { default = true }",
        "variable \"y\" { default = false }",
        "variable \"open\" { default = true }",
        "variable \"arns\" { default = [] }",
        "variable \"id\" { default = \"\" }",
        "variable \"key\" { default = \"Action\" }",
        "variable \"tls\" { default = true }",
        "variable \"org_id\" { default = \"o-a1b2c3d4e5\" }",
        "variable \"org_ids\" { default = [\"o-a1b2c3d4e5\"] }",
        "variable \"role_arns\" { default = [] }",
    ]
    .join("\n");
    for policy in &policies {
        let source = format!("{variables}\n{}", policy_resource(policy));
        let (code, report) = run(dir.path(), &source);
        assert_eq!((code, rules(&report)), (0, vec![]), "{source}\n{report}");
        assert_eq!(report["status"], "incomplete", "{source}\n{report}");
        let rows: Vec<_> = report["unchecked"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["value"] == "policy")
            .map(|row| {
                (
                    row["object"].as_str().unwrap(),
                    row["reason"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            rows,
            [("aws_s3_bucket_policy.site", TEMPLATED)],
            "{source}\n{report}"
        );
    }

    // Escaped `$${` and `%%{` are literal text, so the policy is still read.
    let escaped = format!(
        "{},\n  {PUBLIC_PREFIX}",
        with(
            PRIVATE,
            r#"{"Effect""#,
            r#"{"Sid":"pct%%{x}","Condition":{"StringLike":{"s3:prefix":"home/$${aws:username}/*"}},"Effect""#
        )
    );
    for policy in [document(&escaped), quoted(&escaped)] {
        let source = policy_resource(&policy);
        let (code, report) = run(dir.path(), &source);
        assert_eq!(
            (code, rules(&report)),
            (3, vec![POLICY]),
            "{source}\n{report}"
        );
        assert_eq!(
            report["unchecked"],
            serde_json::json!([]),
            "{source}\n{report}"
        );
    }
}
