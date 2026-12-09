use super::{scan, write};
use serde_json::Value;
use std::path::Path;

const ACL: &str = "tf-aws-s3-public-acl";
const POLICY: &str = "tf-aws-s3-policy-public";
const PAB: &str = "tf-aws-s3-public-access-block-disabled";
const BUCKET: &str = r#"resource "aws_s3_bucket" "site" { bucket = "example-site" }"#;
const FLAGS: &str = "
  block_public_acls = true
  ignore_public_acls = true
  block_public_policy = true
  restrict_public_buckets = true";
const PUBLIC_POLICY: &str = r#"jsonencode({
    Statement = [{
      Effect = "Allow"
      Principal = { AWS = "*" }
      Action = "s3:GetObject"
      Resource = "arn:aws:s3:::example-site/*"
    }]
  })"#;

fn exposure(target: &str, provider: &str) -> String {
    format!(
        r#"
resource "aws_s3_bucket_acl" "site" {{
  bucket = {target}
  {provider}
  acl = "public-read"
}}
resource "aws_s3_bucket_policy" "site" {{
  bucket = {target}
  {provider}
  policy = {PUBLIC_POLICY}
}}
"#
    )
}

fn blocker(target: &str, settings: &str, flags: &str) -> String {
    format!(
        r#"
resource "aws_s3_bucket_public_access_block" "site" {{
  bucket = {target}
  {settings}
  {flags}
}}
"#
    )
}

fn rules(report: &Value) -> Vec<&str> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["rule"].as_str().unwrap())
        .collect()
}

fn run(dir: &Path, source: &str) -> (i32, Value) {
    write(dir, "main.tf", source);
    let (code, report) = scan(dir, &["main.tf"], "--json");
    assert_eq!(report["errors"], serde_json::json!([]), "{report}");
    (code, report)
}

#[test]
fn literal_acl_policy_and_block_flags() {
    let dir = tempfile::tempdir().unwrap();
    let exposure = exposure("aws_s3_bucket.site.id", "");
    let (code, report) = run(dir.path(), &format!("{BUCKET}{exposure}"));
    assert_eq!(code, 3, "{report}");
    assert_eq!(rules(&report), [ACL, POLICY]);
    assert_eq!(report["unchecked"], serde_json::json!([]));

    let block = blocker("aws_s3_bucket.site.bucket", "", FLAGS);
    let (code, report) = run(dir.path(), &format!("{BUCKET}{exposure}{block}"));
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["status"], "no-issues-found");
    assert!(rules(&report).is_empty());

    let block = block.replace(" = true", " = false");
    let (code, report) = run(dir.path(), &format!("{BUCKET}{exposure}{block}"));
    assert_eq!(code, 3, "{report}");
    assert_eq!(rules(&report), [ACL, POLICY, PAB, PAB, PAB, PAB]);
}

fn has_unchecked(report: &Value, object: &str, value: &str) -> bool {
    report["unchecked"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["format"] == "terraform" && row["object"] == object && row["value"] == value)
}

#[test]
fn blockers_require_proven_instances() {
    let dir = tempfile::tempdir().unwrap();
    let target = "aws_s3_bucket.site.id";
    let exposure = exposure(target, "");
    for (meta, expected) in [
        ("count = 0", "open"),
        ("count = 1", "closed"),
        ("count = 2", "closed"),
        ("count = var.enabled ? 1 : 0", "count"),
        ("count = null", "count"),
        ("count = 33", "count"),
        ("for_each = {}", "open"),
        ("for_each = toset([])", "open"),
        ("for_each = { deployed = true }", "closed"),
        (r#"for_each = toset(["one", "one"])"#, "closed"),
        ("for_each = var.optional", "for_each"),
        (
            r#"for_each = toset(var.enabled ? ["one"] : [])"#,
            "for_each",
        ),
        ("for_each = toset([var.optional])", "for_each"),
    ] {
        let block = blocker(target, meta, FLAGS);
        let (code, report) = run(dir.path(), &format!("{BUCKET}{exposure}{block}"));
        match expected {
            "open" => {
                assert_eq!(
                    (code, rules(&report)),
                    (3, vec![ACL, POLICY]),
                    "{meta} {report}"
                );
                assert_eq!(report["unchecked"], serde_json::json!([]), "{meta}");
            }
            "closed" => {
                assert_eq!((code, rules(&report)), (0, vec![]), "{meta} {report}");
                assert_eq!(report["status"], "no-issues-found", "{meta}");
            }
            // A block that may not exist counts as absent.
            key => {
                assert_eq!(
                    (code, rules(&report)),
                    (3, vec![ACL, POLICY]),
                    "{meta} {report}"
                );
                assert!(
                    has_unchecked(&report, "aws_s3_bucket_policy.site", "bucket"),
                    "{meta} {report}"
                );
                assert!(
                    has_unchecked(&report, "aws_s3_bucket_public_access_block.site", key),
                    "{meta} {report}"
                );
            }
        }
    }
}

#[test]
fn bucket_joins_require_a_valid_selector_and_bucket_attribute() {
    let dir = tempfile::tempdir().unwrap();
    let counted = r#"resource "aws_s3_bucket" "site" {
  count = 1
  bucket = "example-site"
}"#;
    let keyed = r#"resource "aws_s3_bucket" "site" {
  for_each = toset(["blue"])
  bucket = "example-site"
}"#;
    let exposure = exposure(r#""example-site""#, "");
    for (bucket, meta, target, valid) in [
        (counted, "", "aws_s3_bucket.site[0].id", true),
        (counted, "", "aws_s3_bucket.site.0.bucket", true),
        (
            counted,
            "count = 1",
            "aws_s3_bucket.site[count.index].id",
            true,
        ),
        (keyed, "", r#"aws_s3_bucket.site["blue"].bucket"#, true),
        (
            keyed,
            "for_each = {blue = true}",
            "aws_s3_bucket.site[each.key].id",
            true,
        ),
        (counted, "", "aws_s3_bucket.site.id", false),
        (counted, "", "aws_s3_bucket.site[1].id", false),
        (counted, "", "aws_s3_bucket.site[-1].id", false),
        (counted, "", "aws_s3_bucket.site[0.5].id", false),
        (counted, "", "aws_s3_bucket.site[var.pick].id", false),
        (counted, "", "aws_s3_bucket.site[*].id", false),
        (counted, "", "aws_s3_bucket.site.*.id", false),
        (counted, "", "aws_s3_bucket.site[0].arn", false),
        (
            counted,
            "",
            "aws_s3_bucket.site[0].bucket_domain_name",
            false,
        ),
        (keyed, "", r#"aws_s3_bucket.site["red"].id"#, false),
        (keyed, "", r#"aws_s3_bucket.site["${var.name}"].id"#, false),
        (keyed, "", "module.storage.bucket_id", false),
        (keyed, "", "data.aws_s3_bucket.site.id", false),
        (keyed, "", "var.bucket", false),
    ] {
        let block = blocker(target, meta, FLAGS);
        let (code, report) = run(dir.path(), &format!("{bucket}{exposure}{block}"));
        // A block on an unresolved bucket counts as absent.
        assert_eq!(
            (code, rules(&report)),
            if valid {
                (0, vec![])
            } else {
                (3, vec![ACL, POLICY])
            },
            "{target} {report}"
        );
        assert_eq!(
            report["status"],
            if valid {
                "no-issues-found"
            } else {
                "issues-found"
            },
            "{target} {report}"
        );
        if !valid {
            assert!(
                has_unchecked(&report, "aws_s3_bucket_public_access_block.site", "bucket"),
                "{target} {report}"
            );
            assert!(
                has_unchecked(&report, "aws_s3_bucket_policy.site", "bucket"),
                "{target} {report}"
            );
        }
    }
}

#[test]
fn access_controls_are_scoped_to_the_provider_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let aliases = r#"
provider "aws" { alias = "east" }
provider "aws" { alias = "west" }
"#;
    let target = "aws_s3_bucket.site.id";
    for (grant, guard, expected) in [
        ("", "", "closed"),
        ("provider = aws", "", "closed"),
        ("", "provider = aws", "closed"),
        ("provider = aws", "provider = aws", "closed"),
        ("provider = aws.east", "provider = aws.east", "closed"),
        ("provider = aws.west", "provider = aws.west", "closed"),
        ("provider = aws.east", "provider = aws.west", "unknown"),
        ("provider = aws.west", "provider = aws.east", "unknown"),
        ("provider = aws.east", "", "unknown"),
        ("", "provider = aws.west", "unknown"),
        ("", "provider = aws.missing", "unknown"),
        ("provider = aws.missing", "", "unknown"),
        ("", "provider = other", "unknown"),
    ] {
        let exposure = exposure(target, grant);
        let block = blocker(target, guard, FLAGS);
        let (code, report) = run(dir.path(), &format!("{aliases}{BUCKET}{exposure}{block}"));
        match expected {
            "closed" => {
                assert_eq!(
                    (code, rules(&report)),
                    (0, vec![]),
                    "{grant} {guard} {report}"
                );
                assert!(
                    report["unchecked"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .all(|row| { !row["object"].as_str().unwrap().starts_with("aws_s3_") }),
                    "{grant} {guard} {report}"
                );
            }
            _ => {
                assert_eq!(
                    (code, rules(&report)),
                    (3, vec![ACL, POLICY]),
                    "{grant} {guard} {report}"
                );
                let field = if matches!(grant, "provider = aws.missing" | "provider = other") {
                    "provider"
                } else {
                    "bucket"
                };
                assert!(has_unchecked(&report, "aws_s3_bucket_policy.site", field));
            }
        }
    }
}

#[test]
fn bucket_scoped_controls_across_aliases_need_proven_identity() {
    let dir = tempfile::tempdir().unwrap();
    let same = r#"allowed_account_ids = ["111122223333"]"#;
    let different = r#"allowed_account_ids = ["444455556666"]"#;
    let overlap = r#"allowed_account_ids = ["111122223333", "444455556666"]"#;
    let target = "aws_s3_bucket.site.id";
    for (default, alias, via_alias, ownership, matched, reason) in [
        ("", "", false, false, true, "unknown"),
        ("", "", true, false, true, "unknown"),
        ("", "", false, true, true, "unknown"),
        ("", "", true, true, true, "unknown"),
        // The same account through another alias is not the same configuration.
        (same, same, false, false, true, "unknown"),
        (same, same, true, true, true, "unknown"),
        (same, different, false, false, true, "unknown"),
        (same, overlap, false, true, true, "unknown"),
        (same, "", false, true, true, "unknown"),
        ("", same, true, false, true, "unknown"),
        (same, same, false, true, false, "open"),
        ("", "", true, false, false, "open"),
    ] {
        let providers = format!(
            r#"
provider "aws" {{
  region = "us-east-1"
  {default}
}}
provider "aws" {{
  alias = "security"
  region = "us-east-1"
  {alias}
}}
"#
        );
        let alias = "provider = aws.security";
        let (grant_provider, guard_provider) = if via_alias { (alias, "") } else { ("", alias) };
        let guard_target = if matched { target } else { r#""other-site""# };
        let grant = exposure(target, grant_provider);
        let guard = if ownership {
            format!(
                r#"
resource "aws_s3_bucket_ownership_controls" "site" {{
  bucket = {guard_target}
  {guard_provider}
  rule {{ object_ownership = "BucketOwnerEnforced" }}
}}
"#
            )
        } else {
            blocker(guard_target, guard_provider, FLAGS)
        };
        let (code, report) = run(dir.path(), &format!("{providers}{BUCKET}{grant}{guard}"));
        // A control that cannot be proved counts as absent.
        let expected = vec![ACL, POLICY];
        assert_eq!(code, 3, "{report}");
        assert_eq!(rules(&report), expected, "{reason} {report}");
        assert_eq!(
            has_unchecked(&report, "aws_s3_bucket_acl.site", "bucket"),
            reason == "unknown",
            "{reason} {report}"
        );
        assert_eq!(
            has_unchecked(&report, "aws_s3_bucket_policy.site", "bucket"),
            reason == "unknown" && !ownership,
            "{reason} {report}"
        );
    }
}

#[test]
fn resource_addresses_are_local_to_the_module_definition() {
    let dir = tempfile::tempdir().unwrap();
    let target = "aws_s3_bucket.site.id";
    let child_dir = dir.path().join("child");
    std::fs::create_dir(&child_dir).unwrap();
    let child_bucket = BUCKET.replace("example-site", "child-site");
    let call = r#"
module "nested" {
  source = "./child"
  inherited_bucket = aws_s3_bucket.site.id
}
"#;
    let parent_exposure = exposure(target, "");
    for (guard, child, parent_findings, child_findings) in [
        (false, "local", 2, 0),
        (false, "inherited", 2, 0),
        (false, "module_output", 2, 0),
        (false, "data_source", 2, 0),
        (false, "local_alias", 2, 0),
        (false, "indexed_input", 2, 0),
        (true, "local", 0, 0),
        (true, "inherited", 0, 0),
        (true, "without_block", 0, 2),
        (false, "without_block", 2, 2),
    ] {
        let parent_block = if guard {
            blocker(target, "", FLAGS)
        } else {
            String::new()
        };
        write(
            dir.path(),
            "main.tf",
            format!("{BUCKET}{call}{parent_exposure}{parent_block}"),
        );
        let child_target = match child {
            "inherited" => "var.inherited_bucket",
            "module_output" => "module.storage.bucket",
            "data_source" => "data.aws_s3_bucket.site.id",
            "local_alias" => "local.inherited_bucket",
            "indexed_input" => "var.inherited_bucket[0]",
            _ => target,
        };
        let child_block = if child == "without_block" {
            String::new()
        } else {
            blocker(target, "", FLAGS)
        };
        let child_exposure = exposure(child_target, "").replace("example-site", "child-site");
        write(
            &child_dir,
            "main.tf",
            format!("{child_bucket}{child_exposure}{child_block}"),
        );
        let (code, report) = scan(dir.path(), &["."], "--json");
        assert_eq!(report["errors"], serde_json::json!([]), "{child} {report}");
        let findings = report["findings"].as_array().unwrap();
        assert_eq!(
            findings.len(),
            parent_findings + child_findings,
            "{child} {report}"
        );
        assert_eq!(
            findings
                .iter()
                .filter(|row| row["path"].as_str().unwrap().ends_with("child/main.tf"))
                .count(),
            child_findings,
            "{child} {report}"
        );
        assert_eq!(
            code,
            if findings.is_empty() { 0 } else { 3 },
            "{child} {report}"
        );
        assert!(
            has_unchecked(&report, "module.nested", "module"),
            "{child} {report}"
        );
        assert_eq!(
            has_unchecked(&report, "aws_s3_bucket_policy.site", "bucket"),
            child_target != target,
            "{child} {report}"
        );
    }
}

#[test]
fn public_grants_are_reported_only_for_understood_s3_policy_shapes() {
    let dir = tempfile::tempdir().unwrap();
    let json = r#"{ "Statement": { "Effect": "Allow", "Principal": "*",
            "Action": "s3:GetObject", "Resource": "arn:aws:s3:::example-site/*" } }"#;
    for (policy, expected) in [
        (PUBLIC_POLICY.to_owned(), "open"),
        (format!("<<-POLICY\n  {json}\n  POLICY"), "open"),
        (serde_json::to_string(json).unwrap(), "open"),
        (
            PUBLIC_POLICY.replace(r#"AWS = "*""#, r#"AWS = ["111122223333", "*"]"#),
            "open",
        ),
        (
            PUBLIC_POLICY.replace("arn:aws:s3:::example-site", "${aws_s3_bucket.site.arn}"),
            "open",
        ),
        (
            PUBLIC_POLICY.replace(r#"AWS = "*""#, r#"AWS = "111122223333""#),
            "closed",
        ),
        (PUBLIC_POLICY.replace(r#""Allow""#, r#""Deny""#), "closed"),
        (
            PUBLIC_POLICY.replace(r#"AWS = "*""#, r#"Unknown = "*""#),
            "unknown",
        ),
        (
            PUBLIC_POLICY.replace(r#"AWS = "*""#, r#"AWS = null"#),
            "unknown",
        ),
        (
            PUBLIC_POLICY.replace("Effect =", "Condition = null\n      Effect ="),
            "unknown",
        ),
        (
            PUBLIC_POLICY.replace(
                "Effect =",
                r#"Condition = { StringEquals = { "aws:PrincipalOrgID" = "o-1234567890" } }
      Effect ="#,
            ),
            "unknown",
        ),
        (PUBLIC_POLICY.replace("Action =", "NotAction ="), "unknown"),
        (
            PUBLIC_POLICY.replace(
                "Action =",
                r#""Action" = "s3:ListBucket"
      Action ="#,
            ),
            "unknown",
        ),
        (
            PUBLIC_POLICY.replace("s3:GetObject", "s3:NotAnAction"),
            "unknown",
        ),
        (
            PUBLIC_POLICY.replace("example-site/*", "unrelated-site/*"),
            "unknown",
        ),
        (
            PUBLIC_POLICY.replace("example-site/*", "example-site"),
            "unknown",
        ),
        (
            PUBLIC_POLICY.replace("s3:GetObject", "s3:ListBucket"),
            "unknown",
        ),
        (
            "data.aws_iam_policy_document.site.json".to_owned(),
            "unknown",
        ),
    ] {
        let source = format!("{BUCKET}\nresource \"aws_s3_bucket_policy\" \"site\" {{\n bucket = aws_s3_bucket.site.id\n policy = {policy}\n}}\n");
        let (code, report) = run(dir.path(), &source);
        match expected {
            "open" => assert_eq!(
                (code, rules(&report)),
                (3, vec![POLICY]),
                "{policy} {report}"
            ),
            "closed" => {
                assert_eq!((code, rules(&report)), (0, vec![]), "{policy} {report}");
                assert_eq!(report["status"], "no-issues-found");
            }
            _ => {
                assert_eq!((code, rules(&report)), (0, vec![]), "{policy} {report}");
                assert_eq!(report["status"], "incomplete");
                assert!(has_unchecked(
                    &report,
                    "aws_s3_bucket_policy.site",
                    "policy"
                ));
            }
        }
    }
}

#[test]
fn controls_only_suppress_the_access_they_restrict() {
    let dir = tempfile::tempdir().unwrap();
    let target = "aws_s3_bucket.site.id";
    let exposure = exposure(target, "");
    let ownership = r#"
resource "aws_s3_bucket_ownership_controls" "site" {
  bucket = aws_s3_bucket.site.id
  rule { object_ownership = "BucketOwnerEnforced" }
}"#;
    let flags = blocker(target, "", FLAGS);
    let account = flags
        .replace(
            "aws_s3_bucket_public_access_block",
            "aws_s3_account_public_access_block",
        )
        .replace("bucket = aws_s3_bucket.site.id", "");
    let unknown_account = account.replace(
        "block_public_acls",
        "account_id = var.account\n  block_public_acls",
    );
    let external = exposure.replace("aws_s3_bucket.site.id", r#""example-site""#);
    for (source, expected, status) in [
        (
            format!("{BUCKET}{exposure}{ownership}"),
            vec![POLICY],
            "issues-found",
        ),
        (
            format!("{BUCKET}{exposure}{account}"),
            vec![],
            "no-issues-found",
        ),
        // An account block that may target another account, or that cannot be matched to
        // an undeclared bucket, counts as absent.
        (
            format!("{BUCKET}{exposure}{unknown_account}"),
            vec![ACL, POLICY],
            "issues-found",
        ),
        (
            format!("{external}{account}"),
            vec![ACL, POLICY],
            "issues-found",
        ),
        (
            format!(
                "{BUCKET}{exposure}{}",
                flags.replace("ignore_public_acls = true", "ignore_public_acls = false")
            ),
            vec![ACL, PAB],
            "issues-found",
        ),
        (
            format!(
                "{BUCKET}{exposure}{}",
                flags.replace(
                    "restrict_public_buckets = true",
                    "restrict_public_buckets = false"
                )
            ),
            vec![POLICY, PAB],
            "issues-found",
        ),
        (
            format!(
                "{BUCKET}{exposure}{}",
                flags.replace("restrict_public_buckets = true", "")
            ),
            vec![POLICY, PAB],
            "issues-found",
        ),
        (
            format!(
                "{BUCKET}{exposure}{}",
                flags.replace("block_public_policy = true", "block_public_policy = false")
            ),
            vec![PAB],
            "issues-found",
        ),
        (
            format!(
                "{BUCKET}{exposure}{}",
                flags.replace("block_public_acls = true", "block_public_acls = false")
            ),
            vec![PAB],
            "issues-found",
        ),
        (
            format!(
                "{BUCKET}{exposure}{}",
                flags.replace(
                    "ignore_public_acls = true",
                    "ignore_public_acls = var.ignore"
                )
            ),
            vec![ACL],
            "issues-found",
        ),
    ] {
        let (code, report) = run(dir.path(), &source);
        assert_eq!(
            code,
            if expected.is_empty() { 0 } else { 3 },
            "{source} {report}"
        );
        assert_eq!(rules(&report), expected, "{source} {report}");
        assert_eq!(report["status"], status, "{source} {report}");
    }
}

#[test]
fn canned_and_explicit_group_grants_read_the_aws_acl_model() {
    let dir = tempfile::tempdir().unwrap();
    let grant = r#"
resource "aws_s3_bucket_acl" "site" {
  bucket = aws_s3_bucket.site.id
  access_control_policy {
    owner { id = data.aws_canonical_user_id.owner.id }
    grant {
      permission = "READ"
      grantee {
        type = "Group"
        uri = "http://acs.amazonaws.com/groups/global/AllUsers"
      }
    }
  }
}"#;
    for (config, rule, status) in [
        (grant.to_owned(), true, "issues-found"),
        (
            grant.replace("AllUsers", "AuthenticatedUsers"),
            true,
            "issues-found",
        ),
        (
            grant.replace("/global/AllUsers", "/s3/LogDelivery"),
            false,
            "no-issues-found",
        ),
        (
            grant.replace("acs.amazonaws.com", "example.invalid"),
            false,
            "incomplete",
        ),
        (
            grant.replace(r#""READ""#, "var.permission"),
            false,
            "incomplete",
        ),
        (
            grant.replace("grant {", "dynamic \"grant\" {"),
            false,
            "incomplete",
        ),
        (
            grant.replace(r#"type = "Group""#, "type = var.grantee"),
            false,
            "incomplete",
        ),
        (
            BUCKET.replace("bucket = \"example-site\"", "acl = \"authenticated-read\""),
            true,
            "issues-found",
        ),
    ] {
        let source = if config.contains("aws_s3_bucket_acl") {
            format!("{BUCKET}{config}")
        } else {
            config
        };
        let (code, report) = run(dir.path(), &source);
        assert_eq!(
            (code, rules(&report)),
            if rule { (3, vec![ACL]) } else { (0, vec![]) },
            "{source} {report}"
        );
        assert_eq!(report["status"], status, "{source} {report}");
    }
}

#[test]
fn baseline_approval_tracks_s3_access_changes() {
    for (before, equivalent, changed, rule) in [
        (
            BUCKET.replace("bucket = \"example-site\"", "acl = \"public-read\""),
            "\nresource \"aws_s3_bucket\" \"site\" { acl = \"public-read\" }\n".to_string(),
            "resource \"aws_s3_bucket\" \"site\" { acl = \"public-read-write\" }".to_string(),
            ACL,
        ),
        (
            format!("{BUCKET}\nresource \"aws_s3_bucket_policy\" \"site\" {{\n bucket = aws_s3_bucket.site.id\n policy = {PUBLIC_POLICY}\n}}\n"),
            format!("\n{BUCKET}\nresource \"aws_s3_bucket_policy\" \"site\" {{\n bucket = \"example-site\"\n policy = {PUBLIC_POLICY}\n}}\n"),
            format!("{BUCKET}\nresource \"aws_s3_bucket_policy\" \"site\" {{\n bucket = aws_s3_bucket.site.id\n policy = {}\n}}\n", PUBLIC_POLICY.replace("s3:GetObject", "s3:PutObject")),
            POLICY,
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "main.tf", &before);
        let (code, report) = scan(dir.path(), &["main.tf", "--write-baseline", "baseline.json"], "--json");
        assert_eq!((code, rules(&report)), (3, vec![rule]), "{report}");
        let mut baseline: Value = serde_json::from_slice(&std::fs::read(dir.path().join("baseline.json")).unwrap()).unwrap();
        baseline["accepted"][0]["reason"] = "Reviewed S3 access".into();
        write(dir.path(), "baseline.json", baseline.to_string());

        for (source, accepted) in [(equivalent, true), (changed, false)] {
            write(dir.path(), "main.tf", source);
            let (code, report) = scan(dir.path(), &["main.tf", "--baseline", "baseline.json"], "--json");
            assert_eq!((code, rules(&report)), (if accepted { 0 } else { 3 }, vec![rule]), "{report}");
            assert_eq!(report["findings"][0]["accepted"], accepted, "{report}");
            assert_eq!(report["baseline"]["stale"].as_array().unwrap().len(), usize::from(!accepted), "{report}");
        }
    }
}

#[test]
fn unknown_s3_settings_preserve_independent_findings() {
    let dir = tempfile::tempdir().unwrap();
    let target = "aws_s3_bucket.site.id";
    let keys = [
        "block_public_acls",
        "ignore_public_acls",
        "block_public_policy",
        "restrict_public_buckets",
    ];
    for (kind, disabled) in [
        ("aws_s3_bucket_public_access_block", " = false"),
        ("aws_s3_account_public_access_block", " = false"),
        ("aws_s3_bucket_public_access_block", ""),
        ("aws_s3_account_public_access_block", ""),
    ] {
        for unknown in keys {
            let false_key = keys.into_iter().find(|key| *key != unknown).unwrap();
            let flags = keys
                .map(|key| {
                    if key == unknown {
                        format!("{key} = var.unknown")
                    } else if key == false_key {
                        if disabled.is_empty() {
                            String::new()
                        } else {
                            format!("{key}{disabled}")
                        }
                    } else {
                        format!("{key} = true")
                    }
                })
                .join("\n");
            let mut guard =
                blocker(target, "", &flags).replace("aws_s3_bucket_public_access_block", kind);
            if kind.contains("account") {
                guard = guard.replace(&format!("bucket = {target}"), "");
            }
            let (code, report) = run(dir.path(), &format!("{BUCKET}{guard}"));
            assert_eq!((code, rules(&report)), (3, vec![PAB]), "{guard} {report}");
            assert_eq!(report["findings"][0]["attribute"], false_key, "{report}");
            assert!(
                has_unchecked(&report, &format!("{kind}.site"), unknown),
                "{report}"
            );
        }
    }
    for (acl, policy, finding, unchecked) in [
        (r#""public-read""#, "var.policy", ACL, "policy"),
        (
            r#""public-read-write""#,
            "data.aws_iam_policy_document.site.json",
            ACL,
            "policy",
        ),
        (r#""authenticated-read""#, "local.policy", ACL, "policy"),
        ("var.acl", PUBLIC_POLICY, POLICY, "acl"),
        ("local.acl", PUBLIC_POLICY, POLICY, "acl"),
        ("try(var.acl, null)", PUBLIC_POLICY, POLICY, "acl"),
    ] {
        let source = format!(
            r#"
resource "aws_s3_bucket" "site" {{
  acl = {acl}
  bucket = "example-site"
  policy = {policy}
}}"#
        );
        let (code, report) = run(dir.path(), &source);
        assert_eq!(
            (code, rules(&report)),
            (3, vec![finding]),
            "{source} {report}"
        );
        assert!(
            has_unchecked(&report, "aws_s3_bucket.site", unchecked),
            "{report}"
        );
    }
    for (meta, index, guarded) in [
        ("count = 2", "count.index", "0"),
        ("count = 2", "count.index", "1"),
        ("count = 2", "count.index", "2"),
        ("count = 3", "count.index", "2"),
        (r#"for_each = { a = true, b = true }"#, "each.key", r#""a""#),
        (r#"for_each = { b = true, a = true }"#, "each.key", r#""b""#),
        (
            r#"for_each = { a = true, b = true }"#,
            "each.key",
            r#""missing""#,
        ),
        (r#"for_each = toset(["a", "b"])"#, "each.key", r#""a""#),
        (r#"for_each = toset(["b", "a"])"#, "each.key", r#""b""#),
        (r#"for_each = toset(["a", "a", "b"])"#, "each.key", r#""a""#),
    ] {
        let source = format!(
            r#"
resource "aws_s3_bucket" "sites" {{
  {meta}
  bucket_prefix = "vorda-test-"
}}
resource "aws_s3_bucket_acl" "sites" {{
  {meta}
  bucket = aws_s3_bucket.sites[{index}].id
  acl = "public-read"
}}
"#
        );
        if guarded == "2" && meta == "count = 2" || guarded == r#""missing""# {
            let (code, report) = run(dir.path(), &source);
            assert_eq!((code, rules(&report)), (3, vec![ACL, ACL]), "{report}");
            continue;
        }
        let uncertain = FLAGS.replace(
            "ignore_public_acls = true",
            "ignore_public_acls = var.ignore",
        );
        let source = format!(
            "{source}{}",
            blocker(
                &format!("aws_s3_bucket.sites[{guarded}].id"),
                "",
                &uncertain
            )
        );
        let (code, report) = run(dir.path(), &source);
        // A block with a variable flag counts as absent, so every instance is reported.
        let expected = if meta == "count = 3" {
            vec![ACL, ACL, ACL]
        } else {
            vec![ACL, ACL]
        };
        assert_eq!((code, rules(&report)), (3, expected), "{source} {report}");
        assert!(
            has_unchecked(&report, "aws_s3_bucket_acl.sites", "bucket"),
            "{report}"
        );
    }
}

fn check_disabled_flags(targets: &[&str], metadata_options: &[&str]) {
    let dir = tempfile::tempdir().unwrap();
    for &target in targets {
        for flag in [
            "block_public_acls",
            "ignore_public_acls",
            "block_public_policy",
            "restrict_public_buckets",
        ] {
            for &metadata in metadata_options {
                let flags = FLAGS.replace(&format!("{flag} = true"), &format!("{flag} = false"));
                let control = blocker(target, metadata, &flags);
                let (code, report) = run(dir.path(), &format!("{BUCKET}{control}"));
                assert_eq!((code, rules(&report)), (3, vec![PAB]), "{control} {report}");
                assert_eq!(
                    report["findings"][0]["attribute"], flag,
                    "{control} {report}"
                );
                assert_eq!(
                    has_unchecked(&report, "aws_s3_bucket_public_access_block.site", "bucket"),
                    target.starts_with("var."),
                    "{control} {report}"
                );
                if metadata.starts_with("lifecycle") {
                    assert!(
                        has_unchecked(
                            &report,
                            "aws_s3_bucket_public_access_block.site.lifecycle",
                            "lifecycle"
                        ),
                        "{report}"
                    );
                }
            }
        }
    }
}

#[test]
fn explicit_disabled_flags_survive_unknown_targets() {
    check_disabled_flags(
        &["var.name", "var.names[0]"],
        &["", "count = 1", r#"for_each = toset(["one"])"#],
    );
}

const FLAG_KEYS: [&str; 4] = [
    "block_public_acls",
    "ignore_public_acls",
    "block_public_policy",
    "restrict_public_buckets",
];

fn without_flag(flag: &str) -> String {
    FLAG_KEYS
        .iter()
        .filter(|key| **key != flag)
        .map(|key| format!("  {key} = true\n"))
        .collect()
}

fn account_block(settings: &str, flags: &str) -> String {
    format!(
        "\nresource \"aws_s3_account_public_access_block\" \"site\" {{\n  {settings}\n{flags}}}\n"
    )
}

#[test]
fn omitted_flags_default_to_false_for_unresolved_targets() {
    let dir = tempfile::tempdir().unwrap();
    let bucket_targets = [
        ("var.bucket", true),
        ("var.buckets[0]", true),
        ("var.buckets[each.key]", true),
        ("(var.bucket)", true),
        ("module.bucket.id", true),
        ("local.bucket", true),
        ("data.aws_s3_bucket.shared.id", true),
        (r#""${var.prefix}-site""#, true),
        ("aws_s3_bucket.site.id", false),
        (r#""example-site""#, false),
    ];
    let metadata_options = [
        "",
        "count = 1",
        r#"for_each = toset(["one"])"#,
        "lifecycle { prevent_destroy = true }",
        "lifecycle { create_before_destroy = true }",
    ];
    for (target, unresolved) in bucket_targets {
        for flag in FLAG_KEYS {
            for metadata in metadata_options {
                let control = blocker(target, metadata, &without_flag(flag));
                let (code, report) = run(dir.path(), &format!("{BUCKET}{control}"));
                assert_eq!((code, rules(&report)), (3, vec![PAB]), "{control} {report}");
                assert_eq!(
                    report["findings"][0]["attribute"], flag,
                    "{control} {report}"
                );
                assert_eq!(
                    has_unchecked(&report, "aws_s3_bucket_public_access_block.site", "bucket"),
                    unresolved,
                    "{control} {report}"
                );
            }
        }
        let control = blocker(target, "", "");
        let (code, report) = run(dir.path(), &format!("{BUCKET}{control}"));
        assert_eq!(
            (code, rules(&report)),
            (3, vec![PAB; 4]),
            "{control} {report}"
        );
    }
    for account in [
        "",
        r#"account_id = "123456789012""#,
        "account_id = var.account_id",
    ] {
        for flag in FLAG_KEYS {
            let control = account_block(account, &without_flag(flag));
            let (code, report) = run(dir.path(), &format!("{BUCKET}{control}"));
            assert_eq!((code, rules(&report)), (3, vec![PAB]), "{control} {report}");
            assert_eq!(
                report["findings"][0]["attribute"], flag,
                "{control} {report}"
            );
            assert_eq!(
                has_unchecked(
                    &report,
                    "aws_s3_account_public_access_block.site",
                    "account_id"
                ),
                !account.is_empty(),
                "{control} {report}"
            );
        }
    }
    let pair = r#"for_each = toset(["one", "two"])"#;
    let control = blocker("var.buckets[each.key]", pair, &without_flag(FLAG_KEYS[3]));
    let (code, report) = run(dir.path(), &format!("{BUCKET}{control}"));
    assert_eq!(
        (code, rules(&report)),
        (3, vec![PAB, PAB]),
        "{control} {report}"
    );
}

#[test]
fn omitted_flags_stay_silent_when_a_live_value_or_target_is_unknowable() {
    let dir = tempfile::tempdir().unwrap();
    let omitted = without_flag("restrict_public_buckets");
    for (target, metadata) in [
        (
            "var.bucket",
            "lifecycle { ignore_changes = [restrict_public_buckets] }",
        ),
        ("var.bucket", "lifecycle { ignore_changes = all }"),
        (
            "aws_s3_bucket.site.id",
            "lifecycle { ignore_changes = all }",
        ),
        ("var.bucket", "count = 0"),
        ("var.bucket", "for_each = {}"),
        ("null", ""),
    ] {
        let control = blocker(target, metadata, &omitted);
        let (code, report) = run(dir.path(), &format!("{BUCKET}{control}"));
        assert_eq!((code, rules(&report)), (0, vec![]), "{control} {report}");
    }
    let stub =
        format!("\nresource \"aws_s3_bucket_public_access_block\" \"site\" {{\n{omitted}}}\n");
    let (code, report) = run(dir.path(), &format!("{BUCKET}{stub}"));
    assert_eq!((code, rules(&report)), (0, vec![]), "{stub} {report}");
    assert!(
        has_unchecked(&report, "aws_s3_bucket_public_access_block.site", "bucket"),
        "{report}"
    );
    for settings in ["lifecycle { ignore_changes = all }", "count = 0"] {
        let control = account_block(settings, &without_flag("ignore_public_acls"));
        let (code, report) = run(dir.path(), &format!("{BUCKET}{control}"));
        assert_eq!((code, rules(&report)), (0, vec![]), "{control} {report}");
    }
}

#[test]
fn lifecycle_metadata_preserves_disabled_flag_findings() {
    let target = "aws_s3_bucket.site.id";
    check_disabled_flags(
        &[target, "var.name", "var.names[0]"],
        &[
            "lifecycle { prevent_destroy = true }",
            "lifecycle { create_before_destroy = true }",
            "lifecycle { ignore_changes = all }",
        ],
    );
    let dir = tempfile::tempdir().unwrap();
    let grant = exposure(target, "");
    for (metadata, flags, expected, unchecked) in [
        (
            "lifecycle { prevent_destroy = true }",
            FLAGS.to_owned(),
            vec![],
            false,
        ),
        // A block whose live values may differ counts as absent.
        (
            "lifecycle { ignore_changes = [ignore_public_acls] }",
            FLAGS.to_owned(),
            vec![ACL, POLICY],
            true,
        ),
        (
            "lifecycle { ignore_changes = [ignore_public_acls] }",
            FLAGS.replace("ignore_public_acls = true", "ignore_public_acls = false"),
            vec![ACL, POLICY, PAB],
            true,
        ),
    ] {
        let control = blocker(target, metadata, &flags);
        let (code, report) = run(dir.path(), &format!("{BUCKET}{grant}{control}"));
        assert_eq!(
            (code, rules(&report)),
            (if expected.is_empty() { 0 } else { 3 }, expected),
            "{control} {report}"
        );
        assert_eq!(
            has_unchecked(&report, "aws_s3_bucket_acl.site", "bucket"),
            unchecked
        );
        assert!(
            has_unchecked(
                &report,
                "aws_s3_bucket_public_access_block.site.lifecycle",
                "lifecycle"
            ),
            "{report}"
        );
    }
}

#[test]
fn local_module_calls_gate_s3_and_make_cross_scope_controls_uncertain() {
    let dir = tempfile::tempdir().unwrap();
    let child = dir.path().join("child");
    let grandchild = child.join("grandchild");
    std::fs::create_dir_all(&grandchild).unwrap();
    let local_public = BUCKET.replace("bucket = \"example-site\"", "acl = \"public-read\"");
    let child_call = r#"module "nested" { source = "./grandchild" }"#;
    let child_guard = blocker("var.inherited_bucket", "", FLAGS);
    for (meta, expected) in [
        ("", "present"),
        ("count = 0", "absent"),
        ("count = 1", "present"),
        ("count = 2", "present"),
        ("for_each = {}", "absent"),
        ("for_each = toset([])", "absent"),
        ("for_each = { deployed = true }", "present"),
        (r#"for_each = toset(["one", "one"])"#, "present"),
        ("count = var.replicas", "unknown"),
        ("for_each = var.modules", "unknown"),
        ("providers = { aws = aws.security }", "present"),
        ("providers = var.providers", "unknown"),
    ] {
        let call = format!(
            r#"
module "child" {{
  source = "./child"
  {meta}
  inherited_bucket = aws_s3_bucket.site.id
}}"#
        );
        write(dir.path(), "main.tf", call.as_str());
        write(&child, "main.tf", format!("{child_call}\n{local_public}"));
        write(&grandchild, "main.tf", local_public.as_str());
        let (code, report) = scan(dir.path(), &["."], "--json");
        assert_eq!(report["errors"], serde_json::json!([]), "{report}");
        assert_eq!(
            (code, rules(&report)),
            if expected == "present" {
                (3, vec![ACL, ACL])
            } else {
                (0, vec![])
            },
            "{meta} {report}"
        );
        let unknown = report["unchecked"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["object"] == "aws_s3_bucket.site" && row["value"] == "module")
            .count();
        assert_eq!(
            unknown,
            if expected == "unknown" { 2 } else { 0 },
            "{meta} {report}"
        );

        write(dir.path(), "main.tf", format!("{local_public}\n{call}"));
        write(&child, "main.tf", format!("{child_call}\n{child_guard}"));
        write(&grandchild, "main.tf", "# child of child\n");
        let (code, report) = scan(dir.path(), &["."], "--json");
        assert_eq!(report["errors"], serde_json::json!([]), "{report}");
        // A block in another module cannot be proved to apply, so it counts as absent.
        assert_eq!((code, rules(&report)), (3, vec![ACL]), "{meta} {report}");
        assert_eq!(
            has_unchecked(&report, "aws_s3_bucket.site", "bucket"),
            expected != "absent",
            "{meta} {report}"
        );
    }
}

fn check_module_calls(cases: &[(&str, Option<&str>, usize, usize)]) {
    let dir = tempfile::tempdir().unwrap();
    let child = dir.path().join("child");
    let nested = child.join("nested");
    std::fs::create_dir_all(&nested).unwrap();
    let absolute = serde_json::to_string(&child).unwrap();
    let grant = BUCKET.replace("bucket = \"example-site\"", "acl = \"public-read\"");
    write(
        &child,
        "main.tf",
        format!("{grant}\nmodule \"nested\" {{ source = \"./nested\" }}"),
    );
    write(&nested, "main.tf", grant);
    for source in [r#""./child""#, &absolute] {
        for &(first, second, public, unchecked) in cases {
            let call =
                |name, meta| format!("module \"{name}\" {{\n  source = {source}\n  {meta}\n}}\n");
            let mut root = format!(
                "provider \"aws\" {{ alias = \"security\" }}\n{}",
                call("first", first)
            );
            if let Some(meta) = second {
                root.push_str(&call("second", meta));
            }
            write(dir.path(), "main.tf", root.as_str());
            let (code, report) = scan(dir.path(), &["."], "--json");
            assert_eq!(report["errors"], serde_json::json!([]), "{root} {report}");
            assert_eq!(
                (code, rules(&report)),
                (if public == 0 { 0 } else { 3 }, vec![ACL; public]),
                "{root} {report}"
            );
            let module_rows = report["unchecked"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|row| {
                    row["format"] == "terraform"
                        && row["object"] == "aws_s3_bucket.site"
                        && row["value"] == "module"
                })
                .count();
            assert_eq!(module_rows, unchecked, "{root} {report}");
        }
    }
}

#[test]
fn relative_and_absolute_local_sources_gate_child_deployment() {
    check_module_calls(&[
        ("count = 0", None, 0, 0),
        ("for_each = {}", None, 0, 0),
        ("for_each = toset([])", None, 0, 0),
        ("count = 1", None, 2, 0),
        ("for_each = { main = true }", None, 2, 0),
        ("count = var.count", None, 0, 2),
        ("count = 0", Some("count = 1"), 2, 0),
        ("count = 1", Some("count = 0"), 2, 0),
    ]);
}

#[test]
fn known_module_calls_preserve_coverage_for_unresolved_calls() {
    check_module_calls(&[
        (
            "count = 1",
            Some("providers = { aws = aws.security }"),
            2,
            0,
        ),
        ("count = 1", Some("providers = var.providers"), 2, 2),
        ("providers = var.providers", Some("count = 1"), 2, 2),
        ("count = 1", Some("for_each = var.enabled"), 2, 2),
    ]);
}

#[test]
fn account_controls_in_other_modules_can_conflict_with_local_controls() {
    let dir = tempfile::tempdir().unwrap();
    let child = dir.path().join("child");
    std::fs::create_dir_all(&child).unwrap();
    let target = "aws_s3_bucket.site.id";
    let grants = exposure(target, "");
    let account_control = |flags: &str| {
        format!("resource \"aws_s3_account_public_access_block\" \"site\" {{ {flags}\n}}\n")
    };
    let account = |id| format!("provider \"aws\" {{ allowed_account_ids = [\"{id}\"] }}\n");
    let id = "111122223333";
    let other = "444455556666";
    for (parent, child_id, change, meta, acl, policy, disabled) in [
        ("", "", "ignore_public_acls", "", true, false, true),
        ("", "", "restrict_public_buckets", "", false, true, true),
        ("", "", "block_public_acls", "", false, false, true),
        ("", "", "block_public_policy", "", false, false, true),
        (id, id, "ignore_public_acls", "", true, false, true),
        (id, other, "ignore_public_acls", "", false, false, true),
        (other, id, "restrict_public_buckets", "", false, false, true),
        (id, "", "ignore_public_acls", "", true, false, true),
        ("", id, "restrict_public_buckets", "", false, true, true),
        (
            "",
            "",
            "ignore_public_acls",
            "count = 0",
            false,
            false,
            false,
        ),
        (
            "",
            "",
            "ignore_public_acls",
            "for_each = toset([])",
            false,
            false,
            false,
        ),
        (
            "",
            "",
            "ignore_public_acls",
            "count = var.enabled",
            true,
            false,
            false,
        ),
    ] {
        let parent = if parent.is_empty() {
            String::new()
        } else {
            account(parent)
        };
        let child_provider = if child_id.is_empty() {
            String::new()
        } else {
            account(child_id)
        };
        let child_flags = FLAGS.replace(&format!("{change} = true"), &format!("{change} = false"));
        let call = format!("module \"control\" {{\n  source = \"./child\"\n  {meta}\n}}\n");
        write(
            dir.path(),
            "main.tf",
            format!("{parent}{BUCKET}{grants}{}{call}", account_control(FLAGS)),
        );
        write(
            &child,
            "main.tf",
            format!("{child_provider}{}", account_control(&child_flags)),
        );
        let (code, report) = scan(dir.path(), &["."], "--json");
        // A local block that another module's block may override counts as absent: the
        // grant it would restrict is reported beside its row.
        let mut expected: Vec<_> = [(acl, ACL), (policy, POLICY), (disabled, PAB)]
            .into_iter()
            .filter_map(|(found, rule)| found.then_some(rule))
            .collect();
        let mut found = rules(&report);
        expected.sort_unstable();
        found.sort_unstable();
        assert_eq!(
            (code, found),
            (if expected.is_empty() { 0 } else { 3 }, expected),
            "{change} {meta} {report}"
        );
        assert_eq!(report["errors"], serde_json::json!([]), "{report}");
        assert_eq!(
            has_unchecked(&report, "aws_s3_bucket_acl.site", "bucket"),
            acl,
            "{change} {meta} {report}"
        );
        assert_eq!(
            has_unchecked(&report, "aws_s3_bucket_policy.site", "bucket"),
            policy,
            "{change} {meta} {report}"
        );
    }
}

#[test]
fn account_access_blocks_count_only_through_the_same_alias() {
    let dir = tempfile::tempdir().unwrap();
    let target = "aws_s3_bucket.site.id";
    let account = blocker(target, "provider = aws.security", FLAGS)
        .replace(
            "aws_s3_bucket_public_access_block",
            "aws_s3_account_public_access_block",
        )
        .replace("bucket = aws_s3_bucket.site.id", "");
    let default_ids = r#"allowed_account_ids = ["111122223333"]"#;
    let other_ids = r#"allowed_account_ids = ["444455556666"]"#;
    let exposure = exposure(target, "");
    for (default, security, expected) in [
        ("", "", "unknown"),
        (
            "region = \"us-east-1\"",
            "region = \"us-east-1\"",
            "unknown",
        ),
        (
            "region = \"us-east-1\"",
            "region = \"us-west-2\"",
            "unknown",
        ),
        ("profile = \"primary\"", "profile = \"security\"", "unknown"),
        (default_ids, "", "unknown"),
        ("", other_ids, "unknown"),
        (default_ids, other_ids, "open"),
        (other_ids, default_ids, "open"),
        // The same account through another alias is not the same configuration.
        (default_ids, default_ids, "unknown"),
        (default_ids, "allowed_account_ids = var.accounts", "unknown"),
        (
            default_ids,
            r#"allowed_account_ids = ["111122223333", "444455556666"]"#,
            "unknown",
        ),
        (
            default_ids,
            r#"allowed_account_ids = ["444455556666", "444455556667"]"#,
            "open",
        ),
    ] {
        let providers = format!(
            r#"
provider "aws" {{
  {default}
}}
provider "aws" {{
  alias = "security"
  {security}
}}
"#
        );
        let (code, report) = run(
            dir.path(),
            &format!("{providers}{BUCKET}{exposure}{account}"),
        );
        // A block that cannot be proved to apply counts as absent.
        assert_eq!(
            (code, rules(&report)),
            (3, vec![ACL, POLICY]),
            "{providers} {report}"
        );
        assert_eq!(
            has_unchecked(&report, "aws_s3_bucket_acl.site", "bucket"),
            expected == "unknown",
            "{providers} {report}"
        );
        assert_eq!(
            has_unchecked(&report, "aws_s3_bucket_policy.site", "bucket"),
            expected == "unknown",
            "{providers} {report}"
        );
    }
}

#[test]
fn unconsumed_s3_child_blocks_reach_the_terraform_coverage_gate() {
    let dir = tempfile::tempdir().unwrap();
    for (child, object, value) in [
        ("versioning { enabled = true }", "versioning", "versioning"),
        (
            "logging { target_bucket = \"logs-example\" }",
            "logging",
            "logging",
        ),
        (
            "cors_rule { max_age_seconds = 30 }",
            "cors_rule",
            "cors_rule",
        ),
        ("grant { type = \"Group\" }", "grant", "grant"),
        ("dynamic \"cors_rule\" {}", "dynamic.cors_rule", "dynamic"),
        (
            "server_side_encryption_configuration {}",
            "server_side_encryption_configuration",
            "server_side_encryption_configuration",
        ),
        (
            "replication_configuration {}",
            "replication_configuration",
            "replication_configuration",
        ),
        ("lifecycle_rule {}", "lifecycle_rule", "lifecycle_rule"),
        (
            "website { index_document = \"index.html\" }",
            "website",
            "website",
        ),
        (
            "lifecycle { prevent_destroy = true }",
            "lifecycle",
            "lifecycle",
        ),
    ] {
        let source = format!(
            r#"
resource "aws_s3_bucket" "site" {{
  bucket = "example-site"
  {child}
}}"#
        );
        let (code, report) = run(dir.path(), &source);
        assert_eq!((code, rules(&report)), (0, vec![]), "{source} {report}");
        assert_eq!(report["status"], "incomplete", "{source} {report}");
        // Rows under a resource name the resource that holds the block.
        let object = format!("aws_s3_bucket.site.{object}");
        assert!(has_unchecked(&report, &object, value), "{source} {report}");
    }
    let (code, report) = run(dir.path(), BUCKET);
    assert_eq!((code, rules(&report)), (0, vec![]), "{report}");
    assert_eq!(report["unchecked"], serde_json::json!([]), "{report}");
}

#[test]
fn policy_arns_match_the_exact_bucket_instance_even_without_a_literal_name() {
    let dir = tempfile::tempdir().unwrap();
    for (definition, policy_meta, selected, reference, mode, expected) in [
        ("bucket_prefix = \"site-\"", "", "", "", "object", true),
        ("", "", "", "", "bucket", true),
        ("bucket = \"${var.env}-site\"", "", "", "", "object", true),
        (
            "count = 2",
            "count = 2",
            "[count.index]",
            "[count.index]",
            "object",
            true,
        ),
        ("count = 2", "", "[0]", "[0]", "bucket", true),
        ("count = 2", "", "[0]", "[1]", "bucket", false),
        (
            r#"for_each = toset(["a", "b"])"#,
            r#"for_each = toset(["a", "b"])"#,
            "[each.key]",
            "[each.key]",
            "object",
            true,
        ),
        (
            r#"for_each = { a = true, b = true }"#,
            "",
            r#"["a"]"#,
            r#"["a"]"#,
            "bucket",
            true,
        ),
        (
            r#"for_each = { a = true, b = true }"#,
            "",
            r#"["a"]"#,
            r#"["b"]"#,
            "object",
            false,
        ),
        ("count = 2", "", "[0]", "[var.other]", "object", false),
        // An interpolation in policy text is not evaluated.
        ("", "", "", "", "heredoc", false),
        ("", "", "", "", "forged", false),
        ("", "", "", "", "different_bucket", false),
    ] {
        let bucket_address = format!("aws_s3_bucket.site{selected}");
        let referenced = if mode == "different_bucket" {
            "other"
        } else {
            "site"
        };
        let arn = format!("aws_s3_bucket.{referenced}{reference}.arn");
        let (action, resource) = match mode {
            "bucket" => ("s3:ListBucket", arn),
            "forged" => ("s3:GetObject", r#""\u0000/*""#.to_owned()),
            _ => ("s3:GetObject", format!("\"${{{arn}}}/*\"")),
        };
        let policy = if mode == "heredoc" {
            format!("<<POLICY\n{{\"Statement\":{{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"{action}\",\"Resource\":{resource}}}}}\nPOLICY")
        } else {
            PUBLIC_POLICY
                .replace("s3:GetObject", action)
                .replace(r#""arn:aws:s3:::example-site/*""#, &resource)
        };
        let source = format!(
            r#"
resource "aws_s3_bucket" "site" {{
  {definition}
}}
resource "aws_s3_bucket" "other" {{}}
resource "aws_s3_bucket_policy" "site" {{
  {policy_meta}
  bucket = {bucket_address}.id
  policy = {policy}
}}
"#
        );
        let (code, report) = run(dir.path(), &source);
        let count = if policy_meta.is_empty() { 1 } else { 2 };
        assert_eq!(
            (code, rules(&report)),
            if expected {
                (3, vec![POLICY; count])
            } else {
                (0, vec![])
            },
            "{source} {report}"
        );
        assert_eq!(
            has_unchecked(&report, "aws_s3_bucket_policy.site", "policy"),
            !expected,
            "{source} {report}"
        );
    }
}
