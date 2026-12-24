use super::{scan, write};
use serde_json::{json, Value};

const BUCKET: &str = r#"module "logs" {
  source = "terraform-aws-modules/s3-bucket/aws"
  version = "3.8.0"
  bucket = "example-test-logs"
  acl = "public-read"
}
"#;

fn inspect(source: &str) -> Vec<Value> {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "main.tf", source);
    let (_, result) = scan(dir.path(), &["."], "--json");
    assert_eq!(result["errors"], json!([]), "{source}\n{result}");
    assert!(
        result["unchecked"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["object"] == "module.logs"),
        "{source}\n{result}"
    );
    result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["rule"] == "tf-aws-s3-public-acl")
        .cloned()
        .collect()
}

fn add(input: &str) -> String {
    BUCKET.replace("\n}", &format!("\n  {input}\n}}"))
}

#[test]
fn reports_the_requested_permission_at_the_module_input() {
    for source in [
        BUCKET.to_owned(),
        BUCKET.replace("3.8.0", "3.8.2"),
        BUCKET.replace("3.8.0", "3.2.4"),
        add("control_object_ownership = true"),
        add(r#"control_object_ownership = true
  object_ownership = "ObjectWriter""#),
        add("block_public_policy = true\n  restrict_public_buckets = true"),
        BUCKET
            .replace("public-read", "public-read-write")
            .replace("3.8.0", "= 3.0.0"),
        BUCKET.replace("public-read", "authenticated-read").replace(
            "terraform-aws-modules",
            "registry.terraform.io/terraform-aws-modules",
        ),
        add("block_public_acls = false\n  ignore_public_acls = false").replace("3.8.0", "3.15.2"),
        add("control_object_ownership = true\n  object_ownership = \"BucketOwnerPreferred\""),
        format!(
            "{}resource \"aws_ebs_encryption_by_default\" \"account\" {{ enabled = true }}",
            BUCKET
        ),
    ] {
        let rows = inspect(&source);
        assert_eq!(rows.len(), 1, "{source}");
        assert_eq!(rows[0]["line"], 5);
        assert!(rows[0]["message"].as_str().unwrap().contains("private"));
    }
}

#[test]
fn respects_public_access_and_ownership_controls() {
    for source in [
        BUCKET.replace("3.8.0", "3.9.0"),
        add("ignore_public_acls = false").replace("3.8.0", "3.9.0"),
        add("block_public_acls = false").replace("3.8.0", "3.9.0"),
        add("ignore_public_acls = false").replace("3.8.0", "3.10.0"),
        add("block_public_acls = false").replace("3.8.0", "3.15.2"),
        add("block_public_acls = true"),
        add("block_public_acls = false\n  ignore_public_acls = false\n  control_object_ownership = true").replace("3.8.0", "3.9.0"),
        format!(r#"{BUCKET}resource "aws_s3_bucket_ownership_controls" "logs" {{
            bucket = "example-test-logs"
            rule {{ object_ownership = "BucketOwnerEnforced" }}
        }}"#),
        format!(r#"{BUCKET}resource "aws_s3_bucket_public_access_block" "logs" {{
            bucket = "example-test-logs"
            block_public_acls = true
        }}"#),
        add("ignore_public_acls = true"),
        add("block_public_acls = var.block"),
        add("attach_public_policy = var.attach"),
        add("control_object_ownership = true\n  object_ownership = \"BucketOwnerEnforced\""),
        add("control_object_ownership = var.enforce"),
        format!(
            r#"{BUCKET}resource "aws_s3_account_public_access_block" "account" {{ block_public_acls = true }}"#
        ),
        format!(
            r#"{BUCKET}resource "aws_s3_account_public_access_block" "account" {{ ignore_public_acls = true }}"#
        ),
        format!(
            r#"{BUCKET}resource "aws_s3_bucket_public_access_block" "bucket" {{
            bucket = "example-test-logs"
            ignore_public_acls = var.ignore
        }}"#
        ),
        format!(
            r#"{BUCKET}module "other" {{
            source = "vendor/config/aws"
            bucket = "example-test-logs"
        }}"#
        ),
    ] {
        assert!(inspect(&source).is_empty(), "{source}");
    }
}

#[test]
fn restricted_and_unknown_calls_stay_unchecked() {
    for source in [
        BUCKET.replace("public-read", "private"),
        BUCKET.replace("public-read", "log-delivery-write"),
        BUCKET.replace("\"public-read\"", "var.acl"),
        BUCKET.replace("s3-bucket/aws", "s3-bucket/aws//modules/foo"),
        BUCKET.replace("3.8.0", "~> 3.0"),
        BUCKET.replace("3.8.0", "3.8"),
        BUCKET.replace("3.8.0", "3.8.3"),
        add("block_public_acls = false\n  ignore_public_acls = false").replace("3.8.0", "3.15.3"),
        add("block_public_acls = false\n  ignore_public_acls = false").replace("3.8.0", "3.99.0"),
        BUCKET.replace(r#""example-test-logs""#, "var.bucket"),
        BUCKET.replace(r#"  acl = "public-read""#, ""),
        add("attach_public_policy = false"),
        BUCKET.replace("3.8.0", "3.08.0"),
        BUCKET.replace("3.8.0", "3.8.0-beta"),
        BUCKET.replace("3.8.0", "2.0.0"),
        BUCKET.replace("3.8.0", "4.0.0"),
        add("create_bucket = false"),
        add("putin_khuylo = false"),
        add("create_bucket = var.enabled"),
        add("count = var.count"),
        add("for_each = var.names"),
        add("providers = { aws = aws.alt }"),
        add("grant = var.grant"),
        add(r#"bucket_prefix = "logs-""#),
        add("website {}"),
        format!("{}module \"logs\" {{ source = \"./other\" }}", BUCKET),
    ] {
        assert!(inspect(&source).is_empty(), "{source}");
    }
}

#[test]
fn duplicate_acl_inputs_are_parse_errors() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "main.tf", add(r#"acl = "private""#));
    let (code, result) = scan(dir.path(), &["."], "--json");
    assert_eq!(code, 2);
    assert_eq!(result["findings"], json!([]));
    assert_eq!(result["errors"].as_array().unwrap().len(), 1);
}

#[test]
fn approving_one_bucket_does_not_approve_another_bucket_or_permission() {
    let fingerprint = |text: &str| inspect(text)[0]["fingerprint"].clone();
    let original = fingerprint(BUCKET);
    assert_ne!(
        original,
        fingerprint(&BUCKET.replace("example-test-logs", "another-test-bucket"))
    );
    assert_ne!(
        original,
        fingerprint(&BUCKET.replace("public-read", "public-read-write"))
    );
}

#[test]
fn write_requests_explain_the_additional_permissions() {
    let rows = inspect(&BUCKET.replace("public-read", "public-read-write"));
    let message = rows[0]["message"].as_str().unwrap();
    assert!(
        message.contains("write") && message.contains("delete"),
        "{message}"
    );
    assert!(!inspect(BUCKET)[0]["message"]
        .as_str()
        .unwrap()
        .contains("delete"));
}

#[test]
fn indirect_controls_leave_a_finding_and_an_unchecked_bucket() {
    let dir = tempfile::tempdir().unwrap();
    let tagged = add("tags = local.tags");
    let other = tagged.replace("logs", "other");
    let guard = |target: &str| {
        format!(
            r#"resource "aws_s3_bucket_public_access_block" "guard" {{
  bucket = {target}
  block_public_acls = true
  ignore_public_acls = true
  block_public_policy = true
  restrict_public_buckets = true
}}
"#
        )
    };
    for (source, names) in [
        (
            format!(
                r#"{BUCKET}module "vpc" {{
  source = "terraform-aws-modules/vpc/aws"
  name = var.n
}}"#
            ),
            vec!["module.logs"],
        ),
        (
            format!("{tagged}{other}"),
            vec!["module.logs", "module.other"],
        ),
        (
            format!(
                "{BUCKET}resource \"aws_s3_bucket\" \"other\" {{ bucket = var.name }}\n{}",
                guard("aws_s3_bucket.other.id")
            ),
            vec!["module.logs"],
        ),
        (
            format!(
                "{BUCKET}{}{}",
                other.replace("public-read", "private"),
                guard("module.other.s3_bucket_id")
            ),
            vec!["module.logs"],
        ),
    ] {
        write(dir.path(), "main.tf", &source);
        let (code, out) = scan(dir.path(), &["."], "--json");
        assert_eq!(code, 3, "{source}\n{out}");
        assert_eq!(
            out["findings"].as_array().unwrap().len(),
            names.len(),
            "{out}"
        );
        for name in names {
            assert!(
                out["findings"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|f| f["object"] == name && f["rule"] == "tf-aws-s3-public-acl"),
                "{out}"
            );
            assert!(
                out["unchecked"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|u| u["object"] == name && u["value"] == "bucket"),
                "{out}"
            );
        }
    }

    for target in [
        "module.logs.s3_bucket_id",
        r#""example-test-logs""#,
        "var.bucket",
    ] {
        assert!(
            inspect(&format!(
                "{BUCKET}{}{}",
                other.replace("public-read", "private"),
                guard(target)
            ))
            .is_empty(),
            "{target}"
        );
    }
}

#[test]
fn child_controls_distinguish_a_passed_bucket_from_a_child_resource() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let call = r#"module "child" {
  source = "./child"
  bucket = module.logs.s3_bucket_id
}
"#;
    let guard = r#"resource "aws_s3_bucket_public_access_block" "guard" {
  bucket = var.bucket
  block_public_acls = true
  ignore_public_acls = true
  block_public_policy = true
  restrict_public_buckets = true
}
"#;
    let check = |parent: String, child: String, expected| {
        write(root, "main.tf", parent);
        write(root, "child/main.tf", child);
        let (code, out) = scan(root, &["."], "--json");
        assert_eq!(out["errors"], json!([]), "{out}");
        assert_eq!(code, if expected { 3 } else { 0 }, "{out}");
        assert_eq!(
            out["findings"].as_array().unwrap().len(),
            usize::from(expected),
            "{out}"
        );
        if expected {
            assert_eq!(out["findings"][0]["object"], "module.logs");
            assert!(
                out["unchecked"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|row| row["object"] == "module.logs" && row["value"] == "bucket"),
                "{out}"
            );
        }
    };
    let input = "variable \"bucket\" {}\n";
    check(format!("{BUCKET}{call}"), format!("{input}{guard}"), false);
    let own = "resource \"aws_s3_bucket\" \"other\" { bucket = var.name }\n";
    check(
        format!("{BUCKET}{call}"),
        format!(
            "{input}variable \"name\" {{ default = \"other-bucket\" }}\n{own}{}",
            guard.replace("var.bucket", "aws_s3_bucket.other.id")
        ),
        true,
    );
    // The local wrapper passes the original bucket through. A registry call
    // named child inside it must not change the parent's module.child lookup.
    let output = "output \"s3_bucket_id\" { value = var.bucket }\n";
    let other = BUCKET
        .replace("logs", "child")
        .replace("public-read", "private");
    check(
        format!(
            "{BUCKET}{call}{}",
            guard.replace("var.bucket", "module.child.s3_bucket_id")
        ),
        format!("{input}{output}{other}"),
        false,
    );
}
