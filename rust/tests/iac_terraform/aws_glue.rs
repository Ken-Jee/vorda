use super::{scan, write};
use serde_json::{json, Value};

fn inspect(source: &str) -> Value {
    let d = tempfile::tempdir().unwrap();
    write(d.path(), "main.tf", source);
    let (_, out) = scan(d.path(), &["."], "--json");
    assert_eq!(out["errors"], json!([]), "{source}\n{out}");
    out
}

const CATALOG: &str = r#"resource "aws_glue_data_catalog_encryption_settings" "metadata" {
  data_catalog_encryption_settings {
    connection_password_encryption {
      return_connection_password_encrypted = false
    }
    encryption_at_rest {
      catalog_encryption_mode = "DISABLED"
    }
  }
}
"#;
const JOB: &str = r#"resource "aws_glue_security_configuration" "jobs" {
  name = "jobs"
  encryption_configuration {
    cloudwatch_encryption { cloudwatch_encryption_mode = "DISABLED" }
    job_bookmarks_encryption {
      job_bookmarks_encryption_mode = "DISABLED"
    }
    s3_encryption { s3_encryption_mode = "SSE-S3" }
  }
}
"#;

#[test]
fn catalog_and_connection_settings_are_independent() {
    let out = inspect(CATALOG);
    let rows = out["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{out}");
    assert!(rows
        .iter()
        .any(|r| r["rule"] == "tf-aws-glue-readable-password" && r["line"] == 4));
    assert!(rows
        .iter()
        .any(|r| r["rule"] == "tf-aws-glue-catalog-encryption-disabled" && r["line"] == 7));
    let dynamic = r#"    dynamic "connection_password_encryption" { for_each = var.items }
    connection_password_encryption {"#;
    for source in [
        CATALOG.replace("false", "var.return_password"),
        CATALOG.replace("\"DISABLED\"", "var.mode"),
        CATALOG.replace(
            "    encryption_at_rest {",
            "    encryption_at_rest {}\n    encryption_at_rest {",
        ),
        CATALOG.replace("    connection_password_encryption {", dynamic),
    ] {
        let out = inspect(&source);
        assert_eq!(out["findings"].as_array().unwrap().len(), 1, "{out}");
        assert!(!out["unchecked"].as_array().unwrap().is_empty());
    }
}

#[test]
fn job_settings_apply_defaults_only_to_present_literal_blocks() {
    let out = inspect(JOB);
    assert_eq!(out["findings"].as_array().unwrap().len(), 2, "{out}");
    let omitted = JOB.replace(
        "job_bookmarks_encryption_mode = \"DISABLED\"",
        "kms_key_arn = var.key",
    );
    let out = inspect(&omitted);
    assert!(
        out["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["rule"] == "tf-aws-glue-bookmark-encryption-disabled" && r["line"] == 5),
        "{out}"
    );
    let out = inspect(&JOB.replace(
        "cloudwatch_encryption_mode = \"DISABLED\"",
        "cloudwatch_encryption_mode = var.setting",
    ));
    assert_eq!(out["findings"].as_array().unwrap().len(), 1);
    assert!(!out["unchecked"].as_array().unwrap().is_empty());
}

#[test]
fn unsupported_glue_configurations_stay_unchecked() {
    let catalog_options = |attr: &str| CATALOG.replacen("{\n", &format!("{{\n  {attr}\n"), 1);
    let job_block = "  encryption_configuration {";
    for source in [
        CATALOG
            .replace("false", "true")
            .replace("DISABLED", "SSE-KMS")
            .replace(
                "catalog_encryption_mode",
                "sse_aws_kms_key_id = var.key\n      catalog_encryption_mode",
            ),
        JOB.replace("DISABLED", "UNKNOWN"),
        JOB.replace(
            job_block,
            &format!("  encryption_configuration {{}}\n{job_block}"),
        ),
        JOB.replace(job_block, "  encryption_configuration \"invalid\" {"),
        catalog_options("data_catalog_encryption_settings = var.settings"),
        catalog_options("lifecycle { ignore_changes = all }"),
        catalog_options("provider = aws.other"),
        catalog_options("for_each = var.catalogs"),
        JOB.replace("  name", "  count = 0\n  name"),
        format!("{CATALOG}{CATALOG}"),
    ] {
        let result = inspect(&source);
        assert_eq!(result["findings"], json!([]), "{source}");
        assert!(
            !result["unchecked"].as_array().unwrap().is_empty(),
            "{source}"
        );
    }
}

#[test]
fn configured_encryption_keeps_good_modes_and_unresolved_keys_separate() {
    let key = "arn:aws:kms:us-east-1:111122223333:key/12345678-1234-1234-1234-123456789012";
    let catalog = CATALOG
        .replace("false", "true")
        .replace("DISABLED", "SSE-KMS");
    let job = JOB
        .replace(
            r#"cloudwatch_encryption { cloudwatch_encryption_mode = "DISABLED" }"#,
            &format!(
                r#"cloudwatch_encryption {{
      cloudwatch_encryption_mode = "SSE-KMS"
      kms_key_arn = "{key}"
    }}"#
            ),
        )
        .replace(
            r#"job_bookmarks_encryption_mode = "DISABLED""#,
            &format!(
                r#"job_bookmarks_encryption_mode = "CSE-KMS"
      kms_key_arn = "{key}""#
            ),
        );
    let referenced = job.replace(&format!(r#""{key}""#), "aws_kms_key.logs.arn");
    for text in [&job, &catalog, &referenced] {
        let out = inspect(text);
        assert_eq!(out["findings"], json!([]), "{out}");
        assert_eq!(out["unchecked"], json!([]), "{out}");
    }
    for uncertain in [
        job.replace(key, "not-a-key"),
        job.replace(key, "arn:aws:s3:::logs"),
        referenced.replace("logs.arn", "logs.id"),
        referenced.replace("aws_kms_key", "aws_kms_alias"),
        referenced.replace("logs.arn", "logs[0].arn"),
        job.replace(
            "s3_encryption {",
            "future_encryption {}\n    s3_encryption {",
        ),
        job.replace(key, key.split_once('/').unwrap().1),
        job.replace("CSE-KMS", "SSE-KMS"),
        job.replace("SSE-KMS", "CSE-KMS"),
        job.replace("SSE-S3", "DISABLED"),
        catalog.replace(
            "connection_password_encryption {",
            "s3_encryption {}\n    connection_password_encryption {",
        ),
        catalog.replace("true", "var.protect"),
        catalog.replace("true", "true\n      aws_kms_key_id = var.key"),
    ] {
        let out = inspect(&uncertain);
        assert_eq!(out["findings"], json!([]), "{out}");
        assert!(!out["unchecked"].as_array().unwrap().is_empty(), "{out}");
    }
}

#[test]
fn missing_required_blocks_and_unsupported_modes_stay_unchecked() {
    let log = r#"cloudwatch_encryption { cloudwatch_encryption_mode = "DISABLED" }"#;
    for source in [
        JOB.replace(log, ""),
        JOB.replace(
            log,
            "dynamic \"cloudwatch_encryption\" { for_each = var.items }",
        ),
        JOB.replace(
            log,
            r#"cloudwatch_encryption { cloudwatch_encryption_mode = "SSE-KMS" }"#,
        ),
        CATALOG.replace("DISABLED", "SSE-KMS-WITH-SERVICE-ROLE"),
        CATALOG.replace("catalog_encryption_mode = \"DISABLED\"", ""),
        CATALOG.replace("return_connection_password_encrypted = false", ""),
    ] {
        let out = inspect(&source);
        assert_eq!(out["findings"].as_array().unwrap().len(), 1, "{out}");
        assert!(!out["unchecked"].as_array().unwrap().is_empty(), "{out}");
    }

    let out = inspect(&JOB.replace(log, "cloudwatch_encryption {}"));
    assert_eq!(out["findings"].as_array().unwrap().len(), 2, "{out}");
    assert!(out["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["rule"] == "tf-aws-glue-log-encryption-disabled" && r["line"] == 4));
    assert_eq!(out["unchecked"], json!([]));
}

#[test]
fn job_and_catalog_checks_require_a_known_deployment() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("child")).unwrap();
    write(dir.path(), "child/main.tf", format!("{CATALOG}{JOB}"));
    for (source, count) in [
        ("source = \"./child\"\n count = var.n", 0),
        ("source = \"./child\"", 4),
    ] {
        write(
            dir.path(),
            "main.tf",
            format!("module \"etl\" {{\n {source}\n}}"),
        );
        let (_, out) = scan(dir.path(), &["."], "--json");
        assert_eq!(out["errors"], json!([]), "{out}");
        assert_eq!(out["findings"].as_array().unwrap().len(), count, "{out}");
        if count == 0 {
            assert!(
                out["unchecked"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r["value"] == "module"),
                "{out}"
            );
        }
    }
}

#[test]
fn duplicate_blocks_leave_the_control_unchecked_even_if_the_first_is_literal() {
    let mode = r#"catalog_encryption_mode = "DISABLED""#;
    let control = "    encryption_at_rest {";
    let parent = "  data_catalog_encryption_settings {";
    for (input, remaining) in [
        (
            CATALOG.replace(control, &format!("{control} {mode} }}\n{control}")),
            1,
        ),
        (
            CATALOG.replace(
                parent,
                &format!("{parent}\n{control} {mode} }}\n  }}\n{parent}"),
            ),
            0,
        ),
    ] {
        let out = inspect(&input);
        assert_eq!(
            out["findings"].as_array().unwrap().len(),
            remaining,
            "{out}"
        );
        assert!(!out["unchecked"].as_array().unwrap().is_empty(), "{out}");
    }
}

#[test]
fn nested_blocks_prevent_inference_only_for_the_affected_setting() {
    let source = CATALOG.replace(
        "return_connection_password_encrypted",
        "nested {}\n      return_connection_password_encrypted",
    );
    let out = inspect(&source);
    assert_eq!(out["unchecked"].as_array().unwrap().len(), 1, "{out}");
    assert_eq!(out["findings"].as_array().unwrap().len(), 1, "{out}");
    assert_eq!(
        out["findings"][0]["rule"],
        "tf-aws-glue-catalog-encryption-disabled"
    );
}

#[test]
fn approval_distinguishes_an_explicitly_disabled_mode_from_an_omission() {
    let fingerprint = |text: &str| {
        let result = inspect(text);
        result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["rule"] == "tf-aws-glue-log-encryption-disabled")
            .unwrap()["fingerprint"]
            .clone()
    };
    let omitted = JOB.replace(r#"cloudwatch_encryption_mode = "DISABLED""#, "");
    assert_ne!(fingerprint(JOB), fingerprint(&omitted));
}
