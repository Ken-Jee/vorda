use super::{scan, write};
use serde_json::json;

const REMOVE: &str = "tf-aws-lb-deletion-unprotected";
const LOGS: &str = "tf-aws-alb-access-logs-disabled";
const SAFE: &str = "enable_deletion_protection = true\naccess_logs {\n bucket = aws_s3_bucket.logs.id\n enabled = true\n}";

fn check(kind: &str, body: &str, hits: &[(&str, u64)], gap: Option<&str>) {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "main.tf",
        format!("resource {kind} web {{\n{body}\n}}"),
    );
    let (code, report) = scan(dir.path(), &["main.tf"], "--json");
    assert_eq!(report["errors"], json!([]), "{body}: {report}");
    assert_eq!(
        code,
        if hits.is_empty() { 0 } else { 3 },
        "{body}: {report}"
    );
    let rows = report["findings"].as_array().unwrap();
    assert_eq!(rows.len(), hits.len(), "{body}: {report}");
    for (rule, line) in hits {
        assert!(
            rows.iter()
                .any(|f| f["rule"] == *rule && f["line"] == *line && f["severity"] == "medium"),
            "{body}: {report}"
        );
    }
    let gaps = report["unchecked"].as_array().unwrap();
    if let Some(key) = gap {
        assert!(gaps.iter().any(|g| g["value"] == key), "{body}: {report}");
    } else {
        assert!(gaps.is_empty(), "{body}: {report}");
    }
}

#[test]
fn load_balancer_switches_and_defaults() {
    for kind in ["aws_lb", "aws_alb"] {
        check(kind, "", &[(REMOVE, 1), (LOGS, 1)], None);
        check(kind, SAFE, &[], None);
        check(
            kind,
            &SAFE.replace("true", "false"),
            &[(REMOVE, 2), (LOGS, 5)],
            None,
        );
        check(
            kind,
            &SAFE.replace(" enabled = true", ""),
            &[(LOGS, 3)],
            None,
        );
        check(
            kind,
            "load_balancer_type = \"network\"",
            &[(REMOVE, 1)],
            None,
        );
        check(
            kind,
            "load_balancer_type = \"gateway\"\nenable_deletion_protection = true",
            &[],
            None,
        );
        check(
            kind,
            "load_balancer_type = \"application\"\nenable_deletion_protection = true",
            &[(LOGS, 1)],
            None,
        );
    }
}

#[test]
fn load_balancer_unknowns_do_not_become_defaults() {
    for mode in ["var.mode", "null", "\"other\""] {
        check(
            "aws_lb",
            &format!("load_balancer_type = {mode}"),
            &[],
            Some("load_balancer_type"),
        );
    }
    for flag in ["null", "var.enabled", "\"false\"", "0"] {
        check(
            "aws_lb",
            &format!("enable_deletion_protection = {flag}"),
            &[(LOGS, 1)],
            Some("enable_deletion_protection"),
        );
        check(
            "aws_lb",
            &format!("access_logs {{\n bucket = \"logs\"\n enabled = {flag}\n}}"),
            &[(REMOVE, 1)],
            Some("enabled"),
        );
    }
    for body in [
        "dynamic \"access_logs\" {}",
        "access_logs = []",
        "access_logs {}",
        "access_logs { bucket = null }",
        "access_logs { bucket = \"\" }",
        "access_logs \"tag\" {}",
        "access_logs {}\naccess_logs {}",
    ] {
        check("aws_alb", body, &[(REMOVE, 1)], Some("access_logs"));
    }
    for (arg, gap) in [
        ("provider = aws.other", "provider"),
        ("count = 0", "count"),
        ("for_each = var.items", "for_each"),
    ] {
        check("aws_alb", arg, &[], Some(gap));
    }
}

#[test]
fn access_log_destination_and_block_shape() {
    check(
        "aws_lb",
        "load_balancer_type {}",
        &[],
        Some("load_balancer_type"),
    );
    check(
        "aws_lb",
        "enable_deletion_protection {}",
        &[(LOGS, 1)],
        Some("enable_deletion_protection"),
    );
    for bucket in [
        "var.bucket",
        "null",
        "aws_s3_bucket.logs.arn",
        "aws_s3_bucket.logs[0].id",
    ] {
        check(
            "aws_alb",
            &format!("access_logs {{\n bucket = {bucket}\n enabled = false\n}}"),
            &[(REMOVE, 1)],
            Some("access_logs"),
        );
    }
    for bucket in [
        "\"logs-bucket\"",
        "aws_s3_bucket.logs.bucket",
        "(aws_s3_bucket.logs.id)",
    ] {
        check(
            "aws_lb",
            &format!("access_logs {{\n bucket = {bucket}\n enabled = false\n}}"),
            &[(REMOVE, 1), (LOGS, 4)],
            None,
        );
    }
    check(
        "aws_lb",
        "access_logs {\n bucket = \"logs-bucket\"\n enabled {}\n}",
        &[(REMOVE, 1)],
        Some("access_logs"),
    );
}
