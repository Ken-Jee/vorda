use super::{scan, write};
use serde_json::json;

const ENCRYPTION: &str = "tf-aws-api-gateway-cache-not-encrypted";

fn method(body: &str, line: Option<u64>, gap: Option<&str>) {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "method.tf",
        format!("resource aws_api_gateway_method_settings orders {{\n{body}\n}}"),
    );
    let (exit, report) = scan(dir.path(), &["method.tf"], "--json");
    assert_eq!(report["errors"], json!([]), "{body} {report}");
    assert_eq!(exit, if line.is_some() { 3 } else { 0 }, "{body} {report}");
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), line.iter().count(), "{body} {report}");
    if let Some(at) = line {
        assert_eq!(findings[0]["rule"], ENCRYPTION);
        assert_eq!(findings[0]["line"], at);
        assert_eq!(findings[0]["severity"], "medium");
    }
    let unchecked = report["unchecked"].as_array().unwrap();
    if let Some(field) = gap {
        assert!(
            unchecked.iter().any(
                |row| row["object"] == "aws_api_gateway_method_settings.orders"
                    && row["value"] == field
            ),
            "{body} {report}"
        );
    } else {
        assert!(unchecked.is_empty(), "{body} {report}");
    }
}

#[test]
fn only_reports_explicit_plaintext_cache_settings() {
    for ttl in [
        "",
        "cache_ttl_in_seconds = 1",
        "cache_ttl_in_seconds = (3600)",
    ] {
        method(
            &format!(
                "settings {{\n caching_enabled = (true)\n {ttl}\n cache_data_encrypted = (false)\n}}"
            ),
            Some(5),
            None,
        );
    }
    method("settings { caching_enabled = false }", None, None);
    method(
        "settings {\n caching_enabled = true\n cache_data_encrypted = true\n}",
        None,
        None,
    );
    method("settings {\n caching_enabled = true\n cache_ttl_in_seconds = 0\n cache_data_encrypted = false\n}", None, None);
}

#[test]
fn inherited_or_unknown_cache_options_are_unchecked() {
    for enabled in [
        "",
        "caching_enabled = null",
        "caching_enabled = var.on",
        "caching_enabled = 1",
        r#"caching_enabled = "true""#,
    ] {
        method(
            &format!("settings {{\n {enabled}\n cache_data_encrypted = false\n}}"),
            None,
            Some("caching_enabled"),
        );
    }
    for encrypted in [
        "",
        "cache_data_encrypted = null",
        "cache_data_encrypted = var.encrypted",
        "cache_data_encrypted = \"false\"",
    ] {
        method(
            &format!("settings {{\n caching_enabled = true\n {encrypted}\n}}"),
            None,
            Some("cache_data_encrypted"),
        );
    }
    for ttl in ["var.ttl", "-1", "1.5", "3601", "null", r#""300""#] {
        method(&format!("settings {{\n caching_enabled = true\n cache_ttl_in_seconds = {ttl}\n cache_data_encrypted = false\n}}"), None, Some("cache_ttl_in_seconds"));
    }
}

#[test]
fn requires_one_literal_method_settings_block_and_default_provider() {
    method(
        "settings {\n caching_enabled = true\n cache_data_encrypted = false\n nested {}\n}",
        None,
        Some("settings"),
    );
    let insecure = "settings {\n caching_enabled = true\n cache_data_encrypted = false\n}";
    for other in [
        "settings {}",
        "dynamic \"settings\" { for_each = var.methods }",
        "settings = var.config",
    ] {
        method(&format!("{other}\n{insecure}"), None, Some("settings"));
    }
    for other in ["", "settings = []", "settings \"label\" {}"] {
        method(other, None, Some("settings"));
    }
    for (meta, field) in [
        ("provider = aws.west", "provider"),
        ("count = 1", "count"),
        ("for_each = var.apis", "for_each"),
    ] {
        method(&format!("{meta}\n{insecure}"), None, Some(field));
    }
}

#[test]
fn uncertain_deployment_does_not_confirm_method_settings() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "child/cache.tf",
        r#"resource "aws_api_gateway_method_settings" "orders" {
  settings {
    caching_enabled = true
    cache_data_encrypted = false
  }
}"#,
    );
    let known = "module orders { source = \"./child\" }";
    let uncertain = "module more {\n source = \"./child\"\n count = var.n\n}";
    write(root, "main.tf", uncertain.replace("var.n", "0"));
    let (_, absent) = scan(root, &["."], "--json");
    assert_eq!(absent["errors"], json!([]), "{absent}");
    assert_eq!(absent["findings"], json!([]), "{absent}");
    assert!(
        !absent["unchecked"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["object"] == "aws_api_gateway_method_settings.orders"),
        "{absent}"
    );
    for (source, expected) in [
        (known.to_owned(), 1),
        (uncertain.to_owned(), 0),
        (format!("{known}\n{uncertain}"), 0),
    ] {
        write(root, "main.tf", source);
        let (_, out) = scan(root, &["."], "--json");
        assert_eq!(out["errors"], json!([]), "{out}");
        assert_eq!(out["findings"].as_array().unwrap().len(), expected, "{out}");
        if expected == 0 {
            assert!(
                out["unchecked"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r["object"] == "aws_api_gateway_method_settings.orders"
                        && r["value"] == "module"),
                "{out}"
            );
        }
    }
}
