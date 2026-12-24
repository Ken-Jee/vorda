use super::{scan, write};
use serde_json::{json, Value};

fn inspect(source: &str) -> Value {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "main.tf", source);
    let (_, result) = scan(dir.path(), &["."], "--json");
    assert_eq!(result["errors"], json!([]), "{source}\n{result}");
    result
}

#[test]
fn database_access_reports_only_literal_public_settings() {
    let result = inspect(
        r#"resource "aws_db_security_group" "db" {
  name = "orders"
  ingress { cidr = "10.0.0.0/8" }
  ingress { cidr = "0.0.0.0/0" }
  ingress { cidr = var.secondary }
}
resource "aws_neptune_cluster_instance" "primary" {
  count = 2
  publicly_accessible = true
}
resource "aws_neptune_cluster_instance" "replica" {
  publicly_accessible = false
}
"#,
    );
    let rows = result["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{result}");
    assert_eq!(rows[0]["rule"], "tf-aws-db-security-group-public");
    assert_eq!(rows[0]["line"], 4);
    assert_eq!(rows[1]["rule"], "tf-aws-neptune-public");
    assert_eq!(rows[1]["line"], 9);
    assert!(result["unchecked"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["value"] == "cidr"));
}

#[test]
fn unresolved_database_access_never_claims_safety() {
    for ingress in [
        "",
        "ingress { security_group_name = \"web\" }",
        "ingress { cidr = \"10.0.0.0/8\" }\ndynamic \"ingress\" { for_each = var.rules }",
        "ingress { cidr = var.range }",
        "ingress { cidr = \"0.0.0.0/00\" }",
        "ingress { cidr = \"::/0\" }",
        "ingress { cidr = \"1.2.3.4/0\" }",
        "ingress {\n cidr = \"0.0.0.0/0\"\n security_group_id = \"sg-123\"\n }",
        "dynamic \"ingress\" { for_each = var.rules }",
        "ingress = var.rules",
        "ingress \"wrong\" { cidr = \"0.0.0.0/0\" }",
    ] {
        let result = inspect(&format!(
            "resource \"aws_db_security_group\" \"db\" {{\n{ingress}\n}}"
        ));
        assert_eq!(result["findings"], json!([]), "{ingress}");
        assert!(
            !result["unchecked"].as_array().unwrap().is_empty(),
            "{ingress}"
        );
    }
    for value in ["var.public", "null", "\"true\""] {
        let result = inspect(&format!(
            "resource \"aws_neptune_cluster_instance\" \"db\" {{ publicly_accessible = {value} }}"
        ));
        assert_eq!(result["findings"], json!([]), "{value}");
        assert_eq!(result["unchecked"][0]["value"], "publicly_accessible");
    }
    for field in [
        "count = var.n",
        "provider = aws.west",
        "for_each = var.nodes",
        "lifecycle { ignore_changes = all }",
    ] {
        for (kind, attr) in [
            ("aws_neptune_cluster_instance", "publicly_accessible = true"),
            ("aws_db_security_group", "ingress { cidr = \"0.0.0.0/0\" }"),
        ] {
            let result = inspect(&format!(
                "resource \"{kind}\" \"db\" {{\n{field}\n{attr}\n}}"
            ));
            assert_eq!(result["findings"], json!([]), "{result}");
            assert!(
                !result["unchecked"].as_array().unwrap().is_empty(),
                "{result}"
            );
        }
    }
}

#[test]
fn database_defaults_require_a_complete_and_unambiguous_declaration() {
    let omitted = r#"resource "aws_neptune_cluster_instance" "db" {}"#;
    let public = r#"resource "aws_neptune_cluster_instance" "db" { publicly_accessible = true }"#;
    for (file, extra, key) in [
        ("other.tf", public, "resource"),
        ("override.tf", public, "resource"),
        ("extra.tf.json", r#"{"locals":{"value":1}}"#, "resource"),
        (
            "provider.tf",
            "terraform {\n required_providers {\n aws = { source = \"other/aws\" }\n }\n}",
            "provider",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "main.tf", omitted);
        write(dir.path(), file, extra);
        let (_, result) = scan(dir.path(), &["."], "--json");
        assert_eq!(result["errors"], json!([]), "{file}: {result}");
        assert_eq!(result["findings"], json!([]), "{file}: {result}");
        assert!(
            result["unchecked"].as_array().unwrap().iter().any(|row| {
                row["object"] == "aws_neptune_cluster_instance.db"
                    && std::path::Path::new(row["path"].as_str().unwrap()).ends_with("main.tf")
                    && row["value"] == key
            }),
            "{file}: {result}"
        );
    }
}

#[test]
fn database_in_a_child_with_unknown_count_stays_unchecked() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("child")).unwrap();
    write(
        dir.path(),
        "main.tf",
        "module child {\n source = \"./child\"\n count = var.replicas\n}",
    );
    write(
        dir.path(),
        "child/main.tf",
        r#"resource "aws_neptune_cluster_instance" "db" { publicly_accessible = true }"#,
    );
    let (_, result) = scan(dir.path(), &["."], "--json");
    assert_eq!(result["errors"], json!([]), "{result}");
    assert_eq!(result["findings"], json!([]), "{result}");
    assert!(
        result["unchecked"].as_array().unwrap().iter().any(|row| {
            row["object"] == "aws_neptune_cluster_instance.db" && row["value"] == "module"
        }),
        "{result}"
    );
}

#[test]
fn private_and_absent_database_instances_do_not_warn() {
    let result = inspect(
        r#"resource "aws_db_security_group" "db" {
  ingress { cidr = "10.0.0.0/8" }
}
resource "aws_neptune_cluster_instance" "private_by_default" {}
resource "aws_neptune_cluster_instance" "primary" {
  count = 0
  publicly_accessible = true
}
"#,
    );
    assert_eq!(result["findings"], json!([]));
    assert_eq!(result["unchecked"], json!([]));
}

#[test]
fn rds_modules_only_report_created_instances_and_keep_partial_coverage() {
    let call = r#"module "db" {
  source = "terraform-aws-modules/rds/aws"
  version = "~> 3.0"
  publicly_accessible = true
}
"#;
    let result = inspect(&format!(
        "{call}resource \"aws_ebs_encryption_by_default\" \"disk\" {{ enabled = true }}\n"
    ));
    assert_eq!(result["findings"][0]["rule"], "tf-aws-rds-public");
    assert_eq!(result["findings"][0]["line"], 4);
    assert!(result["unchecked"]
        .as_array()
        .unwrap()
        .iter()
        .any(|u| u["object"] == "module.db"));
    for source in [
        call.replace("~> 3.0", "latest"),
        call.replace("~> 3.0", ">= 3.0"),
        call.replace("~> 3.0", "1.9.0"),
        call.replace("~> 3.0", "8.0.0"),
        call.replace("~> 3.0", "~> 7"),
        call.replace("~> 3.0", "6.x"),
        call.replace("~> 3.0", "6.0.0-beta"),
        call.replace("~> 3.0", "vv6.0.0"),
        call.replace("~> 3.0", "v~> 6.0"),
        call.replace("  version = \"~> 3.0\"\n", ""),
        call.replace("rds/aws", "rds/aws//modules/db_instance"),
        call.replace("  publicly_accessible = true\n", ""),
        call.replace("true", "false"),
        call.replace("true", "var.public"),
        format!("{call}{call}"),
    ]
    .into_iter()
    .chain(
        [
            "create_db_instance = false",
            "create_db_instance = var.enabled",
            "count = 1",
            "for_each = var.databases",
            "providers = {aws = aws.west}",
        ]
        .map(|field| call.replace("  version", &format!("  {field}\n  version"))),
    ) {
        let result = inspect(&source);
        assert_eq!(result["findings"], json!([]), "{source}");
        assert!(
            !result["unchecked"].as_array().unwrap().is_empty(),
            "{source}"
        );
    }
}

#[test]
fn rds_module_versions_only_warn_for_an_enabled_public_instance() {
    let module = |version: &str, inputs: &str| {
        let result = inspect(&format!(
            "module \"db\" {{\n source = \"registry.terraform.io/terraform-aws-modules/rds/aws\"\n version = \"{version}\"\n {inputs}\n}}"
        ));
        assert_eq!(result["unchecked"][0]["object"], "module.db", "{result}");
        result["findings"].clone()
    };
    let public = "publicly_accessible = true";
    for version in ["2.0.0", "~> 3.0", "4.0.0", "= 5.9.0", "~> 6.1.0", "7.2.2"] {
        let findings = module(version, public);
        assert_eq!(findings[0]["rule"], "tf-aws-rds-public", "{version}");
        assert_eq!(findings[0]["line"], 4, "{version}");
        for inputs in [
            "",
            "publicly_accessible = false",
            "publicly_accessible = var.public",
            "create_db_instance = false\n publicly_accessible = true",
            "create_db_instance = var.enabled\n publicly_accessible = true",
        ] {
            assert_eq!(module(version, inputs), json!([]), "{version}: {inputs}");
        }
    }
    for version in ["~> 4.0", "4.2.0", "5.0.0", "~> 6.0", "7.0.0"] {
        for gate in ["false", "var.enabled", "null"] {
            let inputs = format!("{public}\n putin_khuylo = {gate}");
            assert_eq!(module(version, &inputs), json!([]), "{version}: {inputs}");
        }
    }
    let sql = format!("{public}\n engine = \"sqlserver-ex\"");
    for version in ["4.0.0", "4.1.0", "~> 4.0", "~> 4.1.0"] {
        assert_eq!(module(version, &sql), json!([]), "{version}");
        let computed = format!("{public}\n engine = var.engine");
        assert_eq!(module(version, &computed), json!([]), "{version}");
    }
    for (version, inputs) in [
        ("v2.0.0", "create_db_instance = true"),
        ("~> v6.0", "create_db_instance = (true)"),
        ("4.0.0", "engine = \"postgres\""),
        ("4.1.1", "engine = \"sqlserver-ex\""),
        ("~> 4.2", "engine = var.engine"),
        ("6.0.0", "putin_khuylo = (true)"),
    ] {
        let findings = module(version, &format!("{public}\n {inputs}"));
        assert_eq!(findings[0]["rule"], "tf-aws-rds-public", "{version}");
    }
}
