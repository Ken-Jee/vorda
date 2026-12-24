use super::{scan, write};
use serde_json::{json, Value};

const NEPTUNE: &str = "tf-aws-neptune-iam-auth-disabled";
const RDS: &str = "tf-aws-rds-cluster-iam-auth-disabled";
const KEY: &str = "iam_database_authentication_enabled";

fn inspect(kind: &str, settings: &str) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let source = format!("resource \"aws_{kind}_cluster\" \"records\" {{\n  storage_encrypted = true\n  {settings}\n}}\n");
    write(dir.path(), "main.tf", &source);
    let (_, result) = scan(dir.path(), &["main.tf"], "--json");
    assert_eq!(result["errors"], json!([]), "{source}\n{result}");
    result
}

#[test]
fn cluster_authentication_defaults_and_explicit_flags() {
    for (kind, engine, rule) in [
        ("neptune", "neptune", NEPTUNE),
        ("rds", "aurora-mysql", RDS),
        ("rds", "aurora-postgresql", RDS),
        ("rds", "mysql", RDS),
        ("rds", "postgres", RDS),
    ] {
        let setting = format!("engine = \"{engine}\"");
        let mut ids = Vec::new();
        for (flag, line) in [
            ("", 1),
            ("\n  iam_database_authentication_enabled = false", 4),
        ] {
            let result = inspect(kind, &format!("{setting}{flag}"));
            let rows = result["findings"].as_array().unwrap();
            assert_eq!(rows.len(), 1, "{result}");
            assert_eq!(rows[0]["rule"], rule);
            assert_eq!(rows[0]["severity"], "medium");
            assert_eq!(rows[0]["line"], line);
            assert_eq!(rows[0]["end_line"], 4);
            assert_eq!(rows[0]["attribute"], KEY);
            assert_eq!(rows[0]["object"], format!("aws_{kind}_cluster.records"));
            assert!(rows[0]["fingerprint"].is_string());
            ids.push(rows[0]["fingerprint"].clone());
        }
        assert_ne!(ids[0], ids[1]);
        let grouped = inspect(kind, &format!("{setting}\n  {KEY} = (false)"));
        assert_eq!(grouped["findings"][0]["fingerprint"], ids[1], "{grouped}");
        let protected = inspect(kind, &format!("{setting}\n  {KEY} = true"));
        assert_eq!(protected["findings"], json!([]));
        assert_eq!(protected["unchecked"], json!([]));
    }
    assert_eq!(inspect("neptune", "")["findings"][0]["rule"], NEPTUNE);
}

#[test]
fn unresolved_flags_restore_and_provider_context_never_claim_a_new_cluster_default() {
    for kind in ["neptune", "rds"] {
        for field in [
            "iam_database_authentication_enabled = var.enabled",
            "iam_database_authentication_enabled = null",
            "iam_database_authentication_enabled = local.choice",
            "snapshot_identifier = \"snap\"",
            "replication_source_identifier = var.arn",
            "global_cluster_identifier = \"global\"",
            "restore_to_point_in_time { source_db_cluster_identifier = \"primary\" }",
            "dynamic \"restore_to_point_in_time\" { for_each = var.restores }",
            "provider = aws.secondary",
            "count = 0",
            "for_each = {}",
            "engine = var.engine",
            "engine = \"unknown\"",
        ] {
            let engine = if kind == "rds" && !field.starts_with("engine =") {
                "engine = \"postgres\"\n  "
            } else {
                ""
            };
            let result = inspect(kind, &format!("{engine}{field}"));
            assert_eq!(result["findings"], json!([]), "{field}\n{result}");
            assert!(
                !result["unchecked"].as_array().unwrap().is_empty(),
                "{kind} {field}\n{result}"
            );
        }
    }
    for field in [
        "engine_mode = \"serverless\"",
        "engine_mode = var.mode",
        "s3_import { bucket_name = \"example\" }",
    ] {
        let result = inspect("rds", &format!("engine = \"aurora-mysql\"\n  {field}"));
        assert_eq!(result["findings"], json!([]), "{field}\n{result}");
        assert!(!result["unchecked"].as_array().unwrap().is_empty());
    }
}

#[test]
fn cluster_authentication_requires_a_known_module_deployment() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "child/main.tf",
        r#"resource "aws_neptune_cluster" "records" {
  storage_encrypted = true
  iam_database_authentication_enabled = false
}
"#,
    );
    let known = "module db { source = \"./child\" }";
    let uncertain = "module extra {\n source = \"./child\"\n count = var.instances\n}";
    for (calls, expected, unchecked) in [
        (known.to_owned(), 1, false),
        (
            "module db {\n source = \"./child\"\n count = 0\n}".to_owned(),
            0,
            false,
        ),
        (uncertain.to_owned(), 0, true),
        (format!("{known}\n{uncertain}"), 0, true),
    ] {
        write(root, "main.tf", calls);
        let (_, out) = scan(root, &["."], "--json");
        assert_eq!(out["errors"], json!([]), "{out}");
        assert_eq!(out["findings"].as_array().unwrap().len(), expected, "{out}");
        if unchecked {
            assert!(
                out["unchecked"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|u| u["value"] == KEY),
                "{out}"
            );
        }
    }
}

#[test]
fn legacy_aurora_engine_stays_unchecked() {
    let out = inspect("rds", r#"engine = "aurora""#);
    assert_eq!(out["findings"], json!([]), "{out}");
    assert!(
        out["unchecked"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["value"] == "engine"),
        "{out}"
    );
}

#[test]
fn incomplete_folders_do_not_prove_cluster_authentication_defaults() {
    for sibling in ["override.tf", "extra.tf.json"] {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "main.tf",
            r#"resource "aws_neptune_cluster" "db" { storage_encrypted = true }"#,
        );
        write(
            dir.path(),
            sibling,
            if sibling == "override.tf" { "" } else { "{}" },
        );
        let (_, out) = scan(dir.path(), &["main.tf"], "--json");
        assert_eq!(out["errors"], json!([]), "{out}");
        assert_eq!(out["findings"], json!([]), "{out}");
        assert!(
            out["unchecked"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["object"] == "aws_neptune_cluster.db"),
            "{out}"
        );
    }
}
