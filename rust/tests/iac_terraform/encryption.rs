use super::{assert_unchecked, scan, write};
use serde_json::{json, Value};

/// (rule, object, attribute, line, end line) of each expected finding.
type Found = (&'static str, &'static str, &'static str, u64, u64);

fn check(name: &str, source: &str, found: &[Found], unchecked: &[(&str, &str)]) {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "main.tf", source);
    let (exit, result) = scan(dir.path(), &["main.tf"], "--json");
    assert_eq!(result["errors"], json!([]), "{name}: {result}");
    let rows: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f: &Value| {
            assert_eq!(f["severity"], "high", "{name}: {f}");
            let text = |key: &str| f[key].as_str().unwrap().to_owned();
            (
                text("rule"),
                text("object"),
                text("attribute"),
                f["line"].as_u64().unwrap(),
                f["end_line"].as_u64().unwrap(),
            )
        })
        .collect();
    let expected: Vec<_> = found
        .iter()
        .map(|&(r, o, a, l, e)| (r.to_owned(), o.to_owned(), a.to_owned(), l, e))
        .collect();
    assert_eq!(rows, expected, "{name}: {result}");
    let selected: Vec<_> = result["unchecked"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["object"].as_str().unwrap(),
                row["value"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(selected, unchecked, "{name}: {result}");
    assert_unchecked(&result, unchecked);
    let status = match (found.is_empty(), unchecked.is_empty()) {
        (false, _) => (3, "issues-found"),
        (true, true) => (0, "no-issues-found"),
        (true, false) => (0, "incomplete"),
    };
    assert_eq!((exit, result["status"].as_str().unwrap()), status, "{name}");
}

/// A resource with one fixed setting before `settings` and one after, so a left-out switch
/// spans lines 1 to 4 plus the number of lines in `settings`.
fn resource(rtype: &str, settings: &str) -> String {
    // Isolate encryption behavior from database authentication.
    let fixed = match rtype {
        "aws_neptune_cluster" | "aws_rds_cluster" => "iam_database_authentication_enabled = true",
        _ => "identifier = \"x\"",
    };
    format!("resource \"{rtype}\" \"this\" {{\n  {fixed}\n{settings}  tags = {{}}\n}}\n")
}

const RDS: &str = "tf-aws-rds-not-encrypted";
/// An instance engine plus the public-access setting the older RDS rule reads.
const DB: &str = "  engine = \"mysql\"\n  publicly_accessible = false\n";

/// Flag-switched databases: false and left out are findings, true is clean, and anything the
/// files cannot pin down is unchecked.
#[test]
fn flag_databases() {
    let services = [
        ("aws_db_instance", "storage_encrypted", RDS, DB),
        (
            "aws_rds_cluster",
            "storage_encrypted",
            RDS,
            "  engine = \"postgres\"\n",
        ),
        (
            "aws_docdb_cluster",
            "storage_encrypted",
            "tf-aws-docdb-not-encrypted",
            "",
        ),
        (
            "aws_neptune_cluster",
            "storage_encrypted",
            "tf-aws-neptune-not-encrypted",
            "",
        ),
        (
            "aws_elasticache_replication_group",
            "at_rest_encryption_enabled",
            "tf-aws-elasticache-not-encrypted",
            "",
        ),
    ];
    for (rtype, flag, rule, engine) in services {
        let object: &'static str = Box::leak(format!("{rtype}.this").into_boxed_str());
        let flag: &'static str = flag;
        let with = |settings: &str| resource(rtype, &format!("{engine}{settings}"));
        let base = engine.lines().count() as u64;
        // Neptune names its KMS key kms_key_arn; the others kms_key_id.
        let kms: &'static str = match rtype {
            "aws_neptune_cluster" => "kms_key_arn",
            _ => "kms_key_id",
        };
        check(
            &format!("{rtype} false"),
            &with(&format!("  {flag} = false\n")),
            &[(rule, object, flag, 3 + base, 3 + base)],
            &[],
        );
        check(
            &format!("{rtype} left out"),
            &with(""),
            &[(rule, object, flag, 1, 4 + base)],
            &[],
        );
        check(
            &format!("{rtype} true"),
            &with(&format!("  {flag} = true\n")),
            &[],
            &[],
        );
        for value in ["var.encrypted", "\"false\"", "null"] {
            check(
                &format!("{rtype} {value}"),
                &with(&format!("  {flag} = {value}\n")),
                &[],
                &[(object, flag)],
            );
        }
        check(
            &format!("{rtype} key without flag"),
            &with(&format!("  {kms} = aws_kms_key.db.arn\n")),
            &[],
            &[(object, kms)],
        );
        check(
            &format!("{rtype} key with false"),
            &with(&format!("  {kms} = aws_kms_key.db.arn\n  {flag} = false\n")),
            &[(rule, object, flag, 4 + base, 4 + base)],
            &[],
        );
        check(
            &format!("{rtype} null key is left out"),
            &with(&format!("  {kms} = null\n")),
            &[(rule, object, flag, 1, 5 + base)],
            &[],
        );
        check(
            &format!("{rtype} count"),
            &with("  count = 1\n"),
            &[],
            &[(object, "count")],
        );
        check(
            &format!("{rtype} provider alias"),
            &with("  provider = aws.west\n"),
            &[],
            &[(object, "provider")],
        );
    }
}

/// Settings that make a resource take its encryption from somewhere else are unchecked, even
/// beside a literal false; a null one is left out.
#[test]
fn inherited_encryption_is_unchecked() {
    let cases = [
        (
            "aws_db_instance",
            "replicate_source_db = aws_db_instance.main.identifier",
        ),
        (
            "aws_db_instance",
            "replicate_source_db_cluster = aws_rds_cluster.src.cluster_identifier",
        ),
        ("aws_db_instance", "snapshot_identifier = \"snap\""),
        ("aws_rds_cluster", "snapshot_identifier = \"snap\""),
        ("aws_rds_cluster", "global_cluster_identifier = \"g\""),
        ("aws_rds_cluster", "replication_source_identifier = \"arn\""),
        ("aws_docdb_cluster", "snapshot_identifier = \"snap\""),
        ("aws_docdb_cluster", "global_cluster_identifier = \"g\""),
        ("aws_neptune_cluster", "snapshot_identifier = \"snap\""),
        (
            "aws_neptune_cluster",
            "replication_source_identifier = \"arn\"",
        ),
        (
            "aws_elasticache_replication_group",
            "global_replication_group_id = \"g\"",
        ),
        ("aws_redshift_cluster", "snapshot_identifier = \"snap\""),
        ("aws_redshift_cluster", "snapshot_arn = \"arn\""),
    ];
    for (rtype, setting) in cases {
        let object = format!("{rtype}.this");
        let key = setting.split(' ').next().unwrap();
        let engine = match rtype {
            "aws_db_instance" => DB,
            "aws_rds_cluster" => "  engine = \"mysql\"\n",
            "aws_redshift_cluster" => "  publicly_accessible = false\n",
            _ => "",
        };
        let flag = match rtype {
            "aws_elasticache_replication_group" => "at_rest_encryption_enabled",
            "aws_redshift_cluster" => "encrypted",
            _ => "storage_encrypted",
        };
        let source = resource(rtype, &format!("{engine}  {setting}\n  {flag} = false\n"));
        check(&format!("{rtype} {key}"), &source, &[], &[(&object, key)]);
        if rtype != "aws_redshift_cluster" {
            let null = resource(rtype, &format!("{engine}  {key} = null\n"));
            let leaked: &'static str = Box::leak(object.clone().into_boxed_str());
            let rule = match rtype {
                "aws_docdb_cluster" => "tf-aws-docdb-not-encrypted",
                "aws_neptune_cluster" => "tf-aws-neptune-not-encrypted",
                "aws_elasticache_replication_group" => "tf-aws-elasticache-not-encrypted",
                _ => RDS,
            };
            let flag: &'static str = flag;
            let end = 5 + engine.lines().count() as u64;
            check(
                &format!("{rtype} null {key}"),
                &null,
                &[(rule, leaked, flag, 1, end)],
                &[],
            );
        }
    }
    for rtype in ["aws_db_instance", "aws_rds_cluster", "aws_docdb_cluster"] {
        let object = format!("{rtype}.this");
        let engine = match rtype {
            "aws_docdb_cluster" => "",
            "aws_db_instance" => DB,
            _ => "  engine = \"postgres\"\n",
        };
        let source = resource(
            rtype,
            &format!("{engine}  restore_to_point_in_time {{\n    use_latest_restorable_time = true\n  }}\n"),
        );
        check(
            &format!("{rtype} point-in-time restore"),
            &source,
            &[],
            &[
                (&object, "restore_to_point_in_time"),
                (
                    &format!("{object}.restore_to_point_in_time"),
                    "restore_to_point_in_time",
                ),
            ],
        );
    }
}

/// A `dynamic` block may or may not produce the restore, so it is unchecked too, never a finding.
#[test]
fn dynamic_restore_is_unchecked() {
    for rtype in ["aws_db_instance", "aws_rds_cluster", "aws_docdb_cluster"] {
        let object = format!("{rtype}.this");
        let engine = match rtype {
            "aws_docdb_cluster" => "",
            "aws_db_instance" => DB,
            _ => "  engine = \"postgres\"\n",
        };
        let source = resource(
            rtype,
            &format!(
                "{engine}  dynamic \"restore_to_point_in_time\" {{\n    for_each = var.restore\n    content {{\n      use_latest_restorable_time = true\n    }}\n  }}\n"
            ),
        );
        check(
            &format!("{rtype} dynamic point-in-time restore"),
            &source,
            &[],
            &[
                (&object, "restore_to_point_in_time"),
                (
                    &format!("{object}.dynamic.restore_to_point_in_time"),
                    "dynamic",
                ),
                (&format!("{object}.content"), "content"),
            ],
        );
    }
}

/// Aurora encrypts new clusters whatever they say, so an unencrypted Aurora configuration is
/// unchecked; other cluster engines are read like instances.
#[test]
fn aurora_and_engines() {
    let object = "aws_rds_cluster.this";
    for engine in [
        "",
        "  engine = \"aurora-mysql\"\n",
        "  engine = \"aurora-postgresql\"\n",
        "  engine = \"aurora\"\n",
    ] {
        check(
            &format!("aurora {engine:?} left out"),
            &resource("aws_rds_cluster", engine),
            &[],
            &[(object, "storage_encrypted")],
        );
        check(
            &format!("aurora {engine:?} false"),
            &resource(
                "aws_rds_cluster",
                &format!("{engine}  storage_encrypted = false\n"),
            ),
            &[],
            &[(object, "storage_encrypted")],
        );
        check(
            &format!("aurora {engine:?} true"),
            &resource(
                "aws_rds_cluster",
                &format!("{engine}  storage_encrypted = true\n"),
            ),
            &[],
            &[],
        );
    }
    check(
        "serverless left out",
        &resource("aws_rds_cluster", "  engine_mode = \"serverless\"\n"),
        &[],
        &[],
    );
    check(
        "computed engine",
        &resource("aws_rds_cluster", "  engine = var.engine\n"),
        &[],
        &[(object, "engine")],
    );
    check(
        "computed engine mode",
        &resource(
            "aws_rds_cluster",
            "  engine = \"mysql\"\n  engine_mode = var.mode\n",
        ),
        &[],
        &[(object, "engine_mode")],
    );
    // The provider accepts only these exact cluster engines, so anything else is unchecked.
    for engine in ["AURORA-MYSQL", "MySQL", "mariadb", "aurora-dsql"] {
        check(
            &format!("unknown cluster engine {engine}"),
            &resource("aws_rds_cluster", &format!("  engine = \"{engine}\"\n")),
            &[],
            &[(object, "engine")],
        );
    }
    check(
        "upper-case aurora instance",
        &resource(
            "aws_db_instance",
            "  engine = \"Aurora-PostgreSQL\"\n  publicly_accessible = false\n",
        ),
        &[],
        &[("aws_db_instance.this", "engine")],
    );
    check(
        "multi-az mysql cluster",
        &resource("aws_rds_cluster", "  engine = \"mysql\"\n"),
        &[(RDS, object, "storage_encrypted", 1, 5)],
        &[],
    );
    check(
        "aurora instance",
        &resource(
            "aws_db_instance",
            "  engine = \"aurora-mysql\"\n  publicly_accessible = false\n",
        ),
        &[],
        &[("aws_db_instance.this", "engine")],
    );
    check(
        "instance without engine",
        &resource("aws_db_instance", "  publicly_accessible = false\n"),
        &[(RDS, "aws_db_instance.this", "storage_encrypted", 1, 5)],
        &[],
    );
    check(
        "aws_rds_cluster_instance takes its cluster's setting",
        "resource \"aws_rds_cluster_instance\" \"this\" {\n  publicly_accessible = false\n}\n",
        &[],
        &[],
    );
}

#[test]
fn elasticache_engines() {
    let object = "aws_elasticache_replication_group.this";
    let rule = "tf-aws-elasticache-not-encrypted";
    let group = |s: &str| resource("aws_elasticache_replication_group", s);
    check(
        "redis left out",
        &group("  engine = \"redis\"\n"),
        &[(rule, object, "at_rest_encryption_enabled", 1, 5)],
        &[],
    );
    check(
        "valkey left out",
        &group("  engine = \"valkey\"\n"),
        &[],
        &[],
    );
    check(
        "valkey false",
        &group("  engine = \"valkey\"\n  at_rest_encryption_enabled = false\n"),
        &[(rule, object, "at_rest_encryption_enabled", 4, 4)],
        &[],
    );
    check(
        "computed engine",
        &group("  engine = var.engine\n"),
        &[],
        &[(object, "engine")],
    );
    check(
        "unknown engine",
        &group("  engine = \"memcached\"\n"),
        &[],
        &[(object, "engine")],
    );
    check(
        "a cluster is not a replication group",
        "resource \"aws_elasticache_cluster\" \"this\" {\n  engine = \"redis\"\n}\n",
        &[],
        &[("aws_elasticache_cluster.this", "resource")],
    );
}

/// Redshift encrypts clusters created from January 2025, so only an explicit false is a finding
/// and leaving it out is unchecked (an older cluster or provider leaves it unencrypted).
#[test]
fn redshift_explicit_false_only() {
    let object = "aws_redshift_cluster.this";
    let rule = "tf-aws-redshift-not-encrypted";
    let cluster = |s: &str| {
        resource(
            "aws_redshift_cluster",
            &format!("  publicly_accessible = false\n{s}"),
        )
    };
    check(
        "false",
        &cluster("  encrypted = false\n"),
        &[(rule, object, "encrypted", 4, 4)],
        &[],
    );
    check("left out", &cluster(""), &[], &[(object, "encrypted")]);
    check("true", &cluster("  encrypted = true\n"), &[], &[]);
    check(
        "computed",
        &cluster("  encrypted = var.encrypted\n"),
        &[],
        &[(object, "encrypted")],
    );
    check(
        "a count reported once",
        &cluster("  count = 1\n  encrypted = false\n"),
        &[],
        &[(object, "count")],
    );
}

/// Block-switched services: a missing block, a block without `enabled` (DAX) and
/// `enabled = false` are findings.
#[test]
fn block_switched_services() {
    let services = [
        (
            "aws_dax_cluster",
            "server_side_encryption",
            "tf-aws-dax-not-encrypted",
        ),
        (
            "aws_opensearch_domain",
            "encrypt_at_rest",
            "tf-aws-opensearch-not-encrypted",
        ),
        (
            "aws_elasticsearch_domain",
            "encrypt_at_rest",
            "tf-aws-opensearch-not-encrypted",
        ),
    ];
    for (rtype, name, rule) in services {
        let object: &'static str = Box::leak(format!("{rtype}.this").into_boxed_str());
        let with = |s: &str| resource(rtype, s);
        check(
            &format!("{rtype} missing"),
            &with(""),
            &[(rule, object, name, 1, 4)],
            &[],
        );
        check(
            &format!("{rtype} false"),
            &with(&format!("  {name} {{\n    enabled = false\n  }}\n")),
            &[(rule, object, "enabled", 4, 4)],
            &[],
        );
        check(
            &format!("{rtype} empty block"),
            &with(&format!("  {name} {{\n  }}\n")),
            &[(rule, object, name, 3, 4)],
            &[],
        );
        check(
            &format!("{rtype} true"),
            &with(&format!("  {name} {{\n    enabled = true\n  }}\n")),
            &[],
            &[],
        );
        check(
            &format!("{rtype} computed"),
            &with(&format!("  {name} {{\n    enabled = var.on\n  }}\n")),
            &[],
            &[(object, "enabled")],
        );
        check(
            &format!("{rtype} attribute form"),
            &with(&format!("  {name} = {{ enabled = false }}\n")),
            &[],
            &[(object, name)],
        );
        check(
            &format!("{rtype} dynamic"),
            &with(&format!(
                "  dynamic \"{name}\" {{\n    for_each = [1]\n    content {{\n      enabled = true\n    }}\n  }}\n"
            )),
            &[],
            &[
                (object, "dynamic"),
                (&format!("{object}.dynamic.{name}"), "dynamic"),
                (&format!("{object}.content"), "content"),
            ],
        );
        check(
            &format!("{rtype} two blocks"),
            &with(&format!(
                "  {name} {{\n    enabled = true\n  }}\n  {name} {{\n    enabled = false\n  }}\n"
            )),
            &[],
            &[(object, name)],
        );
    }
}

/// EFS encrypts new file systems, so an unencrypted one is unchecked, never a finding.
#[test]
fn efs_is_unchecked_when_unencrypted() {
    let object = "aws_efs_file_system.this";
    let fs = |s: &str| resource("aws_efs_file_system", s);
    check("left out", &fs(""), &[], &[(object, "encrypted")]);
    check(
        "false",
        &fs("  encrypted = false\n"),
        &[],
        &[(object, "encrypted")],
    );
    check("true", &fs("  encrypted = true\n"), &[], &[]);
    check(
        "key without flag",
        &fs("  kms_key_id = aws_kms_key.efs.arn\n"),
        &[],
        &[(object, "kms_key_id")],
    );
}

/// The message tells a reader what is wrong, what is at risk and what to change.
#[test]
fn messages_are_plain() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "main.tf",
        resource("aws_docdb_cluster", "  storage_encrypted = false\n"),
    );
    let (_, result) = scan(dir.path(), &["main.tf"], "--json");
    let message = result["findings"][0]["message"].as_str().unwrap();
    assert!(message.contains("unencrypted"), "{message}");
    assert!(message.contains("can read it"), "{message}");
    assert!(
        message.contains("set storage_encrypted = true"),
        "{message}"
    );
}
