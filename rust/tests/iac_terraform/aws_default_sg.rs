use super::{scan, write};
use serde_json::{json, Value};

const RULE: &str = "tf-aws-default-sg-allows-traffic";
const OPEN: &str = r#"protocol = "-1"
from_port = 0
to_port = 0
cidr_blocks = ["0.0.0.0/0"]"#;
const SELF: &str = "protocol = -1\nfrom_port = 0\nto_port = 0\nself = true";

fn check(args: &str, expected: bool, incomplete: bool) -> Value {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "main.tf",
        format!("resource aws_default_security_group primary {{\n{args}\n}}"),
    );
    let (status, report) = scan(dir.path(), &["main.tf"], "--json");
    assert_eq!(report["errors"], json!([]), "{args}: {report}");
    assert_eq!(status, if expected { 3 } else { 0 }, "{args}: {report}");
    let rows = report["findings"].as_array().unwrap();
    assert_eq!(rows.len(), usize::from(expected), "{args}: {report}");
    assert_eq!(
        !report["unchecked"].as_array().unwrap().is_empty(),
        incomplete,
        "{args}: {report}"
    );
    if expected {
        assert_eq!(rows[0]["rule"], RULE);
        assert_eq!(rows[0]["object"], "aws_default_security_group.primary");
        assert_eq!(rows[0]["line"], 1);
    }
    report
}

#[test]
fn default_group_checks_both_rule_forms_and_directions() {
    check("vpc_id = aws_vpc.main.id", false, false);
    check("ingress = []\negress = []", false, false);
    let incoming = check(&format!("ingress {{\n{SELF}\n}}"), true, false);
    let outgoing = check(&format!("egress {{\n{OPEN}\n}}"), true, false);
    let both = check(
        &format!("ingress {{\n{SELF}\n}}\negress {{\n{OPEN}\n}}"),
        true,
        false,
    );
    for other in [incoming, outgoing] {
        assert_ne!(
            both["findings"][0]["fingerprint"],
            other["findings"][0]["fingerprint"]
        );
    }
    for direction in ["ingress", "egress"] {
        for rule in [
            SELF.to_string(),
            OPEN.replace("0.0.0.0/0", "10.0.0.0/8"),
            OPEN.replace("cidr_blocks", "ipv6_cidr_blocks")
                .replace("0.0.0.0/0", "::/0"),
            "protocol = \"tcp\"\nfrom_port = 443\nto_port = 443\n\"self\" = true".to_owned(),
        ] {
            check(&format!("{direction} = [{{\n{rule}\n}}]"), true, false);
        }
    }
}

#[test]
fn default_group_ambiguous_settings_stay_unchecked() {
    for rule in [
        "",
        "from_port = 0",
        "self = true",
        "protocol = var.proto\nfrom_port = 0\nto_port = 0\nself = true",
        &OPEN.replace("cidr_blocks = [\"0.0.0.0/0\"]", "cidr_blocks = []"),
        &OPEN.replace("0.0.0.0/0", "0.0.0.0/00"),
        &OPEN.replace("[\"0.0.0.0/0\"]", "var.networks"),
        &OPEN.replace("from_port = 0", "from_port = var.port"),
        &SELF.replace("self = true", "self = false"),
        &OPEN.replace("from_port = 0", "from_port = 1"),
        &OPEN
            .replace("-1", "tcp")
            .replace("to_port = 0", "to_port = 65536"),
        &OPEN
            .replace("-1", "udp")
            .replace("from_port = 0", "from_port = 42"),
        &format!("{OPEN}\nsecurity_groups = [\"sg-12345\"]"),
        &format!("{OPEN}\nprefix_list_ids = [\"pl-12345\"]"),
        &format!("{OPEN}\nother = 0"),
        &format!("{OPEN}\nnested {{}}"),
    ] {
        check(&format!("ingress {{\n{rule}\n}}"), false, true);
    }
    for args in [
        "dynamic \"egress\" {}",
        "ingress = var.rules",
        "ingress = null",
        "egress = [var.rule]",
        "egress = [{}]",
        "ingress \"label\" {}",
        "egress = [{(var.key) = true}]",
    ] {
        check(args, false, true);
    }
    for prefix in ["count = 1", "provider = aws.west", "for_each = var.vpcs"] {
        check(&format!("{prefix}\negress {{\n{OPEN}\n}}"), false, true);
    }
    check(
        &format!("egress = var.rules\ningress {{\n{OPEN}\n}}"),
        true,
        true,
    );
}

#[test]
fn default_group_mixed_and_duplicate_declarations() {
    check(
        &format!("ingress = [{{\n{OPEN}\n}}, var.extra]"),
        true,
        true,
    );
    check(
        &format!("ingress = []\ningress {{\n{OPEN}\n}}"),
        false,
        true,
    );
    check(
        &format!("egress {{\n{OPEN}\n}}\nlifecycle {{}}"),
        true,
        true,
    );
    check(
        &format!("ingress = [{{\n{OPEN}\n\"cidr_blocks\" = []\n}}]"),
        false,
        true,
    );
    for sibling in [
        "resource aws_default_security_group primary {}",
        "terraform {\n required_providers {\n aws = { source = \"other/aws\" }\n }\n}",
    ] {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "main.tf",
            format!("resource aws_default_security_group primary {{\ningress {{\n{OPEN}\n}}\n}}"),
        );
        write(dir.path(), "other.tf", sibling);
        let (_, report) = scan(dir.path(), &["main.tf"], "--json");
        assert_eq!(report["errors"], json!([]), "{sibling}: {report}");
        assert_eq!(report["findings"], json!([]), "{sibling}: {report}");
        assert_eq!(report["status"], "incomplete", "{report}");
    }
}

const VPC_PRIVATE: &str = r#"ip_protocol = "-1"
cidr_ipv4 = "10.0.0.0/8""#;

fn attached(group: &str, kind: &str, rule: &str, sibling: bool) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let group = format!("resource aws_default_security_group d {{\n{group}\n}}\n");
    let rule = format!("resource {kind} attached {{\nsecurity_group_id = aws_default_security_group.d.id\n{rule}\n}}");
    if sibling {
        write(dir.path(), "group.tf", group);
        write(dir.path(), "rule.tf", rule);
    } else {
        write(dir.path(), "group.tf", group + &rule);
    }
    let (exit, report) = scan(dir.path(), &["group.tf"], "--json");
    assert_eq!(report["errors"], json!([]), "{report}");
    assert_eq!(
        exit,
        if report["findings"] == json!([]) {
            0
        } else {
            3
        },
        "{report}"
    );
    report
}

#[test]
fn separate_rules_on_default_groups_including_empty_inline_lists() {
    let ingress = "aws_vpc_security_group_ingress_rule";
    let legacy = "aws_security_group_rule";
    let outbound = format!("type = \"egress\"\n{OPEN}");
    let database = r#"type = "ingress"
protocol = "tcp"
from_port = 5432
to_port = 5432
cidr_blocks = ["10.0.0.0/8"]"#;
    let https = r#"ip_protocol = "tcp"
from_port = 443
to_port = 443
cidr_ipv4 = "0.0.0.0/0""#;
    for (group, kind, rule) in [
        ("", legacy, outbound.as_str()),
        ("", ingress, https),
        ("", ingress, VPC_PRIVATE),
        ("", legacy, database),
        ("ingress = []\negress = []", ingress, VPC_PRIVATE),
        (
            "",
            "aws_vpc_security_group_egress_rule",
            "ip_protocol = \"-1\"\ncidr_ipv6 = \"::/0\"",
        ),
    ] {
        for sibling in [false, true] {
            let report = attached(group, kind, rule, sibling);
            let rows = report["findings"].as_array().unwrap();
            assert_eq!(rows.len(), 1, "{rule} {report}");
            assert_eq!(rows[0]["rule"], RULE, "{report}");
            assert_eq!(rows[0]["object"], "aws_default_security_group.d");
        }
    }
    let inline = format!("ingress {{\n{SELF}\n}}");
    let before = attached(&inline, ingress, "ip_protocol = var.protocol", true);
    let after = attached(&inline, ingress, VPC_PRIVATE, true);
    assert_eq!(after["findings"].as_array().unwrap().len(), 1);
    let changed = attached(
        &inline,
        ingress,
        &VPC_PRIVATE.replace("10.0.0.0/8", "192.168.0.0/16"),
        true,
    );
    assert_ne!(
        after["findings"][0]["fingerprint"],
        changed["findings"][0]["fingerprint"]
    );
    assert_ne!(
        before["findings"][0]["fingerprint"],
        after["findings"][0]["fingerprint"]
    );
}

#[test]
fn separate_ambiguous_rules_leave_the_default_group_unchecked() {
    for rule in [
        format!("count = 0\n{VPC_PRIVATE}"),
        format!("provider = aws.west\n{VPC_PRIVATE}"),
        format!("for_each = var.sources\n{VPC_PRIVATE}"),
        "ip_protocol = \"-1\"\ncidr_ipv4 = var.cidr".into(),
        "ip_protocol = \"tcp\"\ncidr_ipv4 = \"0.0.0.0/0\"".into(),
        format!("{VPC_PRIVATE}\ncidr_ipv6 = \"::/0\""),
        format!("{VPC_PRIVATE}\nlifecycle {{ ignore_changes = all }}"),
    ] {
        let report = attached("", "aws_vpc_security_group_ingress_rule", &rule, true);
        assert_eq!(report["findings"], json!([]), "{rule} {report}");
        assert_eq!(report["status"], "incomplete", "{rule} {report}");
        assert_eq!(
            report["unchecked"][0]["object"],
            "aws_default_security_group.d"
        );
    }
}

#[test]
fn default_group_needs_a_resolved_module_and_complete_folder() {
    let source = format!("resource aws_default_security_group d {{\negress {{\n{OPEN}\n}}\n}}");
    for child in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        if child {
            std::fs::create_dir(dir.path().join("nested")).unwrap();
            write(
                dir.path(),
                "main.tf",
                "module nested {\n source = \"./nested\"\n count = var.instances\n}",
            );
            write(dir.path(), "nested/group.tf", &source);
        } else {
            write(dir.path(), "group.tf", &source);
            write(
                dir.path(),
                "override.tf",
                "resource aws_default_security_group d { egress = [] }",
            );
        }
        let (_, report) = scan(dir.path(), &["."], "--json");
        assert_eq!(report["findings"], json!([]), "{report}");
        assert_eq!(report["status"], "incomplete", "{report}");
        if child {
            assert!(
                report["unchecked"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(
                        |r| r["object"] == "aws_default_security_group.d" && r["value"] == "module"
                    ),
                "{report}"
            );
        }
    }
}

#[test]
fn never_attributes_an_unresolved_or_unrelated_rule_to_the_default_group() {
    for (target, unknown) in [
        ("aws_security_group.app.id", false),
        ("aws_default_security_group.other.id", false),
        ("var.maybe_default", true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "group.tf",
            "resource aws_default_security_group d {}",
        );
        write(
            dir.path(),
            "other.tf",
            format!(
                "resource aws_default_security_group other {{}}\nresource aws_security_group app {{}}\nresource aws_security_group_rule test {{\n type = \"egress\"\n security_group_id = {target}\n {OPEN}\n}}"
            ),
        );
        let (code, report) = scan(dir.path(), &["group.tf"], "--json");
        assert_eq!(code, 0, "{report}");
        assert_eq!(report["findings"], json!([]));
        assert_eq!(report["status"] == "incomplete", unknown, "{report}");
    }
}
