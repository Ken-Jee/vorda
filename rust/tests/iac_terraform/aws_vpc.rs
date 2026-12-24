use super::{scan, write};
use serde_json::{json, Value};

fn inspect(text: &str) -> Value {
    let d = tempfile::tempdir().unwrap();
    write(d.path(), "main.tf", text);
    let (_, result) = scan(d.path(), &["."], "--json");
    assert_eq!(result["errors"], json!([]), "{text}\n{result}");
    result
}
const ROUTE: &str = r#"resource "aws_route" "peer" {
  route_table_id = aws_route_table.services.id
  destination_cidr_block = "0.0.0.0/0"
  vpc_peering_connection_id = aws_vpc_peering_connection.link.id
}
"#;
const ACL: &str = r#"resource "aws_network_acl_rule" "remote" {
  network_acl_id = aws_network_acl.subnet.id
  rule_number = 100
  rule_action = "allow"
  egress = false
  protocol = "tcp"
  from_port = 3380
  to_port = 3390
  cidr_block = "0.0.0.0/0"
}
"#;

#[test]
fn public_remote_access_and_default_routes_work_in_each_provider_form() {
    for (source, inline, kind, key, rule) in [
        (
            ACL,
            ACL.replace("rule_number", "rule_no")
                .replace("rule_action", "action")
                .replace("  egress = false\n", ""),
            "aws_network_acl",
            "ingress",
            "tf-aws-network-acl-public-admin",
        ),
        (
            ROUTE,
            ROUTE.replace("destination_cidr_block", "cidr_block"),
            "aws_route_table",
            "route",
            "tf-aws-vpc-peering-default-route",
        ),
    ] {
        let items = inline
            .lines()
            .skip(2)
            .take_while(|s| *s != "}")
            .collect::<Vec<_>>()
            .join("\n");
        for (line, text) in [
            (1, source.to_owned()),
            (
                2,
                format!("resource \"{kind}\" \"example\" {{\n  {key} {{\n{items}\n  }}\n}}\n"),
            ),
            (
                2,
                format!("resource \"{kind}\" \"example\" {{\n  {key} = [{{\n{items}\n  }}]\n}}\n"),
            ),
            (
                1,
                source
                    .replace("cidr_block", "ipv6_cidr_block")
                    .replace("0.0.0.0/0", "::/0"),
            ),
        ] {
            let result = inspect(&text);
            let hits = result["findings"].as_array().unwrap();
            assert_eq!(hits.len(), 1, "{text}\n{result}");
            assert_eq!(hits[0]["rule"], rule);
            assert_eq!(hits[0]["line"], line);
        }
    }
}

#[test]
fn network_rules_respect_direction_target_and_restrictions() {
    for source in [
        ACL.replace("allow", "deny"),
        ACL.replace("false", "true"),
        ACL.replace("tcp", "udp"),
        ACL.replace("3390", "3388"),
        ACL.replace("0.0.0.0/0", "10.0.0.0/8"),
        ROUTE.replace("0.0.0.0/0", "10.0.0.0/8"),
        ROUTE.replace("vpc_peering_connection_id", "nat_gateway_id"),
        ACL.replace("  egress", "  count = 0\n  egress"),
    ] {
        assert_eq!(inspect(&source)["findings"], json!([]), "{source}");
    }
    for source in [
        ACL.replace("false", "var.direction"),
        ACL.replace("3380", "var.start"),
        ACL.replace("100", "0"),
        ACL.replace("tcp", "foo"),
        ACL.replace("0.0.0.0/0", "0.0.0.0/00"),
        ACL.replace("allow", "maybe"),
        ROUTE.replace("aws_vpc_peering_connection.link.id", "var.target"),
        ROUTE.replace("0.0.0.0/0", "1.2.3.4/0"),
        ROUTE.replace(
            "  route_table_id",
            "  gateway_id = var.gw\n  route_table_id",
        ),
        ROUTE.replace(
            "  route_table_id",
            "  provider = aws.west\n  route_table_id",
        ),
        format!("{ROUTE}{ROUTE}"),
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
fn public_entries_keep_their_own_location_and_unread_siblings() {
    let text = r#"resource "aws_route_table" "main" {
  route = [
    { cidr_block = "0.0.0.0/0", vpc_peering_connection_id = "pcx-abcdef12", gateway_id = "" },
    { cidr_block = var.network, vpc_peering_connection_id = "pcx-abcdef12" }
  ]
}
"#;
    let result = inspect(text);
    assert_eq!(result["findings"].as_array().unwrap().len(), 1);
    assert_eq!(result["findings"][0]["line"], 3);
    assert!(!result["unchecked"].as_array().unwrap().is_empty());
    for source in [
        text.replace("pcx-abcdef12", "pcx-broken"),
        text.replace("gateway_id = \"\"", "(var.key) = \"\""),
        text.replace("gateway_id = \"\"", "\"cidr_block\" = \"10.0.0.0/8\""),
        text.replace("gateway_id = \"\"", "ipv6_cidr_block = \"::/0\""),
        text.replace(
            "  route =",
            "  route { cidr_block = \"10.0.0.0/8\" }\n  route =",
        ),
    ] {
        let result = inspect(&source);
        assert_eq!(result["findings"], json!([]), "{source}");
        assert!(!result["unchecked"].as_array().unwrap().is_empty());
    }
}

#[test]
fn administrative_ports_include_protocol_numbers_and_all_protocols() {
    for text in [
        ACL.replace("\"tcp\"", "6")
            .replace("3380", "22")
            .replace("3390", "22"),
        ACL.replace("\"tcp\"", "\"-1\"")
            .replace("3380", "0")
            .replace("3390", "0"),
        ACL.replace("  egress = false\n", ""),
    ] {
        assert_eq!(
            inspect(&text)["findings"].as_array().unwrap().len(),
            1,
            "{text}"
        );
    }
}

#[test]
fn network_entries_respect_protocol_defaults_and_rule_order() {
    for protocol in ["\"all\"", "-1", "\"-1\""] {
        let input = ACL.replace("\"tcp\"", protocol);
        assert_eq!(
            inspect(&input)["findings"].as_array().unwrap().len(),
            1,
            "{input}"
        );
    }
    let inline = r#"resource "aws_default_network_acl" "test" {
  default_network_acl_id = aws_vpc.test.default_network_acl_id
  ingress {
    rule_no = 10
    action = "deny"
    protocol = "-1"
    from_port = 0
    to_port = 0
    cidr_block = "0.0.0.0/0"
  }
  ingress {
    rule_no = 20
    action = "allow"
    protocol = "all"
    from_port = 0
    to_port = 0
    cidr_block = "0.0.0.0/0"
  }
}
"#;
    let result = inspect(inline);
    assert_eq!(result["findings"], json!([]), "{result}");
    assert_eq!(result["unchecked"], json!([]), "{result}");
    let reversed = inspect(&inline.replace("rule_no = 10", "rule_no = 30"));
    assert_eq!(reversed["findings"].as_array().unwrap().len(), 1);
    assert_eq!(reversed["findings"][0]["line"], 11);
    let invalid = inspect(&inline.replace("to_port = 0", "to_port = 22"));
    assert_eq!(invalid["findings"], json!([]));
    assert!(!invalid["unchecked"].as_array().unwrap().is_empty());
}

#[test]
fn network_entries_need_a_known_deployment_and_complete_context() {
    for entry in [ACL, ROUTE] {
        for setting in [
            "provider = aws.west",
            "for_each = var.networks",
            "lifecycle {}",
        ] {
            let input = entry.replacen("{\n", &format!("{{\n  {setting}\n"), 1);
            let result = inspect(&input);
            assert_eq!(result["findings"], json!([]), "{input}");
            assert!(!result["unchecked"].as_array().unwrap().is_empty());
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("child")).unwrap();
        write(dir.path(), "child/resource.tf", entry);
        write(
            dir.path(),
            "main.tf",
            "module net {\n source = \"./child\"\n count = var.n\n}",
        );
        let (_, result) = scan(dir.path(), &["."], "--json");
        assert_eq!(result["errors"], json!([]));
        assert_eq!(result["findings"], json!([]));
        assert!(result["unchecked"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["value"] == "module"));
        write(dir.path(), "main.tf", "module net { source = \"./child\" }");
        write(dir.path(), "child/extra.tf.json", "{}");
        let (_, result) = scan(dir.path(), &["."], "--json");
        assert_eq!(result["errors"], json!([]));
        assert_eq!(result["findings"], json!([]));
        assert!(!result["unchecked"].as_array().unwrap().is_empty());
    }
}

fn assert_invalid_entry(input: &str) {
    let result = inspect(input);
    assert_eq!(result["findings"], json!([]), "{input}");
    assert_eq!(result["unchecked"][0]["value"], "rule", "{input}\n{result}");
}

#[test]
fn default_route_tables_need_a_real_peering_target() {
    let peer = r#"resource "aws_default_route_table" "routes" {
  default_route_table_id = aws_vpc.test.default_route_table_id
  route {
    cidr_block = "0.0.0.0/0"
    vpc_peering_connection_id = "pcx-0123456789abcdef0"
  }
}"#;
    assert_eq!(
        inspect(peer)["findings"][0]["rule"],
        "tf-aws-vpc-peering-default-route"
    );
    for input in [
        peer.replace("\"pcx-0123456789abcdef0\"", "aws_vpc.other.id"),
        peer.replace("pcx-0123456789abcdef0", "pcx-0123456789abcdef"),
        peer.replace("  route {", "  lifecycle {}\n  route {"),
        peer.replace("    cidr_block", "    unknown {}\n    cidr_block"),
    ] {
        assert_invalid_entry(&input);
    }
}

#[test]
fn acl_egress_is_out_of_scope_and_invalid_input_is_unchecked() {
    for extra in ["egress {}", "dynamic \"egress\" { for_each = var.rules }"] {
        let result = inspect(&format!(
            "resource \"aws_network_acl\" \"net\" {{\n {extra}\n}}"
        ));
        assert_eq!(result["findings"], json!([]), "{result}");
        assert_eq!(result["unchecked"], json!([]), "{result}");
    }
    for input in [
        ACL.replace("3380", "3391"),
        ACL.replace("3390", "65536"),
        "resource \"aws_network_acl\" \"net\" {\n unknown {}\n}".to_owned(),
        "resource \"aws_network_acl\" \"net\" {\n lifecycle {}\n}".to_owned(),
    ] {
        assert_invalid_entry(&input);
    }
}

fn deny() -> String {
    ACL.replace("\"remote\"", "\"block\"")
        .replace("100", "50")
        .replace("allow", "deny")
}

#[test]
fn standalone_denies_follow_the_acl_number_family_and_ports_across_files() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "allow.tf", ACL);
    for (denial, blocked) in [
        (deny(), true),
        (deny().replace("50", "200"), false),
        (deny().replace("subnet.id", "other.id"), false),
        (
            deny()
                .replace("cidr_block", "ipv6_cidr_block")
                .replace("0.0.0.0/0", "::/0"),
            false,
        ),
        (deny().replace("3380", "3389").replace("3390", "3389"), true),
        (deny().replace("3390", "3388"), false),
        (deny().replace("false", "true"), false),
        (deny().replace("tcp", "udp"), false),
        (deny().replace("tcp", "all"), true),
        (deny().replace("0.0.0.0/0", "10.0.0.0/8"), false),
        (deny().replace("0.0.0.0/0", "0.0.0.0/32"), false),
    ] {
        write(dir.path(), "deny.tf", &denial);
        let (_, result) = scan(dir.path(), &["allow.tf"], "--json");
        assert_eq!(result["errors"], json!([]), "{result}");
        assert_eq!(
            result["findings"].as_array().unwrap().len(),
            usize::from(!blocked),
            "{denial}\n{result}"
        );
    }
}

#[test]
fn standalone_targets_require_a_resolved_match_before_suppressing_a_finding() {
    let input = format!("{ACL}{}", deny());
    for target in [
        r#""acl-12345678""#,
        "aws_default_network_acl.main.id",
        "aws_vpc.main.default_network_acl_id",
    ] {
        let blocked = inspect(&input.replace("aws_network_acl.subnet.id", target));
        assert_eq!(blocked["findings"], json!([]), "{blocked}");
        assert_eq!(blocked["unchecked"], json!([]), "{blocked}");
    }
    for target in [
        r#""subnet""#,
        "aws_default_network_acl.subnet.id",
        "aws_vpc.subnet.default_network_acl_id",
    ] {
        let result = inspect(&format!(
            "{ACL}{}",
            deny().replace("aws_network_acl.subnet.id", target)
        ));
        assert_eq!(result["findings"].as_array().unwrap().len(), 1, "{result}");
        assert_eq!(result["unchecked"], json!([]), "{result}");
    }
    for target in [r#""""#, "aws_network_acl.subnet.arn", "aws_vpc.subnet.id"] {
        let result = inspect(&input.replace("aws_network_acl.subnet.id", target));
        assert_eq!(result["findings"].as_array().unwrap().len(), 1, "{result}");
        assert_eq!(result["unchecked"].as_array().unwrap().len(), 2, "{result}");
    }
    let unresolved = inspect(&input.replace("aws_network_acl.subnet.id", "var.network"));
    assert_eq!(unresolved["findings"].as_array().unwrap().len(), 1);
    assert!(!unresolved["unchecked"].as_array().unwrap().is_empty());
}

#[test]
fn computed_or_conflicting_acl_order_never_proves_a_clean_result() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "allow.tf", ACL);
    for input in [
        deny().replace("50", "100"),
        format!("{}{}", deny(), deny()),
        deny()
            .replace("aws_network_acl.subnet.id", "var.list")
            .replace("50", "var.order"),
        deny().replace("50", "var.order"),
        deny().replace(r#""deny""#, "var.action"),
        deny().replace("3380", "var.port"),
        deny().replace("\"0.0.0.0/0\"", "var.range"),
        deny().replace("aws_network_acl.subnet.id", "var.maybe_same"),
        deny().replace("  rule_number", "  for_each = var.rules\n  rule_number"),
        deny().replace("  rule_number", "  lifecycle {}\n  rule_number"),
    ] {
        write(dir.path(), "deny.tf", &input);
        let (_, result) = scan(dir.path(), &["allow.tf"], "--json");
        assert_eq!(result["errors"], json!([]), "{result}");
        assert_eq!(
            result["findings"].as_array().unwrap().len(),
            1,
            "{input}\n{result}"
        );
        assert!(
            result["unchecked"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["object"] == "aws_network_acl_rule.remote" && r["value"] == "ingress"),
            "{input}\n{result}"
        );
    }
}

#[test]
fn split_denies_and_mixed_port_lists_change_approval_only_when_access_changes() {
    let a = r#"{rule_no=100, action="allow", protocol="tcp", from_port=22, to_port=23, cidr_block="0.0.0.0/0"}"#;
    let d = r#"{rule_no=50, action="deny", protocol="tcp", from_port=22, to_port=22, cidr_block="0.0.0.0/0"}"#;
    let acl = |parts: &[&str]| {
        format!(
            "resource \"aws_network_acl\" \"net\" {{\n ingress = [{}]\n}}",
            parts.join(",\n")
        )
    };
    let telnet = d.replace("50", "40").replace("22", "23");
    let web = d.replace("deny", "allow").replace("22", "443");
    let tied = inspect(&acl(&[a, d, &web, &telnet]));
    assert_eq!(tied["findings"], json!([]));
    assert_eq!(tied["unchecked"][0]["value"], "ingress", "{tied}");
    let blocked = inspect(&acl(&[a, d, &telnet]));
    assert_eq!(blocked["findings"], json!([]), "{blocked}");
    let first_half = d.replace("0.0.0.0/0", "0.0.0.0/1");
    let second_half = d.replace("50", "30").replace("0.0.0.0/0", "128.0.0.0/1");
    assert_eq!(
        inspect(&acl(&[a, &telnet, &first_half, &second_half]))["findings"],
        json!([])
    );
    assert_eq!(
        inspect(&acl(&[a, &telnet, &first_half]))["findings"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let upper_last = second_half.replace("30", "60");
    assert_eq!(
        inspect(&acl(&[a, &telnet, &first_half, &upper_last]))["findings"],
        json!([])
    );
    let left = first_half.replace("/1", "/2");
    let right = upper_last.replace("128.0.0.0/1", "192.0.0.0/2");
    let gap = inspect(&acl(&[a, &telnet, &left, &right]));
    assert_eq!(gap["findings"].as_array().unwrap().len(), 1, "{gap}");
    let v6 = acl(&[a, &second_half, &telnet, &first_half])
        .replace("cidr_block", "ipv6_cidr_block")
        .replace("128.0.0.0", "8000::")
        .replace("0.0.0.0", "::");
    assert_eq!(inspect(&v6)["findings"], json!([]));
    let gap = inspect(&v6.replace("8000::/1", "8000::/2"));
    assert_eq!(gap["findings"].as_array().unwrap().len(), 1);
    for ambiguous in [d.replace("50", "100"), d.replace("50", "var.order")] {
        let result = inspect(&acl(&[a, &ambiguous, &telnet]));
        assert_eq!(result["findings"].as_array().unwrap().len(), 1, "{result}");
        assert!(
            !result["unchecked"].as_array().unwrap().is_empty(),
            "{result}"
        );
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(root, "main.tf", acl(&[a, d]));
    let (code, _) = scan(
        root,
        &["main.tf", "--write-baseline", "baseline.json"],
        "--json",
    );
    assert_eq!(code, 3);
    let path = root.join("baseline.json");
    let mut review: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    review["accepted"][0]["reason"] = "Approved only for the remaining port".into();
    std::fs::write(path, review.to_string()).unwrap();
    for (text, expected) in [(acl(&[d, a]), 0), (acl(&[a]), 3), (acl(&[a, &telnet]), 3)] {
        write(root, "main.tf", text);
        let (code, result) = scan(root, &["main.tf", "--baseline", "baseline.json"], "--json");
        assert_eq!(code, expected, "{result}");
        assert_eq!(result["findings"].as_array().unwrap().len(), 1);
    }
}

#[test]
fn unrelated_rules_do_not_make_public_allows_uncertain() {
    let web = ACL
        .replace("3380", "443")
        .replace("3390", "443")
        .replace("aws_network_acl.subnet.id", "var.id");
    assert_eq!(inspect(&web)["unchecked"], json!([]));
    let expanded = deny()
        .replace("false", "true")
        .replace("  rule_number", "  count = var.n\n  rule_number");
    let result = inspect(&format!("{ACL}{expanded}"));
    assert_eq!(result["findings"].as_array().unwrap().len(), 1);
    assert_eq!(result["unchecked"], json!([]), "{result}");
    let other = deny().replace("deny", "allow").replace("50", "var.order");
    for sibling in [
        other.clone(),
        other.replace("aws_network_acl.subnet.id", "var.id"),
    ] {
        let result = inspect(&format!("{ACL}{sibling}"));
        assert_eq!(result["findings"].as_array().unwrap().len(), 1);
        assert_eq!(result["unchecked"].as_array().unwrap().len(), 1, "{result}");
        assert_eq!(
            result["unchecked"][0]["object"],
            "aws_network_acl_rule.block"
        );
    }
}

#[test]
fn a_tied_ingress_number_can_make_an_admin_deny_uncertain() {
    let web = ACL
        .replace("remote", "web")
        .replace("100", "50")
        .replace("3380", "443")
        .replace("3390", "443");
    for other in [
        web.clone(),
        web.replace("tcp", "udp"),
        web.replace("0.0.0.0/0", "10.0.0.0/8"),
    ] {
        let out = inspect(&format!("{ACL}{}{other}", deny()));
        assert_eq!(out["findings"], json!([]));
        assert!(
            out["unchecked"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["object"] == "aws_network_acl_rule.remote" && r["value"] == "ingress"),
            "{out}"
        );
    }
    for other in [
        web.replace("false", "true"),
        web.replace("50", "51"),
        web.replace("subnet.id", "other.id"),
    ] {
        let out = inspect(&format!("{ACL}{}{other}", deny()));
        assert_eq!(out["unchecked"], json!([]), "{out}");
    }
}

#[test]
fn baseline_tracks_partial_denies_by_range_family_and_exposed_port() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let allow = ACL.replace("3380", "22").replace("3390", "23");
    let half = deny()
        .replace("3380", "22")
        .replace("3390", "22")
        .replace("/0", "/1");
    let lower = half.replace("/1", "/2");
    let upper = half
        .replace(r#""block""#, r#""upper""#)
        .replace("50", "60")
        .replace("0.0.0.0/1", "64.0.0.0/2");
    write(root, "main.tf", format!("{allow}{half}"));
    let (code, _) = scan(
        root,
        &["main.tf", "--write-baseline", "baseline.json"],
        "--json",
    );
    assert_eq!(code, 3);
    let path = root.join("baseline.json");
    let mut review: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    review["accepted"][0]["reason"] = "SSH restricted to half of IPv4".into();
    std::fs::write(path, review.to_string()).unwrap();
    let extra = upper.replace("64.0.0.0/2", "192.0.0.0/2");
    let ipv6 = extra
        .replace("cidr_block", "ipv6_cidr_block")
        .replace("192.0.0.0/2", "8000::/1");
    for (rules, expected) in [
        (format!("{half}{allow}"), 0),
        (format!("{allow}{upper}{lower}"), 0),
        (format!("{allow}{half}{upper}"), 0),
        (format!("{allow}{half}{ipv6}"), 0),
        (format!("{allow}{half}{}", extra.replace("22", "443")), 0),
        (format!("{allow}{half}{}", extra.replace("60", "101")), 0),
        (allow.clone(), 3),
        (format!("{allow}{lower}"), 3),
        (format!("{allow}{half}{extra}"), 3),
        (format!("{allow}{}", half.replace("22", "23")), 3),
        (
            format!("{allow}{}", half.replace("0.0.0.0/1", "128.0.0.0/1")),
            3,
        ),
    ] {
        write(root, "main.tf", &rules);
        let (code, out) = scan(root, &["main.tf", "--baseline", "baseline.json"], "--json");
        assert_eq!(out["findings"].as_array().unwrap().len(), 1, "{out}");
        assert_eq!(out["unchecked"], json!([]), "{out}");
        assert_eq!(code, expected, "{rules}\n{out}");
    }
}

#[test]
fn each_ipv6_allow_uses_only_the_ranges_blocked_before_it() {
    let first = ACL
        .replace("cidr_block", "ipv6_cidr_block")
        .replace("0.0.0.0/0", "::/0");
    let second = first.replace("remote", "later").replace("100", "200");
    let early = deny()
        .replace("cidr_block", "ipv6_cidr_block")
        .replace("0.0.0.0/0", "::/2");
    let between = early
        .replace(r#""block""#, r#""middle""#)
        .replace("50", "150")
        .replace("::/2", "8000::/2");
    let fingerprints = |extra: &str| {
        let out = inspect(&format!("{early}{first}{extra}{second}"));
        assert_eq!(out["unchecked"], json!([]), "{out}");
        assert_eq!(out["findings"].as_array().unwrap().len(), 2, "{out}");
        out["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["fingerprint"].clone())
            .collect::<Vec<_>>()
    };
    let before = fingerprints("");
    let after = fingerprints(&between);
    assert_eq!(before[0], after[0]);
    assert_ne!(before[1], after[1]);
}

#[test]
fn narrower_allows_only_change_approval_where_they_win_before_a_deny() {
    let public = ACL.replace("3380", "22").replace("3390", "23");
    let deny = deny().replace("3380", "22").replace("3390", "22");
    let half = deny.replace("/0", "/1");
    let early = half
        .replace(r#""block""#, r#""exception""#)
        .replace("deny", "allow")
        .replace("50", "40");
    let fingerprint = |rules: &str| {
        let result = inspect(&format!("{rules}{public}"));
        assert_eq!(result["unchecked"], json!([]), "{result}");
        assert_eq!(result["findings"].as_array().unwrap().len(), 1);
        result["findings"][0]["fingerprint"].clone()
    };
    let approved = fingerprint(&half);
    for range in ["0.0.0.0/1", "10.0.0.0/8", "10.0.0.1/32"] {
        let exception = early.replace("0.0.0.0/1", range);
        assert_ne!(
            approved,
            fingerprint(&format!("{half}{exception}")),
            "{range}"
        );
    }
    let late = early.replace("40", "60");
    let outside = early.replace("0.0.0.0/1", "128.0.0.0/1");
    let prior = half.replace("50", "30").replace(r#""block""#, r#""prior""#);
    for rules in [
        format!("{late}{half}"),
        format!("{outside}{half}"),
        format!("{prior}{early}{half}"),
    ] {
        assert_eq!(approved, fingerprint(&rules), "{rules}");
    }
    // Port 22 looks fully denied. Port 23 still produces a public finding.
    assert_ne!(fingerprint(&deny), fingerprint(&format!("{early}{deny}")));
    assert_ne!(
        approved,
        fingerprint(&half.replace("0.0.0.0/1", "64.0.0.0/2"))
    );
    assert_ne!(fingerprint(""), fingerprint(&half.replace("22", "23")));
}

#[test]
fn first_match_openings_merge_and_exclude_already_denied_addresses() {
    let acl = |parts: &[&str]| {
        let ingress = |number: usize, action: &str, cidr: &str| {
            format!(
                r#"ingress {{
  rule_no = {number}
  action = "{action}"
  protocol = "tcp"
  from_port = 22
  to_port = 22
  ipv6_cidr_block = "{cidr}"
}}
"#
            )
        };
        let mut body = String::new();
        for (n, part) in parts.iter().enumerate() {
            let (action, cidr) = part.split_once(' ').unwrap();
            body.push_str(&ingress(n + 1, action, cidr));
        }
        body.push_str(&ingress(100, "allow", "::/0"));
        let result = inspect(&format!(
            "resource \"aws_network_acl\" \"net\" {{\n{body}}}"
        ));
        assert_eq!(result["unchecked"], json!([]), "{result}");
        result["findings"][0]["fingerprint"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let base = acl(&["deny ::/1"]);
    let opened = acl(&["allow ::/1", "deny ::/1"]);
    assert_ne!(base, opened);
    assert_eq!(opened, acl(&["allow 4000::/2", "allow ::/2", "deny ::/1"]));
    assert_eq!(base, acl(&["deny ::/1", "allow ::/1", "deny ::/1"]));
    let clipped = acl(&["deny ::/2", "allow ::/1", "deny ::/1"]);
    assert_ne!(base, clipped);
    assert_ne!(opened, clipped);
    assert_eq!(clipped, acl(&["allow 4000::/2", "deny ::/1"]));
}

#[test]
fn unreadable_narrow_allow_leaves_an_unchecked_row_beside_an_approval() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let half = deny().replace("/0", "/1");
    let earlier = half
        .replace(r#""block""#, r#""earlier""#)
        .replace("deny", "allow")
        .replace("50", "40");
    write(root, "main.tf", format!("{half}{ACL}"));
    let (code, _) = scan(
        root,
        &["main.tf", "--write-baseline", "baseline.json"],
        "--json",
    );
    assert_eq!(code, 3);
    let path = root.join("baseline.json");
    let mut baseline: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    baseline["accepted"][0]["reason"] = "Reviewed with the first half denied".into();
    std::fs::write(path, baseline.to_string()).unwrap();

    for (allow, field) in [
        (earlier.replace("3380", r#""3380""#), "rule"),
        (earlier.replace("3380", "var.port"), "rule"),
        (earlier.replace(r#""tcp""#, "var.protocol"), "rule"),
        (
            earlier.replace("aws_network_acl.subnet.id", "var.list"),
            "ingress",
        ),
    ] {
        write(root, "main.tf", format!("{allow}{half}{ACL}"));
        let (code, out) = scan(root, &["main.tf", "--baseline", "baseline.json"], "--json");
        assert_eq!(code, 0, "{out}");
        assert_eq!(out["findings"][0]["accepted"], true, "{out}");
        assert_eq!(out["unchecked"].as_array().unwrap().len(), 1, "{out}");
        assert_eq!(
            out["unchecked"][0]["object"],
            "aws_network_acl_rule.earlier"
        );
        assert_eq!(out["unchecked"][0]["value"], field);
    }
}

#[test]
fn approval_tracks_disjoint_openings_and_clips_wider_allows() {
    let entry = |name: &str, n: u32, action: &str, cidr: &str| {
        ACL.replace("remote", name)
            .replace("100", &n.to_string())
            .replace("allow", action)
            .replace("0.0.0.0/0", cidr)
    };
    let fingerprint = |rules: &str| {
        let out = inspect(&format!("{rules}{ACL}"));
        assert_eq!(out["unchecked"], json!([]), "{out}");
        assert_eq!(out["findings"].as_array().unwrap().len(), 1);
        out["findings"][0]["fingerprint"].clone()
    };
    let wide = entry("wide", 30, "allow", "10.0.0.0/8");
    let small = entry("small", 50, "deny", "10.1.0.0/16");
    let end = entry("end", 50, "deny", "10.0.0.0/8");
    let left = entry("left", 30, "allow", "10.0.0.0/16");
    let right = entry("right", 40, "allow", "10.2.0.0/16");
    assert_ne!(
        fingerprint(&format!("{left}{end}")),
        fingerprint(&format!("{left}{right}{end}"))
    );
    assert_ne!(fingerprint(&small), fingerprint(&format!("{wide}{small}")));
    let upper = entry("upper", 20, "deny", "10.128.0.0/9");
    let lower = entry("lower", 30, "allow", "10.0.0.0/9");
    let clipped = fingerprint(&format!("{upper}{wide}{end}"));
    assert_ne!(clipped, fingerprint(&end));
    assert_eq!(clipped, fingerprint(&format!("{lower}{end}")));
}

#[test]
fn approval_hash_preserves_the_range_after_a_full_batch() {
    let mut rules = ACL.replace("rule_number = 100", "rule_number = 200");
    for i in 0..129 {
        rules.push_str(
            &deny()
                .replace("50", &(i + 1).to_string())
                .replace(r#""block""#, &format!(r#""block{i}""#))
                .replace(
                    "0.0.0.0/0",
                    &format!("10.0.{}.{}/32", i / 128, 2 * (i % 128)),
                ),
        );
    }
    let out = inspect(&rules);
    assert_eq!(out["unchecked"], json!([]), "{out}");
    // Fixed reference from hashing the 129 ordered endpoint pairs without batching.
    assert_eq!(out["findings"][0]["fingerprint"], "sha256:5ce839f7bcff263b");
}
