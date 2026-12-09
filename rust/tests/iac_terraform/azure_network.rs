use super::{assert_unchecked, scan, write};
use serde_json::{json, Value};

const STANDALONE: &str = "azurerm_network_security_rule.rule";
const NSG_RULE: &str = "tf-azure-nsg-sensitive-port-open";

#[derive(Clone, Copy, Debug)]
enum Outcome {
    /// A finding whose line is the given setting's line.
    Open(&'static str),
    /// A finding on the given setting that spans the whole resource.
    OpenBlock(&'static str),
    Clean,
    Unchecked(&'static str),
}

use Outcome::{Clean, Open, OpenBlock, Unchecked};

const DEFAULTS: [(&str, &str); 5] = [
    ("direction", r#""Inbound""#),
    ("access", r#""Allow""#),
    ("protocol", r#""Tcp""#),
    ("destination_port_range", r#""3389""#),
    ("source_address_prefix", r#""*""#),
];

/// Network security rule settings: the defaults (an inbound TCP 3389 allow from `*`), with
/// each override replacing a default of the same key (`None` removes it) or adding a setting.
fn settings(overrides: &[(&str, Option<&str>)]) -> Vec<(String, String)> {
    let mut rows: Vec<(String, String)> = DEFAULTS
        .iter()
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect();
    for &(key, value) in overrides {
        rows.retain(|(existing, _)| existing != key);
        if let Some(value) = value {
            rows.push((key.to_string(), value.to_string()));
        }
    }
    rows
}

fn run(text: &str) -> (i32, Value) {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "main.tf", text);
    let (exit, result) = scan(dir.path(), &["main.tf"], "--json");
    assert_eq!(result["errors"], json!([]), "{text}\n{result}");
    (exit, result)
}

fn line_of(text: &str, key: &str) -> usize {
    text.lines()
        .position(|line| line.trim_start().starts_with(&format!("{key} ")))
        .unwrap_or_else(|| panic!("{key} not in\n{text}"))
        + 1
}

fn expect(text: &str, object: &str, rule: &str, outcome: Outcome) {
    let (exit, result) = run(text);
    match outcome {
        Open(key) | OpenBlock(key) => {
            assert_eq!(exit, 3, "{text}\n{result}");
            assert_unchecked(&result, &[]);
            let rows = result["findings"].as_array().unwrap();
            assert_eq!(rows.len(), 1, "{text}\n{result}");
            assert_eq!(rows[0]["rule"], rule, "{text}\n{result}");
            assert_eq!(rows[0]["object"], object, "{text}\n{result}");
            assert_eq!(rows[0]["attribute"], key, "{text}\n{result}");
            let line = match outcome {
                OpenBlock(_) => 1,
                _ => line_of(text, key),
            };
            assert_eq!(rows[0]["line"], line, "{text}\n{result}");
            assert_eq!(rows[0]["severity"], "high", "{text}\n{result}");
        }
        Clean => {
            assert_eq!(
                (exit, result["status"].as_str()),
                (0, Some("no-issues-found")),
                "{text}\n{result}"
            );
            assert_eq!(result["findings"], json!([]), "{text}\n{result}");
        }
        Unchecked(key) => {
            assert_eq!(
                (exit, result["status"].as_str()),
                (0, Some("incomplete")),
                "{text}\n{result}"
            );
            assert_eq!(result["findings"], json!([]), "{text}\n{result}");
            assert_unchecked(&result, &[(object, key)]);
            assert!(result["unchecked"][0]["reason"].is_string(), "{result}");
        }
    }
}

fn standalone(overrides: &[(&str, Option<&str>)]) -> String {
    let body: String = settings(overrides)
        .iter()
        .map(|(key, value)| format!("  {key} = {value}\n"))
        .collect();
    format!(
        "resource \"azurerm_network_security_rule\" \"rule\" {{\n  name = \"r\"\n  priority = 100\n{body}  resource_group_name = \"rg\"\n  network_security_group_name = \"nsg\"\n}}\n"
    )
}

fn inline(overrides: &[(&str, Option<&str>)]) -> String {
    let body: String = settings(overrides)
        .iter()
        .map(|(key, value)| format!("    {key} = {value}\n"))
        .collect();
    format!(
        "resource \"azurerm_network_security_group\" \"nsg\" {{\n  name = \"nsg\"\n  location = \"westus\"\n  resource_group_name = \"rg\"\n\n  security_rule {{\n    name = \"r\"\n    priority = 100\n{body}  }}\n}}\n"
    )
}

/// Every case runs as a standalone rule and as an inline `security_rule` block.
type Case<'a> = (&'a [(&'a str, Option<&'a str>)], Outcome);

fn cases(cases: &[Case<'_>]) {
    for &(overrides, outcome) in cases {
        expect(&standalone(overrides), STANDALONE, NSG_RULE, outcome);
        expect(
            &inline(overrides),
            "azurerm_network_security_group.nsg.security_rule",
            NSG_RULE,
            outcome,
        );
    }
}

const PORT: Outcome = Open("destination_port_range");

#[test]
fn internet_sources_open_a_sensitive_port() {
    let src = "source_address_prefix";
    cases(&[
        (&[], PORT),
        (&[(src, Some(r#""Internet""#))], PORT),
        (&[(src, Some(r#""internet""#))], PORT),
        (&[(src, Some(r#""INTERNET""#))], PORT),
        (&[(src, Some(r#""0.0.0.0/0""#))], PORT),
        (&[(src, Some(r#""34.15.11.3/0""#))], PORT),
        (&[(src, Some(r#""::/0""#))], PORT),
        (&[(src, Some(r#"("*")"#))], PORT),
        // Narrower sources never reach the whole internet.
        (&[(src, Some(r#""10.0.0.0/8""#))], Clean),
        (&[(src, Some(r#""203.0.113.7""#))], Clean),
        (&[(src, Some(r#""203.0.113.0/24""#))], Clean),
        (&[(src, Some(r#""0.0.0.0/1""#))], PORT),
        (&[(src, Some(r#""128.0.0.0/1""#))], PORT),
        (&[(src, Some(r#""64.0.0.0/7""#))], PORT),
        (&[(src, Some(r#""2000::/3""#))], PORT),
        (&[(src, Some(r#""64.0.0.0/8""#))], Clean),
        (&[(src, Some(r#""2000::/4""#))], Clean),
        (&[(src, Some(r#""VirtualNetwork""#))], Clean),
        (&[(src, Some(r#""AzureLoadBalancer""#))], Clean),
        (&[(src, Some(r#""AzureCloud.WestUS""#))], Clean),
        (&[(src, Some(r#""2001:db8::/32""#))], Clean),
        // Unclear meaning stays unchecked rather than guessed.
        (&[(src, Some(r#""0.0.0.0""#))], Unchecked(src)),
        (&[(src, Some(r#""/0""#))], Unchecked(src)),
        (&[(src, Some(r#""any""#))], Unchecked(src)),
        (&[(src, Some(r#""Any""#))], Unchecked(src)),
        (&[(src, Some(r#""10.0.0.0/33""#))], Unchecked(src)),
        (&[(src, Some(r#""10.0.0.0/08""#))], Unchecked(src)),
        (&[(src, Some(r#""10.0.0.0/""#))], Unchecked(src)),
        (&[(src, Some(r#""300.1.1.1/0""#))], Unchecked(src)),
        (&[(src, Some(r#""my source""#))], Unchecked(src)),
        (&[(src, Some("var.source"))], Unchecked(src)),
        (&[(src, Some(r#""${var.source}""#))], Unchecked(src)),
        (&[(src, None)], Unchecked(src)),
    ]);
}

#[test]
fn source_lists_and_application_security_groups() {
    let src = "source_address_prefix";
    let list = "source_address_prefixes";
    cases(&[
        (&[(src, None), (list, Some(r#"["10.0.0.0/8", "*"]"#))], PORT),
        (&[(src, None), (list, Some(r#"["Internet"]"#))], PORT),
        (
            &[
                (src, None),
                (list, Some(r#"["10.0.0.0/8", "192.168.0.0/16"]"#)),
            ],
            Clean,
        ),
        (
            &[(src, None), (list, Some(r#"["10.0.0.0/8", var.x]"#))],
            Unchecked(src),
        ),
        (&[(src, None), (list, Some("var.sources"))], Unchecked(list)),
        (
            &[(src, None), (list, Some(r#"["10.0.0.0/8", "any"]"#))],
            Unchecked(src),
        ),
        // A narrow list settles the rule even with a computed sibling setting it never needs.
        (
            &[
                (src, None),
                (list, Some(r#"["10.0.0.0/8"]"#)),
                ("destination_port_range", Some("var.port")),
            ],
            Clean,
        ),
        (
            &[
                (src, None),
                (
                    "source_application_security_group_ids",
                    Some("[azurerm_application_security_group.a.id]"),
                ),
            ],
            Clean,
        ),
        (
            &[(
                "source_application_security_group_ids",
                Some("[azurerm_application_security_group.a.id]"),
            )],
            Unchecked(src),
        ),
        (&[(list, Some(r#"["*"]"#))], Unchecked(src)),
    ]);
}

#[test]
fn ports_ranges_lists_and_protocols() {
    let port = "destination_port_range";
    let ports = "destination_port_ranges";
    let proto = "protocol";
    cases(&[
        (&[(port, Some(r#""22""#))], PORT),
        (&[(port, Some(r#""3388-3390""#))], PORT),
        (&[(port, Some(r#""1-65535""#))], PORT),
        (&[(port, Some(r#""0-65535""#))], PORT),
        (&[(port, Some(r#""*""#))], PORT),
        (&[(port, Some(r#""1433""#))], PORT),
        (&[(port, Some(r#""5432""#))], PORT),
        (&[(port, Some(r#""445""#))], PORT),
        (&[(port, Some(r#""6379""#))], PORT),
        (&[(port, Some(r#""27017""#))], PORT),
        (&[(port, Some(r#""5985-5986""#))], PORT),
        (&[(port, Some(r#""3387, 3389 , 3391 ""#))], PORT),
        (&[(port, Some(r#""111-211, 2000-4430""#))], PORT),
        (&[(port, Some(r#""443""#))], Clean),
        (&[(port, Some(r#""80""#))], Clean),
        (&[(port, Some(r#""25""#))], Clean),
        (&[(port, Some(r#""53""#))], Clean),
        (&[(port, Some(r#""8080-8090""#))], Clean),
        (&[(port, Some(r#""3390-3399""#))], Clean),
        (&[(port, Some(r#""80, 443""#))], Clean),
        (&[(port, Some(r#""3390-3388""#))], Unchecked(port)),
        (&[(port, Some(r#""65536""#))], Unchecked(port)),
        (&[(port, Some(r#""03389""#))], Unchecked(port)),
        (&[(port, Some(r#""3389-""#))], Unchecked(port)),
        (&[(port, Some(r#""rdp""#))], Unchecked(port)),
        (&[(port, Some(r#""""#))], Unchecked(port)),
        (&[(port, Some("var.port"))], Unchecked(port)),
        (&[(port, Some("3389"))], PORT),
        (&[(port, Some("(\"22\")"))], PORT),
        (&[(port, Some("443"))], Clean),
        (&[(port, Some("70000"))], Unchecked(port)),
        (&[(port, None)], Unchecked(port)),
        (
            &[(port, None), (ports, Some(r#"["443", "3389"]"#))],
            Open(ports),
        ),
        (&[(port, None), (ports, Some(r#"["80", "443"]"#))], Clean),
        (
            &[(port, None), (ports, Some(r#"["443", var.p]"#))],
            Unchecked(ports),
        ),
        (&[(port, None), (ports, Some("[]"))], Unchecked(ports)),
        (&[(ports, Some(r#"["443"]"#))], Unchecked(port)),
        (&[(proto, Some(r#""TCP""#))], PORT),
        (&[(proto, Some(r#""tcp""#))], PORT),
        (&[(proto, Some(r#""*""#))], PORT),
        (&[(proto, Some(r#""Udp""#))], Clean),
        (
            &[(proto, Some(r#""Udp""#)), (port, Some(r#""2000-5000""#))],
            Clean,
        ),
        (
            &[(proto, Some(r#""Udp""#)), (port, Some(r#""11211""#))],
            PORT,
        ),
        (
            &[(proto, Some(r#""Udp""#)), (port, Some(r#""1434""#))],
            PORT,
        ),
        (&[(proto, Some(r#""Udp""#)), (port, Some(r#""69""#))], PORT),
        (&[(proto, Some(r#""Udp""#)), (port, Some(r#""22""#))], Clean),
        (&[(proto, Some(r#""UDP""#)), (port, Some(r#""161""#))], PORT),
        (
            &[(proto, Some(r#""Udp""#)), (port, Some(r#""23,245""#))],
            Clean,
        ),
        (&[(proto, Some(r#""Icmp""#))], Clean),
        (&[(proto, Some(r#""Esp""#))], Clean),
        (&[(proto, Some(r#""Ah""#))], Clean),
        (&[(proto, Some(r#""Gre""#))], Unchecked(proto)),
        (&[(proto, Some("var.protocol"))], Unchecked(proto)),
        // A literal non-sensitive port settles the rule even when the source is computed.
        (
            &[
                (port, Some(r#""443""#)),
                ("source_address_prefix", Some("var.s")),
            ],
            Clean,
        ),
    ]);
}

#[test]
fn direction_and_access() {
    cases(&[
        (&[("direction", Some(r#""Outbound""#))], Clean),
        (&[("direction", Some(r#""inbound""#))], PORT),
        (&[("access", Some(r#""Deny""#))], Clean),
        (&[("access", Some(r#""ALLOW""#))], PORT),
        (&[("direction", Some("var.d"))], Unchecked("direction")),
        (&[("direction", None)], Unchecked("direction")),
        (&[("direction", Some(r#""Both""#))], Unchecked("direction")),
        (&[("access", Some("var.a"))], Unchecked("access")),
        (&[("access", None)], Unchecked("access")),
        // Deny and outbound settle the rule whatever else it says.
        (
            &[
                ("access", Some(r#""Deny""#)),
                ("source_address_prefix", Some("var.s")),
            ],
            Clean,
        ),
    ]);
}

#[test]
fn group_shapes_provider_and_expansion() {
    let rule = standalone(&[]);
    // Rules written as an attribute list are not read.
    expect(
        "resource \"azurerm_network_security_group\" \"nsg\" {\n  name = \"nsg\"\n  security_rule = []\n}\n",
        "azurerm_network_security_group.nsg",
        NSG_RULE,
        Unchecked("security_rule"),
    );
    // A group with no rules allows nothing.
    expect(
        "resource \"azurerm_network_security_group\" \"nsg\" {\n  name = \"nsg\"\n}\n",
        "azurerm_network_security_group.nsg",
        NSG_RULE,
        Clean,
    );
    expect(
        &rule.replace("  name = \"r\"\n", "  name = \"r\"\n  count = 2\n"),
        STANDALONE,
        NSG_RULE,
        Unchecked("count"),
    );
    expect(
        &rule.replace(
            "  name = \"r\"\n",
            "  name = \"r\"\n  for_each = toset([\"a\"])\n",
        ),
        STANDALONE,
        NSG_RULE,
        Unchecked("for_each"),
    );
    for provider in ["azurerm", "azurerm.west", "(azurerm.west)"] {
        expect(
            &rule.replace(
                "  name = \"r\"\n",
                &format!("  name = \"r\"\n  provider = {provider}\n"),
            ),
            STANDALONE,
            NSG_RULE,
            PORT,
        );
    }
    for provider in ["other.west", "azurerm.west.x", "var.p"] {
        expect(
            &rule.replace(
                "  name = \"r\"\n",
                &format!("  name = \"r\"\n  provider = {provider}\n"),
            ),
            STANDALONE,
            NSG_RULE,
            Unchecked("provider"),
        );
    }
    let hashicorp = "terraform {\n  required_providers {\n    azurerm = { source = \"hashicorp/azurerm\", version = \"~> 4.0\" }\n  }\n}\n";
    let (_, result) = run(&format!("{hashicorp}{rule}"));
    assert_eq!(result["findings"].as_array().unwrap().len(), 1, "{result}");
    let fork = "terraform {\n  required_providers {\n    azurerm = { source = \"example/azurerm\" }\n  }\n}\n";
    let (exit, result) = run(&format!("{fork}{rule}"));
    assert_eq!(exit, 0, "{result}");
    assert_eq!(result["findings"], json!([]), "{result}");
    assert!(
        result["unchecked"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["object"] == STANDALONE && row["value"] == "provider"),
        "{result}"
    );
}

#[test]
fn inline_rules_are_each_reported_and_dynamic_blocks_stay_unchecked() {
    let text = "resource \"azurerm_network_security_group\" \"nsg\" {\n  name = \"nsg\"\n\n  security_rule {\n    direction = \"Inbound\"\n    access = \"Allow\"\n    protocol = \"Tcp\"\n    destination_port_range = \"22\"\n    source_address_prefix = \"*\"\n  }\n\n  security_rule {\n    direction = \"Inbound\"\n    access = \"Allow\"\n    protocol = \"Tcp\"\n    destination_port_range = \"443\"\n    source_address_prefix = \"*\"\n  }\n\n  security_rule {\n    direction = \"Inbound\"\n    access = \"Allow\"\n    protocol = \"*\"\n    destination_port_range = \"*\"\n    source_address_prefix = \"Internet\"\n  }\n}\n";
    let (exit, result) = run(text);
    assert_eq!(exit, 3, "{result}");
    let lines: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["line"].as_u64().unwrap())
        .collect();
    assert_eq!(lines, [8, 24], "{result}");
    assert_unchecked(&result, &[]);
    // Fingerprints name the exposed services, so the two findings differ.
    assert_ne!(
        result["findings"][0]["fingerprint"],
        result["findings"][1]["fingerprint"]
    );

    let dynamic = "resource \"azurerm_network_security_group\" \"nsg\" {\n  name = \"nsg\"\n  dynamic \"security_rule\" {\n    for_each = var.rules\n    content {\n      direction = \"Inbound\"\n    }\n  }\n}\n";
    let (exit, result) = run(dynamic);
    assert_eq!(exit, 0, "{result}");
    assert_eq!(result["findings"], json!([]), "{result}");
    assert!(
        result["unchecked"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["object"] == "azurerm_network_security_group.nsg.dynamic.security_rule"),
        "{result}"
    );
}

const FIREWALLS: [&str; 7] = [
    "azurerm_mssql_firewall_rule",
    "azurerm_sql_firewall_rule",
    "azurerm_mariadb_firewall_rule",
    "azurerm_mysql_firewall_rule",
    "azurerm_mysql_flexible_server_firewall_rule",
    "azurerm_postgresql_firewall_rule",
    "azurerm_postgresql_flexible_server_firewall_rule",
];

fn firewall(kind: &str, start: &str, end: &str) -> String {
    format!(
        "resource \"{kind}\" \"fw\" {{\n  name = \"fw\"\n  server_name = \"db\"\n  start_ip_address = {start}\n  end_ip_address = {end}\n}}\n"
    )
}

#[test]
fn database_firewall_ranges() {
    let start = "start_ip_address";
    let cases: &[(&str, &str, Option<&str>, Outcome)] = &[
        (
            r#""0.0.0.0""#,
            r#""255.255.255.255""#,
            Some("tf-azure-db-firewall-any-ip"),
            OpenBlock(start),
        ),
        (
            r#""0.0.0.0""#,
            r#""0.0.0.0""#,
            Some("tf-azure-db-firewall-azure-services"),
            Open(start),
        ),
        (
            r#""0.0.0.0""#,
            r#""10.0.27.62""#,
            Some("tf-azure-db-firewall-wide-public-range"),
            Open(start),
        ),
        (
            r#""10.0.17.62""#,
            r#""255.255.255.255""#,
            Some("tf-azure-db-firewall-wide-public-range"),
            Open(start),
        ),
        (
            r#""1.0.0.0""#,
            r#""1.0.255.255""#,
            Some("tf-azure-db-firewall-wide-public-range"),
            Open(start),
        ),
        // Under a /16 of public space, or only private space: not wide.
        (r#""1.0.0.0""#, r#""1.0.255.254""#, None, Clean),
        (r#""203.0.113.7""#, r#""203.0.113.7""#, None, Clean),
        (r#""10.0.17.62""#, r#""10.0.27.62""#, None, Clean),
        (r#""10.0.0.0""#, r#""10.255.255.255""#, None, Clean),
        (r#""172.16.0.0""#, r#""172.31.255.255""#, None, Clean),
        (r#""224.0.0.0""#, r#""255.255.255.255""#, None, Clean),
        (r#""0.0.0.0""#, r#""0.255.255.255""#, None, Clean),
        (r#""10.0.0.2""#, r#""10.0.0.1""#, None, Unchecked(start)),
        (r#""10.0.0""#, r#""10.0.0.1""#, None, Unchecked(start)),
        ("var.start", r#""10.0.0.1""#, None, Unchecked(start)),
        (
            r#""10.0.0.1""#,
            "var.end",
            None,
            Unchecked("end_ip_address"),
        ),
        (r#""::""#, r#""::1""#, None, Unchecked(start)),
    ];
    for kind in FIREWALLS {
        for &(from, to, rule, outcome) in cases {
            let text = firewall(kind, from, to);
            expect(&text, &format!("{kind}.fw"), rule.unwrap_or(""), outcome);
        }
    }
}

#[test]
fn any_ip_firewall_finding_spans_the_resource() {
    let text = firewall(
        "azurerm_mssql_firewall_rule",
        r#""0.0.0.0""#,
        r#""255.255.255.255""#,
    );
    let (_, result) = run(&text);
    assert_eq!(result["findings"][0]["line"], 1, "{result}");
    assert_eq!(result["findings"][0]["end_line"], 6, "{result}");
    let text = firewall(
        "azurerm_mssql_firewall_rule",
        r#""0.0.0.0""#,
        r#""0.0.0.0""#,
    );
    let (_, result) = run(&text);
    assert_eq!(result["findings"][0]["line"], 4, "{result}");
    assert_eq!(result["findings"][0]["end_line"], 4, "{result}");
}

#[test]
fn sarif_lists_the_azure_rules() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "main.tf", standalone(&[]));
    let (_, sarif) = scan(dir.path(), &["main.tf"], "--sarif");
    let ids: Vec<_> = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|rule| rule["id"].as_str().unwrap().to_owned())
        .collect();
    for id in [
        NSG_RULE,
        "tf-azure-db-firewall-any-ip",
        "tf-azure-db-firewall-azure-services",
        "tf-azure-db-firewall-wide-public-range",
    ] {
        assert!(ids.iter().any(|known| known == id), "{id} {ids:?}");
    }
}
