use super::{assert_unchecked, scan, write};
use serde_json::{json, Value};

const HTTP: &str = "tf-azure-app-http-allowed";
const FTP: &str = "tf-azure-app-ftp-allowed";
const TLS: &str = "tf-azure-tls-below-1-2";
const PLAIN: &str = "tf-azure-plaintext-allowed";

const LEGACY_SITES: [&str; 4] = [
    "azurerm_app_service",
    "azurerm_app_service_slot",
    "azurerm_function_app",
    "azurerm_function_app_slot",
];
const SITES: [&str; 8] = [
    "azurerm_linux_web_app",
    "azurerm_linux_web_app_slot",
    "azurerm_windows_web_app",
    "azurerm_windows_web_app_slot",
    "azurerm_linux_function_app",
    "azurerm_linux_function_app_slot",
    "azurerm_windows_function_app",
    "azurerm_windows_function_app_slot",
];

fn run(text: &str) -> (i32, Value) {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "main.tf", text);
    let (exit, result) = scan(dir.path(), &["main.tf"], "--json");
    assert_eq!(result["errors"], json!([]), "{text}\n{result}");
    (exit, result)
}

/// The 1-based line of the first setting named `key`.
fn line_of(text: &str, key: &str) -> usize {
    text.lines()
        .position(|line| line.trim_start().starts_with(&format!("{key} ")))
        .unwrap_or_else(|| panic!("{key} not in\n{text}"))
        + 1
}

/// Asserts the exact findings, as (rule, attribute, line) with line 0 for the resource's
/// first line, and the exact unchecked rows as (object, value).
fn expect(text: &str, findings: &[(&str, &str)], unchecked: &[(&str, &str)]) {
    let (exit, result) = run(text);
    let mut expected: Vec<(String, String, usize)> = findings
        .iter()
        .map(|&(rule, key)| {
            let (key, line) = match key.strip_prefix('@') {
                Some(key) => (key, 1),
                None => (key, line_of(text, key)),
            };
            (rule.to_owned(), key.to_owned(), line)
        })
        .collect();
    let mut actual: Vec<(String, String, usize)> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            assert_eq!(row["severity"], "high", "{text}\n{result}");
            (
                row["rule"].as_str().unwrap().to_owned(),
                row["attribute"].as_str().unwrap().to_owned(),
                row["line"].as_u64().unwrap() as usize,
            )
        })
        .collect();
    expected.sort();
    actual.sort();
    assert_eq!(actual, expected, "{text}\n{result}");
    assert_unchecked(&result, unchecked);
    let status = match (findings.is_empty(), unchecked.is_empty()) {
        (false, _) => "issues-found",
        (true, true) => "no-issues-found",
        (true, false) => "incomplete",
    };
    assert_eq!(
        (exit, result["status"].as_str().unwrap()),
        (if findings.is_empty() { 0 } else { 3 }, status),
        "{text}\n{result}"
    );
}

/// A site resource named `app` with top-level `top` settings and, when given, one
/// `site_config` block holding `config`.
fn site(kind: &str, top: &str, config: Option<&str>) -> String {
    let config = config
        .map(|config| format!("  site_config {{\n    {config}\n  }}\n"))
        .unwrap_or_default();
    format!("resource \"{kind}\" \"app\" {{\n  name = \"a\"\n  {top}\n{config}}}\n")
}

fn object(kind: &str) -> String {
    format!("{kind}.app")
}

#[test]
fn https_only_false_or_left_out_accepts_http_on_every_site_type() {
    for kind in SITES {
        let object = object(kind);
        expect(
            &site(kind, "https_only = false", Some("")),
            &[(HTTP, "https_only")],
            &[],
        );
        expect(
            &site(kind, "https_only = \"false\"", Some("")),
            &[(HTTP, "https_only")],
            &[],
        );
        expect(&site(kind, "", Some("")), &[(HTTP, "@https_only")], &[]);
        expect(&site(kind, "https_only = true", Some("")), &[], &[]);
        expect(&site(kind, "https_only = (true)", Some("")), &[], &[]);
        expect(
            &site(kind, "https_only = var.https", Some("")),
            &[],
            &[(&object, "https_only")],
        );
    }
    for kind in LEGACY_SITES {
        let ftps = Some("ftps_state = \"Disabled\"");
        expect(
            &site(kind, "https_only = false", ftps),
            &[(HTTP, "https_only")],
            &[],
        );
        expect(&site(kind, "", ftps), &[(HTTP, "@https_only")], &[]);
        expect(&site(kind, "https_only = true", ftps), &[], &[]);
    }
}

#[test]
fn site_minimum_tls_below_1_2_is_reported_as_string_or_number() {
    let cases: [(&str, bool); 8] = [
        ("\"1.0\"", true),
        ("\"1.1\"", true),
        ("1.1", true),
        ("(\"1.1\")", true),
        ("\"1.2\"", false),
        ("1.2", false),
        ("\"1.3\"", false),
        ("1.3", false),
    ];
    for (value, weak) in cases {
        for kind in SITES {
            for key in ["minimum_tls_version", "scm_minimum_tls_version"] {
                let text = site(kind, "https_only = true", Some(&format!("{key} = {value}")));
                let findings: &[(&str, &str)] = if weak { &[(TLS, key)] } else { &[] };
                expect(&text, findings, &[]);
            }
        }
        for kind in LEGACY_SITES {
            let text = site(
                kind,
                "https_only = true",
                Some(&format!(
                    "ftps_state = \"FtpsOnly\"\n    min_tls_version = {value}"
                )),
            );
            let findings: &[(&str, &str)] = if weak {
                &[(TLS, "min_tls_version")]
            } else {
                &[]
            };
            expect(&text, findings, &[]);
        }
    }
}

#[test]
fn unreadable_or_invalid_minimum_tls_is_unchecked() {
    // `1.0` converts to the string "1", which the provider rejects; "1.4", lower case and
    // the storage spelling are not site values either.
    for value in [
        "1.0",
        "1",
        "\"1.4\"",
        "\"TLS1_1\"",
        "var.tls",
        "\"${var.tls}\"",
    ] {
        let text = site(
            "azurerm_linux_web_app",
            "https_only = true",
            Some(&format!("minimum_tls_version = {value}")),
        );
        expect(
            &text,
            &[],
            &[("azurerm_linux_web_app.app", "minimum_tls_version")],
        );
    }
}

#[test]
fn ftp_is_reported_only_when_explicitly_all_allowed() {
    for kind in SITES.iter().chain(&LEGACY_SITES) {
        let object = object(kind);
        expect(
            &site(
                kind,
                "https_only = true",
                Some("ftps_state = \"AllAllowed\""),
            ),
            &[(FTP, "ftps_state")],
            &[],
        );
        for clean in ["\"FtpsOnly\"", "\"Disabled\""] {
            expect(
                &site(
                    kind,
                    "https_only = true",
                    Some(&format!("ftps_state = {clean}")),
                ),
                &[],
                &[],
            );
        }
        for unclear in ["\"allallowed\"", "var.ftps", "\"Ftps\""] {
            expect(
                &site(
                    kind,
                    "https_only = true",
                    Some(&format!("ftps_state = {unclear}")),
                ),
                &[],
                &[(&object, "ftps_state")],
            );
        }
    }
    // Left out: the newer resources default to Disabled; the legacy ones leave it to Azure.
    for kind in SITES {
        expect(&site(kind, "https_only = true", Some("")), &[], &[]);
    }
    for kind in LEGACY_SITES {
        let object = object(kind);
        expect(
            &site(kind, "https_only = true", Some("")),
            &[],
            &[(&object, "ftps_state")],
        );
        expect(
            &site(kind, "https_only = true", None),
            &[],
            &[(&object, "ftps_state")],
        );
    }
}

#[test]
fn site_config_shapes_the_check_cannot_read_are_unchecked() {
    let kind = "azurerm_windows_web_app";
    let object = object(kind);
    // Required on the newer resources, so a missing block is not a valid configuration.
    expect(
        &site(kind, "https_only = true", None),
        &[],
        &[(&object, "site_config")],
    );
    let two = format!(
        "resource \"{kind}\" \"app\" {{\n  https_only = true\n  site_config {{}}\n  site_config {{}}\n}}\n"
    );
    // Neither block is read, so each also gets its own row.
    let nested = format!("{object}.site_config");
    expect(
        &two,
        &[],
        &[
            (&object, "site_config"),
            (&nested, "site_config"),
            (&nested, "site_config"),
        ],
    );
    let attribute = format!(
        "resource \"{kind}\" \"app\" {{\n  https_only = true\n  site_config = var.config\n}}\n"
    );
    expect(&attribute, &[], &[(&object, "site_config")]);
    let dynamic = format!(
        "resource \"{kind}\" \"app\" {{\n  https_only = true\n  dynamic \"site_config\" {{\n    for_each = var.c\n    content {{}}\n  }}\n}}\n"
    );
    // The dynamic block itself is a nested block the scanner does not read.
    let dynamic_object = format!("{object}.dynamic.site_config");
    expect(
        &dynamic,
        &[],
        &[
            (&object, "site_config"),
            (&dynamic_object, "dynamic"),
            (&format!("{object}.content"), "content"),
        ],
    );
    // On a legacy resource a missing block would leave only the FTP state unchecked.
    let legacy = "resource \"azurerm_app_service\" \"app\" {\n  https_only = true\n  dynamic \"site_config\" {\n    for_each = var.c\n    content {}\n  }\n}\n";
    expect(
        legacy,
        &[],
        &[
            ("azurerm_app_service.app", "site_config"),
            ("azurerm_app_service.app.dynamic.site_config", "dynamic"),
            ("azurerm_app_service.app.content", "content"),
        ],
    );
    // A missing https_only is still settled even when the site_config cannot be read.
    expect(
        &format!("resource \"{kind}\" \"app\" {{\n  site_config = var.config\n}}\n"),
        &[(HTTP, "@https_only")],
        &[(&object, "site_config")],
    );
}

#[test]
fn one_site_reports_every_rule_it_breaks_and_its_other_blocks_stay_unchecked() {
    let text = "resource \"azurerm_linux_web_app\" \"app\" {\n  name = \"a\"\n  identity {\n    type = \"SystemAssigned\"\n  }\n  site_config {\n    ftps_state = \"AllAllowed\"\n    minimum_tls_version = \"1.0\"\n    scm_minimum_tls_version = \"1.1\"\n    application_stack {\n      node_version = \"18-lts\"\n    }\n  }\n}\n";
    expect(
        text,
        &[
            (HTTP, "@https_only"),
            (FTP, "ftps_state"),
            (TLS, "minimum_tls_version"),
            (TLS, "scm_minimum_tls_version"),
        ],
        &[("azurerm_linux_web_app.app.identity", "identity")],
    );
}

#[test]
fn storage_accounts_report_weak_tls_and_http_only_when_explicit() {
    let hardened = "account_tier = \"Standard\"\n  public_network_access_enabled = false\n  shared_access_key_enabled = false\n  blob_properties {\n    delete_retention_policy {}\n    container_delete_retention_policy {}\n  }\n  share_properties {\n    retention_policy {}\n    smb {\n      versions = [\"SMB3.1.1\"]\n      channel_encryption_type = [\"AES-256-GCM\"]\n    }\n  }";
    let storage = |settings: &str| {
        format!("resource \"azurerm_storage_account\" \"s\" {{\n  name = \"s\"\n  {hardened}\n  {settings}\n}}\n")
    };
    expect(&storage(""), &[], &[]);
    for value in ["TLS1_0", "TLS1_1"] {
        let text = storage(&format!("min_tls_version = \"{value}\""));
        expect(&text, &[(TLS, "min_tls_version")], &[]);
    }
    for value in ["TLS1_2", "TLS1_3"] {
        expect(
            &storage(&format!("min_tls_version = \"{value}\"")),
            &[],
            &[],
        );
    }
    expect(
        &storage("min_tls_version = \"1.0\""),
        &[],
        &[("azurerm_storage_account.s", "min_tls_version")],
    );
    for key in ["https_traffic_only_enabled", "enable_https_traffic_only"] {
        expect(&storage(&format!("{key} = false")), &[(PLAIN, key)], &[]);
        expect(
            &storage(&format!("{key} = \"false\"")),
            &[(PLAIN, key)],
            &[],
        );
        expect(&storage(&format!("{key} = true")), &[], &[]);
        expect(
            &storage(&format!("{key} = var.https")),
            &[],
            &[("azurerm_storage_account.s", key)],
        );
    }
    expect(
        &storage("enable_https_traffic_only = false\n  min_tls_version = \"TLS1_0\""),
        &[
            (PLAIN, "enable_https_traffic_only"),
            (TLS, "min_tls_version"),
        ],
        &[],
    );
}

#[test]
fn redis_caches_report_weak_tls_and_the_non_ssl_port() {
    let redis = |settings: &str| {
        format!(
            "resource \"azurerm_redis_cache\" \"r\" {{\n  name = \"r\"\n  sku_name = \"Standard\"\n  identity {{\n    type = \"SystemAssigned\"\n  }}\n  {settings}\n}}\n"
        )
    };
    expect(&redis(""), &[], &[]);
    for value in ["\"1.0\"", "\"1.1\"", "1.1"] {
        expect(
            &redis(&format!("minimum_tls_version = {value}")),
            &[(TLS, "minimum_tls_version")],
            &[],
        );
    }
    expect(&redis("minimum_tls_version = \"1.2\""), &[], &[]);
    expect(
        &redis("minimum_tls_version = \"1.3\""),
        &[],
        &[("azurerm_redis_cache.r", "minimum_tls_version")],
    );
    for key in ["non_ssl_port_enabled", "enable_non_ssl_port"] {
        expect(&redis(&format!("{key} = true")), &[(PLAIN, key)], &[]);
        expect(&redis(&format!("{key} = false")), &[], &[]);
    }
}

#[test]
fn sql_servers_report_a_minimum_tls_below_1_2_or_disabled() {
    let mssql = |settings: &str| {
        format!(
            "resource \"azurerm_mssql_server\" \"db\" {{\n  name = \"db\"\n  public_network_access_enabled = false\n  extended_auditing_policy {{}}\n  {settings}\n}}\n"
        )
    };
    expect(&mssql(""), &[], &[]);
    for value in ["1.0", "1.1", "Disabled"] {
        expect(
            &mssql(&format!("minimum_tls_version = \"{value}\"")),
            &[(TLS, "minimum_tls_version")],
            &[],
        );
    }
    expect(&mssql("minimum_tls_version = \"1.2\""), &[], &[]);
    expect(
        &mssql("minimum_tls_version = \"disabled\""),
        &[],
        &[("azurerm_mssql_server.db", "minimum_tls_version")],
    );
}

#[test]
fn single_servers_report_unenforced_ssl_and_weak_tls() {
    for kind in ["azurerm_postgresql_server", "azurerm_mysql_server"] {
        let object = format!("{kind}.db");
        let extra = if kind == "azurerm_postgresql_server" {
            "threat_detection_policy {\n    enabled = true\n  }"
        } else {
            "public_network_access_enabled = false"
        };
        let server = |settings: &str| {
            format!("resource \"{kind}\" \"db\" {{\n  name = \"db\"\n  {extra}\n  {settings}\n}}\n")
        };
        expect(&server("ssl_enforcement_enabled = true"), &[], &[]);
        expect(
            &server("ssl_enforcement_enabled = false"),
            &[(PLAIN, "ssl_enforcement_enabled")],
            &[],
        );
        // Required by the provider: a server without it is not valid as written.
        expect(&server(""), &[], &[(&object, "ssl_enforcement_enabled")]);
        expect(
            &server("ssl_enforcement_enabled = var.ssl"),
            &[],
            &[(&object, "ssl_enforcement_enabled")],
        );
        expect(
            &server("ssl_enforcement = \"Disabled\""),
            &[(PLAIN, "ssl_enforcement")],
            &[],
        );
        expect(&server("ssl_enforcement = \"Enabled\""), &[], &[]);
        for value in ["TLS1_0", "TLS1_1", "TLSEnforcementDisabled"] {
            expect(
                &server(&format!(
                    "ssl_enforcement_enabled = true\n  ssl_minimal_tls_version_enforced = \"{value}\""
                )),
                &[(TLS, "ssl_minimal_tls_version_enforced")],
                &[],
            );
        }
        expect(
            &server(
                "ssl_enforcement_enabled = true\n  ssl_minimal_tls_version_enforced = \"TLS1_2\"",
            ),
            &[],
            &[],
        );
    }
}

#[test]
fn only_unexpanded_hashicorp_azurerm_resources_are_checked() {
    let weak = "resource \"azurerm_mysql_server\" \"s\" {\n  ssl_enforcement_enabled = true\n  public_network_access_enabled = false\n  ssl_minimal_tls_version_enforced = \"TLS1_0\"\n  PROVIDER\n}\n";
    for provider in ["", "provider = azurerm", "provider = azurerm.west"] {
        let text = weak.replace("PROVIDER", provider);
        expect(&text, &[(TLS, "ssl_minimal_tls_version_enforced")], &[]);
    }
    for provider in [
        "provider = azurerm.west.x",
        "provider = google",
        "provider = var.p",
    ] {
        let text = weak.replace("PROVIDER", provider);
        expect(&text, &[], &[("azurerm_mysql_server.s", "provider")]);
    }
    for expansion in ["count = 2", "for_each = var.accounts"] {
        let text = weak.replace("PROVIDER", expansion);
        let key = expansion.split(' ').next().unwrap();
        expect(&text, &[], &[("azurerm_mysql_server.s", key)]);
    }
    let other = format!(
        "terraform {{\n  required_providers {{\n    azurerm = {{\n      source = \"example/azurerm\"\n    }}\n  }}\n}}\n{}",
        weak.replace("PROVIDER", "")
    );
    let (exit, result) = run(&other);
    assert_eq!(exit, 0, "{result}");
    assert_eq!(result["findings"], json!([]), "{result}");
    assert!(
        result["unchecked"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["object"] == "azurerm_mysql_server.s" && row["value"] == "provider"),
        "{result}"
    );
    let hashicorp = other.replace("example/azurerm", "hashicorp/azurerm");
    let (exit, result) = run(&hashicorp);
    assert_eq!(exit, 3, "{result}");
    assert_eq!(result["findings"][0]["rule"], TLS, "{result}");
}

#[test]
fn transport_rules_are_in_the_sarif_catalogue() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "main.tf",
        "resource \"azurerm_storage_account\" \"s\" {}\n",
    );
    let (_, sarif) = scan(dir.path(), &["main.tf"], "--sarif");
    let ids: Vec<_> = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|rule| rule["id"].as_str())
        .filter(|id| id.starts_with("tf-azure-") && [HTTP, FTP, TLS, PLAIN].contains(id))
        .collect();
    assert_eq!(ids, [HTTP, FTP, TLS, PLAIN]);
}
