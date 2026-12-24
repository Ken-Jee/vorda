use super::{assert_unchecked, scan, write};
use serde_json::{json, Value};

const DB_PUBLIC: &str = "tf-azure-db-public-network-access";
const SEARCH_PUBLIC: &str = "tf-azure-search-public-network-access";
const REDIS_FW: &str = "tf-azure-redis-firewall-open";
const COSMOS_FILTER: &str = "tf-azure-cosmosdb-no-ip-filter";
const SQL_TDE: &str = "tf-azure-sql-tde-disabled";
const SQL_AUDIT: &str = "tf-azure-sql-auditing-disabled";
const THREAT: &str = "tf-azure-sql-threat-detection-disabled";
const AD_ADMIN: &str = "tf-azure-sql-ad-admin-missing";
const PG_CFG: &str = "tf-azure-postgres-config-insecure";
const REDIS_ID: &str = "tf-azure-redis-no-system-identity";

fn run(text: &str) -> (i32, Value) {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "main.tf", text);
    let (exit, result) = scan(dir.path(), &["main.tf"], "--json");
    assert_eq!(result["errors"], json!([]), "{text}\n{result}");
    (exit, result)
}

fn expect_rules(text: &str, expected: &[(&str, &str)], unchecked: &[(&str, &str)]) {
    let (exit, result) = run(text);
    let mut got: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (f["rule"].as_str().unwrap(), f["severity"].as_str().unwrap()))
        .collect();
    got.sort();
    let mut exp = expected.to_vec();
    exp.sort();
    assert_eq!(exit, if exp.is_empty() { 0 } else { 3 }, "{text}\n{result}");
    assert_eq!(got, exp, "{text}\n{result}");
    assert_unchecked(&result, unchecked);
}

#[test]
fn database_and_search_public_network_access() {
    // MariaDB and MySQL
    for kind in ["azurerm_mariadb_server", "azurerm_mysql_server"] {
        let ssl = if kind == "azurerm_mysql_server" {
            "  ssl_enforcement_enabled = true\n"
        } else {
            ""
        };
        let obj = format!("{kind}.db");
        expect_rules(
            &format!(
                "resource \"{kind}\" \"db\" {{\n{ssl}  public_network_access_enabled = false\n}}\n"
            ),
            &[],
            &[],
        );
        expect_rules(
            &format!(
                "resource \"{kind}\" \"db\" {{\n{ssl}  public_network_access_enabled = true\n}}\n"
            ),
            &[(DB_PUBLIC, "high")],
            &[],
        );
        expect_rules(
            &format!("resource \"{kind}\" \"db\" {{\n{ssl}}}\n"),
            &[(DB_PUBLIC, "high")],
            &[],
        );
        expect_rules(
            &format!("resource \"{kind}\" \"db\" {{\n{ssl}  public_network_access_enabled = var.pub\n}}\n"),
            &[],
            &[(&obj, "public_network_access_enabled")],
        );
    }

    // MSSQL server (with auditing enabled so we isolate public network access)
    expect_rules(
        "resource \"azurerm_mssql_server\" \"s\" {\n  public_network_access_enabled = false\n  extended_auditing_policy {}\n}\n",
        &[],
        &[],
    );
    expect_rules(
        "resource \"azurerm_mssql_server\" \"s\" {\n  public_network_access_enabled = true\n  extended_auditing_policy {}\n}\n",
        &[(DB_PUBLIC, "high")],
        &[],
    );
    expect_rules(
        "resource \"azurerm_mssql_server\" \"s\" {\n  extended_auditing_policy {}\n}\n",
        &[(DB_PUBLIC, "high")],
        &[],
    );

    // Cognitive Search
    expect_rules(
        "resource \"azurerm_search_service\" \"s\" {\n  public_network_access_enabled = false\n}\n",
        &[],
        &[],
    );
    expect_rules(
        "resource \"azurerm_search_service\" \"s\" {\n  public_network_access_enabled = true\n}\n",
        &[(SEARCH_PUBLIC, "medium")],
        &[],
    );
    expect_rules(
        "resource \"azurerm_search_service\" \"s\" {}\n",
        &[(SEARCH_PUBLIC, "medium")],
        &[],
    );
    expect_rules(
        "resource \"azurerm_search_service\" \"s\" {\n  public_network_access_enabled = var.p\n}\n",
        &[],
        &[("azurerm_search_service.s", "public_network_access_enabled")],
    );
}

#[test]
fn redis_firewall_ranges_and_errors() {
    let fw = |start: &str, end: &str| {
        format!("resource \"azurerm_redis_firewall_rule\" \"f\" {{\n  start_ip = {start}\n  end_ip = {end}\n}}\n")
    };
    for (s, e) in [
        ("\"0.0.0.0\"", "\"255.255.255.255\""),
        ("\"0.0.0.0\"", "\"0.0.0.0\""),
        ("\"1.2.3.4\"", "\"2.3.4.5\""),
        ("\"1.0.0.0\"", "\"3.0.0.0\""),
    ] {
        expect_rules(&fw(s, e), &[(REDIS_FW, "high")], &[]);
    }
    // Narrow public or private ranges are clean.
    for (s, e) in [
        ("\"203.0.113.1\"", "\"203.0.113.10\""),
        ("\"10.0.0.1\"", "\"10.255.255.254\""),
    ] {
        expect_rules(&fw(s, e), &[], &[]);
    }
    // Reversed or computed ranges stay unchecked.
    expect_rules(
        &fw("\"2.0.0.0\"", "\"1.0.0.0\""),
        &[],
        &[("azurerm_redis_firewall_rule.f", "start_ip")],
    );
    expect_rules(
        &fw("var.start", "\"1.0.0.0\""),
        &[],
        &[("azurerm_redis_firewall_rule.f", "start_ip")],
    );
}

#[test]
fn cosmosdb_ip_range_filter_variants() {
    let cosmos =
        |body: &str| format!("resource \"azurerm_cosmosdb_account\" \"c\" {{\n{body}\n}}\n");
    for ok in [
        "  ip_range_filter = \"104.42.195.92\"",
        "  ip_range_filter = [\"0.0.0.0\", \"104.42.195.92\", \"40.76.54.131\"]",
        "  public_network_access_enabled = false",
        "  is_virtual_network_filter_enabled = true\n  virtual_network_rule {\n    id = azurerm_subnet.s.id\n  }",
    ] {
        expect_rules(&cosmos(ok), &[], &[]);
    }
    for bad in [
        "",
        "  ip_range_filter = null",
        "  ip_range_filter = \"\"",
        "  ip_range_filter = \"0.0.0.0/0\"",
        "  ip_range_filter = \"1.0.0.0/7\"",
        "  ip_range_filter = \"104.42.195.92, 0.0.0.0/0\"",
        "  ip_range_filter = []",
        "  ip_range_filter = [\"0.0.0.0/0\"]",
        "  ip_range_filter = [\"1.0.0.0/7\"]",
        "  is_virtual_network_filter_enabled = true",
        "  is_virtual_network_filter_enabled = true\n  virtual_network_rule {\n    id = azurerm_subnet.s.id\n  }\n  ip_range_filter = [\"0.0.0.0/0\"]",
    ] {
        expect_rules(&cosmos(bad), &[(COSMOS_FILTER, "high")], &[]);
    }
    for unclear in [
        "  ip_range_filter = var.ips",
        "  ip_range_filter = [var.ip]",
        "  ip_range_filter = \"not-an-ip\"",
        "  ip_range_filter = \"0.0.0.0/33\"",
        "  ip_range_filter = \"0.0.0.0/00\"",
        "  ip_range_filter = [\"104.42.195.92\", \"not-an-ip\"]",
    ] {
        expect_rules(
            &cosmos(unclear),
            &[],
            &[("azurerm_cosmosdb_account.c", "ip_range_filter")],
        );
    }
    expect_rules(
        &cosmos("  is_virtual_network_filter_enabled = var.vnet"),
        &[],
        &[(
            "azurerm_cosmosdb_account.c",
            "is_virtual_network_filter_enabled",
        )],
    );
    expect_rules(
        &cosmos(
            "  is_virtual_network_filter_enabled = true\n  dynamic \"virtual_network_rule\" {\n    for_each = [1]\n    content {}\n  }",
        ),
        &[],
        &[
            ("azurerm_cosmosdb_account.c", "virtual_network_rule"),
            (
                "azurerm_cosmosdb_account.c.dynamic.virtual_network_rule",
                "dynamic",
            ),
            ("azurerm_cosmosdb_account.c.content", "content"),
        ],
    );
}

#[test]
fn sql_tde_auditing_threat_detection_and_ad_admin() {
    // MSSQL database TDE (defaults to true, only explicit false fires)
    expect_rules("resource \"azurerm_mssql_database\" \"d\" {}\n", &[], &[]);
    expect_rules(
        "resource \"azurerm_mssql_database\" \"d\" {\n  transparent_data_encryption_enabled = true\n}\n",
        &[],
        &[],
    );
    expect_rules(
        "resource \"azurerm_mssql_database\" \"d\" {\n  transparent_data_encryption_enabled = false\n}\n",
        &[(SQL_TDE, "high")],
        &[],
    );
    expect_rules(
        "resource \"azurerm_mssql_database\" \"d\" {\n  transparent_data_encryption_enabled = var.tde\n}\n",
        &[],
        &[(
            "azurerm_mssql_database.d",
            "transparent_data_encryption_enabled",
        )],
    );

    // MSSQL server auditing: inline (true, false, computed), standalone, missing, disabled, expanded standalone
    expect_rules(
        "resource \"azurerm_mssql_server\" \"s\" {\n  public_network_access_enabled = false\n  extended_auditing_policy {\n    enabled = true\n  }\n}\n",
        &[],
        &[],
    );
    expect_rules(
        "resource \"azurerm_mssql_server\" \"s\" {\n  public_network_access_enabled = false\n  extended_auditing_policy {\n    enabled = false\n  }\n}\n",
        &[(SQL_AUDIT, "medium")],
        &[],
    );
    expect_rules(
        "resource \"azurerm_mssql_server\" \"s\" {\n  public_network_access_enabled = false\n  extended_auditing_policy {\n    enabled = var.en\n  }\n}\n",
        &[],
        &[("azurerm_mssql_server.s", "enabled")],
    );

    let standalone_ok = r#"
resource "azurerm_mssql_server" "s" {
  public_network_access_enabled = false
}
resource "azurerm_mssql_server_extended_auditing_policy" "p" {
  server_id = azurerm_mssql_server.s.id
}
"#;
    expect_rules(
        standalone_ok,
        &[],
        &[(
            "azurerm_mssql_server_extended_auditing_policy.p",
            "resource",
        )],
    );

    let standalone_other = r#"
resource "azurerm_mssql_server" "s" {
  public_network_access_enabled = false
}
resource "azurerm_mssql_server_extended_auditing_policy" "p" {
  server_id = azurerm_mssql_server.other.id
}
"#;
    expect_rules(
        standalone_other,
        &[(SQL_AUDIT, "medium")],
        &[(
            "azurerm_mssql_server_extended_auditing_policy.p",
            "resource",
        )],
    );

    let standalone_disabled = r#"
resource "azurerm_mssql_server" "s" {
  public_network_access_enabled = false
}
resource "azurerm_mssql_server_extended_auditing_policy" "p" {
  server_id = azurerm_mssql_server.s.id
  enabled   = false
}
"#;
    expect_rules(
        standalone_disabled,
        &[(SQL_AUDIT, "medium")],
        &[(
            "azurerm_mssql_server_extended_auditing_policy.p",
            "resource",
        )],
    );

    let standalone_computed_enabled = r#"
resource "azurerm_mssql_server" "s" {
  public_network_access_enabled = false
}
resource "azurerm_mssql_server_extended_auditing_policy" "p" {
  server_id = azurerm_mssql_server.s.id
  enabled   = var.en
}
"#;
    expect_rules(
        standalone_computed_enabled,
        &[],
        &[
            ("azurerm_mssql_server.s", "extended_auditing_policy"),
            (
                "azurerm_mssql_server_extended_auditing_policy.p",
                "resource",
            ),
        ],
    );

    let standalone_expanded = r#"
resource "azurerm_mssql_server" "s" {
  public_network_access_enabled = false
}
resource "azurerm_mssql_server_extended_auditing_policy" "p" {
  count     = 0
  server_id = azurerm_mssql_server.s.id
}
"#;
    expect_rules(
        standalone_expanded,
        &[],
        &[
            ("azurerm_mssql_server.s", "extended_auditing_policy"),
            (
                "azurerm_mssql_server_extended_auditing_policy.p",
                "resource",
            ),
        ],
    );

    let standalone_unreadable_server_id = r#"
resource "azurerm_mssql_server" "s" {
  public_network_access_enabled = false
}
resource "azurerm_mssql_server_extended_auditing_policy" "p" {
  server_id = var.server_id
}
"#;
    expect_rules(
        standalone_unreadable_server_id,
        &[],
        &[
            ("azurerm_mssql_server.s", "extended_auditing_policy"),
            (
                "azurerm_mssql_server_extended_auditing_policy.p",
                "resource",
            ),
        ],
    );

    // Legacy azurerm_sql_server auditing (inline v2 and standalone v3+) + Entra ID admin
    let legacy_standalone_ok = r#"
resource "azurerm_sql_server" "s" {
  name = "srv1"
}
resource "azurerm_mssql_server_extended_auditing_policy" "p" {
  server_id = azurerm_sql_server.s.id
}
resource "azurerm_sql_active_directory_administrator" "a" {
  server_name = azurerm_sql_server.s.name
}
"#;
    expect_rules(
        legacy_standalone_ok,
        &[],
        &[
            (
                "azurerm_mssql_server_extended_auditing_policy.p",
                "resource",
            ),
            ("azurerm_sql_active_directory_administrator.a", "resource"),
        ],
    );

    let legacy_standalone_disabled = r#"
resource "azurerm_sql_server" "s" {
  name = "srv1"
}
resource "azurerm_mssql_server_extended_auditing_policy" "p" {
  server_id = azurerm_sql_server.s.id
  enabled   = false
}
resource "azurerm_sql_active_directory_administrator" "a" {
  server_name = azurerm_sql_server.s.name
}
"#;
    expect_rules(
        legacy_standalone_disabled,
        &[(SQL_AUDIT, "medium")],
        &[
            (
                "azurerm_mssql_server_extended_auditing_policy.p",
                "resource",
            ),
            ("azurerm_sql_active_directory_administrator.a", "resource"),
        ],
    );

    let legacy_standalone_unreadable = r#"
resource "azurerm_sql_server" "s" {
  name = "srv1"
}
resource "azurerm_mssql_server_extended_auditing_policy" "p" {
  server_id = var.server_id
}
resource "azurerm_sql_active_directory_administrator" "a" {
  server_name = azurerm_sql_server.s.name
}
"#;
    expect_rules(
        legacy_standalone_unreadable,
        &[],
        &[
            ("azurerm_sql_server.s", "extended_auditing_policy"),
            (
                "azurerm_mssql_server_extended_auditing_policy.p",
                "resource",
            ),
            ("azurerm_sql_active_directory_administrator.a", "resource"),
        ],
    );

    // A standalone policy targeting azurerm_sql_server counts as "another server" for
    // azurerm_mssql_server (and vice versa), without tainting unrelated servers as unchecked.
    let mixed_servers_legacy_policy = r#"
resource "azurerm_mssql_server" "modern" {
  public_network_access_enabled = false
}
resource "azurerm_sql_server" "legacy" {
  name = "srv1"
}
resource "azurerm_mssql_server_extended_auditing_policy" "p" {
  server_id = azurerm_sql_server.legacy.id
}
resource "azurerm_sql_active_directory_administrator" "a" {
  server_name = azurerm_sql_server.legacy.name
}
"#;
    let (exit, result) = run(mixed_servers_legacy_policy);
    assert_eq!(exit, 3, "{result}");
    assert_eq!(result["findings"].as_array().unwrap().len(), 1, "{result}");
    assert_eq!(result["findings"][0]["rule"], SQL_AUDIT, "{result}");
    assert_eq!(
        result["findings"][0]["object"], "azurerm_mssql_server.modern",
        "{result}"
    );
    assert_unchecked(
        &result,
        &[
            (
                "azurerm_mssql_server_extended_auditing_policy.p",
                "resource",
            ),
            ("azurerm_sql_active_directory_administrator.a", "resource"),
        ],
    );

    let mixed_servers_modern_policy = r#"
resource "azurerm_mssql_server" "modern" {
  public_network_access_enabled = false
}
resource "azurerm_sql_server" "legacy" {
  name = "srv1"
}
resource "azurerm_mssql_server_extended_auditing_policy" "p" {
  server_id = azurerm_mssql_server.modern.id
}
resource "azurerm_sql_active_directory_administrator" "a" {
  server_name = azurerm_sql_server.legacy.name
}
"#;
    let (exit, result) = run(mixed_servers_modern_policy);
    assert_eq!(exit, 3, "{result}");
    assert_eq!(result["findings"].as_array().unwrap().len(), 1, "{result}");
    assert_eq!(result["findings"][0]["rule"], SQL_AUDIT, "{result}");
    assert_eq!(
        result["findings"][0]["object"], "azurerm_sql_server.legacy",
        "{result}"
    );
    assert_unchecked(
        &result,
        &[
            (
                "azurerm_mssql_server_extended_auditing_policy.p",
                "resource",
            ),
            ("azurerm_sql_active_directory_administrator.a", "resource"),
        ],
    );

    let legacy_ok = r#"
resource "azurerm_sql_server" "s" {
  name = "srv1"
  extended_auditing_policy {
    enabled = true
  }
}
resource "azurerm_sql_active_directory_administrator" "a" {
  server_name = "srv1"
}
"#;
    expect_rules(
        legacy_ok,
        &[],
        &[("azurerm_sql_active_directory_administrator.a", "resource")],
    );

    let legacy_audit_disabled = r#"
resource "azurerm_sql_server" "s" {
  name = "srv1"
  extended_auditing_policy {
    enabled = false
  }
}
resource "azurerm_sql_active_directory_administrator" "a" {
  server_name = azurerm_sql_server.s.name
}
"#;
    expect_rules(
        legacy_audit_disabled,
        &[(SQL_AUDIT, "medium")],
        &[("azurerm_sql_active_directory_administrator.a", "resource")],
    );

    let legacy_ref_ok = r#"
resource "azurerm_sql_server" "s" {
  name = "srv1"
  extended_auditing_policy {}
}
resource "azurerm_sql_active_directory_administrator" "a" {
  server_name = azurerm_sql_server.s.name
}
"#;
    expect_rules(
        legacy_ref_ok,
        &[],
        &[("azurerm_sql_active_directory_administrator.a", "resource")],
    );

    let legacy_missing = r#"
resource "azurerm_sql_server" "s" {
  name = "srv1"
}
resource "azurerm_sql_active_directory_administrator" "a" {
  server_name = "srv2"
}
"#;
    expect_rules(
        legacy_missing,
        &[(SQL_AUDIT, "medium"), (AD_ADMIN, "medium")],
        &[("azurerm_sql_active_directory_administrator.a", "resource")],
    );

    let legacy_other_ref = r#"
resource "azurerm_sql_server" "s" {
  name = "srv1"
  extended_auditing_policy {}
}
resource "azurerm_sql_server" "other" {
  name = "srv2"
  extended_auditing_policy {}
}
resource "azurerm_sql_active_directory_administrator" "a" {
  server_name = azurerm_sql_server.other.name
}
"#;
    expect_rules(
        legacy_other_ref,
        &[(AD_ADMIN, "medium")],
        &[("azurerm_sql_active_directory_administrator.a", "resource")],
    );

    // Expanded or unreadable Entra ID admin resources fail closed to unchecked.
    let legacy_admin_counted = r#"
resource "azurerm_sql_server" "s" {
  name = "srv1"
  extended_auditing_policy {}
}
resource "azurerm_sql_active_directory_administrator" "a" {
  count       = 1
  server_name = azurerm_sql_server.s.name
}
"#;
    expect_rules(
        legacy_admin_counted,
        &[],
        &[
            ("azurerm_sql_server.s", "azuread_administrator"),
            ("azurerm_sql_active_directory_administrator.a", "resource"),
        ],
    );

    let legacy_admin_unreadable_server = r#"
resource "azurerm_sql_server" "s" {
  name = "srv1"
  extended_auditing_policy {}
}
resource "azurerm_sql_active_directory_administrator" "a" {
  server_name = var.server_name
}
"#;
    expect_rules(
        legacy_admin_unreadable_server,
        &[],
        &[
            ("azurerm_sql_server.s", "azuread_administrator"),
            ("azurerm_sql_active_directory_administrator.a", "resource"),
        ],
    );

    // SQL database & PostgreSQL threat detection
    expect_rules(
        "resource \"azurerm_sql_database\" \"d\" {\n  threat_detection_policy {\n    state = \"Enabled\"\n  }\n}\n",
        &[],
        &[],
    );
    for bad_td in [
        "  threat_detection_policy {\n    state = \"Disabled\"\n  }\n",
        "  threat_detection_policy {\n    state = null\n  }\n",
        "  threat_detection_policy {}\n",
        "",
    ] {
        expect_rules(
            &format!("resource \"azurerm_sql_database\" \"d\" {{\n{bad_td}}}\n"),
            &[(THREAT, "medium")],
            &[],
        );
    }
    expect_rules(
        "resource \"azurerm_postgresql_server\" \"p\" {\n  ssl_enforcement_enabled = true\n  threat_detection_policy {\n    enabled = true\n  }\n}\n",
        &[],
        &[],
    );
    expect_rules(
        "resource \"azurerm_postgresql_server\" \"p\" {\n  ssl_enforcement_enabled = true\n  threat_detection_policy {\n    enabled = false\n  }\n}\n",
        &[(THREAT, "medium")],
        &[],
    );
    expect_rules(
        "resource \"azurerm_postgresql_server\" \"p\" {\n  ssl_enforcement_enabled = true\n}\n",
        &[(THREAT, "medium")],
        &[],
    );
}

#[test]
fn postgresql_cis_configuration_parameters() {
    for param in [
        "log_checkpoints",
        "log_connections",
        "log_disconnections",
        "log_duration",
        "connection_throttling",
        "log_retention",
    ] {
        for off in ["off", "Off", "OFF"] {
            let text = format!(
                "resource \"azurerm_postgresql_configuration\" \"c\" {{\n  name = \"{param}\"\n  value = \"{off}\"\n}}\n"
            );
            expect_rules(&text, &[(PG_CFG, "medium")], &[]);
        }
        let ok = format!(
            "resource \"azurerm_postgresql_configuration\" \"c\" {{\n  name = \"{param}\"\n  value = \"on\"\n}}\n"
        );
        expect_rules(&ok, &[], &[]);
    }

    // log_retention_days boundary (< 4 vs >= 4)
    expect_rules(
        "resource \"azurerm_postgresql_configuration\" \"c\" {\n  name = \"log_retention_days\"\n  value = \"3\"\n}\n",
        &[(PG_CFG, "medium")],
        &[],
    );
    expect_rules(
        "resource \"azurerm_postgresql_configuration\" \"c\" {\n  name = \"log_retention_days\"\n  value = \"4\"\n}\n",
        &[],
        &[],
    );
    // Unrelated PostgreSQL parameters are clean.
    expect_rules(
        "resource \"azurerm_postgresql_configuration\" \"c\" {\n  name = \"max_connections\"\n  value = \"500\"\n}\n",
        &[],
        &[],
    );
    // Negative or computed log_retention_days / value stays unchecked.
    for bad in ["var.v", "\"-1\"", "-5"] {
        expect_rules(
            &format!(
                "resource \"azurerm_postgresql_configuration\" \"c\" {{\n  name = \"log_retention_days\"\n  value = {bad}\n}}\n"
            ),
            &[],
            &[("azurerm_postgresql_configuration.c", "value")],
        );
    }
    expect_rules(
        "resource \"azurerm_postgresql_configuration\" \"c\" {\n  name = \"log_connections\"\n  value = var.v\n}\n",
        &[],
        &[("azurerm_postgresql_configuration.c", "value")],
    );
    expect_rules(
        "resource \"azurerm_postgresql_configuration\" \"c\" {\n  name = var.param\n  value = \"off\"\n}\n",
        &[],
        &[("azurerm_postgresql_configuration.c", "name")],
    );
}

#[test]
fn redis_system_identity() {
    let redis = |body: &str| format!("resource \"azurerm_redis_cache\" \"r\" {{\n{body}\n}}\n");
    // Omitting patch_schedule on Premium (or any SKU) is safe: Azure patches automatically.
    expect_rules(
        &redis("  sku_name = \"Standard\"\n  identity {\n    type = \"SystemAssigned\"\n  }"),
        &[],
        &[],
    );
    expect_rules(
        &redis("  sku_name = \"Premium\"\n  identity {\n    type = \"SystemAssigned\"\n  }"),
        &[],
        &[],
    );
    expect_rules(
        &redis(
            "  sku_name = \"Premium\"\n  identity {\n    type = \"SystemAssigned, UserAssigned\"\n  }",
        ),
        &[],
        &[],
    );
    expect_rules(
        &redis("  sku_name = \"Standard\""),
        &[(REDIS_ID, "medium")],
        &[],
    );
    expect_rules(
        &redis("  sku_name = \"Standard\"\n  identity {\n    type = \"UserAssigned\"\n  }"),
        &[(REDIS_ID, "medium")],
        &[],
    );
    expect_rules(
        &redis("  sku_name = \"Standard\"\n  identity {\n    type = \"None\"\n  }"),
        &[(REDIS_ID, "medium")],
        &[],
    );
    expect_rules(
        &redis("  sku_name = \"Standard\"\n  identity {\n    type = var.id\n  }"),
        &[],
        &[("azurerm_redis_cache.r", "type")],
    );
    expect_rules(
        &redis("  sku_name = \"Standard\"\n  identity {}"),
        &[],
        &[("azurerm_redis_cache.r", "type")],
    );
}

#[test]
fn data_rules_respect_provider_expansion_and_sarif_catalogue() {
    for extra in ["count = 2", "for_each = var.xs", "provider = google"] {
        let key = extra.split(' ').next().unwrap();
        let text = format!("resource \"azurerm_cosmosdb_account\" \"c\" {{\n  {extra}\n}}\n");
        expect_rules(&text, &[], &[("azurerm_cosmosdb_account.c", key)]);
    }

    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "main.tf",
        "resource \"azurerm_cosmosdb_account\" \"c\" {}\n",
    );
    let (_, sarif) = scan(dir.path(), &["main.tf"], "--sarif");
    let expected = [
        DB_PUBLIC,
        SEARCH_PUBLIC,
        REDIS_FW,
        COSMOS_FILTER,
        SQL_TDE,
        SQL_AUDIT,
        THREAT,
        AD_ADMIN,
        PG_CFG,
        REDIS_ID,
    ];
    let rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    let mut found = Vec::new();
    for rule in rules {
        let id = rule["id"].as_str().unwrap();
        if expected.contains(&id) {
            found.push(id);
            let msg = rule["shortDescription"]["text"].as_str().unwrap();
            assert!(!msg.contains("tf-azure-"), "rule id leaked: {msg}");
            assert!(msg.len() > 40, "message too short: {msg}");
        }
    }
    assert_eq!(found, expected);
}
