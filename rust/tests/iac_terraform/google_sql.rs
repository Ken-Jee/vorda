use super::{scan, write};
use serde_json::Value;

const OBJECT: &str = "google_sql_database_instance.db";
const SSL: &str = "tf-gcp-sql-ssl-not-enforced";
const OPEN: &str = "tf-gcp-sql-authorized-network-open";
const PUBLIC: &str = "tf-gcp-sql-public-ip";
const BACKUP: &str = "tf-gcp-sql-backup-disabled";
const SKIP_SHOW: &str = "tf-gcp-sql-mysql-skip-show-database-off";
const INFILE: &str = "tf-gcp-sql-mysql-local-infile-on";
const LOG_CONN: &str = "tf-gcp-sql-postgres-log-connections-off";
const LOG_DISC: &str = "tf-gcp-sql-postgres-log-disconnections-off";
const LOG_MIN: &str = "tf-gcp-sql-postgres-log-min-duration-statement";
const REMOTE: &str = "tf-gcp-sql-sqlserver-remote-access-on";
const CONTAINED: &str = "tf-gcp-sql-sqlserver-contained-auth-on";
const SCRIPTS: &str = "tf-gcp-sql-sqlserver-external-scripts-on";
const CHAINING: &str = "tf-gcp-sql-sqlserver-cross-db-ownership-chaining-on";
const OPTIONS: &str = "tf-gcp-sql-sqlserver-user-options-set";
const CONNECTIONS: &str = "tf-gcp-sql-sqlserver-user-connections-limited";
const TRACE: &str = "tf-gcp-sql-sqlserver-trace-flag-3625-off";

const MYSQL: &str = "MYSQL_8_0";
const PG: &str = "POSTGRES_15";
const MSSQL: &str = "SQLSERVER_2019_STANDARD";

/// Hardened `ip_configuration` contents: private only and encrypted only.
const IP: &str = "      ipv4_enabled = false\n      private_network = \"projects/p/global/networks/n\"\n      ssl_mode = \"ENCRYPTED_ONLY\"\n";
const PRIVATE: &str =
    "      ipv4_enabled = false\n      private_network = \"projects/p/global/networks/n\"\n";
const BACKUP_ON: &str = "      enabled = true\n";
/// Leave the block out entirely.
const NONE: &str = "-";

fn flag(name: &str, value: &str) -> String {
    format!("    database_flags {{\n      name  = \"{name}\"\n      value = \"{value}\"\n    }}\n")
}

/// The flags that make an engine clean.
fn safe_flags(version: &str) -> String {
    match version {
        MYSQL => flag("skip_show_database", "on") + &flag("local_infile", "off"),
        PG => flag("log_connections", "on") + &flag("log_disconnections", "on"),
        _ => flag("remote access", "off") + &flag("3625", "on"),
    }
}

/// One instance. Comment markers name lines that findings point at: `#RES` the resource,
/// `#SET` settings, `#IP` ip_configuration and `#BK` backup_configuration.
fn instance(version: &str, extra: &str, ip: &str, backup: &str, flags: &str) -> String {
    let mut text = format!(
        "resource \"google_sql_database_instance\" \"db\" {{ #RES\n  name = \"db\"\n  database_version = {version}\n{extra}  settings {{ #SET\n    tier = \"db-custom-1-3840\"\n"
    );
    if ip != NONE {
        text += &format!("    ip_configuration {{ #IP\n{ip}    }}\n");
    }
    if backup != NONE {
        text += &format!("    backup_configuration {{ #BK\n{backup}    }}\n");
    }
    text + flags + "  }\n}\n"
}

fn quoted(version: &str) -> String {
    format!("\"{version}\"")
}

struct Case<'a> {
    source: String,
    findings: &'a [(&'a str, &'a str)],
    unchecked: &'a [&'a str],
}

fn case<'a>(
    source: String,
    findings: &'a [(&'a str, &'a str)],
    unchecked: &'a [&'a str],
) -> Case<'a> {
    Case {
        source,
        findings,
        unchecked,
    }
}

fn line_of(source: &str, marker: &str) -> usize {
    let found: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.contains(marker))
        .collect();
    assert_eq!(
        found.len(),
        1,
        "marker {marker} must appear once in\n{source}"
    );
    found[0].0 + 1
}

fn check(cases: &[Case<'_>]) {
    for case in cases {
        check_one(&case.source, "", case.findings, case.unchecked);
    }
}

fn check_one(source: &str, extra_file: &str, findings: &[(&str, &str)], unchecked: &[&str]) {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "main.tf", source);
    if !extra_file.is_empty() {
        write(dir.path(), "versions.tf", extra_file);
    }
    let (exit, result) = scan(dir.path(), &["."], "--json");
    let context = format!("{source}\n{extra_file}\n{result}");
    assert_eq!(result["errors"], serde_json::json!([]), "{context}");
    let mut got: Vec<(String, u64)> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            assert_eq!(row["object"], OBJECT, "{context}");
            assert_eq!(row["format"], "terraform", "{context}");
            (
                row["rule"].as_str().unwrap().to_owned(),
                row["line"].as_u64().unwrap(),
            )
        })
        .collect();
    let mut want: Vec<(String, u64)> = findings
        .iter()
        .map(|(rule, marker)| ((*rule).to_owned(), line_of(source, marker) as u64))
        .collect();
    got.sort();
    want.sort();
    assert_eq!(got, want, "{context}");
    let all = result["unchecked"].as_array().unwrap();
    // A versions file adds its own rows for the terraform block; only the instance's rows count.
    let mut rows: Vec<&str> = all
        .iter()
        .filter(|row| row["object"] == OBJECT)
        .map(|row| {
            assert!(row["reason"].is_string(), "{context}");
            row["value"].as_str().unwrap()
        })
        .collect();
    if extra_file.is_empty() {
        assert_eq!(rows.len(), all.len(), "{context}");
    }
    rows.sort_unstable();
    let mut expected = unchecked.to_vec();
    expected.sort_unstable();
    assert_eq!(rows, expected, "{context}");
    let status = match (findings.is_empty(), all.is_empty()) {
        (false, _) => (3, "issues-found"),
        (true, false) => (0, "incomplete"),
        (true, true) => (0, "no-issues-found"),
    };
    assert_eq!(
        (exit, result["status"].as_str().unwrap()),
        status,
        "{context}"
    );
}

#[test]
fn hardened_instances_are_clean_for_each_engine() {
    let mut cases = Vec::new();
    for version in [MYSQL, PG, MSSQL] {
        let flags = safe_flags(version);
        cases.push(case(
            instance(&quoted(version), "", IP, BACKUP_ON, &flags),
            &[],
            &[],
        ));
        // Read replicas cannot have their own backups.
        cases.push(case(
            instance(
                &quoted(version),
                "  master_instance_name = \"primary\"\n",
                IP,
                NONE,
                &flags,
            ),
            &[],
            &[],
        ));
    }
    let hardened = flag("log_connections", "on")
        + &flag("log_disconnections", "on")
        + &flag("log_min_duration_statement", "-1");
    cases.push(case(
        instance(&quoted(PG), "", IP, BACKUP_ON, &hardened),
        &[],
        &[],
    ));
    let sql_server = safe_flags(MSSQL)
        + &flag("contained database authentication", "off")
        + &flag("external scripts enabled", "off")
        + &flag("cross db ownership chaining", "off")
        + &flag("user options", "0")
        + &flag("user connections", "0");
    cases.push(case(
        instance(&quoted(MSSQL), "", IP, BACKUP_ON, &sql_server),
        &[],
        &[],
    ));
    check(&cases);
}

#[test]
fn omitted_settings_take_their_unsafe_defaults() {
    let settings_only = |version: &str| instance(&quoted(version), "", NONE, NONE, "");
    let bare = |version: &str| {
        format!("resource \"google_sql_database_instance\" \"db\" {{ #RES\n  database_version = \"{version}\"\n  region = \"us-central1\"\n}}\n")
    };
    check(&[
        case(
            settings_only(PG),
            &[
                (SSL, "#SET"),
                (PUBLIC, "#SET"),
                (BACKUP, "#SET"),
                (LOG_CONN, "#SET"),
                (LOG_DISC, "#SET"),
            ],
            &[],
        ),
        case(
            settings_only(MYSQL),
            &[
                (SSL, "#SET"),
                (PUBLIC, "#SET"),
                (BACKUP, "#SET"),
                (SKIP_SHOW, "#SET"),
            ],
            &[],
        ),
        case(
            settings_only(MSSQL),
            &[
                (SSL, "#SET"),
                (PUBLIC, "#SET"),
                (BACKUP, "#SET"),
                (REMOTE, "#SET"),
                (TRACE, "#SET"),
            ],
            &[],
        ),
        case(
            bare(MYSQL),
            &[
                (SSL, "#RES"),
                (PUBLIC, "#RES"),
                (BACKUP, "#RES"),
                (SKIP_SHOW, "#RES"),
            ],
            &[],
        ),
        case(
            bare(PG),
            &[
                (SSL, "#RES"),
                (PUBLIC, "#RES"),
                (BACKUP, "#RES"),
                (LOG_CONN, "#RES"),
                (LOG_DISC, "#RES"),
            ],
            &[],
        ),
        // An empty ip_configuration and an empty backup_configuration keep the defaults.
        case(
            instance(&quoted(MYSQL), "", "", "", &safe_flags(MYSQL)),
            &[(SSL, "#IP"), (PUBLIC, "#IP"), (BACKUP, "#BK")],
            &[],
        ),
    ]);
}

#[test]
fn ssl_mode_and_require_ssl() {
    let with = |ip: &str| {
        instance(
            &quoted(MYSQL),
            "",
            &format!("{PRIVATE}{ip}"),
            BACKUP_ON,
            &safe_flags(MYSQL),
        )
    };
    let sql_server = |ip: &str| {
        instance(
            &quoted(MSSQL),
            "",
            &format!("{PRIVATE}{ip}"),
            BACKUP_ON,
            &safe_flags(MSSQL),
        )
    };
    check(&[
        case(with(""), &[(SSL, "#IP")], &[]),
        case(with("      ssl_mode = null\n"), &[(SSL, "#IP")], &[]),
        case(
            with("      ssl_mode = \"ALLOW_UNENCRYPTED_AND_ENCRYPTED\" #A\n"),
            &[(SSL, "#A")],
            &[],
        ),
        case(
            with("      ssl_mode = (\"ALLOW_UNENCRYPTED_AND_ENCRYPTED\") #A\n"),
            &[(SSL, "#A")],
            &[],
        ),
        case(
            with("      ssl_mode = \"SSL_MODE_UNSPECIFIED\" #A\n"),
            &[(SSL, "#A")],
            &[],
        ),
        case(with("      require_ssl = false #A\n"), &[(SSL, "#A")], &[]),
        case(
            with("      require_ssl = \"false\" #A\n"),
            &[(SSL, "#A")],
            &[],
        ),
        case(
            with("      ssl_mode = \"SSL_MODE_UNSPECIFIED\"\n      require_ssl = false #A\n"),
            &[(SSL, "#A")],
            &[],
        ),
        case(with("      require_ssl = true\n"), &[], &[]),
        case(with("      require_ssl = \"true\"\n"), &[], &[]),
        case(
            with("      ssl_mode = \"SSL_MODE_UNSPECIFIED\"\n      require_ssl = true\n"),
            &[],
            &[],
        ),
        case(
            with("      ssl_mode = \"TRUSTED_CLIENT_CERTIFICATE_REQUIRED\"\n"),
            &[],
            &[],
        ),
        case(
            with("      ssl_mode = \"ENCRYPTED_ONLY\"\n      require_ssl = true\n"),
            &[],
            &[],
        ),
        case(
            sql_server("      ssl_mode = \"ENCRYPTED_ONLY\"\n"),
            &[],
            &[],
        ),
        case(
            sql_server("      ssl_mode = \"TRUSTED_CLIENT_CERTIFICATE_REQUIRED\"\n"),
            &[],
            &["ssl_mode"],
        ),
        case(with("      ssl_mode = var.ssl_mode\n"), &[], &["ssl_mode"]),
        case(
            with("      ssl_mode = \"encrypted_only\"\n"),
            &[],
            &["ssl_mode"],
        ),
        case(
            with("      ssl_mode = \"${var.mode}\"\n"),
            &[],
            &["ssl_mode"],
        ),
        case(
            with(
                "      ssl_mode = \"ALLOW_UNENCRYPTED_AND_ENCRYPTED\"\n      require_ssl = true\n",
            ),
            &[],
            &["ssl_mode"],
        ),
        case(
            with("      ssl_mode = \"ENCRYPTED_ONLY\"\n      require_ssl = false\n"),
            &[],
            &["ssl_mode"],
        ),
        case(
            with("      require_ssl = var.require\n"),
            &[],
            &["require_ssl"],
        ),
    ]);
}

#[test]
fn public_ip_and_authorized_networks() {
    let ssl = "      ssl_mode = \"ENCRYPTED_ONLY\"\n";
    let public = |rest: &str| {
        instance(
            &quoted(PG),
            "",
            &format!("{ssl}      ipv4_enabled = true #A\n{rest}"),
            BACKUP_ON,
            &safe_flags(PG),
        )
    };
    let network = |value: &str| {
        format!("      authorized_networks {{\n        name  = \"n\"\n        value = {value} #N\n      }}\n")
    };
    let ip = |rest: &str| {
        instance(
            &quoted(PG),
            "",
            &format!("{ssl}{rest}"),
            BACKUP_ON,
            &safe_flags(PG),
        )
    };
    check(&[
        case(public(""), &[(PUBLIC, "#A")], &[]),
        case(ip(""), &[(PUBLIC, "#IP")], &[]),
        case(ip("      ipv4_enabled = null\n"), &[(PUBLIC, "#IP")], &[]),
        case(ip("      ipv4_enabled = \"true\" #A\n"), &[(PUBLIC, "#A")], &[]),
        case(ip("      ipv4_enabled = \"false\"\n"), &[], &[]),
        case(ip("      ipv4_enabled = var.public\n"), &[], &["ipv4_enabled"]),
        case(public(&network("\"0.0.0.0/0\"")), &[(PUBLIC, "#A"), (OPEN, "#N")], &[]),
        case(public(&network("(\"0.0.0.0/0\")")), &[(PUBLIC, "#A"), (OPEN, "#N")], &[]),
        case(public(&network("\"203.0.113.9/0\"")), &[(PUBLIC, "#A"), (OPEN, "#N")], &[]),
        case(ip(&network("\"0.0.0.0/0\"")), &[(PUBLIC, "#IP"), (OPEN, "#N")], &[]),
        case(public(&network("\"10.0.0.0/8\"")), &[(PUBLIC, "#A")], &[]),
        case(public(&network("\"0.0.0.0\"")), &[(PUBLIC, "#A")], &[]),
        case(public(&network("\"0.0.0.0/1\"")), &[(PUBLIC, "#A")], &[]),
        case(public(&network("\"::/0\"")), &[(PUBLIC, "#A")], &["authorized_networks"]),
        case(public(&network("\"0.0.0.0/33\"")), &[(PUBLIC, "#A")], &["authorized_networks"]),
        case(public(&network("\"0.0.0.0/\"")), &[(PUBLIC, "#A")], &["authorized_networks"]),
        case(public(&network("var.cidr")), &[(PUBLIC, "#A")], &["authorized_networks"]),
        case(
            public(&(network("\"192.0.2.0/24\"").replace(" #N", "") + &network("\"0.0.0.0/0\""))),
            &[(PUBLIC, "#A"), (OPEN, "#N")],
            &[],
        ),
        case(
            public("      dynamic \"authorized_networks\" {\n        for_each = var.networks\n        content {\n          value = authorized_networks.value\n        }\n      }\n"),
            &[(PUBLIC, "#A")],
            &["authorized_networks"],
        ),
        case(
            public("      authorized_networks {\n        name = \"n\"\n      }\n"),
            &[(PUBLIC, "#A")],
            &["authorized_networks"],
        ),
        // No public IP: authorized networks have nothing to reach.
        case(
            ip(&format!("      ipv4_enabled = false\n{}", network("\"0.0.0.0/0\""))),
            &[],
            &[],
        ),
        case(
            ip(&format!("      ipv4_enabled = var.public\n{}", network("\"0.0.0.0/0\""))),
            &[],
            &["ipv4_enabled"],
        ),
    ]);
}

#[test]
fn automated_backups() {
    let with =
        |backup: &str, extra: &str| instance(&quoted(MYSQL), extra, IP, backup, &safe_flags(MYSQL));
    check(&[
        case(
            with("      enabled = false #A\n", ""),
            &[(BACKUP, "#A")],
            &[],
        ),
        case(
            with("      enabled = \"false\" #A\n", ""),
            &[(BACKUP, "#A")],
            &[],
        ),
        case(with("      enabled = null\n", ""), &[(BACKUP, "#BK")], &[]),
        case(
            with("      start_time = \"03:00\"\n", ""),
            &[(BACKUP, "#BK")],
            &[],
        ),
        case(with(NONE, ""), &[(BACKUP, "#SET")], &[]),
        case(with("      enabled = \"true\"\n", ""), &[], &[]),
        case(with("      enabled = var.backups\n", ""), &[], &["enabled"]),
        case(
            with(
                NONE,
                "  master_instance_name = google_sql_database_instance.primary.name\n",
            ),
            &[],
            &[],
        ),
        case(
            with(
                "      enabled = false\n",
                "  master_instance_name = \"primary\"\n",
            ),
            &[],
            &[],
        ),
    ]);
}

/// The provider reads an empty `master_instance_name` as no replica, and a module variable is
/// often null for a primary, so neither may make disabled backups look clean.
#[test]
fn replica_source_that_is_empty_or_unresolved() {
    let with =
        |backup: &str, extra: &str| instance(&quoted(MYSQL), extra, IP, backup, &safe_flags(MYSQL));
    let off = "      enabled = false #A\n";
    let mut cases = vec![
        case(
            with(off, "  master_instance_name = \"\"\n"),
            &[(BACKUP, "#A")],
            &[],
        ),
        case(
            with(off, "  master_instance_name = null\n"),
            &[(BACKUP, "#A")],
            &[],
        ),
        case(
            with(NONE, "  master_instance_name = \"\"\n"),
            &[(BACKUP, "#SET")],
            &[],
        ),
    ];
    for source in [
        "var.master_instance_name",
        "local.master",
        "module.primary.name",
        "data.google_sql_database_instance.primary.name",
        "google_sql_database_instance.primary[0].name",
        "\"${var.master}\"",
        "var.replica ? \"primary\" : null",
        "aws_db_instance.primary.name",
    ] {
        let extra = format!("  master_instance_name = {source}\n");
        cases.push(case(with(off, &extra), &[], &["master_instance_name"]));
        cases.push(case(with(NONE, &extra), &[], &["master_instance_name"]));
    }
    // terraform-google-sql-db: a variable source next to a dynamic backup_configuration.
    let module = instance(
        &quoted(MYSQL),
        "  master_instance_name = var.master_instance_name\n",
        IP,
        NONE,
        &(safe_flags(MYSQL)
            + "    dynamic \"backup_configuration\" {\n      for_each = [1]\n      content {\n        enabled = var.master_instance_name == null\n      }\n    }\n"),
    );
    cases.push(case(module, &[], &["master_instance_name"]));
    check(&cases);

    let bare = |extra: &str| {
        format!("resource \"google_sql_database_instance\" \"db\" {{ #RES\n  database_version = \"{PG}\"\n{extra}}}\n")
    };
    let defaults = [
        (SSL, "#RES"),
        (PUBLIC, "#RES"),
        (LOG_CONN, "#RES"),
        (LOG_DISC, "#RES"),
    ];
    let with_backup = [
        (SSL, "#RES"),
        (PUBLIC, "#RES"),
        (BACKUP, "#RES"),
        (LOG_CONN, "#RES"),
        (LOG_DISC, "#RES"),
    ];
    check(&[
        case(bare("  master_instance_name = \"\"\n"), &with_backup, &[]),
        case(
            bare("  master_instance_name = \"primary\"\n"),
            &defaults,
            &[],
        ),
        case(
            bare("  master_instance_name = var.master_instance_name\n"),
            &defaults,
            &["master_instance_name"],
        ),
    ]);
}

#[test]
fn engine_flags() {
    let mysql = |flags: &str| instance(&quoted(MYSQL), "", IP, BACKUP_ON, flags);
    let pg = |flags: &str| instance(&quoted(PG), "", IP, BACKUP_ON, flags);
    let mssql = |flags: &str| instance(&quoted(MSSQL), "", IP, BACKUP_ON, flags);
    let marked = |name: &str, value: &str| {
        flag(name, value)
            .replacen('\n', " #A\n", 2)
            .replacen(" #A\n", "\n", 1)
    };
    let first = |text: String| text.replacen('\n', " #F\n", 1);
    let skip_on = flag("skip_show_database", "on");
    let pg_on = flag("log_connections", "on") + &flag("log_disconnections", "on");
    let mssql_on = flag("remote access", "off") + &flag("3625", "on");
    check(&[
        // A missing flag points at the first flag block, or at settings when there is none.
        case(mysql(&first(flag("local_infile", "off"))), &[(SKIP_SHOW, "#F")], &[]),
        case(mysql(""), &[(SKIP_SHOW, "#SET")], &[]),
        case(mysql(&marked("skip_show_database", "off")), &[(SKIP_SHOW, "#A")], &[]),
        case(mysql(&marked("skip_show_database", "OFF")), &[(SKIP_SHOW, "#A")], &[]),
        case(mysql(&flag("skip_show_database", "ON")), &[], &[]),
        case(mysql(&flag("skip_show_database", " on ")), &[], &[]),
        case(mysql(&(skip_on.clone() + &marked("local_infile", "on"))), &[(INFILE, "#A")], &[]),
        case(mysql(&(skip_on.clone() + &flag("local_infile", "off"))), &[], &[]),
        case(mysql(&(skip_on.clone() + &flag("local_infile", "1"))), &[], &["database_flags"]),
        case(pg(&first(flag("log_disconnections", "on"))), &[(LOG_CONN, "#F")], &[]),
        case(pg(&first(flag("log_connections", "on"))), &[(LOG_DISC, "#F")], &[]),
        case(pg(&(flag("log_connections", "on") + &marked("log_disconnections", "off"))), &[(LOG_DISC, "#A")], &[]),
        case(pg(&(pg_on.clone() + &marked("log_min_duration_statement", "100"))), &[(LOG_MIN, "#A")], &[]),
        case(pg(&(pg_on.clone() + &marked("log_min_duration_statement", "0"))), &[(LOG_MIN, "#A")], &[]),
        case(pg(&(pg_on.clone() + &flag("log_min_duration_statement", "-1"))), &[], &[]),
        case(
            pg(&(pg_on.clone() + "    database_flags {\n      name  = \"log_min_duration_statement\"\n      value = -1\n    }\n")),
            &[],
            &[],
        ),
        case(pg(&(pg_on.clone() + &flag("log_min_duration_statement", "slow"))), &[], &["database_flags"]),
        case(mssql(&first(flag("3625", "on"))), &[(REMOTE, "#F")], &[]),
        case(mssql(&(flag("3625", "on") + &marked("remote access", "on"))), &[(REMOTE, "#A")], &[]),
        case(mssql(&(flag("remote access", "off") + &marked("3625", "off"))), &[(TRACE, "#A")], &[]),
        case(mssql(&(mssql_on.clone() + &marked("contained database authentication", "on"))), &[(CONTAINED, "#A")], &[]),
        case(mssql(&(mssql_on.clone() + &marked("external scripts enabled", "on"))), &[(SCRIPTS, "#A")], &[]),
        case(mssql(&(mssql_on.clone() + &marked("cross db ownership chaining", "on"))), &[(CHAINING, "#A")], &[]),
        case(mssql(&(mssql_on.clone() + &marked("user options", "16"))), &[(OPTIONS, "#A")], &[]),
        case(mssql(&(mssql_on.clone() + &marked("user connections", "100"))), &[(CONNECTIONS, "#A")], &[]),
        // Flags of another engine are not read.
        case(mysql(&(skip_on.clone() + &flag("remote access", "on") + &flag("log_connections", "off"))), &[], &[]),
        case(pg(&(pg_on.clone() + &flag("local_infile", "on"))), &[], &[]),
        case(
            mysql(&(skip_on.clone() + "    database_flags {\n      name  = var.flag\n      value = \"on\"\n    }\n")),
            &[],
            &["database_flags"],
        ),
        case(mysql(&(skip_on.clone() + &skip_on)), &[], &["database_flags"]),
        case(
            mysql("    dynamic \"database_flags\" {\n      for_each = var.flags\n      content {\n        name  = database_flags.key\n        value = database_flags.value\n      }\n    }\n"),
            &[],
            &["database_flags"],
        ),
        case(
            mysql("    database_flags {\n      name  = \"skip_show_database\"\n      value = var.on\n    }\n"),
            &[],
            &["database_flags"],
        ),
    ]);
}

#[test]
fn unreadable_context_is_unchecked() {
    let flags = safe_flags(MYSQL);
    let with_version = |version: &str| instance(version, "", IP, BACKUP_ON, &flags);
    let base = with_version(&quoted(MYSQL));
    let header = "resource \"google_sql_database_instance\" \"db\" { #RES\n";
    check(&[
        case(with_version("var.version"), &[], &["database_version"]),
        case(with_version("\"MARIADB_10\""), &[], &["database_version"]),
        case(base.replacen(header, &format!("{header}  count = 2\n"), 1), &[], &["count"]),
        case(base.replacen(header, &format!("{header}  for_each = toset([\"a\"])\n"), 1), &[], &["for_each"]),
        case(base.replacen(header, &format!("{header}  provider = aws.west\n"), 1), &[], &["provider"]),
        case(base.replacen(header, &format!("{header}  provider = google.west.extra\n"), 1), &[], &["provider"]),
        case(base.replace("  settings { #SET", "  settings {\n  }\n  settings { #SET"), &[], &["settings"]),
        case(
            format!("{header}  database_version = \"MYSQL_8_0\"\n  dynamic \"settings\" {{\n    for_each = [1]\n    content {{\n      tier = \"db-f1-micro\"\n    }}\n  }}\n}}\n"),
            &[],
            &["settings"],
        ),
        case(
            format!("{header}  database_version = \"MYSQL_8_0\"\n  clone {{\n    source_instance_name = \"source\"\n  }}\n}}\n"),
            &[],
            &["settings"],
        ),
    ]);
    // Every way of creating an instance from another one copies its settings when settings are
    // left out, including a dynamic block that may or may not exist.
    let copied = |inner: &str| format!("{header}  database_version = \"MYSQL_8_0\"\n{inner}}}\n");
    let mut cases = Vec::new();
    for source in [
        "clone",
        "restore_backup_context",
        "point_in_time_restore_context",
    ] {
        cases.push(case(
            copied(&format!("  {source} {{\n    datasource = \"d\"\n  }}\n")),
            &[],
            &["settings"],
        ));
        cases.push(case(
            copied(&format!("  dynamic \"{source}\" {{\n    for_each = var.copy ? [1] : []\n    content {{\n      source_instance_name = var.source\n    }}\n  }}\n")),
            &[],
            &["settings"],
        ));
    }
    cases.push(case(copied("  backupdr_backup = \"projects/p/locations/l/backupVaults/v/dataSources/d/backups/b\"\n"), &[], &["settings"]));
    cases.push(case(
        copied("  backupdr_backup = var.backup\n"),
        &[],
        &["settings"],
    ));
    // A dynamic block of another name copies nothing, so the defaults still apply.
    cases.push(case(
        copied("  dynamic \"timeouts\" {\n    for_each = []\n    content {}\n  }\n"),
        &[
            (SSL, "#RES"),
            (PUBLIC, "#RES"),
            (BACKUP, "#RES"),
            (SKIP_SHOW, "#RES"),
        ],
        &[],
    ));
    check(&cases);
    check(&[
        case(
            base.replace("    ip_configuration { #IP", "    dynamic \"ip_configuration\" {\n      for_each = [1]\n      content {}\n    }\n    ip_configuration { #IP"),
            &[],
            &["ip_configuration"],
        ),
    ]);
}

#[test]
fn provider_selection() {
    let ssl_open = instance(
        &quoted(MYSQL),
        "PROVIDER",
        &format!("{PRIVATE}      require_ssl = false #A\n"),
        BACKUP_ON,
        &safe_flags(MYSQL),
    );
    let with = |provider: &str| ssl_open.replace("PROVIDER", provider);
    for provider in [
        "",
        "  provider = google\n",
        "  provider = google-beta\n",
        "  provider = google.west\n",
        "  provider = google-beta.west\n",
        "  provider = (google-beta)\n",
    ] {
        check_one(&with(provider), "", &[(SSL, "#A")], &[]);
    }
    for versions in [
        "terraform {\n  required_providers {\n    google = {\n      source = \"hashicorp/google\"\n    }\n  }\n}\n",
        "terraform {\n  required_providers {\n    google = {\n      source = \"registry.terraform.io/hashicorp/google\"\n      version = \">= 5\"\n    }\n    google-beta = { source = \"hashicorp/google-beta\" }\n  }\n}\n",
        "terraform {\n  required_providers {\n    google = \"~> 5.0\"\n  }\n}\n",
        "terraform {\n  required_providers {\n    aws = { source = \"example/aws\" }\n  }\n}\n",
    ] {
        check_one(&with(""), versions, &[(SSL, "#A")], &[]);
    }
    for versions in [
        "terraform {\n  required_providers {\n    google = {\n      source = \"example/google\"\n    }\n  }\n}\n",
        "terraform {\n  required_providers {\n    google-beta = { source = \"hashicorp/google\" }\n  }\n}\n",
        "terraform {\n  required_providers {\n    google = var.source\n  }\n}\n",
    ] {
        check_one(&with(""), versions, &[], &["provider"]);
    }
}

#[test]
fn severities_attributes_and_sarif_catalogue() {
    let dir = tempfile::tempdir().unwrap();
    let source = instance(&quoted(PG), "", "      require_ssl = false\n", NONE, "");
    write(dir.path(), "main.tf", &source);
    let (_, result) = scan(dir.path(), &["main.tf"], "--json");
    let rows = result["findings"].as_array().unwrap();
    let get = |rule: &str| -> &Value { rows.iter().find(|row| row["rule"] == rule).unwrap() };
    assert_eq!(get(SSL)["severity"], "high");
    assert_eq!(
        get(SSL)["attribute"],
        "settings.ip_configuration.require_ssl"
    );
    assert_eq!(get(PUBLIC)["severity"], "medium");
    assert_eq!(get(PUBLIC)["attribute"], "settings.ip_configuration");
    assert_eq!(get(BACKUP)["attribute"], "settings.backup_configuration");
    assert_eq!(get(LOG_CONN)["severity"], "medium");
    assert!(rows
        .iter()
        .all(|row| row["fingerprint"].as_str().unwrap().starts_with("sha256:")));
    let (_, sarif) = scan(dir.path(), &["main.tf"], "--sarif");
    let driver = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    let ids: Vec<_> = driver
        .iter()
        .filter_map(|rule| rule["id"].as_str())
        .filter(|id| id.starts_with("tf-gcp-sql-"))
        .collect();
    assert_eq!(
        ids,
        [
            SSL,
            OPEN,
            PUBLIC,
            BACKUP,
            SKIP_SHOW,
            INFILE,
            LOG_CONN,
            LOG_DISC,
            LOG_MIN,
            REMOTE,
            CONTAINED,
            SCRIPTS,
            CHAINING,
            OPTIONS,
            CONNECTIONS,
            TRACE,
        ]
    );
    let levels: Vec<_> = sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["ruleId"].as_str().unwrap(),
                row["level"].as_str().unwrap(),
            )
        })
        .collect();
    assert!(levels.contains(&(SSL, "error")), "{levels:?}");
    assert!(levels.contains(&(PUBLIC, "warning")), "{levels:?}");
}
