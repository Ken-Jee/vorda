//! Cloud SQL instance settings (`google_sql_database_instance`): connection encryption, public
//! reachability, automated backups and the CIS database flags for MySQL, PostgreSQL and SQL Server.
//!
//! Omitted settings take the provider's defaults: `ip_configuration.ipv4_enabled` is true,
//! `ssl_mode` and `require_ssl` allow unencrypted connections, and `backup_configuration.enabled`
//! is false. An omitted database flag takes the engine's default value.

use super::google::{attribute, blocks, boolean, single, span, string, Assessment, Rule};
use super::Unchecked;
use hcl_edit::structure::{Attribute, Block, Body};
use std::ops::Range;

pub(super) fn supported(kind: &str) -> bool {
    kind == "google_sql_database_instance"
}

const SSL: Rule = Rule {
    id: "tf-gcp-sql-ssl-not-enforced",
    message: "lets a Cloud SQL instance accept unencrypted connections; set settings.ip_configuration.ssl_mode to ENCRYPTED_ONLY or TRUSTED_CLIENT_CERTIFICATE_REQUIRED",
    severity: "high",
};
const OPEN_NETWORK: Rule = Rule {
    id: "tf-gcp-sql-authorized-network-open",
    message: "authorizes every IPv4 address (a /0 network) to connect to a Cloud SQL instance's public IP; list only trusted networks",
    severity: "high",
};
const PUBLIC_IP: Rule = Rule {
    id: "tf-gcp-sql-public-ip",
    message: "gives a Cloud SQL instance a public IPv4 address (ipv4_enabled defaults to true); set settings.ip_configuration.ipv4_enabled = false and use a private network",
    severity: "medium",
};
const BACKUP: Rule = Rule {
    id: "tf-gcp-sql-backup-disabled",
    message: "leaves automated backups off on a Cloud SQL instance; set settings.backup_configuration.enabled = true",
    severity: "medium",
};
const SKIP_SHOW_DATABASE: Rule = Rule {
    id: "tf-gcp-sql-mysql-skip-show-database-off",
    message: "leaves the MySQL skip_show_database flag off, so any user can list every database; add a database_flags block setting skip_show_database to on",
    severity: "medium",
};
const LOCAL_INFILE: Rule = Rule {
    id: "tf-gcp-sql-mysql-local-infile-on",
    message: "turns the MySQL local_infile flag on, letting clients load local files into the server; set it to off",
    severity: "medium",
};
const LOG_CONNECTIONS: Rule = Rule {
    id: "tf-gcp-sql-postgres-log-connections-off",
    message: "leaves the PostgreSQL log_connections flag off, so connection attempts are not logged; set it to on",
    severity: "medium",
};
const LOG_DISCONNECTIONS: Rule = Rule {
    id: "tf-gcp-sql-postgres-log-disconnections-off",
    message: "leaves the PostgreSQL log_disconnections flag off, so session ends are not logged; set it to on",
    severity: "medium",
};
const LOG_MIN_DURATION: Rule = Rule {
    id: "tf-gcp-sql-postgres-log-min-duration-statement",
    message: "sets the PostgreSQL log_min_duration_statement flag, which writes full statement text (and any data in it) to the logs; set it to -1",
    severity: "medium",
};
const REMOTE_ACCESS: Rule = Rule {
    id: "tf-gcp-sql-sqlserver-remote-access-on",
    message: "leaves the SQL Server remote access flag on (its default), allowing stored procedures to run from remote servers; set it to off",
    severity: "high",
};
const CONTAINED_AUTH: Rule = Rule {
    id: "tf-gcp-sql-sqlserver-contained-auth-on",
    message: "turns the SQL Server contained database authentication flag on, letting database users bypass server-level logins; set it to off",
    severity: "high",
};
const EXTERNAL_SCRIPTS: Rule = Rule {
    id: "tf-gcp-sql-sqlserver-external-scripts-on",
    message: "turns the SQL Server external scripts enabled flag on, allowing scripts to run outside the database engine; set it to off",
    severity: "high",
};
const OWNERSHIP_CHAINING: Rule = Rule {
    id: "tf-gcp-sql-sqlserver-cross-db-ownership-chaining-on",
    message: "turns the SQL Server cross db ownership chaining flag on, letting ownership chains cross databases; set it to off",
    severity: "medium",
};
const USER_OPTIONS: Rule = Rule {
    id: "tf-gcp-sql-sqlserver-user-options-set",
    message: "configures the SQL Server user options flag, overriding session defaults for every user; remove it or set it to 0",
    severity: "medium",
};
const USER_CONNECTIONS: Rule = Rule {
    id: "tf-gcp-sql-sqlserver-user-connections-limited",
    message: "limits the SQL Server user connections flag, so connections can be refused; remove it or set it to 0 (unlimited)",
    severity: "medium",
};
const TRACE_3625: Rule = Rule {
    id: "tf-gcp-sql-sqlserver-trace-flag-3625-off",
    message: "leaves SQL Server trace flag 3625 off, so error messages can show sensitive values to non-sysadmin users; add a database_flags block setting 3625 to on",
    severity: "medium",
};

pub(super) static RULES: [&Rule; 16] = [
    &SSL,
    &OPEN_NETWORK,
    &PUBLIC_IP,
    &BACKUP,
    &SKIP_SHOW_DATABASE,
    &LOCAL_INFILE,
    &LOG_CONNECTIONS,
    &LOG_DISCONNECTIONS,
    &LOG_MIN_DURATION,
    &REMOTE_ACCESS,
    &CONTAINED_AUTH,
    &EXTERNAL_SCRIPTS,
    &OWNERSHIP_CHAINING,
    &USER_OPTIONS,
    &USER_CONNECTIONS,
    &TRACE_3625,
];

#[derive(Clone, Copy, PartialEq)]
enum Engine {
    MySql,
    Postgres,
    SqlServer,
}

#[derive(Clone, Copy)]
enum Expect {
    /// The engine default is unsafe: report unless the flag is set to this value.
    Set(&'static str),
    /// Report only when the flag is set to this value.
    Not(&'static str),
    /// Report when the flag is set to anything but this numeric value (its default).
    Default(i64),
}

struct Flag {
    engine: Engine,
    name: &'static str,
    rule: &'static Rule,
    expect: Expect,
}

const FLAGS: [Flag; 12] = [
    Flag {
        engine: Engine::MySql,
        name: "skip_show_database",
        rule: &SKIP_SHOW_DATABASE,
        expect: Expect::Set("on"),
    },
    Flag {
        engine: Engine::MySql,
        name: "local_infile",
        rule: &LOCAL_INFILE,
        expect: Expect::Not("on"),
    },
    Flag {
        engine: Engine::Postgres,
        name: "log_connections",
        rule: &LOG_CONNECTIONS,
        expect: Expect::Set("on"),
    },
    Flag {
        engine: Engine::Postgres,
        name: "log_disconnections",
        rule: &LOG_DISCONNECTIONS,
        expect: Expect::Set("on"),
    },
    Flag {
        engine: Engine::Postgres,
        name: "log_min_duration_statement",
        rule: &LOG_MIN_DURATION,
        expect: Expect::Default(-1),
    },
    Flag {
        engine: Engine::SqlServer,
        name: "remote access",
        rule: &REMOTE_ACCESS,
        expect: Expect::Set("off"),
    },
    Flag {
        engine: Engine::SqlServer,
        name: "contained database authentication",
        rule: &CONTAINED_AUTH,
        expect: Expect::Not("on"),
    },
    Flag {
        engine: Engine::SqlServer,
        name: "external scripts enabled",
        rule: &EXTERNAL_SCRIPTS,
        expect: Expect::Not("on"),
    },
    Flag {
        engine: Engine::SqlServer,
        name: "cross db ownership chaining",
        rule: &OWNERSHIP_CHAINING,
        expect: Expect::Not("on"),
    },
    Flag {
        engine: Engine::SqlServer,
        name: "user options",
        rule: &USER_OPTIONS,
        expect: Expect::Default(0),
    },
    Flag {
        engine: Engine::SqlServer,
        name: "user connections",
        rule: &USER_CONNECTIONS,
        expect: Expect::Default(0),
    },
    Flag {
        engine: Engine::SqlServer,
        name: "3625",
        rule: &TRACE_3625,
        expect: Expect::Set("on"),
    },
];

/// Arguments that create an instance from another one, copying its settings when `settings` is
/// left out.
const COPY_SOURCES: [&str; 4] = [
    "clone",
    "restore_backup_context",
    "point_in_time_restore_context",
    "backupdr_backup",
];

pub(super) fn check(resource: &Block, out: &mut Assessment) {
    let body = &resource.body;
    let engine = engine(body);
    let settings = match single(body, "settings") {
        Ok(Some(settings)) => settings,
        Ok(None) => {
            // Without a settings block a clone or restore copies its source's settings; otherwise
            // every setting takes its default. A dynamic block may or may not exist, so it counts.
            if COPY_SOURCES.into_iter().any(|source| {
                body.get_attribute(source).is_some()
                    || body.blocks().any(|block| {
                        block.ident.as_str() == source
                            || (block.ident.as_str() == "dynamic"
                                && super::label(block, 0) == Some(source))
                    })
            }) {
                out.unchecked.insert((
                    "settings",
                    "settings copied from another instance are not checked",
                ));
            } else {
                defaults(resource, engine, out);
            }
            return;
        }
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    };
    let at_settings = span(settings);
    network(
        &settings.body,
        engine == Ok(Engine::SqlServer),
        &at_settings,
        out,
    );
    backup(body, &settings.body, &at_settings, out);
    match engine {
        Ok(engine) => flags(&settings.body, engine, &at_settings, out),
        Err(reason) => {
            out.unchecked.insert(reason);
        }
    }
}

fn engine(resource: &Body) -> Result<Engine, Unchecked> {
    const REASON: Unchecked = (
        "database_version",
        "expected a literal MySQL, PostgreSQL or SQL Server version",
    );
    let version = attribute(resource, "database_version")?
        .and_then(|attr| string(&attr.value))
        .ok_or(REASON)?;
    if version.starts_with("MYSQL_") {
        Ok(Engine::MySql)
    } else if version.starts_with("POSTGRES_") {
        Ok(Engine::Postgres)
    } else if version.starts_with("SQLSERVER_") {
        Ok(Engine::SqlServer)
    } else {
        Err(REASON)
    }
}

/// An instance with no settings block (and no source to copy them from): every default that is
/// unsafe is reported at the resource.
fn defaults(resource: &Block, engine: Result<Engine, Unchecked>, out: &mut Assessment) {
    let at = span(resource);
    out.report(&SSL, "settings", at.clone());
    out.report(&PUBLIC_IP, "settings", at.clone());
    if !replica(&resource.body, out) {
        out.report(&BACKUP, "settings", at.clone());
    }
    match engine {
        Ok(engine) => {
            for flag in FLAGS.iter().filter(|flag| flag.engine == engine) {
                if matches!(flag.expect, Expect::Set(_)) {
                    out.report(flag.rule, "settings", at.clone());
                }
            }
        }
        Err(reason) => {
            out.unchecked.insert(reason);
        }
    }
}

/// A read replica (`master_instance_name`) cannot have its own automated backups.
/// Whether the instance is a read replica. The provider treats an empty name as no replica. A
/// value that is neither a literal nor a direct reference to another instance (often a module
/// variable that is null for a primary) is unchecked, so backups are never read as clean on it.
fn replica(resource: &Body, out: &mut Assessment) -> bool {
    let value = match attribute(resource, "master_instance_name") {
        Ok(Some(found)) => &found.value,
        Ok(None) => return false,
        Err(reason) => {
            out.unchecked.insert(reason);
            return true;
        }
    };
    if let Some(name) = string(value) {
        return !name.is_empty();
    }
    if !matches!(
        super::direct_resource_attribute(value),
        Some(("google_sql_database_instance", _, _))
    ) {
        out.unchecked.insert((
            "master_instance_name",
            "a replica source that is not a literal name or another instance's attribute is not checked",
        ));
    }
    true
}

fn network(settings: &Body, sql_server: bool, at_settings: &Range<usize>, out: &mut Assessment) {
    let ip = match single(settings, "ip_configuration") {
        Ok(Some(ip)) => ip,
        Ok(None) => {
            out.report(&SSL, "settings.ip_configuration", at_settings.clone());
            out.report(&PUBLIC_IP, "settings.ip_configuration", at_settings.clone());
            return;
        }
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    };
    ssl(&ip.body, sql_server, span(ip), out);
    // ipv4_enabled defaults to true; with it false, authorized networks have nothing to reach.
    match attribute(&ip.body, "ipv4_enabled") {
        Ok(None) => out.report(&PUBLIC_IP, "settings.ip_configuration", span(ip)),
        Ok(Some(attr)) => match boolean(&attr.value) {
            Some(true) => out.report(
                &PUBLIC_IP,
                "settings.ip_configuration.ipv4_enabled",
                span(attr),
            ),
            Some(false) => return,
            None => {
                out.unchecked
                    .insert(("ipv4_enabled", "expected a literal true or false"));
                return;
            }
        },
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    }
    let networks = match blocks(&ip.body, "authorized_networks") {
        Ok(networks) => networks,
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    };
    for network in networks {
        match attribute(&network.body, "value") {
            Ok(Some(attr)) => match string(&attr.value).and_then(|value| everyone(&value)) {
                Some(true) => out.report(
                    &OPEN_NETWORK,
                    "settings.ip_configuration.authorized_networks.value",
                    span(attr),
                ),
                Some(false) => {}
                None => {
                    out.unchecked.insert((
                        "authorized_networks",
                        "expected a literal IPv4 address or CIDR range",
                    ));
                }
            },
            Ok(None) => {
                out.unchecked
                    .insert(("authorized_networks", "expected a value setting"));
            }
            Err(reason) => {
                out.unchecked.insert(reason);
            }
        }
    }
}

/// Whether an authorized network value covers every IPv4 address (`None` when it is not an
/// IPv4 address or CIDR range).
fn everyone(value: &str) -> Option<bool> {
    let (address, prefix) = match value.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (value, None),
    };
    address.parse::<std::net::Ipv4Addr>().ok()?;
    let Some(prefix) = prefix else {
        return Some(false);
    };
    if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match prefix.parse::<u8>().ok()? {
        0 => Some(true),
        1..=32 => Some(false),
        _ => None,
    }
}

fn ssl(ip: &Body, sql_server: bool, at_ip: Range<usize>, out: &mut Assessment) {
    let (mode, require) = match (attribute(ip, "ssl_mode"), attribute(ip, "require_ssl")) {
        (Ok(mode), Ok(require)) => (mode, require),
        (Err(reason), _) | (_, Err(reason)) => {
            out.unchecked.insert(reason);
            return;
        }
    };
    let required = match require.map(|attr| (attr, boolean(&attr.value))) {
        None => None,
        Some((attr, Some(value))) => Some((attr, value)),
        Some((_, None)) => {
            out.unchecked
                .insert(("require_ssl", "expected a literal true or false"));
            return;
        }
    };
    // Without ssl_mode (or with SSL_MODE_UNSPECIFIED) the legacy require_ssl decides; when both
    // leave it open, the finding points at ssl_mode if it is written, else at ip_configuration.
    let legacy = |out: &mut Assessment, setting: &'static str, at: Range<usize>| match required {
        Some((_, true)) => {}
        Some((attr, false)) => {
            out.report(&SSL, "settings.ip_configuration.require_ssl", span(attr))
        }
        None => out.report(&SSL, setting, at),
    };
    let Some(mode) = mode else {
        legacy(out, "settings.ip_configuration", at_ip);
        return;
    };
    let unexpected = ("ssl_mode", "expected a literal supported SSL mode");
    let Some(value) = string(&mode.value) else {
        out.unchecked.insert(unexpected);
        return;
    };
    let encrypted = match value.as_str() {
        "ENCRYPTED_ONLY" => true,
        "TRUSTED_CLIENT_CERTIFICATE_REQUIRED" if sql_server => {
            out.unchecked.insert((
                "ssl_mode",
                "SQL Server does not support TRUSTED_CLIENT_CERTIFICATE_REQUIRED",
            ));
            return;
        }
        "TRUSTED_CLIENT_CERTIFICATE_REQUIRED" => true,
        "ALLOW_UNENCRYPTED_AND_ENCRYPTED" => false,
        "SSL_MODE_UNSPECIFIED" => {
            legacy(out, "settings.ip_configuration.ssl_mode", span(mode));
            return;
        }
        _ => {
            out.unchecked.insert(unexpected);
            return;
        }
    };
    if required.is_some_and(|(_, required)| required != encrypted) {
        out.unchecked
            .insert(("ssl_mode", "ssl_mode and require_ssl disagree"));
    } else if !encrypted {
        out.report(&SSL, "settings.ip_configuration.ssl_mode", span(mode));
    }
}

fn backup(resource: &Body, settings: &Body, at_settings: &Range<usize>, out: &mut Assessment) {
    if replica(resource, out) {
        return;
    }
    let configuration = match single(settings, "backup_configuration") {
        Ok(Some(configuration)) => configuration,
        Ok(None) => {
            out.report(
                &BACKUP,
                "settings.backup_configuration",
                at_settings.clone(),
            );
            return;
        }
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    };
    match attribute(&configuration.body, "enabled") {
        Ok(None) => out.report(
            &BACKUP,
            "settings.backup_configuration.enabled",
            span(configuration),
        ),
        Ok(Some(attr)) => match boolean(&attr.value) {
            Some(true) => {}
            Some(false) => out.report(&BACKUP, "settings.backup_configuration.enabled", span(attr)),
            None => {
                out.unchecked
                    .insert(("enabled", "expected a literal true or false"));
            }
        },
        Err(reason) => {
            out.unchecked.insert(reason);
        }
    }
}

struct Declared<'a> {
    name: String,
    name_attr: &'a Attribute,
    value: Option<String>,
}

fn flags(settings: &Body, engine: Engine, at_settings: &Range<usize>, out: &mut Assessment) {
    let found = match blocks(settings, "database_flags") {
        Ok(found) => found,
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    };
    // A missing flag is reported at the first flag block, or at settings when there is none.
    let at = found
        .first()
        .map_or_else(|| at_settings.clone(), |block| span(*block));
    let mut declared = Vec::new();
    for block in &found {
        let read = |key| {
            attribute(&block.body, key).map(|attr| attr.map(|attr| (attr, string(&attr.value))))
        };
        match (read("name"), read("value")) {
            (Err(reason), _) | (_, Err(reason)) => {
                out.unchecked.insert(reason);
                return;
            }
            (Ok(Some((name_attr, Some(name)))), Ok(value)) => declared.push(Declared {
                name,
                name_attr,
                value: value.and_then(|(_, value)| value),
            }),
            _ => {
                // A flag whose name is not literal could be any of them.
                out.unchecked
                    .insert(("database_flags", "expected a literal flag name"));
                return;
            }
        }
    }
    for flag in FLAGS.iter().filter(|flag| flag.engine == engine) {
        let mut matching = declared.iter().filter(|item| item.name == flag.name);
        let item = matching.next();
        if matching.next().is_some() {
            out.unchecked
                .insert(("database_flags", "expected each flag at most once"));
            continue;
        }
        let Some(item) = item else {
            if matches!(flag.expect, Expect::Set(_)) {
                out.report(flag.rule, "settings.database_flags", at.clone());
            }
            continue;
        };
        match item
            .value
            .as_deref()
            .and_then(|value| unsafe_value(flag.expect, value))
        {
            Some(true) => out.report(
                flag.rule,
                "settings.database_flags.name",
                span(item.name_attr),
            ),
            Some(false) => {}
            None => {
                out.unchecked
                    .insert(("database_flags", "expected a literal supported flag value"));
            }
        }
    }
}

/// Whether a declared flag value is unsafe (`None` when it is not a value the flag takes).
fn unsafe_value(expect: Expect, value: &str) -> Option<bool> {
    let value = value.trim().to_ascii_lowercase();
    match expect {
        Expect::Set(wanted) | Expect::Not(wanted) => {
            if !matches!(value.as_str(), "on" | "off") {
                return None;
            }
            Some((value == wanted) != matches!(expect, Expect::Set(_)))
        }
        Expect::Default(default) => value.parse::<i64>().ok().map(|value| value != default),
    }
}
