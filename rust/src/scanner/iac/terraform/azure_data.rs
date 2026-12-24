//! Azure data-service security: database and cognitive search public network access, Redis
//! firewall exposure, Cosmos DB IP filtering, SQL Transparent Data Encryption, SQL auditing,
//! SQL and PostgreSQL threat detection, SQL Entra ID administrator, PostgreSQL CIS logging
//! and connection throttling parameters, and Redis managed identity.
//!
//! Omitted settings use their HashiCorp `azurerm` (v3/v4) defaults: unsafe defaults are reported,
//! while unreadable, computed, dynamic, or unknown shapes fail closed to `unchecked`.

use super::{
    azure_provider, direct_resource_attribute, label, setting, unexpanded, unparen, Resources,
    Unchecked,
};
use hcl_edit::{
    structure::{Attribute, Block, Body},
    Span,
};
use std::{collections::BTreeSet, net::Ipv4Addr, ops::Range};

pub(super) struct Rule {
    pub id: &'static str,
    pub message: &'static str,
    pub severity: &'static str,
}

pub(super) struct Match {
    pub rule: &'static Rule,
    pub setting: &'static str,
    pub span: Range<usize>,
    pub identity: String,
}

#[derive(Default)]
pub(super) struct Assessment<'a> {
    pub matches: Vec<Match>,
    pub unchecked: BTreeSet<Unchecked>,
    pub consumed: Vec<&'a Block>,
}

const DB_PUBLIC: Rule = Rule {
    id: "tf-azure-db-public-network-access",
    message: "This Azure database server accepts connections from public networks, exposing it to internet scanning and credential attacks. Turn off public network access and connect over a private endpoint instead.",
    severity: "high",
};

const SEARCH_PUBLIC: Rule = Rule {
    id: "tf-azure-search-public-network-access",
    message: "This Azure AI Search service accepts requests from public networks, exposing indexed data to anyone who can reach the endpoint. Turn off public network access and use a private endpoint.",
    severity: "medium",
};

const REDIS_FIREWALL: Rule = Rule {
    id: "tf-azure-redis-firewall-open",
    message: "This Azure Redis firewall rule allows connections from a wide public address range or from all Azure customers, exposing cached data over the network. Restrict the firewall rule to specific trusted addresses.",
    severity: "high",
};

const COSMOS_NO_FILTER: Rule = Rule {
    id: "tf-azure-cosmosdb-no-ip-filter",
    message: "This Azure Cosmos DB account has no IP firewall filter while public network access is allowed, letting any host on the internet reach its endpoint. Configure an explicit IP allowlist or disable public network access.",
    severity: "high",
};

const SQL_TDE_OFF: Rule = Rule {
    id: "tf-azure-sql-tde-disabled",
    message: "This Azure SQL database disables transparent data encryption, leaving stored data unencrypted at rest. Turn transparent data encryption back on.",
    severity: "high",
};

const SQL_AUDITING: Rule = Rule {
    id: "tf-azure-sql-auditing-disabled",
    message: "This Azure SQL server has no auditing policy enabled, so database access and administrative changes will not be recorded for incident investigation. Enable an extended auditing policy on the server.",
    severity: "medium",
};

const THREAT_DETECTION: Rule = Rule {
    id: "tf-azure-sql-threat-detection-disabled",
    message: "This Azure database disables or omits its threat detection policy, leaving SQL injection and anomalous access attempts undetected. Enable threat detection on the database or server.",
    severity: "medium",
};

const SQL_AD_ADMIN: Rule = Rule {
    id: "tf-azure-sql-ad-admin-missing",
    message: "This Azure SQL server has no Microsoft Entra ID administrator configured, forcing administrative access through local SQL passwords. Configure an Active Directory administrator for the server.",
    severity: "medium",
};

const PG_CONFIG: Rule = Rule {
    id: "tf-azure-postgres-config-insecure",
    message: "This Azure PostgreSQL server configuration turns off a recommended security logging or connection-throttling control, reducing visibility or brute-force protection. Set this server parameter to on (or at least 4 days for log retention).",
    severity: "medium",
};

const REDIS_IDENTITY: Rule = Rule {
    id: "tf-azure-redis-no-system-identity",
    message: "This Azure Redis cache does not enable a system-assigned managed identity, encouraging static access keys instead of Azure identity credentials. Enable a system-assigned identity on the cache.",
    severity: "medium",
};

pub(super) const RULES: [&Rule; 10] = [
    &DB_PUBLIC,
    &SEARCH_PUBLIC,
    &REDIS_FIREWALL,
    &COSMOS_NO_FILTER,
    &SQL_TDE_OFF,
    &SQL_AUDITING,
    &THREAT_DETECTION,
    &SQL_AD_ADMIN,
    &PG_CONFIG,
    &REDIS_IDENTITY,
];

const MSSQL_SERVER: &str = "azurerm_mssql_server";
const SQL_SERVER: &str = "azurerm_sql_server";
const MYSQL_SERVER: &str = "azurerm_mysql_server";
const MARIADB_SERVER: &str = "azurerm_mariadb_server";
const POSTGRES_SERVER: &str = "azurerm_postgresql_server";
const MSSQL_DB: &str = "azurerm_mssql_database";
const SQL_DB: &str = "azurerm_sql_database";
const PG_CONFIG_RES: &str = "azurerm_postgresql_configuration";
const SEARCH_SERVICE: &str = "azurerm_search_service";
const COSMOS_ACCOUNT: &str = "azurerm_cosmosdb_account";
const REDIS_CACHE: &str = "azurerm_redis_cache";
const REDIS_FW: &str = "azurerm_redis_firewall_rule";
const MSSQL_AUDIT_POLICY: &str = "azurerm_mssql_server_extended_auditing_policy";
const SQL_AD_ADMIN_RES: &str = "azurerm_sql_active_directory_administrator";

/// A Redis firewall range must hold at least this many public addresses to count as wide (/16).
const WIDE: u64 = 1 << 16;

/// PostgreSQL boolean server parameters that CIS Azure recommends keeping `on`.
const PG_REQUIRED_ON: &[&str] = &[
    "log_checkpoints",
    "log_connections",
    "log_disconnections",
    "log_duration",
    "connection_throttling",
    "log_retention",
];

pub(super) fn rule_catalogue() -> impl Iterator<Item = (&'static str, &'static str)> {
    RULES.iter().map(|rule| (rule.id, rule.message))
}

pub(super) fn supports(resource: &str) -> bool {
    matches!(
        resource,
        MSSQL_SERVER
            | SQL_SERVER
            | MYSQL_SERVER
            | MARIADB_SERVER
            | POSTGRES_SERVER
            | MSSQL_DB
            | SQL_DB
            | PG_CONFIG_RES
            | SEARCH_SERVICE
            | COSMOS_ACCOUNT
            | REDIS_CACHE
            | REDIS_FW
    )
}

pub(super) fn check<'a>(
    block: &'a Block,
    address: (&str, &str),
    azurerm: bool,
    resources: &Resources<'_>,
) -> Assessment<'a> {
    let mut assessment = Assessment::default();
    if !supports(address.0) {
        assessment
            .unchecked
            .insert(("resource", "resource type is not yet checked"));
        return assessment;
    }
    if let Err(reason) = unexpanded(block, address, resources) {
        assessment.unchecked.insert(reason);
        return assessment;
    }
    match azure_provider::default_or_aliased(&block.body) {
        Ok(true) if azurerm => {}
        Ok(_) => {
            assessment
                .unchecked
                .insert(("provider", "only the HashiCorp azurerm provider is checked"));
            return assessment;
        }
        Err(reason) => {
            assessment.unchecked.insert(reason);
            return assessment;
        }
    }
    match address.0 {
        MSSQL_SERVER => {
            check_public_network_access(block, &DB_PUBLIC, &mut assessment);
            check_sql_auditing(
                block,
                MSSQL_SERVER,
                address.1,
                azurerm,
                resources,
                &mut assessment,
            );
        }
        SQL_SERVER => {
            check_sql_auditing(
                block,
                SQL_SERVER,
                address.1,
                azurerm,
                resources,
                &mut assessment,
            );
            check_sql_ad_admin(block, address.1, azurerm, resources, &mut assessment);
        }
        MYSQL_SERVER | MARIADB_SERVER => {
            check_public_network_access(block, &DB_PUBLIC, &mut assessment);
        }
        SEARCH_SERVICE => {
            check_public_network_access(block, &SEARCH_PUBLIC, &mut assessment);
        }
        POSTGRES_SERVER => {
            check_pg_threat_detection(block, &mut assessment);
        }
        MSSQL_DB => {
            check_mssql_tde(block, &mut assessment);
        }
        SQL_DB => {
            check_sql_db_threat_detection(block, &mut assessment);
        }
        PG_CONFIG_RES => {
            check_pg_configuration(block, &mut assessment);
        }
        COSMOS_ACCOUNT => {
            check_cosmos_ip_filter(block, &mut assessment);
        }
        REDIS_CACHE => {
            check_redis_cache(block, &mut assessment);
        }
        REDIS_FW => {
            check_redis_firewall(block, &mut assessment);
        }
        _ => {}
    }
    assessment
}

fn check_public_network_access(
    block: &Block,
    rule: &'static Rule,
    assessment: &mut Assessment<'_>,
) {
    const KEY: &str = "public_network_access_enabled";
    match flag(&block.body, KEY) {
        Ok(Some((_, false))) => {}
        Ok(Some((attr, true))) => {
            assessment.matches.push(Match {
                rule,
                setting: KEY,
                span: span(attr),
                identity: format!("{KEY}=true"),
            });
        }
        Ok(None) => {
            assessment.matches.push(Match {
                rule,
                setting: KEY,
                span: span(block),
                identity: format!("{KEY} unset"),
            });
        }
        Err(reason) => {
            assessment.unchecked.insert(reason);
        }
    }
}

fn check_sql_auditing<'a>(
    block: &'a Block,
    server_kind: &str,
    name: &str,
    azurerm: bool,
    resources: &Resources<'_>,
    assessment: &mut Assessment<'a>,
) {
    match single_block(&block.body, "extended_auditing_policy") {
        Ok(Some(policy)) => {
            assessment.consumed.push(policy);
            match flag(&policy.body, "enabled") {
                Ok(Some((attr, false))) => {
                    assessment.matches.push(Match {
                        rule: &SQL_AUDITING,
                        setting: "extended_auditing_policy.enabled",
                        span: span(attr),
                        identity: "extended_auditing_policy.enabled=false".to_owned(),
                    });
                }
                Ok(_) => {}
                Err(reason) => {
                    assessment.unchecked.insert(reason);
                }
            }
            return;
        }
        Ok(None) => {}
        Err(reason) => {
            assessment.unchecked.insert(reason);
            return;
        }
    }

    // Check standalone azurerm_mssql_server_extended_auditing_policy resources in the module
    // (used for both azurerm_mssql_server and azurerm_sql_server in azurerm 3.x+).
    let mut matched = false;
    let mut unreadable = false;
    for ((kind, _), policy) in resources {
        if *kind != MSSQL_AUDIT_POLICY {
            continue;
        }
        let Some(policy) = policy else {
            unreadable = true;
            continue;
        };
        let target = setting(&policy.body, "server_id")
            .ok()
            .flatten()
            .and_then(|attr| direct_resource_attribute(&attr.value));
        match target {
            Some((kind, other, "id"))
                if (kind == MSSQL_SERVER || kind == SQL_SERVER)
                    && (kind != server_kind || other != name) =>
            {
                continue;
            }
            Some((kind, _, "id")) if kind == server_kind => {}
            _ => {
                unreadable = true;
                continue;
            }
        }
        let unexpanded = ["count", "for_each"]
            .into_iter()
            .all(|k| policy.body.get_attribute(k).is_none());
        let provider_ok =
            azurerm && azure_provider::default_or_aliased(&policy.body).unwrap_or(false);
        if !unexpanded || !provider_ok {
            unreadable = true;
            continue;
        }
        match flag(&policy.body, "enabled") {
            Ok(Some((_, false))) => {}
            Ok(_) => matched = true,
            Err(_) => unreadable = true,
        }
    }
    if matched {
        return;
    }
    if unreadable {
        assessment.unchecked.insert((
            "extended_auditing_policy",
            "could not read standalone SQL server auditing policies",
        ));
        return;
    }
    assessment.matches.push(Match {
        rule: &SQL_AUDITING,
        setting: "extended_auditing_policy",
        span: span(block),
        identity: "extended_auditing_policy unset".to_owned(),
    });
}

fn check_sql_ad_admin(
    block: &Block,
    resource_name: &str,
    azurerm: bool,
    resources: &Resources<'_>,
    assessment: &mut Assessment<'_>,
) {
    let literal_server_name = setting(&block.body, "name")
        .ok()
        .flatten()
        .and_then(|attr| unparen(&attr.value).as_str());
    let mut matched = false;
    let mut unreadable = false;
    for ((kind, _), admin) in resources {
        if *kind != SQL_AD_ADMIN_RES {
            continue;
        }
        let Some(admin) = admin else {
            unreadable = true;
            continue;
        };
        let Some(attr) = setting(&admin.body, "server_name").ok().flatten() else {
            unreadable = true;
            continue;
        };
        let matches_server = match direct_resource_attribute(&attr.value) {
            Some((SQL_SERVER, other, "name")) => Some(other == resource_name),
            _ => match (unparen(&attr.value).as_str(), literal_server_name) {
                (Some(admin_srv), Some(this_srv)) => Some(admin_srv == this_srv),
                _ => None,
            },
        };
        match matches_server {
            Some(false) => continue,
            None => {
                unreadable = true;
                continue;
            }
            Some(true) => {}
        }
        let unexpanded = ["count", "for_each"]
            .into_iter()
            .all(|k| admin.body.get_attribute(k).is_none());
        let provider_ok =
            azurerm && azure_provider::default_or_aliased(&admin.body).unwrap_or(false);
        if unexpanded && provider_ok {
            matched = true;
        } else {
            unreadable = true;
        }
    }
    if matched {
        return;
    }
    if unreadable {
        assessment.unchecked.insert((
            "azuread_administrator",
            "could not read SQL Active Directory administrator resources",
        ));
        return;
    }
    assessment.matches.push(Match {
        rule: &SQL_AD_ADMIN,
        setting: "azuread_administrator",
        span: span(block),
        identity: "azuread_administrator unset".to_owned(),
    });
}

fn check_mssql_tde(block: &Block, assessment: &mut Assessment<'_>) {
    const KEY: &str = "transparent_data_encryption_enabled";
    match flag(&block.body, KEY) {
        Ok(Some((attr, false))) => {
            assessment.matches.push(Match {
                rule: &SQL_TDE_OFF,
                setting: KEY,
                span: span(attr),
                identity: format!("{KEY}=false"),
            });
        }
        Ok(_) => {}
        Err(reason) => {
            assessment.unchecked.insert(reason);
        }
    }
}

fn check_sql_db_threat_detection<'a>(block: &'a Block, assessment: &mut Assessment<'a>) {
    match single_block(&block.body, "threat_detection_policy") {
        Ok(Some(policy)) => {
            assessment.consumed.push(policy);
            match setting(&policy.body, "state") {
                Ok(Some(attr)) => {
                    let value = unparen(&attr.value);
                    if value.is_null() {
                        assessment.matches.push(Match {
                            rule: &THREAT_DETECTION,
                            setting: "threat_detection_policy.state",
                            span: span(attr),
                            identity: "threat_detection_policy.state unset".to_owned(),
                        });
                    } else {
                        match value.as_str() {
                            Some(s) if s.eq_ignore_ascii_case("Disabled") => {
                                assessment.matches.push(Match {
                                    rule: &THREAT_DETECTION,
                                    setting: "threat_detection_policy.state",
                                    span: span(attr),
                                    identity: "threat_detection_policy.state=Disabled".to_owned(),
                                });
                            }
                            Some(s) if s.eq_ignore_ascii_case("Enabled") => {}
                            _ => {
                                assessment
                                    .unchecked
                                    .insert(("state", "expected Enabled or Disabled"));
                            }
                        }
                    }
                }
                Ok(None) => {
                    // `state` defaults to Disabled in azurerm_sql_database threat_detection_policy.
                    assessment.matches.push(Match {
                        rule: &THREAT_DETECTION,
                        setting: "threat_detection_policy.state",
                        span: span(policy),
                        identity: "threat_detection_policy.state unset".to_owned(),
                    });
                }
                Err(reason) => {
                    assessment.unchecked.insert(reason);
                }
            }
        }
        Ok(None) => {
            assessment.matches.push(Match {
                rule: &THREAT_DETECTION,
                setting: "threat_detection_policy",
                span: span(block),
                identity: "threat_detection_policy unset".to_owned(),
            });
        }
        Err(reason) => {
            assessment.unchecked.insert(reason);
        }
    }
}

fn check_pg_threat_detection<'a>(block: &'a Block, assessment: &mut Assessment<'a>) {
    match single_block(&block.body, "threat_detection_policy") {
        Ok(Some(policy)) => {
            assessment.consumed.push(policy);
            match flag(&policy.body, "enabled") {
                Ok(Some((_, true))) => {}
                Ok(Some((attr, false))) => {
                    assessment.matches.push(Match {
                        rule: &THREAT_DETECTION,
                        setting: "threat_detection_policy.enabled",
                        span: span(attr),
                        identity: "threat_detection_policy.enabled=false".to_owned(),
                    });
                }
                Ok(None) => {
                    assessment.matches.push(Match {
                        rule: &THREAT_DETECTION,
                        setting: "threat_detection_policy.enabled",
                        span: span(policy),
                        identity: "threat_detection_policy.enabled unset".to_owned(),
                    });
                }
                Err(reason) => {
                    assessment.unchecked.insert(reason);
                }
            }
        }
        Ok(None) => {
            assessment.matches.push(Match {
                rule: &THREAT_DETECTION,
                setting: "threat_detection_policy",
                span: span(block),
                identity: "threat_detection_policy unset".to_owned(),
            });
        }
        Err(reason) => {
            assessment.unchecked.insert(reason);
        }
    }
}

fn check_pg_configuration(block: &Block, assessment: &mut Assessment<'_>) {
    let name_attr = match setting(&block.body, "name") {
        Ok(Some(attr)) => attr,
        Ok(None) => {
            assessment
                .unchecked
                .insert(("name", "expected a literal PostgreSQL parameter name"));
            return;
        }
        Err(reason) => {
            assessment.unchecked.insert(reason);
            return;
        }
    };
    let Some(param) = unparen(&name_attr.value).as_str() else {
        assessment
            .unchecked
            .insert(("name", "expected a literal PostgreSQL parameter name"));
        return;
    };
    let param_lower = param.to_ascii_lowercase();
    let is_bool_param = PG_REQUIRED_ON.contains(&param_lower.as_str());
    let is_retention_days = param_lower == "log_retention_days";
    if !is_bool_param && !is_retention_days {
        return;
    }
    let val_attr = match setting(&block.body, "value") {
        Ok(Some(attr)) => attr,
        Ok(None) => {
            assessment
                .unchecked
                .insert(("value", "expected a literal PostgreSQL parameter value"));
            return;
        }
        Err(reason) => {
            assessment.unchecked.insert(reason);
            return;
        }
    };
    let value = unparen(&val_attr.value);
    if is_bool_param {
        let Some(text) = value.as_str() else {
            assessment
                .unchecked
                .insert(("value", "expected on or off for PostgreSQL parameter"));
            return;
        };
        if text.eq_ignore_ascii_case("off") {
            assessment.matches.push(Match {
                rule: &PG_CONFIG,
                setting: "value",
                span: span(val_attr),
                identity: format!("{param_lower}=off"),
            });
        } else if !text.eq_ignore_ascii_case("on") {
            assessment
                .unchecked
                .insert(("value", "expected on or off for PostgreSQL parameter"));
        }
    } else {
        let days = value
            .as_number()
            .and_then(|n| n.as_i64())
            .or_else(|| value.as_str().and_then(|s| s.parse::<i64>().ok()))
            .filter(|&d| d >= 0);
        match days {
            Some(d) if d < 4 => {
                assessment.matches.push(Match {
                    rule: &PG_CONFIG,
                    setting: "value",
                    span: span(val_attr),
                    identity: format!("log_retention_days={d}"),
                });
            }
            Some(_) => {}
            None => {
                assessment.unchecked.insert((
                    "value",
                    "expected a non-negative literal integer for log_retention_days",
                ));
            }
        }
    }
}

fn check_cosmos_ip_filter<'a>(block: &'a Block, assessment: &mut Assessment<'a>) {
    match flag(&block.body, "public_network_access_enabled") {
        Ok(Some((_, false))) => return,
        Ok(_) => {}
        Err(reason) => {
            assessment.unchecked.insert(reason);
            return;
        }
    }
    let vnet_filtered = match flag(&block.body, "is_virtual_network_filter_enabled") {
        Ok(Some((_, true))) => match blocks(&block.body, "virtual_network_rule") {
            Ok(rules) if !rules.is_empty() => {
                let mut valid = true;
                for rule in &rules {
                    match setting(&rule.body, "id") {
                        Ok(Some(attr)) if !unparen(&attr.value).is_null() => {}
                        _ => valid = false,
                    }
                }
                if valid {
                    assessment.consumed.extend(rules);
                    Some(true)
                } else {
                    assessment.unchecked.insert((
                        "virtual_network_rule",
                        "expected virtual_network_rule with an id",
                    ));
                    None
                }
            }
            Ok(_) => Some(false),
            Err(reason) => {
                assessment.unchecked.insert(reason);
                None
            }
        },
        Ok(_) => Some(false),
        Err(reason) => {
            assessment.unchecked.insert(reason);
            None
        }
    };
    const KEY: &str = "ip_range_filter";
    match setting(&block.body, KEY) {
        Ok(None) => {
            if vnet_filtered == Some(false) {
                assessment.matches.push(Match {
                    rule: &COSMOS_NO_FILTER,
                    setting: KEY,
                    span: span(block),
                    identity: "ip_range_filter unset".to_owned(),
                });
            }
        }
        Ok(Some(attr)) => {
            let value = unparen(&attr.value);
            if value.is_null() {
                if vnet_filtered == Some(false) {
                    assessment.matches.push(Match {
                        rule: &COSMOS_NO_FILTER,
                        setting: KEY,
                        span: span(attr),
                        identity: "ip_range_filter unset".to_owned(),
                    });
                }
                return;
            }
            let items: Vec<&str> = if let Some(text) = value.as_str() {
                text.split(',')
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .collect()
            } else if let Some(array) = value.as_array() {
                let mut collected = Vec::new();
                for item in array.iter() {
                    let Some(s) = unparen(item).as_str() else {
                        assessment
                            .unchecked
                            .insert((KEY, "expected literal IP strings in ip_range_filter"));
                        return;
                    };
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        collected.push(trimmed);
                    }
                }
                collected
            } else {
                assessment
                    .unchecked
                    .insert((KEY, "expected a literal string or list for ip_range_filter"));
                return;
            };
            if items.is_empty() {
                if vnet_filtered == Some(false) {
                    assessment.matches.push(Match {
                        rule: &COSMOS_NO_FILTER,
                        setting: KEY,
                        span: span(attr),
                        identity: "ip_range_filter=[]".to_owned(),
                    });
                }
                return;
            }
            let mut reported_wide = false;
            let mut invalid = false;
            for item in &items {
                match classify_cosmos_ip(item) {
                    Some(true) if !reported_wide => {
                        reported_wide = true;
                        assessment.matches.push(Match {
                            rule: &COSMOS_NO_FILTER,
                            setting: KEY,
                            span: span(attr),
                            identity: format!("ip_range_filter={item}"),
                        });
                    }
                    Some(_) => {}
                    None => invalid = true,
                }
            }
            if invalid {
                assessment.unchecked.insert((
                    KEY,
                    "expected literal IPv4 addresses or CIDR ranges in ip_range_filter",
                ));
            }
        }
        Err(reason) => {
            assessment.unchecked.insert(reason);
        }
    }
}

/// `Some(true)` for a wide IPv4 CIDR (`/7` or wider, such as `0.0.0.0/0`); `Some(false)` for a
/// valid narrower IPv4 address or CIDR (including Cosmos DB's `"0.0.0.0"` Azure-services sentinel);
/// `None` for malformed text.
fn classify_cosmos_ip(text: &str) -> Option<bool> {
    if let Some((addr, len)) = text.split_once('/') {
        let _: Ipv4Addr = addr.parse().ok()?;
        let canonical = len == "0" || !len.starts_with('0');
        if !canonical || len.is_empty() || !len.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let prefix: u8 = len.parse().ok()?;
        return (prefix <= 32).then_some(prefix <= 7);
    }
    let _: Ipv4Addr = text.parse().ok()?;
    Some(false)
}

fn check_redis_cache<'a>(block: &'a Block, assessment: &mut Assessment<'a>) {
    // System-assigned managed identity.
    match single_block(&block.body, "identity") {
        Ok(Some(identity)) => {
            assessment.consumed.push(identity);
            match setting(&identity.body, "type") {
                Ok(Some(attr)) => match unparen(&attr.value).as_str() {
                    Some("SystemAssigned" | "SystemAssigned, UserAssigned") => {}
                    Some("UserAssigned" | "None") => {
                        assessment.matches.push(Match {
                            rule: &REDIS_IDENTITY,
                            setting: "identity.type",
                            span: span(attr),
                            identity: format!(
                                "identity.type={}",
                                unparen(&attr.value).as_str().unwrap()
                            ),
                        });
                    }
                    _ => {
                        assessment.unchecked.insert((
                            "type",
                            "expected SystemAssigned, UserAssigned or SystemAssigned, UserAssigned",
                        ));
                    }
                },
                Ok(None) => {
                    assessment
                        .unchecked
                        .insert(("type", "expected identity type"));
                }
                Err(reason) => {
                    assessment.unchecked.insert(reason);
                }
            }
        }
        Ok(None) => {
            assessment.matches.push(Match {
                rule: &REDIS_IDENTITY,
                setting: "identity",
                span: span(block),
                identity: "identity unset".to_owned(),
            });
        }
        Err(reason) => {
            assessment.unchecked.insert(reason);
        }
    }
}

fn check_redis_firewall(block: &Block, assessment: &mut Assessment<'_>) {
    let parse_ip = |key: &'static str| -> Result<(&Attribute, u32), Unchecked> {
        let attr = setting(&block.body, key)?.ok_or((key, "expected a literal IPv4 address"))?;
        let ip: Ipv4Addr = unparen(&attr.value)
            .as_str()
            .and_then(|s| s.parse().ok())
            .ok_or((key, "expected a literal IPv4 address"))?;
        Ok((attr, u32::from(ip)))
    };
    let (start_attr, start) = match parse_ip("start_ip") {
        Ok(v) => v,
        Err(reason) => {
            assessment.unchecked.insert(reason);
            return;
        }
    };
    let (_, end) = match parse_ip("end_ip") {
        Ok(v) => v,
        Err(reason) => {
            assessment.unchecked.insert(reason);
            return;
        }
    };
    if start > end {
        assessment
            .unchecked
            .insert(("start_ip", "start address is after end address"));
        return;
    }
    let exposed = (start == 0 && end == u32::MAX)
        || (start == 0 && end == 0)
        || public_addresses(start, end) >= WIDE;
    if exposed {
        assessment.matches.push(Match {
            rule: &REDIS_FIREWALL,
            setting: "start_ip",
            span: span(start_attr),
            identity: format!("{}-{}", Ipv4Addr::from(start), Ipv4Addr::from(end)),
        });
    }
}

/// Addresses in `start..=end` outside private, shared, loopback, link-local, "this network",
/// multicast and reserved space.
fn public_addresses(start: u32, end: u32) -> u64 {
    const NOT_PUBLIC: [(u32, u32); 7] = [
        (0x0000_0000, 0x00FF_FFFF),
        (0x0A00_0000, 0x0AFF_FFFF),
        (0x6440_0000, 0x647F_FFFF),
        (0x7F00_0000, 0x7FFF_FFFF),
        (0xA9FE_0000, 0xA9FE_FFFF),
        (0xAC10_0000, 0xAC1F_FFFF),
        (0xC0A8_0000, 0xC0A8_FFFF),
    ];
    let end = end.min(0xDFFF_FFFF);
    if start > end {
        return 0;
    }
    let total = u64::from(end - start) + 1;
    let excluded: u64 = NOT_PUBLIC
        .iter()
        .map(|&(low, high)| {
            let (low, high) = (low.max(start), high.min(end));
            if low > high {
                0
            } else {
                u64::from(high - low) + 1
            }
        })
        .sum();
    total - excluded
}

fn single_block<'a>(body: &'a Body, key: &'static str) -> Result<Option<&'a Block>, Unchecked> {
    blocks(body, key).and_then(|found| match found.as_slice() {
        [] => Ok(None),
        [one] => Ok(Some(*one)),
        _ => Err((key, "expected at most one block")),
    })
}

fn blocks<'a>(body: &'a Body, key: &'static str) -> Result<Vec<&'a Block>, Unchecked> {
    if body.get_attribute(key).is_some() {
        return Err((key, "expected a literal nested block, not an attribute"));
    }
    if body
        .blocks()
        .any(|block| block.ident.as_str() == "dynamic" && label(block, 0) == Some(key))
    {
        return Err((key, "dynamic blocks are not yet checked"));
    }
    let mut found = Vec::new();
    for block in body.blocks() {
        if block.ident.as_str() == key {
            if !block.labels.is_empty() {
                return Err((key, "expected an unlabelled block"));
            }
            found.push(block);
        }
    }
    Ok(found)
}

fn flag<'a>(body: &'a Body, key: &'static str) -> Result<Option<(&'a Attribute, bool)>, Unchecked> {
    let Some(attr) = setting(body, key)? else {
        return Ok(None);
    };
    let value = unparen(&attr.value);
    if value.is_null() {
        return Ok(None);
    }
    let flag = value
        .as_bool()
        .or_else(|| match value.as_str()? {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        })
        .ok_or((key, "expected a literal boolean"))?;
    Ok(Some((attr, flag)))
}

fn span(node: &impl Span) -> Range<usize> {
    node.span().expect("parsed Terraform has source spans")
}
