//! Azure network exposure: network security group rules that let the internet reach a
//! sensitive port, and database server firewall rules that open the server to any address,
//! to every Azure customer or to a wide public range.

use super::{
    azure_provider, setting, unexpanded, unparen, Anchor, Check, MatchedSetting, Resources, Rule,
    Unchecked,
};
use hcl_edit::{
    expr::Expression,
    structure::{Attribute, Block, Body},
};
use std::net::{IpAddr, Ipv4Addr};

pub(super) const NSG_PORT: Rule = Rule {
    id: "tf-azure-nsg-sensitive-port-open",
    message: "allows inbound traffic from the internet to a remote-administration or sensitive service port",
    resources: &["azurerm_network_security_rule"],
    anchor: Anchor::Attribute,
    check: Check::Azure,
};

pub(super) const FIREWALL_ANY: Rule = Rule {
    id: "tf-azure-db-firewall-any-ip",
    message:
        "opens an Azure database server firewall to every IPv4 address (0.0.0.0 to 255.255.255.255)",
    resources: FIREWALLS,
    anchor: Anchor::Block,
    check: Check::Azure,
};

pub(super) const FIREWALL_AZURE: Rule = Rule {
    id: "tf-azure-db-firewall-azure-services",
    message: "allows connections from any Azure service or customer (start and end address 0.0.0.0) to an Azure database server",
    resources: FIREWALLS,
    anchor: Anchor::Attribute,
    check: Check::Azure,
};

pub(super) const FIREWALL_WIDE: Rule = Rule {
    id: "tf-azure-db-firewall-wide-public-range",
    message: "opens an Azure database server firewall to at least 65,536 public IPv4 addresses",
    resources: FIREWALLS,
    anchor: Anchor::Attribute,
    check: Check::Azure,
};

pub(super) const RULES: [&Rule; 4] = [&NSG_PORT, &FIREWALL_ANY, &FIREWALL_AZURE, &FIREWALL_WIDE];

const NSG: &str = "azurerm_network_security_group";

const FIREWALLS: &[&str] = &[
    "azurerm_mssql_firewall_rule",
    "azurerm_sql_firewall_rule",
    "azurerm_mariadb_firewall_rule",
    "azurerm_mysql_firewall_rule",
    "azurerm_mysql_flexible_server_firewall_rule",
    "azurerm_postgresql_firewall_rule",
    "azurerm_postgresql_flexible_server_firewall_rule",
];

/// A firewall range must hold at least this many public addresses to count as wide: a /16.
const WIDE: u64 = 1 << 16;

/// Ports whose service should never be reachable from the whole internet: remote
/// administration, file sharing and data stores that trust their network. Public-facing
/// protocols (HTTP, mail, DNS) are left out because exposing them is often the point. RDP's
/// UDP transport is left out too: a session cannot start without TCP 3389.
const TCP_PORTS: &[(u16, &str)] = &[
    (20, "FTP data"),
    (21, "FTP"),
    (22, "SSH"),
    (23, "Telnet"),
    (135, "MS RPC"),
    (139, "NetBIOS session"),
    (445, "SMB"),
    (1433, "SQL Server"),
    (1521, "Oracle"),
    (2375, "Docker API"),
    (2376, "Docker API"),
    (2379, "etcd"),
    (2380, "etcd"),
    (3306, "MySQL"),
    (3389, "RDP"),
    (5432, "PostgreSQL"),
    (5900, "VNC"),
    (5985, "WinRM"),
    (5986, "WinRM"),
    (6379, "Redis"),
    (9042, "Cassandra"),
    (9200, "Elasticsearch"),
    (9300, "Elasticsearch"),
    (11211, "Memcached"),
    (27017, "MongoDB"),
];

const UDP_PORTS: &[(u16, &str)] = &[
    (69, "TFTP"),
    (137, "NetBIOS name"),
    (138, "NetBIOS datagram"),
    (161, "SNMP"),
    (1434, "SQL Server Browser"),
    (11211, "Memcached"),
];

pub(super) fn supports(kind: &str) -> bool {
    kind == NSG || NSG_PORT.resources.contains(&kind) || FIREWALLS.contains(&kind)
}

pub(super) fn nsg(kind: &str) -> bool {
    kind == NSG
}

/// Checks one supported Azure resource. A network security group itself is clean when its
/// rules are inline blocks (each is checked as its own nested block) and unchecked when they
/// are an attribute.
pub(super) fn check<'a>(
    block: &'a Block,
    address: (&str, &str),
    azurerm: bool,
    resources: &Resources<'_>,
) -> Result<Option<(&'static Rule, MatchedSetting<'a>)>, Unchecked> {
    unexpanded(block, address, resources)?;
    if !azurerm || !azure_provider::default_or_aliased(&block.body)? {
        return Err(("provider", "only the HashiCorp azurerm provider is checked"));
    }
    match address.0 {
        NSG => {
            if block.body.get_attribute("security_rule").is_some() {
                return Err(("security_rule", "expected inline security_rule blocks"));
            }
            Ok(None)
        }
        "azurerm_network_security_rule" => {
            Ok(security_rule(&block.body)?.map(|setting| (&NSG_PORT, setting)))
        }
        _ => firewall(&block.body),
    }
}

/// One network security rule, standalone or an inline `security_rule` block of a group.
pub(super) fn security_rule(body: &Body) -> Result<Option<MatchedSetting<'_>>, Unchecked> {
    match word(body, "direction", &["Inbound", "Outbound"])? {
        "Inbound" => {}
        _ => return Ok(None),
    }
    match word(body, "access", &["Allow", "Deny"])? {
        "Allow" => {}
        _ => return Ok(None),
    }
    // Either side can settle the rule as clean on its own: no sensitive port, or no internet
    // source. Only when neither does is an unreadable side reported as unchecked.
    let ports = exposed_ports(body);
    let source = internet_source(body);
    match (&ports, &source) {
        (Ok((_, exposed)), _) if exposed.is_empty() => return Ok(None),
        (_, Ok(None)) => return Ok(None),
        _ => {}
    }
    let (attribute, exposed) = ports?;
    let source = source?.expect("an internet source");
    let services = exposed
        .iter()
        .map(|(protocol, port, name)| format!("{protocol}/{port} {name}"))
        .collect::<Vec<_>>()
        .join(", ");
    Ok(Some(MatchedSetting {
        attribute,
        fingerprint_value: format!("{services} from {source}").into(),
        message: None,
        baseline_eligible: true,
    }))
}

/// A literal string setting that must be one of `allowed`, compared as Azure does (ignoring
/// case). Returns the canonical spelling.
fn word(
    body: &Body,
    key: &'static str,
    allowed: &[&'static str],
) -> Result<&'static str, Unchecked> {
    let value = setting(body, key)?
        .and_then(|attr| unparen(&attr.value).as_str())
        .ok_or((key, "expected a literal value"))?;
    allowed
        .iter()
        .copied()
        .find(|word| word.eq_ignore_ascii_case(value))
        .ok_or((key, "expected a supported literal value"))
}

type Exposed = Vec<(&'static str, u16, &'static str)>;

fn exposed_ports(body: &Body) -> Result<(&Attribute, Exposed), Unchecked> {
    let protocol = word(body, "protocol", &["Tcp", "Udp", "Icmp", "Esp", "Ah", "*"])?;
    let single = setting(body, "destination_port_range")?;
    let many = setting(body, "destination_port_ranges")?;
    let (attribute, ranges) = match (single, many) {
        (Some(attr), None) => {
            let invalid = (
                "destination_port_range",
                "expected a literal port, range or *",
            );
            (attr, port_value(&attr.value).ok_or(invalid)?)
        }
        (None, Some(attr)) => {
            let invalid = (
                "destination_port_ranges",
                "expected a literal list of ports or ranges",
            );
            let mut ranges = Vec::new();
            for value in unparen(&attr.value).as_array().ok_or(invalid)?.iter() {
                ranges.extend(port_value(value).ok_or(invalid)?);
            }
            if ranges.is_empty() {
                return Err(invalid);
            }
            (attr, ranges)
        }
        _ => {
            return Err((
                "destination_port_range",
                "expected exactly one of destination_port_range and destination_port_ranges",
            ))
        }
    };
    let tables: &[(&str, &[(u16, &str)])] = match protocol {
        "Tcp" => &[("tcp", TCP_PORTS)],
        "Udp" => &[("udp", UDP_PORTS)],
        "*" => &[("tcp", TCP_PORTS), ("udp", UDP_PORTS)],
        _ => &[],
    };
    let exposed = tables
        .iter()
        .flat_map(|&(name, table)| {
            table
                .iter()
                .filter(|(port, _)| ranges.iter().any(|(from, to)| (from..=to).contains(&port)))
                .map(move |&(port, service)| (name, port, service))
        })
        .collect();
    Ok((attribute, exposed))
}

/// A literal string port setting, or a number (Terraform converts it to a string).
fn port_value(value: &Expression) -> Option<Vec<(u16, u16)>> {
    let value = unparen(value);
    if let Some(number) = value.as_number() {
        let port = u16::try_from(number.as_u64()?).ok()?;
        return Some(vec![(port, port)]);
    }
    port_list(value.as_str()?)
}

/// `*`, a port, or a `from-to` range. Azure accepts one per string, but a comma-separated
/// list can only mean the ports it names, so it is read as that list (or the rule fails to
/// deploy, which is no safer reading).
fn port_list(value: &str) -> Option<Vec<(u16, u16)>> {
    if value.trim() == "*" {
        return Some(vec![(0, 65535)]);
    }
    value
        .split(',')
        .map(|part| {
            let part = part.trim();
            let (from, to) = part.split_once('-').unwrap_or((part, part));
            let (from, to) = (port(from.trim())?, port(to.trim())?);
            (from <= to).then_some((from, to))
        })
        .collect()
}

fn port(text: &str) -> Option<u16> {
    let canonical = text == "0" || !text.starts_with('0');
    if !canonical || text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// The internet-wide source the rule accepts, `None` when every source is narrower.
fn internet_source(body: &Body) -> Result<Option<String>, Unchecked> {
    let single = setting(body, "source_address_prefix")?;
    let many = setting(body, "source_address_prefixes")?;
    let groups = setting(body, "source_application_security_group_ids")?;
    let prefixes: Vec<&Expression> = match (single, many, groups) {
        (Some(attr), None, None) => vec![&attr.value],
        (None, Some(attr), None) => unparen(&attr.value)
            .as_array()
            .ok_or(("source_address_prefixes", "expected a literal list"))?
            .iter()
            .collect(),
        // Application security groups name network interfaces in the same network.
        (None, None, Some(_)) => return Ok(None),
        _ => return Err((
            "source_address_prefix",
            "expected exactly one source: a prefix, a prefix list or application security groups",
        )),
    };
    let mut wide = None;
    for prefix in prefixes {
        let text = unparen(prefix)
            .as_str()
            .ok_or(("source_address_prefix", "expected a literal address prefix"))?;
        match classify(text) {
            Some(true) => wide = Some(text.to_owned()),
            Some(false) => {}
            None => {
                return Err((
                    "source_address_prefix",
                    "address prefix is not a CIDR, address, * or service tag Vorda can read",
                ))
            }
        }
    }
    Ok(wide)
}

/// `Some(true)` for `*`, the `Internet` tag, an IPv4 network of /7 or wider or an IPv6 network
/// of /3 or wider (each covers most or all of the public internet); `Some(false)` for a narrower
/// address, network or other service tag; `None` when the meaning is unclear (`0.0.0.0` with
/// no length, a bare `/0`, `any`, malformed text).
fn classify(text: &str) -> Option<bool> {
    if text == "*" || text.eq_ignore_ascii_case("internet") {
        return Some(true);
    }
    if let Some((address, length)) = text.split_once('/') {
        let address: IpAddr = address.parse().ok()?;
        let canonical = length == "0" || !length.starts_with('0');
        if !canonical || length.is_empty() || !length.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let length: u8 = length.parse().ok()?;
        let (bits, widest) = if address.is_ipv4() { (32, 7) } else { (128, 3) };
        return (length <= bits).then_some(length <= widest);
    }
    if let Ok(address) = text.parse::<IpAddr>() {
        return (!address.is_unspecified()).then_some(false);
    }
    // Service tags are letters, digits and dots, optionally with a region (AzureCloud.WestUS).
    let tag = text.starts_with(|c: char| c.is_ascii_alphabetic())
        && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '.');
    (tag && !text.eq_ignore_ascii_case("any")).then_some(false)
}

fn firewall(body: &Body) -> Result<Option<(&'static Rule, MatchedSetting<'_>)>, Unchecked> {
    let address = |key: &'static str| -> Result<(&Attribute, u32), Unchecked> {
        let attr = setting(body, key)?.ok_or((key, "expected a literal IPv4 address"))?;
        let value: Ipv4Addr = unparen(&attr.value)
            .as_str()
            .and_then(|text| text.parse().ok())
            .ok_or((key, "expected a literal IPv4 address"))?;
        Ok((attr, u32::from(value)))
    };
    let (start_attr, start) = address("start_ip_address")?;
    let (_, end) = address("end_ip_address")?;
    if start > end {
        return Err(("start_ip_address", "start address is after end address"));
    }
    let rule = if start == 0 && end == u32::MAX {
        &FIREWALL_ANY
    } else if start == 0 && end == 0 {
        &FIREWALL_AZURE
    } else if public_addresses(start, end) >= WIDE {
        &FIREWALL_WIDE
    } else {
        return Ok(None);
    };
    Ok(Some((
        rule,
        MatchedSetting {
            attribute: start_attr,
            fingerprint_value: format!("{}-{}", Ipv4Addr::from(start), Ipv4Addr::from(end)).into(),
            message: None,
            baseline_eligible: true,
        },
    )))
}

/// Addresses in `start..=end` outside private, shared, loopback, link-local, "this network",
/// multicast and reserved space.
fn public_addresses(start: u32, end: u32) -> u64 {
    const NOT_PUBLIC: [(u32, u32); 7] = [
        (0x0000_0000, 0x00FF_FFFF), // 0.0.0.0/8
        (0x0A00_0000, 0x0AFF_FFFF), // 10.0.0.0/8
        (0x6440_0000, 0x647F_FFFF), // RFC 6598 shared address space (/10)
        (0x7F00_0000, 0x7FFF_FFFF), // 127.0.0.0/8
        (0xA9FE_0000, 0xA9FE_FFFF), // 169.254.0.0/16
        (0xAC10_0000, 0xAC1F_FFFF), // 172.16.0.0/12
        (0xC0A8_0000, 0xC0A8_FFFF), // 192.168.0.0/16
    ];
    let end = end.min(0xDFFF_FFFF); // 224.0.0.0 and above: multicast and reserved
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
