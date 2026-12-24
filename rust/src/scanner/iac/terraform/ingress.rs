use super::{
    setting, Anchor, Body, Check, Expression, MatchedSetting, Rule, Unchecked, SG_INGRESS,
};
use hcl_edit::expr::UnaryOperator;
use std::net::IpAddr;

pub(super) const ADMIN_PORTS: [u64; 5] = [22, 23, 3389, 5985, 5986];

// The port tables come from the sensitive-port table KICS uses for its security group queries
// (`libraries/common.rego`, `tcpPortsMap`) and the database ports in AWS Security Hub [EC2.19].
// They leave out the administrative ports above, the web ports 80 and 443, services that are
// commonly public by design (SMTP 25, DNS 53, POP3 110) and the generic application ports 3000,
// 8000, 8080 and 9090, which fall to the general open-port rule.

/// Database, cache, search and cluster-store ports: SQL Server (and its Analysis Services), Oracle,
/// MySQL, PostgreSQL, Redis, Cassandra, Elasticsearch, Memcached, MongoDB, CouchDB and etcd.
const DATABASE_TCP_PORTS: [u64; 26] = [
    1433, 1434, 1521, 1522, 2379, 2380, 2382, 2383, 2483, 2484, 3306, 4333, 5432, 5984, 6379, 7000,
    7001, 9042, 9160, 9200, 9300, 11211, 11214, 11215, 27017, 27018,
];
const DATABASE_UDP_PORTS: [u64; 1] = [11211];

/// Other services that should not face the internet: FTP, Windows RPC, NetBIOS and SMB, SNMP,
/// LDAP, the Docker API, SaltStack, VNC, Kibana, Cassandra management, Hadoop, Puppet and the
/// kubelet API.
const SERVICE_TCP_PORTS: [u64; 28] = [
    20, 21, 135, 137, 138, 139, 161, 389, 445, 636, 2375, 2376, 3020, 4505, 4506, 5500, 5601, 5900,
    7199, 8020, 8140, 8888, 9000, 10250, 50070, 50470, 61620, 61621,
];
/// NetBIOS, SNMP, connectionless LDAP and the SQL Server browser (the last two are also abused
/// for reflection attacks).
const SERVICE_UDP_PORTS: [u64; 5] = [137, 138, 161, 389, 1434];

/// The port that may face the internet without a finding: HTTPS over TCP, or HTTP/3 over UDP.
const PUBLIC_PORT: u64 = 443;

const fn rule(id: &'static str, message: &'static str) -> Rule {
    Rule {
        id,
        message,
        resources: &[],
        anchor: Anchor::Block,
        check: Check::Ingress,
    }
}

const SG_ALL_PORTS: Rule = rule(
    "tf-aws-sg-all-ports-open",
    "lets anyone on the internet reach every port of the servers in this security group, so any service running on them can be attacked; allow only the ports you need, from the addresses that need them",
);
const SG_DATABASE_PORT: Rule = rule(
    "tf-aws-sg-database-port-open",
    "lets anyone on the internet reach a database port, so attackers can try to log in to or break into the database; allow that port only from your own network or application servers",
);
const SG_SERVICE_PORT: Rule = rule(
    "tf-aws-sg-service-port-open",
    "lets anyone on the internet reach a file-sharing, directory or management service, which attackers often break into; allow that port only from your own network",
);
const SG_PORT_OPEN: Rule = rule(
    "tf-aws-sg-port-open",
    "lets anyone on the internet reach a port other than HTTPS (443), exposing whatever runs there; limit the rule to the addresses that need it, or serve only HTTPS",
);

/// Rules reported only through the ingress check (the administrative port rule is in the
/// resource table, which routes security group resources here).
pub(super) const RULES: [(&str, &str); 4] = [
    (SG_ALL_PORTS.id, SG_ALL_PORTS.message),
    (SG_DATABASE_PORT.id, SG_DATABASE_PORT.message),
    (SG_SERVICE_PORT.id, SG_SERVICE_PORT.message),
    (SG_PORT_OPEN.id, SG_PORT_OPEN.message),
];

pub(super) fn all_protocols(protocol: &Expression) -> bool {
    matches!(protocol.as_str(), Some("-1" | "all"))
        || protocol.as_number().and_then(|n| n.as_i64()) == Some(-1)
        || protocol.as_unary_op().is_some_and(|op| {
            *op.operator.value() == UnaryOperator::Neg
                && op.expr.as_number().and_then(|n| n.as_u64()) == Some(1)
        })
}

pub(super) fn severity(rule: &str) -> &'static str {
    if rule == SG_PORT_OPEN.id {
        "medium"
    } else {
        "high"
    }
}

/// The rules a public rule allowing `protocol` from `from` to `to` breaks. Opening every port, an
/// administrative port and a database port are reported independently (a rule that opens every
/// port opens the others too). The other service ports, and then any port but 443, are reported
/// only when none of those applies.
fn classify(protocol: &str, from: u64, to: u64) -> Vec<&'static Rule> {
    let ports = from..=to;
    let covers = |list: &[u64]| list.iter().any(|port| ports.contains(port));
    let (database, service): (&[u64], &[u64]) = match protocol {
        "tcp" => (&DATABASE_TCP_PORTS, &SERVICE_TCP_PORTS),
        "udp" => (&DATABASE_UDP_PORTS, &SERVICE_UDP_PORTS),
        _ => (&[], &[]),
    };
    let all = protocol == "-1" || from <= 1 && to == 65535;
    let specific = [
        (all, &SG_ALL_PORTS),
        (
            all && protocol != "udp" || protocol == "tcp" && covers(&ADMIN_PORTS),
            &SG_INGRESS,
        ),
        (all || covers(database), &SG_DATABASE_PORT),
    ];
    let rules: Vec<_> = specific
        .into_iter()
        .filter_map(|(applies, rule)| applies.then_some(rule))
        .collect();
    if !rules.is_empty() {
        rules
    } else if covers(service) {
        vec![&SG_SERVICE_PORT]
    } else if (from.max(1)..=to).any(|port| port != PUBLIC_PORT) {
        // Port 0 is reserved: a range of only port 0 (or only 443) opens no service.
        vec![&SG_PORT_OPEN]
    } else {
        Vec::new()
    }
}

#[derive(Clone, Copy)]
pub(super) enum Form {
    Inline,
    Legacy,
    Standalone,
}

pub(super) fn check(
    body: &Body,
    form: Form,
) -> Result<Vec<(&'static Rule, MatchedSetting<'_>)>, Unchecked> {
    if matches!(form, Form::Legacy) {
        match setting(body, "type")?.and_then(|attr| attr.value.as_str()) {
            Some("egress") => return Ok(Vec::new()),
            Some("ingress") => {}
            _ => return Err(("type", "expected a literal rule direction")),
        }
    }

    let standalone = matches!(form, Form::Standalone);
    let protocol_key = if standalone {
        "ip_protocol"
    } else {
        "protocol"
    };
    let protocol = setting(body, protocol_key)?.and_then(|attr| attr.value.as_str());
    // ICMP rules carry a message type and code, not ports: they open no service.
    if matches!(protocol, Some("icmp" | "icmpv6")) {
        return Ok(Vec::new());
    }
    let from = port(body, "from_port")?;
    let to = port(body, "to_port")?;
    let exposure = match (form, protocol, from, to) {
        (_, Some(protocol @ ("tcp" | "udp")), Some(from), Some(to)) if from <= to => {
            (protocol, from, to)
        }
        // ICMP rules carry a type and code, not ports: they open no service.
        (Form::Inline, Some("-1" | "all"), Some(0), Some(0))
        | (Form::Legacy, Some("-1" | "all"), Some(_), Some(_))
        // EC2 ignores the port range of an all-protocol rule, and the provider documents that
        // `ip_protocol = "-1"` means all port ranges.
        | (Form::Standalone, Some("-1"), _, _) => ("-1", 0, 65535),
        _ => {
            return Err((
                protocol_key,
                "expected supported literal TCP, UDP, ICMP or all-protocol ports",
            ))
        }
    };

    let sources = match form {
        Form::Inline => &["prefix_list_ids", "security_groups", "self"][..],
        Form::Legacy => &["prefix_list_ids", "source_security_group_id", "self"],
        Form::Standalone => &["prefix_list_id", "referenced_security_group_id"],
    };
    for &key in sources {
        if let Some(attr) = setting(body, key)? {
            let empty = match key {
                "self" if matches!(form, Form::Inline) => attr.value.as_bool() == Some(false),
                "prefix_list_ids" | "security_groups" => attr
                    .value
                    .as_array()
                    .is_some_and(|values| values.is_empty()),
                _ => false,
            };
            if !empty {
                return Err((key, "only literal CIDR sources are checked"));
            }
        }
    }

    let (v4, v6) = if standalone {
        ("cidr_ipv4", "cidr_ipv6")
    } else {
        ("cidr_blocks", "ipv6_cidr_blocks")
    };
    let ipv4 = setting(body, v4)?;
    let ipv6 = setting(body, v6)?;
    if standalone && ipv4.is_some() == ipv6.is_some() {
        return Err((v4, "expected exactly one CIDR source"));
    }
    let mut has_cidr = false;
    let mut public = [None; 2];
    for (index, (attr, key, ipv6)) in [(ipv4, v4, false), (ipv6, v6, true)]
        .into_iter()
        .enumerate()
    {
        let Some(attr) = attr else { continue };
        let invalid = (key, "expected literal CIDR network addresses");
        let mut check_cidr = |value: &Expression| -> Result<(), Unchecked> {
            let wide = public_cidr(value.as_str().ok_or(invalid)?, ipv6).ok_or(invalid)?;
            has_cidr = true;
            if wide {
                public[index] = Some(attr);
            }
            Ok(())
        };
        if standalone {
            check_cidr(&attr.value)?;
        } else {
            for value in attr.value.as_array().ok_or(invalid)?.iter() {
                check_cidr(value)?;
            }
        }
    }
    if !has_cidr {
        return Err((v4, "expected at least one CIDR source"));
    }
    let (attribute, families) = match public {
        [Some(attribute), Some(_)] => (attribute, "ipv4+ipv6"),
        [Some(attribute), None] => (attribute, "ipv4"),
        [None, Some(attribute)] => (attribute, "ipv6"),
        [None, None] => return Ok(Vec::new()),
    };
    let (protocol, from, to) = exposure;
    let fingerprint_value = format!("{protocol}:{from}-{to}:{families}");
    Ok(classify(protocol, from, to)
        .into_iter()
        .map(|rule| {
            let setting = MatchedSetting {
                attribute,
                fingerprint_value: fingerprint_value.clone().into(),
                message: None,
                baseline_eligible: true,
            };
            (rule, setting)
        })
        .collect())
}

fn port(body: &Body, key: &'static str) -> Result<Option<u64>, Unchecked> {
    setting(body, key)?
        .map(|attr| {
            attr.value
                .as_number()
                .and_then(|number| number.as_u64())
                .filter(|&port| port <= 65535)
                .ok_or((key, "expected a literal port number from 0 to 65535"))
        })
        .transpose()
}

pub(super) fn public_cidr(cidr: &str, ipv6: bool) -> Option<bool> {
    cidr_bounds(cidr, ipv6)?;
    Some(cidr.ends_with("/0"))
}

pub(super) fn cidr_bounds(cidr: &str, ipv6: bool) -> Option<(u128, u128)> {
    let (address, prefix) = cidr.split_once('/')?;
    // Canonical prefix lengths only: '/00' or '/032' is a malformed literal, not a guess.
    let canonical = prefix == "0" || !prefix.starts_with('0');
    if !canonical || !prefix.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let prefix = prefix.parse::<u32>().ok()?;
    let (address, bits) = match (address.parse::<IpAddr>().ok()?, ipv6) {
        (IpAddr::V4(address), false) => (u128::from(u32::from(address)), 32_u32),
        (IpAddr::V6(address), true) => (u128::from(address), 128_u32),
        _ => return None,
    };
    let host_bits = bits.checked_sub(prefix)?;
    if address.trailing_zeros() < host_bits {
        return None;
    }
    let host_mask = u128::MAX.checked_shr(128 - host_bits).unwrap_or(0);
    Some((address, address | host_mask))
}
