//! Google Cloud networking, project defaults, SSL policy and Cloud DNS checks:
//! - `google_compute_firewall`: ingress rules opening RDP (3389), SSH (22) or every port to `/0`
//! - `google_compute_network`: `auto_create_subnetworks` left on (defaults to true)
//! - `google_project`: `auto_create_network` left on (defaults to true)
//! - `google_compute_subnetwork`: VPC flow logs (`log_config`) omitted or sampled at 0
//! - `google_compute_ssl_policy`: `min_tls_version` below TLS 1.2 (defaults to `TLS_1_0`)
//! - `google_dns_policy`: query logging (`enable_logging`) disabled (defaults to false)
//! - `google_dns_managed_zone`: DNSSEC disabled on public zones, or weak `rsasha1` signing key

use super::google::{attribute, blocks, boolean, single, span, string, Assessment, Rule};
use super::{unparen, Unchecked};
use hcl_edit::{
    expr::Expression,
    structure::{Attribute, Block, Body},
};
use std::net::{Ipv4Addr, Ipv6Addr};

pub(super) fn supported(kind: &str) -> bool {
    matches!(
        kind,
        "google_compute_firewall"
            | "google_compute_network"
            | "google_project"
            | "google_compute_subnetwork"
            | "google_compute_ssl_policy"
            | "google_dns_policy"
            | "google_dns_managed_zone"
    )
}

const FIREWALL_RDP: Rule = Rule {
    id: "tf-gcp-firewall-rdp-open",
    message: "This firewall rule allows Windows Remote Desktop (port 3389) from the entire internet, exposing servers to automated login attacks. Limit source_ranges to trusted office or VPN addresses, or use Identity-Aware Proxy instead.",
    severity: "high",
};
const FIREWALL_SSH: Rule = Rule {
    id: "tf-gcp-firewall-ssh-open",
    message: "This firewall rule allows SSH (port 22) from the entire internet, letting anyone attempt remote logins against your servers. Limit source_ranges to trusted addresses, or connect through Identity-Aware Proxy instead.",
    severity: "high",
};
const FIREWALL_ALL_PORTS: Rule = Rule {
    id: "tf-gcp-firewall-all-ports-open",
    message: "This firewall rule opens every port to the entire internet, exposing internal services that should never be public. List only the specific ports you need to expose and narrow source_ranges.",
    severity: "high",
};
const NETWORK_AUTO_SUBNETS: Rule = Rule {
    id: "tf-gcp-network-auto-create-subnetworks",
    message: "This VPC network automatically creates default subnets in every region with broad IP ranges, making network boundaries harder to control. Set auto_create_subnetworks to false and define only the subnets you need.",
    severity: "medium",
};
const PROJECT_AUTO_NETWORK: Rule = Rule {
    id: "tf-gcp-project-auto-create-network",
    message: "This Google Cloud project creates the default network automatically, which comes with pre-created subnets and overly broad firewall rules. Set auto_create_network to false and create your own network.",
    severity: "medium",
};
const SUBNETWORK_FLOW_LOGS: Rule = Rule {
    id: "tf-gcp-subnetwork-flow-logs-disabled",
    message: "This subnetwork has VPC flow logging turned off, so network traffic is not recorded for troubleshooting or security investigations. Add a log_config block with flow_sampling above 0 to record traffic.",
    severity: "medium",
};
const SSL_POLICY_WEAK_TLS: Rule = Rule {
    id: "tf-gcp-ssl-policy-weak-tls",
    message: "This SSL policy permits outdated TLS versions older than TLS 1.2, which have known cryptographic weaknesses. Set min_tls_version to TLS_1_2 or TLS_1_3.",
    severity: "medium",
};
const DNS_POLICY_LOGGING: Rule = Rule {
    id: "tf-gcp-dns-policy-logging-disabled",
    message: "This Cloud DNS policy leaves query logging turned off, which hides suspicious DNS lookups from your audit logs. Set enable_logging to true.",
    severity: "medium",
};
const DNS_DNSSEC_DISABLED: Rule = Rule {
    id: "tf-gcp-dns-dnssec-disabled",
    message: "This public Cloud DNS zone has DNSSEC turned off, leaving its DNS records open to spoofing and cache poisoning. Add a dnssec_config block with state set to on.",
    severity: "medium",
};
const DNS_DNSSEC_RSASHA1: Rule = Rule {
    id: "tf-gcp-dns-dnssec-rsasha1",
    message: "This Cloud DNS zone signs DNSSEC keys with SHA-1 (rsasha1), a weak algorithm that is no longer considered safe. Change algorithm to rsasha256 or ecdsap256sha256.",
    severity: "medium",
};

pub(super) static RULES: [&Rule; 10] = [
    &FIREWALL_RDP,
    &FIREWALL_SSH,
    &FIREWALL_ALL_PORTS,
    &NETWORK_AUTO_SUBNETS,
    &PROJECT_AUTO_NETWORK,
    &SUBNETWORK_FLOW_LOGS,
    &SSL_POLICY_WEAK_TLS,
    &DNS_POLICY_LOGGING,
    &DNS_DNSSEC_DISABLED,
    &DNS_DNSSEC_RSASHA1,
];

pub(super) fn check(resource: &Block, kind: &str, out: &mut Assessment) {
    match kind {
        "google_compute_firewall" => firewall(resource, out),
        "google_compute_network" => network(resource, out),
        "google_project" => project(resource, out),
        "google_compute_subnetwork" => subnetwork(resource, out),
        "google_compute_ssl_policy" => ssl_policy(resource, out),
        "google_dns_policy" => dns_policy(resource, out),
        "google_dns_managed_zone" => dns_managed_zone(resource, out),
        _ => {}
    }
}

enum SourceScope {
    Public,
    Private,
    Unknown(Unchecked),
}

struct AllowSummary {
    all_ports: bool,
    rdp: bool,
    ssh: bool,
    at_span: std::ops::Range<usize>,
    setting: &'static str,
    unknown: Option<Unchecked>,
}

fn firewall(resource: &Block, out: &mut Assessment) {
    let body = &resource.body;
    match attribute(body, "disabled") {
        Ok(None) => {}
        Ok(Some(attr)) => match boolean(&attr.value) {
            Some(true) => return,
            Some(false) => {}
            None => {
                out.unchecked
                    .insert(("disabled", "expected a literal true or false"));
                return;
            }
        },
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    }
    match attribute(body, "direction") {
        Ok(None) => {}
        Ok(Some(attr)) => match string(&attr.value) {
            Some(dir) if dir.eq_ignore_ascii_case("INGRESS") => {}
            Some(dir) if dir.eq_ignore_ascii_case("EGRESS") => return,
            _ => {
                out.unchecked
                    .insert(("direction", "expected literal INGRESS or EGRESS"));
                return;
            }
        },
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    }
    let deny = match blocks(body, "deny") {
        Ok(found) => found,
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    };
    let allow = match blocks(body, "allow") {
        Ok(found) => found,
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    };
    if !deny.is_empty() {
        if !allow.is_empty() {
            out.unchecked
                .insert(("allow", "cannot declare both allow and deny blocks"));
        }
        return;
    }
    if allow.is_empty() {
        out.unchecked
            .insert(("allow", "expected at least one allow or deny block"));
        return;
    }

    let summaries: Vec<AllowSummary> = allow.iter().map(|block| summarize_allow(block)).collect();
    let any_exposed = summaries.iter().any(|s| s.all_ports || s.rdp || s.ssh);
    let any_unknown_allow = summaries.iter().any(|s| s.unknown.is_some());

    // Either side can settle the rule as clean on its own: no sensitive/all port, or no public source.
    let source = source_scope(body);
    if matches!(source, SourceScope::Private) {
        return;
    }
    if !any_exposed && !any_unknown_allow {
        return;
    }
    match source {
        SourceScope::Private => return,
        SourceScope::Unknown(reason) => {
            out.unchecked.insert(reason);
            for summary in summaries {
                if let Some(reason) = summary.unknown {
                    out.unchecked.insert(reason);
                }
            }
            return;
        }
        SourceScope::Public => {}
    }

    for summary in summaries {
        if summary.all_ports {
            out.report(
                &FIREWALL_ALL_PORTS,
                summary.setting,
                summary.at_span.clone(),
            );
        }
        if summary.rdp {
            out.report(&FIREWALL_RDP, summary.setting, summary.at_span.clone());
        }
        if summary.ssh {
            out.report(&FIREWALL_SSH, summary.setting, summary.at_span.clone());
        }
        if let Some(reason) = summary.unknown {
            // An unreadable port entry cannot widen a block that already opens every port.
            if !summary.all_ports {
                out.unchecked.insert(reason);
            }
        }
    }
}

fn has_nonempty_literal_list(body: &Body, key: &'static str) -> Result<Option<bool>, Unchecked> {
    let Some(attr) = attribute(body, key)? else {
        return Ok(None);
    };
    match unparen(&attr.value) {
        Expression::Array(items) => Ok(Some(!items.is_empty())),
        _ => Err((key, "expected a literal list")),
    }
}

/// Determines whether an ingress firewall rule admits traffic from `/0` (`0.0.0.0/0` or `::/0`).
/// GCP defaults `source_ranges` to `["0.0.0.0/0"]` when `source_ranges`, `source_tags` and
/// `source_service_accounts` are all omitted.
fn source_scope(body: &Body) -> SourceScope {
    let ranges = match attribute(body, "source_ranges") {
        Ok(found) => found,
        Err(reason) => return SourceScope::Unknown(reason),
    };
    let tags = has_nonempty_literal_list(body, "source_tags");
    let accounts = has_nonempty_literal_list(body, "source_service_accounts");
    let restricted_by_identity =
        matches!(tags, Ok(Some(true))) || matches!(accounts, Ok(Some(true)));

    let Some(ranges_attr) = ranges else {
        if restricted_by_identity {
            return SourceScope::Private;
        }
        if matches!(tags, Ok(None)) && matches!(accounts, Ok(None)) {
            // None of source_ranges, source_tags, source_service_accounts is set: GCP defaults to 0.0.0.0/0.
            return SourceScope::Public;
        }
        if let Err(reason) = tags.and(accounts) {
            return SourceScope::Unknown(reason);
        }
        return SourceScope::Unknown((
            "source_ranges",
            "empty source_tags or source_service_accounts without source_ranges is not checked",
        ));
    };

    let Expression::Array(items) = unparen(&ranges_attr.value) else {
        return SourceScope::Unknown(("source_ranges", "expected a literal list of CIDR ranges"));
    };
    if items.is_empty() {
        return if restricted_by_identity {
            SourceScope::Private
        } else {
            SourceScope::Unknown((
                "source_ranges",
                "empty source_ranges without source_tags or source_service_accounts is not checked",
            ))
        };
    }

    let mut unreadable = false;
    for item in items.iter() {
        match string(item).and_then(|cidr| is_public_cidr(&cidr)) {
            Some(true) => return SourceScope::Public,
            Some(false) => {}
            None => unreadable = true,
        }
    }
    if unreadable {
        SourceScope::Unknown(("source_ranges", "expected literal IPv4 or IPv6 CIDR ranges"))
    } else {
        SourceScope::Private
    }
}

/// True for `/0` IPv4 or IPv6 CIDRs (`0.0.0.0/0`, `::/0`), false for narrower valid CIDRs,
/// and `None` for non-CIDR or invalid values.
fn is_public_cidr(value: &str) -> Option<bool> {
    let (addr, prefix) = value.split_once('/')?;
    if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let bits: u8 = prefix.parse().ok()?;
    if addr.parse::<Ipv4Addr>().is_ok() {
        return match bits {
            0 => Some(true),
            1..=32 => Some(false),
            _ => None,
        };
    }
    if addr.parse::<Ipv6Addr>().is_ok() {
        return match bits {
            0 => Some(true),
            1..=128 => Some(false),
            _ => None,
        };
    }
    None
}

fn summarize_allow(block: &Block) -> AllowSummary {
    let at_block = span(block);
    let protocol = match attribute(&block.body, "protocol") {
        Ok(Some(attr)) => match string(&attr.value) {
            Some(value) => value.to_ascii_lowercase(),
            None => {
                return AllowSummary {
                    all_ports: false,
                    rdp: false,
                    ssh: false,
                    at_span: at_block,
                    setting: "allow",
                    unknown: Some(("protocol", "expected a literal protocol name or number")),
                };
            }
        },
        Ok(None) => {
            return AllowSummary {
                all_ports: false,
                rdp: false,
                ssh: false,
                at_span: at_block,
                setting: "allow",
                unknown: Some(("protocol", "expected a protocol setting")),
            };
        }
        Err(reason) => {
            return AllowSummary {
                all_ports: false,
                rdp: false,
                ssh: false,
                at_span: at_block,
                setting: "allow",
                unknown: Some(reason),
            };
        }
    };

    let ports_attr = match attribute(&block.body, "ports") {
        Ok(found) => found,
        Err(reason) => {
            return AllowSummary {
                all_ports: false,
                rdp: false,
                ssh: false,
                at_span: at_block,
                setting: "allow",
                unknown: Some(reason),
            };
        }
    };

    let is_tcp = matches!(protocol.as_str(), "tcp" | "6");
    let is_udp = matches!(protocol.as_str(), "udp" | "17");
    if protocol == "all" {
        if ports_attr.is_some() {
            return AllowSummary {
                all_ports: false,
                rdp: false,
                ssh: false,
                at_span: at_block,
                setting: "allow",
                unknown: Some(("ports", "protocol \"all\" cannot specify ports")),
            };
        }
        return AllowSummary {
            all_ports: true,
            rdp: true,
            ssh: true,
            at_span: at_block,
            setting: "allow",
            unknown: None,
        };
    }
    if matches!(
        protocol.as_str(),
        "icmp" | "1" | "esp" | "50" | "ah" | "51" | "ipip" | "4" | "sctp" | "132" | "58" | "icmpv6"
    ) {
        return AllowSummary {
            all_ports: false,
            rdp: false,
            ssh: false,
            at_span: at_block,
            setting: "allow",
            unknown: None,
        };
    }
    if !is_tcp && !is_udp {
        return AllowSummary {
            all_ports: false,
            rdp: false,
            ssh: false,
            at_span: at_block,
            setting: "allow",
            unknown: Some(("protocol", "expected a supported GCP firewall protocol")),
        };
    }

    let Some(ports_attr) = ports_attr else {
        // Omitting ports on TCP or UDP allows all ports (0-65535).
        return AllowSummary {
            all_ports: true,
            rdp: true,
            ssh: is_tcp,
            at_span: at_block,
            setting: "allow",
            unknown: None,
        };
    };

    let at_ports = span(ports_attr);
    let Expression::Array(items) = unparen(&ports_attr.value) else {
        return AllowSummary {
            all_ports: false,
            rdp: false,
            ssh: false,
            at_span: at_ports,
            setting: "allow.ports",
            unknown: Some(("ports", "expected a literal list of ports or port ranges")),
        };
    };
    if items.is_empty() {
        // Empty ports list on TCP or UDP allows all ports (0-65535).
        return AllowSummary {
            all_ports: true,
            rdp: true,
            ssh: is_tcp,
            at_span: at_ports,
            setting: "allow.ports",
            unknown: None,
        };
    }

    let mut all_ports = false;
    let mut rdp = false;
    let mut ssh = false;
    let mut unknown = None;
    for item in items.iter() {
        match string(item).and_then(|s| parse_port_range(&s)) {
            Some((start, end)) => {
                if start <= 1 && end == 65535 {
                    all_ports = true;
                }
                if start <= 3389 && 3389 <= end {
                    rdp = true;
                }
                if is_tcp && start <= 22 && 22 <= end {
                    ssh = true;
                }
            }
            None => {
                unknown = Some(("ports", "expected literal port numbers or start-end ranges"));
            }
        }
    }
    AllowSummary {
        all_ports,
        rdp,
        ssh,
        at_span: at_ports,
        setting: "allow.ports",
        unknown,
    }
}

fn parse_port(text: &str) -> Option<u16> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<u16>().ok()
}

fn parse_port_range(text: &str) -> Option<(u16, u16)> {
    match text.split_once('-') {
        Some((start, end)) => {
            let a = parse_port(start)?;
            let b = parse_port(end)?;
            (a <= b).then_some((a, b))
        }
        None => {
            let port = parse_port(text)?;
            Some((port, port))
        }
    }
}

fn network(resource: &Block, out: &mut Assessment) {
    match attribute(&resource.body, "auto_create_subnetworks") {
        Ok(None) => out.report(
            &NETWORK_AUTO_SUBNETS,
            "auto_create_subnetworks",
            span(resource),
        ),
        Ok(Some(attr)) => match boolean(&attr.value) {
            Some(false) => {}
            Some(true) => out.report(&NETWORK_AUTO_SUBNETS, "auto_create_subnetworks", span(attr)),
            None => {
                out.unchecked.insert((
                    "auto_create_subnetworks",
                    "expected a literal true or false",
                ));
            }
        },
        Err(reason) => {
            out.unchecked.insert(reason);
        }
    }
}

fn project(resource: &Block, out: &mut Assessment) {
    match attribute(&resource.body, "auto_create_network") {
        Ok(None) => out.report(&PROJECT_AUTO_NETWORK, "auto_create_network", span(resource)),
        Ok(Some(attr)) => match boolean(&attr.value) {
            Some(false) => {}
            Some(true) => out.report(&PROJECT_AUTO_NETWORK, "auto_create_network", span(attr)),
            None => {
                out.unchecked
                    .insert(("auto_create_network", "expected a literal true or false"));
            }
        },
        Err(reason) => {
            out.unchecked.insert(reason);
        }
    }
}

fn subnetwork(resource: &Block, out: &mut Assessment) {
    // Proxy-only subnets (where GCP does not support VPC Flow Logs) and specialized
    // infrastructure subnets that host no VM interfaces (so flow logs record nothing).
    match attribute(&resource.body, "purpose") {
        Ok(None) => {}
        Ok(Some(attr)) => match string(&attr.value).as_deref() {
            Some(
                "REGIONAL_MANAGED_PROXY"
                | "GLOBAL_MANAGED_PROXY"
                | "INTERNAL_HTTPS_LOAD_BALANCER"
                | "PRIVATE_SERVICE_CONNECT"
                | "PEER_MIGRATION"
                | "PRIVATE_NAT",
            ) => return,
            Some("PRIVATE" | "PRIVATE_RFC_1918") => {}
            _ => {
                out.unchecked
                    .insert(("purpose", "expected a literal supported subnetwork purpose"));
                return;
            }
        },
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    }
    match single(&resource.body, "log_config") {
        Ok(None) => match attribute(&resource.body, "enable_flow_logs") {
            Ok(Some(attr)) => match boolean(&attr.value) {
                Some(true) => {}
                Some(false) => out.report(&SUBNETWORK_FLOW_LOGS, "enable_flow_logs", span(attr)),
                None => {
                    out.unchecked
                        .insert(("enable_flow_logs", "expected a literal true or false"));
                }
            },
            Ok(None) => out.report(&SUBNETWORK_FLOW_LOGS, "log_config", span(resource)),
            Err(reason) => {
                out.unchecked.insert(reason);
            }
        },
        Ok(Some(log_config)) => match attribute(&log_config.body, "flow_sampling") {
            Ok(None) => {}
            Ok(Some(attr)) => match sampling_rate(attr) {
                Some(0.0) => {
                    out.report(
                        &SUBNETWORK_FLOW_LOGS,
                        "log_config.flow_sampling",
                        span(attr),
                    );
                }
                Some(rate) if rate > 0.0 && rate <= 1.0 => {}
                _ => {
                    out.unchecked.insert((
                        "flow_sampling",
                        "expected a literal flow_sampling rate between 0 and 1",
                    ));
                }
            },
            Err(reason) => {
                out.unchecked.insert(reason);
            }
        },
        Err(reason) => {
            out.unchecked.insert(reason);
        }
    }
}

fn sampling_rate(attr: &Attribute) -> Option<f64> {
    let rate = match unparen(&attr.value) {
        Expression::Number(number) => number.value().as_f64()?,
        Expression::String(text) => text.value().parse::<f64>().ok()?,
        _ => return None,
    };
    rate.is_finite().then_some(rate)
}

fn ssl_policy(resource: &Block, out: &mut Assessment) {
    // RESTRICTED only offers TLS 1.2+ cipher suites (disallowing TLS 1.0/1.1 regardless of
    // min_tls_version), and GCP rejects FIPS_202205 below TLS 1.2.
    let unknown_profile = match attribute(&resource.body, "profile") {
        Ok(None) => None,
        Ok(Some(attr)) => match string(&attr.value).as_deref() {
            Some("RESTRICTED" | "FIPS_202205") => return,
            Some("COMPATIBLE" | "MODERN" | "CUSTOM") => None,
            _ => Some(("profile", "expected a literal supported SSL policy profile")),
        },
        Err(reason) => Some(reason),
    };

    match attribute(&resource.body, "min_tls_version") {
        Ok(None) => {
            if let Some(reason) = unknown_profile {
                out.unchecked.insert(reason);
            } else {
                out.report(&SSL_POLICY_WEAK_TLS, "min_tls_version", span(resource));
            }
        }
        Ok(Some(attr)) => match string(&attr.value).as_deref() {
            Some("TLS_1_2" | "TLS_1_3") => {}
            Some("TLS_1_0" | "TLS_1_1") => {
                if let Some(reason) = unknown_profile {
                    out.unchecked.insert(reason);
                } else {
                    out.report(&SSL_POLICY_WEAK_TLS, "min_tls_version", span(attr));
                }
            }
            _ => {
                if let Some(reason) = unknown_profile {
                    out.unchecked.insert(reason);
                }
                out.unchecked.insert((
                    "min_tls_version",
                    "expected a literal supported TLS version",
                ));
            }
        },
        Err(reason) => {
            if let Some(profile_reason) = unknown_profile {
                out.unchecked.insert(profile_reason);
            }
            out.unchecked.insert(reason);
        }
    }
}

fn dns_policy(resource: &Block, out: &mut Assessment) {
    match attribute(&resource.body, "enable_logging") {
        Ok(None) => out.report(&DNS_POLICY_LOGGING, "enable_logging", span(resource)),
        Ok(Some(attr)) => match boolean(&attr.value) {
            Some(true) => {}
            Some(false) => out.report(&DNS_POLICY_LOGGING, "enable_logging", span(attr)),
            None => {
                out.unchecked
                    .insert(("enable_logging", "expected a literal true or false"));
            }
        },
        Err(reason) => {
            out.unchecked.insert(reason);
        }
    }
}

fn dns_managed_zone(resource: &Block, out: &mut Assessment) {
    // Cloud DNSSEC applies only to public zones; private zones cannot enable it.
    match attribute(&resource.body, "visibility") {
        Ok(None) => {}
        Ok(Some(attr)) => match string(&attr.value).as_deref() {
            Some("private") => return,
            Some("public") => {}
            _ => {
                out.unchecked
                    .insert(("visibility", "expected literal public or private"));
                return;
            }
        },
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    }
    let dnssec = match single(&resource.body, "dnssec_config") {
        Ok(Some(block)) => block,
        Ok(None) => {
            out.report(&DNS_DNSSEC_DISABLED, "dnssec_config", span(resource));
            return;
        }
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    };
    match attribute(&dnssec.body, "state") {
        Ok(None) => out.report(&DNS_DNSSEC_DISABLED, "dnssec_config.state", span(dnssec)),
        Ok(Some(attr)) => match string(&attr.value).as_deref() {
            Some("on" | "transfer") => {}
            Some("off") => out.report(&DNS_DNSSEC_DISABLED, "dnssec_config.state", span(attr)),
            _ => {
                out.unchecked
                    .insert(("state", "expected literal on, off or transfer"));
            }
        },
        Err(reason) => {
            out.unchecked.insert(reason);
        }
    }
    let key_specs = match blocks(&dnssec.body, "default_key_specs") {
        Ok(found) => found,
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    };
    for spec in key_specs {
        match attribute(&spec.body, "algorithm") {
            Ok(None) => {}
            Ok(Some(attr)) => match string(&attr.value) {
                Some(alg) if alg.eq_ignore_ascii_case("rsasha1") => {
                    out.report(
                        &DNS_DNSSEC_RSASHA1,
                        "dnssec_config.default_key_specs.algorithm",
                        span(attr),
                    );
                }
                Some(alg)
                    if matches!(
                        alg.to_ascii_lowercase().as_str(),
                        "rsasha256" | "rsasha512" | "ecdsap256sha256" | "ecdsap384sha384"
                    ) => {}
                _ => {
                    out.unchecked
                        .insert(("algorithm", "expected a literal supported DNSSEC algorithm"));
                }
            },
            Err(reason) => {
                out.unchecked.insert(reason);
            }
        }
    }
}
