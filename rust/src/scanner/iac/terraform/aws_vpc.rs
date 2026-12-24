//! Peering routes and ordered ingress rules for network ACLs. Rules in
//! different ACLs or IP families cannot block one another.
use super::{
    direct_resource_attribute, ingress, label, literal_fields, resource_context, setting,
    unique_attributes, unparen, Block, Expression, Fields, Resources, Span, Unchecked,
};
use sha2::{Digest, Sha256};
use std::cell::OnceCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;

const PEER: &str = "vpc_peering_connection_id";
const ACL: &str = "aws_network_acl_rule";
const ROUTE: &str = "aws_route";
const INVALID: Unchecked = (
    "rule",
    "expected one literal network entry with supported settings",
);
const ORDER: Unchecked = (
    "ingress",
    "could not determine the order or coverage of network ACL rules",
);
pub(super) const RULES: [(&str, &str); 2] = [
    ("tf-aws-network-acl-public-admin", "includes a rule allowing remote administration from any address. If this rule takes effect, strangers could try to sign in. Limit the source to your administration network."),
    ("tf-aws-vpc-peering-default-route", "uses a peering connection as the default route. Traffic intended for other networks could go to the peer or be dropped. Restrict the route to the peer's network range."),
];

pub(super) fn supports(kind: &str) -> bool {
    matches!(
        kind,
        ACL | ROUTE
            | "aws_network_acl"
            | "aws_default_network_acl"
            | "aws_route_table"
            | "aws_default_route_table"
    )
}

fn specified(value: &Expression) -> bool {
    !value.is_null() && value.as_str() != Some("")
}

fn network<'a>(fields: &Fields<'a>, destination: bool) -> Option<(&'a str, bool)> {
    let keys = if destination {
        ["destination_cidr_block", "destination_ipv6_cidr_block"]
    } else {
        ["cidr_block", "ipv6_cidr_block"]
    };
    let mut ranges = keys.iter().enumerate().filter_map(|(i, k)| {
        fields
            .get(k)
            .filter(|value| specified(value))
            .map(|value| (i, value))
    });
    let (i, value) = ranges.next()?;
    if ranges.next().is_some() {
        return None;
    }
    Some((value.as_str()?, i == 1))
}

fn peer(fields: &Fields<'_>, separate: bool) -> Option<Option<String>> {
    let Some(target) = fields.get(PEER).filter(|v| specified(v)) else {
        return Some(None);
    };
    // The provider accepts empty placeholders for other route targets in lists.
    if fields.iter().any(|(key, v)| {
        *key != PEER && *key != "route_table_id" && key.ends_with("_id") && specified(v)
    }) {
        return None;
    }
    let peer = if let Some(id) = target.as_str() {
        let suffix = id.strip_prefix("pcx-")?;
        if !matches!(suffix.len(), 8 | 17) || !suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        format!("literal:{id}")
    } else {
        let ("aws_vpc_peering_connection", name, "id") = direct_resource_attribute(target)? else {
            return None;
        };
        format!("reference:{name}")
    };
    let (cidr, ipv6) = network(fields, separate)?;
    Some(ingress::public_cidr(cidr, ipv6)?.then(|| format!("{cidr}:{peer}")))
}

fn number(value: &Expression) -> Option<u64> {
    value.as_number()?.as_u64()
}

struct Entry {
    number: u64,
    deny: bool,
    ipv6: bool,
    bounds: (u128, u128),
    ports: Vec<u64>,
    narrow_ports: Vec<u64>,
    value: String,
}

fn admin(fields: &Fields<'_>, separate: bool) -> Option<Option<Entry>> {
    if separate {
        if let Some(egress) = fields.get("egress") {
            if egress.as_bool()? {
                return Some(None);
            }
        }
    }
    let (action, no) = if separate {
        ("rule_action", "rule_number")
    } else {
        ("action", "rule_no")
    };
    let deny = match fields.get(action)?.as_str()? {
        "allow" => false,
        "deny" => true,
        _ => return None,
    };
    let no = number(fields.get(no)?)?;
    if !(1..=32766).contains(&no) {
        return None;
    }
    let (cidr, ipv6) = network(fields, false)?;
    let bounds = ingress::cidr_bounds(cidr, ipv6)?;
    // Even an unrelated inbound entry occupies its rule number.
    let mut entry = Entry {
        number: no,
        deny,
        ipv6,
        bounds,
        ports: Vec::new(),
        narrow_ports: Vec::new(),
        value: String::new(),
    };
    let narrow = !deny && !cidr.ends_with("/0");
    // Even a narrower allow can take effect before a deny. Unreadable
    // ports or protocols must leave the check incomplete.
    let (protocol, start, end) = transport(fields, separate)?;
    let ports = ingress::ADMIN_PORTS
        .into_iter()
        .filter(|port| (start..=end).contains(port))
        .collect();
    if narrow {
        entry.narrow_ports = ports;
    } else {
        entry.ports = ports;
        entry.value = format!("{no}:{cidr}:{protocol}:{start}:{end}");
    }
    Some(Some(entry))
}

fn transport(fields: &Fields<'_>, separate: bool) -> Option<(String, u64, u64)> {
    let proto = fields.get("protocol")?;
    let protocol = if ingress::all_protocols(proto) {
        "-1".to_owned()
    } else {
        proto
            .as_str()
            .map(str::to_owned)
            .or_else(|| proto.as_number().map(ToString::to_string))?
    };
    let (start, end) = match protocol.as_str() {
        "-1" => {
            // The provider rejects nonzero ports on inline all-protocol rules.
            // EC2 ignores the port range on standalone all-protocol entries.
            if !separate
                && ["from_port", "to_port"]
                    .iter()
                    .any(|k| fields.get(k).and_then(|v| number(v)) != Some(0))
            {
                return None;
            }
            (0, 65535)
        }
        "tcp" | "6" => (
            number(fields.get("from_port")?)?,
            number(fields.get("to_port")?)?,
        ),
        "udp" | "17" | "icmp" | "1" | "icmpv6" | "58" => (0, 0),
        _ => return None,
    };
    (start <= end && end <= 65535).then_some((protocol, start, end))
}

// Merge adjacent as well as overlapping ranges. Two earlier /1 denies
// can cover an entire /0 even though neither does so on its own.
#[derive(Default)]
struct Ranges {
    ranges: BTreeMap<u128, u128>,
    digest: OnceCell<String>,
}

impl Ranges {
    fn add(&mut self, (mut start, mut end): (u128, u128)) {
        self.digest.take();
        while let Some((&left, &right)) = self.ranges.range(..=end.saturating_add(1)).next_back() {
            if right.saturating_add(1) < start {
                break;
            }
            self.ranges.remove(&left);
            start = start.min(left);
            end = end.max(right);
        }
        self.ranges.insert(start, end);
    }

    // Hash the ordered union once per change. Many allows can share the same
    // earlier denies without copying the entire range list into each finding.
    fn digest(&self) -> &str {
        self.digest.get_or_init(|| {
            let mut hash = Sha256::new();
            // Batch the same big-endian endpoints to avoid two SHA updates
            // per range when long lists alternate between denies and allows.
            let mut batch = [0_u8; 4096];
            let mut used = 0;
            for (start, end) in &self.ranges {
                batch[used..used + 16].copy_from_slice(&start.to_be_bytes());
                batch[used + 16..used + 32].copy_from_slice(&end.to_be_bytes());
                used += 32;
                if used == batch.len() {
                    hash.update(&batch[..]);
                    used = 0;
                }
            }
            hash.update(&batch[..used]);
            format!("{:x}", hash.finalize())
        })
    }

    fn overlaps(&self, (start, end): (u128, u128)) -> impl Iterator<Item = (u128, u128)> + '_ {
        let first = self
            .ranges
            .range(..=start)
            .next_back()
            .map_or(start, |(&left, _)| left);
        self.ranges
            .range(first..=end)
            .filter_map(move |(&left, &right)| {
                (right >= start).then_some((left.max(start), right.min(end)))
            })
    }

    fn covers(&self, (start, end): (u128, u128)) -> bool {
        self.ranges
            .range(..=start)
            .next_back()
            .is_some_and(|(_, &last)| last >= end)
    }
}

#[derive(Default)]
struct Coverage {
    denied: Ranges,
    allowed_first: Ranges,
    openings: Ranges,
}

impl Coverage {
    // Only addresses that have not already matched a deny can win first.
    fn allow_narrow(&mut self, (mut start, end): (u128, u128)) {
        for (left, right) in self.denied.overlaps((start, end)) {
            if start < left {
                self.allowed_first.add((start, left - 1));
            }
            if right == end {
                return;
            }
            start = right + 1;
        }
        self.allowed_first.add((start, end));
    }

    fn deny(&mut self, bounds: (u128, u128)) {
        if self.denied.covers(bounds) {
            return;
        }
        if !self.allowed_first.ranges.is_empty() {
            for overlap in self.allowed_first.overlaps(bounds) {
                self.openings.add(overlap);
            }
        }
        self.denied.add(bounds);
    }
}

// The key is a span for inline entries or the Terraform resource label
// for standalone rules. Only lower rule numbers may block an allow.
fn ordered<K: Clone>(
    mut entries: Vec<(K, Entry)>,
    mut record: impl FnMut(K, Option<String>),
) -> Vec<K> {
    entries.sort_by_key(|(_, e)| (e.number, e.deny));
    let mut tied = Vec::new();
    for group in entries.chunk_by(|a, b| a.1.number == b.1.number) {
        if group.len() < 2 {
            continue;
        }
        let relevant = group.iter().filter(|(_, e)| !e.ports.is_empty());
        if relevant.clone().any(|(_, e)| e.deny) || relevant.clone().count() > 1 {
            tied.extend(relevant.map(|(key, _)| key.clone()));
        }
    }
    let mut coverage = HashMap::<(bool, u64), Coverage>::new();
    for (key, mut entry) in entries {
        for port in entry.narrow_ports {
            coverage
                .entry((entry.ipv6, port))
                .or_default()
                .allow_narrow(entry.bounds);
        }
        if entry.ports.is_empty() {
            continue;
        }
        if entry.deny {
            for port in entry.ports {
                coverage
                    .entry((entry.ipv6, port))
                    .or_default()
                    .deny(entry.bounds);
            }
            continue;
        }
        let state = |port: &u64| coverage.get(&(entry.ipv6, *port));
        // Even a port removed below can have a narrower first-match
        // exception. Bind it to the finding for the remaining ports.
        let mut openings = String::new();
        entry.ports.retain(|port| {
            let Some(c) = state(port) else {
                return true;
            };
            if !c.openings.ranges.is_empty() {
                openings.push_str(&format!(":open:{port}:{}", c.openings.digest()));
            }
            !c.denied.covers(entry.bounds)
        });
        let value = (!entry.ports.is_empty()).then(|| {
            let mut id = format!("{}:{:?}", entry.value, entry.ports);
            for port in &entry.ports {
                if let Some(c) = state(port).filter(|c| !c.denied.ranges.is_empty()) {
                    id.push_str(&format!(":{port}:{}", c.denied.digest()));
                }
            }
            id.push_str(&openings);
            id
        });
        record(key, value);
    }
    tied
}

#[derive(Default)]
pub(super) struct AclRules<'a> {
    findings: HashMap<&'a str, String>,
    unchecked: HashMap<&'a str, Unchecked>,
}

fn acl_id<'a>(fields: &Fields<'a>) -> Option<(&'a str, &'a str)> {
    let id = *fields.get("network_acl_id")?;
    if let Some(literal) = id.as_str().filter(|v| !v.is_empty()) {
        return Some(("literal", literal));
    }
    let (kind, name, attr) = direct_resource_attribute(id)?;
    match (kind, attr) {
        ("aws_network_acl" | "aws_default_network_acl", "id")
        | ("aws_vpc", "default_network_acl_id") => Some((kind, name)),
        _ => None,
    }
}

fn outbound(block: &Block) -> bool {
    matches!(setting(&block.body, "egress"), Ok(Some(a)) if unparen(&a.value).as_bool() == Some(true))
}

// Scan the entire folder before filtering named files. A deny can be
// declared in a sibling file, and unresolved targets cannot prove a block.
pub(super) fn standalone<'a>(resources: &Resources<'a>, aws: bool) -> AclRules<'a> {
    let mut result = AclRules::default();
    let mut groups = HashMap::<_, Vec<_>>::new();
    let mut uncertain = HashSet::new();
    let mut unknown_target = false;
    for (&(kind, name), &block) in resources {
        if kind != ACL {
            continue;
        }
        let Some(block) = block else {
            unknown_target = true;
            continue;
        };
        if outbound(block) {
            continue;
        }
        let fields = unique_attributes(&block.body);
        let target = fields.as_ref().and_then(acl_id);
        let entry = fields.as_ref().and_then(|f| {
            resource_context(block, (kind, name), aws, resources).ok()?;
            if block.body.blocks().next().is_some() {
                return None;
            }
            admin(f, true)
        });
        // Keep an unresolved allow separate. An unresolved deny could
        // apply to any of the allow entries in the scanned files.
        let id = target.unwrap_or(("unresolved", name));
        match entry {
            Some(None) => continue,
            Some(Some(entry)) => {
                if entry.ports.is_empty() && entry.narrow_ports.is_empty() && target.is_none() {
                    continue;
                }
                unknown_target |= target.is_none() && entry.deny;
                groups.entry(id).or_default().push((name, entry));
            }
            None => {
                // An unreadable allow cannot shadow a neighbouring allow.
                if !matches!(setting(&block.body, "rule_action"), Ok(Some(a)) if unparen(&a.value).as_str() == Some("allow"))
                {
                    unknown_target |= target.is_none();
                    uncertain.insert(id);
                }
                result.unchecked.insert(name, INVALID);
                continue;
            }
        }
        if target.is_none() {
            result.unchecked.insert(name, ORDER);
        }
    }
    for (id, entries) in groups {
        let mut allows = Vec::new();
        let tied = ordered(entries, |name, value| {
            allows.push(name);
            if let Some(value) = value {
                result.findings.insert(name, value);
            }
        });
        if !tied.is_empty() || unknown_target || uncertain.contains(&id) {
            allows.extend(tied);
            result
                .unchecked
                .extend(allows.into_iter().map(|name| (name, ORDER)));
        }
    }
    result
}

pub(super) struct Finding {
    pub(super) rule: (&'static str, &'static str),
    pub(super) span: Range<usize>,
    pub(super) key: &'static str,
    pub(super) value: String,
}

pub(super) fn check(
    block: &Block,
    address: (&str, &str),
    aws: bool,
    resources: &Resources<'_>,
    rules: &mut AclRules<'_>,
    mut emit: impl FnMut(Finding),
) -> Result<(), Unchecked> {
    if address.0 == ACL && outbound(block) {
        return Ok(());
    }
    resource_context(block, address, aws, resources)?;
    if address.0 == ACL {
        if let Some(value) = rules.findings.remove(address.1) {
            emit(Finding {
                rule: RULES[0],
                span: block.span().ok_or(INVALID)?,
                key: "ingress",
                value,
            });
        }
        return match rules.unchecked.remove(address.1) {
            Some(reason) => Err(reason),
            None => Ok(()),
        };
    }
    let separate = address.0 == ROUTE;
    let route = matches!(
        address.0,
        ROUTE | "aws_route_table" | "aws_default_route_table"
    );
    let key = if route { "route" } else { "ingress" };
    let mut unread = false;
    if block.body.blocks().any(|b| b.ident.as_str() == "lifecycle") {
        return Err(INVALID);
    }
    let mut entries = Vec::new();
    let mut inspect = |fields: Option<Fields<'_>>, span: Option<Range<usize>>| {
        let (Some(fields), Some(span)) = (fields, span) else {
            unread = true;
            return;
        };
        if route {
            match peer(&fields, separate) {
                Some(Some(value)) => emit(Finding {
                    rule: RULES[1],
                    span,
                    key,
                    value,
                }),
                Some(None) => {}
                None => unread = true,
            }
        } else {
            match admin(&fields, false) {
                Some(Some(entry)) => entries.push((span, entry)),
                Some(None) => {}
                None => unread = true,
            }
        }
    };
    if separate {
        if block.body.blocks().next().is_some() {
            return Err(INVALID);
        }
        inspect(unique_attributes(&block.body), block.span());
    } else {
        let items = setting(&block.body, key)?;
        for child in block.body.blocks() {
            match child.ident.as_str() {
                name if name == key => {
                    if items.is_some() {
                        return Err(INVALID);
                    }
                    let valid = child.labels.is_empty() && child.body.blocks().next().is_none();
                    inspect(
                        if valid {
                            unique_attributes(&child.body)
                        } else {
                            None
                        },
                        child.span(),
                    );
                }
                "egress" if !route => {}
                "dynamic" if label(child, 0) == Some("egress") && !route => {}
                _ => inspect(None, child.span()),
            }
        }
        if let Some(attr) = items {
            for item in unparen(&attr.value).as_array().ok_or(INVALID)?.iter() {
                inspect(literal_fields(item), item.span());
            }
        }
    }
    let tied = ordered(entries, |span, value| {
        if let Some(value) = value {
            emit(Finding {
                rule: RULES[0],
                span,
                key,
                value,
            });
        }
    });
    if !tied.is_empty() {
        return Err(ORDER);
    }
    if unread {
        Err(INVALID)
    } else {
        Ok(())
    }
}
