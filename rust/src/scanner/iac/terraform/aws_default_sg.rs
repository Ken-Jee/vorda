//! EC2.2 applies to the default group as a whole, even for private or self-only
//! rules. An empty managed group removes AWS's default rules.
use super::{
    direct_resource_attribute, ingress, label, literal_fields, setting,
    unexpanded_default_resource, unique_attributes, unparen, Body, Fields, HashMap, Resources,
    Unchecked,
};
use std::collections::BTreeSet;

pub(super) const RULE: (&str, &str) = (
    "tf-aws-default-sg-allows-traffic",
    "allows traffic through the default security group. Servers assigned to it by mistake could inherit unwanted access. Move needed rules to dedicated groups and remove all rules from the default group.",
);

const UNKNOWN: &str = "expected literal traffic rules with known ports and network addresses";

fn fields(body: &Body) -> Option<Fields<'_>> {
    if body.blocks().next().is_some() {
        return None;
    }
    unique_attributes(body)
}

fn traffic(fields: Fields<'_>, vpc: bool) -> Option<String> {
    let port = |key: &str| {
        fields
            .get(key)?
            .as_number()?
            .as_u64()
            .filter(|p| *p <= 65535)
    };
    let protocol = fields.get(if vpc { "ip_protocol" } else { "protocol" })?;
    let (from, to) = if vpc
        && protocol.as_str() == Some("-1")
        && !fields.contains_key("from_port")
        && !fields.contains_key("to_port")
    {
        (0, 0)
    } else {
        (port("from_port")?, port("to_port")?)
    };
    let protocol = match protocol.as_str() {
        Some(p @ ("tcp" | "udp")) if from <= to => p,
        _ if from == 0 && to == 0 && ingress::all_protocols(protocol) => "-1",
        _ => return None,
    };
    if vpc {
        if fields.keys().any(|&key| {
            !matches!(
                key,
                "from_port"
                    | "to_port"
                    | "ip_protocol"
                    | "description"
                    | "tags"
                    | "cidr_ipv4"
                    | "cidr_ipv6"
            )
        }) {
            return None;
        }
        let (cidr, ipv6) = match (fields.get("cidr_ipv4"), fields.get("cidr_ipv6")) {
            (Some(cidr), None) => (cidr.as_str()?, false),
            (None, Some(cidr)) => (cidr.as_str()?, true),
            _ => return None,
        };
        ingress::public_cidr(cidr, ipv6)?;
        return Some(format!("{protocol}:{from}-{to}:{cidr}"));
    }
    let mut networks = Vec::new();
    for (key, value) in fields {
        match key {
            "from_port" | "to_port" | "protocol" | "description" => {}
            "self" => {
                if value.as_bool()? {
                    networks.push("self");
                }
            }
            "cidr_blocks" | "ipv6_cidr_blocks" => {
                for expr in value.as_array()?.iter() {
                    let address = unparen(expr).as_str()?;
                    ingress::public_cidr(address, key == "ipv6_cidr_blocks")?;
                    networks.push(address);
                }
            }
            "security_groups" | "prefix_list_ids" if value.as_array()?.is_empty() => {}
            _ => return None,
        }
    }
    networks.sort_unstable();
    (!networks.is_empty()).then(|| format!("{protocol}:{from}-{to}:{}", networks.join(",")))
}

#[derive(Default)]
pub(super) struct Assessment {
    pub(super) rules: Vec<String>,
    pub(super) unchecked: BTreeSet<Unchecked>,
}

impl Assessment {
    fn record(&mut self, direction: &'static str, fields: Option<Fields<'_>>) {
        if let Some(identity) = fields.and_then(|fields| traffic(fields, false)) {
            self.rules.push(format!("{direction}:{identity}"));
        } else {
            self.unchecked.insert((direction, UNKNOWN));
        }
    }
}

// Build the index once for the entire Terraform folder, including files
// outside a named-file scan. Only direct references establish a target.
#[derive(Default)]
pub(super) struct Attachments<'a> {
    groups: HashMap<&'a str, Assessment>,
    unknown_target: bool,
}

pub(super) fn attachments<'a>(resources: &Resources<'a>) -> Attachments<'a> {
    let mut index = Attachments::default();
    for (&(kind, name), &block) in resources {
        let direction = match kind {
            "aws_security_group_rule" => None,
            "aws_vpc_security_group_ingress_rule" => Some("ingress"),
            "aws_vpc_security_group_egress_rule" => Some("egress"),
            _ => continue,
        };
        let target = block
            .and_then(|block| setting(&block.body, "security_group_id").ok()?)
            .and_then(|attr| direct_resource_attribute(&attr.value));
        let group = match target {
            Some(("aws_security_group", _, "id")) => continue,
            Some(("aws_default_security_group", group, "id")) => group,
            _ => {
                index.unknown_target = true;
                continue;
            }
        };
        let result = index.groups.entry(group).or_default();
        let rule = unexpanded_default_resource(resources, kind, name)
            .and_then(fields)
            .and_then(|mut fields| {
                fields.remove("security_group_id")?;
                let side = match direction {
                    Some(side) => side,
                    None => match fields.remove("type")?.as_str()? {
                        side @ ("ingress" | "egress") => side,
                        _ => return None,
                    },
                };
                let identity = traffic(fields, direction.is_some())?;
                Some(format!("{side}:{identity}"))
            });
        if let Some(rule) = rule {
            result.rules.push(rule);
        } else {
            result.unchecked.insert(("security_group_id", UNKNOWN));
        }
    }
    index
}

pub(super) fn check(body: &Body, name: &str, attached: &mut Attachments<'_>) -> Assessment {
    let mut result = attached.groups.remove(name).unwrap_or_default();
    if attached.unknown_target {
        result.unchecked.insert((
            "security_group_id",
            "could not resolve a separate traffic rule's group",
        ));
    }
    for direction in ["ingress", "egress"] {
        let mut blocks = body
            .blocks()
            .filter(|b| b.ident.as_str() == direction)
            .peekable();
        if body
            .blocks()
            .any(|b| b.ident.as_str() == "dynamic" && label(b, 0) == Some(direction))
        {
            result
                .unchecked
                .insert((direction, "dynamic traffic rules are not checked"));
        }
        match setting(body, direction) {
            Ok(None) => {
                for block in blocks {
                    result.record(
                        direction,
                        block
                            .labels
                            .is_empty()
                            .then(|| fields(&block.body))
                            .flatten(),
                    );
                }
            }
            Ok(Some(attr)) if blocks.peek().is_none() => {
                if let Some(items) = unparen(&attr.value).as_array() {
                    for item in items.iter() {
                        result.record(direction, literal_fields(item));
                    }
                } else {
                    result.unchecked.insert((direction, UNKNOWN));
                }
            }
            _ => {
                result.unchecked.insert((direction, UNKNOWN));
            }
        }
    }
    result.rules.sort_unstable();
    result
}
