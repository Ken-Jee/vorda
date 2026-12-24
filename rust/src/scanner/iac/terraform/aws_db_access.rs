//! Public access requested by database configurations. Legacy DB security
//! groups describe EC2-Classic rules, not the state of a current VPC.
use super::{deployment, ingress, s3, setting, unparen, Block, Expression, Resources, Unchecked};

const GROUP: &str = "aws_db_security_group";
const NEPTUNE: &str = "aws_neptune_cluster_instance";
pub(super) const RULES: [(&str, &str); 2] = [
    ("tf-aws-db-security-group-public", "includes a legacy database rule allowing connections from any IPv4 address. If reused, it could let strangers reach the database. Remove this rule and allow only the networks your application needs."),
    ("tf-aws-neptune-public", "requests a public address for a Neptune database. If network rules permit it, strangers could reach the database. Set publicly_accessible to false and connect from a private network."),
];

pub(super) fn supports(kind: &str) -> bool {
    matches!(kind, GROUP | NEPTUNE)
}

pub(super) struct Exposure<'a> {
    pub(super) rule: (&'static str, &'static str),
    pub(super) key: &'static str,
    pub(super) spot: &'a Expression,
    pub(super) value: &'static str,
}

pub(super) fn check<'a>(
    block: &'a Block,
    address: (&str, &str),
    aws: bool,
    resources: &Resources<'_>,
    mut emit: impl FnMut(Exposure<'a>),
) -> Result<(), Unchecked> {
    if !aws || block.body.get_attribute("provider").is_some() {
        return Err(("provider", "expected the default HashiCorp AWS provider"));
    }
    if !matches!(resources.get(&address), Some(Some(_))) {
        return Err(("resource", "duplicate database declaration"));
    }
    let body = &block.body;
    match s3::deployed(body) {
        Some(false) => return Ok(()),
        None => return Err(("resource", "unresolved database instance count or keys")),
        Some(true) => {}
    }
    if body.blocks().any(|b| b.ident.as_str() == "lifecycle") {
        return Err(("lifecycle", "database lifecycle options were not evaluated"));
    }
    if address.0 == NEPTUNE {
        let key = "publicly_accessible";
        let unknown = (key, "expected a literal public address setting");
        if body.blocks().next().is_some() {
            return Err(("resource", "unresolved nested Neptune settings"));
        }
        let Some(attr) = setting(body, key)? else {
            // The AWS provider defaults a Neptune instance to a private address.
            return Ok(());
        };
        let spot = &attr.value;
        if unparen(spot).as_bool().ok_or(unknown)? {
            emit(Exposure {
                rule: RULES[1],
                key,
                spot,
                value: "true",
            });
        }
        return Ok(());
    }
    if setting(body, "ingress")?.is_some() {
        return Err(("ingress", "expected database ingress blocks"));
    }
    let mut reason = None;
    let mut present = false;
    for rule in body.blocks() {
        if rule.ident.as_str() != "ingress"
            || !rule.labels.is_empty()
            || rule.body.blocks().next().is_some()
            || rule.body.attributes().count() != 1
        {
            reason = Some((
                "ingress",
                "expected one literal source per database ingress block",
            ));
            continue;
        }
        present = true;
        let Some(attr) = rule.body.get_attribute("cidr") else {
            reason = Some((
                "ingress",
                "database security group references are not checked",
            ));
            continue;
        };
        let spot = &attr.value;
        match unparen(spot)
            .as_str()
            .and_then(|v| ingress::public_cidr(v, false))
        {
            Some(true) => emit(Exposure {
                rule: RULES[0],
                key: "cidr",
                spot,
                value: "0.0.0.0/0",
            }),
            Some(false) => {}
            None => reason = Some(("cidr", "expected a literal IPv4 network and prefix length")),
        }
    }
    if let Some(reason) = reason {
        return Err(reason);
    }
    if !present {
        return Err(("ingress", "expected a database ingress block"));
    }
    Ok(())
}

pub(super) const RDS_MESSAGE: &str = "requests a public database address. Network rules could let strangers reach it. Set publicly_accessible to false and use a private connection.";

// Registry versions 2–7 forward publicly_accessible to the instance.
// Keep the call unchecked even when this input is conclusive.
pub(super) fn rds_module(block: &Block) -> Option<&Expression> {
    let source = deployment::source(block)?;
    if source
        .strip_prefix("registry.terraform.io/")
        .unwrap_or(source)
        != "terraform-aws-modules/rds/aws"
        || block.body.blocks().next().is_some()
        || ["count", "for_each", "providers"]
            .iter()
            .any(|key| block.body.get_attribute(key).is_some())
    {
        return None;
    }
    let body = &block.body;
    let constraint = setting(body, "version").ok()??.value.as_str()?;
    let floor = deployment::version_floor(constraint);
    let version = deployment::parse_version(floor.strip_prefix('v').unwrap_or(floor))?;
    if !(2..=7).contains(&version.0) {
        return None;
    }
    // Both creation switches default to true. The second was added in 4.2.0.
    for key in ["create_db_instance", "putin_khuylo"] {
        if let Some(attr) = setting(body, key).ok()? {
            if !unparen(&attr.value).as_bool()? {
                return None;
            }
        }
    }
    // 4.0.0 and 4.1.0 skip SQL Server. A ~> constraint can still select them.
    if matches!(version, (4, 0 | 1, 0)) {
        if let Some(engine) = setting(body, "engine").ok()? {
            if unparen(&engine.value).as_str()?.split('-').next() == Some("sqlserver") {
                return None;
            }
        }
    }
    let value = &setting(body, "publicly_accessible").ok()??.value;
    (unparen(value).as_bool() == Some(true)).then_some(value)
}
