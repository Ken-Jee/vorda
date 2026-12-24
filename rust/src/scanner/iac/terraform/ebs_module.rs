//! Read disk declarations in known registry module inputs, without downloading or
//! evaluating a module. The call itself always stays unchecked, even on a match.
use super::{
    deployment, label, literal_fields, unique_attributes, Block, Expression, File, HashSet,
};

const INSTANCE: &str = "terraform-aws-modules/ec2-instance/aws";
const SCALING: &str = "terraform-aws-modules/autoscaling/aws";
pub(super) const MESSAGE: &str = "does not request encryption for this server disk. Unless the account or server image encrypts it, someone with a copy could read the data. Back up existing data before setting encrypted = true for this disk.";

pub(super) fn duplicate_names(files: &[File]) -> HashSet<&str> {
    let mut seen = HashSet::new();
    files
        .iter()
        .flat_map(|file| file.body.blocks())
        .filter(|block| block.ident.as_str() == "module")
        .filter_map(|block| label(block, 0))
        .filter(|name| !seen.insert(*name))
        .collect()
}

pub(super) struct Disk<'a> {
    pub(super) input: &'static str,
    pub(super) spot: &'a Expression,
    pub(super) value: &'static str,
}

fn disk<'a>(input: &'static str, mut expr: &'a Expression) -> Option<Disk<'a>> {
    let mut args = literal_fields(expr)?;
    if input != "root_block_device" {
        args.get("device_name")?
            .as_str()
            .filter(|s| !s.is_empty())?;
    }
    if input == "block_device_mappings" {
        if args.contains_key("virtual_name") || args.contains_key("no_device") {
            return None;
        }
        expr = args.get("ebs")?;
        args = literal_fields(expr)?;
    }
    if args.contains_key("snapshot_id")
        || args.contains_key("kms_key_id")
        || args
            .get("no_device")
            .is_some_and(|v| v.as_bool() != Some(false))
    {
        return None;
    }
    let (spot, value) = match args.get("encrypted") {
        Some(flag) if flag.as_bool() == Some(false) => (*flag, "false"),
        None => (expr, "unset"),
        _ => return None,
    };
    Some(Disk { input, spot, value })
}

// terraform-aws-modules/terraform-aws-{ec2-instance,autoscaling}, main.tf:
// EC2 5.x and legacy launch configurations take lists. EC2 6.x takes one
// root object. Auto Scaling 6.x builds a launch template with nested ebs maps.
pub(super) fn check(block: &Block) -> Option<Vec<Disk<'_>>> {
    let source = deployment::source(block)?;
    let source = source
        .strip_prefix("registry.terraform.io/")
        .unwrap_or(source);
    if !matches!(source, INSTANCE | SCALING) {
        return None;
    }
    let args = unique_attributes(&block.body)?;
    let major = deployment::major_version(args.get("version")?.as_str()?)?;
    if ["count", "for_each", "providers", "launch_template"]
        .iter()
        .any(|k| args.contains_key(k))
        || ["create", "putin_khuylo", "create_launch_template"]
            .iter()
            .any(|k| args.get(k).is_some_and(|v| v.as_bool() != Some(true)))
        || args
            .get("existing_launch_configuration")
            .is_some_and(|v| v.as_str() != Some(""))
    {
        return None;
    }
    let inputs: &[&str] = match (source, major) {
        (INSTANCE, 5) | (SCALING, 1) => &["root_block_device", "ebs_block_device"],
        (INSTANCE, 6) => {
            return Some(
                disk("root_block_device", args.get("root_block_device")?)
                    .into_iter()
                    .collect(),
            )
        }
        (SCALING, 6) => &["block_device_mappings"],
        _ => return None,
    };
    let mut matches = Vec::new();
    for &input in inputs {
        let Some(items) = args.get(input).and_then(|v| v.as_array()) else {
            continue;
        };
        if input == "root_block_device" && items.len() != 1 {
            continue;
        }
        matches.extend(items.iter().filter_map(|item| disk(input, item)));
    }
    Some(matches)
}
