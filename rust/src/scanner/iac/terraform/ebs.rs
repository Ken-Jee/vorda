use super::{setting, Anchor, Attribute, Body, Check, Rule, Unchecked};

/// Resources whose own body describes one EBS volume.
const VOLUMES: [&str; 1] = ["aws_ebs_volume"];
/// Resources whose nested `root_block_device` and `ebs_block_device` blocks each describe one.
const HOSTS: [&str; 2] = ["aws_instance", "aws_launch_configuration"];
const DEVICE_BLOCKS: [&str; 2] = ["root_block_device", "ebs_block_device"];

/// The `aws_ebs_volume` rule; its resource list also routes the host resources here.
pub(super) const RULE: Rule = Rule {
    id: "tf-aws-ebs-not-encrypted",
    message: "leaves this disk unencrypted, so anyone who gets a copy or snapshot of it can read its data; set encrypted = true (this replaces the disk, so copy its data first)",
    resources: &["aws_ebs_volume", "aws_instance", "aws_launch_configuration"],
    anchor: Anchor::Attribute,
    check: Check::BlockDevice,
};

/// The rule for device blocks of instances and launch configurations.
pub(super) const DEVICE: Rule = Rule {
    id: "tf-aws-instance-volume-not-encrypted",
    message: "leaves this server disk unencrypted, so anyone who gets a copy or snapshot of it can read its data; set encrypted = true in this block (this replaces the disk, so copy its data first)",
    resources: &[],
    anchor: Anchor::Attribute,
    check: Check::BlockDevice,
};

pub(super) const RULES: [(&str, &str); 1] = [(DEVICE.id, DEVICE.message)];

/// Messages for a volume that leaves `encrypted` out: it is unencrypted unless the account
/// (or, for an instance disk, the server image) encrypts it, which the files do not show.
pub(super) const RULE_UNSET: &str = "does not turn on encryption for this disk, so unless the account encrypts new disks by default, anyone who gets a copy or snapshot of it can read its data; set encrypted = true (this replaces the disk, so copy its data first)";
pub(super) const DEVICE_UNSET: &str = "does not turn on encryption for this server disk, so unless the account or the server image already encrypts it, anyone who gets a copy or snapshot of it can read its data; set encrypted = true in this block (this replaces the disk, so copy its data first)";

/// Why a host without a `root_block_device` block is unchecked.
pub(super) const NO_ROOT: (&str, &str) = (
    "root_block_device",
    "the root disk takes its encryption from the server image and the account default",
);

/// Whether a host declares its root disk (a `dynamic` one counts: it is reported on its own).
pub(super) fn has_root(body: &Body) -> bool {
    body.blocks().any(|block| match block.ident.as_str() {
        "root_block_device" => block.labels.is_empty(),
        "dynamic" => super::label(block, 0) == Some("root_block_device"),
        _ => false,
    })
}

/// Whether the resource type's own body is a volume (`aws_ebs_volume`).
pub(super) fn volume(rtype: &str) -> bool {
    VOLUMES.contains(&rtype)
}

/// Whether the resource type holds volumes as nested device blocks.
pub(super) fn host(rtype: &str) -> bool {
    HOSTS.contains(&rtype)
}

/// Whether a block nested in a host resource is one of its EBS device blocks.
pub(super) fn device_block(kind: &str) -> bool {
    DEVICE_BLOCKS.contains(&kind)
}

/// `Some(attribute)` when a volume is declared without encryption: `Some(Some(attr))` for a
/// literal `encrypted = false`, `Some(None)` when `encrypted` is left out (the volume is then
/// encrypted only if the account default or, for a root volume, the image's snapshot is).
/// `None` for `encrypted = true`.
///
/// A volume made from a snapshot takes the snapshot's encryption, and a KMS key without the flag
/// is an API error, so both are unchecked rather than guessed. So is every volume when the folder
/// declares `aws_ebs_encryption_by_default`, which makes EC2 encrypt volumes whatever they set.
pub(super) fn check(
    body: &Body,
    account_default: bool,
) -> Result<Option<Option<&Attribute>>, Unchecked> {
    if account_default {
        return Err((
            "encrypted",
            "aws_ebs_encryption_by_default in this folder can turn on encryption",
        ));
    }
    // `no_device = true` (launch configurations) suppresses the image's device: no volume.
    if let Some(attr) = setting(body, "no_device")? {
        match attr.value.as_bool() {
            Some(true) => return Ok(None),
            Some(false) => {}
            None => return Err(("no_device", "expected a literal true or false")),
        }
    }
    if setting(body, "snapshot_id")?.is_some() {
        return Err((
            "snapshot_id",
            "a volume from a snapshot takes its encryption",
        ));
    }
    match setting(body, "encrypted")? {
        Some(attr) => match attr.value.as_bool() {
            Some(true) => Ok(None),
            Some(false) => Ok(Some(Some(attr))),
            None => Err(("encrypted", "expected a literal true or false")),
        },
        None if setting(body, "kms_key_id")?.is_some() => Err((
            "kms_key_id",
            "expected encrypted to be set beside a KMS key",
        )),
        None => Ok(Some(None)),
    }
}
