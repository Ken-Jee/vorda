use super::{assert_unchecked, scan, write};
use serde_json::{json, Value};

const RULE: &str = "tf-aws-ebs-not-encrypted";
const DEVICE: &str = "tf-aws-instance-volume-not-encrypted";

/// (object, attribute, line, end line) of each expected finding.
type Found = (&'static str, &'static str, u64, u64);

fn check(name: &str, source: &str, found: &[Found], unchecked: &[(&str, &str)]) {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "main.tf", source);
    let (exit, result) = scan(dir.path(), &["main.tf"], "--json");
    assert_eq!(result["errors"], json!([]), "{name}: {result}");
    assert_unchecked(&result, unchecked);
    let rows: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f: &Value| {
            let object = f["object"].as_str().unwrap();
            let rule = if object.starts_with("aws_ebs_volume.") {
                RULE
            } else {
                DEVICE
            };
            assert_eq!(f["rule"], rule, "{name}: {f}");
            assert_eq!(f["severity"], "high", "{name}: {f}");
            (
                f["object"].as_str().unwrap().to_owned(),
                f["attribute"].as_str().unwrap().to_owned(),
                f["line"].as_u64().unwrap(),
                f["end_line"].as_u64().unwrap(),
            )
        })
        .collect();
    let expected: Vec<_> = found
        .iter()
        .map(|&(o, a, l, e)| (o.to_owned(), a.to_owned(), l, e))
        .collect();
    assert_eq!(rows, expected, "{name}: {result}");
    let status = match (found.is_empty(), unchecked.is_empty()) {
        (false, _) => (3, "issues-found"),
        (true, true) => (0, "no-issues-found"),
        (true, false) => (0, "incomplete"),
    };
    assert_eq!((exit, result["status"].as_str().unwrap()), status, "{name}");
}

#[test]
fn standalone_volume_encryption() {
    let volume = |settings: &str| {
        format!("resource \"aws_ebs_volume\" \"data\" {{\n  availability_zone = \"us-east-1a\"\n  size = 8\n{settings}}}\n")
    };
    let object = "aws_ebs_volume.data";
    check(
        "explicit false",
        &volume("  encrypted = false\n"),
        &[(object, "encrypted", 4, 4)],
        &[],
    );
    check("left out", &volume(""), &[(object, "encrypted", 1, 4)], &[]);
    check(
        "null is left out",
        &volume("  encrypted = null\n"),
        &[],
        &[(object, "encrypted")],
    );
    check("encrypted", &volume("  encrypted = true\n"), &[], &[]);
    check(
        "encrypted with a key",
        &volume("  encrypted = true\n  kms_key_id = aws_kms_key.ebs.arn\n"),
        &[],
        &[],
    );
    check(
        "computed flag",
        &volume("  encrypted = var.encrypted\n"),
        &[],
        &[(object, "encrypted")],
    );
    check(
        "quoted flag",
        &volume("  encrypted = \"false\"\n"),
        &[],
        &[(object, "encrypted")],
    );
    check(
        "from a snapshot",
        &volume("  snapshot_id = \"snap-0123456789abcdef0\"\n"),
        &[],
        &[(object, "snapshot_id")],
    );
    check(
        "unencrypted from a snapshot",
        &volume("  snapshot_id = \"snap-0123456789abcdef0\"\n  encrypted = false\n"),
        &[],
        &[(object, "snapshot_id")],
    );
    check(
        "key without the flag",
        &volume("  kms_key_id = \"arn:aws:kms:us-east-1:111122223333:key/abc\"\n"),
        &[],
        &[(object, "kms_key_id")],
    );
}

#[test]
fn instance_and_launch_configuration_device_blocks() {
    check(
        "root left out, data volume false, second data volume encrypted",
        r#"resource "aws_instance" "web" {
  ami = "ami-0123456789abcdef0"
  root_block_device {
    volume_size = 8
  }
  ebs_block_device {
    device_name = "/dev/sdh"
    encrypted = false
  }
  ebs_block_device {
    device_name = "/dev/sdi"
    encrypted = true
  }
}
"#,
        &[
            ("aws_instance.web.root_block_device", "encrypted", 3, 5),
            ("aws_instance.web.ebs_block_device", "encrypted", 8, 8),
        ],
        &[],
    );
    check(
        "no device blocks",
        "resource \"aws_instance\" \"web\" {\n  ami = \"ami-0123456789abcdef0\"\n}\n",
        &[],
        &[("aws_instance.web", "root_block_device")],
    );
    check(
        "launch configuration without a root block",
        "resource \"aws_launch_configuration\" \"web\" {\n  image_id = \"ami-0123456789abcdef0\"\n}\n",
        &[],
        &[("aws_launch_configuration.web", "root_block_device")],
    );
    check(
        "launch configuration with instance store",
        r#"resource "aws_launch_configuration" "web" {
  image_id = "ami-0123456789abcdef0"
  instance_type = "t3.micro"
  root_block_device {
    encrypted = true
  }
  ebs_block_device {
    device_name = "/dev/sdh"
  }
  ephemeral_block_device {
    device_name = "/dev/sdb"
    virtual_name = "ephemeral0"
  }
}
"#,
        &[(
            "aws_launch_configuration.web.ebs_block_device",
            "encrypted",
            7,
            9,
        )],
        &[(
            "aws_launch_configuration.web.ephemeral_block_device",
            "ephemeral_block_device",
        )],
    );
    check(
        "device from a snapshot",
        r#"resource "aws_launch_configuration" "web" {
  image_id = "ami-0123456789abcdef0"
  instance_type = "t3.micro"
  ebs_block_device {
    device_name = "/dev/sdh"
    snapshot_id = "snap-0123456789abcdef0"
  }
}
"#,
        &[],
        &[
            ("aws_launch_configuration.web", "root_block_device"),
            (
                "aws_launch_configuration.web.ebs_block_device",
                "snapshot_id",
            ),
        ],
    );
}

#[test]
fn device_blocks_are_checked_only_in_a_single_default_provider_instance() {
    check(
        "counted instance",
        r#"resource "aws_instance" "web" {
  count = 2
  ami = "ami-0123456789abcdef0"
  root_block_device {
    encrypted = false
  }
}
"#,
        &[],
        &[
            ("aws_instance.web", "count"),
            ("aws_instance.web.root_block_device", "root_block_device"),
        ],
    );
    check(
        "aliased provider",
        r#"resource "aws_instance" "web" {
  provider = aws.west
  ami = "ami-0123456789abcdef0"
  root_block_device {
    encrypted = false
  }
}
"#,
        &[],
        &[
            ("aws_instance.web", "provider"),
            ("aws_instance.web.root_block_device", "root_block_device"),
        ],
    );
    check(
        "dynamic device",
        r#"resource "aws_instance" "web" {
  ami = "ami-0123456789abcdef0"
  dynamic "ebs_block_device" {
    for_each = var.volumes
    content {
      device_name = ebs_block_device.value
    }
  }
}
"#,
        &[],
        &[
            ("aws_instance.web", "root_block_device"),
            ("aws_instance.web.dynamic.ebs_block_device", "dynamic"),
            ("aws_instance.web.content", "content"),
        ],
    );
}

#[test]
fn account_default_encryption_leaves_volumes_unchecked() {
    check(
        "default encryption declared",
        r#"resource "aws_ebs_encryption_by_default" "on" {
  enabled = true
}
resource "aws_ebs_volume" "data" {
  availability_zone = "us-east-1a"
  size = 8
}
resource "aws_instance" "web" {
  ami = "ami-0123456789abcdef0"
  root_block_device {
    encrypted = false
  }
}
"#,
        &[],
        &[
            ("aws_ebs_volume.data", "encrypted"),
            ("aws_instance.web.root_block_device", "encrypted"),
        ],
    );
}

/// A launch configuration's `no_device = true` hides the image's device: no volume is made.
#[test]
fn no_device_hides_the_volume() {
    let config = |device: &str| {
        format!(
            "resource \"aws_launch_configuration\" \"a\" {{\n  image_id = \"ami-123\"\n  root_block_device {{\n    encrypted = true\n  }}\n  ebs_block_device {{\n    device_name = \"/dev/sdb\"\n{device}  }}\n}}\n"
        )
    };
    let object = "aws_launch_configuration.a.ebs_block_device";
    check("no device", &config("    no_device = true\n"), &[], &[]);
    check(
        "no device beside a false flag",
        &config("    no_device = true\n    encrypted = false\n"),
        &[],
        &[],
    );
    check(
        "a device after all",
        &config("    no_device = false\n"),
        &[(object, "encrypted", 6, 9)],
        &[],
    );
    for value in ["var.hide", "null", "\"true\""] {
        check(
            &format!("no_device = {value}"),
            &config(&format!("    no_device = {value}\n")),
            &[],
            &[(object, "no_device")],
        );
    }
}

/// A `dynamic` root disk is reported on its own, not again as a missing root block.
#[test]
fn dynamic_root_is_not_a_missing_root() {
    check(
        "dynamic root",
        r#"resource "aws_instance" "web" {
  ami = "ami-0123456789abcdef0"
  dynamic "root_block_device" {
    for_each = [1]
    content {
      encrypted = true
    }
  }
}
"#,
        &[],
        &[
            ("aws_instance.web.dynamic.root_block_device", "dynamic"),
            ("aws_instance.web.content", "content"),
        ],
    );
}

/// A labelled device block is not one the provider accepts, so it is not read as a disk.
#[test]
fn labelled_device_blocks_are_not_disks() {
    check(
        "labelled",
        r#"resource "aws_instance" "web" {
  ami = "ami-0123456789abcdef0"
  root_block_device "x" {
    encrypted = false
  }
}
"#,
        &[],
        &[
            ("aws_instance.web", "root_block_device"),
            ("aws_instance.web.root_block_device.x", "root_block_device"),
        ],
    );
}

/// A left-out flag does not claim the disk is unencrypted: the account or image may encrypt it.
#[test]
fn unset_and_false_messages_differ() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "main.tf",
        "resource \"aws_ebs_volume\" \"a\" {\n  size = 8\n}\nresource \"aws_ebs_volume\" \"b\" {\n  size = 8\n  encrypted = false\n}\nresource \"aws_instance\" \"c\" {\n  ami = \"ami-1\"\n  root_block_device {\n    volume_size = 8\n  }\n}\n",
    );
    let (_, result) = scan(dir.path(), &["main.tf"], "--json");
    let messages: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["message"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(messages.len(), 3, "{result}");
    assert!(
        messages[0].starts_with("does not turn on encryption for this disk, so unless the account"),
        "{}",
        messages[0]
    );
    assert!(
        messages[1].starts_with("leaves this disk unencrypted"),
        "{}",
        messages[1]
    );
    assert!(messages[2].starts_with("does not turn on encryption for this server disk, so unless the account or the server image"), "{}", messages[2]);
}

fn module(name: &str, version: &str, args: &str) -> String {
    format!("module \"host\" {{\n  source = \"terraform-aws-modules/{name}/aws\"\n  version = \"{version}\"\n  {args}\n}}\n")
}

#[test]
fn registry_module_disk_locations() {
    // Only the declared disk settings are checked. The remote module stays unchecked.
    let opaque = &[("module.host", "module")];
    check(
        "EC2 v5 list",
        &module(
            "ec2-instance",
            "~> 5.7",
            r#"root_block_device = [
    {
      volume_size = 10
      encrypted = false
    }
  ]
  ebs_block_device = [
    {device_name = "/dev/sdf", volume_size = 20},
    {device_name = "/dev/sdg", encrypted = true}
  ]"#,
        ),
        &[
            ("module.host.root_block_device", "encrypted", 7, 7),
            ("module.host.ebs_block_device", "encrypted", 11, 11),
        ],
        opaque,
    );
    check(
        "EC2 v6 object",
        &module(
            "ec2-instance",
            "~> 6.0",
            "root_block_device = {\n    size = 20\n  }",
        )
        .replace(
            "terraform-aws-modules",
            "registry.terraform.io/terraform-aws-modules",
        ),
        &[("module.host.root_block_device", "encrypted", 4, 6)],
        opaque,
    );
    check(
        "legacy launch configuration",
        &module(
            "autoscaling",
            "1.0.4",
            r#"ebs_block_device = [{ device_name = "/dev/sdb", "encrypted" = (false) }]"#,
        ),
        &[("module.host.ebs_block_device", "encrypted", 4, 4)],
        opaque,
    );
    check(
        "launch template",
        &module(
            "autoscaling",
            "6.0",
            r#"block_device_mappings = [
    {device_name = "/dev/sda", ebs = {encrypted = true}},
    {device_name = "/dev/sdb", ebs = {
      encrypted = false
    }},
    {device_name = "/dev/sdc", ebs = {volume_size = 40}},
    {device_name = "/dev/sdd", virtual_name = "ephemeral0"}
  ]"#,
        ),
        &[
            ("module.host.block_device_mappings", "encrypted", 7, 7),
            ("module.host.block_device_mappings", "encrypted", 9, 9),
        ],
        opaque,
    );
}

#[test]
fn registry_module_disks_need_a_known_source_and_deployment() {
    let root = "root_block_device = {encrypted = false}";
    let instance = |arg: &str| module("ec2-instance", "= 6.0.0", &format!("{root}\n  {arg}"));
    let opaque = &[("module.host", "module")];
    for arg in [
        "create = false",
        "create = var.enabled",
        "create = null",
        "putin_khuylo = false",
        "count = var.count",
        "count = 1",
        "for_each = var.hosts",
        "providers = {aws = aws.other}",
        "launch_template = {id = var.template}",
    ] {
        check(arg, &instance(arg), &[], opaque);
    }
    check("absent", &instance("count = 0"), &[], &[]);
    for version in [
        "latest",
        ">= 5.0",
        "6.0, < 7",
        "~> 6",
        "6.0.0-rc1",
        "6.0.x",
        "6.0.0.1",
        "7.0",
        "5.0",
    ] {
        check(version, &module("ec2-instance", version, root), &[], opaque);
    }
    for source in [
        "./terraform-aws-modules/ec2-instance/aws",
        "example.org/terraform-aws-modules/ec2-instance/aws",
        "terraform-aws-modules/ec2-instance/aws//modules/foo",
    ] {
        check(
            source,
            &instance("").replace("terraform-aws-modules/ec2-instance/aws", source),
            &[],
            opaque,
        );
    }
    check(
        "override",
        &module(
            "autoscaling",
            "1.0.4",
            "existing_launch_configuration = var.config\nroot_block_device = [{encrypted = false}]",
        ),
        &[],
        opaque,
    );
    check(
        "template disabled",
        &module(
            "autoscaling",
            "~> 6.0",
            r#"create_launch_template = false
block_device_mappings = [{device_name = "/dev/sdb", ebs = {encrypted = false}}]"#,
        ),
        &[],
        opaque,
    );
    for sibling in [
        "module host { source = \"./other\" }",
        "resource aws_ebs_encryption_by_default account { enabled = true }",
        "terraform {\n required_providers {\n aws = { source = \"other/aws\" }\n }\n}",
    ] {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "main.tf", instance(""));
        write(dir.path(), "sibling.tf", sibling);
        let (_, result) = scan(dir.path(), &["main.tf"], "--json");
        assert_eq!(result["errors"], json!([]), "{sibling}: {result}");
        assert_eq!(result["findings"], json!([]), "{sibling}: {result}");
        assert_unchecked(&result, opaque);
    }
}

#[test]
fn registry_module_disks_do_not_guess_inherited_or_computed_values() {
    let opaque = &[("module.host", "module")];
    for root in [
        "var.disk",
        "null",
        "[{encrypted=false}]",
        "{encrypted = true}",
        "{encrypted = null}",
        "{encrypted = var.flag}",
        "{encrypted = \"false\"}",
        "{(var.key) = true}",
        "{encrypted = false, \"encrypted\" = true}",
        "{kms_key_id = var.key}",
        "{snapshot_id = var.snapshot}",
        "{no_device = true}",
        "{no_device = var.flag}",
    ] {
        check(
            root,
            &module(
                "ec2-instance",
                "6.1",
                &format!("root_block_device = {root}"),
            ),
            &[],
            opaque,
        );
    }
    check(
        "multiple roots",
        &module(
            "ec2-instance",
            "5.8.0",
            "root_block_device = [{encrypted=false}, {encrypted=true}]",
        ),
        &[],
        opaque,
    );
    check(
        "independent devices",
        &module(
            "autoscaling",
            "6.0.0",
            r#"block_device_mappings = [
        {ebs = {encrypted = false}},
        {device_name = "/dev/sdb", ebs = {snapshot_id = var.snapshot}},
        {device_name = "/dev/sdc", no_device = "", ebs = {}},
        {device_name = "/dev/sdd", virtual_name = "ephemeral0", ebs = {}},
        {device_name = "/dev/sde", ebs = var.settings},
        {device_name = "/dev/sdf", ebs = {kms_key_id = var.key}},
        {device_name = "/dev/sdg", ebs = {encrypted = false}}
    ]"#,
        ),
        &[("module.host.block_device_mappings", "encrypted", 11, 11)],
        opaque,
    );
}
