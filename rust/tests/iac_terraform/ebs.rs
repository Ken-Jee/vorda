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
            ("aws_ebs_encryption_by_default.on", "resource"),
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
