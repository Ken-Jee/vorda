use super::{scan, write};

const DEFAULT_SA: &str = "tf-gcp-compute-default-service-account";
const FULL_CLOUD: &str = "tf-gcp-compute-full-cloud-access";
const IP_FORWARD: &str = "tf-gcp-compute-ip-forwarding-enabled";
const SERIAL_PORT: &str = "tf-gcp-compute-serial-port-enabled";
const OS_LOGIN: &str = "tf-gcp-compute-os-login-disabled";
const PROJECT_SSH: &str = "tf-gcp-compute-project-ssh-keys-enabled";
const SHIELDED_VM: &str = "tf-gcp-compute-shielded-vm-disabled";

type Case<'a> = (&'a str, &'a [(&'a str, &'a str)], &'a [&'a str]);

fn marker_line(source: &str, marker: &str) -> u64 {
    source
        .lines()
        .enumerate()
        .find_map(|(idx, line)| line.contains(marker).then_some((idx + 1) as u64))
        .unwrap_or_else(|| panic!("missing marker {marker}"))
}

fn check_case(source: &str, expected: &[(&str, &str)], unchecked_values: &[&str]) {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "main.tf", source);
    let (_, report) = scan(dir.path(), &["main.tf"], "--json");
    assert!(report["errors"].as_array().unwrap().is_empty(), "{source}");
    let got_findings: Vec<(String, u64)> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            assert_eq!(
                f["severity"].as_str(),
                Some("medium"),
                "expected medium severity:\n{source}\nfinding={f}"
            );
            (
                f["rule"].as_str().unwrap().to_owned(),
                f["line"].as_u64().unwrap(),
            )
        })
        .collect();
    let want_findings: Vec<(String, u64)> = expected
        .iter()
        .map(|&(rule, marker)| (rule.to_owned(), marker_line(source, marker)))
        .collect();
    assert_eq!(got_findings, want_findings, "findings mismatch:\n{source}");

    let mut got_unchecked: Vec<String> = report["unchecked"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|u| {
            u["object"]
                .as_str()
                .unwrap_or_default()
                .starts_with("google_")
        })
        .map(|u| u["value"].as_str().unwrap().to_owned())
        .collect();
    got_unchecked.sort();
    let mut want_unchecked: Vec<String> =
        unchecked_values.iter().map(|s| (*s).to_owned()).collect();
    want_unchecked.sort();
    assert_eq!(
        got_unchecked, want_unchecked,
        "unchecked mismatch:\n{source}\nreport={report}"
    );
}

#[test]
fn hardened_compute_instances_and_project_metadata_are_clean() {
    let cases: &[Case] = &[
        // Hardened VM with custom SA (including cloud-platform scope on custom SA), OS Login, Shielded VM
        (
            r#"resource "google_compute_instance" "ok" {
  name           = "vm"
  machine_type   = "e2-medium"
  can_ip_forward = false
  service_account {
    email  = google_service_account.app.email
    scopes = ["cloud-platform"]
  }
  metadata = {
    enable-oslogin     = "TRUE"
    serial-port-enable = "FALSE"
  }
  shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }
}"#,
            &[],
            &[],
        ),
        // VM with no service account and block-project-ssh-keys = true: clean
        (
            r#"resource "google_compute_instance" "no_sa" {
  name         = "vm"
  machine_type = "e2-medium"
  metadata = {
    block-project-ssh-keys = true
  }
}"#,
            &[],
            &[],
        ),
        // VM with enable-oslogin = true overrides block-project-ssh-keys = false: clean
        (
            r#"resource "google_compute_instance" "oslogin_override" {
  name         = "vm"
  machine_type = "e2-medium"
  metadata = {
    enable-oslogin         = true
    block-project-ssh-keys = false
  }
}"#,
            &[],
            &[],
        ),
        // Project metadata with OS Login enabled and serial port disabled: clean
        (
            r#"resource "google_compute_project_metadata" "ok" {
  metadata = {
    enable-oslogin     = true
    serial-port-enable = false
  }
}
resource "google_compute_project_metadata_item" "other" {
  key   = "foo"
  value = "bar"
}"#,
            &[],
            &[],
        ),
    ];
    for &(source, expected, unchecked) in cases {
        check_case(source, expected, unchecked);
    }
}

#[test]
fn compute_instance_findings_and_exact_lines() {
    let cases: &[Case] = &[
        // Default SA (omitted email), full cloud-platform scope, IP forwarding, serial port, OS Login off, SSH keys, shielded off
        (
            r#"resource "google_compute_instance" "bad" {
  name           = "vm"
  machine_type   = "e2-medium"
  can_ip_forward = true #IPF
  service_account { #SA
    scopes = ["userinfo-email", "cloud-platform"] #FULL
  }
  metadata = {
    serial-port-enable     = "TRUE" #SER
    enable-oslogin         = "FALSE" #OSL
    block-project-ssh-keys = false #SSH
  }
  shielded_instance_config {
    enable_secure_boot          = false #SB
    enable_vtpm                 = false #VTPM
    enable_integrity_monitoring = false #IM
  }
}"#,
            &[
                (IP_FORWARD, "#IPF"),
                (DEFAULT_SA, "#SA"),
                (FULL_CLOUD, "#FULL"),
                (SERIAL_PORT, "#SER"),
                (OS_LOGIN, "#OSL"),
                (PROJECT_SSH, "#SSH"),
                (SHIELDED_VM, "#SB"),
                (SHIELDED_VM, "#VTPM"),
                (SHIELDED_VM, "#IM"),
            ],
            &[],
        ),
        // Default Compute Engine email literal and omitted metadata (project SSH keys on resource line)
        (
            concat!(
                "resource \"google_compute_instance\" \"def_email\" { #RES\n",
                "  name         = \"vm\"\n",
                "  machine_type = \"e2-medium\"\n",
                "  service_account {\n",
                "    email  = \"123456-compute",
                "@developer.gserviceaccount.com\" #EMAIL\n",
                "    scopes = [\"https://www.googleapis.com/auth/cloud-platform\"] #FULL\n",
                "  }\n",
                "}"
            ),
            &[
                (DEFAULT_SA, "#EMAIL"),
                (FULL_CLOUD, "#FULL"),
                (PROJECT_SSH, "#RES"),
            ],
            &[],
        ),
        // Project metadata & project metadata items
        (
            r#"resource "google_compute_project_metadata" "p1" {
  metadata = {
    enable-oslogin     = false #OSL1
    serial-port-enable = "TRUE" #SER1
  }
}
resource "google_compute_project_metadata" "p2" {
  metadata = { #OSL2
    foo = "bar"
  }
}
resource "google_compute_project_metadata_item" "i1" {
  key   = "serial-port-enable"
  value = "1" #SER2
}
resource "google_compute_project_metadata_item" "i2" {
  key   = "enable-oslogin"
  value = "0" #OSL3
}"#,
            &[
                (SERIAL_PORT, "#SER1"),
                (OS_LOGIN, "#OSL1"),
                (OS_LOGIN, "#OSL2"),
                (SERIAL_PORT, "#SER2"),
                (OS_LOGIN, "#OSL3"),
            ],
            &[],
        ),
    ];
    for &(source, expected, unchecked) in cases {
        check_case(source, expected, unchecked);
    }
}

#[test]
fn compute_adversarial_and_unchecked_cases() {
    let cases: &[Case] = &[
        // Computed metadata map, computed can_ip_forward, computed SA email
        (
            r#"resource "google_compute_instance" "comp" {
  name           = "vm"
  machine_type   = "e2-medium"
  can_ip_forward = var.ipf
  metadata       = var.meta
  service_account {
    email  = var.sa_email
    scopes = ["cloud-platform"]
  }
}"#,
            &[],
            &["can_ip_forward", "email", "metadata"],
        ),
        // Dynamic service_account and dynamic shielded_instance_config
        (
            r#"resource "google_compute_instance" "dyn" {
  name         = "vm"
  machine_type = "e2-medium"
  metadata = {
    block-project-ssh-keys = true
  }
  dynamic "service_account" {
    for_each = var.sas
    content {}
  }
  dynamic "shielded_instance_config" {
    for_each = var.shield
    content {}
  }
}"#,
            &[],
            &["service_account", "shielded_instance_config"],
        ),
        // Computed project metadata item key/value
        (
            r#"resource "google_compute_project_metadata_item" "comp" {
  key   = "serial-port-enable"
  value = var.enabled
}"#,
            &[],
            &["value"],
        ),
    ];
    for &(source, expected, unchecked) in cases {
        check_case(source, expected, unchecked);
    }
}

#[test]
fn sarif_catalogue_lists_all_compute_rules() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "main.tf",
        r#"resource "google_compute_project_metadata" "p" {
  metadata = {}
}
"#,
    );
    let (_, sarif) = scan(dir.path(), &["main.tf"], "--sarif");
    let driver = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    let ids: Vec<_> = driver
        .iter()
        .filter_map(|rule| rule["id"].as_str())
        .filter(|id| id.starts_with("tf-gcp-compute-"))
        .collect();
    assert_eq!(
        ids,
        [
            DEFAULT_SA,
            FULL_CLOUD,
            IP_FORWARD,
            SERIAL_PORT,
            OS_LOGIN,
            PROJECT_SSH,
            SHIELDED_VM,
        ]
    );
}

#[test]
fn project_os_login_suppresses_project_ssh_keys_and_handles_edge_cases() {
    let cases: &[Case] = &[
        // Plain VM + project metadata enabling OS Login: clean
        (
            r#"resource "google_compute_project_metadata" "oslogin" {
  metadata = {
    enable-oslogin = "TRUE"
  }
}
resource "google_compute_instance" "vm" {
  name         = "vm"
  machine_type = "e2-medium"
}"#,
            &[],
            &[],
        ),
        // Plain VM + project metadata item enabling OS Login: clean
        (
            r#"resource "google_compute_project_metadata_item" "oslogin" {
  key   = "enable-oslogin"
  value = "TRUE"
}
resource "google_compute_instance" "vm" {
  name         = "vm"
  machine_type = "e2-medium"
}"#,
            &[],
            &[],
        ),
        // VM with block-project-ssh-keys = false + same-project OS Login enabled: clean (key ignored)
        (
            r#"resource "google_compute_project_metadata" "oslogin" {
  project = var.project_id
  metadata = {
    enable-oslogin = "TRUE"
  }
}
resource "google_compute_instance" "vm" {
  project      = var.project_id
  name         = "vm"
  machine_type = "e2-medium"
  metadata = {
    block-project-ssh-keys = false
  }
}"#,
            &[],
            &[],
        ),
        // Instance-level enable-oslogin = "FALSE" overrides project OS Login: keeps both findings
        (
            r#"resource "google_compute_project_metadata" "oslogin" {
  metadata = {
    enable-oslogin = "TRUE"
  }
}
resource "google_compute_instance" "vm" {
  name         = "vm"
  machine_type = "e2-medium"
  metadata = { #SSH
    enable-oslogin = "FALSE" #OSL
  }
}"#,
            &[(OS_LOGIN, "#OSL"), (PROJECT_SSH, "#SSH")],
            &[],
        ),
        // Project metadata is a variable: VM SSH-keys becomes unchecked (no false finding)
        (
            r#"resource "google_compute_project_metadata" "oslogin" {
  metadata = var.meta
}
resource "google_compute_instance" "vm" {
  name         = "vm"
  machine_type = "e2-medium"
}"#,
            &[],
            &["enable-oslogin", "metadata"],
        ),
        // Project metadata item uses count: VM SSH-keys becomes unchecked
        (
            r#"resource "google_compute_project_metadata_item" "oslogin" {
  count = 1
  key   = "enable-oslogin"
  value = "TRUE"
}
resource "google_compute_instance" "vm" {
  name         = "vm"
  machine_type = "e2-medium"
}"#,
            &[],
            &["count", "enable-oslogin"],
        ),
        // Unmatched project expressions: VM SSH-keys becomes unchecked
        (
            r#"resource "google_compute_project_metadata" "oslogin" {
  project = var.b
  metadata = {
    enable-oslogin = "TRUE"
  }
}
resource "google_compute_instance" "vm" {
  project      = var.a
  name         = "vm"
  machine_type = "e2-medium"
}"#,
            &[],
            &["enable-oslogin"],
        ),
        // Project metadata on a provider alias: VM SSH-keys becomes unchecked
        (
            r#"resource "google_compute_project_metadata" "oslogin" {
  provider = google.other
  metadata = {
    enable-oslogin = "TRUE"
  }
}
resource "google_compute_instance" "vm" {
  name         = "vm"
  machine_type = "e2-medium"
}"#,
            &[],
            &["enable-oslogin"],
        ),
        // Duplicate project metadata resource address: VM SSH-keys becomes unchecked
        (
            r#"resource "google_compute_project_metadata" "dup" {
  metadata = {
    enable-oslogin = "TRUE"
  }
}
resource "google_compute_project_metadata" "dup" {
  metadata = {
    enable-oslogin = "TRUE"
  }
}
resource "google_compute_instance" "vm" {
  name         = "vm"
  machine_type = "e2-medium"
}"#,
            &[],
            &["enable-oslogin", "resource", "resource"],
        ),
        // Project metadata explicitly disables OS Login: VM finding still stands
        (
            r#"resource "google_compute_project_metadata" "off" {
  metadata = {
    enable-oslogin = false #OSL
  }
}
resource "google_compute_instance" "vm" { #SSH
  name         = "vm"
  machine_type = "e2-medium"
}"#,
            &[(OS_LOGIN, "#OSL"), (PROJECT_SSH, "#SSH")],
            &[],
        ),
        // Unrelated project metadata item with computed value does not hide VM SSH-keys finding
        (
            r#"resource "google_compute_project_metadata_item" "other" {
  key   = "startup-script"
  value = var.script
}
resource "google_compute_instance" "vm" { #SSH
  name         = "vm"
  machine_type = "e2-medium"
}"#,
            &[(PROJECT_SSH, "#SSH")],
            &[],
        ),
    ];
    for &(source, expected, unchecked) in cases {
        check_case(source, expected, unchecked);
    }

    // Cross-file sibling lookup: VM with other metadata keys in main.tf, project OS Login in project.tf
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "main.tf",
        r#"resource "google_compute_instance" "vm" {
  project      = "my-proj"
  name         = "vm"
  machine_type = "e2-medium"
  metadata = {
    foo = "bar"
  }
}
"#,
    );
    write(
        dir.path(),
        "project.tf",
        r#"resource "google_compute_project_metadata" "oslogin" {
  project =   "my-proj" # same project with extra spacing
  metadata = {
    enable-oslogin = "TRUE"
  }
}
"#,
    );
    for target in &[".", "main.tf"] {
        let (code, report) = scan(dir.path(), &[target], "--json");
        assert_eq!(code, 0, "expected clean scan for {target}: {report}");
        assert!(
            report["findings"].as_array().unwrap().is_empty(),
            "{report}"
        );
        assert!(
            report["unchecked"].as_array().unwrap().is_empty(),
            "{report}"
        );
    }
}

#[test]
fn compute_edge_cases_and_mutation_guards() {
    let cases: &[Case] = &[
        // Empty email, "default", and untrimmed uppercase developer email -> DEFAULT_SA (+ FULL_CLOUD)
        (
            concat!(
                "resource \"google_compute_instance\" \"empty_email\" {\n",
                "  name         = \"vm1\"\n",
                "  machine_type = \"e2-medium\"\n",
                "  metadata = { block-project-ssh-keys = true }\n",
                "  service_account {\n",
                "    email  = \"\" #E1\n",
                "    scopes = [\"userinfo-email\"]\n",
                "  }\n",
                "}\n",
                "resource \"google_compute_instance\" \"default_word\" {\n",
                "  name         = \"vm2\"\n",
                "  machine_type = \"e2-medium\"\n",
                "  metadata = { block-project-ssh-keys = true }\n",
                "  service_account {\n",
                "    email  = \"default\" #E2\n",
                "    scopes = [\"userinfo-email\"]\n",
                "  }\n",
                "}\n",
                "resource \"google_compute_instance\" \"upper_dev\" {\n",
                "  name         = \"vm3\"\n",
                "  machine_type = \"e2-medium\"\n",
                "  metadata = { block-project-ssh-keys = true }\n",
                "  service_account {\n",
                "    email  = \"  12345-compute",
                "@DEVELOPER.GSERVICEACCOUNT.COM  \" #E3\n",
                "    scopes = [\"cloud-platform\"] #FULL\n",
                "  }\n",
                "}"
            ),
            &[
                (DEFAULT_SA, "#E1"),
                (DEFAULT_SA, "#E2"),
                (DEFAULT_SA, "#E3"),
                (FULL_CLOUD, "#FULL"),
            ],
            &[],
        ),
        // Custom literal email and google_service_account.name are clean even with cloud-platform
        (
            concat!(
                "resource \"google_compute_instance\" \"custom_lit\" {\n",
                "  name         = \"vm1\"\n",
                "  machine_type = \"e2-medium\"\n",
                "  metadata = { block-project-ssh-keys = true }\n",
                "  service_account {\n",
                "    email  = \"app",
                "@my-proj.iam.gserviceaccount.com\"\n",
                "    scopes = [\"cloud-platform\"]\n",
                "  }\n",
                "}\n",
                "resource \"google_compute_instance\" \"custom_name_ref\" {\n",
                "  name         = \"vm2\"\n",
                "  machine_type = \"e2-medium\"\n",
                "  metadata = { block-project-ssh-keys = true }\n",
                "  service_account {\n",
                "    email  = google_service_account.app.name\n",
                "    scopes = [\"cloud-platform\"]\n",
                "  }\n",
                "}"
            ),
            &[],
            &[],
        ),
        // Email without '@' and non-service-account resource .email are unchecked (not custom, not default)
        (
            r#"resource "google_compute_instance" "bad_email" {
  name         = "vm1"
  machine_type = "e2-medium"
  metadata = { block-project-ssh-keys = true }
  service_account {
    email  = "not-an-email"
    scopes = ["cloud-platform"]
  }
}
resource "google_compute_instance" "wrong_ref" {
  name         = "vm2"
  machine_type = "e2-medium"
  metadata = { block-project-ssh-keys = true }
  service_account {
    email  = google_compute_network.net.email
    scopes = ["cloud-platform"]
  }
}"#,
            &[],
            &["email", "email"],
        ),
        // Unreadable scope entry and non-list scopes stay unchecked alongside DEFAULT_SA
        (
            r#"resource "google_compute_instance" "var_scope_item" {
  name         = "vm1"
  machine_type = "e2-medium"
  metadata = { block-project-ssh-keys = true }
  service_account { #SA1
    scopes = [var.scope]
  }
}
resource "google_compute_instance" "var_scopes_list" {
  name         = "vm2"
  machine_type = "e2-medium"
  metadata = { block-project-ssh-keys = true }
  service_account { #SA2
    scopes = var.scopes
  }
}"#,
            &[(DEFAULT_SA, "#SA1"), (DEFAULT_SA, "#SA2")],
            &["scopes", "scopes"],
        ),
        // Numeric metadata booleans 1/0 and metadata map present without block-project-ssh-keys
        (
            r#"resource "google_compute_instance" "num_bad" {
  name         = "vm1"
  machine_type = "e2-medium"
  metadata = {
    serial-port-enable     = 1 #SER
    enable-oslogin         = 0 #OSL
    block-project-ssh-keys = 0 #SSH
  }
}
resource "google_compute_instance" "num_ok" {
  name         = "vm2"
  machine_type = "e2-medium"
  metadata = {
    serial-port-enable     = 0
    block-project-ssh-keys = 1
  }
}
resource "google_compute_instance" "meta_missing_key" {
  name         = "vm3"
  machine_type = "e2-medium"
  metadata = { #SSH2
    foo = "bar"
  }
}"#,
            &[
                (SERIAL_PORT, "#SER"),
                (OS_LOGIN, "#OSL"),
                (PROJECT_SSH, "#SSH"),
                (PROJECT_SSH, "#SSH2"),
            ],
            &[],
        ),
        // Computed metadata keys and computed instance metadata values stay unchecked with no false findings
        (
            r#"resource "google_compute_instance" "comp_key_only" {
  name         = "vm0a"
  machine_type = "e2-medium"
  metadata = {
    (var.k) = "true"
  }
}
resource "google_compute_instance" "comp_os_only" {
  name         = "vm0b"
  machine_type = "e2-medium"
  metadata = {
    enable-oslogin = var.os
  }
}
resource "google_compute_instance" "comp_key" {
  name         = "vm1"
  machine_type = "e2-medium"
  metadata = {
    (var.k)                = "true"
    block-project-ssh-keys = false
  }
}
resource "google_compute_instance" "comp_key_os_off" {
  name         = "vm2"
  machine_type = "e2-medium"
  metadata = {
    (var.k)        = "true"
    enable-oslogin = false #OSL
  }
}
resource "google_compute_instance" "comp_vals" {
  name         = "vm3"
  machine_type = "e2-medium"
  metadata = {
    serial-port-enable     = var.ser
    enable-oslogin         = var.os
    block-project-ssh-keys = false
  }
}
resource "google_compute_instance" "comp_blk" {
  name         = "vm4"
  machine_type = "e2-medium"
  metadata = {
    block-project-ssh-keys = var.blk
  }
}
resource "google_compute_instance" "os_on_comp_blk" {
  name         = "vm5"
  machine_type = "e2-medium"
  metadata = {
    enable-oslogin         = true
    block-project-ssh-keys = var.blk
  }
}"#,
            &[(OS_LOGIN, "#OSL")],
            &[
                "block-project-ssh-keys",
                "enable-oslogin",
                "enable-oslogin",
                "metadata",
                "metadata",
                "metadata",
                "serial-port-enable",
            ],
        ),
        // Shielded VM omitted flags stay clean; computed shielded flags stay unchecked
        (
            r#"resource "google_compute_instance" "shield_omitted" {
  name         = "vm1"
  machine_type = "e2-medium"
  metadata = { block-project-ssh-keys = true }
  shielded_instance_config {
    enable_secure_boot = true
  }
}
resource "google_compute_instance" "shield_empty" {
  name         = "vm2"
  machine_type = "e2-medium"
  metadata = { block-project-ssh-keys = true }
  shielded_instance_config {}
}
resource "google_compute_instance" "shield_comp" {
  name         = "vm3"
  machine_type = "e2-medium"
  metadata = { block-project-ssh-keys = true }
  shielded_instance_config {
    enable_secure_boot          = var.sb
    enable_vtpm                 = var.vtpm
    enable_integrity_monitoring = var.im
  }
}"#,
            &[],
            &[
                "enable_integrity_monitoring",
                "enable_secure_boot",
                "enable_vtpm",
            ],
        ),
        // Project metadata: omitted attribute reports OS_LOGIN; non-literal/computed stay unchecked
        (
            r#"resource "google_compute_project_metadata" "omitted" { #OMIT
}
resource "google_compute_project_metadata" "non_lit" {
  metadata = var.meta
}
resource "google_compute_project_metadata" "comp_key" {
  metadata = {
    (var.k) = "true"
  }
}
resource "google_compute_project_metadata" "comp_os" {
  metadata = {
    enable-oslogin = var.os
  }
}
resource "google_compute_project_metadata" "comp_ser" {
  metadata = {
    enable-oslogin     = true
    serial-port-enable = var.ser
  }
}"#,
            &[(OS_LOGIN, "#OMIT")],
            &[
                "enable-oslogin",
                "metadata",
                "metadata",
                "serial-port-enable",
            ],
        ),
        // Project metadata item: clean literals and computed/missing key or value
        (
            r#"resource "google_compute_project_metadata_item" "os_ok" {
  key   = "enable-oslogin"
  value = "TRUE"
}
resource "google_compute_project_metadata_item" "ser_ok" {
  key   = "serial-port-enable"
  value = "false"
}
resource "google_compute_project_metadata_item" "comp_key" {
  key   = var.k
  value = "true"
}
resource "google_compute_project_metadata_item" "comp_os_val" {
  key   = "enable-oslogin"
  value = var.v
}
resource "google_compute_project_metadata_item" "missing_val" {
  key = "enable-oslogin"
}"#,
            &[],
            &["key", "value", "value"],
        ),
        // Block-form metadata (Terraform 0.11) and dynamic metadata stay unchecked rather than reporting left-out findings
        (
            r#"resource "google_compute_instance" "block_meta" {
  name         = "vm"
  machine_type = "e2-medium"
  metadata {
    enable-oslogin = "TRUE"
  }
}
resource "google_compute_project_metadata" "block_proj_meta" {
  metadata {
    enable-oslogin = "TRUE"
  }
}
resource "google_compute_instance" "dyn_meta" {
  name         = "vm2"
  machine_type = "e2-medium"
  dynamic "metadata" {
    for_each = var.m
    content {}
  }
}"#,
            &[],
            &["metadata", "metadata", "metadata"],
        ),
    ];
    for &(source, expected, unchecked) in cases {
        check_case(source, expected, unchecked);
    }
}
