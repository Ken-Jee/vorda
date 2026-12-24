use super::{scan, write};
use serde_json::Value;

type Case = (
    &'static str,
    &'static [(&'static str, &'static str)],
    &'static [&'static str],
);

const RDP: &str = "tf-gcp-firewall-rdp-open";
const SSH: &str = "tf-gcp-firewall-ssh-open";
const ALL_PORTS: &str = "tf-gcp-firewall-all-ports-open";
const AUTO_SUBNETS: &str = "tf-gcp-network-auto-create-subnetworks";
const AUTO_NETWORK: &str = "tf-gcp-project-auto-create-network";
const FLOW_LOGS: &str = "tf-gcp-subnetwork-flow-logs-disabled";
const WEAK_TLS: &str = "tf-gcp-ssl-policy-weak-tls";
const DNS_LOGGING: &str = "tf-gcp-dns-policy-logging-disabled";
const DNSSEC_OFF: &str = "tf-gcp-dns-dnssec-disabled";
const DNSSEC_SHA1: &str = "tf-gcp-dns-dnssec-rsasha1";

fn line_of(source: &str, marker: &str) -> u64 {
    let found: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.contains(marker))
        .collect();
    assert_eq!(
        found.len(),
        1,
        "marker {marker} must appear once in\n{source}"
    );
    (found[0].0 + 1) as u64
}

fn check_case(source: &str, expected: &[(&str, &str)], unchecked: &[&str]) -> Value {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "main.tf", source);
    let (exit, result) = scan(dir.path(), &["main.tf"], "--json");
    let ctx = format!("{source}\n{result}");
    assert_eq!(result["errors"], serde_json::json!([]), "{ctx}");
    let mut got: Vec<(String, u64)> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            assert_eq!(row["format"], "terraform", "{ctx}");
            (
                row["rule"].as_str().unwrap().to_owned(),
                row["line"].as_u64().unwrap(),
            )
        })
        .collect();
    got.sort();
    let mut want: Vec<(String, u64)> = expected
        .iter()
        .map(|(rule, marker)| ((*rule).to_owned(), line_of(source, marker)))
        .collect();
    want.sort();
    assert_eq!(got, want, "{ctx}");

    let mut got_unchecked: Vec<&str> = result["unchecked"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["value"].as_str().unwrap())
        .collect();
    got_unchecked.sort();
    let mut want_unchecked = unchecked.to_vec();
    want_unchecked.sort();
    assert_eq!(got_unchecked, want_unchecked, "{ctx}");
    assert_eq!(exit, if expected.is_empty() { 0 } else { 3 }, "{ctx}");
    result
}

#[test]
fn firewall_rdp_ssh_and_all_ports_cases() {
    let cases: &[Case] = &[
        // Clean: restricted CIDR
        (
            r#"resource "google_compute_firewall" "fw" {
  name          = "office"
  network       = "vpc"
  source_ranges = ["10.0.0.0/8", "203.0.113.0/24"]
  allow {
    protocol = "tcp"
    ports    = ["22", "3389"]
  }
}"#,
            &[],
            &[],
        ),
        // Clean: source_tags only (no source_ranges)
        (
            r#"resource "google_compute_firewall" "fw" {
  name        = "internal"
  network     = "vpc"
  source_tags = ["bastion"]
  allow {
    protocol = "tcp"
    ports    = ["22", "3389"]
  }
}"#,
            &[],
            &[],
        ),
        // Clean: source_service_accounts only
        (
            r#"resource "google_compute_firewall" "fw" {
  name                    = "sa"
  network                 = "vpc"
  source_service_accounts = ["svc@example.com"]
  allow {
    protocol = "all"
  }
}"#,
            &[],
            &[],
        ),
        // Clean: EGRESS
        (
            r#"resource "google_compute_firewall" "fw" {
  name          = "egress"
  network       = "vpc"
  direction     = "EGRESS"
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "all"
  }
}"#,
            &[],
            &[],
        ),
        // Clean: disabled
        (
            r#"resource "google_compute_firewall" "fw" {
  name          = "off"
  network       = "vpc"
  disabled      = true
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "all"
  }
}"#,
            &[],
            &[],
        ),
        // Clean: deny rule
        (
            r#"resource "google_compute_firewall" "fw" {
  name          = "block"
  network       = "vpc"
  source_ranges = ["0.0.0.0/0"]
  deny {
    protocol = "tcp"
    ports    = ["22", "3389"]
  }
}"#,
            &[],
            &[],
        ),
        // Clean: non-sensitive ports even with computed source_ranges
        (
            r#"resource "google_compute_firewall" "fw" {
  name          = "web"
  network       = "vpc"
  source_ranges = var.cidrs
  allow {
    protocol = "tcp"
    ports    = ["80", "443"]
  }
  allow {
    protocol = "icmp"
  }
}"#,
            &[],
            &[],
        ),
        // Clean: private source_ranges even with computed ports
        (
            r#"resource "google_compute_firewall" "fw" {
  name          = "priv"
  network       = "vpc"
  source_ranges = ["10.0.0.0/8"]
  allow {
    protocol = "tcp"
    ports    = var.ports
  }
}"#,
            &[],
            &[],
        ),
        // Finding: TCP 3389 open to 0.0.0.0/0 (even alongside source_tags)
        (
            r#"resource "google_compute_firewall" "fw" {
  name          = "rdp"
  network       = "vpc"
  direction     = "INGRESS"
  source_tags   = ["web"]
  source_ranges = ["10.0.0.0/8", "0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["80", "3389"] #PORTS
  }
}"#,
            &[(RDP, "#PORTS")],
            &[],
        ),
        // Finding: UDP range covering 3389 open to ::/0 (SSH does not fire for UDP)
        (
            r#"resource "google_compute_firewall" "fw" {
  name          = "udp"
  network       = "vpc"
  source_ranges = ["::/0"]
  allow {
    protocol = "udp"
    ports    = ["21-3390"] #PORTS
  }
}"#,
            &[(RDP, "#PORTS")],
            &[],
        ),
        // Finding: TCP range covering both 22 and 3389
        (
            r#"resource "google_compute_firewall" "fw" {
  name          = "both"
  network       = "vpc"
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "6"
    ports    = ["20-3400"] #PORTS
  }
}"#,
            &[(SSH, "#PORTS"), (RDP, "#PORTS")],
            &[],
        ),
        // Finding: protocol = "all" open to ::/0
        (
            r#"resource "google_compute_firewall" "fw" {
  name          = "all"
  network       = "vpc"
  source_ranges = ["::/0"]
  allow { #ALLOW
    protocol = "all"
  }
}"#,
            &[(ALL_PORTS, "#ALLOW"), (RDP, "#ALLOW"), (SSH, "#ALLOW")],
            &[],
        ),
        // Finding: omitted source_ranges + omitted source_tags/service_accounts defaults to 0.0.0.0/0
        (
            r#"resource "google_compute_firewall" "fw" {
  name    = "default-src"
  network = "vpc"
  allow {
    protocol = "tcp"
    ports    = ["22"] #PORTS
  }
}"#,
            &[(SSH, "#PORTS")],
            &[],
        ),
        // Finding: TCP omitted ports opens all ports
        (
            r#"resource "google_compute_firewall" "fw" {
  name          = "tcp-all"
  network       = "vpc"
  source_ranges = ["0.0.0.0/0"]
  allow { #ALLOW
    protocol = "tcp"
  }
}"#,
            &[(ALL_PORTS, "#ALLOW"), (RDP, "#ALLOW"), (SSH, "#ALLOW")],
            &[],
        ),
        // Finding: TCP 0-65535 opens all ports
        (
            r#"resource "google_compute_firewall" "fw" {
  name          = "range-all"
  network       = "vpc"
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["0-65535"] #PORTS
  }
}"#,
            &[(ALL_PORTS, "#PORTS"), (RDP, "#PORTS"), (SSH, "#PORTS")],
            &[],
        ),
        // Finding + unchecked: confirmed SSH beside computed sibling port
        (
            r#"resource "google_compute_firewall" "fw" {
  name          = "mixed"
  network       = "vpc"
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["22", var.extra] #PORTS
  }
}"#,
            &[(SSH, "#PORTS")],
            &["ports"],
        ),
        // Finding: confirmed 0.0.0.0/0 beside computed sibling CIDR still fires
        (
            r#"resource "google_compute_firewall" "fw" {
  name          = "mixed-cidr"
  network       = "vpc"
  source_ranges = [var.office, "0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["22"] #PORTS
  }
}"#,
            &[(SSH, "#PORTS")],
            &[],
        ),
        // Finding: 1-65535 opens all ports, RDP and SSH on TCP
        (
            r#"resource "google_compute_firewall" "fw" {
  name          = "one-to-max"
  network       = "vpc"
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["1-65535"] #PORTS
  }
}"#,
            &[(ALL_PORTS, "#PORTS"), (RDP, "#PORTS"), (SSH, "#PORTS")],
            &[],
        ),
        // Finding: UDP with ports omitted opens all ports and RDP, not SSH
        (
            r#"resource "google_compute_firewall" "fw" {
  name          = "udp-all"
  network       = "vpc"
  source_ranges = ["0.0.0.0/0"]
  allow { #ALLOW
    protocol = "udp"
  }
}"#,
            &[(ALL_PORTS, "#ALLOW"), (RDP, "#ALLOW")],
            &[],
        ),
    ];
    for &(source, expected, unchecked) in cases {
        check_case(source, expected, unchecked);
    }
}

#[test]
fn firewall_adversarial_and_unchecked_cases() {
    let cases: &[(&str, &[&str])] = &[
        // Computed disabled
        (
            r#"resource "google_compute_firewall" "fw" {
  name          = "fw"
  network       = "vpc"
  disabled      = var.off
  source_ranges = ["0.0.0.0/0"]
  allow { protocol = "all" }
}"#,
            &["disabled"],
        ),
        // Computed direction
        (
            r#"resource "google_compute_firewall" "fw" {
  name          = "fw"
  network       = "vpc"
  direction     = var.dir
  source_ranges = ["0.0.0.0/0"]
  allow { protocol = "all" }
}"#,
            &["direction"],
        ),
        // Invalid direction
        (
            r#"resource "google_compute_firewall" "fw" {
  name      = "fw"
  network   = "vpc"
  direction = "BOTH"
  allow { protocol = "all" }
}"#,
            &["direction"],
        ),
        // Dynamic allow block
        (
            r#"resource "google_compute_firewall" "fw" {
  name          = "fw"
  network       = "vpc"
  source_ranges = ["0.0.0.0/0"]
  dynamic "allow" {
    for_each = var.rules
    content { protocol = "tcp" }
  }
}"#,
            &["allow"],
        ),
        // Both allow and deny
        (
            r#"resource "google_compute_firewall" "fw" {
  name    = "fw"
  network = "vpc"
  allow { protocol = "tcp" }
  deny { protocol = "udp" }
}"#,
            &["allow"],
        ),
        // Neither allow nor deny
        (
            r#"resource "google_compute_firewall" "fw" {
  name    = "fw"
  network = "vpc"
}"#,
            &["allow"],
        ),
        // Computed source_ranges with open allow
        (
            r#"resource "google_compute_firewall" "fw" {
  name          = "fw"
  network       = "vpc"
  source_ranges = var.cidrs
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}"#,
            &["source_ranges"],
        ),
        // Computed source_tags with omitted source_ranges (could be empty -> 0.0.0.0/0)
        (
            r#"resource "google_compute_firewall" "fw" {
  name        = "fw"
  network     = "vpc"
  source_tags = var.tags
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}"#,
            &["source_tags"],
        ),
        // Empty source_tags without source_ranges
        (
            r#"resource "google_compute_firewall" "fw" {
  name        = "fw"
  network     = "vpc"
  source_tags = []
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}"#,
            &["source_ranges"],
        ),
        // Malformed CIDR (missing prefix)
        (
            r#"resource "google_compute_firewall" "fw" {
  name          = "fw"
  network       = "vpc"
  source_ranges = ["0.0.0.0"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}"#,
            &["source_ranges"],
        ),
        // Invalid port range (reversed)
        (
            r#"resource "google_compute_firewall" "fw" {
  name          = "fw"
  network       = "vpc"
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["3389-22"]
  }
}"#,
            &["ports"],
        ),
        // protocol = "all" with ports (invalid in GCP)
        (
            r#"resource "google_compute_firewall" "fw" {
  name          = "fw"
  network       = "vpc"
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "all"
    ports    = ["80"]
  }
}"#,
            &["ports"],
        ),
        // Unknown protocol
        (
            r#"resource "google_compute_firewall" "fw" {
  name          = "fw"
  network       = "vpc"
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "gre"
  }
}"#,
            &["protocol"],
        ),
        // Empty source_ranges without source_tags/source_service_accounts
        (
            r#"resource "google_compute_firewall" "fw" {
  name          = "fw"
  network       = "vpc"
  source_ranges = []
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}"#,
            &["source_ranges"],
        ),
    ];
    for &(source, unchecked) in cases {
        check_case(source, &[], unchecked);
    }
}

#[test]
fn vpc_network_project_subnetwork_and_ssl_policy() {
    let cases: &[Case] = &[
        // google_compute_network
        (
            r#"resource "google_compute_network" "net" {
  name                    = "custom"
  auto_create_subnetworks = false
}"#,
            &[],
            &[],
        ),
        (
            r#"resource "google_compute_network" "net" {
  name                    = "auto"
  auto_create_subnetworks = true #AUTO
}"#,
            &[(AUTO_SUBNETS, "#AUTO")],
            &[],
        ),
        (
            r#"resource "google_compute_network" "net" { #RES
  name = "default-auto"
}"#,
            &[(AUTO_SUBNETS, "#RES")],
            &[],
        ),
        (
            r#"resource "google_compute_network" "net" {
  name                    = "var"
  auto_create_subnetworks = var.auto
}"#,
            &[],
            &["auto_create_subnetworks"],
        ),
        // google_project
        (
            r#"resource "google_project" "p" {
  name                = "p"
  project_id          = "p-1"
  auto_create_network = false
}"#,
            &[],
            &[],
        ),
        (
            r#"resource "google_project" "p" {
  name                = "p"
  project_id          = "p-1"
  auto_create_network = true #AUTO
}"#,
            &[(AUTO_NETWORK, "#AUTO")],
            &[],
        ),
        (
            r#"resource "google_project" "p" { #RES
  name       = "p"
  project_id = "p-1"
}"#,
            &[(AUTO_NETWORK, "#RES")],
            &[],
        ),
        (
            r#"resource "google_project" "p" {
  name                = "p"
  project_id          = "p-1"
  auto_create_network = var.auto_net
}"#,
            &[],
            &["auto_create_network"],
        ),
        // google_compute_subnetwork
        (
            r#"resource "google_compute_subnetwork" "s" {
  name          = "s"
  ip_cidr_range = "10.0.0.0/24"
  network       = "vpc"
  log_config {
    flow_sampling = 0.5
  }
}"#,
            &[],
            &[],
        ),
        (
            r#"resource "google_compute_subnetwork" "s" { #RES
  name          = "s"
  ip_cidr_range = "10.0.0.0/24"
  network       = "vpc"
}"#,
            &[(FLOW_LOGS, "#RES")],
            &[],
        ),
        (
            r#"resource "google_compute_subnetwork" "s" {
  name          = "s"
  ip_cidr_range = "10.0.0.0/24"
  network       = "vpc"
  log_config {
    flow_sampling = 0 #ZERO
  }
}"#,
            &[(FLOW_LOGS, "#ZERO")],
            &[],
        ),
        // Subnets that host no VM interfaces (proxy-only, PSC, Private NAT, peer migration)
        (
            r#"resource "google_compute_subnetwork" "proxy" {
  name          = "proxy"
  ip_cidr_range = "10.1.0.0/24"
  network       = "vpc"
  purpose       = "REGIONAL_MANAGED_PROXY"
}"#,
            &[],
            &[],
        ),
        (
            r#"resource "google_compute_subnetwork" "gproxy" {
  name          = "gproxy"
  ip_cidr_range = "10.1.1.0/24"
  network       = "vpc"
  purpose       = "GLOBAL_MANAGED_PROXY"
}"#,
            &[],
            &[],
        ),
        (
            r#"resource "google_compute_subnetwork" "ilb" {
  name          = "ilb"
  ip_cidr_range = "10.1.2.0/24"
  network       = "vpc"
  purpose       = "INTERNAL_HTTPS_LOAD_BALANCER"
}"#,
            &[],
            &[],
        ),
        (
            r#"resource "google_compute_subnetwork" "psc" {
  name          = "psc"
  ip_cidr_range = "10.2.0.0/24"
  network       = "vpc"
  purpose       = "PRIVATE_SERVICE_CONNECT"
}"#,
            &[],
            &[],
        ),
        (
            r#"resource "google_compute_subnetwork" "peer" {
  name          = "peer"
  ip_cidr_range = "10.2.1.0/24"
  network       = "vpc"
  purpose       = "PEER_MIGRATION"
}"#,
            &[],
            &[],
        ),
        (
            r#"resource "google_compute_subnetwork" "pnat" {
  name          = "pnat"
  ip_cidr_range = "10.4.0.0/24"
  network       = "vpc"
  purpose       = "PRIVATE_NAT"
}"#,
            &[],
            &[],
        ),
        // Undocumented/unsupported purpose stays unchecked (never silently clean)
        (
            r#"resource "google_compute_subnetwork" "agg" {
  name          = "agg"
  ip_cidr_range = "10.5.0.0/24"
  network       = "vpc"
  purpose       = "AGGREGATE"
}"#,
            &[],
            &["purpose"],
        ),
        // Computed purpose stays unchecked (both without and with log_config)
        (
            r#"resource "google_compute_subnetwork" "var_purpose" {
  name          = "var_purpose"
  ip_cidr_range = "10.5.1.0/24"
  network       = "vpc"
  purpose       = var.purpose
}"#,
            &[],
            &["purpose"],
        ),
        (
            r#"resource "google_compute_subnetwork" "var_purpose_logged" {
  name          = "var_purpose_logged"
  ip_cidr_range = "10.5.2.0/24"
  network       = "vpc"
  purpose       = var.purpose
  log_config {}
}"#,
            &[],
            &["purpose"],
        ),
        // Legacy provider 2.x enable_flow_logs switch
        (
            r#"resource "google_compute_subnetwork" "legacy_on" {
  name             = "legacy-on"
  ip_cidr_range    = "10.6.0.0/24"
  network          = "vpc"
  enable_flow_logs = true
}"#,
            &[],
            &[],
        ),
        (
            r#"resource "google_compute_subnetwork" "legacy_off" {
  name             = "legacy-off"
  ip_cidr_range    = "10.6.1.0/24"
  network          = "vpc"
  enable_flow_logs = false #LEGACY
}"#,
            &[(FLOW_LOGS, "#LEGACY")],
            &[],
        ),
        (
            r#"resource "google_compute_subnetwork" "legacy_var" {
  name             = "legacy-var"
  ip_cidr_range    = "10.6.2.0/24"
  network          = "vpc"
  enable_flow_logs = var.flow_logs
}"#,
            &[],
            &["enable_flow_logs"],
        ),
        // Computed or out-of-range flow_sampling stays unchecked
        (
            r#"resource "google_compute_subnetwork" "var_sampling" {
  name          = "var-sampling"
  ip_cidr_range = "10.6.3.0/24"
  network       = "vpc"
  log_config {
    flow_sampling = var.rate
  }
}"#,
            &[],
            &["flow_sampling"],
        ),
        (
            r#"resource "google_compute_subnetwork" "bad_sampling" {
  name          = "bad-sampling"
  ip_cidr_range = "10.6.4.0/24"
  network       = "vpc"
  log_config {
    flow_sampling = 1.5
  }
}"#,
            &[],
            &["flow_sampling"],
        ),
        (
            r#"resource "google_compute_subnetwork" "dyn" {
  name          = "dyn"
  ip_cidr_range = "10.3.0.0/24"
  network       = "vpc"
  dynamic "log_config" {
    for_each = var.logs
    content {}
  }
}"#,
            &[],
            &["log_config"],
        ),
        // google_compute_ssl_policy
        (
            r#"resource "google_compute_ssl_policy" "ok" {
  name            = "tls12"
  min_tls_version = "TLS_1_2"
}"#,
            &[],
            &[],
        ),
        (
            r#"resource "google_compute_ssl_policy" "ok13" {
  name            = "tls13"
  min_tls_version = "TLS_1_3"
}"#,
            &[],
            &[],
        ),
        (
            r#"resource "google_compute_ssl_policy" "restricted_omitted" {
  name    = "restricted-default"
  profile = "RESTRICTED"
}"#,
            &[],
            &[],
        ),
        (
            r#"resource "google_compute_ssl_policy" "restricted_tls10" {
  name            = "restricted-tls10"
  profile         = "RESTRICTED"
  min_tls_version = "TLS_1_0"
}"#,
            &[],
            &[],
        ),
        (
            r#"resource "google_compute_ssl_policy" "fips_omitted" {
  name    = "fips-default"
  profile = "FIPS_202205"
}"#,
            &[],
            &[],
        ),
        (
            r#"resource "google_compute_ssl_policy" "modern_omitted" { #RES
  name    = "modern-default"
  profile = "MODERN"
}"#,
            &[(WEAK_TLS, "#RES")],
            &[],
        ),
        (
            r#"resource "google_compute_ssl_policy" "compatible_omitted" { #RES
  name    = "compatible-default"
  profile = "COMPATIBLE"
}"#,
            &[(WEAK_TLS, "#RES")],
            &[],
        ),
        (
            r#"resource "google_compute_ssl_policy" "custom_omitted" { #RES
  name            = "custom-default"
  profile         = "CUSTOM"
  custom_features = ["TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"]
}"#,
            &[(WEAK_TLS, "#RES")],
            &[],
        ),
        (
            r#"resource "google_compute_ssl_policy" "var_profile_omitted" {
  name    = "var-profile"
  profile = var.profile
}"#,
            &[],
            &["profile"],
        ),
        (
            r#"resource "google_compute_ssl_policy" "var_profile_tls10" {
  name            = "var-profile-tls10"
  profile         = var.profile
  min_tls_version = "TLS_1_0"
}"#,
            &[],
            &["profile"],
        ),
        (
            r#"resource "google_compute_ssl_policy" "var_profile_tls12" {
  name            = "var-profile-tls12"
  profile         = var.profile
  min_tls_version = "TLS_1_2"
}"#,
            &[],
            &[],
        ),
        (
            r#"resource "google_compute_ssl_policy" "weak" {
  name            = "tls11"
  min_tls_version = "TLS_1_1" #TLS
}"#,
            &[(WEAK_TLS, "#TLS")],
            &[],
        ),
        (
            r#"resource "google_compute_ssl_policy" "unset" { #RES
  name = "default-tls10"
}"#,
            &[(WEAK_TLS, "#RES")],
            &[],
        ),
        (
            r#"resource "google_compute_ssl_policy" "var" {
  name            = "var"
  min_tls_version = var.min_tls
}"#,
            &[],
            &["min_tls_version"],
        ),
    ];
    for &(source, expected, unchecked) in cases {
        check_case(source, expected, unchecked);
    }
}

#[test]
fn cloud_dns_policy_and_managed_zone() {
    let cases: &[Case] = &[
        // google_dns_policy
        (
            r#"resource "google_dns_policy" "p" {
  name           = "p"
  enable_logging = true
}"#,
            &[],
            &[],
        ),
        (
            r#"resource "google_dns_policy" "p" {
  name           = "p"
  enable_logging = false #LOG
}"#,
            &[(DNS_LOGGING, "#LOG")],
            &[],
        ),
        (
            r#"resource "google_dns_policy" "p" { #RES
  name = "p"
}"#,
            &[(DNS_LOGGING, "#RES")],
            &[],
        ),
        (
            r#"resource "google_dns_policy" "p" {
  name           = "p"
  enable_logging = var.log
}"#,
            &[],
            &["enable_logging"],
        ),
        // google_dns_managed_zone
        (
            r#"resource "google_dns_managed_zone" "z" {
  name     = "z"
  dns_name = "example.com."
  dnssec_config {
    state = "on"
    default_key_specs {
      algorithm = "rsasha256"
    }
    default_key_specs {
      algorithm = "ecdsap256sha256"
    }
  }
}"#,
            &[],
            &[],
        ),
        // Private zone does not support DNSSEC -> clean
        (
            r#"resource "google_dns_managed_zone" "z" {
  name       = "priv"
  dns_name   = "internal.example."
  visibility = "private"
}"#,
            &[],
            &[],
        ),
        // DNSSEC transfer state keeps DNSSEC active -> clean
        (
            r#"resource "google_dns_managed_zone" "z" {
  name     = "xfer"
  dns_name = "example.com."
  dnssec_config {
    state = "transfer"
  }
}"#,
            &[],
            &[],
        ),
        // Public zone missing dnssec_config
        (
            r#"resource "google_dns_managed_zone" "z" { #RES
  name     = "pub"
  dns_name = "example.com."
}"#,
            &[(DNSSEC_OFF, "#RES")],
            &[],
        ),
        // Public zone with dnssec_config state = "off"
        (
            r#"resource "google_dns_managed_zone" "z" {
  name     = "pub"
  dns_name = "example.com."
  dnssec_config {
    state = "off" #STATE
  }
}"#,
            &[(DNSSEC_OFF, "#STATE")],
            &[],
        ),
        // Public zone with rsasha1 and omitted state
        (
            r#"resource "google_dns_managed_zone" "z" {
  name     = "pub"
  dns_name = "example.com."
  dnssec_config { #CFG
    default_key_specs {
      algorithm = "rsasha1" #ALG
    }
  }
}"#,
            &[(DNSSEC_OFF, "#CFG"), (DNSSEC_SHA1, "#ALG")],
            &[],
        ),
        // Unchecked: computed visibility / computed DNSSEC state / unknown algorithm
        (
            r#"resource "google_dns_managed_zone" "z" {
  name       = "pub"
  dns_name   = "example.com."
  visibility = var.vis
}"#,
            &[],
            &["visibility"],
        ),
        (
            r#"resource "google_dns_managed_zone" "z" {
  name     = "pub"
  dns_name = "example.com."
  dnssec_config {
    state = var.state
  }
}"#,
            &[],
            &["state"],
        ),
        (
            r#"resource "google_dns_managed_zone" "z" {
  name     = "pub"
  dns_name = "example.com."
  dnssec_config {
    state = "on"
    default_key_specs {
      algorithm = "unknown_alg"
    }
  }
}"#,
            &[],
            &["algorithm"],
        ),
    ];
    for &(source, expected, unchecked) in cases {
        check_case(source, expected, unchecked);
    }
}

#[test]
fn sarif_catalogue_and_provider_scope() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "main.tf",
        r#"resource "google_compute_network" "n" {
  name = "auto"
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
        .filter(|id| {
            id.starts_with("tf-gcp-firewall-")
                || id.starts_with("tf-gcp-network-")
                || id.starts_with("tf-gcp-project-")
                || id.starts_with("tf-gcp-subnetwork-")
                || id.starts_with("tf-gcp-ssl-policy-")
                || id.starts_with("tf-gcp-dns-")
        })
        .collect();
    assert_eq!(
        ids,
        [
            RDP,
            SSH,
            ALL_PORTS,
            AUTO_SUBNETS,
            AUTO_NETWORK,
            FLOW_LOGS,
            WEAK_TLS,
            DNS_LOGGING,
            DNSSEC_OFF,
            DNSSEC_SHA1,
        ]
    );

    // Non-HashiCorp google provider stays unchecked.
    check_case(
        r#"terraform {
  required_providers {
    google = { source = "example/google" }
  }
}
resource "google_compute_network" "n" {
  name = "auto"
}
"#,
        &[],
        &["terraform", "required_providers", "provider"],
    );
}
