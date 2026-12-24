use super::{scan, write};

type Case = (
    &'static str,
    &'static [(&'static str, &'static str)],
    &'static [&'static str],
);

const LEGACY_ABAC: &str = "tf-gcp-gke-legacy-abac-enabled";
const PRIVATE_CLUSTER: &str = "tf-gcp-gke-private-cluster-disabled";
const NETWORK_POLICY: &str = "tf-gcp-gke-network-policy-disabled";
const IP_ALIASING: &str = "tf-gcp-gke-ip-aliasing-disabled";
const LOGGING: &str = "tf-gcp-gke-logging-disabled";
const MONITORING: &str = "tf-gcp-gke-monitoring-disabled";
const SHIELDED_NODES: &str = "tf-gcp-gke-shielded-nodes-disabled";
const INTEGRITY: &str = "tf-gcp-gke-node-integrity-monitoring-disabled";
const DEFAULT_SA: &str = "tf-gcp-gke-default-service-account";
const AUTO_UPGRADE: &str = "tf-gcp-gke-node-auto-upgrade-disabled";
const AUTO_REPAIR: &str = "tf-gcp-gke-node-auto-repair-disabled";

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

fn check_case(source: &str, expected: &[(&str, &str)], unchecked: &[&str]) {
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
}

#[test]
fn hardened_standard_dataplane_v2_and_autopilot_clusters_are_clean() {
    let cases: &[Case] = &[
        // Hardened standard cluster with explicit network_policy + addons_config
        (
            r#"resource "google_container_cluster" "ok" {
  name                  = "prod"
  location              = "us-central1"
  enable_legacy_abac    = false
  enable_shielded_nodes = true
  networking_mode       = "VPC_NATIVE"
  logging_service       = "logging.googleapis.com/kubernetes"
  monitoring_service    = "monitoring.googleapis.com/kubernetes"
  ip_allocation_policy {}
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
  }
  network_policy {
    enabled = true
  }
  addons_config {
    network_policy_config {
      disabled = false
    }
  }
  node_config {
    service_account = google_service_account.default.email
    shielded_instance_config {
      enable_integrity_monitoring = true
    }
  }
}"#,
            &[],
            &[],
        ),
        // Dataplane V2 (ADVANCED_DATAPATH) enforces network policy without Calico blocks
        (
            r#"resource "google_container_cluster" "dpv2" {
  name              = "dpv2"
  location          = "us-central1"
  datapath_provider = "ADVANCED_DATAPATH"
  ip_allocation_policy {}
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
  }
  node_config {
    service_account = "nodes@example.com"
  }
}"#,
            &[],
            &[],
        ),
        // Autopilot manages VPC-native, Dataplane V2, and shielded nodes automatically
        (
            r#"resource "google_container_cluster" "auto" {
  name             = "auto"
  location         = "us-central1"
  enable_autopilot = true
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
  }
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
fn cluster_security_findings_and_exact_lines() {
    let cases: &[Case] = &[
        // Bare standard cluster: missing private_cluster_config and network_policy; omitted
        // networking_mode + ip_allocation_policy is unchecked (provider v5+ defaults to VPC_NATIVE)
        (
            r#"resource "google_container_cluster" "bare" { #RES
  name     = "bare"
  location = "us-central1"
}"#,
            &[(PRIVATE_CLUSTER, "#RES"), (NETWORK_POLICY, "#RES")],
            &["ip_allocation_policy"],
        ),
        // Partial private_cluster_config (only enable_private_nodes)
        (
            r#"resource "google_container_cluster" "p" {
  name              = "p"
  location          = "us-central1"
  datapath_provider = "ADVANCED_DATAPATH"
  ip_allocation_policy {}
  private_cluster_config { #PRIV
    enable_private_nodes = true
  }
}"#,
            &[(PRIVATE_CLUSTER, "#PRIV")],
            &[],
        ),
        // Partial private_cluster_config (enable_private_nodes = false)
        (
            r#"resource "google_container_cluster" "p" {
  name              = "p"
  location          = "us-central1"
  datapath_provider = "ADVANCED_DATAPATH"
  ip_allocation_policy {}
  private_cluster_config { #PRIV
    enable_private_nodes    = false
    enable_private_endpoint = true
  }
}"#,
            &[(PRIVATE_CLUSTER, "#PRIV")],
            &[],
        ),
        // network_policy enabled = true without addons_config
        (
            r#"resource "google_container_cluster" "np" { #RES
  name     = "np"
  location = "us-central1"
  ip_allocation_policy {}
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
  }
  network_policy {
    enabled = true
  }
}"#,
            &[(NETWORK_POLICY, "#RES")],
            &[],
        ),
        // network_policy enabled = true with addons_config missing network_policy_config
        (
            r#"resource "google_container_cluster" "np" {
  name     = "np"
  location = "us-central1"
  ip_allocation_policy {}
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
  }
  network_policy {
    enabled = true
  }
  addons_config { #ADDONS
  }
}"#,
            &[(NETWORK_POLICY, "#ADDONS")],
            &[],
        ),
        // network_policy enabled = false + addons_config disabled = false
        (
            r#"resource "google_container_cluster" "np" {
  name     = "np"
  location = "us-central1"
  ip_allocation_policy {}
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
  }
  network_policy {
    enabled = false #EN
  }
  addons_config {
    network_policy_config {
      disabled = false
    }
  }
}"#,
            &[(NETWORK_POLICY, "#EN")],
            &[],
        ),
        // addons_config.network_policy_config disabled = true
        (
            r#"resource "google_container_cluster" "np" {
  name     = "np"
  location = "us-central1"
  ip_allocation_policy {}
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
  }
  network_policy {
    enabled = true
  }
  addons_config {
    network_policy_config {
      disabled = true #DIS
    }
  }
}"#,
            &[(NETWORK_POLICY, "#DIS")],
            &[],
        ),
        // ROUTES networking, legacy ABAC, disabled logging/monitoring, shielded nodes off
        (
            r#"resource "google_container_cluster" "bad" {
  name                  = "bad"
  location              = "us-central1"
  datapath_provider     = "ADVANCED_DATAPATH"
  networking_mode       = "ROUTES" #ROUTES
  enable_legacy_abac    = true #ABAC
  logging_service       = "none" #LOG
  monitoring_service    = "monitoring.googleapis.com" #MON
  enable_shielded_nodes = false #SHIELD
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
  }
}"#,
            &[
                (IP_ALIASING, "#ROUTES"),
                (LEGACY_ABAC, "#ABAC"),
                (LOGGING, "#LOG"),
                (MONITORING, "#MON"),
                (SHIELDED_NODES, "#SHIELD"),
            ],
            &[],
        ),
        // Legacy logging.googleapis.com and empty monitoring_config components
        (
            r#"resource "google_container_cluster" "obs" {
  name              = "obs"
  location          = "us-central1"
  enable_autopilot  = true
  logging_service   = "logging.googleapis.com" #LOG
  monitoring_config {
    enable_components = [] #MON
  }
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
  }
}"#,
            &[(LOGGING, "#LOG"), (MONITORING, "#MON")],
            &[],
        ),
    ];
    for &(source, expected, unchecked) in cases {
        check_case(source, expected, unchecked);
    }
}

#[test]
fn node_config_and_node_pool_rules() {
    let cases: &[Case] = &[
        // Hardened node pool: clean
        (
            r#"resource "google_container_node_pool" "ok" {
  name     = "pool"
  cluster  = "c"
  location = "us-central1"
  management {
    auto_upgrade = true
    auto_repair  = true
  }
  node_config {
    service_account = google_service_account.nodes.email
    shielded_instance_config {
      enable_integrity_monitoring = true
    }
  }
}"#,
            &[],
            &[],
        ),
        // Node pool with default SA (omitted service_account), integrity off, auto_upgrade & auto_repair false
        (
            r#"resource "google_container_node_pool" "bad" {
  name     = "pool"
  cluster  = "c"
  location = "us-central1"
  management {
    auto_upgrade = false #UPG
    auto_repair  = false #REP
  }
  node_config { #NC
    machine_type = "e2-medium"
    shielded_instance_config {
      enable_integrity_monitoring = false #INT
    }
  }
}"#,
            &[
                (AUTO_UPGRADE, "#UPG"),
                (AUTO_REPAIR, "#REP"),
                (DEFAULT_SA, "#NC"),
                (INTEGRITY, "#INT"),
            ],
            &[],
        ),
        // Node pool with Compute Engine default email literal and omitted management (unchecked)
        (
            concat!(
                "resource \"google_container_node_pool\" \"ce_sa\" {\n",
                "  name     = \"pool\"\n",
                "  cluster  = \"c\"\n",
                "  location = \"us-central1\"\n",
                "  node_config {\n",
                "    service_account = \"123456-compute",
                "@developer.gserviceaccount.com\" #SA\n",
                "  }\n",
                "}"
            ),
            &[(DEFAULT_SA, "#SA")],
            &["management"],
        ),
        // Node pool with "default" literal SA and management omitting auto_upgrade (unchecked)
        (
            r#"resource "google_container_node_pool" "def_lit" {
  name     = "pool"
  cluster  = "c"
  location = "us-central1"
  management {
    auto_repair = true
  }
  node_config {
    service_account = "default" #SA
  }
}"#,
            &[(DEFAULT_SA, "#SA")],
            &["auto_upgrade"],
        ),
        // Node pool omitting node_config completely -> uses default SA; management omitted -> unchecked
        (
            r#"resource "google_container_node_pool" "bare" { #RES
  name     = "pool"
  cluster  = "c"
  location = "us-central1"
}"#,
            &[(DEFAULT_SA, "#RES")],
            &["management"],
        ),
        // Cluster node_config using google_service_account.default.email is NOT the Compute Engine default SA
        (
            r#"resource "google_container_cluster" "custom_sa_named_default" {
  name              = "c"
  location          = "us-central1"
  datapath_provider = "ADVANCED_DATAPATH"
  ip_allocation_policy {}
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
  }
  node_config {
    service_account = google_service_account.default.email
  }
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
fn gke_adversarial_and_unchecked_cases() {
    let cases: &[Case] = &[
        // Computed enable_autopilot
        (
            r#"resource "google_container_cluster" "c" {
  name             = "c"
  location         = "us-central1"
  enable_autopilot = var.auto
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
  }
}"#,
            &[],
            &["enable_autopilot"],
        ),
        // control_plane_endpoints_config without private_cluster_config stays unchecked
        (
            r#"resource "google_container_cluster" "c" {
  name             = "c"
  location         = "us-central1"
  enable_autopilot = true
  control_plane_endpoints_config {
    ip_endpoints_config {
      enabled = false
    }
  }
}"#,
            &[],
            &["control_plane_endpoints_config"],
        ),
        // Computed enable_private_nodes with true endpoint -> unchecked
        (
            r#"resource "google_container_cluster" "c" {
  name             = "c"
  location         = "us-central1"
  enable_autopilot = true
  private_cluster_config {
    enable_private_nodes    = var.priv_nodes
    enable_private_endpoint = true
  }
}"#,
            &[],
            &["enable_private_nodes"],
        ),
        // Computed datapath_provider
        (
            r#"resource "google_container_cluster" "c" {
  name              = "c"
  location          = "us-central1"
  datapath_provider = var.dp
  ip_allocation_policy {}
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
  }
}"#,
            &[],
            &["datapath_provider"],
        ),
        // Dynamic private_cluster_config
        (
            r#"resource "google_container_cluster" "c" {
  name             = "c"
  location         = "us-central1"
  enable_autopilot = true
  dynamic "private_cluster_config" {
    for_each = var.priv
    content {}
  }
}"#,
            &[],
            &["private_cluster_config"],
        ),
        // Computed service_account variable
        (
            r#"resource "google_container_node_pool" "p" {
  name     = "p"
  cluster  = "c"
  location = "us-central1"
  management {
    auto_upgrade = true
    auto_repair  = true
  }
  node_config {
    service_account = var.sa_email
  }
}"#,
            &[],
            &["service_account"],
        ),
        // Computed enable_integrity_monitoring
        (
            r#"resource "google_container_node_pool" "p" {
  name     = "p"
  cluster  = "c"
  location = "us-central1"
  management {
    auto_upgrade = true
    auto_repair  = true
  }
  node_config {
    service_account = google_service_account.nodes.email
    shielded_instance_config {
      enable_integrity_monitoring = var.im
    }
  }
}"#,
            &[],
            &["enable_integrity_monitoring"],
        ),
        // Computed logging_service & monitoring_service
        (
            r#"resource "google_container_cluster" "c" {
  name               = "c"
  location           = "us-central1"
  enable_autopilot   = true
  logging_service    = var.log_svc
  monitoring_service = var.mon_svc
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
  }
}"#,
            &[],
            &["logging_service", "monitoring_service"],
        ),
        // Dynamic logging_config & monitoring_config stay unchecked
        (
            r#"resource "google_container_cluster" "c" {
  name             = "c"
  location         = "us-central1"
  enable_autopilot = true
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
  }
  dynamic "logging_config" {
    for_each = var.lc
    content {}
  }
  dynamic "monitoring_config" {
    for_each = var.mc
    content {}
  }
}"#,
            &[],
            &["logging_config", "monitoring_config"],
        ),
        // Empty logging_config.enable_components
        (
            r#"resource "google_container_cluster" "c" {
  name             = "c"
  location         = "us-central1"
  enable_autopilot = true
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
  }
  logging_config {
    enable_components = [] #LOG
  }
}"#,
            &[(LOGGING, "#LOG")],
            &[],
        ),
    ];
    for &(source, expected, unchecked) in cases {
        check_case(source, expected, unchecked);
    }
}

#[test]
fn ip_aliasing_provider_v5_defaults_and_routes_signals() {
    let cases: &[Case] = &[
        // Explicit VPC_NATIVE without ip_allocation_policy is clean (never routes-based)
        (
            r#"resource "google_container_cluster" "vpc_native_no_block" {
  name              = "vpc-native"
  location          = "us-central1"
  datapath_provider = "ADVANCED_DATAPATH"
  networking_mode   = "VPC_NATIVE"
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
  }
}"#,
            &[],
            &[],
        ),
        // Both networking_mode and ip_allocation_policy omitted -> unchecked (provider-version dependent)
        (
            r#"resource "google_container_cluster" "omitted_both" {
  name              = "omitted"
  location          = "us-central1"
  datapath_provider = "ADVANCED_DATAPATH"
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
  }
}"#,
            &[],
            &["ip_allocation_policy"],
        ),
        // cluster_ipv4_cidr set without networking_mode / ip_allocation_policy -> routes-based finding
        (
            r#"resource "google_container_cluster" "routes_cidr" {
  name              = "routes-cidr"
  location          = "us-central1"
  datapath_provider = "ADVANCED_DATAPATH"
  cluster_ipv4_cidr = "10.96.0.0/14" #CIDR
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
  }
}"#,
            &[(IP_ALIASING, "#CIDR")],
            &[],
        ),
        // Empty cluster_ipv4_cidr stays unchecked like omitted
        (
            r#"resource "google_container_cluster" "empty_cidr" {
  name              = "empty-cidr"
  location          = "us-central1"
  datapath_provider = "ADVANCED_DATAPATH"
  cluster_ipv4_cidr = ""
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
  }
}"#,
            &[],
            &["ip_allocation_policy"],
        ),
        // Computed cluster_ipv4_cidr stays unchecked
        (
            r#"resource "google_container_cluster" "var_cidr" {
  name              = "var-cidr"
  location          = "us-central1"
  datapath_provider = "ADVANCED_DATAPATH"
  cluster_ipv4_cidr = var.pod_cidr
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
  }
}"#,
            &[],
            &["cluster_ipv4_cidr"],
        ),
        // Explicit ROUTES with ip_allocation_policy still reports ROUTES
        (
            r#"resource "google_container_cluster" "routes_explicit" {
  name              = "routes"
  location          = "us-central1"
  datapath_provider = "ADVANCED_DATAPATH"
  networking_mode   = "ROUTES" #ROUTES
  ip_allocation_policy {}
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
  }
}"#,
            &[(IP_ALIASING, "#ROUTES")],
            &[],
        ),
    ];
    for &(source, expected, unchecked) in cases {
        check_case(source, expected, unchecked);
    }
}

#[test]
fn private_cluster_with_control_plane_endpoints_config() {
    let cases: &[Case] = &[
        // Private nodes + DNS endpoint with IP endpoints disabled -> clean
        (
            r#"resource "google_container_cluster" "dns_only" {
  name              = "dns-only"
  location          = "us-central1"
  datapath_provider = "ADVANCED_DATAPATH"
  networking_mode   = "VPC_NATIVE"
  private_cluster_config {
    enable_private_nodes = true
  }
  control_plane_endpoints_config {
    dns_endpoint_config {
      allow_external_traffic = false
    }
    ip_endpoints_config {
      enabled = false
    }
  }
}"#,
            &[],
            &[],
        ),
        // Explicit enable_private_endpoint = false still clean when IP endpoints are disabled
        (
            r#"resource "google_container_cluster" "dns_only_explicit_false" {
  name             = "dns-only-2"
  location         = "us-central1"
  enable_autopilot = true
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = false
  }
  control_plane_endpoints_config {
    ip_endpoints_config {
      enabled = false
    }
  }
}"#,
            &[],
            &[],
        ),
        // Public nodes (enable_private_nodes = false or omitted) still reported even if IP endpoints are disabled
        (
            r#"resource "google_container_cluster" "public_nodes_ip_disabled" {
  name             = "pub-nodes"
  location         = "us-central1"
  enable_autopilot = true
  private_cluster_config { #PRIV
    enable_private_nodes = false
  }
  control_plane_endpoints_config {
    ip_endpoints_config {
      enabled = false
    }
  }
}"#,
            &[(PRIVATE_CLUSTER, "#PRIV")],
            &[],
        ),
        // Private nodes + control_plane_endpoints_config without ip_endpoints_config disabled -> unchecked
        (
            r#"resource "google_container_cluster" "ep_cfg_no_ip_block" {
  name             = "ep-cfg"
  location         = "us-central1"
  enable_autopilot = true
  private_cluster_config {
    enable_private_nodes = true
  }
  control_plane_endpoints_config {
    dns_endpoint_config {
      allow_external_traffic = false
    }
  }
}"#,
            &[],
            &["control_plane_endpoints_config"],
        ),
        // Private nodes + ip_endpoints_config { enabled = true } -> unchecked (no false report)
        (
            r#"resource "google_container_cluster" "ep_cfg_ip_enabled" {
  name             = "ep-cfg-on"
  location         = "us-central1"
  enable_autopilot = true
  private_cluster_config {
    enable_private_nodes = true
  }
  control_plane_endpoints_config {
    ip_endpoints_config {
      enabled = true
    }
  }
}"#,
            &[],
            &["control_plane_endpoints_config"],
        ),
        // Computed ip_endpoints_config.enabled -> unchecked
        (
            r#"resource "google_container_cluster" "ep_cfg_computed" {
  name             = "ep-cfg-var"
  location         = "us-central1"
  enable_autopilot = true
  private_cluster_config {
    enable_private_nodes = true
  }
  control_plane_endpoints_config {
    ip_endpoints_config {
      enabled = var.ip_enabled
    }
  }
}"#,
            &[],
            &["enabled"],
        ),
        // Computed enable_private_nodes + IP endpoints disabled -> unchecked (never silently clean)
        (
            r#"resource "google_container_cluster" "var_nodes_ip_disabled" {
  name             = "var-nodes"
  location         = "us-central1"
  enable_autopilot = true
  private_cluster_config {
    enable_private_nodes = var.priv_nodes
  }
  control_plane_endpoints_config {
    ip_endpoints_config {
      enabled = false
    }
  }
}"#,
            &[],
            &["enable_private_nodes"],
        ),
        // Dynamic control_plane_endpoints_config with private nodes -> unchecked
        (
            r#"resource "google_container_cluster" "dyn_ep_cfg" {
  name             = "dyn-ep"
  location         = "us-central1"
  enable_autopilot = true
  private_cluster_config {
    enable_private_nodes = true
  }
  dynamic "control_plane_endpoints_config" {
    for_each = var.ep
    content {}
  }
}"#,
            &[],
            &["control_plane_endpoints_config"],
        ),
        // Private nodes + enable_private_endpoint = true alongside control_plane_endpoints_config -> clean
        (
            r#"resource "google_container_cluster" "priv_ep_and_dns" {
  name             = "both"
  location         = "us-central1"
  enable_autopilot = true
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
  }
  control_plane_endpoints_config {
    dns_endpoint_config {
      allow_external_traffic = false
    }
  }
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
fn sarif_catalogue_lists_all_gke_rules() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "main.tf",
        r#"resource "google_container_cluster" "c" {
  name     = "c"
  location = "us-central1"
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
        .filter(|id| id.starts_with("tf-gcp-gke-"))
        .collect();
    assert_eq!(
        ids,
        [
            LEGACY_ABAC,
            PRIVATE_CLUSTER,
            NETWORK_POLICY,
            IP_ALIASING,
            LOGGING,
            MONITORING,
            SHIELDED_NODES,
            INTEGRITY,
            DEFAULT_SA,
            AUTO_UPGRADE,
            AUTO_REPAIR,
        ]
    );
}
