//! Google Kubernetes Engine (`google_container_cluster` and `google_container_node_pool`) checks:
//! - legacy ABAC enabled (`enable_legacy_abac = true`)
//! - public control plane or public nodes (`private_cluster_config`)
//! - Kubernetes network policy disabled (`network_policy` + `addons_config.network_policy_config`,
//!   unless Autopilot or Dataplane V2 `ADVANCED_DATAPATH` is enabled)
//! - routes-based networking instead of VPC-native IP aliasing (`networking_mode = "ROUTES"`,
//!   or `cluster_ipv4_cidr` set without `networking_mode` / `ip_allocation_policy`; omitting both
//!   is unchecked because provider v5.0+ defaults to `VPC_NATIVE`)
//! - Cloud Logging or Cloud Monitoring disabled or set to decommissioned legacy Stackdriver
//! - Shielded GKE nodes disabled (`enable_shielded_nodes = false`)
//! - node integrity monitoring disabled (`node_config.shielded_instance_config.enable_integrity_monitoring = false`)
//! - nodes using the default Compute Engine service account (`node_config.service_account`)
//! - node pool `management.auto_upgrade = false` or `management.auto_repair = false` (omitted
//!   settings are unchecked because their default changed from false to true in provider v5)

use super::google::{attribute, boolean, single, span, string, Assessment, Rule};
use super::{direct_resource_attribute, unparen};
use hcl_edit::{
    expr::Expression,
    structure::{Block, Body},
};

pub(super) fn supported(kind: &str) -> bool {
    matches!(
        kind,
        "google_container_cluster" | "google_container_node_pool"
    )
}

const LEGACY_ABAC: Rule = Rule {
    id: "tf-gcp-gke-legacy-abac-enabled",
    message: "This Kubernetes cluster turns on legacy attribute-based access control, which bypasses modern role-based permissions. Remove enable_legacy_abac or set it to false.",
    severity: "high",
};
const PRIVATE_CLUSTER: Rule = Rule {
    id: "tf-gcp-gke-private-cluster-disabled",
    message: "This Kubernetes cluster exposes its control plane or worker nodes with public IP addresses, widening its attack surface on the internet. Add a private_cluster_config block with both enable_private_nodes and enable_private_endpoint set to true.",
    severity: "medium",
};
const NETWORK_POLICY: Rule = Rule {
    id: "tf-gcp-gke-network-policy-disabled",
    message: "This Kubernetes cluster leaves network policy enforcement turned off, letting compromised pods talk freely to every other pod. Enable Dataplane V2 with datapath_provider = \"ADVANCED_DATAPATH\", or enable both network_policy and addons_config.network_policy_config.",
    severity: "medium",
};
const IP_ALIASING: Rule = Rule {
    id: "tf-gcp-gke-ip-aliasing-disabled",
    message: "This Kubernetes cluster uses routes-based networking instead of VPC-native IP aliasing, which limits private cluster and firewall isolation. Set networking_mode to VPC_NATIVE and add an ip_allocation_policy block.",
    severity: "medium",
};
const LOGGING: Rule = Rule {
    id: "tf-gcp-gke-logging-disabled",
    message: "This Kubernetes cluster turns off Cloud Logging or uses the retired legacy logging service, leaving cluster activity unrecorded. Remove logging_service or set it to logging.googleapis.com/kubernetes.",
    severity: "medium",
};
const MONITORING: Rule = Rule {
    id: "tf-gcp-gke-monitoring-disabled",
    message: "This Kubernetes cluster turns off Cloud Monitoring or uses the retired legacy monitoring service, hiding cluster health and security signals. Remove monitoring_service or set it to monitoring.googleapis.com/kubernetes.",
    severity: "medium",
};
const SHIELDED_NODES: Rule = Rule {
    id: "tf-gcp-gke-shielded-nodes-disabled",
    message: "This Kubernetes cluster turns off Shielded GKE Nodes, weakening protection against rootkits and node impersonation. Remove enable_shielded_nodes or set it to true.",
    severity: "medium",
};
const INTEGRITY_MONITORING: Rule = Rule {
    id: "tf-gcp-gke-node-integrity-monitoring-disabled",
    message: "These cluster nodes turn off integrity monitoring, so unexpected changes to the boot sequence go undetected. Remove enable_integrity_monitoring or set it to true.",
    severity: "medium",
};
const DEFAULT_SA: Rule = Rule {
    id: "tf-gcp-gke-default-service-account",
    message: "These cluster nodes use the default Compute Engine service account, which typically has broad project-wide permissions. Create a dedicated least-privilege service account and assign its email in node_config.service_account.",
    severity: "medium",
};
const AUTO_UPGRADE: Rule = Rule {
    id: "tf-gcp-gke-node-auto-upgrade-disabled",
    message: "This node pool disables automatic Kubernetes security upgrades, leaving worker nodes on unpatched versions. Set management.auto_upgrade to true.",
    severity: "medium",
};
const AUTO_REPAIR: Rule = Rule {
    id: "tf-gcp-gke-node-auto-repair-disabled",
    message: "This node pool disables automatic node repair, leaving unhealthy or degraded worker nodes running. Set management.auto_repair to true.",
    severity: "medium",
};

pub(super) static RULES: [&Rule; 11] = [
    &LEGACY_ABAC,
    &PRIVATE_CLUSTER,
    &NETWORK_POLICY,
    &IP_ALIASING,
    &LOGGING,
    &MONITORING,
    &SHIELDED_NODES,
    &INTEGRITY_MONITORING,
    &DEFAULT_SA,
    &AUTO_UPGRADE,
    &AUTO_REPAIR,
];

pub(super) fn check(resource: &Block, kind: &str, out: &mut Assessment) {
    match kind {
        "google_container_cluster" => cluster(resource, out),
        "google_container_node_pool" => node_pool(resource, out),
        _ => {}
    }
}

fn cluster(resource: &Block, out: &mut Assessment) {
    let body = &resource.body;
    let autopilot = match attribute(body, "enable_autopilot") {
        Ok(None) => Some(false),
        Ok(Some(attr)) => match boolean(&attr.value) {
            Some(flag) => Some(flag),
            None => {
                out.unchecked
                    .insert(("enable_autopilot", "expected a literal true or false"));
                None
            }
        },
        Err(reason) => {
            out.unchecked.insert(reason);
            None
        }
    };

    legacy_abac(body, out);
    private_cluster(resource, body, out);
    logging(body, out);
    monitoring(body, out);

    if autopilot == Some(false) {
        network_policy(resource, body, out);
        ip_aliasing(body, out);
        shielded_nodes(body, out);
    }

    match single(body, "node_config") {
        Ok(Some(nc)) => node_config(nc, out),
        Ok(None) => {}
        Err(reason) => {
            out.unchecked.insert(reason);
        }
    }
}

fn node_pool(resource: &Block, out: &mut Assessment) {
    let body = &resource.body;
    match single(body, "node_config") {
        Ok(Some(nc)) => node_config(nc, out),
        Ok(None) => out.report(&DEFAULT_SA, "node_config", span(resource)),
        Err(reason) => {
            out.unchecked.insert(reason);
        }
    }
    management(body, out);
}

fn legacy_abac(body: &Body, out: &mut Assessment) {
    match attribute(body, "enable_legacy_abac") {
        Ok(None) => {}
        Ok(Some(attr)) => match boolean(&attr.value) {
            Some(false) => {}
            Some(true) => out.report(&LEGACY_ABAC, "enable_legacy_abac", span(attr)),
            None => {
                out.unchecked
                    .insert(("enable_legacy_abac", "expected a literal true or false"));
            }
        },
        Err(reason) => {
            out.unchecked.insert(reason);
        }
    }
}

fn private_cluster(resource: &Block, body: &Body, out: &mut Assessment) {
    let endpoints = single(body, "control_plane_endpoints_config");
    let config = match single(body, "private_cluster_config") {
        Ok(Some(block)) => block,
        Ok(None) => {
            match endpoints {
                Ok(Some(_)) => {
                    out.unchecked.insert((
                        "control_plane_endpoints_config",
                        "control_plane_endpoints_config is not yet checked",
                    ));
                }
                Err(reason) => {
                    out.unchecked.insert(reason);
                }
                Ok(None) => out.report(&PRIVATE_CLUSTER, "private_cluster_config", span(resource)),
            }
            return;
        }
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    };
    let nodes = bool_flag(&config.body, "enable_private_nodes");
    if matches!(nodes, Ok(None | Some(false))) {
        out.report(&PRIVATE_CLUSTER, "private_cluster_config", span(config));
        return;
    }
    let endpoint = bool_flag(&config.body, "enable_private_endpoint");
    let endpoint_private = match endpoint {
        Ok(Some(true)) => Ok(true),
        _ => match endpoints {
            Ok(None) => match endpoint {
                Ok(None | Some(false)) => Ok(false),
                Err(reason) => Err(reason),
                Ok(Some(true)) => unreachable!(),
            },
            Ok(Some(block)) => match single(&block.body, "ip_endpoints_config") {
                Ok(Some(ip_cfg)) => match bool_flag(&ip_cfg.body, "enabled") {
                    Ok(Some(false)) => Ok(true),
                    Ok(Some(true) | None) => Err((
                        "control_plane_endpoints_config",
                        "control_plane_endpoints_config is not yet checked",
                    )),
                    Err(reason) => Err(reason),
                },
                Ok(None) => Err((
                    "control_plane_endpoints_config",
                    "control_plane_endpoints_config is not yet checked",
                )),
                Err(reason) => Err(reason),
            },
            Err(reason) => Err(reason),
        },
    };
    match (nodes, endpoint_private) {
        (Ok(Some(true)), Ok(true)) => {}
        (_, Ok(false)) => {
            out.report(&PRIVATE_CLUSTER, "private_cluster_config", span(config));
        }
        (Err(reason), Ok(true)) => {
            out.unchecked.insert(reason);
        }
        (Ok(Some(true)), Err(reason)) => {
            out.unchecked.insert(reason);
        }
        (Err(n_reason), Err(e_reason)) => {
            out.unchecked.insert(n_reason);
            out.unchecked.insert(e_reason);
        }
        (Ok(None | Some(false)), _) => unreachable!(),
    }
}

fn bool_flag(body: &Body, key: &'static str) -> Result<Option<bool>, (&'static str, &'static str)> {
    match attribute(body, key)? {
        None => Ok(None),
        Some(attr) => boolean(&attr.value)
            .map(Some)
            .ok_or((key, "expected a literal true or false")),
    }
}

fn network_policy(resource: &Block, body: &Body, out: &mut Assessment) {
    // GKE Dataplane V2 (ADVANCED_DATAPATH) enforces Kubernetes NetworkPolicy natively.
    match attribute(body, "datapath_provider") {
        Ok(None) => {}
        Ok(Some(attr)) => match string(&attr.value).as_deref() {
            Some("ADVANCED_DATAPATH") => return,
            Some("LEGACY_DATAPATH" | "DATAPATH_PROVIDER_UNSPECIFIED") => {}
            _ => {
                out.unchecked.insert((
                    "datapath_provider",
                    "expected a literal supported datapath_provider",
                ));
                return;
            }
        },
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    }

    let policy = match single(body, "network_policy") {
        Ok(Some(block)) => block,
        Ok(None) => {
            out.report(&NETWORK_POLICY, "network_policy", span(resource));
            return;
        }
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    };
    match attribute(&policy.body, "enabled") {
        Ok(None) => {
            out.report(&NETWORK_POLICY, "network_policy.enabled", span(policy));
            return;
        }
        Ok(Some(attr)) => match boolean(&attr.value) {
            Some(true) => {}
            Some(false) => {
                out.report(&NETWORK_POLICY, "network_policy.enabled", span(attr));
                return;
            }
            None => {
                out.unchecked
                    .insert(("enabled", "expected a literal true or false"));
                return;
            }
        },
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    }

    // Both network_policy.enabled = true and addons_config.network_policy_config.disabled = false
    // are required; network_policy_config.disabled defaults to true in the Google provider.
    let addons = match single(body, "addons_config") {
        Ok(Some(block)) => block,
        Ok(None) => {
            out.report(&NETWORK_POLICY, "addons_config", span(resource));
            return;
        }
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    };
    let addon = match single(&addons.body, "network_policy_config") {
        Ok(Some(block)) => block,
        Ok(None) => {
            out.report(
                &NETWORK_POLICY,
                "addons_config.network_policy_config",
                span(addons),
            );
            return;
        }
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    };
    match attribute(&addon.body, "disabled") {
        Ok(None) => out.report(
            &NETWORK_POLICY,
            "addons_config.network_policy_config.disabled",
            span(addon),
        ),
        Ok(Some(attr)) => match boolean(&attr.value) {
            Some(false) => {}
            Some(true) => out.report(
                &NETWORK_POLICY,
                "addons_config.network_policy_config.disabled",
                span(attr),
            ),
            None => {
                out.unchecked
                    .insert(("disabled", "expected a literal true or false"));
            }
        },
        Err(reason) => {
            out.unchecked.insert(reason);
        }
    }
}

fn ip_aliasing(body: &Body, out: &mut Assessment) {
    match attribute(body, "networking_mode") {
        Ok(None) => {}
        Ok(Some(attr)) => match string(&attr.value).as_deref() {
            Some("ROUTES") => {
                out.report(&IP_ALIASING, "networking_mode", span(attr));
                return;
            }
            Some("VPC_NATIVE") => return,
            _ => {
                out.unchecked
                    .insert(("networking_mode", "expected literal VPC_NATIVE or ROUTES"));
                return;
            }
        },
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    }
    match single(body, "ip_allocation_policy") {
        Ok(Some(_)) => return,
        Ok(None) => {}
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    }
    match attribute(body, "cluster_ipv4_cidr") {
        Ok(Some(attr)) => match unparen(&attr.value) {
            Expression::String(text) if !text.value().trim().is_empty() => {
                out.report(&IP_ALIASING, "cluster_ipv4_cidr", span(attr));
            }
            Expression::String(_) => {
                out.unchecked.insert((
                    "ip_allocation_policy",
                    "omitted networking_mode and ip_allocation_policy depend on Google provider version",
                ));
            }
            _ => {
                out.unchecked
                    .insert(("cluster_ipv4_cidr", "expected a literal CIDR string"));
            }
        },
        Ok(None) => {
            // Provider v5.0+ defaults networking_mode to VPC_NATIVE (with server-assigned
            // ip_allocation_policy), while v4 and older created routes-based clusters.
            out.unchecked.insert((
                "ip_allocation_policy",
                "omitted networking_mode and ip_allocation_policy depend on Google provider version",
            ));
        }
        Err(reason) => {
            out.unchecked.insert(reason);
        }
    }
}

fn logging(body: &Body, out: &mut Assessment) {
    match attribute(body, "logging_service") {
        Ok(Some(attr)) => match string(&attr.value).as_deref() {
            Some("none" | "logging.googleapis.com") => {
                out.report(&LOGGING, "logging_service", span(attr));
            }
            Some("logging.googleapis.com/kubernetes") => {}
            _ => {
                out.unchecked.insert((
                    "logging_service",
                    "expected a literal supported logging_service",
                ));
            }
        },
        Ok(None) => match single(body, "logging_config") {
            Ok(Some(cfg)) => match attribute(&cfg.body, "enable_components") {
                Ok(Some(attr)) => {
                    if let Expression::Array(items) = unparen(&attr.value) {
                        if items.is_empty() {
                            out.report(&LOGGING, "logging_config.enable_components", span(attr));
                        }
                    } else {
                        out.unchecked
                            .insert(("enable_components", "expected a literal list"));
                    }
                }
                Ok(None) => {}
                Err(reason) => {
                    out.unchecked.insert(reason);
                }
            },
            Ok(None) => {}
            Err(reason) => {
                out.unchecked.insert(reason);
            }
        },
        Err(reason) => {
            out.unchecked.insert(reason);
        }
    }
}

fn monitoring(body: &Body, out: &mut Assessment) {
    match attribute(body, "monitoring_service") {
        Ok(Some(attr)) => match string(&attr.value).as_deref() {
            Some("none" | "monitoring.googleapis.com") => {
                out.report(&MONITORING, "monitoring_service", span(attr));
            }
            Some("monitoring.googleapis.com/kubernetes") => {}
            _ => {
                out.unchecked.insert((
                    "monitoring_service",
                    "expected a literal supported monitoring_service",
                ));
            }
        },
        Ok(None) => match single(body, "monitoring_config") {
            Ok(Some(cfg)) => match attribute(&cfg.body, "enable_components") {
                Ok(Some(attr)) => {
                    if let Expression::Array(items) = unparen(&attr.value) {
                        if items.is_empty() {
                            out.report(
                                &MONITORING,
                                "monitoring_config.enable_components",
                                span(attr),
                            );
                        }
                    } else {
                        out.unchecked
                            .insert(("enable_components", "expected a literal list"));
                    }
                }
                Ok(None) => {}
                Err(reason) => {
                    out.unchecked.insert(reason);
                }
            },
            Ok(None) => {}
            Err(reason) => {
                out.unchecked.insert(reason);
            }
        },
        Err(reason) => {
            out.unchecked.insert(reason);
        }
    }
}

fn shielded_nodes(body: &Body, out: &mut Assessment) {
    match attribute(body, "enable_shielded_nodes") {
        Ok(None) => {}
        Ok(Some(attr)) => match boolean(&attr.value) {
            Some(true) => {}
            Some(false) => out.report(&SHIELDED_NODES, "enable_shielded_nodes", span(attr)),
            None => {
                out.unchecked
                    .insert(("enable_shielded_nodes", "expected a literal true or false"));
            }
        },
        Err(reason) => {
            out.unchecked.insert(reason);
        }
    }
}

fn node_config(nc: &Block, out: &mut Assessment) {
    // Check service account: omitted, "", "default", or Compute Engine default email.
    // A direct reference to google_service_account.<name>.email is a custom service account.
    match attribute(&nc.body, "service_account") {
        Ok(None) => out.report(&DEFAULT_SA, "node_config.service_account", span(nc)),
        Ok(Some(attr)) => {
            if let Some(value) = string(&attr.value) {
                let lower = value.trim().to_ascii_lowercase();
                if lower.is_empty()
                    || lower == "default"
                    || lower.ends_with("@developer.gserviceaccount.com")
                {
                    out.report(&DEFAULT_SA, "node_config.service_account", span(attr));
                } else if !lower.contains('@') {
                    out.unchecked.insert((
                        "service_account",
                        "expected a service account email or reference",
                    ));
                }
            } else if !matches!(
                direct_resource_attribute(&attr.value),
                Some(("google_service_account", _, "email" | "name"))
            ) {
                out.unchecked.insert((
                    "service_account",
                    "expected a literal email or google_service_account reference",
                ));
            }
        }
        Err(reason) => {
            out.unchecked.insert(reason);
        }
    }

    // Check Shielded VM integrity monitoring on nodes.
    match single(&nc.body, "shielded_instance_config") {
        Ok(None) => {}
        Ok(Some(shielded)) => match attribute(&shielded.body, "enable_integrity_monitoring") {
            Ok(None) => {}
            Ok(Some(attr)) => match boolean(&attr.value) {
                Some(true) => {}
                Some(false) => out.report(
                    &INTEGRITY_MONITORING,
                    "node_config.shielded_instance_config.enable_integrity_monitoring",
                    span(attr),
                ),
                None => {
                    out.unchecked.insert((
                        "enable_integrity_monitoring",
                        "expected a literal true or false",
                    ));
                }
            },
            Err(reason) => {
                out.unchecked.insert(reason);
            }
        },
        Err(reason) => {
            out.unchecked.insert(reason);
        }
    }
}

fn management(body: &Body, out: &mut Assessment) {
    let mgmt = match single(body, "management") {
        Ok(Some(block)) => block,
        Ok(None) => {
            // Provider v5+ defaults auto_upgrade and auto_repair to true, while v4 defaulted them to false.
            out.unchecked.insert((
                "management",
                "omitted management settings depend on Google provider version and cluster release channel",
            ));
            return;
        }
        Err(reason) => {
            out.unchecked.insert(reason);
            return;
        }
    };
    for (key, rule, setting) in [
        ("auto_upgrade", &AUTO_UPGRADE, "management.auto_upgrade"),
        ("auto_repair", &AUTO_REPAIR, "management.auto_repair"),
    ] {
        match attribute(&mgmt.body, key) {
            Ok(Some(attr)) => match boolean(&attr.value) {
                Some(true) => {}
                Some(false) => out.report(rule, setting, span(attr)),
                None => {
                    out.unchecked
                        .insert((key, "expected a literal true or false"));
                }
            },
            Ok(None) => {
                out.unchecked.insert((
                    key,
                    "omitted management setting depends on Google provider version and cluster release channel",
                ));
            }
            Err(reason) => {
                out.unchecked.insert(reason);
            }
        }
    }
}
