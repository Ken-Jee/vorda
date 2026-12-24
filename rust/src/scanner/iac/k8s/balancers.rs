//! A LoadBalancer's default scope depends on the controller. Report only an explicit
//! external choice. The manifest does not show whether an address is actually reachable.

use super::{path, Out};
use crate::scanner::yaml_tree::Tree;

const SCHEME: &str = "service.beta.kubernetes.io/aws-load-balancer-scheme";
const AWS: &str = "service.beta.kubernetes.io/aws-load-balancer-internal";
const AZURE: &str = "service.beta.kubernetes.io/azure-load-balancer-internal";
const GKE: &str = "networking.gke.io/load-balancer-type";
const LEGACY: &str = "cloud.google.com/load-balancer-type";

#[derive(PartialEq, Eq, Clone, Copy)]
enum Provider {
    Aws,
    EksAuto,
    Azure,
    Gke,
    Other,
}

struct Choice {
    external: bool,
    key: &'static str,
    node: usize,
}

// Older AWS manifests used a CIDR for the internal annotation. Restrict this
// spelling to legacy Services, since the AWS Load Balancer Controller reads a bool.
fn legacy_cidr(value: &str) -> bool {
    let Some((address, prefix)) = value.split_once('/') else {
        return false;
    };
    let Ok(ip) = address.parse::<std::net::IpAddr>() else {
        return false;
    };
    let max = if ip.is_ipv4() { 32 } else { 128 };
    prefix.bytes().all(|b| b.is_ascii_digit()) && prefix.parse::<u8>().is_ok_and(|n| n <= max)
}

fn scope(tree: &Tree, root: usize, spec: usize) -> Result<Option<Choice>, usize> {
    let mut choice = None;
    let mut controller = None;
    if let Some(node) = tree
        .get(spec, "loadBalancerClass")
        .filter(|&n| !tree.is_null(n))
    {
        let class = tree.str(node).ok_or(node)?;
        controller = Some(match class {
            "networking.gke.io/l4-regional-external" | "networking.gke.io/l4-regional-internal" => {
                choice = Some(Choice {
                    external: class.ends_with("-external"),
                    key: "loadBalancerClass",
                    node,
                });
                Provider::Gke
            }
            "service.k8s.aws/nlb" => Provider::Aws,
            "eks.amazonaws.com/nlb" => Provider::EksAuto,
            text if text.is_empty() || text.contains("{{") || text.contains('$') => {
                return Err(node)
            }
            _ => Provider::Other,
        });
    }
    let Some(map) = path(tree, root, &["metadata", "annotations"]).filter(|&n| !tree.is_null(n))
    else {
        return Ok(choice);
    };
    tree.map(map).ok_or(map)?;
    for (key, provider, public, internal) in [
        (SCHEME, Provider::Aws, "internet-facing", "internal"),
        (AWS, Provider::Aws, "false", "true"),
        (AZURE, Provider::Azure, "false", "true"),
        (GKE, Provider::Gke, "External", "Internal"),
        (LEGACY, Provider::Gke, "External", "Internal"),
    ] {
        let Some(node) = tree.get(map, key) else {
            continue;
        };
        // A known controller only reads its own annotations. EKS Auto Mode
        // supports the scheme but not the legacy internal annotation.
        match controller {
            Some(Provider::Other) => return Err(node),
            Some(Provider::EksAuto) if key == SCHEME => {}
            Some(p) if p != provider => continue,
            _ => {}
        }
        // AWS Load Balancer Controller gives scheme priority over the old boolean.
        if key == AWS && tree.get(map, SCHEME).is_some() {
            continue;
        }
        let external = match tree.str(node) {
            Some(value) if value == public => true,
            Some(value) if value == internal => false,
            Some("internal") if provider == Provider::Gke => false,
            Some(value) if key == AWS && controller.is_none() && legacy_cidr(value) => false,
            _ => return Err(node),
        };
        if let Some(first) = &choice {
            if first.external != external {
                return Err(node);
            }
        } else {
            choice = Some(Choice {
                external,
                key,
                node,
            });
        }
    }
    Ok(choice)
}

pub(super) fn check(out: &mut Out, root: usize) {
    let tree = out.tree;
    let Some(spec) = tree.get(root, "spec") else {
        return;
    };
    if tree.get(spec, "type").and_then(|n| tree.str(n)) != Some("LoadBalancer") {
        return;
    }
    match scope(tree, root, spec) {
        Ok(Some(c)) if c.external => out.add(
            tree.mark(c.node),
            None,
            "external-load-balancer",
            "medium",
            ("setting", c.key),
            "This service requests an external load balancer. People outside the network may be able to reach the app. If it should stay private, choose an internal load balancer instead.",
        ),
        Err(node) => out.unchecked(
            tree.mark(node),
            "The load balancer settings are unreadable or disagree. Check the rendered service against its controller's settings.",
        ),
        _ => {}
    }
}
