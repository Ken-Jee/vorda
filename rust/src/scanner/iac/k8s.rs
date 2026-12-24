//! Kubernetes manifest rules for `vorda iac`: pod and container settings of workloads (Pod,
//! Deployment, StatefulSet, DaemonSet, ReplicaSet, ReplicationController, Job, CronJob,
//! PodTemplate, also as `List` items) and literal secrets in ConfigMaps; `objects` checks RBAC,
//! Services and Ingresses. Reads the shared YAML tree, so the file's work budget bounds every
//! walk here.

mod accounts;
mod balancers;
mod client_ca;
mod control_plane;
mod encryption;
mod knative;
mod objects;
mod psp;
mod tiller;
mod volumes;

pub(super) use psp::RULES as PSP_RULES;

use super::docker_rules::{placeholder, secret_name, unpinned};
use crate::scanner::{
    secrets::{redact, redact_cut},
    yaml_tree::{Mark, Tree},
};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

/// The longest value copied into a finding.
const MAX_SHOWN: usize = 200;
/// The work charged for each finding kept, which bounds the memory findings take.
const FINDING_WORK: u64 = 2_000;

/// Capabilities that give a container host or network control.
const DANGEROUS: [&str; 6] = [
    "SYS_ADMIN",
    "NET_ADMIN",
    "SYS_PTRACE",
    "SYS_MODULE",
    "NET_RAW",
    "ALL",
];
/// The capabilities the Pod Security Standards baseline profile lets a container add.
const BASELINE: [&str; 13] = [
    "AUDIT_WRITE",
    "CHOWN",
    "DAC_OVERRIDE",
    "FOWNER",
    "FSETID",
    "KILL",
    "MKNOD",
    "NET_BIND_SERVICE",
    "SETFCAP",
    "SETGID",
    "SETPCAP",
    "SETUID",
    "SYS_CHROOT",
];
/// Host folders whose mount gives control of the node or its containers.
const HOST_PATHS: [&str; 12] = [
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/root",
    "/run",
    "/var/run",
    "/var/lib/kubelet",
    "/var/lib/docker",
    "/var/lib/containerd",
    "/var/lib/etcd",
];

#[derive(Clone)]
pub(super) struct Found {
    pub rule: &'static str,
    pub severity: &'static str,
    pub line: u64,
    pub end_line: u64,
    pub column: u64,
    /// `Kind/name` of the object, redacted.
    pub object: String,
    /// The container's name (or `containers[0]` when it has none), redacted.
    pub container: Option<String>,
    /// The JSON key the value is shown under (`setting`, `host_path`, `capability`, `image`,
    /// `limit`, `port`, `variable`); empty for none.
    pub key: &'static str,
    /// The value shown, redacted and cut to `MAX_SHOWN` characters.
    pub value: String,
    /// What the fingerprint is built from: the shown value, or for a token a hash of the
    /// redacted value as well.
    pub id: String,
    pub message: &'static str,
}

pub(super) struct Unchecked {
    pub line: u64,
    pub object: String,
    pub container: Option<String>,
    pub reason: &'static str,
}

/// A workload's pods, for `network-policy`, which compares them with every NetworkPolicy in
/// the scan once the walk ends.
pub(super) struct Pods {
    pub namespace: String,
    pub labels: Vec<(String, String)>,
    /// The finding to report when no policy selects the pods.
    pub found: Found,
}

/// The NetworkPolicy objects and workloads of one file.
#[derive(Default)]
pub(super) struct Network {
    pub policies: Vec<(String, objects::Selector)>,
    pub pods: Vec<Pods>,
}

pub(super) use objects::selects;

/// What a parsed YAML file holds.
pub(super) enum Manifest {
    /// No document is a Kubernetes object.
    No,
    /// A Kustomize file, which lists manifests rather than being one.
    Kustomization,
    /// Kubernetes objects, none of a kind these rules check (for example only CRDs).
    Unchecked,
    Yes(Vec<Found>, Network, Vec<Unchecked>),
}

/// Reads every document of a file that holds a Kubernetes object (a map with string
/// `apiVersion` and `kind`) in any document; `kubectl apply` reads them all. Documents that are
/// not objects are passed over.
pub(super) fn check(tree: &Tree, roots: &[usize]) -> Manifest {
    let Some((api, _)) = roots.iter().find_map(|&r| object(tree, r)) else {
        return Manifest::No;
    };
    if api.starts_with("kustomize.config.k8s.io/") {
        return Manifest::Kustomization;
    }
    let mut found = Vec::new();
    let mut network = Network::default();
    let mut unchecked = Vec::new();
    let mut checked = false;
    // kubeadm init defaults the CA. Join ignores the kubelet document.
    // A Kubernetes List is a separate collection, not a kubeadm config file.
    let kubeadm = roots.len() > 1
        && roots.iter().any(|&doc| {
            matches!(
                object(tree, doc),
                Some((
                    "kubeadm.k8s.io/v1beta1"
                        | "kubeadm.k8s.io/v1beta2"
                        | "kubeadm.k8s.io/v1beta3"
                        | "kubeadm.k8s.io/v1beta4",
                    "InitConfiguration" | "ClusterConfiguration" | "JoinConfiguration"
                ))
            )
        });
    for &root in roots {
        if let Some((_, "List")) = object(tree, root) {
            if let Some(items) = tree.get(root, "items") {
                for &item in tree.seq(items) {
                    checked |=
                        workload(tree, item, false, &mut found, &mut network, &mut unchecked);
                }
            }
        } else {
            checked |= workload(
                tree,
                root,
                kubeadm,
                &mut found,
                &mut network,
                &mut unchecked,
            );
        }
    }
    if checked {
        Manifest::Yes(found, network, unchecked)
    } else {
        Manifest::Unchecked
    }
}

fn object(tree: &Tree, node: usize) -> Option<(&str, &str)> {
    let api = tree.str(tree.get(node, "apiVersion")?)?;
    let kind = tree.str(tree.get(node, "kind")?)?;
    Some((api, kind))
}

/// A YAML boolean as Kubernetes reads it (YAML 1.1 words included).
fn boolean(tree: &Tree, node: Option<usize>) -> Option<bool> {
    match tree.str(node?)? {
        "true" | "True" | "TRUE" | "y" | "Y" | "yes" | "Yes" | "YES" | "on" | "On" | "ON" => {
            Some(true)
        }
        "false" | "False" | "FALSE" | "n" | "N" | "no" | "No" | "NO" | "off" | "Off" | "OFF" => {
            Some(false)
        }
        _ => None,
    }
}

pub(super) fn path(tree: &Tree, mut node: usize, keys: &[&str]) -> Option<usize> {
    for key in keys {
        node = tree.get(node, key)?;
    }
    Some(node)
}

/// The last line any node under `node` starts on, so a finding about a missing setting spans
/// its whole container or object.
pub(super) fn last_line(tree: &Tree, node: usize) -> u64 {
    let mut last = tree.mark(node).0;
    let mut pending = vec![node];
    while let Some(i) = pending.pop() {
        if tree.spent() {
            break;
        }
        last = last.max(tree.mark(i).0);
        if let Some(entries) = tree.map(i) {
            pending.extend(entries.iter().flat_map(|&(k, v)| [k, v]));
        } else {
            pending.extend_from_slice(tree.seq(i));
        }
    }
    last
}

struct Out<'a> {
    // Knative controllers can supply defaults and labels absent from the input.
    check_defaults: bool,
    tree: &'a Tree,
    found: &'a mut Vec<Found>,
    unchecked: &'a mut Vec<Unchecked>,
    object: String,
    container: Option<String>,
}

impl Out<'_> {
    fn unchecked(&mut self, mark: Mark, reason: &'static str) {
        self.tree.spend(FINDING_WORK);
        self.unchecked.push(Unchecked {
            line: mark.0,
            object: self.object.clone(),
            container: self.container.clone(),
            reason,
        });
    }

    /// A finding at `mark` spanning to `end` (its own line when `None`).
    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        mark: Mark,
        end: Option<u64>,
        rule: &'static str,
        severity: &'static str,
        shown: (&'static str, &str),
        message: &'static str,
    ) {
        self.tree.spend(FINDING_WORK);
        let value = redact_cut(shown.1, MAX_SHOWN);
        self.found.push(Found {
            rule,
            severity,
            line: mark.0,
            end_line: end.unwrap_or(mark.0).max(mark.0),
            column: mark.1,
            object: self.object.clone(),
            container: self.container.clone(),
            key: shown.0,
            id: value.clone(),
            value,
            message,
        });
    }
}

/// Where a workload kind keeps its pod template: the pod spec and the metadata holding its
/// annotations.
fn pod_of(tree: &Tree, root: usize, kind: &str) -> Option<(usize, Option<usize>)> {
    let template = match kind {
        "Pod" => root,
        "PodTemplate" => tree.get(root, "template")?,
        "Deployment"
        | "StatefulSet"
        | "DaemonSet"
        | "ReplicaSet"
        | "ReplicationController"
        | "Job" => path(tree, root, &["spec", "template"])?,
        "CronJob" => path(tree, root, &["spec", "jobTemplate", "spec", "template"])?,
        _ => return None,
    };
    Some((tree.get(template, "spec")?, tree.get(template, "metadata")))
}

/// The safe sysctls of the Pod Security Standards baseline (Kubernetes 1.32).
const SAFE_SYSCTLS: [&str; 12] = [
    "kernel.shm_rmid_forced",
    "net.ipv4.ip_local_port_range",
    "net.ipv4.ip_unprivileged_port_start",
    "net.ipv4.tcp_syncookies",
    "net.ipv4.ping_group_range",
    "net.ipv4.ip_local_reserved_ports",
    "net.ipv4.tcp_keepalive_time",
    "net.ipv4.tcp_fin_timeout",
    "net.ipv4.tcp_keepalive_intvl",
    "net.ipv4.tcp_keepalive_probes",
    "net.ipv4.tcp_rmem",
    "net.ipv4.tcp_wmem",
];

/// Whether a sysctl name is in the safe set. Kubernetes also accepts `/` as the separator, and a
/// name whose first separator is `/` has the two characters swapped.
fn safe_sysctl(name: &str) -> bool {
    if name.find(['.', '/']).map(|i| name.as_bytes()[i]) != Some(b'/') {
        return SAFE_SYSCTLS.contains(&name);
    }
    let swapped: String = name
        .chars()
        .map(|c| match c {
            '/' => '.',
            '.' => '/',
            other => other,
        })
        .collect();
    SAFE_SYSCTLS.contains(&swapped.as_str())
}

/// Checks one object; returns whether its kind is one these rules check.
fn workload(
    tree: &Tree,
    root: usize,
    kubeadm: bool,
    found: &mut Vec<Found>,
    network: &mut Network,
    unchecked: &mut Vec<Unchecked>,
) -> bool {
    let Some((api, kind)) = object(tree, root) else {
        return false;
    };
    let knative = knative::recognizes(api, kind);
    let pod = pod_of(tree, root, kind);
    let kubelet = kind == "KubeletConfiguration" && api == "kubelet.config.k8s.io/v1beta1";
    let encryption = matches!(
        (api, kind),
        ("apiserver.config.k8s.io/v1", "EncryptionConfiguration") | ("v1", "EncryptionConfig")
    );
    let cluster = matches!(kind, "ClusterRole" | "ClusterRoleBinding")
        || (api == "v1" && kind == "PersistentVolume");
    let other = matches!(
        kind,
        "ConfigMap"
            | "Secret"
            | "ServiceAccount"
            | "Role"
            | "RoleBinding"
            | "Service"
            | "Ingress"
            | "NetworkPolicy"
            | "PodSecurityPolicy"
    );
    if pod.is_none() && !cluster && !other && !kubelet && !knative && !encryption {
        return false;
    }
    let name = path(tree, root, &["metadata", "name"])
        .and_then(|n| tree.str(n))
        .unwrap_or("");
    let namespace = path(tree, root, &["metadata", "namespace"]);
    let mut out = Out {
        check_defaults: !knative,
        tree,
        found,
        unchecked,
        object: redact(&format!("{kind}/{name}")),
        container: None,
    };
    if encryption {
        encryption::check(&mut out, root);
        return true;
    }
    if kubelet {
        control_plane::kubelet_config(&mut out, root);
        client_ca::check(&mut out, root, kubeadm);
        return true;
    }
    // Cluster-scoped kinds ignore metadata.namespace, so `default` there changes nothing.
    let cluster_scoped = cluster || kind == "PodSecurityPolicy";
    if let Some(ns) = namespace.filter(|&n| !cluster_scoped && tree.str(n) == Some("default")) {
        out.add(
            tree.mark(ns),
            None,
            "default-namespace",
            "low",
            ("setting", "namespace"),
            messages::DEFAULT_NAMESPACE,
        );
    }
    if knative {
        knative::check(&mut out, root, api, kind);
        return true;
    }
    // An object with no namespace is applied to `default` unless a tool sets another, so the
    // network-policy pass treats both forms as one namespace.
    let namespace = namespace
        .and_then(|n| tree.str(n))
        .unwrap_or("default")
        .to_string();
    tiller::check(&mut out, root, api, kind);
    match kind {
        "ConfigMap" => config_map(&mut out, root),
        "Role" | "ClusterRole" => objects::role(&mut out, root, cluster),
        "ServiceAccount" if api == "v1" => accounts::account(&mut out, root),
        "RoleBinding" | "ClusterRoleBinding" => {
            objects::binding(&mut out, root, cluster);
            if matches!(
                api,
                "rbac.authorization.k8s.io/v1" | "rbac.authorization.k8s.io/v1beta1"
            ) {
                accounts::binding(&mut out, root, cluster);
            }
        }
        "Service" => {
            objects::service(&mut out, root);
            if api == "v1" {
                balancers::check(&mut out, root);
            }
        }
        "Ingress" => objects::ingress(&mut out, root),
        "PodSecurityPolicy" => psp::policy(&mut out, root),
        "PersistentVolume" => volumes::persistent_volume(&mut out, root),
        "NetworkPolicy" => network
            .policies
            .push((namespace.clone(), objects::selector(tree, root))),
        _ => {}
    }
    if let Some((spec, metadata)) = pod {
        pod_spec(&mut out, root, spec, metadata, namespace, network);
    }
    true
}

fn pod_spec(
    out: &mut Out,
    root: usize,
    spec: usize,
    metadata: Option<usize>,
    namespace: String,
    network: &mut Network,
) {
    let tree = out.tree;
    let labels = metadata
        .and_then(|m| tree.get(m, "labels"))
        .and_then(|l| tree.map(l))
        .unwrap_or_default()
        .iter()
        .filter_map(|&(k, v)| Some((tree.str(k)?.to_string(), tree.str(v)?.to_string())))
        .collect();
    network.pods.push(Pods {
        namespace,
        labels,
        found: Found {
            rule: "network-policy",
            severity: "low",
            line: tree.mark(root).0,
            end_line: last_line(tree, root).max(tree.mark(root).0),
            column: tree.mark(root).1,
            object: out.object.clone(),
            container: None,
            key: "",
            value: String::new(),
            id: String::new(),
            message: objects::messages::NETWORK_POLICY,
        },
    });
    pod_settings(out, root, spec, metadata);
}

fn pod_settings(out: &mut Out, root: usize, spec: usize, metadata: Option<usize>) {
    let tree = out.tree;
    for key in ["hostNetwork", "hostPID", "hostIPC"] {
        if let Some(v) = tree.get(spec, key) {
            if boolean(tree, Some(v)) == Some(true) {
                out.add(
                    tree.mark(v),
                    None,
                    "host-namespaces",
                    "high",
                    ("setting", key),
                    messages::HOST_NAMESPACE,
                );
            }
        }
    }
    let mut writable_volumes = HashSet::new();
    if let Some(volumes) = tree.get(spec, "volumes") {
        for &volume in tree.seq(volumes) {
            if let Some(name) = tree.get(volume, "name").and_then(|n| tree.str(n)) {
                let read_only =
                    tree.map(volume)
                        .unwrap_or_default()
                        .iter()
                        .any(|&(key, source)| {
                            matches!(
                                tree.str(key),
                                Some(
                                    "configMap" | "secret" | "projected" | "downwardAPI" | "image"
                                )
                            ) || boolean(tree, tree.get(source, "readOnly")) == Some(true)
                        });
                if !read_only {
                    writable_volumes.insert(name);
                }
            }
            let Some(host) = path(tree, volume, &["hostPath", "path"]) else {
                continue;
            };
            let Some(dir) = tree.str(host) else { continue };
            let (severity, message) = if sensitive(dir) {
                ("high", messages::HOST_PATH_SENSITIVE)
            } else {
                ("medium", messages::HOST_PATH)
            };
            out.add(
                tree.mark(host),
                None,
                "host-path",
                severity,
                ("host_path", dir),
                message,
            );
        }
    }
    if tree.get(root, "kind").and_then(|n| tree.str(n)) == Some("StatefulSet") {
        if let Some(claims) = path(tree, root, &["spec", "volumeClaimTemplates"]) {
            // A claim template supplies the volume even when the pod template has the same name.
            writable_volumes.extend(tree.seq(claims).iter().filter_map(|&claim| {
                path(tree, claim, &["metadata", "name"]).and_then(|n| tree.str(n))
            }));
        }
    }
    let token = tree.get(spec, "automountServiceAccountToken");
    if (out.check_defaults || token.is_some()) && boolean(tree, token) != Some(false) {
        let (mark, span) = token.map_or_else(
            || (tree.mark(root), Some(last_line(tree, root))),
            |t| (tree.mark(t), None),
        );
        out.add(
            mark,
            span,
            "service-account-token",
            "low",
            ("", ""),
            if out.check_defaults {
                messages::TOKEN_MOUNT
            } else {
                "This template gives the pod a Kubernetes access token. Someone who takes over the app could use the pod's permissions. Set automountServiceAccountToken to false unless the app needs this access."
            },
        );
    }
    let pod_context = tree.get(spec, "securityContext");
    if let Some(sysctls) = pod_context.and_then(|c| tree.get(c, "sysctls")) {
        for &sysctl in tree.seq(sysctls) {
            let Some(name) = tree.get(sysctl, "name") else {
                continue;
            };
            let Some(shown) = tree.str(name).filter(|n| !safe_sysctl(n)) else {
                continue;
            };
            let shown = shown.to_string();
            out.add(
                tree.mark(name),
                None,
                "unsafe-sysctl",
                "medium",
                ("sysctl", &shown),
                messages::SYSCTL,
            );
        }
    }
    let annotations = metadata.and_then(|m| tree.get(m, "annotations"));
    for list in ["initContainers", "containers", "ephemeralContainers"] {
        let Some(containers) = tree.get(spec, list) else {
            continue;
        };
        for (index, &c) in tree.seq(containers).iter().enumerate() {
            let name = tree
                .get(c, "name")
                .and_then(|n| tree.str(n))
                .map_or_else(|| format!("{list}[{index}]"), str::to_string);
            out.container = Some(redact(&name));
            container(out, c, &name, list, pod_context, annotations);
            writable_mounts(out, c, &writable_volumes);
            control_plane::command(out, c);
            if tree.spent() {
                return;
            }
        }
    }
}

fn path_components(dir: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    for part in dir.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    parts
}

/// `/`, a host folder in `HOST_PATHS`, a folder under or above one, or a runtime socket.
fn sensitive(dir: &str) -> bool {
    let parts = path_components(dir);
    let dir = format!("/{}", parts.join("/"));
    let under = |a: &str, b: &str| a == b || a.strip_prefix(b).is_some_and(|r| r.starts_with('/'));
    parts.is_empty()
        || dir.ends_with(".sock")
        || HOST_PATHS.iter().any(|p| under(&dir, p) || under(p, &dir))
}

fn writable_mounts(out: &mut Out, container: usize, writable_volumes: &HashSet<&str>) {
    let tree = out.tree;
    let Some(mounts) = tree.get(container, "volumeMounts") else {
        return;
    };
    for &mount in tree.seq(mounts) {
        let name = tree.get(mount, "name").and_then(|n| tree.str(n));
        if !name.is_some_and(|n| writable_volumes.contains(n)) {
            continue;
        }
        let read_only = tree.get(mount, "readOnly");
        if read_only.is_some() && boolean(tree, read_only) != Some(false) {
            continue;
        }
        let Some(at) = tree.get(mount, "mountPath") else {
            continue;
        };
        let Some(dir) = tree.str(at).filter(|s| s.starts_with('/')) else {
            continue;
        };
        if matches!(
            path_components(dir).as_slice(),
            [] | ["bin"
                | "sbin"
                | "boot"
                | "dev"
                | "etc"
                | "lib"
                | "lib64"
                | "proc"
                | "root"
                | "sys"
                | "usr"
                | "var"]
                | ["usr", "bin" | "sbin" | "lib" | "lib64"]
        ) {
            out.add(
                tree.mark(at), None, "writable-system-mount", "medium", ("mount_path", dir),
                "The container requests a writable volume at a system directory. Use a dedicated data path or set readOnly: true.",
            );
        }
    }
}

/// A user id as Kubernetes reads it from YAML: decimal, or YAML 1.1 hex, octal or with `_`.
fn uid(value: &str) -> Option<u64> {
    let v = value.trim_start_matches('+').replace('_', "");
    if let Some(hex) = v.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).ok()
    } else if let Some(oct) = v.strip_prefix("0o") {
        u64::from_str_radix(oct, 8).ok()
    } else if v.len() > 1 && v.starts_with('0') {
        u64::from_str_radix(&v[1..], 8).ok()
    } else {
        v.parse().ok()
    }
}

/// A setting of the container's securityContext, else of the pod's.
fn effective(tree: &Tree, own: Option<usize>, pod: Option<usize>, keys: &[&str]) -> Option<usize> {
    own.and_then(|c| path(tree, c, keys))
        .or_else(|| pod.and_then(|p| path(tree, p, keys)))
}

fn container(
    out: &mut Out,
    c: usize,
    name: &str,
    list: &str,
    pod_context: Option<usize>,
    annotations: Option<usize>,
) {
    let tree = out.tree;
    let here = tree.mark(c);
    let end = Some(last_line(tree, c));
    let context = tree.get(c, "securityContext");
    let own = |key: &str| context.and_then(|s| tree.get(s, key));

    if let Some(v) = own("privileged") {
        if boolean(tree, Some(v)) == Some(true) {
            out.add(
                tree.mark(v),
                None,
                "privileged",
                "high",
                ("setting", "privileged"),
                messages::PRIVILEGED,
            );
        }
    }
    let escalation = own("allowPrivilegeEscalation");
    if (out.check_defaults || escalation.is_some()) && boolean(tree, escalation) != Some(false) {
        let (mark, span) = escalation.map_or((here, end), |v| (tree.mark(v), None));
        out.add(
            mark,
            span,
            "privilege-escalation",
            "medium",
            ("setting", "allowPrivilegeEscalation"),
            messages::ESCALATION,
        );
    }

    let capabilities = own("capabilities");
    if let Some(add) = capabilities.and_then(|c| tree.get(c, "add")) {
        for &item in tree.seq(add) {
            let Some(raw) = tree.str(item) else { continue };
            let upper = raw.to_ascii_uppercase();
            let cap = upper.strip_prefix("CAP_").unwrap_or(&upper);
            let severity = if DANGEROUS.contains(&cap) {
                "high"
            } else if BASELINE.contains(&cap) {
                continue;
            } else {
                "medium"
            };
            out.add(
                tree.mark(item),
                None,
                "dangerous-capabilities",
                severity,
                ("capability", raw),
                messages::CAPABILITY,
            );
        }
    }
    let drop = capabilities.and_then(|c| tree.get(c, "drop"));
    let drops_all = drop.is_some_and(|d| {
        tree.seq(d)
            .iter()
            .any(|&i| tree.str(i).is_some_and(|s| s.eq_ignore_ascii_case("ALL")))
    });
    if (out.check_defaults || drop.is_some()) && !drops_all {
        let (mark, span) = drop.map_or((here, end), |d| (tree.mark(d), None));
        out.add(
            mark,
            span,
            "capabilities-not-dropped",
            "low",
            ("", ""),
            messages::NOT_DROPPED,
        );
    }

    let uid = effective(tree, context, pod_context, &["runAsUser"]);
    let non_root = effective(tree, context, pod_context, &["runAsNonRoot"]);
    match uid.and_then(|u| tree.str(u).and_then(self::uid)) {
        Some(0) => out.add(
            tree.mark(uid.unwrap_or(c)),
            None,
            "root-container",
            "high",
            ("setting", "runAsUser"),
            messages::ROOT_UID,
        ),
        Some(1..=9999) => {
            out.add(
                tree.mark(uid.unwrap_or(c)), None, "low-container-uid", "low", ("setting", "runAsUser"),
                "This container explicitly uses a non-root UID below 10000. Use a dedicated higher UID if the image and volume permissions support it.",
            );
        }
        Some(_) => {}
        None if !out.check_defaults && non_root.is_none() => {}
        None if boolean(tree, non_root) == Some(true) => {}
        None => {
            let (mark, span) = non_root.map_or((here, end), |v| (tree.mark(v), None));
            out.add(
                mark,
                span,
                "root-container",
                "medium",
                ("setting", "runAsNonRoot"),
                messages::MAY_RUN_AS_ROOT,
            );
        }
    }

    if let Some(image) = tree.get(c, "image") {
        if let Some((severity, message)) = tree
            .str(image)
            .filter(|i| !i.trim().is_empty())
            .and_then(unpinned)
        {
            let shown = tree.str(image).unwrap_or("").to_string();
            out.add(
                tree.mark(image),
                None,
                "unpinned-image",
                severity,
                ("image", &shown),
                message,
            );
        }
    }

    // Ephemeral containers take no resources.
    if out.check_defaults && list != "ephemeralContainers" {
        let limits = path(tree, c, &["resources", "limits"]);
        for (limit, severity) in [("memory", "medium"), ("cpu", "low")] {
            if limits.and_then(|l| tree.get(l, limit)).is_none() {
                let (mark, span) = limits.map_or((here, end), |l| (tree.mark(l), None));
                out.add(
                    mark,
                    span,
                    "resource-limits",
                    severity,
                    ("limit", limit),
                    messages::LIMITS,
                );
            }
        }
    }

    let read_only = own("readOnlyRootFilesystem");
    if (out.check_defaults || read_only.is_some()) && boolean(tree, read_only) != Some(true) {
        let (mark, span) = read_only.map_or((here, end), |v| (tree.mark(v), None));
        out.add(
            mark,
            span,
            "writable-root-fs",
            "low",
            ("setting", "readOnlyRootFilesystem"),
            messages::WRITABLE_ROOT,
        );
    }

    if let Some(v) = own("procMount") {
        if tree.str(v) == Some("Unmasked") {
            out.add(
                tree.mark(v),
                None,
                "proc-mount",
                "high",
                ("setting", "procMount"),
                messages::PROC_MOUNT,
            );
        }
    }
    let apparmor =
        effective(tree, context, pod_context, &["appArmorProfile", "type"]).or_else(|| {
            annotations.and_then(|a| {
                tree.get(
                    a,
                    &format!("container.apparmor.security.beta.kubernetes.io/{name}"),
                )
            })
        });
    if let Some(v) = apparmor.filter(|&v| {
        tree.str(v)
            .is_some_and(|s| s.eq_ignore_ascii_case("unconfined"))
    }) {
        out.add(
            tree.mark(v),
            None,
            "apparmor",
            "high",
            ("setting", "appArmorProfile"),
            messages::APPARMOR,
        );
    }

    let seccomp = effective(tree, context, pod_context, &["seccompProfile", "type"]);
    let annotation = annotations.and_then(|a| {
        tree.get(
            a,
            &format!("container.seccomp.security.alpha.kubernetes.io/{name}"),
        )
        .or_else(|| tree.get(a, "seccomp.security.alpha.kubernetes.io/pod"))
    });
    match seccomp.or(annotation) {
        Some(v)
            if tree
                .str(v)
                .is_some_and(|s| s.eq_ignore_ascii_case("unconfined")) =>
        {
            out.add(
                tree.mark(v),
                None,
                "seccomp",
                "high",
                ("setting", "seccompProfile"),
                messages::SECCOMP_UNCONFINED,
            )
        }
        Some(_) => {}
        None if !out.check_defaults => {}
        None => out.add(
            here,
            end,
            "seccomp",
            "low",
            ("setting", "seccompProfile"),
            messages::SECCOMP_UNSET,
        ),
    }

    if let Some(ports) = tree.get(c, "ports") {
        for &port in tree.seq(ports) {
            let Some(host) = tree.get(port, "hostPort") else {
                continue;
            };
            let Some(number) = tree.str(host).filter(|p| p.parse::<u64>() != Ok(0)) else {
                continue;
            };
            let number = number.to_string();
            out.add(
                tree.mark(host),
                None,
                "host-port",
                "low",
                ("port", &number),
                messages::HOST_PORT,
            );
        }
    }

    if let Some(env) = tree.get(c, "env") {
        for &var in tree.seq(env) {
            let (Some(key), Some(value)) = (
                tree.get(var, "name").and_then(|n| tree.str(n)),
                tree.get(var, "value"),
            ) else {
                continue;
            };
            let key = key.to_string();
            literal(out, &key, value);
        }
    }
}

/// `hardcoded-secret` for one literal value named `key`: a token anywhere in it (high), or a
/// secret-like name with a value that is not a placeholder (medium). Only the name is shown.
fn literal(out: &mut Out, key: &str, value: usize) {
    let tree = out.tree;
    let Some(text) = tree.str(value) else { return };
    let redacted = redact(text);
    if redacted != text {
        let mut hash = Sha256::new();
        hash.update(redacted.as_bytes());
        let hex: String = hash.finalize()[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        out.add(
            tree.mark(value),
            Some(last_line(tree, value)),
            "hardcoded-secret",
            "high",
            ("variable", key),
            messages::TOKEN,
        );
        if let Some(last) = out.found.last_mut() {
            last.id = format!("{}\0{hex}", last.value);
        }
    } else if secret_name(key) && !placeholder(text) && !reference(text) {
        out.add(
            tree.mark(value),
            None,
            "hardcoded-secret",
            "medium",
            ("variable", key),
            messages::SECRET_VALUE,
        );
    }
}

/// A value that names a secret instead of holding one: Kubernetes `$(VAR)` or shell `${VAR}`
/// expansion, or a `<fill me in>` marker.
fn reference(value: &str) -> bool {
    let v = value.trim();
    (v.starts_with("$(") && v.ends_with(')'))
        || (v.starts_with("${") && v.ends_with('}'))
        || (v.starts_with('<') && v.ends_with('>'))
}

fn config_map(out: &mut Out, root: usize) {
    let tree = out.tree;
    let Some(data) = tree.get(root, "data") else {
        return;
    };
    for &(key, value) in tree.map(data).unwrap_or_default() {
        let Some(key) = tree.str(key).map(str::to_string) else {
            continue;
        };
        literal(out, &key, value);
    }
}

mod messages {
    pub const PRIVILEGED: &str = "The container runs as privileged, giving it nearly full access to the host. Remove privileged: true and add only the capabilities it needs.";
    pub const HOST_NAMESPACE: &str = "The pod shares a host namespace, exposing host processes, IPC or network traffic. Remove this setting unless the pod must manage the node.";
    pub const HOST_PATH_SENSITIVE: &str = "A hostPath volume mounts a sensitive host path or socket that can expose control of the node or its containers. Remove it, or mount a narrower path read-only.";
    pub const HOST_PATH: &str = "A hostPath volume exposes host files to the pod. Use another volume type, or mount it read-only if the pod must read host files.";
    pub const ESCALATION: &str = "allowPrivilegeEscalation is not set to false, so a child process can gain more privileges than its parent. Set securityContext.allowPrivilegeEscalation: false.";
    pub const CAPABILITY: &str = "The container adds a Linux capability that grants extra host privileges. Remove it from capabilities.add unless the container must have it.";
    pub const NOT_DROPPED: &str = "The container keeps the default Linux capabilities. Set capabilities.drop: [ALL] and add back only the ones it needs.";
    pub const ROOT_UID: &str = "The container runs as root (runAsUser: 0). Set a non-zero runAsUser and runAsNonRoot: true.";
    pub const MAY_RUN_AS_ROOT: &str = "Nothing stops the container from running as root. Set runAsNonRoot: true or a non-zero runAsUser.";
    pub const LIMITS: &str = "The container sets no limit for this resource, so it can starve other workloads on the node. Set a limit under resources.limits.";
    pub const WRITABLE_ROOT: &str = "The container's root filesystem is writable. Set securityContext.readOnlyRootFilesystem: true and mount a volume where it must write.";
    pub const SECCOMP_UNCONFINED: &str = "Seccomp is disabled (Unconfined), so the container can make any system call. Set seccompProfile.type to RuntimeDefault or Localhost.";
    pub const SECCOMP_UNSET: &str = "No seccomp profile is set. Set seccompProfile.type: RuntimeDefault on the pod or container.";
    pub const HOST_PORT: &str = "The container binds a port directly on the node. Remove hostPort and expose it with a Service instead.";
    pub const DEFAULT_NAMESPACE: &str = "The object sets metadata.namespace to default, sharing that namespace and its access rules with unrelated resources. Move it to a namespace for this application.";
    pub const SYSCTL: &str = "The pod sets a sysctl outside the Pod Security Standards safe set, which can affect kernel settings across the node. Remove it from the pod or configure it on the node instead.";
    pub const PROC_MOUNT: &str = "The container sets procMount to Unmasked, exposing sensitive /proc paths that are normally masked. Remove procMount or set it to Default.";
    pub const APPARMOR: &str = "AppArmor is set to Unconfined for this container, turning off mandatory access controls. Use RuntimeDefault or a Localhost AppArmor profile instead.";
    pub const TOKEN_MOUNT: &str = "The pod mounts a service account token for the Kubernetes API by default. Set automountServiceAccountToken: false unless it calls the API.";
    pub const TOKEN: &str = "A secret token is written in this manifest. Put the value in a Secret and use valueFrom.secretKeyRef.";
    pub const SECRET_VALUE: &str = "A secret-like variable has a literal value in this manifest. Put the value in a Secret and use valueFrom.secretKeyRef.";
}
