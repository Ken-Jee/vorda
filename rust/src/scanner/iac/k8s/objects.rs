//! Kubernetes rules for objects other than workloads: RBAC roles and bindings, Services,
//! Ingresses and the NetworkPolicy selectors that `network-policy` compares across the scan.

use super::{last_line, path, Out};
use crate::scanner::yaml_tree::Tree;

/// One permission a role rule may grant: API group, resource, verbs.
type Grant = (&'static str, &'static str, &'static [&'static str]);

/// Grants that let the holder give itself more rights than it has.
const ESCALATION: [Grant; 13] = [
    ("rbac.authorization.k8s.io", "roles", &["escalate", "bind"]),
    (
        "rbac.authorization.k8s.io",
        "clusterroles",
        &["escalate", "bind"],
    ),
    ("", "users", &["impersonate"]),
    ("", "groups", &["impersonate"]),
    ("", "serviceaccounts", &["impersonate"]),
    ("authentication.k8s.io", "uids", &["impersonate"]),
    ("authentication.k8s.io", "userextras/*", &["impersonate"]),
    ("", "serviceaccounts/token", &["create"]),
    ("certificates.k8s.io", "signers", &["approve"]),
    (
        "admissionregistration.k8s.io",
        "mutatingwebhookconfigurations",
        &["create", "update", "patch", "delete"],
    ),
    (
        "admissionregistration.k8s.io",
        "validatingwebhookconfigurations",
        &["create", "update", "patch", "delete"],
    ),
    (
        "admissionregistration.k8s.io",
        "mutatingadmissionpolicies",
        &["create", "update", "patch", "delete"],
    ),
    (
        "admissionregistration.k8s.io",
        "validatingadmissionpolicies",
        &["create", "update", "patch", "delete"],
    ),
];
/// Grants that open a shell in running containers or reach the kubelet API.
const EXEC: [Grant; 3] = [
    ("", "pods/exec", &["create", "get"]),
    ("", "pods/attach", &["create", "get"]),
    (
        "",
        "nodes/proxy",
        &["get", "create", "update", "patch", "delete"],
    ),
];
/// Grants that create pods, directly or through a controller.
const WORKLOADS: [Grant; 8] = [
    ("", "pods", &["create"]),
    ("", "replicationcontrollers", &["create"]),
    ("apps", "deployments", &["create"]),
    ("apps", "daemonsets", &["create"]),
    ("apps", "statefulsets", &["create"]),
    ("apps", "replicasets", &["create"]),
    ("batch", "jobs", &["create"]),
    ("batch", "cronjobs", &["create"]),
];
/// Built-in groups and users that hold every caller, every anonymous caller, or full rights.
const BROAD: [(&str, &str); 4] = [
    ("system:anonymous", "high"),
    ("system:unauthenticated", "high"),
    ("system:masters", "high"),
    ("system:authenticated", "medium"),
];

fn strings<'a>(tree: &'a Tree, node: usize, key: &str) -> Vec<&'a str> {
    tree.get(node, key)
        .map(|list| tree.seq(list).iter().filter_map(|&i| tree.str(i)).collect())
        .unwrap_or_default()
}

/// Whether an RBAC resource entry covers `wanted` (`pods/exec`), as the API server matches it:
/// equal, `*` or `*/exec` (`pods/*` grants no subresource). A `userextras/*` grant is matched
/// by prefix.
fn covers(entry: &str, wanted: &str) -> bool {
    if entry == "*" || entry == wanted {
        return true;
    }
    if let Some(prefix) = wanted.strip_suffix("/*") {
        return entry.starts_with(&format!("{prefix}/"));
    }
    wanted
        .split_once('/')
        .is_some_and(|(_, sub)| entry.strip_prefix("*/") == Some(sub))
}

/// The first grant in `table` the rule gives, shown as `verb resource`.
fn granted(groups: &[&str], resources: &[&str], verbs: &[&str], table: &[Grant]) -> Option<String> {
    table.iter().find_map(|&(group, resource, wanted)| {
        if !groups.iter().any(|g| *g == "*" || *g == group) {
            return None;
        }
        if !resources.iter().any(|r| covers(r, resource)) {
            return None;
        }
        let verb = wanted
            .iter()
            .find(|w| verbs.iter().any(|v| v == *w || *v == "*"))?;
        Some(format!("{verb} {resource}"))
    })
}

/// `rbac-wildcard`, `rbac-secrets`, `rbac-escalation`, `rbac-exec` and `rbac-workloads` for
/// each rule of a Role or ClusterRole. A rule with `*` resources reports only the wildcard,
/// since it already grants everything the others name. Rules limited by `resourceNames` grant
/// only the named objects, so only the escalation grants (which stay dangerous for one named
/// role or group) are reported for them.
pub(super) fn role(out: &mut Out, root: usize, cluster: bool) {
    let tree = out.tree;
    let Some(rules) = tree.get(root, "rules") else {
        return;
    };
    for &rule in tree.seq(rules) {
        if tree.spent() {
            return;
        }
        let groups = strings(tree, rule, "apiGroups");
        let resources = strings(tree, rule, "resources");
        let verbs = strings(tree, rule, "verbs");
        let named = !strings(tree, rule, "resourceNames").is_empty();
        let mark = tree.mark(rule);
        let end = Some(last_line(tree, rule));
        let all_verbs = verbs.contains(&"*");
        let all_resources = resources.contains(&"*");
        if (all_verbs || all_resources) && !named {
            let (severity, shown) = match (all_verbs, all_resources) {
                (true, true) => ("high", "verbs and resources"),
                (true, false) => ("medium", "verbs"),
                _ => ("medium", "resources"),
            };
            out.add(
                mark,
                end,
                "rbac-wildcard",
                severity,
                ("setting", shown),
                messages::WILDCARD,
            );
            if all_resources {
                continue;
            }
        }
        if let Some(grant) = granted(&groups, &resources, &verbs, &ESCALATION) {
            out.add(
                mark,
                end,
                "rbac-escalation",
                "high",
                ("permission", &grant),
                messages::ESCALATION,
            );
        }
        if named {
            continue;
        }
        let secrets: [Grant; 1] = [("", "secrets", &["get", "list", "watch"])];
        if let Some(grant) = granted(&groups, &resources, &verbs, &secrets) {
            let severity = if cluster { "high" } else { "medium" };
            out.add(
                mark,
                end,
                "rbac-secrets",
                severity,
                ("permission", &grant),
                messages::SECRETS,
            );
        }
        if let Some(grant) = granted(&groups, &resources, &verbs, &EXEC) {
            out.add(
                mark,
                end,
                "rbac-exec",
                "high",
                ("permission", &grant),
                messages::EXEC,
            );
        }
        if let Some(grant) = granted(&groups, &resources, &verbs, &WORKLOADS) {
            out.add(
                mark,
                end,
                "rbac-workloads",
                "medium",
                ("permission", &grant),
                messages::WORKLOADS,
            );
        }
    }
}

/// `privileged-binding`: a binding to the cluster-admin ClusterRole, or of any role to a
/// built-in group or user that holds every caller, anonymous callers or full rights.
pub(super) fn binding(out: &mut Out, root: usize, cluster: bool) {
    let tree = out.tree;
    let role = tree.get(root, "roleRef");
    let role_kind = role
        .and_then(|r| tree.get(r, "kind"))
        .and_then(|k| tree.str(k));
    if let Some(name) = role.and_then(|r| tree.get(r, "name")) {
        if tree.str(name) == Some("cluster-admin") && role_kind == Some("ClusterRole") {
            let severity = if cluster { "high" } else { "medium" };
            out.add(
                tree.mark(name),
                None,
                "privileged-binding",
                severity,
                ("role", "cluster-admin"),
                messages::CLUSTER_ADMIN,
            );
        }
    }
    let Some(subjects) = tree.get(root, "subjects") else {
        return;
    };
    for &subject in tree.seq(subjects) {
        let kind = tree.get(subject, "kind").and_then(|k| tree.str(k));
        let Some(name) = tree.get(subject, "name") else {
            continue;
        };
        let Some(&(shown, severity)) = BROAD
            .iter()
            .find(|(broad, _)| tree.str(name) == Some(broad))
        else {
            continue;
        };
        if matches!(kind, Some("Group" | "User")) {
            out.add(
                tree.mark(name),
                None,
                "privileged-binding",
                severity,
                ("subject", shown),
                messages::BROAD_SUBJECT,
            );
        }
    }
}

/// `service-external-ip` for any `externalIPs` entry; `node-port` for `type: NodePort`.
pub(super) fn service(out: &mut Out, root: usize) {
    let tree = out.tree;
    let Some(spec) = tree.get(root, "spec") else {
        return;
    };
    if let Some(ips) = tree.get(spec, "externalIPs") {
        let entries = tree.seq(ips);
        let shown = entries.iter().find_map(|&i| Some((i, tree.str(i)?)));
        if let Some((first, ip)) = shown.or(entries.first().map(|&i| (i, "(not a string)"))) {
            let ip = ip.to_string();
            out.add(
                tree.mark(first),
                None,
                "service-external-ip",
                "high",
                ("address", &ip),
                messages::EXTERNAL_IP,
            );
        }
    }
    if let Some(kind) = tree.get(spec, "type") {
        if tree.str(kind) == Some("NodePort") {
            out.add(
                tree.mark(kind),
                None,
                "node-port",
                "low",
                ("setting", "type"),
                messages::NODE_PORT,
            );
        }
    }
}

/// `ingress-snippet` for each ingress-nginx annotation that injects raw nginx configuration.
pub(super) fn ingress(out: &mut Out, root: usize) {
    let tree = out.tree;
    let Some(annotations) = path(tree, root, &["metadata", "annotations"]) else {
        return;
    };
    for &(key, value) in tree.map(annotations).unwrap_or_default() {
        let Some(name) = tree.str(key) else { continue };
        let snippet = name
            .strip_prefix("nginx.ingress.kubernetes.io/")
            .is_some_and(|n| n.ends_with("-snippet") || n == "server-snippets");
        if snippet {
            let name = name.to_string();
            out.add(
                tree.mark(value),
                None,
                "ingress-snippet",
                "medium",
                ("annotation", &name),
                messages::SNIPPET,
            );
        }
    }
}

/// A label selector term as the API reads it.
pub(in crate::scanner::iac) enum Term {
    Equals(String, String),
    In(String, Vec<String>),
    NotIn(String, Vec<String>),
    Exists(String),
    Absent(String),
}

/// What a NetworkPolicy's `podSelector` selects: every pod matching all its terms, or `None`
/// when the selector cannot be read, which is taken to select every pod.
pub(in crate::scanner::iac) type Selector = Option<Vec<Term>>;

pub(super) fn selector(tree: &Tree, root: usize) -> Selector {
    let node = path(tree, root, &["spec", "podSelector"])?;
    let mut terms = Vec::new();
    if let Some(labels) = tree.get(node, "matchLabels") {
        for &(k, v) in tree.map(labels)? {
            terms.push(Term::Equals(tree.str(k)?.into(), tree.str(v)?.into()));
        }
    }
    if let Some(exprs) = tree.get(node, "matchExpressions") {
        for &e in tree.seq(exprs) {
            let key = tree.str(tree.get(e, "key")?)?.to_string();
            let values = strings(tree, e, "values")
                .into_iter()
                .map(str::to_string)
                .collect();
            terms.push(match tree.str(tree.get(e, "operator")?)? {
                "In" => Term::In(key, values),
                "NotIn" => Term::NotIn(key, values),
                "Exists" => Term::Exists(key),
                "DoesNotExist" => Term::Absent(key),
                _ => return None,
            });
        }
    }
    Some(terms)
}

/// Whether a selector selects a pod with these labels.
pub(in crate::scanner::iac) fn selects(selector: &Selector, labels: &[(String, String)]) -> bool {
    let value = |key: &str| labels.iter().find(|(k, _)| k == key).map(|(_, v)| v);
    selector.as_ref().is_none_or(|terms| {
        terms.iter().all(|term| match term {
            Term::Equals(k, v) => value(k) == Some(v),
            Term::In(k, vs) => value(k).is_some_and(|v| vs.contains(v)),
            Term::NotIn(k, vs) => value(k).is_none_or(|v| !vs.contains(v)),
            Term::Exists(k) => value(k).is_some(),
            Term::Absent(k) => value(k).is_none(),
        })
    })
}

pub(super) mod messages {
    pub const WILDCARD: &str = "A role rule uses * for verbs or resources, granting every action or resource, including new ones added later. List only the verbs and resources needed.";
    pub const SECRETS: &str = "A role can read Secrets with get, list or watch, exposing their stored values. Remove this access or limit it to named Secrets with resourceNames.";
    pub const ESCALATION: &str = "A role grants a permission that lets its holder gain higher privileges, such as escalating, binding, impersonating, minting tokens, approving signers or changing admission rules. Remove this permission unless the role must manage cluster access.";
    pub const EXEC: &str = "A role can run commands in containers (pods/exec or pods/attach) or reach the kubelet API (nodes/proxy). Remove this permission unless the role is only for debugging.";
    pub const WORKLOADS: &str = "A role can create pods or workload controllers, which lets it run containers as any ServiceAccount in the namespace. Remove this permission unless the role must deploy workloads.";
    pub const CLUSTER_ADMIN: &str = "A binding grants the cluster-admin role, which gives full control of the cluster or namespace. Bind a narrower role with only the permissions needed instead.";
    pub const BROAD_SUBJECT: &str = "A binding grants a role to a broad built-in group or user covering anonymous callers, all authenticated callers or cluster admins. Bind specific users, groups or service accounts instead.";
    pub const EXTERNAL_IP: &str = "The Service sets externalIPs, which can intercept cluster traffic sent to those addresses (CVE-2020-8554). Remove externalIPs and use a LoadBalancer Service or an Ingress instead.";
    pub const NODE_PORT: &str = "The Service uses type NodePort, which exposes the port on every node. Use ClusterIP behind an Ingress or a LoadBalancer unless node ports are required.";
    pub const SNIPPET: &str = "The Ingress uses an ingress-nginx snippet annotation, which injects raw nginx configuration and can expose controller secrets (CVE-2021-25742). Remove the snippet annotation and use built-in Ingress settings instead.";
    pub const NETWORK_POLICY: &str = "No NetworkPolicy in this scan selects this workload's pods, even though the namespace has policies, leaving the pods open to all cluster traffic. Add a NetworkPolicy that selects these pods.";
}
