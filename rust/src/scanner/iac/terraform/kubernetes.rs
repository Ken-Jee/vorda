//! Kubernetes objects declared through the HashiCorp `kubernetes` Terraform provider
//! (`kubernetes_pod`, `kubernetes_deployment_v1`, ...). Each resource is rebuilt as the manifest
//! it applies, with every node carrying its Terraform line, and checked by the same rules as a
//! YAML manifest. Anything that cannot be rebuilt exactly leaves the resource unchecked.

use super::{label, unparen, File, Resources, Unchecked};
use crate::scanner::{
    iac::k8s,
    yaml_tree::{Mark, Node, Tree},
};
use hcl_edit::{
    expr::{Expression, Object, ObjectKey, TraversalOperator},
    structure::{Block, Body, Structure},
    Span,
};
use std::collections::{BTreeSet, HashSet};

/// Terraform resource type (without a `_v1` suffix) to manifest `apiVersion` and `kind`.
const KINDS: [(&str, &str, &str); 17] = [
    ("kubernetes_pod", "v1", "Pod"),
    ("kubernetes_deployment", "apps/v1", "Deployment"),
    ("kubernetes_stateful_set", "apps/v1", "StatefulSet"),
    ("kubernetes_daemonset", "apps/v1", "DaemonSet"),
    ("kubernetes_daemon_set", "apps/v1", "DaemonSet"),
    (
        "kubernetes_replication_controller",
        "v1",
        "ReplicationController",
    ),
    ("kubernetes_job", "batch/v1", "Job"),
    ("kubernetes_cron_job", "batch/v1", "CronJob"),
    ("kubernetes_role", "rbac.authorization.k8s.io/v1", "Role"),
    (
        "kubernetes_cluster_role",
        "rbac.authorization.k8s.io/v1",
        "ClusterRole",
    ),
    (
        "kubernetes_role_binding",
        "rbac.authorization.k8s.io/v1",
        "RoleBinding",
    ),
    (
        "kubernetes_cluster_role_binding",
        "rbac.authorization.k8s.io/v1",
        "ClusterRoleBinding",
    ),
    ("kubernetes_service", "v1", "Service"),
    ("kubernetes_ingress", "networking.k8s.io/v1", "Ingress"),
    ("kubernetes_config_map", "v1", "ConfigMap"),
    ("kubernetes_service_account", "v1", "ServiceAccount"),
    ("kubernetes_pod_template", "v1", "PodTemplate"),
];

/// Repeated provider blocks that are lists in the manifest, with the manifest field name, from
/// the provider schema (`TypeList` blocks). A block of any other name must appear at most once.
const LISTS: [(&str, &str); 33] = [
    ("container", "containers"),
    ("init_container", "initContainers"),
    ("ephemeral_container", "ephemeralContainers"),
    ("volume", "volumes"),
    ("volume_mount", "volumeMounts"),
    ("volume_device", "volumeDevices"),
    ("volume_claim_template", "volumeClaimTemplates"),
    ("port", "ports"),
    ("env", "env"),
    ("env_from", "envFrom"),
    ("toleration", "tolerations"),
    ("sysctl", "sysctls"),
    ("image_pull_secrets", "imagePullSecrets"),
    ("host_aliases", "hostAliases"),
    ("readiness_gate", "readinessGates"),
    ("resize_policy", "resizePolicy"),
    ("option", "options"),
    ("http_header", "httpHeaders"),
    ("items", "items"),
    ("sources", "sources"),
    ("rule", "rules"),
    ("subject", "subjects"),
    ("cluster_role_selectors", "clusterRoleSelectors"),
    ("match_expressions", "matchExpressions"),
    ("match_fields", "matchFields"),
    ("node_selector_term", "nodeSelectorTerms"),
    (
        "preferred_during_scheduling_ignored_during_execution",
        "preferredDuringSchedulingIgnoredDuringExecution",
    ),
    ("topology_spread_constraint", "topologySpreadConstraints"),
    ("path", "paths"),
    ("tls", "tls"),
    ("allowed_host_paths", "allowedHostPaths"),
    ("allowed_flex_volumes", "allowedFlexVolumes"),
    ("host_ports", "hostPorts"),
];

/// Blocks that are lists only under one parent block (or resource type, for top-level blocks):
/// elsewhere the same name is a single object, such as a pod volume's `secret` source.
const PARENT_LISTS: [(&str, &str, &str); 8] = [
    (
        "pod_affinity",
        "required_during_scheduling_ignored_during_execution",
        "requiredDuringSchedulingIgnoredDuringExecution",
    ),
    (
        "pod_anti_affinity",
        "required_during_scheduling_ignored_during_execution",
        "requiredDuringSchedulingIgnoredDuringExecution",
    ),
    ("kubernetes_service_account", "secret", "secrets"),
    (
        "kubernetes_service_account",
        "image_pull_secret",
        "imagePullSecrets",
    ),
    ("run_as_user", "range", "ranges"),
    ("run_as_group", "range", "ranges"),
    ("supplemental_groups", "range", "ranges"),
    ("fs_group", "range", "ranges"),
];

fn list_field(parent: &str, name: &str) -> Option<&'static str> {
    PARENT_LISTS
        .iter()
        .find(|(of, block, _)| *of == parent && *block == name)
        .map(|&(.., field)| field)
        .or_else(|| {
            LISTS
                .iter()
                .find(|(block, _)| *block == name)
                .map(|&(_, field)| field)
        })
}

/// Provider names whose manifest spelling is not plain camel case.
const RENAMED: [(&str, &str); 10] = [
    ("downward_api", "downwardAPI"),
    ("non_resource_urls", "nonResourceURLs"),
    ("external_ips", "externalIPs"),
    ("cluster_ip", "clusterIP"),
    ("cluster_ips", "clusterIPs"),
    ("load_balancer_ip", "loadBalancerIP"),
    ("host_ip", "hostIP"),
    ("host_pid", "hostPID"),
    ("host_ipc", "hostIPC"),
    ("pod_ip", "podIP"),
];

/// Terraform-only settings that are not part of the object.
const TERRAFORM_ONLY: [&str; 7] = [
    "wait_for_rollout",
    "wait_for_load_balancer",
    "wait_for_completion",
    "wait_for_default_secret",
    "depends_on",
    "lifecycle",
    "timeouts",
];

fn kind(resource: &str) -> Option<(&'static str, &'static str)> {
    if matches!(
        resource,
        "kubernetes_pod_security_policy" | "kubernetes_pod_security_policy_v1beta1"
    ) {
        return Some(("policy/v1beta1", "PodSecurityPolicy"));
    }
    let base = resource.strip_suffix("_v1").unwrap_or(resource);
    KINDS
        .iter()
        .find(|(name, ..)| *name == base)
        .map(|&(_, api, kind)| (api, kind))
}

pub(super) fn supported(resource: &str) -> bool {
    kind(resource).is_some()
}

/// True unless a `required_providers` entry for `kubernetes` names another source.
pub(super) fn declared(body: &Body) -> bool {
    body.blocks()
        .filter(|block| block.ident.as_str() == "terraform")
        .flat_map(|block| block.body.blocks())
        .filter(|block| block.ident.as_str() == "required_providers")
        .flat_map(|block| block.body.attributes())
        .filter(|attr| attr.key.as_str() == "kubernetes")
        .all(|attr| match unparen(&attr.value) {
            Expression::String(_) => true,
            Expression::Object(object) => object.iter().all(|(key, value)| {
                let key = match key {
                    ObjectKey::Ident(id) => Some(id.as_str()),
                    ObjectKey::Expression(expr) => expr.as_str(),
                };
                match key {
                    Some("source") => value.expr().as_str().is_some_and(|source| {
                        let source = source.to_ascii_lowercase();
                        source == "hashicorp/kubernetes"
                            || source == "registry.terraform.io/hashicorp/kubernetes"
                    }),
                    Some(_) => true,
                    None => false,
                }
            }),
            _ => false,
        })
}

/// No `provider` setting, or a plain reference to a `kubernetes` configuration (with an
/// optional alias): the configuration chooses the cluster, not the object.
fn default_provider(body: &Body) -> bool {
    let Some(attr) = body.get_attribute("provider") else {
        return true;
    };
    match unparen(&attr.value) {
        Expression::Variable(name) => name.as_str() == "kubernetes",
        Expression::Traversal(traversal) => {
            traversal.expr.as_variable().map(|name| name.as_str()) == Some("kubernetes")
                && matches!(
                    traversal.operators.as_slice(),
                    [alias] if matches!(alias.value(), TraversalOperator::GetAttr(_))
                )
        }
        _ => false,
    }
}

pub(super) struct Checked {
    pub found: Vec<k8s::Found>,
    pub unchecked: Vec<k8s::Unchecked>,
    /// Computed settings left out of the manifest that a rule reads: (line, setting).
    pub computed: Vec<(u64, &'static str)>,
}

/// Reason for an object whose check ran out of work budget: reported as an error, not a row.
pub(super) const TOO_MUCH_WORK: &str = "needs too much work to check; not checked";

/// Checks one resource as the manifest it applies.
pub(super) fn check(
    block: &Block,
    address: (&str, &str),
    declared: bool,
    resources: &Resources<'_>,
    file: &File,
) -> Result<Checked, Unchecked> {
    super::unexpanded(block, address, resources)?;
    if !declared || !default_provider(&block.body) {
        return Err((
            "provider",
            "only the HashiCorp kubernetes provider is checked",
        ));
    }
    let (api, kind) = kind(address.0).expect("supported Kubernetes resource");
    let mut builder = Builder {
        file,
        nodes: Vec::new(),
        nulls: HashSet::new(),
        path: Vec::new(),
        computed: Vec::new(),
        names: Vec::new(),
        candidates: BTreeSet::new(),
    };
    let at = builder.mark(block);
    let mut entries = vec![
        builder.pair("apiVersion", api, at),
        builder.pair("kind", kind, at),
    ];
    let base = address.0.strip_suffix("_v1").unwrap_or(address.0);
    entries.extend(builder.body(&block.body, Some(base))?);
    if kind == "PodSecurityPolicy" {
        builder.default_psp_privilege_escalation(&entries);
    }
    let root = builder.push(Node::Map(entries), at);
    let mut tree = Tree::from_nodes(
        std::mem::take(&mut builder.nodes),
        std::mem::take(&mut builder.nulls),
    );
    let k8s::Manifest::Yes(mut found, _network, unchecked) = k8s::check(&tree, &[root]) else {
        return Err(("resource", "the object could not be checked"));
    };
    // A spent budget hides later settings, so part of the object is not a result.
    if tree.spent() {
        return Err(("resource", TOO_MUCH_WORK));
    }
    let mut computed = builder.computed;
    // Computed container names are checked as no name. AppArmor and seccomp annotations are
    // looked up by container name, so check again with each name an annotation gives: findings
    // that differ between the runs depend on the unknown name and become one unchecked row.
    // All runs share the one work budget, so many names cannot multiply the work of one file.
    if !builder.names.is_empty() && !builder.candidates.is_empty() {
        let mut unsure = false;
        for candidate in &builder.candidates {
            for &(node, _) in &builder.names {
                tree.nodes[node].0 = Node::Scalar(candidate.clone());
            }
            let k8s::Manifest::Yes(other, ..) = k8s::check(&tree, &[root]) else {
                return Err(("resource", "the object could not be checked"));
            };
            if tree.spent() {
                return Err(("resource", TOO_MUCH_WORK));
            }
            let other: HashSet<_> = other.iter().map(same_finding).collect();
            let mine: HashSet<_> = found.iter().map(same_finding).collect();
            unsure |= mine != other;
            found.retain(|f| other.contains(&same_finding(f)));
        }
        if unsure {
            computed.extend(
                builder
                    .names
                    .iter()
                    .map(|&(_, line)| (line, "container name")),
            );
        }
    }
    Ok(Checked {
        found,
        unchecked,
        computed,
    })
}

type SameFinding = (
    &'static str,
    &'static str,
    u64,
    u64,
    u64,
    &'static str,
    String,
);

/// A finding apart from the container's name, to compare runs that name a container differently.
fn same_finding(f: &k8s::Found) -> SameFinding {
    (
        f.rule,
        f.severity,
        f.line,
        f.end_line,
        f.column,
        f.key,
        f.value.clone(),
    )
}

struct Builder<'a> {
    file: &'a File,
    nodes: Vec<(Node, Mark)>,
    nulls: HashSet<usize>,
    /// Terraform names from the resource down to the setting being read.
    path: Vec<String>,
    computed: Vec<(u64, &'static str)>,
    /// Computed container names: (node, line). The node holds no name (an empty list).
    names: Vec<(usize, u64)>,
    /// Container names that per-container annotation keys give.
    candidates: BTreeSet<String>,
}

impl Builder<'_> {
    fn mark(&self, node: &impl Span) -> Mark {
        let start = self.file.span(node).start;
        let line = self.file.line(start);
        (line as u64, (start - self.file.starts[line - 1] + 1) as u64)
    }

    fn push(&mut self, node: Node, at: Mark) -> usize {
        self.nodes.push((node, at));
        self.nodes.len() - 1
    }

    fn scalar(&mut self, text: &str, at: Mark) -> usize {
        self.push(Node::Scalar(text.to_owned()), at)
    }

    fn pair(&mut self, key: &str, value: &str, at: Mark) -> (usize, usize) {
        (self.scalar(key, at), self.scalar(value, at))
    }

    /// In the HashiCorp `kubernetes` provider, omitting `allow_privilege_escalation` (or setting
    /// it to `null`) on a `PodSecurityPolicy` sends `allowPrivilegeEscalation: false` to the API
    /// server, whereas raw YAML defaults to `true`. Fill in that provider default on a map `spec`
    /// so only explicit `true` reports `psp-privilege-escalation`.
    fn default_psp_privilege_escalation(&mut self, entries: &[(usize, usize)]) {
        let Some(&(_, spec_idx)) = entries
            .iter()
            .find(|&&(k, _)| matches!(&self.nodes[k].0, Node::Scalar(name) if name == "spec"))
        else {
            return;
        };
        let spec_at = self.nodes[spec_idx].1;
        let existing = match &self.nodes[spec_idx].0 {
            Node::Map(fields) => fields
                .iter()
                .position(|&(k, _)| {
                    matches!(
                        &self.nodes[k].0,
                        Node::Scalar(name) if name == "allowPrivilegeEscalation"
                    )
                })
                .map(|pos| (pos, fields[pos].1)),
            _ => return,
        };
        match existing {
            Some((pos, val_idx)) if self.nulls.contains(&val_idx) => {
                let val_at = self.nodes[val_idx].1;
                let false_idx = self.scalar("false", val_at);
                if let Node::Map(fields) = &mut self.nodes[spec_idx].0 {
                    fields[pos].1 = false_idx;
                }
            }
            Some(_) => {}
            None => {
                let pair = self.pair("allowPrivilegeEscalation", "false", spec_at);
                if let Node::Map(fields) = &mut self.nodes[spec_idx].0 {
                    fields.push(pair);
                }
            }
        }
    }

    /// A block body as map entries. At the resource level (`top` names the resource type),
    /// Terraform meta-arguments are left out; below it, `parent` is the enclosing block's name.
    fn body(&mut self, body: &Body, top: Option<&str>) -> Result<Vec<(usize, usize)>, Unchecked> {
        self.body_in(body, top.unwrap_or(""), top.is_some())
    }

    fn body_in(
        &mut self,
        body: &Body,
        parent: &str,
        top: bool,
    ) -> Result<Vec<(usize, usize)>, Unchecked> {
        let mut fields = Fields::default();
        for structure in body.iter() {
            match structure {
                Structure::Attribute(attr) => {
                    let name = attr.key.as_str();
                    if top && (name == "provider" || TERRAFORM_ONLY.contains(&name)) {
                        continue;
                    }
                    let at = self.mark(attr);
                    self.setting(&mut fields, parent, name, &attr.value, at)?;
                }
                Structure::Block(child) => {
                    let name = child.ident.as_str();
                    if top && TERRAFORM_ONLY.contains(&name) {
                        continue;
                    }
                    if name == "dynamic" {
                        return Err((
                            label(child, 0).map_or("dynamic", static_name),
                            "dynamic blocks are not yet checked",
                        ));
                    }
                    if !child.labels.is_empty() {
                        return Err(("block", "expected an unlabelled block"));
                    }
                    let at = self.mark(child);
                    self.path.push(name.to_owned());
                    let inner = self.body_in(&child.body, name, false);
                    self.path.pop();
                    let inner = inner?;
                    let value = self.push(Node::Map(inner), at);
                    self.block(&mut fields, parent, name, value, at)?;
                }
            }
        }
        self.finish(fields)
    }

    /// The fields of a block written in attribute syntax (`security_context = { ... }`).
    fn object(&mut self, object: &Object, parent: &str) -> Result<Vec<(usize, usize)>, Unchecked> {
        let mut fields = Fields::default();
        for (key, item) in object.iter() {
            let name = match key {
                ObjectKey::Ident(id) => id.as_str(),
                ObjectKey::Expression(expr) => match unparen(expr) {
                    Expression::String(text) => text.value().as_str(),
                    _ => return Err(COMPUTED),
                },
            };
            let at = self.mark(key);
            self.setting(&mut fields, parent, name, item.expr(), at)?;
        }
        self.finish(fields)
    }

    /// One setting. An object (or a list of objects) assigned to a name that is not a map of
    /// user keys is a block written in attribute syntax and is read as that block.
    fn setting(
        &mut self,
        fields: &mut Fields,
        parent: &str,
        name: &str,
        value: &Expression,
        at: Mark,
    ) -> Result<(), Unchecked> {
        self.path.push(name.to_owned());
        let result = self.setting_at(fields, parent, name, value, at);
        self.path.pop();
        result
    }

    fn setting_at(
        &mut self,
        fields: &mut Fields,
        parent: &str,
        name: &str,
        value: &Expression,
        at: Mark,
    ) -> Result<(), Unchecked> {
        if !MAP_SETTINGS.contains(&name) {
            match unparen(value) {
                Expression::Object(object) => {
                    let inner = self.object(object, name)?;
                    let value = self.push(Node::Map(inner), at);
                    return self.block(fields, parent, name, value, at);
                }
                Expression::Array(items)
                    if !items.is_empty()
                        && items
                            .iter()
                            .all(|item| matches!(unparen(item), Expression::Object(_))) =>
                {
                    for item in items.iter() {
                        let Expression::Object(object) = unparen(item) else {
                            unreachable!("checked above")
                        };
                        let at = self.mark(item);
                        let inner = self.object(object, name)?;
                        let value = self.push(Node::Map(inner), at);
                        self.block(fields, parent, name, value, at)?;
                    }
                    return Ok(());
                }
                _ => {}
            }
        }
        if let Some(value) = self.value(value)? {
            let key = self.scalar(&manifest_name(name), at);
            fields.entries.push((key, value));
        }
        Ok(())
    }

    // The provider's RBAC subject schema supplies "default" for an omitted
    // namespace. A raw ClusterRoleBinding has no such default.
    fn default_subject_namespace(&mut self, subject: usize, at: Mark) {
        let Node::Map(fields) = &self.nodes[subject].0 else {
            return;
        };
        if let Some(&(_, ns)) = fields.iter().find(
            |&&(key, _)| matches!(&self.nodes[key].0, Node::Scalar(name) if name == "namespace"),
        ) {
            if self.nulls.remove(&ns) {
                self.nodes[ns].0 = Node::Scalar("default".to_owned());
            }
            return;
        }
        let pair = self.pair("namespace", "default", at);
        if let Node::Map(fields) = &mut self.nodes[subject].0 {
            fields.push(pair);
        }
    }

    fn block(
        &mut self,
        fields: &mut Fields,
        parent: &str,
        name: &str,
        value: usize,
        at: Mark,
    ) -> Result<(), Unchecked> {
        if parent == "kubernetes_cluster_role_binding" && name == "subject" {
            self.default_subject_namespace(value, at);
        }
        if let Some(list) = list_field(parent, name) {
            match fields.lists.iter_mut().find(|(field, ..)| *field == list) {
                Some((_, items, _)) => items.push(value),
                None => fields.lists.push((list, vec![value], at)),
            }
        } else {
            if !fields.seen.insert(name.to_owned()) {
                return Err((static_name(name), "expected at most one block"));
            }
            let key = self.scalar(&manifest_name(name), at);
            fields.entries.push((key, value));
        }
        Ok(())
    }

    fn finish(&mut self, fields: Fields) -> Result<Vec<(usize, usize)>, Unchecked> {
        let Fields {
            mut entries, lists, ..
        } = fields;
        for (field, items, at) in lists {
            let key = self.scalar(field, at);
            let value = self.push(Node::Seq(items), at);
            entries.push((key, value));
        }
        // A provider block and attribute that map to the same manifest field cannot both be read.
        let mut names = HashSet::new();
        for &(key, _) in &entries {
            if let Node::Scalar(name) = &self.nodes[key].0 {
                if !names.insert(name.clone()) {
                    return Err(("block", "a setting is written more than once"));
                }
            }
        }
        Ok(entries)
    }

    /// A literal value. A computed value leaves the whole object unchecked, because a rule
    /// could read it, unless `COMPUTED_OK` lists its setting; such a setting is left out.
    fn value(&mut self, value: &Expression) -> Result<Option<usize>, Unchecked> {
        let at = self.mark(value);
        let node = match unparen(value) {
            Expression::Null(_) => {
                let node = self.scalar("", at);
                self.nulls.insert(node);
                return Ok(Some(node));
            }
            Expression::Bool(flag) => Node::Scalar(flag.value().to_string()),
            Expression::Number(number) => Node::Scalar(number.value().to_string()),
            Expression::String(text) => Node::Scalar(text.value().clone()),
            Expression::Array(items) => {
                let mut nodes = Vec::new();
                for item in items.iter() {
                    nodes.push(self.value(item)?.ok_or(COMPUTED)?);
                }
                Node::Seq(nodes)
            }
            Expression::Object(object) => {
                let mut entries = Vec::new();
                for (key, item) in object.iter() {
                    let name = match key {
                        ObjectKey::Ident(id) => id.as_str().to_owned(),
                        ObjectKey::Expression(expr) => match unparen(expr) {
                            Expression::String(text) => text.value().clone(),
                            _ => return Err(COMPUTED),
                        },
                    };
                    if self.path.last().is_some_and(|p| p == "annotations") {
                        if let Some(container) = PER_CONTAINER
                            .iter()
                            .find_map(|prefix| name.strip_prefix(prefix))
                        {
                            self.candidates.insert(container.to_owned());
                        }
                    }
                    self.path.push(name.clone());
                    let item = self.value(item.expr());
                    self.path.pop();
                    if let Some(item) = item? {
                        let key = self.scalar(&name, self.mark(key));
                        entries.push((key, item));
                    }
                }
                Node::Map(entries)
            }
            _ => {
                return match computed_ok(&self.path) {
                    Some(Computed::Unread) => Ok(None),
                    Some(Computed::ContainerName) => {
                        let node = self.push(Node::Seq(Vec::new()), at);
                        self.names.push((node, at.0));
                        Ok(Some(node))
                    }
                    Some(Computed::Read(setting)) => {
                        self.computed.push((at.0, setting));
                        Ok(None)
                    }
                    None => Err(COMPUTED),
                }
            }
        };
        Ok(Some(self.push(node, at)))
    }
}

/// Map and list fields of one block, gathered before they become manifest entries.
#[derive(Default)]
struct Fields {
    entries: Vec<(usize, usize)>,
    lists: Vec<(&'static str, Vec<usize>, Mark)>,
    seen: HashSet<String>,
}

const COMPUTED: Unchecked = ("value", "expected literal values");

/// What leaving out a computed setting does to the result.
#[derive(Clone, Copy)]
enum Computed {
    /// No rule's result depends on the setting being present (checked in `k8s.rs`).
    Unread,
    /// A rule reads it, but only to report a finding when it is present: the object is still
    /// checked, and the setting gets its own unchecked row.
    Read(&'static str),
    /// A container's name: only per-container annotations (`PER_CONTAINER`) read it, so the
    /// object is checked once for each name they give (see `check`).
    ContainerName,
}

/// Annotation key prefixes that set AppArmor or seccomp for the container named after them.
const PER_CONTAINER: [&str; 2] = [
    "container.apparmor.security.beta.kubernetes.io/",
    "container.seccomp.security.alpha.kubernetes.io/",
];

/// Settings (Terraform names, `*` for any one name) whose value may be computed. A pattern that
/// starts with `/` is matched from the resource; others match the end of the setting's path.
const COMPUTED_OK: [(&[&str], Computed); 28] = [
    (&["/", "metadata", "name"], Computed::Unread),
    (&["/", "metadata", "namespace"], Computed::Read("namespace")),
    (&["metadata", "labels"], Computed::Unread),
    (&["metadata", "labels", "*"], Computed::Unread),
    (&["/", "spec", "selector"], Computed::Unread),
    (&["/", "spec", "selector", "*"], Computed::Unread),
    (&["selector", "match_labels"], Computed::Unread),
    (&["selector", "match_labels", "*"], Computed::Unread),
    (&["spec", "service_account_name"], Computed::Unread),
    (&["container", "name"], Computed::ContainerName),
    (&["init_container", "name"], Computed::ContainerName),
    (&["container", "image"], Computed::Read("image")),
    (&["init_container", "image"], Computed::Read("image")),
    (&["container", "env", "value"], Computed::Unread),
    (&["init_container", "env", "value"], Computed::Unread),
    (&["container", "port", "container_port"], Computed::Unread),
    (&["container", "port", "name"], Computed::Unread),
    (&["/", "spec", "port", "port"], Computed::Unread),
    (&["/", "spec", "port", "target_port"], Computed::Unread),
    (&["/", "spec", "port", "name"], Computed::Unread),
    (&["volume", "secret", "secret_name"], Computed::Unread),
    (&["volume", "config_map", "name"], Computed::Unread),
    (
        &["volume", "persistent_volume_claim", "claim_name"],
        Computed::Unread,
    ),
    (&["env", "value_from", "*", "name"], Computed::Unread),
    (&["env", "value_from", "*", "key"], Computed::Unread),
    (&["env_from", "*", "name"], Computed::Unread),
    (&["/", "secret", "name"], Computed::Unread),
    (&["/", "image_pull_secret", "name"], Computed::Unread),
];

fn computed_ok(path: &[String]) -> Option<Computed> {
    COMPUTED_OK.iter().find_map(|&(pattern, computed)| {
        let (anchored, pattern) = match pattern.split_first() {
            Some((&"/", rest)) => (true, rest),
            _ => (false, pattern),
        };
        let matches = |tail: &[String]| {
            tail.iter()
                .zip(pattern)
                .all(|(name, want)| *want == "*" || name == want)
        };
        let fits = if anchored {
            path.len() == pattern.len() && matches(path)
        } else {
            path.len() >= pattern.len() && matches(&path[path.len() - pattern.len()..])
        };
        fits.then_some(computed)
    })
}

/// Provider settings whose values are maps of user-chosen keys (`TypeMap`), kept verbatim.
const MAP_SETTINGS: [&str; 11] = [
    "labels",
    "annotations",
    "limits",
    "requests",
    "node_selector",
    "data",
    "binary_data",
    "string_data",
    "selector",
    "match_labels",
    "parameters",
];

fn manifest_name(name: &str) -> String {
    if let Some(&(_, renamed)) = RENAMED.iter().find(|(from, _)| *from == name) {
        return renamed.to_owned();
    }
    let mut out = String::with_capacity(name.len());
    let mut upper = false;
    for c in name.chars() {
        if c == '_' {
            upper = true;
        } else if upper {
            out.extend(c.to_uppercase());
            upper = false;
        } else {
            out.push(c);
        }
    }
    out
}

/// Unchecked rows name a setting with a static string; unknown names share one label.
fn static_name(name: &str) -> &'static str {
    LISTS
        .iter()
        .map(|(block, _)| *block)
        .chain([
            "metadata",
            "spec",
            "template",
            "security_context",
            "capabilities",
            "run_as_user",
            "run_as_group",
            "supplemental_groups",
            "fs_group",
            "se_linux",
            "range",
        ])
        .find(|known| *known == name)
        .unwrap_or("block")
}
