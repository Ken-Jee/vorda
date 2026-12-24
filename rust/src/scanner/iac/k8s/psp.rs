//! PodSecurityPolicy rules (`policy/v1beta1`, removed in Kubernetes 1.25 but still applied on
//! older clusters and still shipped in charts): a policy that admits privileged pods, host
//! namespaces, privilege escalation, extra capabilities, kept NET_RAW or writable host paths
//! lets every workload it covers do the same, so each is reported on the policy. Values that are
//! present but not a plain boolean or list (a template expression, say) are unchecked, never
//! clean.

use super::{boolean, last_line, Out, BASELINE};
use crate::scanner::yaml_tree::{Mark, Tree};

/// The rule ids and SARIF descriptions this module reports.
pub(in crate::scanner::iac) const RULES: [(&str, &str); 9] = [
    (
        "psp-privileged",
        "PodSecurityPolicy allows privileged containers",
    ),
    (
        "psp-host-namespaces",
        "PodSecurityPolicy allows host network, PID or IPC namespaces",
    ),
    (
        "psp-privilege-escalation",
        "PodSecurityPolicy allows privilege escalation",
    ),
    (
        "psp-capabilities",
        "PodSecurityPolicy allows or adds capabilities outside the baseline",
    ),
    (
        "psp-net-raw",
        "PodSecurityPolicy does not require dropping NET_RAW or ALL",
    ),
    (
        "psp-host-path",
        "PodSecurityPolicy allows writable or unrestricted hostPath volumes",
    ),
    (
        "psp-proc-mount",
        "PodSecurityPolicy allows unmasked access to /proc",
    ),
    (
        "psp-root",
        "PodSecurityPolicy admits root user or group IDs",
    ),
    (
        "psp-unsafe-sysctls",
        "PodSecurityPolicy allows sysctls outside the safe set",
    ),
];

/// The key node of `key` in the map `node`, so a finding about the key's value can point at the
/// line that names it.
fn key_of(tree: &Tree, node: usize, key: &str) -> Option<usize> {
    tree.map(node)?
        .iter()
        .find(|&&(k, _)| tree.str(k) == Some(key))
        .map(|&(k, _)| k)
}

/// A capability name as the API server compares it: upper case, `CAP_` prefix dropped.
fn capability(name: &str) -> String {
    let upper = name.trim().to_ascii_uppercase();
    upper.strip_prefix("CAP_").unwrap_or(&upper).to_string()
}

/// The strings of a list value, or `None` when the value is not a list of strings.
/// The strings of a list value, or `None` when the value is not a list of plain strings: a
/// non-string entry, or an entry holding a template expression (`{{ ... }}`, `${...}`) whose
/// rendered value is unknown, makes the whole list unreadable.
fn strings(tree: &Tree, node: usize) -> Option<Vec<(usize, &str)>> {
    tree.sequence(node)?
        .iter()
        .map(|&i| {
            tree.str(i)
                .filter(|s| !s.contains("{{") && !s.contains("${"))
                .map(|s| (i, s))
        })
        .collect()
}

pub(super) fn policy(out: &mut Out, root: usize) {
    let tree = out.tree;
    let (Some(spec_key), Some(spec)) = (key_of(tree, root, "spec"), tree.get(root, "spec")) else {
        out.unchecked(tree.mark(root), "PodSecurityPolicy has no spec");
        return;
    };
    if tree.map(spec).is_none() {
        out.unchecked(tree.mark(spec), "PodSecurityPolicy spec is not a map");
        return;
    }
    let spec_span = (tree.mark(spec_key), Some(last_line(tree, spec)));

    // A present setting that is not a boolean is unchecked; an absent one takes the default.
    let flag = |out: &mut Out, key: &'static str| -> Option<usize> {
        let value = tree.get(spec, key)?;
        match boolean(tree, Some(value)) {
            Some(true) => Some(value),
            Some(false) => None,
            None if tree.is_null(value) => None,
            None => {
                out.unchecked(
                    tree.mark(value),
                    "PodSecurityPolicy setting is not a boolean",
                );
                None
            }
        }
    };

    if let Some(v) = flag(out, "privileged") {
        out.add(
            tree.mark(v),
            None,
            "psp-privileged",
            "high",
            ("setting", "privileged"),
            messages::PRIVILEGED,
        );
    }
    for key in ["hostNetwork", "hostPID", "hostIPC"] {
        if let Some(v) = flag(out, key) {
            out.add(
                tree.mark(v),
                None,
                "psp-host-namespaces",
                "high",
                ("setting", key),
                messages::HOST_NAMESPACE,
            );
        }
    }
    // allowPrivilegeEscalation defaults to true when the policy leaves it out or sets null.
    match tree
        .get(spec, "allowPrivilegeEscalation")
        .filter(|&v| !tree.is_null(v))
    {
        None => out.add(
            spec_span.0,
            spec_span.1,
            "psp-privilege-escalation",
            "high",
            ("setting", "allowPrivilegeEscalation"),
            messages::ESCALATION_UNSET,
        ),
        Some(_) => {
            if let Some(v) = flag(out, "allowPrivilegeEscalation") {
                out.add(
                    tree.mark(v),
                    None,
                    "psp-privilege-escalation",
                    "high",
                    ("setting", "allowPrivilegeEscalation"),
                    messages::ESCALATION,
                );
            }
        }
    }
    capabilities(out, spec);
    net_raw(out, spec, spec_span);
    host_paths(out, spec, spec_span);
    if matches!(
        tree.get(root, "apiVersion").and_then(|n| tree.str(n)),
        Some("policy/v1beta1" | "extensions/v1beta1")
    ) {
        proc_mount(out, spec);
    }
    root_ids(out, spec);
    sysctls(out, spec);
}

/// An omitted, null or empty list permits only Default. Check the entire list before
/// reporting so an invalid entry cannot turn an unreadable policy into a finding.
fn proc_mount(out: &mut Out, spec: usize) {
    let tree = out.tree;
    const KEY: &str = "allowedProcMountTypes";
    let Some(node) = tree.get(spec, KEY).filter(|&n| !tree.is_null(n)) else {
        return;
    };
    let Some(types) = strings(tree, node).filter(|values| {
        values
            .iter()
            .all(|&(_, value)| matches!(value, "Default" | "Unmasked"))
    }) else {
        out.unchecked(
            tree.mark(node),
            "The allowed /proc mount types must be a list of Default or Unmasked values. Check the rendered policy.",
        );
        return;
    };
    if let Some(&(entry, _)) = types.iter().find(|&&(_, value)| value == "Unmasked") {
        out.add(
            tree.mark(entry),
            None,
            "psp-proc-mount",
            "high",
            ("setting", KEY),
            "This policy lets containers request access to hidden parts of /proc. That can expose sensitive details about the host. Remove Unmasked from the list of allowed mount types.",
        );
    }
}

/// `psp-capabilities`: `allowedCapabilities` or `defaultAddCapabilities` naming `*` or a
/// capability outside the Pod Security Standards baseline. One finding per list, at the first
/// such entry.
fn capabilities(out: &mut Out, spec: usize) {
    let tree = out.tree;
    for key in ["allowedCapabilities", "defaultAddCapabilities"] {
        let Some(list) = tree.get(spec, key) else {
            continue;
        };
        if tree.is_null(list) {
            continue;
        }
        let Some(names) = strings(tree, list) else {
            out.unchecked(
                tree.mark(list),
                "PodSecurityPolicy capability list is not a list of names",
            );
            continue;
        };
        // `*` and `ALL` are not in the baseline either, so they are reported too.
        let extra = names
            .iter()
            .find(|(_, name)| !BASELINE.contains(&capability(name).as_str()));
        if let Some(&(node, name)) = extra {
            out.add(
                tree.mark(node),
                None,
                "psp-capabilities",
                "high",
                ("capability", name),
                messages::CAPABILITY,
            );
        }
    }
}

/// `psp-net-raw`: `requiredDropCapabilities` without `ALL` or `NET_RAW`, so pods keep the
/// runtime's default NET_RAW (raw sockets, used for spoofing on the pod network). Not reported
/// when the policy itself lets pods add NET_RAW back, since `psp-capabilities` covers that.
fn net_raw(out: &mut Out, spec: usize, spec_span: (Mark, Option<u64>)) {
    let tree = out.tree;
    let (mark, end) = match tree.get(spec, "requiredDropCapabilities") {
        None => spec_span,
        Some(list) if tree.is_null(list) => spec_span,
        Some(list) => {
            let Some(names) = strings(tree, list) else {
                out.unchecked(
                    tree.mark(list),
                    "PodSecurityPolicy requiredDropCapabilities is not a list of names",
                );
                return;
            };
            if names
                .iter()
                .any(|(_, n)| matches!(capability(n).as_str(), "ALL" | "NET_RAW"))
            {
                return;
            }
            let key = key_of(tree, spec, "requiredDropCapabilities").unwrap_or(list);
            (tree.mark(key), Some(last_line(tree, list)))
        }
    };
    out.add(
        mark,
        end,
        "psp-net-raw",
        "medium",
        ("setting", "requiredDropCapabilities"),
        messages::NET_RAW,
    );
}

/// `psp-host-path`: an `allowedHostPaths` entry that is not `readOnly: true` (the policy itself
/// grants write access to that host path), or a policy whose `volumes` allows `hostPath` (or
/// `*`) with `allowedHostPaths` missing, null or empty, so any host path can be mounted. A policy that allows no
/// hostPath volumes and lists no host paths is not reported.
fn host_paths(out: &mut Out, spec: usize, spec_span: (Mark, Option<u64>)) {
    let tree = out.tree;
    // An empty allowedHostPaths list, like a missing or null one, allows every host path.
    let allowed = tree
        .get(spec, "allowedHostPaths")
        .filter(|&l| !tree.is_null(l))
        .filter(|&l| tree.sequence(l).is_none_or(|e| !e.is_empty()));
    let Some(list) = allowed else {
        let Some(volumes) = tree.get(spec, "volumes").filter(|&v| !tree.is_null(v)) else {
            return;
        };
        let Some(types) = strings(tree, volumes) else {
            out.unchecked(
                tree.mark(volumes),
                "PodSecurityPolicy volumes is not a list of names",
            );
            return;
        };
        if types
            .iter()
            .any(|(_, t)| matches!(t.trim(), "*" | "hostPath"))
        {
            out.add(
                spec_span.0,
                spec_span.1,
                "psp-host-path",
                "high",
                ("setting", "allowedHostPaths"),
                messages::HOST_PATH_ANY,
            );
        }
        return;
    };
    let Some(entries) = tree.sequence(list) else {
        out.unchecked(
            tree.mark(list),
            "PodSecurityPolicy allowedHostPaths is not a list",
        );
        return;
    };
    for &entry in entries {
        if tree.map(entry).is_none() {
            out.unchecked(
                tree.mark(entry),
                "PodSecurityPolicy allowedHostPaths entry is not a map",
            );
            continue;
        }
        let prefix = tree
            .get(entry, "pathPrefix")
            .and_then(|p| tree.str(p))
            .unwrap_or("");
        let mark = match tree.get(entry, "readOnly") {
            None => tree.mark(entry),
            Some(v) if tree.is_null(v) => tree.mark(entry),
            Some(v) => match boolean(tree, Some(v)) {
                Some(true) => continue,
                Some(false) => tree.mark(v),
                None => {
                    out.unchecked(tree.mark(v), "PodSecurityPolicy readOnly is not a boolean");
                    continue;
                }
            },
        };
        out.add(
            mark,
            None,
            "psp-host-path",
            "high",
            (
                "host_path",
                if prefix.is_empty() { "(any)" } else { prefix },
            ),
            messages::HOST_PATH_WRITABLE,
        );
    }
}

/// `psp-root`: `runAsUser` (medium), `supplementalGroups` or `fsGroup` (low) that admit ID 0:
/// rule `RunAsAny`, or `MustRunAs`/`MayRunAs` with a range starting at 0. `MustRunAsNonRoot` and
/// ranges above 0 are clean; a strategy left out is not reported (the API server rejects a
/// policy without one), and one not written as a plain rule and integer ranges is unchecked.
fn root_ids(out: &mut Out, spec: usize) {
    let tree = out.tree;
    for (key, severity, message) in [
        ("runAsUser", "medium", messages::ROOT_USER),
        ("supplementalGroups", "low", messages::ROOT_GROUP),
        ("fsGroup", "low", messages::ROOT_GROUP),
    ] {
        let Some(strategy) = tree.get(spec, key) else {
            continue;
        };
        let Some(rule) = tree.get(strategy, "rule") else {
            out.unchecked(
                tree.mark(strategy),
                "PodSecurityPolicy ID strategy has no rule",
            );
            continue;
        };
        match tree.str(rule) {
            Some("MustRunAsNonRoot") => continue,
            Some("RunAsAny") => {}
            Some("MustRunAs" | "MayRunAs") => {
                let ranges = tree.get(strategy, "ranges").and_then(|r| tree.sequence(r));
                let Some(ranges) = ranges else {
                    // MustRunAs and MayRunAs need at least one range.
                    out.unchecked(
                        tree.mark(strategy),
                        "PodSecurityPolicy ID strategy has no ranges",
                    );
                    continue;
                };
                let mut zero = false;
                let mut unknown = false;
                for &range in ranges {
                    match tree
                        .get(range, "min")
                        .and_then(|m| tree.str(m))
                        .map(str::parse::<u64>)
                    {
                        Some(Ok(0)) => zero = true,
                        Some(Ok(_)) => {}
                        _ => unknown = true,
                    }
                }
                match (zero, unknown) {
                    (true, _) => {}
                    (false, true) => {
                        out.unchecked(
                            tree.mark(strategy),
                            "PodSecurityPolicy ID range is not an integer",
                        );
                        continue;
                    }
                    (false, false) => continue,
                }
            }
            _ => {
                out.unchecked(
                    tree.mark(rule),
                    "PodSecurityPolicy ID rule is not recognised",
                );
                continue;
            }
        }
        // Reported at the strategy's key, spanning its rule and ranges.
        let key_node = key_of(tree, spec, key).unwrap_or(strategy);
        out.add(
            tree.mark(key_node),
            Some(last_line(tree, strategy)),
            "psp-root",
            severity,
            ("setting", key),
            message,
        );
    }
}

/// Whether a sysctl name or `allowedUnsafeSysctls` pattern (`kernel.msg*`, `*`) stays inside
/// the safe set: only an exact safe name does.
fn safe_sysctl(name: &str) -> bool {
    super::safe_sysctl(name.trim())
}

/// `psp-unsafe-sysctls`: an `allowedUnsafeSysctls` entry outside the safe set (any pattern with
/// `*` counts). Reported once, at the key, showing the first such entry.
fn sysctls(out: &mut Out, spec: usize) {
    let tree = out.tree;
    let Some(list) = tree
        .get(spec, "allowedUnsafeSysctls")
        .filter(|&l| !tree.is_null(l))
    else {
        return;
    };
    let Some(names) = strings(tree, list) else {
        out.unchecked(
            tree.mark(list),
            "PodSecurityPolicy allowedUnsafeSysctls is not a list of names",
        );
        return;
    };
    if let Some(&(_, name)) = names.iter().find(|(_, n)| !safe_sysctl(n)) {
        let key = key_of(tree, spec, "allowedUnsafeSysctls").unwrap_or(list);
        out.add(
            tree.mark(key),
            Some(last_line(tree, list)),
            "psp-unsafe-sysctls",
            "high",
            ("sysctl", name),
            messages::SYSCTL,
        );
    }
}

pub(super) mod messages {
    pub const PRIVILEGED: &str = "The PodSecurityPolicy allows privileged containers, which have nearly full access to the host. Set privileged: false.";
    pub const HOST_NAMESPACE: &str = "The PodSecurityPolicy lets pods share a host namespace, exposing host processes, IPC or network traffic. Set it to false.";
    pub const ESCALATION_UNSET: &str = "The PodSecurityPolicy does not set allowPrivilegeEscalation, which defaults to true, so a child process can gain more privileges than its parent. Set allowPrivilegeEscalation: false.";
    pub const ESCALATION: &str = "The PodSecurityPolicy allows privilege escalation, so a child process can gain more privileges than its parent. Set allowPrivilegeEscalation: false.";
    pub const CAPABILITY: &str = "The PodSecurityPolicy lets pods add a Linux capability outside the baseline set (or any capability). Remove it unless the pods must have it.";
    pub const NET_RAW: &str = "The PodSecurityPolicy does not require dropping NET_RAW, so pods keep raw sockets, which allow spoofing on the pod network. Add ALL or NET_RAW to requiredDropCapabilities.";
    pub const HOST_PATH_ANY: &str = "The PodSecurityPolicy allows hostPath volumes without allowedHostPaths, so pods can mount any host folder. List the allowed path prefixes with readOnly: true.";
    pub const ROOT_USER: &str = "The PodSecurityPolicy admits containers running as root (user ID 0). Set runAsUser.rule: MustRunAsNonRoot, or MustRunAs with ranges starting above 0.";
    pub const ROOT_GROUP: &str = "The PodSecurityPolicy admits the root group (group ID 0), which can read and write files owned by that group. Use MustRunAs with ranges starting above 0.";
    pub const SYSCTL: &str = "The PodSecurityPolicy lets pods set sysctls outside the safe set, which can change kernel settings for the whole node. Remove allowedUnsafeSysctls or list only safe names.";
    pub const HOST_PATH_WRITABLE: &str = "The PodSecurityPolicy allows this host path to be mounted writable. Set readOnly: true on the allowedHostPaths entry.";
}
