//! Knative embeds a PodSpec in a Revision, or in a revision/pod template. Its controllers
//! generate the pod labels and can supply secure defaults. Check only declared settings.

use super::{boolean, path, pod_settings, uid, Out};
use crate::scanner::yaml_tree::Tree;

pub(super) fn recognizes(api: &str, kind: &str) -> bool {
    matches!(
        (api.split_once('/').map(|(group, _)| group), kind),
        (
            Some("serving.knative.dev"),
            "Service" | "Configuration" | "Revision"
        ) | (Some("sources.knative.dev"), "ContainerSource")
    )
}

pub(super) fn check(out: &mut Out, root: usize, api: &str, kind: &str) {
    let tree = out.tree;
    if !matches!(api, "serving.knative.dev/v1" | "sources.knative.dev/v1") {
        out.unchecked(
            tree.mark(root),
            "This Knative version is not supported. Check the rendered pods.",
        );
        return;
    }
    let template = match kind {
        "Revision" => Some(root),
        _ => path(tree, root, &["spec", "template"]),
    };
    let Some((template, spec)) = template.and_then(|t| Some((t, tree.get(t, "spec")?))) else {
        out.unchecked(
            tree.mark(root),
            "The Knative workload has no readable pod specification.",
        );
        return;
    };
    if !valid_spec(tree, spec) {
        out.unchecked(
            tree.mark(spec),
            "The Knative pod settings could not be read. Check the rendered manifest.",
        );
        return;
    }
    pod_settings(out, root, spec, tree.get(template, "metadata"));
}

fn booleans(tree: &Tree, parent: usize, keys: &[&str]) -> bool {
    keys.iter().all(|key| {
        tree.get(parent, key)
            .is_none_or(|v| boolean(tree, Some(v)).is_some())
    })
}

fn literal(tree: &Tree, node: usize) -> bool {
    !tree.is_null(node)
        && tree.str(node).is_some_and(|s| {
            !s.trim().is_empty() && !s.contains("{{") && !s.contains("${") && !s.contains("$(")
        })
}

fn list(tree: &Tree, parent: usize, key: &str, valid: impl Fn(usize) -> bool) -> bool {
    tree.get(parent, key).is_none_or(|n| {
        tree.sequence(n)
            .is_some_and(|items| items.iter().copied().all(valid))
    })
}

fn context(tree: &Tree, owner: usize) -> bool {
    let Some(ctx) = tree.get(owner, "securityContext") else {
        return true;
    };
    tree.map(ctx).is_some()
        && booleans(
            tree,
            ctx,
            &[
                "privileged",
                "allowPrivilegeEscalation",
                "runAsNonRoot",
                "readOnlyRootFilesystem",
            ],
        )
        && tree
            .get(ctx, "runAsUser")
            .is_none_or(|n| tree.str(n).and_then(uid).is_some())
        && tree.get(ctx, "procMount").is_none_or(|n| literal(tree, n))
        && list(tree, ctx, "sysctls", |item| {
            tree.get(item, "name").is_some_and(|n| literal(tree, n))
        })
        && tree.get(ctx, "capabilities").is_none_or(|caps| {
            tree.map(caps).is_some()
                && ["add", "drop"]
                    .iter()
                    .all(|key| list(tree, caps, key, |v| literal(tree, v)))
        })
        && ["seccompProfile", "appArmorProfile"].iter().all(|key| {
            tree.get(ctx, key)
                .is_none_or(|p| tree.get(p, "type").is_some_and(|v| literal(tree, v)))
        })
}

fn valid_spec(tree: &Tree, spec: usize) -> bool {
    let container = |c| {
        tree.get(c, "image").is_some_and(|n| literal(tree, n))
            && context(tree, c)
            && ["command", "args"]
                .iter()
                .all(|key| list(tree, c, key, |n| !tree.is_null(n) && tree.str(n).is_some()))
            && list(tree, c, "ports", |port| {
                tree.map(port).is_some()
                    && tree
                        .get(port, "hostPort")
                        .is_none_or(|n| tree.str(n).is_some_and(|v| v.parse::<u16>().is_ok()))
            })
            && list(tree, c, "volumeMounts", |m| {
                tree.get(m, "mountPath").is_some_and(|n| literal(tree, n))
                    && booleans(tree, m, &["readOnly"])
            })
    };
    booleans(
        tree,
        spec,
        &[
            "hostNetwork",
            "hostPID",
            "hostIPC",
            "automountServiceAccountToken",
        ],
    ) && context(tree, spec)
        && tree
            .get(spec, "containers")
            .and_then(|v| tree.sequence(v))
            .is_some_and(|items| !items.is_empty() && items.iter().copied().all(container))
        && list(tree, spec, "initContainers", container)
        && list(tree, spec, "ephemeralContainers", container)
        && list(tree, spec, "volumes", |volume| {
            tree.map(volume).is_some()
                && tree
                    .get(volume, "hostPath")
                    .is_none_or(|h| tree.get(h, "path").is_some_and(|n| literal(tree, n)))
        })
}
