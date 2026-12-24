//! Helm 2's installer put the same labels on Tiller's Service, its selector and its
//! Deployment's pods. The manifest can identify the component, not its live permissions.

use super::{path, Out};
use crate::scanner::yaml_tree::{Mark, Tree};

type Span = (Mark, Mark);

fn literal(tree: &Tree, node: usize) -> Result<&str, usize> {
    tree.str(node)
        .filter(|s| {
            !tree.is_null(node) && !s.contains("{{") && !s.contains("${") && !s.contains("$(")
        })
        .ok_or(node)
}

/// Only the installer labels matter. A known mismatch rules out Tiller even
/// when another key or value has not been rendered yet.
fn labels(tree: &Tree, node: usize) -> Result<Option<Span>, usize> {
    let mut app = None;
    let mut name = None;
    let mut unresolved = None;
    let (mut present, mut open_key) = (0, false);
    for &(k, v) in tree.map(node).ok_or(node)? {
        let (field, expected) = match literal(tree, k) {
            Ok("app") => (&mut app, "helm"),
            Ok("name") => (&mut name, "tiller"),
            Ok(_) => continue,
            Err(key) => {
                unresolved.get_or_insert(key);
                open_key = true;
                continue;
            }
        };
        present += 1;
        match literal(tree, v) {
            Ok(value) if value == expected => *field = Some(v),
            Ok(_) => return Ok(None),
            Err(value) => {
                unresolved.get_or_insert(value);
            }
        }
    }
    let Some((a, n)) = app.zip(name) else {
        // An absent label can only appear through a key that is not rendered yet.
        if present < 2 && !open_key {
            return Ok(None);
        }
        return unresolved.map_or(Ok(None), Err);
    };
    // Point at the alias on the object when the labels are defined elsewhere.
    if let (_, Some(mark)) = tree.resolve(node) {
        return Ok(Some((mark, mark)));
    }
    let (a, n) = (tree.mark(a), tree.mark(n));
    Ok(Some((a.min(n), a.max(n))))
}

fn identify(tree: &Tree, root: usize, service: bool) -> Result<Option<Span>, usize> {
    let Some(meta) = tree.get(root, "metadata") else {
        return Ok(None);
    };
    let name = tree.get(meta, "name");
    let identity = if let Some(n) = name.filter(|&n| tree.str(n) == Some("tiller-deploy")) {
        (tree.mark(n), tree.mark(n))
    } else if let Some(l) = tree.get(meta, "labels").filter(|&n| !tree.is_null(n)) {
        let Some(pair) = labels(tree, l)? else {
            return Ok(None);
        };
        pair
    } else {
        return Ok(None);
    };
    let spec = tree.get(root, "spec").ok_or(root)?;
    tree.map(spec).ok_or(spec)?;
    let target = if service {
        if let Some(t) = tree.get(spec, "type") {
            match literal(tree, t)? {
                "ExternalName" => return Ok(None),
                "ClusterIP" | "NodePort" | "LoadBalancer" | "" => {}
                _ => return Err(t),
            }
        }
        tree.get(spec, "selector")
    } else {
        path(tree, spec, &["template", "metadata", "labels"])
    };
    let Some(target) = target.filter(|&n| !tree.is_null(n)) else {
        return Ok(None);
    };
    Ok(labels(tree, target)?.map(|(first, last)| (identity.0.min(first), identity.1.max(last))))
}

pub(super) fn check(out: &mut Out, root: usize, api: &str, kind: &str) {
    let service = match (api, kind) {
        ("v1", "Service") => true,
        ("apps/v1" | "apps/v1beta1" | "apps/v1beta2" | "extensions/v1beta1", "Deployment") => false,
        _ => return,
    };
    let tree = out.tree;
    match identify(tree, root, service) {
        Ok(Some((first, last))) => {
            out.add(
                first, Some(last.0), "helm-tiller", "high",
                ("setting", if service { "spec.selector" } else { "spec.template.metadata.labels" }),
                "This manifest matches Helm 2's Tiller server. Anyone who can send it commands could make changes with its permissions. Move to a supported Helm version, then remove the old Tiller resources.",
            );
        }
        Ok(None) => {}
        Err(n) => out.unchecked(tree.mark(n), "Could not check the labels or settings for Helm 2's Tiller. Scan the rendered manifest."),
    }
}
