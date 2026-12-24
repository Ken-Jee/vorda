//! Only the declared kubelet configuration is visible. A process flag can
//! supply the CA separately, and webhook authentication can coexist with it.
use super::{boolean, Out};
use crate::scanner::yaml_tree::Tree;

fn literal(tree: &Tree, node: usize) -> Result<&str, usize> {
    tree.str(node)
        .filter(|s| !tree.is_null(node) && !s.contains("{{") && !s.contains('$'))
        .ok_or(node)
}

fn field(tree: &Tree, node: usize, key: &str) -> Result<Option<usize>, usize> {
    let mut found = None;
    for &(name, value) in tree.map(node).ok_or(node)? {
        let text = literal(tree, name)?;
        if text == key {
            found = Some(value);
        } else if text.eq_ignore_ascii_case(key) {
            return Err(name);
        }
    }
    Ok(found)
}

/// A missing path belongs to the configuration. An explicitly empty path
/// belongs to the field itself. A malformed parent is neither.
fn missing(tree: &Tree, root: usize) -> Result<Option<usize>, usize> {
    if let Some(server) = field(tree, root, "enableServer")? {
        if !boolean(tree, Some(server)).ok_or(server)? {
            return Ok(None);
        }
    }
    let mut node = root;
    for key in ["authentication", "x509", "clientCAFile"] {
        let Some(child) = field(tree, node, key)? else {
            return Ok(Some(tree.get(root, "kind").unwrap_or(root)));
        };
        node = child;
    }
    Ok(literal(tree, node)?.is_empty().then_some(node))
}

pub(super) fn check(out: &mut Out, root: usize, kubeadm: bool) {
    let tree = out.tree;
    match missing(tree, root) {
        Ok(Some(_)) if kubeadm => {}
        Ok(Some(node)) => out.add(
            tree.mark(node),
            None,
            "kubelet-client-ca",
            "low",
            ("setting", "authentication.x509.clientCAFile"),
            "This kubelet configuration names no trusted certificate authority for client certificates. If you use client certificates, set authentication.x509.clientCAFile or supply --client-ca-file when starting the kubelet.",
        ),
        Ok(None) => {}
        Err(node) => out.unchecked(
            tree.mark(node),
            "Could not check the kubelet's trusted client certificates. Check enableServer and authentication.x509.clientCAFile in the rendered configuration.",
        ),
    }
}
