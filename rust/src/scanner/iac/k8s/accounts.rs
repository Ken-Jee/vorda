//! Check the account and the binding where they are declared. A pod can override the
//! account's token setting. A binding alone does not show which permissions a role grants.
use super::{boolean, Out};
use crate::scanner::yaml_tree::Tree;

pub(super) fn account(out: &mut Out, root: usize) {
    let tree = out.tree;
    const KEY: &str = "automountServiceAccountToken";
    let Some(value) = tree.get(root, KEY).filter(|&n| !tree.is_null(n)) else {
        return;
    };
    match boolean(tree, Some(value)) {
        Some(true) => out.add(
            tree.mark(value),
            None,
            "service-account-token",
            "low",
            ("setting", KEY),
            "This account gives pods an access token unless they override the setting. An app could use the token to act as this account. Turn off automatic token mounting and enable it only on pods that need it.",
        ),
        Some(false) => {}
        None => out.unchecked(
            tree.mark(value),
            "The account's token setting is not a readable boolean. Check the rendered account.",
        ),
    }
}

fn literal(tree: &Tree, node: usize) -> Result<&str, usize> {
    tree.str(node)
        .filter(|s| !tree.is_null(node) && !s.contains("{{") && !s.contains('$'))
        .ok_or(node)
}

// A bare Helm expression such as {{ .Release.Namespace }} parses as a YAML
// mapping. Accept it as a placeholder while keeping invalid lists and maps unchecked.
fn name_or_template(tree: &Tree, node: usize) -> Result<&str, usize> {
    if tree.is_null(node) {
        // ytt writes the value as a comment, which YAML reads as null.
        let text = tree.line_from(tree.mark(tree.resolve(node).0)).trim_start();
        return match text.strip_prefix("#@") {
            Some(expression) if !expression.trim().is_empty() => Ok(text),
            _ => Err(node),
        };
    }
    if let Some(text) = tree.str(node) {
        return Ok(text);
    }
    if tree.map(node).is_some() {
        let text = tree.line_from(tree.mark(tree.resolve(node).0));
        if text.starts_with("{{") {
            return Ok(text);
        }
    }
    Err(node)
}

/// A RoleBinding can use its own namespace. A ClusterRoleBinding must name one.
fn default_subject(tree: &Tree, subject: usize, cluster: bool) -> Result<Option<usize>, usize> {
    let kind = tree.get(subject, "kind").ok_or(subject)?;
    match tree.str(kind) {
        Some("ServiceAccount") => {}
        Some("User" | "Group") => return Ok(None),
        _ => return Err(kind),
    }
    let name = tree.get(subject, "name").ok_or(subject)?;
    // Only a literal name establishes that this is the default account.
    match name_or_template(tree, name)? {
        "default" => {}
        "" => return Err(name),
        _ => return Ok(None),
    }
    let set = |key| tree.get(subject, key).filter(|&n| !tree.is_null(n));
    if let Some(group) = set("apiGroup") {
        if !literal(tree, group)?.is_empty() {
            return Err(group);
        }
    }
    // Any namespace gives the same answer, so a templated one does not hide the account.
    let namespace = match tree.get(subject, "namespace") {
        Some(n) if tree.is_null(n) => name_or_template(tree, n).unwrap_or_default(),
        Some(n) => name_or_template(tree, n)?,
        None => "",
    };
    if cluster && namespace.is_empty() {
        return Err(subject);
    }
    Ok(Some(name))
}

// A role reference defaults to the RBAC API group. Only a namespaced binding
// can point to a Role. Its permissions may be declared in another file.
fn role_ref(tree: &Tree, root: usize, cluster: bool) -> Result<(), usize> {
    let role = tree.get(root, "roleRef").ok_or(root)?;
    let kind = tree.get(role, "kind").ok_or(role)?;
    match tree.str(kind) {
        Some("ClusterRole") => {}
        Some("Role") if !cluster => {}
        _ => return Err(kind),
    }
    if let Some(group) = tree.get(role, "apiGroup") {
        if !matches!(literal(tree, group)?, "" | "rbac.authorization.k8s.io") {
            return Err(group);
        }
    }
    let name = tree.get(role, "name").ok_or(role)?;
    // The binding grants a role even when its name comes from a template.
    if name_or_template(tree, name)?.trim().is_empty() {
        return Err(name);
    }
    Ok(())
}

pub(super) fn binding(out: &mut Out, root: usize, cluster: bool) {
    let tree = out.tree;
    let Some(subjects) = tree.get(root, "subjects").filter(|&n| !tree.is_null(n)) else {
        return;
    };
    let Some(entries) = tree.sequence(subjects) else {
        out.unchecked(
            tree.mark(subjects),
            "The binding's subjects are not a list. Check the rendered binding.",
        );
        return;
    };
    let role = role_ref(tree, root, cluster);
    for &subject in entries {
        if tree.spent() {
            break;
        }
        match (default_subject(tree, subject, cluster), role) {
            (Ok(Some(_)), Err(node)) => {
                out.unchecked(
                    tree.mark(node),
                    "Could not read the role assigned to the default account. Check the binding's roleRef.",
                );
                return;
            }
            (Ok(Some(name)), Ok(())) => out.add(
                tree.mark(name),
                None,
                "default-account-binding",
                "medium",
                ("subject", "default"),
                "This role is assigned to a namespace's default account. Pods that do not choose an account could inherit its permissions. Assign the role to a dedicated service account instead.",
            ),
            (Ok(None), _) => {}
            (Err(n), _) => out.unchecked(
                tree.mark(n),
                "Could not tell which account the binding names. Check its rendered subjects.",
            ),
        }
    }
}
