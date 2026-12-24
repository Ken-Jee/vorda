//! In an API server encryption configuration the first matching rule selects the providers for
//! new writes. Only the first provider writes. The others can read older entries.
use super::Out;
use crate::scanner::yaml_tree::Tree;
use std::collections::HashSet;

fn valid_selector(resource: &str, group: &str) -> bool {
    let plain = |text: &str| {
        !text.is_empty()
            && text
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    };
    match group {
        "*" => resource == "*",
        "events.k8s.io" | "extensions" => false,
        "" => resource == "*" || plain(resource),
        _ => (resource == "*" || plain(resource)) && group.split('.').all(plain),
    }
}

// A wildcard masks later entries in its group. Exact selectors may repeat
// across entries, but within a single list selectors must be disjoint.
fn selects_secrets<'a>(
    tree: &'a Tree,
    entry: usize,
    wildcards: &mut HashSet<&'a str>,
) -> Result<bool, usize> {
    let targets = tree.get(entry, "resources").ok_or(entry)?;
    let items = tree
        .sequence(targets)
        .filter(|s| !s.is_empty())
        .ok_or(targets)?;
    let mut seen = HashSet::new();
    let mut matches = false;
    for &item in items {
        let value = tree.str(item).filter(|_| !tree.is_null(item)).ok_or(item)?;
        let (resource, group) = value.split_once('.').unwrap_or((value, ""));
        if matches!(
            value,
            "*" | "apiserveripinfo" | "serviceipallocations" | "servicenodeportallocations"
        ) || !valid_selector(resource, group)
            || wildcards.contains("*")
            || wildcards.contains(group)
            || !seen.insert((resource, group))
            || (group == "*" && items.len() != 1)
        {
            return Err(item);
        }
        if resource == "*" {
            wildcards.insert(group);
        }
        matches |= matches!((resource, group), ("secrets" | "*", "") | ("*", "*"));
    }
    if seen
        .iter()
        .any(|&(name, group)| name != "*" && wildcards.contains(group))
    {
        return Err(targets);
    }
    Ok(matches)
}

// Only check for required, nonempty scalars. Never parse or report key material.
fn required_fields(tree: &Tree, parent: usize, fields: [&str; 2]) -> Result<(), usize> {
    for field in fields {
        let node = tree.get(parent, field).ok_or(parent)?;
        if tree.is_null(node) || tree.str(node).is_none_or(str::is_empty) {
            return Err(node);
        }
    }
    Ok(())
}

/// Read only provider names and shape. Key material must never enter a finding.
fn identity_first(tree: &Tree, entry: usize) -> Result<Option<usize>, usize> {
    let node = tree.get(entry, "providers").ok_or(entry)?;
    let list = tree.sequence(node).filter(|s| !s.is_empty()).ok_or(node)?;
    let mut identity = None;
    for (index, &provider) in list.iter().enumerate() {
        let &[(key, value)] = tree.map(provider).ok_or(provider)? else {
            return Err(provider);
        };
        let options = tree.map(value).ok_or(provider)?;
        match tree.str(key) {
            Some("identity") if options.is_empty() => {
                if index == 0 {
                    identity = Some(provider);
                }
            }
            Some("aescbc" | "aesgcm" | "secretbox") => {
                let keys = tree.get(value, "keys").ok_or(value)?;
                let entries = tree.sequence(keys).filter(|s| !s.is_empty()).ok_or(keys)?;
                for &entry in entries {
                    required_fields(tree, entry, ["name", "secret"])?;
                }
            }
            Some("kms") => required_fields(tree, value, ["name", "endpoint"])?,
            _ => return Err(provider),
        }
    }
    Ok(identity)
}

fn plain_secret_writes(tree: &Tree, root: usize) -> Result<Option<usize>, usize> {
    let node = tree.get(root, "resources").ok_or(root)?;
    let rules = tree.sequence(node).filter(|s| !s.is_empty()).ok_or(node)?;
    let mut wildcards = HashSet::new();
    let mut writer = None;
    for &entry in rules {
        if !selects_secrets(tree, entry, &mut wildcards)? {
            continue;
        }
        let identity = identity_first(tree, entry)?;
        if writer.is_none() {
            // Repeated resource entries add readers after the original writer.
            writer = Some(identity);
        }
    }
    Ok(writer.flatten())
}

pub(super) fn check(out: &mut Out, root: usize) {
    let tree = out.tree;
    match plain_secret_writes(tree, root) {
        Ok(Some(provider)) => out.add(
            tree.mark(provider),
            None,
            "unencrypted-secrets",
            "high",
            ("setting", "identity"),
            "This configuration writes new Kubernetes Secrets without encryption. Anyone who can read the stored records could see their values. Put an encryption provider first and keep older providers available for reading existing data.",
        ),
        Ok(None) => {}
        Err(node) => out.unchecked(
            tree.mark(node),
            "Could not determine how new Secrets are stored. Check the resource lists and provider order in the rendered configuration.",
        ),
    }
}
