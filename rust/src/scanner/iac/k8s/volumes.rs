//! A hostPath on a PersistentVolume grants potential access. The claim and the pod that
//! eventually mounts it can live in other files, or need not exist yet.

use super::{sensitive, Out};

fn literal(value: &str) -> bool {
    !value.contains("{{") && !value.contains("${") && !value.contains("$(")
}

pub(super) fn persistent_volume(out: &mut Out, root: usize) {
    let tree = out.tree;
    // An unquoted Helm expression can parse as a map with a map for a key.
    // Only literal keys let us rule out a hostPath source.
    let readable = |&s: &usize| {
        tree.map(s).is_some_and(|entries| {
            !entries.is_empty()
                && entries
                    .iter()
                    .all(|&(key, _)| !tree.is_null(key) && tree.str(key).is_some_and(literal))
        })
    };
    let Some(spec) = tree.get(root, "spec").filter(readable) else {
        out.unchecked(tree.mark(root), "The persistent volume has no readable storage settings. Check its rendered specification.");
        return;
    };
    let Some(host) = tree.get(spec, "hostPath") else {
        return;
    };
    if let Some(kind) = tree.get(host, "type").filter(|&n| !tree.is_null(n)) {
        if !matches!(
            tree.str(kind),
            Some(
                "" | "DirectoryOrCreate"
                    | "Directory"
                    | "FileOrCreate"
                    | "File"
                    | "Socket"
                    | "CharDevice"
                    | "BlockDevice"
            )
        ) {
            out.unchecked(tree.mark(kind), "The host path type is missing a usable value. Check the type in the rendered volume.");
            return;
        }
    }
    let path = tree.get(host, "path");
    let Some((node, dir)) = path
        .and_then(|n| Some((n, tree.str(n)?)))
        .filter(|(_, dir)| {
            dir.starts_with('/')
                && !dir.contains('\0')
                && !dir.split('/').any(|part| part == "..")
                && literal(dir)
        })
    else {
        out.unchecked(tree.mark(path.unwrap_or(host)), "Check the rendered volume for an absolute Unix path without parent directory steps or template expressions.");
        return;
    };
    out.add(
        tree.mark(node),
        None,
        "host-path",
        if sensitive(dir) { "high" } else { "medium" },
        ("host_path", dir),
        "This volume points to a file or folder on the host. A pod that uses it could read or change files on that machine. Use storage dedicated to the app instead.",
    );
}
