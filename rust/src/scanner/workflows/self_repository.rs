//! `self-repository` for `vorda workflows`: `./` action and reusable-workflow references in
//! workflow steps, job-level reusable workflow calls and composite action steps.
//!
//! For job-level calls, GitHub already runs a local reusable workflow from the caller's commit,
//! but GitHub's pinned-actions policy treats `$/` as pinned and `./` as unpinned. For steps, `./`
//! reads from the runner's workspace folder, so an earlier step can change those files; replacing
//! it with `$/` loads directly from the running commit unless the folder was checked out from
//! another ref or into a checkout `path:` during the job.

use super::{cut, Mark, Place, Report, Tree};
use serde_json::json;

const RULE: &str = "self-repository";

/// Tracks earlier `actions/checkout` steps in one job so `self-repository` never suggests a `$/`
/// path for a folder that was checked out into a subpath or from another ref/repository.
#[derive(Default)]
pub(super) struct JobCheckouts {
    subpaths: Vec<String>,
    root_or_unknown: bool,
}

fn get_ci(tree: &Tree, map: usize, name: &str) -> Option<usize> {
    tree.map(map)?
        .iter()
        .find(|&&(k, _)| tree.str(k).is_some_and(|s| s.eq_ignore_ascii_case(name)))
        .map(|&(_, v)| v)
}

fn normalize_rel(path: &str) -> String {
    let slash = path.trim().replace('\\', "/");
    let mut s = slash.as_str();
    loop {
        if let Some(rest) = s.strip_prefix("./") {
            s = rest;
        } else if let Some(rest) = s.strip_prefix('/') {
            s = rest;
        } else {
            break;
        }
    }
    s = s.trim_end_matches('/');
    if s == "." {
        String::new()
    } else {
        s.to_ascii_lowercase()
    }
}

fn non_empty_input(tree: &Tree, map: usize, name: &str) -> bool {
    let Some(node) = get_ci(tree, map, name) else {
        return false;
    };
    let (node, _) = tree.resolve(node);
    if tree.is_null(node) {
        return false;
    }
    tree.str(node).is_none_or(|s| !s.trim().is_empty())
}

fn resolvable_self_path(rest: &str) -> bool {
    !rest.contains('@') && !rest.starts_with('/') && !rest.split('/').any(|seg| seg == "..")
}

impl JobCheckouts {
    /// Records an `actions/checkout` step's target folder / alternate-ref inputs.
    pub(super) fn record_step(&mut self, tree: &Tree, step: usize, uses: usize) {
        let (uses_node, _) = tree.resolve(uses);
        let Some(raw) = tree.str(uses_node) else {
            return;
        };
        let target = raw
            .trim()
            .split_once('@')
            .map_or(raw.trim(), |(target, _)| target);
        if !target.eq_ignore_ascii_case("actions/checkout") {
            return;
        }
        let Some(with_node) = tree.get(step, "with") else {
            return;
        };
        let (with_node, _) = tree.resolve(with_node);
        if tree.is_null(with_node) {
            return;
        }
        if tree.map(with_node).is_none() {
            self.root_or_unknown = true;
            return;
        }
        if let Some(path_node) = get_ci(tree, with_node, "path") {
            let (path_node, _) = tree.resolve(path_node);
            if !tree.is_null(path_node) {
                let Some(path_str) = tree.str(path_node) else {
                    self.root_or_unknown = true;
                    return;
                };
                if path_str.contains("${{") {
                    self.root_or_unknown = true;
                    return;
                }
                let norm = normalize_rel(path_str);
                if !norm.is_empty() {
                    self.subpaths.push(norm);
                    return;
                }
            }
        }
        if non_empty_input(tree, with_node, "ref") || non_empty_input(tree, with_node, "repository")
        {
            self.root_or_unknown = true;
        }
    }

    fn covers(&self, rest: &str) -> bool {
        if self.root_or_unknown {
            return true;
        }
        let norm = normalize_rel(rest);
        self.subpaths.iter().any(|sp| {
            norm == *sp
                || norm
                    .strip_prefix(sp.as_str())
                    .is_some_and(|tail| tail.starts_with('/'))
        })
    }
}

impl Report {
    /// Reports a `./...` reference at severity `low` with an accurate reason and fix.
    pub(super) fn self_repository(
        &mut self,
        place: &Place,
        mark: Mark,
        uses: &str,
        checkouts: Option<&JobCheckouts>,
    ) {
        let Some(rest) = uses.strip_prefix("./") else {
            return;
        };
        let shown = cut(uses);
        let can_suggest = resolvable_self_path(rest);
        let message = if place.step.is_none() {
            if can_suggest {
                let suggested = cut(&format!("$/{rest}"));
                format!(
                    "{shown} uses the older ./ path for a reusable workflow in this repository. GitHub's pinned-actions policy treats $/ paths as pinned and ./ paths as unpinned. Change it to {suggested} so policy checks recognize it as part of this commit."
                )
            } else {
                format!(
                    "{shown} uses the older ./ path for a reusable workflow in this repository, which GitHub's pinned-actions policy treats as unpinned, and the matching $/ path in this repository is unknown. Replace it with a $/ path inside this repository without @ref or .. segments."
                )
            }
        } else if !can_suggest || checkouts.is_some_and(|c| c.covers(rest)) {
            format!(
                "{shown} runs a local action from files on the runner, so an earlier step can change them before it runs, and because this path comes from checked-out files or cannot be resolved cleanly, the path in this repository is unknown. Keep ./ if the action only exists in those checked-out files; otherwise switch to a verified $/ path in this repository."
            )
        } else {
            let suggested = cut(&format!("$/{rest}"));
            format!(
                "{shown} runs a local action from the runner's workspace folder, so an earlier step can change those files before this step runs. Replace it with {suggested} so GitHub loads it directly from this commit (keep ./ only if this folder is created or fetched during the job)."
            )
        };
        self.finding(
            place,
            mark,
            json!({
                "rule": RULE,
                "severity": "low",
                "uses": shown,
                "message": message,
            }),
        );
    }
}
