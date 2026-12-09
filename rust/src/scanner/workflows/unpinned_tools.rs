//! `unpinned-tools` for `vorda workflows`: steps of setup actions that install whatever version of
//! a tool is newest when the job runs, because the version input is left out, empty (or a YAML
//! null, which GitHub passes as empty) or set to a value that means "latest". A new release (or a
//! hijacked one) then reaches the job unreviewed.
//!
//! The actions, inputs and values are zizmor 1.33.1's (`unpinned_tools.rs`), plus 1Password's
//! `latest-beta` channel. `extractions/setup-crate` is read as the action reads it: a version after
//! the `@` in `repo` (`casey/just@1.40.0`, the documented way) comes first, then `version`, and with
//! neither it installs the newest release. Input names are matched in any case, as GitHub does;
//! values exactly, as the actions compare them (after trimming spaces for the JavaScript actions,
//! which trim their inputs). A version or `repo` set by a `${{ }}` expression, a
//! list or map value and a `with:` that is not a map cannot be decided offline, so they are listed
//! as unchecked, never as clean. A step whose `if:` is the constant `false` never runs and is
//! skipped.

use super::expr::{fences, parse, Expr};
use super::{cut, Mark, Place, Report, Tree};
use serde_json::json;

/// The action whose `repo` input can carry the version.
const SETUP_CRATE: &str = "extractions/setup-crate";

/// Each action (lower-case `owner/repo`), the tool it installs, its version input, the values of
/// that input that select the newest release (the first is also the input's default, and an empty
/// value means it too) and whether the action trims the value: the JavaScript actions read it with
/// `core.getInput`, which drops spaces and newlines around it; setup-trivy's shell script does not.
const TOOLS: [(&str, &str, &str, &[&str], bool); 4] = [
    (
        "aquasecurity/setup-trivy",
        "Trivy",
        "version",
        &["latest"],
        false,
    ),
    (
        "1password/load-secrets-action",
        "the 1Password CLI",
        "version",
        &["latest", "latest-beta"],
        true,
    ),
    (
        "extractions/setup-just",
        "just",
        "just-version",
        &["*"],
        true,
    ),
    (SETUP_CRATE, "the crate", "version", &["*"], true),
];

/// A scalar input's text, with a YAML null as the empty string GitHub passes; `None` for a list or
/// map.
fn text(tree: &Tree, node: usize) -> Option<&str> {
    if tree.is_null(node) {
        Some("")
    } else {
        tree.str(node)
    }
}

/// Whether a step's `if:` is the constant `false` (`false` or `${{ false }}`), so it never runs.
/// Text outside a `${{ }}`, even a space or a block scalar's newline, makes GitHub evaluate a
/// non-empty string, which is true, so such a step runs.
fn never_runs(tree: &Tree, step: usize) -> bool {
    let Some(text) = tree.get(step, "if").and_then(|c| tree.str(c)) else {
        return false;
    };
    let inner = match fences(text).as_slice() {
        [(0, inner)] if text.ends_with("}}") && inner.len() + 5 == text.len() => *inner,
        [] => text,
        _ => return false,
    };
    parse(inner).is_some_and(|e| e == Expr::Literal("false".to_string()))
}

impl Report {
    /// `unpinned-tools` for one step with a `uses:` (`uses` is that node).
    pub(super) fn unpinned_tools(&mut self, place: Place, step: usize, uses: usize) {
        let tree = place.tree;
        let Some(value) = tree.str(uses) else { return };
        let target = value.split_once('@').map_or(value, |(target, _)| target);
        let Some(&(action, tool, input, newest, trims)) = TOOLS
            .iter()
            .find(|(action, ..)| target.eq_ignore_ascii_case(action))
        else {
            return;
        };
        if never_runs(tree, step) {
            return;
        }
        let shown = cut(value);
        let with = tree.get(step, "with");
        let (with_node, alias) = match with {
            Some(node) => tree.resolve(node),
            None => (step, None),
        };
        let place = place.through(alias);
        let entries = match with.map(|_| tree.map(with_node)) {
            // No `with:`, or an empty or null one: the defaults apply.
            None => &[][..],
            Some(None) => match text(tree, with_node) {
                Some(t) if t.trim().is_empty() => &[][..],
                Some(t) if t.contains("${{") => {
                    return self.unchecked_tool(&place, tree.mark(with_node), &shown, input, "the step's with: is set by an expression, so the version input cannot be read offline");
                }
                _ => {
                    return self.unchecked_tool(&place, tree.mark(with_node), &shown, input, "the step's with: is not a map of inputs, so the version input cannot be read");
                }
            },
            Some(Some(entries)) => entries,
        };
        let find = |name: &str| {
            entries
                .iter()
                .find(|(key, _)| tree.str(*key).is_some_and(|k| k.eq_ignore_ascii_case(name)))
                .copied()
        };
        // setup-crate takes the version after the `@` in `repo` first (up to a second `@`).
        if action == SETUP_CRATE {
            if let Some((key, repo)) = find("repo") {
                let (repo, inner) = tree.resolve(repo);
                let place = place.through(inner);
                let mark = tree.mark(key);
                match text(tree, repo) {
                    None => {
                        return self.unchecked_tool(&place, mark, &shown, "repo", "repo is a list or map, not one owner/name@version; it cannot be checked offline");
                    }
                    Some(t) if t.contains("${{") => {
                        return self.unchecked_tool(&place, mark, &shown, "repo", "repo is set by an expression, which may name the newest release; it cannot be checked offline");
                    }
                    Some(t) => {
                        let spec = t.trim().split('@').nth(1).unwrap_or("");
                        if newest.contains(&spec) {
                            let message = format!("{shown} installs the newest release of {tool} when the job runs, because repo asks for version {spec}; put an exact version after the @ in repo (owner/name@X.Y.Z)");
                            return self.tool_finding(&place, mark, &shown, "repo", message);
                        }
                        if !spec.is_empty() {
                            return;
                        }
                    }
                }
            }
        }
        let fix = if action == SETUP_CRATE {
            "put an exact version after the @ in repo (owner/name@X.Y.Z), which replaces the deprecated version input".to_string()
        } else {
            format!("set {input} to an exact version")
        };
        let Some((key, version)) = find(input) else {
            let because = if action == SETUP_CRATE {
                "neither repo nor version names a version".to_string()
            } else {
                format!("{input} is not set")
            };
            let message = format!(
                "{shown} installs the newest release of {tool} when the job runs, because {because} (the default is {}); {fix}",
                newest[0]
            );
            return self.tool_finding(&place, tree.mark(uses), &shown, input, message);
        };
        let (version, inner) = tree.resolve(version);
        let place = place.through(inner);
        let mark = tree.mark(key);
        let Some(text) = text(tree, version).map(|t| if trims { t.trim() } else { t }) else {
            return self.unchecked_tool(
                &place,
                mark,
                &shown,
                input,
                &format!("{input} is a list or map, not one version; it cannot be checked offline"),
            );
        };
        if text.contains("${{") {
            self.unchecked_tool(&place, mark, &shown, input, &format!("{input} is set by an expression, which may select the newest release; it cannot be checked offline"));
        } else if text.is_empty() {
            let message = format!(
                "{shown} installs the newest release of {tool} when the job runs, because {input} is empty, which means {}; {fix}",
                newest[0]
            );
            self.tool_finding(&place, mark, &shown, input, message);
        } else if newest.contains(&text) {
            let message = format!("{shown} installs the newest release of {tool} when the job runs, because {input} is {text}; {fix}");
            self.tool_finding(&place, mark, &shown, input, message);
        }
    }

    fn tool_finding(
        &mut self,
        place: &Place,
        mark: Mark,
        uses: &str,
        input: &str,
        message: String,
    ) {
        self.finding(
            place,
            mark,
            json!({
                "rule": "unpinned-tools",
                "severity": "medium",
                "uses": uses,
                "input": input,
                "message": message,
            }),
        );
    }

    fn unchecked_tool(&mut self, place: &Place, mark: Mark, uses: &str, input: &str, reason: &str) {
        place.tree.spend(super::FINDING_WORK);
        let at = Self::line(place, mark);
        self.unchecked.push(json!({
            "rule": "unpinned-tools",
            "path": place.path,
            "line": at["line"],
            "column": at["column"],
            "job": place.job.map(cut),
            "step": place.step,
            "uses": uses,
            "input": input,
            "reason": reason,
        }));
    }
}
