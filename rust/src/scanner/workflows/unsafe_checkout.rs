//! `dangerous-checkout` for `vorda workflows`: an `actions/checkout` step that sets
//! `allow-unsafe-pr-checkout` to `true`, turning off the check (from v7) that refuses a fork pull
//! request's code on `pull_request_target` and `workflow_run`. Reported where the switch can
//! matter: a workflow with one of those triggers, or a reusable workflow or composite action
//! whose caller's event is not known, on a step that sets `ref:` or `repository:` (a checkout of
//! the event's own commit is never fork code).

use super::triggers::events;
use super::{cut, Place, Report, Tree};
use serde_json::json;

const MESSAGE: &str = "allow-unsafe-pr-checkout: true turns off actions/checkout's refusal to check out a fork pull request's code on {events}, so this step can run outside code with your repository's secrets and token; remove this input and check out the pull request's code only in a pull_request workflow";
const MAYBE_MESSAGE: &str = "allow-unsafe-pr-checkout is set by an expression, which may be true and turn off actions/checkout's refusal to check out a fork pull request's code on {events}; remove this input, or make sure the expression can never be true for outside pull requests";

impl Report {
    /// The `dangerous-checkout` findings of one workflow or composite action (`action`).
    pub(super) fn unsafe_checkouts(&mut self, tree: &Tree, path: &str, root: usize, action: bool) {
        let top = Place {
            path,
            tree,
            job: None,
            step: None,
            step_id: None,
            alias: None,
        };
        // Severity when the switch is on: high where a refusing trigger runs the workflow,
        // medium where the caller's event is not known.
        let (severity, shown) = if action {
            (
                "medium",
                "the caller's pull_request_target or workflow_run runs",
            )
        } else {
            let names: Vec<String> = events(tree, root).into_iter().map(|(n, _)| n).collect();
            let has = |n: &str| names.iter().any(|name| name == n);
            if has("pull_request_target") || has("workflow_run") {
                ("high", "pull_request_target and workflow_run")
            } else if has("workflow_call") {
                (
                    "medium",
                    "the caller's pull_request_target or workflow_run runs",
                )
            } else {
                return;
            }
        };
        if action {
            if let Some(steps) = tree.get(root, "runs").and_then(|r| tree.get(r, "steps")) {
                self.unsafe_steps(tree, top, steps, (severity, shown));
            }
            return;
        }
        let jobs = tree.get(root, "jobs").and_then(|j| tree.map(j));
        for &(id, job) in jobs.unwrap_or_default() {
            if tree.spent() {
                return;
            }
            let (job, alias) = tree.resolve(job);
            if let (Some(name), Some(steps)) = (tree.str(id), tree.get(job, "steps")) {
                let place = Place {
                    job: Some(name),
                    alias,
                    ..top
                };
                self.unsafe_steps(tree, place, steps, (severity, shown));
            }
        }
    }

    fn unsafe_steps<'a>(
        &mut self,
        tree: &'a Tree,
        place: Place<'a>,
        steps: usize,
        (severity, shown): (&str, &str),
    ) {
        let (steps, alias) = tree.resolve(steps);
        let place = place.through(alias);
        for (i, &step) in tree.seq(steps).iter().enumerate() {
            if tree.spent() {
                return;
            }
            let (step, inner) = tree.resolve(step);
            let Some(uses) = tree.get(step, "uses").and_then(|u| tree.str(u)) else {
                continue;
            };
            let checkout = uses
                .split_once('@')
                .is_some_and(|(action, _)| action.eq_ignore_ascii_case("actions/checkout"));
            let Some((with, with_alias)) = tree.get(step, "with").map(|w| tree.resolve(w)) else {
                continue;
            };
            let Some(node) = tree.get(with, "allow-unsafe-pr-checkout") else {
                continue;
            };
            let value = tree.str(node).unwrap_or("").trim();
            let maybe = value.contains("${{");
            let targets = ["ref", "repository"].iter().any(|k| {
                tree.get(with, k)
                    .and_then(|v| tree.str(v))
                    .is_some_and(|v| !v.trim().is_empty())
            });
            if !checkout || !targets || !(maybe || value.eq_ignore_ascii_case("true")) {
                continue;
            }
            let place = Place {
                step: Some(i + 1),
                step_id: tree.get(step, "id").and_then(|id| tree.str(id)),
                ..place.through(inner).through(with_alias)
            };
            let message = if maybe { MAYBE_MESSAGE } else { MESSAGE };
            self.finding(
                &place,
                super::triggers::line_mark(tree, node),
                json!({
                    "rule": "dangerous-checkout",
                    "severity": if maybe { "medium" } else { severity },
                    "uses": cut(uses),
                    "message": message.replace("{events}", shown),
                }),
            );
        }
    }
}
