//! `unsafe-checkout` for `vorda workflows`: an `actions/checkout` step that sets
//! `allow-unsafe-pr-checkout` to `true` or an expression (disabling v7+'s refusal to check out
//! fork pull request code on `pull_request_target` and `workflow_run`), or sets its entire
//! `with:` input map from an expression so `allow-unsafe-pr-checkout` cannot be verified.

use super::triggers::{events, line_mark, LINE_WORK};
use super::{cut, Place, Report, Tree};
use serde_json::json;

const RULE: &str = "unsafe-checkout";

const MESSAGE: &str = "allow-unsafe-pr-checkout: true turns off actions/checkout's refusal to check out a fork pull request's code on {events}, so this step can run outside code with your repository's secrets and token; remove this input and check out the pull request's code only in a pull_request workflow";
const MAYBE_MESSAGE: &str = "allow-unsafe-pr-checkout is set by an expression, which may be true and turn off actions/checkout's refusal to check out a fork pull request's code on {events}; remove this input, or make sure the expression can never be true for outside pull requests";
const DORMANT_MESSAGE: &str = "allow-unsafe-pr-checkout: true turns off actions/checkout's fork pull request safety check; leaving this bypass enabled risks running outside code with repository secrets if the workflow trigger or checkout inputs change; remove allow-unsafe-pr-checkout";
const DORMANT_MAYBE_MESSAGE: &str = "allow-unsafe-pr-checkout is set by an expression, which may turn off actions/checkout's fork pull request safety check; leaving this bypass enabled risks running outside code with repository secrets if the workflow trigger or checkout inputs change; remove allow-unsafe-pr-checkout";
const OPAQUE_WITH_MESSAGE: &str = "this actions/checkout step sets its entire with: input map from an expression, which can turn on allow-unsafe-pr-checkout or check out an untrusted ref; write explicit with: inputs instead of a single expression";

#[derive(Clone, Copy)]
enum TriggerRisk {
    /// `pull_request_target` or `workflow_run`: `actions/checkout` v7 refuses fork PRs here.
    Dangerous,
    /// `workflow_call` or composite action: the caller's trigger is not known.
    UnknownCaller,
    /// Other triggers such as `push` or `pull_request`.
    Other,
}

impl TriggerRisk {
    fn events_text(self) -> &'static str {
        match self {
            Self::Dangerous => "pull_request_target and workflow_run",
            Self::UnknownCaller => "the caller's pull_request_target or workflow_run runs",
            Self::Other => "pull_request_target and workflow_run",
        }
    }
}

fn find_input(tree: &Tree, map: usize, name: &str) -> Option<usize> {
    tree.map(map)?
        .iter()
        .find(|&&(k, _)| tree.str(k).is_some_and(|s| s.eq_ignore_ascii_case(name)))
        .map(|&(_, v)| v)
}

impl Report {
    /// The `unsafe-checkout` findings of one workflow or composite action (`action`).
    pub(super) fn unsafe_checkouts(&mut self, tree: &Tree, path: &str, root: usize, action: bool) {
        let top = Place {
            path,
            tree,
            job: None,
            step: None,
            step_id: None,
            alias: None,
        };
        let risk = if action {
            TriggerRisk::UnknownCaller
        } else {
            let names: Vec<String> = events(tree, root).into_iter().map(|(n, _)| n).collect();
            let has = |n: &str| names.iter().any(|name| name == n);
            if has("pull_request_target") || has("workflow_run") {
                TriggerRisk::Dangerous
            } else if has("workflow_call") {
                TriggerRisk::UnknownCaller
            } else {
                TriggerRisk::Other
            }
        };
        if action {
            if let Some(steps) = tree.get(root, "runs").and_then(|r| tree.get(r, "steps")) {
                self.unsafe_steps(tree, top, steps, risk);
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
                self.unsafe_steps(tree, place, steps, risk);
            }
        }
    }

    fn unsafe_steps<'a>(
        &mut self,
        tree: &'a Tree,
        place: Place<'a>,
        steps: usize,
        risk: TriggerRisk,
    ) {
        let (steps, alias) = tree.resolve(steps);
        let place = place.through(alias);
        for (i, &step) in tree.seq(steps).iter().enumerate() {
            if tree.spent() {
                return;
            }
            tree.spend(LINE_WORK);
            let (step, inner) = tree.resolve(step);
            let Some(uses) = tree
                .get(step, "uses")
                .and_then(|u| super::uses_str(tree, u))
            else {
                continue;
            };
            let target = uses.split_once('@').map_or(uses, |(action, _)| action);
            if !target.eq_ignore_ascii_case("actions/checkout") {
                continue;
            }
            let Some(with_raw) = tree.get(step, "with") else {
                continue;
            };
            let (with, with_alias) = tree.resolve(with_raw);
            let step_place = Place {
                step: Some(i + 1),
                step_id: tree.get(step, "id").and_then(|id| tree.str(id)),
                ..place.through(inner).through(with_alias)
            };
            if tree.map(with).is_none() {
                if tree.str(with).is_some_and(|v| v.contains("${{")) {
                    let severity = match risk {
                        TriggerRisk::Dangerous | TriggerRisk::UnknownCaller => "medium",
                        TriggerRisk::Other => "low",
                    };
                    self.finding(
                        &step_place,
                        line_mark(tree, with_raw),
                        json!({
                            "rule": RULE,
                            "severity": severity,
                            "uses": cut(uses),
                            "message": OPAQUE_WITH_MESSAGE,
                        }),
                    );
                }
                continue;
            }
            let Some(node) = find_input(tree, with, "allow-unsafe-pr-checkout") else {
                continue;
            };
            let value = tree.str(node).unwrap_or("").trim();
            let maybe = value.contains("${{");
            let on = value.eq_ignore_ascii_case("true");
            if !(maybe || on) {
                continue;
            }
            let targets = ["ref", "repository"].iter().any(|k| {
                find_input(tree, with, k)
                    .and_then(|v| tree.str(v))
                    .is_some_and(|v| !v.trim().is_empty())
            });
            let (severity, message) = match (risk, targets, maybe) {
                (TriggerRisk::Dangerous, true, false) => {
                    ("high", MESSAGE.replace("{events}", risk.events_text()))
                }
                (TriggerRisk::UnknownCaller, true, false) => {
                    ("medium", MESSAGE.replace("{events}", risk.events_text()))
                }
                (TriggerRisk::Dangerous | TriggerRisk::UnknownCaller, true, true) => (
                    "medium",
                    MAYBE_MESSAGE.replace("{events}", risk.events_text()),
                ),
                (_, _, true) => ("low", DORMANT_MAYBE_MESSAGE.to_string()),
                _ => ("low", DORMANT_MESSAGE.to_string()),
            };
            self.finding(
                &step_place,
                line_mark(tree, node),
                json!({
                    "rule": RULE,
                    "severity": severity,
                    "uses": cut(uses),
                    "message": message,
                }),
            );
        }
    }
}
