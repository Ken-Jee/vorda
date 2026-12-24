//! `secrets-inherit`, `overprovisioned-secrets`, `unredacted-secrets` and `secrets-outside-env` for
//! `vorda workflows`: a reusable workflow call that hands over every secret (`secrets: inherit`),
//! `${{ }}` expressions that load the whole `secrets` context into a job (`toJSON(secrets)`,
//! `secrets[expression]`, `secrets.*`) where reading each secret by name would expose only those,
//! expressions that decode a secret with `fromJSON()` into values GitHub's log masking does not
//! know, and secrets read by a job with no `environment:` (or by the workflow-level `env:`), where
//! no environment protection rule stands between them and any run of the job.

use super::expr::{fences, parse, Expr};
use super::triggers::{events, line_mark, LINE_WORK};
use super::{cut, Place, Report, Tree};
use serde_json::json;
use std::collections::HashMap;

/// What `holds` worked out, per node: whether a matching expression is below it, and for each
/// scalar those expressions, with the newlines before each and whether the match is certain (a
/// finding) or not (listed as unchecked).
#[derive(Default)]
struct Seen {
    holds: HashMap<usize, bool>,
    scalars: HashMap<usize, Vec<(u64, String, bool)>>,
}

const INHERIT_MESSAGE: &str = "secrets: inherit gives the called workflow every secret this workflow can read; pass only the secrets the called workflow needs under secrets:";
const WHOLE_MESSAGE: &str = "this expression loads every secret into the job, not just the ones it uses; read each secret by name (secrets.NAME) instead";
const UNREDACTED_MESSAGE: &str = "fromJSON() turns this secret into new values that GitHub does not know to mask, so they can appear in logs; store each value as its own secret and read it by name (secrets.NAME)";
const UNREDACTED_UNCHECKED: &str = "fromJSON() reads text built from a secret by another function, so whether it gives values GitHub does not mask in logs cannot be decided";
const OUTSIDE_MESSAGE: &str = "this secret is read outside a deployment environment, so every run of this job can read it; store it as an environment secret and set environment: on the job, so the environment's protection rules decide which runs get it";

/// Which secret reads a walk reports.
#[derive(Clone, Copy)]
enum Reads {
    /// The whole `secrets` context (`overprovisioned-secrets`).
    Whole,
    /// Any secret but `GITHUB_TOKEN` (`secrets-outside-env`).
    Outside,
    /// A secret decoded by `fromJSON()` (`unredacted-secrets`).
    Unredacted,
}

impl Reads {
    /// `Some(true)` when the expression is reported, `Some(false)` when it may be (unchecked).
    fn matches(self, e: &Expr) -> Option<bool> {
        match self {
            Reads::Whole => whole_secrets(e).then_some(true),
            Reads::Outside => reads_secret(e).then_some(true),
            Reads::Unredacted => unredacted(e),
        }
    }
}

/// Whether a path is the `secrets` context or one secret in it (names in any case).
fn secret_path(e: &Expr) -> bool {
    e.path()
        .is_some_and(|p| p == "secrets" || p.starts_with("secrets."))
}

/// Whether an expression decodes a secret with `fromJSON()` (name in any case), as zizmor's
/// `unredacted-secrets` audit does. GitHub masks each secret's exact text in logs, but not the
/// fields, items or reformatted text `fromJSON()` makes from it. `Some(true)` when the argument
/// is a secret or an `&&`/`||` that can give one as it is (the last operand of `&&`, any of
/// `||`); `Some(false)` when a secret reaches the argument only through another function such as
/// `format()` or `join()`, which add text around it, so it cannot be decided offline. A secret
/// that reaches it only as a boolean (comparisons, `!`, `contains()`, a condition before the last
/// `&&`) or through `toJSON()`, which `fromJSON()` undoes, is not reported.
fn unredacted(e: &Expr) -> Option<bool> {
    e.walk(true)
        .into_iter()
        .filter_map(|e| match e {
            Expr::Call(name, args) if name.eq_ignore_ascii_case("fromjson") => {
                args.iter().filter_map(decoded).max()
            }
            _ => None,
        })
        .max()
}

/// What a secret in `fromJSON()`'s argument `e` means for `unredacted`.
fn decoded(e: &Expr) -> Option<bool> {
    match e {
        Expr::Path(_) => secret_path(e).then_some(true),
        // `a && b` gives `a` only when it is falsy, never a secret's text, so only the last
        // operand can be the value; `a || b` can give any of its operands.
        Expr::And(operands) => operands.last().and_then(decoded),
        Expr::Or(operands) => operands.iter().filter_map(decoded).max(),
        Expr::Call(name, args) => {
            let name = name.to_ascii_lowercase();
            // An inner `fromJSON()` is its own match; these give a boolean or undo `toJSON()`.
            if ["fromjson", "tojson", "contains", "startswith", "endswith"].contains(&name.as_str())
            {
                return None;
            }
            args.iter()
                .any(|a| a.walk(true).into_iter().any(secret_path))
                .then_some(false)
        }
        _ => None,
    }
}

/// Whether an expression reads any secret but `GITHUB_TOKEN`, whose rights come from
/// `permissions:` and not from where it is stored: `secrets.NAME`, `secrets['NAME']` or the whole
/// context. Names in any case.
fn reads_secret(e: &Expr) -> bool {
    e.walk(true).into_iter().any(|e| {
        e.path().is_some_and(|p| {
            (p == "secrets" || p.starts_with("secrets.")) && p != "secrets.github_token"
        })
    })
}

/// Whether an expression reads the whole `secrets` context: `toJSON(secrets)` (names in any
/// case), an index that is not a fixed string (`secrets[x]`) or `secrets.*`.
fn whole_secrets(e: &Expr) -> bool {
    let all = |e: &Expr| {
        e.path()
            .is_some_and(|p| p == "secrets.*" || p.starts_with("secrets.*."))
    };
    e.walk(true).into_iter().any(|e| match e {
        Expr::Call(name, args) => {
            name.eq_ignore_ascii_case("tojson")
                && args.iter().any(|a| a.path().as_deref() == Some("secrets"))
        }
        e => all(e),
    })
}

impl Report {
    /// The secrets findings of one workflow file.
    pub(super) fn secrets_reach(&mut self, tree: &Tree, path: &str, root: usize) {
        let top = Place {
            path,
            tree,
            job: None,
            step: None,
            step_id: None,
            alias: None,
        };
        let mut seen = Seen::default();
        let mut outside = Seen::default();
        let mut unredacted = Seen::default();
        // Environments and reusable workflows do not mix: a called workflow's environment secrets
        // reach it only through `secrets: inherit`, so a workflow callers can run is left alone.
        let called = events(tree, root).iter().any(|(e, _)| e == "workflow_call");
        let jobs = tree.get(root, "jobs");
        for &(key, value) in tree.map(root).unwrap_or_default() {
            if Some(value) != jobs {
                self.whole_secrets_in(top, value, &mut seen, Reads::Whole);
                self.whole_secrets_in(top, value, &mut unredacted, Reads::Unredacted);
                // No environment's secrets can be read in the workflow-level `env:`.
                if !called && tree.str(key) == Some("env") {
                    self.whole_secrets_in(top, value, &mut outside, Reads::Outside);
                }
            }
        }
        let (jobs, alias) = match jobs {
            Some(jobs) => tree.resolve(jobs),
            None => return,
        };
        for &(id, job) in tree.map(jobs).unwrap_or_default() {
            if tree.spent() {
                return;
            }
            let (job, inner) = tree.resolve(job);
            let Some(name) = tree.str(id) else { continue };
            let place = Place {
                job: Some(name),
                ..top.through(alias).through(inner)
            };
            let uses_entry = super::map_entry(tree, job, "uses");
            let uses = uses_entry.and_then(|(_, u)| super::uses_str(tree, u));
            let secrets = super::map_entry(tree, job, "secrets");
            if let (Some((uses_key, uses_node)), Some(uses), Some((secrets_key, node))) =
                (uses_entry, uses, secrets)
            {
                if tree.str(node).map(str::trim) == Some("inherit") {
                    let uses_start = tree.mark(uses_key);
                    let uses_end = line_mark(tree, uses_node).0.max(uses_start.0);
                    let secrets_start = tree.mark(secrets_key);
                    let secrets_mark = line_mark(tree, node);
                    let secrets_end = secrets_mark.0.max(secrets_start.0);
                    let (mark, end_line) = if place.alias.is_some() {
                        (secrets_mark, None)
                    } else {
                        let start = if uses_start.0 < secrets_start.0 {
                            uses_start
                        } else {
                            secrets_start
                        };
                        let end = uses_end.max(secrets_end);
                        (start, (end > start.0).then_some(end))
                    };
                    let mut finding = json!({
                        "rule": "secrets-inherit",
                        "severity": "medium",
                        "uses": cut(uses),
                        "message": INHERIT_MESSAGE,
                    });
                    if let Some(end) = end_line {
                        finding["end_line"] = json!(end);
                    }
                    self.finding(&place, mark, finding);
                }
            }
            // Any `environment:` counts, as GitHub resolves its secrets first; a job calling a
            // reusable workflow cannot have one.
            let outside_env = !called && uses.is_none() && tree.get(job, "environment").is_none();
            for &(key, value) in tree.map(job).unwrap_or_default() {
                if tree.str(key) != Some("steps") {
                    self.whole_secrets_in(place, value, &mut seen, Reads::Whole);
                    self.whole_secrets_in(place, value, &mut unredacted, Reads::Unredacted);
                    if outside_env {
                        self.whole_secrets_in(place, value, &mut outside, Reads::Outside);
                    }
                    continue;
                }
                let (steps, alias) = tree.resolve(value);
                for (i, &step) in tree.seq(steps).iter().enumerate() {
                    let (node, inner) = tree.resolve(step);
                    let place = Place {
                        step: Some(i + 1),
                        step_id: tree.get(node, "id").and_then(|id| tree.str(id)),
                        ..place.through(alias).through(inner)
                    };
                    self.whole_secrets_in(place, step, &mut seen, Reads::Whole);
                    self.whole_secrets_in(place, step, &mut unredacted, Reads::Unredacted);
                    if outside_env {
                        self.whole_secrets_in(place, step, &mut outside, Reads::Outside);
                    }
                }
            }
        }
    }

    /// `overprovisioned-secrets`, `unredacted-secrets` or `secrets-outside-env` (by `reads`) for
    /// every value below `node` (map keys are not evaluated).
    /// A work list, not recursion: aliases can nest values deeper than the file's own depth.
    /// Only values that hold such an expression are entered, so a reused alias costs once.
    fn whole_secrets_in(&mut self, place: Place, node: usize, seen: &mut Seen, reads: Reads) {
        let tree = place.tree;
        let mut work = vec![(node, place.alias)];
        while let Some((node, alias)) = work.pop() {
            if tree.spent() || !holds(tree, node, seen, reads) {
                continue;
            }
            tree.spend(1);
            if tree.spent() {
                continue;
            }
            let (node, inner) = tree.resolve(node);
            let alias = alias.or(inner);
            let children = children(tree, node);
            if !children.is_empty() {
                work.extend(children.into_iter().rev().map(|v| (v, alias)));
                continue;
            }
            // A container whose children were not read before the budget ran out has no entry.
            let Some(found) = seen.scalars.get(&node).cloned() else {
                continue;
            };
            let (line, column) = line_mark(tree, node);
            for (below, expression, certain) in found {
                // In a literal block, the line holding the expression.
                let below = if tree.literal.contains(&node) && alias.is_none() {
                    below
                } else {
                    0
                };
                let (rule, severity, message) = match reads {
                    Reads::Whole => ("overprovisioned-secrets", "medium", WHOLE_MESSAGE),
                    Reads::Outside => ("secrets-outside-env", "low", OUTSIDE_MESSAGE),
                    Reads::Unredacted => ("unredacted-secrets", "medium", UNREDACTED_MESSAGE),
                };
                let place = Place { alias, ..place };
                let mark = (line + below, column);
                if !certain {
                    tree.spend(super::FINDING_WORK);
                    let at = Self::line(&place, mark);
                    self.unchecked.push(json!({
                        "rule": rule,
                        "path": place.path,
                        "line": at["line"],
                        "column": at["column"],
                        "job": place.job.map(cut),
                        "step": place.step,
                        "expression": expression,
                        "reason": UNREDACTED_UNCHECKED,
                    }));
                    continue;
                }
                self.finding(
                    &place,
                    mark,
                    json!({
                        "rule": rule,
                        "severity": severity,
                        "expression": expression,
                        "message": message,
                    }),
                );
            }
        }
    }
}

/// The values of a map or the items of a sequence (empty for a scalar).
fn children(tree: &Tree, node: usize) -> Vec<usize> {
    match tree.map(node) {
        Some(map) => map.iter().map(|&(_, v)| v).collect(),
        None => tree.seq(node).to_vec(),
    }
}

/// Whether an expression `reads` matches is anywhere below `node`. Each node is read once (aliases
/// only point back at finished nodes, so the walk ends); scalars keep what they hold.
fn holds(tree: &Tree, node: usize, seen: &mut Seen, reads: Reads) -> bool {
    let start = tree.resolve(node).0;
    let mut stack = vec![(start, false)];
    while let Some((node, expanded)) = stack.pop() {
        if seen.holds.contains_key(&node) {
            continue;
        }
        tree.spend(1);
        if tree.spent() {
            return false;
        }
        let children: Vec<usize> = children(tree, node)
            .into_iter()
            .map(|c| tree.resolve(c).0)
            .collect();
        if children.is_empty() {
            let found: Vec<(u64, String, bool)> = tree.str(node).map_or_else(Vec::new, |text| {
                tree.spend(LINE_WORK);
                fences(text)
                    .into_iter()
                    .filter_map(|(at, inner)| {
                        let certain = parse(inner).and_then(|e| reads.matches(&e))?;
                        let below = text[..at].matches('\n').count() as u64;
                        Some((below, cut(inner.trim()), certain))
                    })
                    .collect()
            });
            seen.holds.insert(node, !found.is_empty());
            seen.scalars.insert(node, found);
        } else if expanded {
            let any = children.iter().any(|c| seen.holds.get(c) == Some(&true));
            seen.holds.insert(node, any);
        } else {
            stack.push((node, true));
            stack.extend(children.into_iter().map(|c| (c, false)));
        }
    }
    seen.holds.get(&start) == Some(&true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_whole_context_reads_count() {
        let whole = |t: &str| whole_secrets(&parse(t).unwrap());
        assert!(whole("toJSON(secrets)"));
        assert!(whole("tojson(SECRETS)"));
        assert!(whole("fromJSON(toJSON(secrets)).KEY"));
        assert!(whole("secrets[format('T_{0}', matrix.env)]"));
        assert!(whole("join(secrets.*, ',')"));
        assert!(whole("false || toJSON(secrets)"));
        assert!(!whole("toJSON(secrets.KEY)"));
        assert!(!whole("secrets['KEY']"));
        assert!(!whole("toJSON(secrets.KEYS.*)"));
        assert!(!whole("toJSON(github)"));
    }

    #[test]
    fn secrets_decoded_by_from_json_are_unredacted() {
        let decoded = |t: &str| unredacted(&parse(t).unwrap());
        // zizmor's own cases (`test_secret_leakages`), counted per expression.
        assert_eq!(decoded("secrets"), None);
        assert_eq!(decoded("secrets.foo"), None);
        assert_eq!(decoded("fromJSON(notsecrets)"), None);
        assert_eq!(decoded("fromJSON(notsecrets.secrets)"), None);
        assert_eq!(decoded("fromJSON(secrets)"), Some(true));
        assert_eq!(decoded("fromjson(SECRETS)"), Some(true));
        assert_eq!(decoded("fromJSON(secrets.foo)"), Some(true));
        assert_eq!(decoded("fromJSON(secrets.foo).bar"), Some(true));
        assert_eq!(decoded("fromJSON(secrets.foo).bar.baz"), Some(true));
        assert_eq!(
            decoded("fromJSON(secrets.foo) && fromJSON(secrets.bar)"),
            Some(true)
        );
        // Indexes, operators that give an operand as it is, and nesting.
        assert_eq!(decoded("fromJSON(secrets['CONFIG']).token"), Some(true));
        assert_eq!(decoded("fromJSON(secrets[matrix.name])"), Some(true));
        assert_eq!(
            decoded("fromJSON(secrets.CONFIG || '{}').token"),
            Some(true)
        );
        assert_eq!(
            decoded("fromJSON(github.ref == 'x' && secrets.A || secrets.B)"),
            Some(true)
        );
        assert_eq!(decoded("!fromJSON(secrets.FLAGS).off"), Some(true));
        assert_eq!(decoded("format('{0}', fromJSON(secrets.A).b)"), Some(true));
        assert_eq!(decoded("fromJSON(fromJSON(secrets.A).inner)"), Some(true));
        // Text built around a secret by another function cannot be decided.
        assert_eq!(
            decoded("fromJSON(format('{{\"k\":\"{0}\"}}', secrets.KEY))"),
            Some(false)
        );
        assert_eq!(decoded("fromJSON(join(secrets.*, ','))"), Some(false));
        // A certain match beside an uncertain one is reported.
        assert_eq!(
            decoded("fromJSON(format('[{0}]', secrets.B)) || fromJSON(secrets.A).x"),
            Some(true)
        );
        assert_eq!(
            decoded("fromJSON(secrets.A).x || fromJSON(format('[{0}]', secrets.B))"),
            Some(true)
        );
        // Booleans and toJSON() round trips give no new text; other contexts are not secrets.
        assert_eq!(decoded("fromJSON(toJSON(secrets)).KEY"), None);
        assert_eq!(decoded("fromJSON(toJSON(secrets.A))"), None);
        assert_eq!(decoded("fromJSON(secrets.A == 'x')"), None);
        assert_eq!(decoded("fromJSON(!secrets.A)"), None);
        assert_eq!(decoded("fromJSON(contains(secrets.A, 'x'))"), None);
        assert_eq!(decoded("fromJSON(inputs.config).secrets"), None);
        assert_eq!(decoded("fromJSON(steps.s.outputs.secrets)"), None);
        assert_eq!(decoded("fromJSON('{\"a\":1}')"), None);
        assert_eq!(decoded("toJSON(secrets.A)"), None);
    }

    #[test]
    fn only_the_last_operand_of_and_can_be_decoded() {
        let decoded = |t: &str| unredacted(&parse(t).unwrap());
        // `a && b` gives `a` only when it is falsy (an empty secret), so a secret before the
        // last `&&` is only a condition: these ternaries give fixed text.
        assert_eq!(
            decoded("fromJSON(secrets.DEPLOY_KEY && 'true' || 'false')"),
            None
        );
        assert_eq!(
            decoded("fromJSON(secrets.AWS_KEY && '[\"aws\"]' || '[]')"),
            None
        );
        assert_eq!(decoded("fromJSON(secrets.TOKEN && '{}')"), None);
        assert_eq!(
            decoded("fromJSON((secrets.A || secrets.B) && 'true' || 'false')"),
            None
        );
        assert_eq!(
            decoded("fromJSON(secrets.A && secrets.B != '' && 'true')"),
            None
        );
        assert_eq!(decoded("fromJSON(!secrets.A && '[]' || '[\"x\"]')"), None);
        assert_eq!(
            decoded("fromJSON(secrets.A && (secrets.B && '1' || '2') || '3')"),
            None
        );
        assert_eq!(
            decoded("fromJSON(secrets.A && (secrets.B && '1') || '3')"),
            None
        );
        assert_eq!(decoded("fromJSON(secrets.A && secrets.B == 'x')"), None);
        // The last operand of `&&` and every operand of `||` can give a secret as it is.
        assert_eq!(
            decoded("fromJSON(github.ref == 'x' && secrets.A || '{}')"),
            Some(true)
        );
        assert_eq!(decoded("fromJSON(secrets.A && secrets.B)"), Some(true));
        assert_eq!(
            decoded("fromJSON(inputs.on && (secrets.B || '{}'))"),
            Some(true)
        );
        assert_eq!(
            decoded("fromJSON(secrets.A && (inputs.on && secrets.B))"),
            Some(true)
        );
        assert_eq!(
            decoded("fromJSON(inputs.on && 'x' || secrets.B)"),
            Some(true)
        );
        assert_eq!(decoded("fromJSON(secrets.A || 'x' && '[]')"), Some(true));
        // Text built from a secret in the last operand still cannot be decided.
        assert_eq!(
            decoded("fromJSON(secrets.A && format('[{0}]', secrets.B))"),
            Some(false)
        );
        // `||` keeps the most certain operand, whichever comes first.
        assert_eq!(
            decoded("fromJSON(format('[{0}]', secrets.B) || secrets.A)"),
            Some(true)
        );
    }

    #[test]
    fn every_secret_but_the_job_token_counts_outside_an_environment() {
        let reads = |t: &str| reads_secret(&parse(t).unwrap());
        assert!(reads("secrets.NPM_TOKEN"));
        assert!(reads("secrets['api_key']"));
        assert!(reads("toJSON(secrets)"));
        assert!(reads("secrets.A || secrets.GITHUB_TOKEN"));
        assert!(reads("!SECRETS.KEY"));
        assert!(!reads("secrets.GITHUB_TOKEN"));
        assert!(!reads("secrets['github_token']"));
        assert!(!reads("github.token"));
        assert!(!reads("format('secrets.{0}', 'KEY')"));
    }
}
