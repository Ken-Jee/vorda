//! Guard soundness for `vorda workflows`: `if:` conditions that do not check what they seem to
//! (`bot-conditions`, `unsound-condition`, `unsound-contains`) and pseudo-ternaries such as
//! `${{ a && '' || b }}` that never give their middle value (`unsound-ternary`).

use super::expr::{fences, parse, Expr};
use super::obfuscation::{constant_expression, expression_fields};
use super::triggers::{events, line_mark, same_repository, DANGEROUS, LINE_WORK};
use super::{cut, Node, Place, Report, Tree, MAX_DEPTH};
use serde_json::{json, Value};
use std::collections::HashMap;

/// The ids `github.actor_id` takes for Dependabot (its app, its account and the old preview
/// account) and Renovate.
const BOT_IDS: [&str; 4] = ["29110", "49699333", "27856297", "29139614"];

/// `contains()` needles someone outside the repository picks: a branch name or an account.
const PICKED: [&str; 3] = ["github.head_ref", "github.actor", "github.triggering_actor"];

/// `contains()` needles set by whoever pushes or calls: refs, inputs and `env:` values. A name
/// ending in `.` covers every name below it.
const PUSHED: [&str; 6] = [
    "github.ref",
    "github.ref_name",
    "github.base_ref",
    "github.sha",
    "inputs.",
    "env.",
];

const BOT_MESSAGE: &str = "this if: trusts the run because the actor is a bot, but github.actor is whoever acted last, not who wrote the code, so a fork's pull request can run with Dependabot as its actor; check the pull request author (github.event.pull_request.user.login) instead";
const TEMPLATE_MESSAGE: &str = "this if: mixes ${{ }} with other text (a block's trailing newline counts), so GitHub reads it as text and treats it as always true; put one ${{ }} around the whole condition, drop the ${{ }}, or end a block with |- or >-";
const CONTAINS_MESSAGE: &str = "{call} checks for part of a text, not an item in a list, so a shorter or partial value also passes; use a list (fromJSON('[...]')) or == comparisons joined with ||";
const TERNARY_MESSAGE: &str = "{expression} never returns its middle value because that value is always false, so && falls through to ||; use case(condition, value, fallback) or swap the values and negate the condition";

/// Whether an `if:` value is a template: a `${{` that is not one fence around the whole value,
/// so GitHub reads it as text, which is always true.
fn template(condition: &str) -> bool {
    let whole = matches!(fences(condition)[..], [(0, inner)] if inner.len() + 5 == condition.len());
    condition.contains("${{") && !whole
}

/// The expression an `if:` value checks, or `None` when it is a template or cannot be parsed.
pub(super) fn condition(value: &str) -> Option<Expr> {
    if template(value) {
        return None;
    }
    match fences(value)[..] {
        [(_, inner)] => parse(inner),
        _ => parse(value),
    }
}

fn actor(e: &Expr) -> bool {
    matches!(
        e.path().as_deref(),
        Some("github.actor" | "github.triggering_actor")
    )
}

fn bot_name(e: &Expr) -> bool {
    matches!(e, Expr::Text(t) if t.to_ascii_lowercase().ends_with("[bot]"))
}

fn bot_id(e: &Expr) -> bool {
    matches!(e, Expr::Text(t) | Expr::Literal(t) if BOT_IDS.contains(&t.as_str()))
}

/// `github.actor == 'NAME[bot]'` (either way round), `github.actor_id == ID` of a known bot, or
/// `startsWith`, `endsWith` or `contains` of the actor with a word holding `bot`.
fn bot_check(e: &Expr) -> bool {
    match e {
        Expr::Compare(operands, ops) if ops[..] == ["=="] => {
            let [a, b] = &operands[..] else {
                return false;
            };
            let id = |x: &Expr| x.path().as_deref() == Some("github.actor_id");
            (actor(a) && bot_name(b))
                || (bot_name(a) && actor(b))
                || (id(a) && bot_id(b))
                || (bot_id(a) && id(b))
        }
        Expr::Call(name, args) => {
            matches!(
                name.to_ascii_lowercase().as_str(),
                "startswith" | "endswith" | "contains"
            ) && matches!(&args[..], [a, Expr::Text(t)] if actor(a) && t.to_ascii_lowercase().contains("bot"))
        }
        _ => false,
    }
}

/// The severity of `contains('TEXT', NEEDLE)`, by who sets the needle; `None` for other calls.
fn loose_contains(e: &Expr) -> Option<&'static str> {
    let Expr::Call(name, args) = e else {
        return None;
    };
    let [Expr::Text(_), needle] = &args[..] else {
        return None;
    };
    let needle = needle
        .path()
        .filter(|_| name.eq_ignore_ascii_case("contains"))?;
    let under = |names: &[&str]| {
        names
            .iter()
            .any(|n| needle == *n || (n.ends_with('.') && needle.starts_with(n)))
    };
    Some(if under(&PICKED) {
        "high"
    } else if under(&PUSHED) {
        "medium"
    } else {
        "low"
    })
}

fn falsy(e: &Expr) -> bool {
    match e {
        Expr::Text(t) => t.is_empty(),
        Expr::Literal(l) => l == "false" || l == "null" || l.parse::<f64>() == Ok(0.0),
        _ => false,
    }
}

/// `COND && VALUE || FALLBACK` with a VALUE that is always false, so the result is always
/// FALLBACK, unless COND is made only of constants.
fn ternary(e: &Expr) -> bool {
    e.walk(true).iter().any(|e| {
        let Expr::Or(operands) = e else {
            return false;
        };
        operands[..operands.len() - 1].iter().any(|o| match o {
            Expr::And(terms) => {
                let (value, cond) = terms.split_last().expect("&& has operands");
                falsy(value)
                    && cond.iter().any(|c| {
                        c.walk(true)
                            .iter()
                            .any(|e| matches!(e, Expr::Path(_) | Expr::Call(..)))
                    })
            }
            _ => false,
        })
    })
}

/// The top-level keys of a workflow or action file whose values can hold expressions.
const ROOT_KEYS: [&str; 9] = [
    "on",
    "run-name",
    "env",
    "concurrency",
    "defaults",
    "jobs",
    "runs",
    "outputs",
    "inputs",
];

/// Where a value sits in a workflow or action file, as far as these rules care.
#[derive(Clone, Copy, PartialEq)]
enum Level {
    Root,
    Runs,
    Jobs,
    Job,
    Steps,
    Step,
    Inside,
}

/// What one value holds, as (lines below the value's first line, finding fields): for an `if:`,
/// the condition checks at the `if:` itself (offset 0), then each pseudo-ternary.
fn hits(tree: &Tree, text: &str, is_if: bool, is_run: bool, walk: &Walk) -> Vec<(u64, Value)> {
    let dangerous = walk.dangerous;
    let mut out = Vec::new();
    let shown = cut(text.trim());
    let finding = |rule: &str, severity: &str, message: String| {
        (
            0,
            json!({"rule": rule, "severity": severity, "message": message, "expression": shown}),
        )
    };
    let found = fences(text);
    if is_if {
        if template(text) {
            let severity = if dangerous { "high" } else { "medium" };
            out.push(finding(
                "unsound-condition",
                severity,
                TEMPLATE_MESSAGE.into(),
            ));
        }
        let parsed: Vec<Expr> = match found[..] {
            [] => parse(text).into_iter().collect(),
            _ => found.iter().filter_map(|(_, inner)| parse(inner)).collect(),
        };
        let loose = parsed
            .iter()
            .flat_map(|e| e.walk(true))
            .filter_map(|e| Some((e, loose_contains(e)?)))
            .max_by_key(|(_, severity)| {
                ["low", "medium", "high"].iter().position(|s| s == severity)
            });
        if let Some((Expr::Call(_, args), severity)) = loose {
            if let [Expr::Text(haystack), needle] = &args[..] {
                let needle = needle.path().map(|p| cut(&p)).unwrap_or_default();
                let call = format!("contains('{}', {needle})", cut(haystack));
                let message = CONTAINS_MESSAGE.replace("{call}", &call);
                out.push(finding("unsound-contains", severity, message));
            }
        }
        if parsed
            .iter()
            .any(|e| e.walk(false).into_iter().any(bot_check))
        {
            // A template if: is always true, so a guard inside it limits nothing.
            let guarded = !template(text) && parsed.iter().any(|e| same_repository(e, walk.forks));
            let severity = match (dangerous, guarded) {
                (true, false) => "high",
                (true, true) => "medium",
                _ => "low",
            };
            out.push(finding("bot-conditions", severity, BOT_MESSAGE.into()));
        }
    }
    let whole = [(0, text)];
    let expressions = if found.is_empty() && is_if {
        &whole[..]
    } else {
        &found[..]
    };
    let (mut line, mut seen) = (0, 0);
    for &(at, inner) in expressions {
        tree.spend(LINE_WORK);
        if tree.spent() {
            break;
        }
        line += text[seen..at].matches('\n').count() as u64;
        seen = at;
        let Some(expr) = parse(inner) else {
            continue;
        };
        if ternary(&expr) {
            let expression = match found.is_empty() {
                true => cut(&format!("${{{{ {} }}}}", inner.trim())),
                false => cut(&format!("${{{{{inner}}}}}")),
            };
            out.push((
                line,
                json!({
                    "rule": "unsound-ternary",
                    "severity": "low",
                    "message": TERNARY_MESSAGE.replace("{expression}", &expression),
                    "expression": expression,
                }),
            ));
        }
        if is_run && constant_expression(&expr) {
            out.push((line, expression_fields(inner)));
        }
    }
    out
}

/// One file's walk: whether outsiders can start it, and what each value read so far holds.
struct Walk {
    dangerous: bool,
    /// Every dangerous trigger is `pull_request_target`, so `github.event.pull_request` is set.
    forks: bool,
    read: HashMap<(usize, bool, bool), Vec<(u64, Value)>>,
}

impl Report {
    /// The guard soundness checks of one workflow or action file: every string value, each read
    /// once however often YAML aliases reuse it, with its findings repeated at each use.
    pub(super) fn guards(&mut self, path: &str, tree: &Tree, root: usize, action: bool) {
        let events = events(tree, root);
        let risky: Vec<&str> = events
            .iter()
            .map(|(name, _)| name.as_str())
            .filter(|name| DANGEROUS.contains(name))
            .collect();
        let dangerous = !action && !risky.is_empty();
        let top = Place {
            path,
            tree,
            job: None,
            step: None,
            step_id: None,
            alias: None,
        };
        let mut walk = Walk {
            dangerous,
            forks: risky.iter().all(|&name| name == "pull_request_target"),
            read: HashMap::new(),
        };
        self.values(&mut walk, top, root, Level::Root, 0);
    }

    /// Checks every string value under `node`. Top-level keys GitHub does not read, and jobs and
    /// steps that are not maps, are skipped (GitHub refuses them), so an alias bomb there is never
    /// expanded.
    fn values(&mut self, walk: &mut Walk, place: Place, node: usize, level: Level, depth: usize) {
        let tree = place.tree;
        let (node, alias) = tree.resolve(node);
        let place = place.through(alias);
        // A YAML alias inside an alias can nest past the parser's limit; real files stay far below it.
        if depth > MAX_DEPTH || tree.spent() {
            return;
        }
        if let Some(entries) = tree.map(node) {
            for &(key, value) in entries {
                if tree.spent() {
                    return;
                }
                let name = tree.str(key);
                let (inner, place) = match (level, name) {
                    (Level::Root, Some("jobs")) => (Level::Jobs, place),
                    (Level::Root, Some("runs")) => (Level::Runs, place),
                    (Level::Jobs, Some(id)) => (
                        Level::Job,
                        Place {
                            job: Some(id),
                            ..place
                        },
                    ),
                    (Level::Job | Level::Runs, Some("steps")) => (Level::Steps, place),
                    _ => (Level::Inside, place),
                };
                let is_if = name == Some("if") && matches!(level, Level::Job | Level::Step);
                let is_run = name == Some("run") && level == Level::Step;
                let read = match level {
                    Level::Root => name.is_some_and(|n| ROOT_KEYS.contains(&n)),
                    _ => inner != Level::Job || tree.map(value).is_some(),
                };
                if !read {
                    continue;
                }
                if !self.value(walk, place, Some(key), value, (is_if, is_run)) {
                    self.values(walk, place, value, inner, depth + 1);
                }
            }
            return;
        }
        for (i, &item) in tree.seq(node).iter().enumerate() {
            if tree.spent() {
                return;
            }
            let (inner, place) = match level {
                Level::Steps => {
                    if tree.map(item).is_none() {
                        continue;
                    }
                    let step = tree.resolve(item).0;
                    let id = tree.get(step, "id").and_then(|id| tree.str(id));
                    (
                        Level::Step,
                        Place {
                            step: Some(i + 1),
                            step_id: id,
                            ..place
                        },
                    )
                }
                _ => (Level::Inside, place),
            };
            if !self.value(walk, place, None, item, (false, false)) {
                self.values(walk, place, item, inner, depth + 1);
            }
        }
    }

    /// Reports what a string value holds, at each use; `false` when it is not a string.
    fn value(
        &mut self,
        walk: &mut Walk,
        place: Place,
        key: Option<usize>,
        node: usize,
        (is_if, is_run): (bool, bool),
    ) -> bool {
        let tree = place.tree;
        let (target, alias) = tree.resolve(node);
        if !matches!(tree.nodes[target].0, Node::Scalar(_)) {
            return false;
        }
        tree.spend(LINE_WORK);
        let key_read = (target, is_if, is_run);
        if !walk.read.contains_key(&key_read) {
            let Some(text) = tree.str(target) else {
                return true;
            };
            let found = hits(tree, text, is_if, is_run, walk);
            walk.read.insert(key_read, found);
        }
        let found = &walk.read[&key_read];
        // Per line inside a literal block; an alias or other value points at its start.
        let top = line_mark(tree, node);
        let per_line = alias.is_none() && tree.literal.contains(&target);
        for (line, fields) in found.iter() {
            let mark = match key {
                Some(key) if is_if && fields["rule"] != "unsound-ternary" => tree.mark(key),
                _ if per_line => (top.0 + line, top.1),
                _ => top,
            };
            self.finding(&place, mark, fields.clone());
        }
        true
    }
}
