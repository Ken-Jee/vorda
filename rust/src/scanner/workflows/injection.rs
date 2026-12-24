//! `template-injection` for `vorda workflows`: `${{ }}` expressions in a `run:` script or an
//! `actions/github-script` `script:` that expand text someone outside the repository can set. GitHub
//! pastes the value into the script before it runs, so a pull request title like `"; curl ... | sh #`
//! becomes code. Values passed through `env:` and read as `"$VAR"` are safe; `${{ env.VAR }}`,
//! `${{ steps.ID.outputs.NAME }}` and `${{ needs.JOB.outputs.NAME }}` are followed to the `env:`,
//! `run:` line or job `outputs:` that sets them in the same file.

use super::expr::{fences, parse, Expr};
use super::github_env::Writes;
use super::triggers::{events, line_mark, DANGEROUS, LINE_WORK};
use super::{cut, Place, Report, Tree};
use serde_json::json;
use std::collections::HashSet;

/// Event fields anyone who can open an issue, pull request, comment, review, discussion or fork
/// can set to any text. `*` stands for one list index. A field below or above one of these (a
/// whole object passed to `toJSON`) counts too.
const ARBITRARY: [&str; 31] = [
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.pull_request.head.ref",
    "github.event.pull_request.head.label",
    "github.event.pull_request.head.repo.default_branch",
    "github.event.pull_request.head.repo.description",
    "github.event.comment.body",
    "github.event.review.body",
    "github.event.review_comment.body",
    "github.event.discussion.title",
    "github.event.discussion.body",
    "github.event.pages.*.page_name",
    "github.event.pages.*.title",
    "github.event.commits.*.message",
    "github.event.commits.*.author.name",
    "github.event.commits.*.author.email",
    "github.event.commits.*.committer.name",
    "github.event.commits.*.committer.email",
    "github.event.head_commit.message",
    "github.event.head_commit.author.name",
    "github.event.head_commit.author.email",
    "github.event.head_commit.committer.name",
    "github.event.head_commit.committer.email",
    "github.event.workflow_run.head_branch",
    "github.event.workflow_run.head_commit.message",
    "github.event.workflow_run.head_commit.author.name",
    "github.event.workflow_run.head_commit.author.email",
    "github.event.workflow_run.display_title",
    "github.head_ref",
];

/// Field names GitHub fills with numbers, booleans, timestamps, hashes, fixed words or names
/// limited to letters, digits, `-`, `_` and `.`: not able to carry shell or script syntax.
const SAFE_LEAVES: [&str; 28] = [
    "number",
    "id",
    "node_id",
    "sha",
    "before",
    "after",
    "action",
    "state",
    "draft",
    "merged",
    "locked",
    "forced",
    "created",
    "deleted",
    "size",
    "comments",
    "commits",
    "additions",
    "deletions",
    "changed_files",
    "run_number",
    "run_attempt",
    "author_association",
    "login",
    "full_name",
    "type",
    "fork",
    "private",
];

/// Events whose payload someone without write access can cause or fill.
const OUTSIDE: [&str; 13] = [
    "pull_request",
    "pull_request_target",
    "pull_request_review",
    "pull_request_review_comment",
    "issues",
    "issue_comment",
    "discussion",
    "discussion_comment",
    "workflow_run",
    "fork",
    "watch",
    "gollum",
    "push",
];

/// Functions whose result is a boolean or a hash, so no text from their arguments reaches the script.
const CLOSED: [&str; 8] = [
    "contains",
    "startswith",
    "endswith",
    "hashfiles",
    "success",
    "failure",
    "always",
    "cancelled",
];

/// Action inputs that run their text as code (a shell, PowerShell, Python or JavaScript script, a
/// jq or yq program, or a template), by action (lower case, no `@ref`): zizmor 1.33.1's list, which
/// takes CodeQL's models and adds four.
const CODE_INPUTS: [(&str, &[&str]); 18] = [
    ("8398a7/action-slack", &["custom_payload"]),
    ("actions/github-script", &["script"]),
    ("appleboy/ssh-action", &["script"]),
    ("azure/cli", &["inlineScript"]),
    ("azure/powershell", &["inlineScript"]),
    ("devorbitus/yq-action-output", &["cmd"]),
    ("gautamkrishnar/blog-post-workflow", &["item_exec"]),
    (
        "imjohnbo/issue-bot",
        &[
            "body",
            "linked-comments-previous-issue-text",
            "linked-comments-new-issue-text",
        ],
    ),
    ("lucasbento/auto-close-issues", &["issue-close-message"]),
    ("mikefarah/yq", &["cmd"]),
    (
        "roots/issue-closer-action",
        &["issue-close-message", "pr-close-message"],
    ),
    ("sergeysova/jq-action", &["cmd"]),
    ("skitionek/notify-microsoft-teams", &["overwrite"]),
    (
        "tibdex/backport",
        &[
            "body_template",
            "head_template",
            "labels_template",
            "title_template",
        ],
    ),
    ("amadevus/pwsh-script", &["script"]),
    ("jannekem/run-python-script-action", &["script"]),
    ("cardinalby/js-eval-action", &["expression"]),
    ("addnab/docker-run-action", &["options", "run"]),
];

/// Finding text for a `run:` script; `{what}` names the value.
const RUN_MESSAGE: &str = "{what} is pasted into this run: script before it runs, so its value can run as shell commands; pass it in env: and use \"$NAME\" instead";
/// Finding text for an `actions/github-script` `script:`; `{what}` names the value.
const SCRIPT_MESSAGE: &str = "{what} is pasted into this actions/github-script before it runs, so its value can run as JavaScript; pass it in env: and use process.env.NAME instead";
/// Finding text for another action input in `CODE_INPUTS`.
const INPUT_MESSAGE: &str = "{what} is pasted into the {input} input of {action}, which runs that input as code, so its value can run as code; pass it in env: and read it from the environment instead";
/// `{what}` for a value read directly from a context.
const DIRECT: &str = "${{ {context} }}";
/// `{what}` for an `env:` value or an output set from such a context.
const VIA: &str = "${{ {via} }} (set from {context})";

/// Whether output `name` (lower case) of action `action` (lower case, no `@ref`) carries text from
/// a pull request or raw GitHub API JSON: the file names from the changed-files actions (not their
/// `_count` numbers), the head branch name from `tj-actions/branch-names`, and the raw response
/// `data` output of `octokit/request-action`.
fn text_output(action: &str, name: &str) -> bool {
    match action {
        "tj-actions/changed-files" | "step-security/changed-files" => {
            name.contains("files") && !name.ends_with("_count")
        }
        "tj-actions/branch-names" => matches!(name, "current_branch" | "head_ref_branch"),
        "octokit/request-action" => name == "data",
        _ => false,
    }
}

/// Most hops followed from a value (an `env:` entry, a step or job output) to the context that sets it.
pub(super) const MAX_HOPS: usize = 4;

/// The context paths (as written, indexes as `.key` or `.*`) whose text can reach the result of
/// an expression: `a || b` and `a && b` give one of their operands, a comparison or `!x` gives
/// `true` or `false`, and calls other than `CLOSED` ones pass on their arguments' text. One that
/// cannot be parsed (or nests too deeply) gives every path-like word in it.
pub(super) fn flows(expression: &str) -> Vec<String> {
    let Some(parsed) = parse(expression) else {
        return expression
            .split(|c: char| !(c.is_ascii_alphanumeric() || "_-.*".contains(c)))
            .map(|word| word.trim_matches('.'))
            .filter(|word| word.starts_with(|c: char| c.is_ascii_alphabetic()))
            .map(str::to_string)
            .collect();
    };
    let mut out = Vec::new();
    let mut todo = vec![&parsed];
    while let Some(e) = todo.pop() {
        match e {
            Expr::Path(path) => out.push(path.clone()),
            Expr::Call(name, args) if !CLOSED.contains(&name.to_ascii_lowercase().as_str()) => {
                todo.extend(args.iter().rev());
            }
            Expr::And(operands) | Expr::Or(operands) => todo.extend(operands.iter().rev()),
            _ => {}
        }
    }
    out
}

/// Where the file's values come from: whether events from outside can start it (or it is an
/// action, whose callers are unknown), whether it can be called with `inputs`, and the inputs
/// declared only as `boolean`, `number` or `choice`, which cannot carry text.
#[derive(Clone, Copy)]
pub(super) struct Scope<'a> {
    pub(super) outside: bool,
    called: bool,
    fixed: &'a HashSet<String>,
    /// Whether and how `github-env` grades writes to `GITHUB_ENV` and `GITHUB_PATH`.
    pub(super) writes: Writes,
}

/// How much of a context path's text someone outside can set: 3 high, 2 medium, 1 low.
fn level(path: &str, scope: Scope) -> Option<u8> {
    let path = path.to_ascii_lowercase();
    let parts: Vec<&str> = path.split('.').collect();
    let arbitrary = ARBITRARY.iter().any(|known| {
        known
            .split('.')
            .zip(&parts)
            .all(|(k, p)| k == *p || k == "*" || *p == "*")
    });
    if arbitrary {
        return Some(if scope.outside { 3 } else { 2 });
    }
    match parts[..] {
        ["inputs", name] | ["github", "event", "inputs", name] if scope.fixed.contains(name) => {
            None
        }
        ["github", "event", "inputs" | "client_payload", _, ..] => Some(1),
        ["github", "event", .., last] if parts.len() > 2 => {
            let safe = SAFE_LEAVES.contains(&last)
                || ["_id", "_sha", "_at", "url"]
                    .iter()
                    .any(|end| last.ends_with(end));
            (!safe).then_some(1)
        }
        ["inputs", _, ..] => Some(if scope.called { 2 } else { 1 }),
        _ => None,
    }
}

/// What a step can read besides contexts: its job's and workflow's `env:` (a step's own comes
/// before these), its job's steps (for `steps.ID.outputs`) and the workflow's jobs (for
/// `needs.JOB.outputs`). An action has only its steps.
#[derive(Clone, Copy)]
pub(super) struct Source<'a> {
    pub(super) scope: Scope<'a>,
    outer: &'a [usize],
    steps: Option<usize>,
    /// How many of `steps` run before the text being read: only they can have written to
    /// `GITHUB_ENV` by then (all of them for a job output).
    before: usize,
    jobs: Option<usize>,
    workflow_env: Option<usize>,
    /// The job's `strategy.matrix`, for `matrix.KEY`.
    matrix: Option<usize>,
}

/// The entry of map `map` whose key is `name` in any case: the key as written and the value.
fn entry(tree: &Tree, map: usize, name: &str) -> Option<(String, usize)> {
    tree.map(map)?
        .iter()
        .find(|&&(key, _)| tree.str(key).is_some_and(|k| k.eq_ignore_ascii_case(name)))
        .map(|&(key, value)| (tree.str(key).unwrap_or(name).to_string(), value))
}

/// The first `env:` in `envs` (innermost first) that sets `name`: its index, the key as written
/// and the value. `exact` compares case, as a shell does for `$NAME`.
pub(super) fn env_entry(
    tree: &Tree,
    envs: &[usize],
    name: &str,
    exact: bool,
) -> Option<(usize, String, usize)> {
    envs.iter().enumerate().find_map(|(i, &env)| {
        let (key, value) = entry(tree, env, name)?;
        (!exact || key == name).then_some((i, key, value))
    })
}

/// The lines of a `run:` script that write `name` (any case) to `file` (`github_output` or
/// `github_env`): `name=` on a line that names the file or inside a `{ ... }` group whose closing
/// line names it, or `name<<DELIM` and the lines after it up to the one holding DELIM.
fn output_lines<'t>(run: &'t str, name: &str, file: &str) -> Vec<&'t str> {
    let name = name.to_ascii_lowercase();
    let at = |line: &str, end: &str| {
        let line = line.to_ascii_lowercase();
        let key = format!("{name}{end}");
        line.match_indices(&key)
            .find(|&(i, _)| {
                !line[..i].ends_with(|c: char| c.is_ascii_alphanumeric() || "_-".contains(c))
            })
            .map(|(i, _)| i + key.len())
    };
    let all: Vec<&str> = run.lines().collect();
    let mut grouped = vec![false; all.len()];
    let mut open = Vec::new();
    for (k, line) in all.iter().enumerate() {
        let line = line.trim();
        if line == "{" || line.ends_with(" {") {
            open.push(k);
        } else if line.starts_with('}') {
            if let Some(start) = open.pop() {
                if line.to_ascii_lowercase().contains(file) {
                    grouped[start + 1..k].fill(true);
                }
            }
        }
    }
    let mut lines = Vec::new();
    let mut until: Option<String> = None;
    for (k, line) in all.into_iter().enumerate() {
        if let Some(delimiter) = &until {
            if has_word(line, delimiter) {
                until = None;
            } else {
                lines.push(line);
            }
            continue;
        }
        if let Some(end) = at(line, "<<") {
            let delimiter: String = line[end..]
                .trim_start_matches(['\'', '"'])
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !delimiter.is_empty() {
                until = Some(delimiter);
            }
            lines.push(line);
        } else if (grouped[k] || line.to_ascii_lowercase().contains(file))
            && at(line, "=").is_some()
        {
            lines.push(line);
        }
    }
    lines
}

/// Whether `word` appears in `line` with no letter, digit or `_` right before or after it.
fn has_word(line: &str, word: &str) -> bool {
    let part = |c: char| c.is_ascii_alphanumeric() || c == '_';
    line.match_indices(word)
        .any(|(i, _)| !line[..i].ends_with(part) && !line[i + word.len()..].starts_with(part))
}

/// The shell variables a line reads: `$NAME` and `${NAME}`.
fn shell_variables(line: &str) -> Vec<&str> {
    line.split('$')
        .skip(1)
        .map(|rest| rest.strip_prefix('{').unwrap_or(rest))
        .map(|rest| {
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(rest.len());
            &rest[..end]
        })
        .filter(|name| name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_'))
        .collect()
}

fn max_level(found: impl Iterator<Item = (u8, String)>) -> Option<(u8, String)> {
    found.max_by_key(|(level, _)| *level)
}

/// The worst outside text the `${{ }}` expressions in `text` can paste, reading `env.NAME` from `envs`.
fn worst_in(
    tree: &Tree,
    text: &str,
    envs: &[usize],
    from: Source,
    hops: usize,
) -> Option<(u8, String)> {
    max_level(
        fences(text)
            .into_iter()
            .flat_map(|(_, inner)| flows(inner))
            .filter_map(|path| taint(tree, &path, envs, from, hops)),
    )
}

/// How much of a context path's text someone outside can set, and the context that sets it:
/// `env.NAME`, `steps.ID.outputs.NAME` (a `run:` step's lines that write it, with the shell
/// variables they read from `env:`) and `needs.JOB.outputs.NAME` are followed up to `MAX_HOPS`.
/// An output of a step that runs an action counts only for the actions in `TEXT_OUTPUTS` (as
/// outside text); other actions' outputs are not followed (their text is unknown).
pub(super) fn taint(
    tree: &Tree,
    path: &str,
    envs: &[usize],
    from: Source,
    hops: usize,
) -> Option<(u8, String)> {
    if hops > MAX_HOPS {
        return None;
    }
    let hops = hops + 1;
    let lower = path.to_ascii_lowercase();
    let parts: Vec<&str> = lower.split('.').collect();
    match parts[..] {
        ["env", name] => match env_entry(tree, envs, name, false) {
            // An `env:` value can read only the `env:` around it.
            Some((i, _, value)) => worst_in(tree, tree.str(value)?, &envs[i + 1..], from, hops),
            // Else an earlier `run:` step of the job that writes it to `GITHUB_ENV`.
            None => max_level(
                tree.seq(from.steps?)
                    .iter()
                    .take(from.before)
                    .enumerate()
                    .filter_map(|(k, &step)| {
                        let run = tree.str(tree.get(step, "run")?)?;
                        let from = Source { before: k, ..from };
                        written(
                            tree,
                            step,
                            output_lines(run, name, "github_env"),
                            from,
                            hops,
                        )
                    }),
            ),
        },
        ["steps", id, "outputs", name] => {
            let step = tree.seq(from.steps?).iter().copied().find(|&step| {
                tree.get(step, "id")
                    .and_then(|i| tree.str(i))
                    .is_some_and(|i| i.eq_ignore_ascii_case(id))
            })?;
            if let Some(uses) = tree
                .get(step, "uses")
                .and_then(|u| super::uses_str(tree, u))
            {
                let action = uses.split('@').next().unwrap_or("").to_ascii_lowercase();
                let text = text_output(&action, name);
                let level = if from.scope.outside { 3 } else { 2 };
                return text.then(|| (level, path.to_string()));
            }
            let run = tree.str(tree.get(step, "run")?)?;
            written(
                tree,
                step,
                output_lines(run, name, "github_output"),
                from,
                hops,
            )
        }
        ["needs", job, "outputs", name] => {
            let (_, job) = entry(tree, from.jobs?, job)?;
            let (_, value) = entry(tree, tree.get(job, "outputs")?, name)?;
            let outer: Vec<usize> = tree
                .get(job, "env")
                .into_iter()
                .chain(from.workflow_env)
                .collect();
            let from = Source {
                outer: &outer,
                steps: tree.get(job, "steps"),
                before: usize::MAX,
                matrix: job_matrix(tree, job),
                ..from
            };
            worst_in(tree, tree.str(value)?, &outer, from, hops)
        }
        ["matrix", ..] => {
            let texts = matrix_texts(tree, from.matrix?, &parts[1..]);
            // A matrix is set before any step runs: it reads no `env:` and no step.
            let from = Source {
                steps: None,
                matrix: None,
                ..from
            };
            max_level(
                texts
                    .into_iter()
                    .filter_map(|text| worst_in(tree, text, &[], from, hops)),
            )
        }
        _ => level(path, from.scope).map(|level| (level, path.to_string())),
    }
}

/// A job's `strategy.matrix`, or the whole `strategy:` when it is one expression.
fn job_matrix(tree: &Tree, job: usize) -> Option<usize> {
    let strategy = tree.get(job, "strategy")?;
    match tree.str(strategy) {
        Some(_) => Some(strategy),
        None => tree.get(strategy, "matrix"),
    }
}

/// The texts that can set `matrix.KEY.FIELD...` (`path` is `KEY` and the fields): the whole matrix
/// when it is one expression, else what the path selects under its `KEY` entry and each `include`
/// entry's `KEY` (and `include` itself when it is one expression). A list stands for each of its
/// items, an expression or text met before the path ends stands for all of it, and an object at
/// the end gives every text in it.
fn matrix_texts<'t>(tree: &'t Tree, matrix: usize, path: &[&str]) -> Vec<&'t str> {
    let mut out = Vec::new();
    let mut todo = Vec::new();
    if let Some(text) = tree.str(matrix) {
        out.push(text);
    }
    let selected = |node| {
        tree.map(node)
            .unwrap_or_default()
            .iter()
            .filter_map(|&(key, value)| {
                let key = tree.str(key)?;
                if path.is_empty() || path[0] == "*" {
                    (!matches!(key, "include" | "exclude"))
                        .then_some((value, usize::from(!path.is_empty())))
                } else {
                    key.eq_ignore_ascii_case(path[0]).then_some((value, 1))
                }
            })
            .collect::<Vec<_>>()
    };
    todo.extend(selected(matrix));
    if let Some((_, include)) = entry(tree, matrix, "include") {
        out.extend(tree.str(include));
        for &row in tree.seq(include) {
            // A row that is one expression can set any key.
            out.extend(tree.str(row));
            todo.extend(selected(row));
        }
    }
    while let Some((node, at)) = todo.pop() {
        tree.spend(1);
        if tree.spent() {
            break;
        }
        if let Some(text) = tree.str(node) {
            out.push(text);
        } else if let Some(field) = path
            .get(at)
            .filter(|&&f| f != "*" && tree.map(node).is_some())
        {
            todo.extend(entry(tree, node, field).map(|(_, value)| (value, at + 1)));
        } else {
            todo.extend(tree.seq(node).iter().map(|&item| (item, at)));
            let fields = tree.map(node).unwrap_or_default();
            todo.extend(
                fields
                    .iter()
                    .map(|&(_, value)| (value, at + usize::from(path.get(at) == Some(&"*")))),
            );
        }
    }
    out
}

/// The worst outside text that `lines` of `step`'s `run:` write: their `${{ }}` expressions and
/// the shell variables they read from `env:`.
fn written(
    tree: &Tree,
    step: usize,
    lines: Vec<&str>,
    from: Source,
    hops: usize,
) -> Option<(u8, String)> {
    let envs: Vec<usize> = tree
        .get(step, "env")
        .into_iter()
        .chain(from.outer.iter().copied())
        .collect();
    max_level(lines.into_iter().flat_map(|line| {
        let shell = shell_variables(line).into_iter().filter_map(|variable| {
            let (i, _, value) = env_entry(tree, &envs, variable, true)?;
            worst_in(tree, tree.str(value)?, &envs[i + 1..], from, hops)
        });
        worst_in(tree, line, &envs, from, hops)
            .into_iter()
            .chain(shell)
            .collect::<Vec<_>>()
    }))
}

/// The worst source of outside text in one expression: its level, the context path, the value
/// it came through when not read directly (`env.NAME` with the name as its `env:` writes it, or
/// an output path), and that `env:` name.
fn worst(
    tree: &Tree,
    expression: &str,
    envs: &[usize],
    from: Source,
) -> Option<(u8, String, Option<String>, Option<String>)> {
    let mut best: Option<(u8, String, Option<String>, Option<String>)> = None;
    for path in flows(expression) {
        let Some((level, context)) = taint(tree, &path, envs, from, 0) else {
            continue;
        };
        if Some(level) <= best.as_ref().map(|b| b.0) {
            continue;
        }
        let env = path
            .get(..4)
            .filter(|p| p.eq_ignore_ascii_case("env."))
            .and_then(|_| env_entry(tree, envs, &path[4..], false))
            .map(|(_, key, _)| key);
        let via = match &env {
            Some(key) => Some(format!("env.{key}")),
            None => (context != path).then(|| path.clone()),
        };
        best = Some((level, context, via, env));
    }
    best
}

/// The `workflow_call` and `workflow_dispatch` inputs (lower-case) whose every declaration is
/// `type: boolean`, `number` or `choice`.
fn fixed_inputs(tree: &Tree, root: usize) -> HashSet<String> {
    let (mut fixed, mut text) = (HashSet::new(), HashSet::new());
    let Some(on) = tree.get(root, "on") else {
        return fixed;
    };
    for event in ["workflow_call", "workflow_dispatch"] {
        let inputs = tree.get(on, event).and_then(|e| tree.get(e, "inputs"));
        for &(name, input) in inputs.and_then(|i| tree.map(i)).unwrap_or_default() {
            if tree.spent() {
                break;
            }
            let Some(name) = tree.str(name) else {
                continue;
            };
            let kind = tree.get(input, "type").and_then(|t| tree.str(t));
            if kind.is_some_and(|k| ["boolean", "number", "choice"].contains(&k)) {
                fixed.insert(name.to_ascii_lowercase());
            } else {
                text.insert(name.to_ascii_lowercase());
            }
        }
    }
    fixed.retain(|name| !text.contains(name));
    fixed
}

impl Report {
    /// The template-injection check of a workflow's job steps or a composite action's steps.
    pub(super) fn injections(&mut self, path: &str, tree: &Tree, root: usize, action: bool) {
        let events = if action {
            Vec::new()
        } else {
            events(tree, root)
        };
        let fixed = if action {
            HashSet::new()
        } else {
            fixed_inputs(tree, root)
        };
        let scope = Scope {
            outside: action || events.iter().any(|(e, _)| OUTSIDE.contains(&e.as_str())),
            called: action || events.iter().any(|(e, _)| e == "workflow_call"),
            fixed: &fixed,
            writes: if action {
                Writes::Action
            } else if events.iter().any(|(e, _)| DANGEROUS.contains(&e.as_str())) {
                Writes::Dangerous
            } else {
                Writes::Off
            },
        };
        let top = Place {
            path,
            tree,
            job: None,
            step: None,
            step_id: None,
            alias: None,
        };
        if action {
            if let Some(steps) = tree.get(root, "runs").and_then(|r| tree.get(r, "steps")) {
                let from = Source {
                    scope,
                    outer: &[],
                    steps: Some(steps),
                    before: usize::MAX,
                    jobs: None,
                    workflow_env: None,
                    matrix: None,
                };
                self.injection_steps(tree, top, steps, from);
            }
            return;
        }
        let workflow_env = tree.get(root, "env");
        let jobs = tree.get(root, "jobs");
        for &(id, job) in jobs.and_then(|j| tree.map(j)).unwrap_or_default() {
            if tree.spent() {
                return;
            }
            let (job, alias) = tree.resolve(job);
            let (Some(name), Some(steps)) = (tree.str(id), tree.get(job, "steps")) else {
                continue;
            };
            let place = Place {
                job: Some(name),
                alias,
                ..top
            };
            let outer: Vec<usize> = tree
                .get(job, "env")
                .into_iter()
                .chain(workflow_env)
                .collect();
            let from = Source {
                scope,
                outer: &outer,
                steps: Some(steps),
                before: usize::MAX,
                jobs,
                workflow_env,
                matrix: job_matrix(tree, job),
            };
            self.injection_steps(tree, place, steps, from);
        }
    }

    fn injection_steps(&mut self, tree: &Tree, place: Place, steps: usize, from: Source) {
        let (steps, alias) = tree.resolve(steps);
        let place = place.through(alias);
        for (i, &step) in tree.seq(steps).iter().enumerate() {
            if tree.spent() {
                return;
            }
            let (step, inner) = tree.resolve(step);
            let place = Place {
                step: Some(i + 1),
                step_id: tree.get(step, "id").and_then(|id| tree.str(id)),
                ..place.through(inner)
            };
            let from = Source { before: i, ..from };
            let envs: Vec<usize> = tree
                .get(step, "env")
                .into_iter()
                .chain(from.outer.iter().copied())
                .collect();
            if let Some((run_key, run)) = super::map_entry(tree, step, "run") {
                self.sink(tree, place, run, (None, "run"), &envs, from);
                self.env_writes(tree, place, run_key, run, &envs, from);
            }
            let action = tree
                .get(step, "uses")
                .and_then(|u| super::uses_str(tree, u))
                .map(|u| u.split('@').next().unwrap_or("").to_ascii_lowercase());
            let inputs = CODE_INPUTS
                .iter()
                .find(|(name, _)| action.as_deref() == Some(*name))
                .map_or(&[][..], |(_, inputs)| inputs);
            if let Some(with) = tree.get(step, "with").filter(|_| !inputs.is_empty()) {
                let (with, alias) = tree.resolve(with);
                for input in inputs {
                    // Action inputs are matched in any case, as GitHub does.
                    if let Some((_, source)) = entry(tree, with, input) {
                        let at = place.through(alias);
                        self.sink(tree, at, source, (action.as_deref(), input), &envs, from);
                    }
                }
            }
        }
    }

    /// Reports each expression in a script that pastes outside text, at its own line in a literal
    /// (`|`) block and at the value otherwise.
    fn sink(
        &mut self,
        tree: &Tree,
        place: Place,
        node: usize,
        (action, sink): (Option<&str>, &str),
        envs: &[usize],
        from: Source,
    ) {
        let Some(text) = tree.str(node) else {
            return;
        };
        let top = line_mark(tree, node);
        let (target, alias) = tree.resolve(node);
        let per_line = alias.is_none() && tree.literal.contains(&target);
        let (mut line, mut seen) = (0, 0);
        for (at, inner) in fences(text) {
            tree.spend(LINE_WORK);
            if tree.spent() {
                return;
            }
            line += text[seen..at].matches('\n').count() as u64;
            seen = at;
            let Some((level, context, via, env)) = worst(tree, inner, envs, from) else {
                continue;
            };
            let what = match &via {
                Some(via) => VIA.replace("{via}", &cut(via)),
                None => DIRECT.to_string(),
            }
            .replace("{context}", &cut(&context));
            let message = match action {
                None => RUN_MESSAGE.to_string(),
                Some("actions/github-script") => SCRIPT_MESSAGE.to_string(),
                Some(name) => INPUT_MESSAGE
                    .replace("{input}", sink)
                    .replace("{action}", name),
            }
            .replace("{what}", &what);
            let mark = if per_line { (top.0 + line, top.1) } else { top };
            let severity = ["low", "medium", "high"][usize::from(level) - 1];
            let mut fields = json!({
                "rule": "template-injection",
                "severity": severity,
                "message": message,
                "sink": sink,
                "context": cut(&context),
                "env": env.as_deref().map(cut),
                "expression": cut(&format!("${{{{{inner}}}}}")),
            });
            if let Some(name) = action.filter(|&a| a != "actions/github-script") {
                fields["action"] = json!(name);
            }
            self.finding(&place, mark, fields);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_text_that_can_reach_the_result_flows() {
        let f = |e: &str| flows(e);
        assert_eq!(f("github.event.issue.title"), ["github.event.issue.title"]);
        assert_eq!(
            f("github.event['Issue'].title"),
            ["github.event.Issue.title"]
        );
        // A long run of `!` is read in a loop, not one call each.
        assert!(f(&format!("{}github.event.issue.title", "!".repeat(20_000))).is_empty());
        assert_eq!(
            f("github.event.commits[0].message"),
            ["github.event.commits.*.message"]
        );
        assert_eq!(f("a || b && c"), ["a", "b", "c"]);
        assert!(f("github.event.issue.title == 'x'").is_empty());
        assert!(f("!github.event.issue.title").is_empty());
        assert!(f("contains(github.event.issue.title, 'x')").is_empty());
        assert_eq!(f("format('{0}', github.head_ref)"), ["github.head_ref"]);
        assert_eq!(f("fromJSON(inputs.x).y"), ["inputs.x"]);
        assert_eq!(f("toJSON(github.event)"), ["github.event"]);
        assert!(f("'github.event.issue.title'").is_empty());
        // Unparseable (or too deeply nested) text gives every path-like word in it.
        assert_eq!(
            f("github.event.issue.title %"),
            ["github.event.issue.title"]
        );
        assert_eq!(
            f(&format!("{}a{}", "(".repeat(100), ")".repeat(100))),
            ["a"]
        );
    }

    #[test]
    fn levels_follow_who_can_set_the_text() {
        let none = HashSet::new();
        let flag: HashSet<String> = ["flag".to_string()].into();
        let pr = Scope {
            outside: true,
            called: false,
            fixed: &none,
            writes: Writes::Off,
        };
        let inside = Scope {
            outside: false,
            called: true,
            fixed: &flag,
            writes: Writes::Off,
        };
        assert_eq!(level("github.event.pull_request.title", pr), Some(3));
        assert_eq!(level("github.event.pull_request.title", inside), Some(2));
        assert_eq!(level("github.event.pull_request", pr), Some(3));
        assert_eq!(level("github.event.commits.*.message", pr), Some(3));
        assert_eq!(level("github.event.pull_request.head.sha", pr), None);
        assert_eq!(level("github.event.pull_request.html_url", pr), None);
        assert_eq!(level("github.event.issue.labels.*.name", pr), Some(1));
        assert_eq!(level("inputs.name", inside), Some(2));
        assert_eq!(level("inputs.name", pr), Some(1));
        assert_eq!(level("inputs.flag", inside), None);
        assert_eq!(level("github.event.inputs.flag", inside), None);
        assert_eq!(level("github.event.pull_request.head.repo.fork", pr), None);
        assert_eq!(level("GitHub.Event.Issue.Title", pr), Some(3));
        assert_eq!(level("github.event.inputs.sha", pr), Some(1));
        assert_eq!(level("github.event.client_payload.url", pr), Some(1));
        assert_eq!(level("github.sha", pr), None);
        assert_eq!(level("secrets.token", pr), None);
    }
}
