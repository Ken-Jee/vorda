//! `dangerous-triggers` and `excessive-permissions` for `vorda workflows`: triggers that run with
//! this repository's secrets on events from outside, checkouts of the code those events name, and
//! token permissions wider than a job needs.

use super::artipacked::uses_major;
use super::expr::Expr;
use super::guards::condition;
use super::{cut, leading_blank_lines, Mark, Place, Report, Tree, FINDING_WORK};
use serde_json::json;

/// Triggers that run in the base repository, with its secrets and a token that may write, on
/// events anyone can cause (a fork's pull request, a comment, a run of another workflow).
pub(super) const DANGEROUS: [&str; 3] = ["pull_request_target", "workflow_run", "issue_comment"];

/// Parts of a ref, repository or command that name a pull request's head or the commit of the
/// run that triggered this one: code a fork controls. Matched lower-case, spaces removed.
const UNTRUSTED: [&str; 6] = [
    "github.event.pull_request.head.",
    "github.head_ref",
    "github.event.pull_request.merge_commit_sha",
    "github.event.workflow_run.head_",
    "github.event.workflow_run.pull_requests",
    "refs/pull/",
];

/// The work charged for each `run:` line checked, on top of its bytes: each check copies the line.
pub(super) const LINE_WORK: u64 = 64;

fn squashed(text: &str) -> String {
    text.to_ascii_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

fn untrusted(value: &str) -> bool {
    let value = squashed(value);
    UNTRUSTED.iter().any(|u| value.contains(u))
}

/// Git subcommands that bring a commit's files into the working tree.
const GIT_FETCHES: [&str; 7] = [
    "fetch", "checkout", "switch", "pull", "reset", "merge", "worktree",
];

/// Git options (lower-cased) whose value is the next word.
const GIT_VALUE_OPTIONS: [&str; 6] = [
    "-c",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--config-env",
    "--super-prefix",
];

const C_RUNNERS: [&str; 8] = [
    "sh", "bash", "dash", "zsh", "ksh", "python", "python3", "ash",
];

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub(super) enum Dialect {
    Posix,
    PowerShell,
    Cmd,
}

impl Dialect {
    fn named(name: &str) -> Option<Self> {
        match name {
            "pwsh" | "powershell" => Some(Self::PowerShell),
            "cmd" => Some(Self::Cmd),
            _ => None,
        }
    }

    pub(super) fn for_step(tree: &Tree, step: usize, job: usize, root: usize) -> Self {
        let default_shell = |owner| {
            let defaults = tree.get(owner, "defaults")?;
            tree.get(tree.get(defaults, "run")?, "shell")
        };
        let shell = tree
            .get(step, "shell")
            .or_else(|| default_shell(job))
            .or_else(|| default_shell(root))
            .and_then(|n| tree.str(n));
        shell.map_or_else(
            || {
                let windows = tree.get(job, "runs-on").is_some_and(|n| {
                    tree.str(n).is_some_and(|s| s.contains("windows"))
                        || tree
                            .seq(n)
                            .iter()
                            .any(|&n| tree.str(n).is_some_and(|s| s.contains("windows")))
                });
                if windows {
                    Dialect::PowerShell
                } else {
                    Dialect::Posix
                }
            },
            |s| {
                s.split_whitespace()
                    .next()
                    .and_then(Dialect::named)
                    .unwrap_or(Dialect::Posix)
            },
        )
    }

    fn escape(self) -> char {
        match self {
            Self::Posix => '\\',
            Self::PowerShell => '`',
            Self::Cmd => '^',
        }
    }

    fn separator(self, c: char) -> bool {
        "&|".contains(c) || (self != Self::Cmd && c == ';')
    }
}

// Shared by every recursive script scan: both visited characters and copied substitutions
// count, so inline nesting cannot multiply the work beyond a constant times the input.
struct ShellWork {
    left: usize,
    used: u64,
    limited: bool,
}

impl ShellWork {
    fn spend(&mut self, amount: usize) -> bool {
        if amount > self.left {
            self.limited = true;
            return false;
        }
        self.left -= amount;
        self.used += amount as u64;
        true
    }
}

/// `command` with each shell separator and substitution (`;`, `&`, `|`, `(`, `)`, `` ` ``) that
/// starts a new command turned into a space: `;git`, `&&git`, `$(git`. Inside quotes they are
/// text (`git commit -m "a|b"`), except a `$( )` or `` ` ` `` substitution inside double quotes,
/// which runs.
fn separated_at(command: &str, shell: Dialect, depth: usize, work: &mut ShellWork) -> String {
    if command.trim().is_empty() {
        return String::new();
    }
    if work.left == 0 {
        work.limited = true;
        return String::new();
    }
    let mut out = String::with_capacity(command.len());
    // Each open `$(`, `(` or backtick: the quote to return to when it ends, and its closing character.
    type Frame<'a> = (
        Option<char>,
        char,
        Option<(usize, usize, Dialect)>,
        usize,
        &'a str,
    );
    let mut outer: Vec<Frame<'_>> = Vec::new();
    let (mut quote, mut escaped, mut last) = (None, false, ' ');
    let mut script = None;
    let mut word_start = 0;
    let mut previous = "";
    let mut runner = "";
    let mut substitutions = String::new();
    for (at, c) in command.char_indices() {
        if !work.spend(1) {
            break;
        }
        let mut text = true;
        if escaped {
            escaped = false;
        } else if c == shell.escape()
            && match shell {
                Dialect::Cmd => quote.is_none(),
                _ => quote != Some('\''),
            }
        {
            escaped = true;
        } else if quote == Some(c) {
            quote = None;
            if let Some((start, keep, script_shell)) = script.take() {
                out.truncate(keep);
                out.push(' ');
                out.push_str(&separated_at(
                    &command[start..at],
                    script_shell,
                    depth + 1,
                    work,
                ));
                out.push(' ');
                text = false;
            }
        } else if quote.is_none() && (c == '"' || (c == '\'' && shell != Dialect::Cmd)) {
            quote = Some(c);
            // Only executable arguments are scripts. Quoted messages remain literal text.
            let last_word = &command[word_start..at];
            let last_word = if last_word.is_empty() {
                previous
            } else {
                last_word
            };
            let flag = last_word.len() < 32
                && last_word.starts_with('-')
                && !last_word.starts_with("--")
                && last_word[1..].bytes().all(|b| b.is_ascii_alphabetic())
                && last_word[1..].contains('c');
            let script_shell = match (runner, last_word) {
                ("cmd", "/c" | "/k") => Some(Dialect::Cmd),
                ("pwsh" | "powershell", "-c" | "-command") => Some(Dialect::PowerShell),
                ("perl", "-e") => Some(Dialect::Posix),
                _ if last_word == "eval" && shell == Dialect::Posix => Some(shell),
                _ if flag && C_RUNNERS.contains(&runner) => Some(Dialect::Posix),
                _ => None,
            };
            if let Some(script_shell) = script_shell {
                if depth + outer.len() < 4 {
                    script = Some((at + c.len_utf8(), out.len(), script_shell));
                } else {
                    work.limited = true;
                }
            }
        } else if quote.is_none() && outer.last().is_some_and(|&(_, end, _, _, _)| end == c) {
            if let Some((q, _, saved_script, start, saved_runner)) = outer.pop() {
                runner = saved_runner;
                word_start = at + c.len_utf8();
                previous = "";
                if q == Some('"') && saved_script.is_some() && work.spend(out.len() - start) {
                    substitutions.push(' ');
                    substitutions.push_str(&out[start..]);
                    substitutions.push(' ');
                }
                quote = q;
                script = saved_script;
            }
            text = false;
        } else if (quote.is_none() && ((shell == Dialect::Posix && c == '`') || c == '('))
            || (quote == Some('"')
                && ((shell == Dialect::Posix && c == '`')
                    || (shell != Dialect::Cmd && c == '(' && last == '$')))
        {
            outer.push((
                quote,
                if c == '`' { '`' } else { ')' },
                script.take(),
                out.len(),
                runner,
            ));
            word_start = at + c.len_utf8();
            previous = "";
            runner = "";
            quote = None;
            text = false;
        } else if quote.is_none() && (shell.separator(c) || c == ')') {
            text = false;
        }
        out.push(if text { c } else { ' ' });
        if c.is_whitespace() || quote.is_none() && shell.separator(c) {
            if word_start < at {
                previous = &command[word_start..at];
                let name = previous.rsplit(['/', '\\']).next().unwrap_or(previous);
                let name = name.strip_suffix(".exe").unwrap_or(name);
                if quote.is_none()
                    && (C_RUNNERS.contains(&name)
                        || Dialect::named(name).is_some()
                        || name == "perl")
                {
                    runner = name;
                }
            }
            word_start = at + c.len_utf8();
            if quote.is_none() && shell.separator(c) {
                runner = "";
            }
        }
        last = c;
    }
    out.push_str(&substitutions);
    out
}

/// A `run:` command that checks out or fetches the pull request's head: `gh pr checkout`, or a
/// git fetch or switch of such a ref. Reading a commit (`git show`, `git log`) runs none of its
/// code and is not one. A shell comment ends the command.
fn fetches_head(command: &str, shell: Dialect, work: &mut ShellWork) -> bool {
    let command = command.to_ascii_lowercase().replace('\t', " ");
    let command = command.split(" #").next().unwrap_or("").trim();
    if command.starts_with('#') {
        return false;
    }
    let spaced = separated_at(command, shell, 0, work);
    let words: Vec<&str> = spaced.split_whitespace().collect();
    let gh = words.windows(3).any(|w| w == ["gh", "pr", "checkout"]);
    // The subcommand is the first word after `git` that is not an option (or the value of `-c`, `--git-dir` and the like).
    // One forward pass: the search for the next `git` resumes where the last subcommand search
    // stopped, so no word is read twice.
    let mut git = false;
    let mut i = 0;
    while i < words.len() && !git {
        i += 1;
        // A quoted path to git ends in its quote: `"c:\program files\git\bin\git.exe"`.
        let word = words[i - 1];
        let word = (word.strip_suffix(['"', '\'']))
            .filter(|w| w.contains(['/', '\\']))
            .unwrap_or(word);
        let word = word.strip_suffix(".exe").unwrap_or(word);
        if word != "git" && !word.ends_with("/git") && !word.ends_with("\\git") {
            continue;
        }
        while let Some(&w) = words.get(i) {
            if GIT_VALUE_OPTIONS.contains(&w) {
                i += 2;
            } else if w.starts_with('-') {
                i += 1;
            } else {
                git = match w {
                    "worktree" => words.get(i + 1) == Some(&"add"),
                    _ => GIT_FETCHES.contains(&w),
                };
                break;
            }
        }
    }
    gh || (git && (command.contains("pull/") || untrusted(command)))
}

/// Whether a condition lets only pull requests or runs from branches of this repository through:
/// one of the terms it needs (joined by `&&`) compares the head repository's full name with
/// `github.repository`, or, when `forks` (every dangerous trigger is `pull_request_target`), says
/// the head repository is not a fork. Other events have no pull request, so a missing `fork`
/// field makes that term always true.
pub(super) fn same_repository(condition: &Expr, forks: bool) -> bool {
    const HEADS: [&str; 2] = [
        "github.event.pull_request.head.repo.full_name",
        "github.event.workflow_run.head_repository.full_name",
    ];
    const FORK: &str = "github.event.pull_request.head.repo.fork";
    let is = |e: &Expr, path: &str| e.path().as_deref() == Some(path);
    let head = |e: &Expr| HEADS.iter().any(|h| is(e, h));
    let no = |e: &Expr| matches!(e, Expr::Literal(l) if l == "false");
    condition.terms().into_iter().any(|term| match term {
        Expr::Compare(operands, ops) if ops[..] == ["=="] => match &operands[..] {
            [a, b] => {
                (head(a) && is(b, "github.repository"))
                    || (is(a, "github.repository") && head(b))
                    || (forks && is(a, FORK) && no(b))
                    || (forks && no(a) && is(b, FORK))
            }
            _ => false,
        },
        Expr::Not(inner) => forks && is(inner, FORK),
        _ => false,
    })
}

/// An `if:` on the job or step that lets only pull requests or runs from branches of this
/// repository through, so a fork's code never reaches the checkout. A template `if:` (always
/// true) or one that cannot be parsed is no guard.
fn same_repository_only(tree: &Tree, node: usize, forks: bool) -> bool {
    tree.get(node, "if")
        .and_then(|n| tree.str(n))
        .and_then(condition)
        .is_some_and(|c| same_repository(&c, forks))
}

/// Every event the workflow runs on, with the place of its name.
pub(super) fn events(tree: &Tree, root: usize) -> Vec<(String, Mark)> {
    let Some(on) = tree.get(root, "on") else {
        return Vec::new();
    };
    let (on, alias) = tree.resolve(on);
    let named = |n: usize| Some((tree.str(n)?.to_string(), alias.unwrap_or(tree.mark(n))));
    if tree.str(on).is_some() {
        return named(on).into_iter().collect();
    }
    match tree.map(on) {
        Some(entries) => entries.iter().filter_map(|&(k, _)| named(k)).collect(),
        None => tree.seq(on).iter().filter_map(|&n| named(n)).collect(),
    }
}

/// The place of the first line of a scalar's text: exact for a literal block, else the scalar's
/// own; the alias itself when the scalar is reached through one.
pub(super) fn line_mark(tree: &Tree, node: usize) -> Mark {
    let (node, alias) = tree.resolve(node);
    if let Some(mark) = alias {
        return mark;
    }
    let (line, column) = tree.mark(node);
    match tree.str(node) {
        Some(value) if tree.literal.contains(&node) => (line - leading_blank_lines(value), column),
        _ => (line, column),
    }
}

/// Whether `actions/checkout` refuses this step's fork code: from v7 it fails a checkout of a fork
/// pull request's repository, `refs/pull/N/head` or `merge`, or its head or merge commit SHA on
/// `pull_request_target` and `workflow_run`, unless `allow-unsafe-pr-checkout` is `true` (any
/// case). A `${{ }}` value may be `true`, so it does not count; neither does a `ref:` such as
/// `head.ref`, a branch name the check does not cover.
fn refuses_fork(tree: &Tree, uses: usize, reference: &str, inputs: usize) -> bool {
    let input = |key: &str| tree.get(inputs, key).and_then(|v| tree.str(v));
    let blocked = match input("allow-unsafe-pr-checkout").map(str::trim) {
        None => true,
        Some(v) => !v.contains("${{") && !v.eq_ignore_ascii_case("true"),
    };
    let commit = |r: &str| {
        let r = squashed(r);
        r.starts_with("refs/pull/")
            || ["head.sha", "head_sha", "merge_commit_sha", "head_commit.id"]
                .iter()
                .any(|s| r.contains(s))
    };
    blocked
        && uses_major(tree, uses, reference).is_some_and(|v| v >= 7)
        && (input("repository").is_some_and(untrusted) || input("ref").is_some_and(commit))
}

/// A place that checks out or runs code the triggering event names.
struct Checkout<'a> {
    place: Place<'a>,
    mark: Mark,
    value: String,
    guarded: bool,
}

/// The checkouts of untrusted code in one job: `actions/checkout` with such a `ref` or
/// `repository`, a `run:` line that fetches the head, or such a value passed to a reusable workflow.
fn checkouts<'a>(
    tree: &'a Tree,
    place: Place<'a>,
    job: usize,
    root: usize,
    (forks, blocks): (bool, bool),
    out: &mut Vec<Checkout<'a>>,
    unchecked: &mut Vec<serde_json::Value>,
) {
    let job_guard = same_repository_only(tree, job, forks);
    let add = |out: &mut Vec<Checkout<'a>>, place, node: usize, guarded| {
        if let Some(value) = tree.str(node) {
            tree.spend(FINDING_WORK);
            if tree.spent() {
                return;
            }
            out.push(Checkout {
                place,
                mark: tree.mark(node),
                value: cut(value),
                guarded,
            });
        }
    };
    // A `with:` reached through an alias points its findings at the alias.
    let with = |node: usize| tree.get(node, "with").map(|w| tree.resolve(w));
    if let Some((inputs, alias)) = with(job) {
        for &(_, value) in tree.map(inputs).unwrap_or_default() {
            if tree.str(value).is_some_and(untrusted) {
                add(out, place.through(alias), value, job_guard);
            }
        }
    }
    let Some(steps) = tree.get(job, "steps") else {
        return;
    };
    let (steps, alias) = tree.resolve(steps);
    for (i, &step) in tree.seq(steps).iter().enumerate() {
        if tree.spent() {
            return;
        }
        let (step, inner) = tree.resolve(step);
        let place = Place {
            step: Some(i + 1),
            step_id: tree.get(step, "id").and_then(|id| tree.str(id)),
            ..place.through(alias).through(inner)
        };
        let guarded = job_guard || same_repository_only(tree, step, forks);
        let uses = tree.get(step, "uses");
        let checkout = uses
            .and_then(|u| super::uses_str(tree, u))
            .and_then(|u| u.split_once('@'))
            .filter(|(action, _)| action.eq_ignore_ascii_case("actions/checkout"));
        if let Some((inputs, alias)) = with(step).filter(|_| checkout.is_some()) {
            if let (Some(node), Some((_, reference))) = (uses, checkout) {
                if blocks && refuses_fork(tree, node, reference, inputs) {
                    continue;
                }
            }
            for key in ["ref", "repository"] {
                let value = tree.get(inputs, key);
                if let Some(value) = value.filter(|&v| tree.str(v).is_some_and(untrusted)) {
                    add(out, place.through(alias), value, guarded);
                }
            }
        }
        if let Some(run) = tree.get(step, "run") {
            let shell = Dialect::for_step(tree, step, job, root);
            // A line ending in `\` continues on the next, unless it is a comment or the last line;
            // the command is reported at its first line.
            let text = tree.str(run).unwrap_or("");
            let top = line_mark(tree, run);
            let per_line =
                tree.resolve(run).1.is_none() && tree.literal.contains(&tree.resolve(run).0);
            let last = text.split('\n').count() - 1;
            let mut start = None;
            let mut command = String::new();
            for (k, line) in text.split('\n').enumerate() {
                tree.spend(LINE_WORK);
                if tree.spent() {
                    return;
                }
                let first = *start.get_or_insert(k);
                let comment = line.trim_start().starts_with('#');
                match line.trim_end().strip_suffix(shell.escape()) {
                    Some(part) if !comment && k < last => {
                        command.push_str(part);
                        command.push(' ');
                        continue;
                    }
                    _ => command.push_str(line),
                }
                if command.trim().is_empty() {
                    start = None;
                    command.clear();
                    continue;
                }
                let mut work = ShellWork {
                    left: command.len().saturating_mul(8),
                    used: 0,
                    limited: false,
                };
                let fetches = fetches_head(&command, shell, &mut work);
                // `tree.str(run)` already charged for the command's bytes. Charge only
                // work beyond that pass, from nested scans and substitution copies.
                tree.spend(work.used.saturating_sub(command.len() as u64));
                if work.limited {
                    tree.spend(FINDING_WORK);
                    if tree.spent() {
                        return;
                    }
                    unchecked.push(json!({
                        "path": place.path, "line": top.0 + first as u64,
                        "job": place.job.map(cut), "step": place.step,
                        "rule": "dangerous-triggers",
                        "reason": "nested shell script scan limit reached; remaining script text could not be checked",
                    }));
                }
                if fetches {
                    tree.spend(FINDING_WORK);
                    if tree.spent() {
                        return;
                    }
                    out.push(Checkout {
                        place,
                        mark: if per_line {
                            (top.0 + first as u64, top.1)
                        } else {
                            top
                        },
                        value: cut(command.trim()),
                        guarded,
                    });
                }
                start = None;
                command.clear();
            }
        }
    }
}

impl Report {
    /// The trigger and permission checks of one workflow file.
    pub(super) fn triggers_and_permissions(&mut self, path: &str, tree: &Tree, root: usize) {
        let events = events(tree, root);
        let dangerous: Vec<&(String, Mark)> = events
            .iter()
            .filter(|(name, _)| DANGEROUS.contains(&name.as_str()))
            .collect();
        // Each name once, so every checkout finding stays small however often `on:` repeats one.
        let mut names: Vec<&str> = Vec::new();
        for (name, _) in &dangerous {
            if !names.contains(&name.as_str()) {
                names.push(name);
            }
        }
        let forks = names.iter().all(|&n| n == "pull_request_target");
        let blocks = names
            .iter()
            .all(|&n| n == "pull_request_target" || n == "workflow_run");
        let names = names.join(", ");
        let jobs = tree
            .get(root, "jobs")
            .and_then(|j| tree.map(j))
            .unwrap_or_default();
        let top = Place {
            path,
            tree,
            job: None,
            step: None,
            step_id: None,
            alias: None,
        };
        let unchecked_before = self.unchecked.len();
        let mut found = Vec::new();
        // Jobs with no permissions of their own get the workflow's, or the repository default.
        let mut inheriting = Vec::new();
        for &(id, job) in jobs {
            if tree.spent() {
                return;
            }
            let (job, alias) = tree.resolve(job);
            let (Some(name), Some(_)) = (tree.str(id), tree.map(job)) else {
                continue;
            };
            let place = Place {
                job: Some(name),
                alias,
                ..top
            };
            if !dangerous.is_empty() {
                checkouts(
                    tree,
                    place,
                    job,
                    root,
                    (forks, blocks),
                    &mut found,
                    &mut self.unchecked,
                );
            }
            match tree.get(job, "permissions") {
                None => inheriting.push((place, tree.mark(id))),
                Some(permissions) => {
                    self.invalid_permissions(place, permissions);
                    self.broad(tree, place, permissions, None);
                }
            }
        }

        // The checkouts first set each trigger's severity.
        let severity = if found.iter().any(|c| !c.guarded) {
            "high"
        } else if found.is_empty() {
            "low"
        } else {
            "medium"
        };
        for (trigger, mark) in &dangerous {
            let message = match severity {
                "high" => format!("{trigger} runs with your repository's secrets and token on events anyone can cause, and this workflow checks out or runs the event's code; stop checking out untrusted code here or switch to pull_request"),
                "medium" => format!("{trigger} runs with your repository's secrets and token on events anyone can cause, with checkouts limited by if: to your repository's branches; check that guard or switch to pull_request if you do not need secrets"),
                _ if self.unchecked[unchecked_before..].iter().any(|n| n["rule"] == "dangerous-triggers") => format!("{trigger} runs with your repository's secrets and token on events anyone can cause; the checkout check was partial because a nested shell script scan limit was reached; inspect the remaining script or switch to pull_request if you do not need secrets"),
                _ => format!("{trigger} runs with your repository's secrets and token on events anyone can cause; no checkout of the event's code was found, so keep it that way or switch to pull_request if you do not need secrets"),
            };
            self.finding(
                &top,
                *mark,
                json!({
                    "rule": "dangerous-triggers",
                    "severity": severity,
                    "trigger": trigger,
                    "message": message,
                }),
            );
        }
        for c in found {
            let shown = &c.value;
            let message = if c.guarded {
                format!("checks out or runs code from the event ({shown}) under {names}, limited by an if: to your repository's branches; verify the guard covers every path or switch to pull_request if you do not need secrets")
            } else {
                format!("checks out or runs code from the event ({shown}) under {names} with your repository's secrets and token; remove this checkout, limit it with an if: to your repository's branches, or switch to pull_request")
            };
            self.finding(
                &c.place,
                c.mark,
                json!({
                    "rule": "dangerous-triggers",
                    "severity": if c.guarded { "medium" } else { "high" },
                    "trigger": names,
                    "checkout": shown,
                    "message": message,
                }),
            );
        }

        if let Some(permissions) = tree.get(root, "permissions") {
            self.invalid_permissions(top, permissions);
        }
        if inheriting.is_empty() {
            return;
        }
        match tree.get(root, "permissions") {
            Some(permissions) => {
                // Sorted, so reordering jobs keeps the fingerprint.
                let mut jobs: Vec<String> = inheriting
                    .iter()
                    .filter_map(|(place, _)| place.job.map(cut))
                    .collect();
                jobs.sort();
                jobs.dedup();
                self.broad(tree, top, permissions, Some((!dangerous.is_empty(), &jobs)));
            }
            // A reusable workflow's jobs get the calling job's token, judged at the caller.
            None if events.iter().all(|(name, _)| name == "workflow_call")
                && !events.is_empty() => {}
            None => {
                for (place, mark) in inheriting {
                    self.finding(
                        &Place { alias: None, ..place },
                        mark,
                        json!({
                            "rule": "excessive-permissions",
                            "severity": if dangerous.is_empty() { "medium" } else { "high" },
                            "permission": "default",
                            "level": "job",
                            "message": "no permissions: are set on this job or workflow, so it gets your repository's default token, which may be able to write; set permissions: {} or list only the scopes this job needs",
                        }),
                    );
                }
            }
        }
    }

    /// A `permissions:` value GitHub refuses, which makes it run none of the workflow, is an
    /// error: anything but `read-all`, `write-all`, null or scopes set to `read`, `write` or `none`.
    fn invalid_permissions(&mut self, place: Place, node: usize) {
        let tree = place.tree;
        let (node, alias) = tree.resolve(node);
        let place = place.through(alias);
        let mut invalid = Vec::new();
        match tree.str(node) {
            // An empty `permissions:` is null, which GitHub reads as no scopes.
            Some("read-all" | "write-all" | "" | "~" | "null" | "Null" | "NULL") => {}
            Some(value) => invalid.push((value, tree.mark(node))),
            None => {
                for &(_, value) in tree.map(node).unwrap_or_default() {
                    match tree.str(value) {
                        Some("read" | "write" | "none") | None => {}
                        Some(access) => invalid.push((access, tree.mark(value))),
                    }
                }
            }
        }
        for (value, mark) in invalid {
            // Charged like a finding: an alias can repeat one bad block in every job.
            tree.spend(FINDING_WORK);
            if tree.spent() {
                return;
            }
            let (line, _) = place.alias.unwrap_or(mark);
            let value = cut(value);
            self.error(
                place.path,
                &format!("line {line}: invalid permissions value {value} (use read-all, write-all, or scopes set to read, write or none); GitHub will not run this workflow"),
            );
        }
    }

    /// `write-all` and `read-all` anywhere, and `write` scopes at the workflow level that two or
    /// more jobs inherit (for one job they are the same as its own). `workflow` is `None` for a
    /// job's permissions, else whether a trigger is dangerous and the jobs that inherit them,
    /// which a workflow-level finding lists (so its fingerprint changes when another job
    /// starts inheriting the scope).
    fn broad(
        &mut self,
        tree: &Tree,
        place: Place,
        node: usize,
        workflow: Option<(bool, &[String])>,
    ) {
        let level = if workflow.is_some() {
            "workflow"
        } else {
            "job"
        };
        let (node, alias) = tree.resolve(node);
        let place = place.through(alias);
        let mark = tree.mark(node);
        let mut report = |permission: String, severity: &str, message: String, mark: Mark| {
            let mut fields = json!({
                "rule": "excessive-permissions",
                "severity": severity,
                "permission": permission,
                "level": level,
                "message": message,
            });
            if let Some((_, jobs)) = workflow {
                // Each finding copies the list, so the copies are charged like the values read.
                tree.spend(jobs.iter().map(|job| job.len() as u64 + 16).sum());
                fields["jobs"] = json!(jobs);
            }
            self.finding(&place, mark, fields);
        };
        match tree.str(node) {
            Some("write-all") => report(
                "write-all".into(),
                "high",
                "write-all gives the token write access to every scope; set permissions: {} or list only the scopes you need"
                    .into(),
                mark,
            ),
            Some("read-all") => report(
                "read-all".into(),
                "low",
                "read-all gives the token read access to every scope; set permissions: {} or list only the scopes you need".into(),
                mark,
            ),
            _ if workflow.is_some_and(|(_, jobs)| jobs.len() >= 2) => {
                let (dangerous, jobs) = workflow.unwrap_or_default();
                let jobs = jobs.len();
                for &(scope, value) in tree.map(node).unwrap_or_default() {
                    let (Some(scope), Some("write")) = (tree.str(scope), tree.str(value)) else {
                        continue;
                    };
                    let scope = cut(scope);
                    report(
                        format!("{scope}: write"),
                        if dangerous { "high" } else { "medium" },
                        format!("{scope}: write at the workflow level gives write access to all {jobs} jobs that inherit it; set it only on the jobs that need it"),
                        tree.mark(value),
                    );
                }
            }
            _ => {}
        }
    }
}
