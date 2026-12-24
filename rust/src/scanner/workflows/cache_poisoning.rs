//! `cache-poisoning` for `vorda workflows`. Two ways a GitHub Actions cache carries one run's
//! files into another:
//!
//! - Reads in a release: a step that restores a cache in a job that releases (the workflow runs
//!   on tag pushes, pushes to a release branch or the `release` event, or the job or a job that
//!   needs it publishes). An entry saved by any run on the default branch then lands in what you
//!   release.
//! - Writes on a dangerous trigger: `cache-mode: write` or `write-only` on a job, or on the
//!   workflow, that runs on `pull_request_target`, `workflow_run` or `issue_comment`, so outside
//!   events can save entries other workflows restore.

use super::artipacked::uses_major;
use super::expr::Expr;
use super::guards::condition;
use super::triggers::{events, DANGEROUS, LINE_WORK};
use super::{cut, Place, Report, Tree};
use serde_json::json;
use std::collections::HashSet;

const READ_MESSAGE: &str = "this step restores a cache in a job that releases ({why}), so a cache entry saved by another run on the default branch can change what you release; {fix}, or set cache-mode: none on the job";
const MAYBE_MESSAGE: &str = "this step may restore a cache (an expression, an unknown version or package.json decides) in a job that releases ({why}), so a cache entry saved by another run on the default branch can change what you release; {fix}, or set cache-mode: none on the job";
const WRITE_MESSAGE: &str = "cache-mode: {mode} lets runs started by {trigger}, which outside users can trigger, save cache entries that other workflows (including releases) restore; set cache-mode: none or read";

/// Whether a step restores a cache, from least to most certain.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Cache {
    Off,
    Maybe,
    On,
}

/// Why a workflow's runs are releases, and what a release run sees.
#[derive(Clone, Copy)]
struct Release {
    why: &'static str,
    /// Every release run is a tag push or a `release` event, so `github.ref` is a tag.
    tags: bool,
    /// `github.event_name` in every release run, when it is always the same.
    event: Option<&'static str>,
    /// Read for the other runs instead: none of them is on a tag.
    outside: bool,
    /// A `push` with no ref filter, which also runs on every tag push.
    any_push: bool,
}

/// Events whose runs can be on any ref, a tag included.
const ANY_REF: [&str; 6] = [
    "workflow_dispatch",
    "workflow_call",
    "repository_dispatch",
    "create",
    "deployment",
    "deployment_status",
];

/// The workflow's runs that are not releases, when none of them can be on a tag: every release
/// run is a tag push or a `release` event and no other trigger can pick a tag.
fn outside(release: Option<&Release>, events: &[String]) -> Option<Release> {
    let release = release.filter(|r| r.tags && !r.any_push)?;
    if events.iter().any(|e| ANY_REF.contains(&e.as_str())) {
        return None;
    }
    Some(Release {
        outside: true,
        ..*release
    })
}

/// The release triggers in the workflow's `on:`: `release`, a `push` with `tags:` or
/// `tags-ignore:`, or a `push` whose `branches:` names a release branch.
fn release(tree: &Tree, root: usize) -> Option<Release> {
    let on = tree.get(root, "on")?;
    let (mut tag, mut branch, mut event, mut any_push) = (false, false, false, false);
    match tree.map(on) {
        Some(entries) => {
            for &(key, value) in entries {
                match tree.str(key) {
                    Some("release") => event = true,
                    Some("push") => {
                        any_push |= ["branches", "branches-ignore", "tags", "tags-ignore"]
                            .iter()
                            .all(|k| tree.get(value, k).is_none());
                        tag |= tree.get(value, "tags").is_some()
                            || tree.get(value, "tags-ignore").is_some();
                        if let Some(names) = tree.get(value, "branches") {
                            let named = |n: usize| {
                                tree.str(n)
                                    .is_some_and(|b| b.to_ascii_lowercase().contains("release"))
                            };
                            branch |= named(names) || tree.seq(names).iter().any(|&n| named(n));
                        }
                    }
                    _ => {}
                }
            }
        }
        None => {
            let named = |want: &str| {
                tree.str(on) == Some(want)
                    || tree.seq(on).iter().any(|&n| tree.str(n) == Some(want))
            };
            event = named("release");
            any_push = named("push");
        }
    }
    let why = match (tag, event, branch) {
        (true, _, _) => "the workflow runs on tag pushes",
        (_, true, _) => "the workflow runs on release events",
        (_, _, true) => "the workflow runs on pushes to a release branch",
        _ => return None,
    };
    Some(Release {
        why,
        tags: !branch,
        event: match (tag, event) {
            (true, false) => Some("push"),
            (false, true) => Some("release"),
            _ => None,
        },
        outside: false,
        any_push,
    })
}

/// The value an expression has in every release run, when the release triggers settle it:
/// `true`, `false`, `!`, `&&`, `||`, `startsWith(github.ref, ...)` and `==` or `!=` on
/// `github.ref_type` or `github.event_name`. With `outside`, the value in every other run.
fn in_release(e: &Expr, release: &Release) -> Option<bool> {
    if !release.tags {
        return None;
    }
    match e {
        Expr::Literal(l) if l == "true" => Some(true),
        Expr::Literal(l) if l == "false" => Some(false),
        Expr::Not(inner) => in_release(inner, release).map(|b| !b),
        Expr::And(all) => {
            let values: Vec<_> = all.iter().map(|e| in_release(e, release)).collect();
            if values.contains(&Some(false)) {
                Some(false)
            } else {
                values.iter().all(|v| *v == Some(true)).then_some(true)
            }
        }
        Expr::Or(any) => {
            let values: Vec<_> = any.iter().map(|e| in_release(e, release)).collect();
            if values.contains(&Some(true)) {
                Some(true)
            } else {
                values.iter().all(|v| *v == Some(false)).then_some(false)
            }
        }
        Expr::Call(name, args) if name.eq_ignore_ascii_case("startswith") => match &args[..] {
            [Expr::Path(p), Expr::Text(prefix)] if p.eq_ignore_ascii_case("github.ref") => {
                let prefix = prefix.to_ascii_lowercase();
                if release.outside {
                    prefix.starts_with("refs/tags/").then_some(false)
                } else if "refs/tags/".starts_with(&prefix) {
                    Some(true)
                } else if prefix.starts_with("refs/tags/") {
                    None
                } else {
                    Some(false)
                }
            }
            _ => None,
        },
        Expr::Compare(sides, ops) if sides.len() == 2 => {
            let known = |e: &Expr| match e.path()?.as_str() {
                "github.ref_type" => Some("tag"),
                "github.event_name" => release.event,
                _ => None,
            };
            let (value, text) = match (&sides[0], &sides[1]) {
                (Expr::Text(t), other) | (other, Expr::Text(t)) => (known(other)?, t),
                _ => return None,
            };
            let same = value.eq_ignore_ascii_case(text);
            // Outside releases only a value the release runs always have is known to differ,
            // and only when that value means a release (a tag, or the `release` event).
            if release.outside && !(same && (value == "tag" || value == "release")) {
                return None;
            }
            let same = same && !release.outside;
            match ops[..] {
                ["=="] => Some(same),
                ["!="] => Some(!same),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Whether an `if:` value is false in every release run.
fn never_in_release(tree: &Tree, node: usize, release: Option<&Release>) -> bool {
    let (Some(release), Some(value)) = (release, tree.get(node, "if").and_then(|n| tree.str(n)))
    else {
        return false;
    };
    condition(value).and_then(|c| in_release(&c, release)) == Some(false)
}

/// A boolean input: `absent` when left out; otherwise on when it is `true` (or `yes`, `1`) and
/// `on_when` is true, or when it is anything else and `on_when` is false.
fn flag(value: Option<&str>, absent: Cache, on_when: bool, release: Option<&Release>) -> Cache {
    let Some(value) = value.map(str::trim) else {
        return absent;
    };
    let set = if value.contains("${{") {
        match condition(value)
            .zip(release)
            .and_then(|(c, r)| in_release(&c, r))
        {
            Some(set) => set,
            None => return Cache::Maybe,
        }
    } else {
        matches!(value.to_ascii_lowercase().as_str(), "true" | "yes" | "1")
    };
    if set == on_when {
        Cache::On
    } else {
        Cache::Off
    }
}

/// A text input that turns the cache on when set to one of `values` (to anything when empty).
fn text(value: Option<&str>, values: &[&str]) -> Cache {
    match value.map(str::trim) {
        None | Some("") => Cache::Off,
        Some(v) if v.contains("${{") => Cache::Maybe,
        Some(v) if values.is_empty() || values.contains(&v.to_ascii_lowercase().as_str()) => {
            Cache::On
        }
        Some(_) => Cache::Off,
    }
}

/// Whether the action `action` (lower case, no `@ref`) restores a cache with these inputs and
/// this major version, and how to turn it off; `None` for an action that never does.
fn restores(
    action: &str,
    input: &dyn Fn(&str) -> Option<String>,
    major: Option<u64>,
    release: Option<&Release>,
) -> Option<(Cache, &'static str)> {
    let get = |name: &str| input(name);
    let flag = |name: &str, absent: Cache, on_when: bool| {
        flag(get(name).as_deref(), absent, on_when, release)
    };
    let text = |name: &str, values: &[&str]| text(get(name).as_deref(), values);
    // Off, on or unknown by version: `None` is a branch or a SHA with no version comment.
    let since = |first: u64| match major {
        Some(m) if m >= first => Cache::On,
        Some(_) => Cache::Off,
        None => Cache::Maybe,
    };
    Some(match action {
        "actions/cache" | "actions/cache/restore" | "swatinem/rust-cache" => (
            flag("lookup-only", Cache::On, false),
            "set lookup-only: true",
        ),
        "actions/setup-java" | "actions/setup-python" | "graalvm/setup-graalvm" => {
            (text("cache", &[]), "remove the cache input")
        }
        // setup-go caches by default from v4.
        "actions/setup-go" => (flag("cache", since(4), true), "set cache: false"),
        "actions/setup-node" => {
            // From v5, package-manager-cache (on unless false) caches npm projects whose
            // package.json names npm as packageManager, which this check does not read.
            let automatic = match flag("package-manager-cache", Cache::Maybe, true) {
                Cache::Off => Cache::Off,
                _ => since(5).min(Cache::Maybe),
            };
            (
                text("cache", &["npm", "yarn", "pnpm"]).max(automatic),
                "remove the cache input and set package-manager-cache: false",
            )
        }
        "actions/setup-dotnet" | "pnpm/setup" => {
            (flag("cache", Cache::Off, true), "remove the cache input")
        }
        // enable-cache defaults to auto (on for GitHub-hosted runners) before v10.
        "astral-sh/setup-uv" => {
            let value = get("enable-cache");
            let state = match value.as_deref().map(str::trim) {
                Some(v) if v.eq_ignore_ascii_case("auto") => match major {
                    Some(m) if m >= 10 => Cache::Off,
                    Some(_) => Cache::On,
                    None => Cache::Maybe,
                },
                Some(_) => flag("enable-cache", Cache::Off, true),
                None => match major {
                    Some(m) if m >= 10 => Cache::Off,
                    Some(_) => Cache::On,
                    None => Cache::Maybe,
                },
            };
            (state, "set enable-cache: false")
        }
        "ruby/setup-ruby" => (
            flag("bundler-cache", Cache::Off, true),
            "remove bundler-cache: true",
        ),
        "pyo3/maturin-action" => (flag("sccache", Cache::Off, true), "remove sccache: true"),
        "mlugg/setup-zig" => (flag("use-cache", Cache::On, true), "set use-cache: false"),
        "oven-sh/setup-bun" => (flag("no-cache", Cache::On, false), "set no-cache: true"),
        "determinatesystems/magic-nix-cache-action" => (
            flag("use-gha-cache", Cache::On, true),
            "set use-gha-cache: false",
        ),
        "gradle/actions/setup-gradle" => (
            flag("cache-disabled", Cache::On, false),
            "set cache-disabled: true",
        ),
        // setup-buildx caches the buildx binary only when a version is asked for.
        "docker/setup-buildx-action" => (
            text("version", &[]).min(flag("cache-binary", Cache::On, true)),
            "set cache-binary: false",
        ),
        "actions-rust-lang/setup-rust-toolchain" | "jdx/mise-action" => {
            (flag("cache", Cache::On, true), "set cache: false")
        }
        "ramsey/composer-install" => (
            flag("ignore-cache", Cache::On, false),
            "set ignore-cache: true",
        ),
        "mozilla-actions/sccache-action"
        | "nix-community/cache-nix-action"
        | "awalsh128/cache-apt-pkgs-action" => {
            (Cache::On, "remove this step from jobs that release")
        }
        _ => return None,
    })
}

/// Actions that publish what a job built (the same list as zizmor's).
const PUBLISHERS: [&str; 19] = [
    "pypa/gh-action-pypi-publish",
    "rubygems/release-gem",
    "jreleaser/release-action",
    "goreleaser/goreleaser-action",
    "softprops/action-gh-release",
    "release-drafter/release-drafter",
    "googleapis/release-please-action",
    "docker/build-push-action",
    "redhat-actions/push-to-registry",
    "aws-actions/amazon-ecs-deploy-task-definition",
    "aws-actions/aws-cloudformation-github-deploy",
    "azure/aci-deploy",
    "azure/container-apps-deploy-action",
    "azure/functions-action",
    "azure/sql-action",
    "cloudflare/wrangler-action",
    "google-github-actions/deploy-appengine",
    "google-github-actions/deploy-cloudrun",
    "google-github-actions/deploy-cloud-functions",
];

/// Commands that publish a package, image or release.
const PUBLISH_COMMANDS: [&str; 12] = [
    "npm publish",
    "pnpm publish",
    "yarn publish",
    "yarn npm publish",
    "cargo publish",
    "twine upload",
    "uv publish",
    "poetry publish",
    "gem push",
    "docker push",
    "gh release create",
    "gh release upload",
];

/// Words that may stand before a command in the same shell command: `sudo npm publish`,
/// `if cargo publish; then`, `then docker push`.
const PREFIXES: [&str; 13] = [
    "sudo", "then", "do", "else", "if", "while", "until", "!", "exec", "time", "command", "nohup",
    "env",
];

/// The parts of one `run:` line that the shell runs, split at `;`, `&&`, `||`, `|`, `&`, brackets
/// and backticks. Quoted text is only text (`echo "npm publish"`) unless it follows a `-c` flag
/// (`bash -c "npm publish"`, `sh -ec '...'`), where it is split the same way, and a `#` that
/// starts a word outside quotes starts a comment.
fn commands(line: &str) -> Vec<String> {
    let mut out = String::new();
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                chars.next();
                out.push('_');
            }
            '#' if out.is_empty() || out.ends_with(|c: char| c.is_whitespace() || c == ';') => {
                break
            }
            '\'' | '"' => {
                let runs = runs_text(out.rsplit(';').next().unwrap_or_default());
                let mut text = String::new();
                while let Some(q) = chars.next() {
                    if q == c {
                        break;
                    }
                    if q == '\\' && c == '"' {
                        chars.next();
                        continue;
                    }
                    text.push(q);
                }
                if runs {
                    for command in commands(&text) {
                        out.push(';');
                        out.push_str(&command);
                    }
                    out.push(';');
                } else {
                    out.push('_');
                }
            }
            ';' | '&' | '|' | '(' | ')' | '`' | '{' | '}' => out.push(';'),
            c => out.push(c),
        }
    }
    out.split(';').map(str::to_string).collect()
}

/// Whether the command so far is a shell given a script to run: a word before the last is `sh`,
/// `bash`, `dash`, `zsh` or `ksh` (any path; `sudo bash -c`) and the last word a short-option
/// cluster holding `c` (`-c`, `-ec`, `-lc`).
fn runs_text(command: &str) -> bool {
    let words: Vec<&str> = command.split_whitespace().collect();
    let before = &words[..words.len().saturating_sub(1)];
    let shell = before.iter().any(|w| {
        let name = w.rsplit('/').next().unwrap_or(w);
        ["sh", "bash", "dash", "zsh", "ksh"].contains(&name)
    });
    shell
        && words
            .last()
            .and_then(|w| w.strip_prefix('-'))
            .is_some_and(|flags| {
                !flags.is_empty()
                    && flags.chars().all(|f| f.is_ascii_alphabetic())
                    && flags.contains('c')
            })
}

/// Whether a `run:` script publishes: a command in it (see `commands`) that starts, after any
/// `PREFIXES`, `NAME=value` settings and their options, with one of `PUBLISH_COMMANDS` and has no
/// `--dry-run`.
fn publishes(tree: &Tree, script: &str) -> bool {
    script.lines().any(|line| {
        tree.spend(LINE_WORK + line.len() as u64);
        commands(line).iter().any(|command| {
            let words: Vec<&str> = command.split_whitespace().collect();
            let mut i = 0;
            let mut after_prefix = false;
            while let Some(&w) = words.get(i) {
                let setting = w.split_once('=').is_some_and(|(name, _)| {
                    !name.is_empty() && name.chars().all(|c| c.is_alphanumeric() || c == '_')
                });
                if PREFIXES.contains(&w) || setting || (after_prefix && w.starts_with('-')) {
                    after_prefix = PREFIXES.contains(&w) || (after_prefix && w.starts_with('-'));
                    i += 1;
                } else {
                    break;
                }
            }
            let Some(first) = words.get(i) else {
                return false;
            };
            let first = first.rsplit('/').next().unwrap_or(first);
            !words.contains(&"--dry-run")
                && PUBLISH_COMMANDS.iter().any(|c| {
                    let c: Vec<&str> = c.split(' ').collect();
                    c[0] == first && words.get(i + 1..i + c.len()) == Some(&c[1..])
                })
        })
    })
}

/// Whether one of a job's steps publishes: a known publishing action (`docker/build-push-action`
/// only when `push:` is not left out or `false`) or a publishing command.
fn job_publishes(tree: &Tree, job: usize, outside: Option<&Release>) -> bool {
    if never_in_release(tree, job, outside) {
        return false;
    }
    let steps = tree
        .get(job, "steps")
        .map(|s| tree.seq(s))
        .unwrap_or_default();
    steps.iter().any(|&step| {
        if never_in_release(tree, step, outside) {
            return false;
        }
        if let Some(script) = tree.get(step, "run").and_then(|r| tree.str(r)) {
            return publishes(tree, script);
        }
        let Some(action) = tree
            .get(step, "uses")
            .and_then(|u| super::uses_str(tree, u))
            .and_then(|u| u.split_once('@'))
            .map(|(a, _)| a.to_ascii_lowercase())
        else {
            return false;
        };
        if action == "docker/build-push-action" {
            let push = tree
                .get(step, "with")
                .and_then(|w| tree.get(w, "push"))
                .and_then(|p| tree.str(p));
            return push.is_some_and(|p| !p.trim().eq_ignore_ascii_case("false"));
        }
        PUBLISHERS.contains(&action.as_str())
    })
}

/// The jobs whose output is published: jobs that publish, and every job they need. With
/// `outside`, only publishing that can happen in a run that is not a release counts.
fn publishing_jobs<'a>(
    tree: &'a Tree,
    jobs: &[(usize, usize)],
    outside: Option<&Release>,
) -> HashSet<&'a str> {
    let named: Vec<(&str, usize)> = jobs
        .iter()
        .filter_map(|&(id, job)| Some((tree.str(id)?, job)))
        .collect();
    let mut todo: Vec<&str> = named
        .iter()
        .filter(|&&(_, job)| job_publishes(tree, job, outside))
        .map(|&(id, _)| id)
        .collect();
    let mut found = HashSet::new();
    while let Some(id) = todo.pop() {
        if tree.spent() || !found.insert(id) {
            continue;
        }
        let Some(&(_, job)) = named.iter().find(|(name, _)| *name == id) else {
            continue;
        };
        if let Some(needs) = tree.get(job, "needs") {
            todo.extend(tree.str(needs));
            todo.extend(tree.seq(needs).iter().filter_map(|&n| tree.str(n)));
        }
    }
    found
}

/// Whether any job has a step that uses a cache action, so publishing steps are worth looking for.
fn uses_caches(tree: &Tree, jobs: &[(usize, usize)]) -> bool {
    jobs.iter().any(|&(_, job)| {
        let steps = tree
            .get(job, "steps")
            .map(|s| tree.seq(s))
            .unwrap_or_default();
        steps.iter().any(|&step| {
            let action = tree
                .get(step, "uses")
                .and_then(|u| super::uses_str(tree, u))
                .and_then(|u| u.split_once('@'));
            action.is_some_and(|(a, _)| {
                restores(&a.to_ascii_lowercase(), &|_| None, None, None).is_some()
            })
        })
    })
}

/// Last build step that may distribute its layers through the shared GitHub Actions cache.
fn last_build_cache_export(tree: &Tree, job: usize) -> Option<usize> {
    let steps = tree.get(job, "steps")?;
    tree.seq(steps).iter().rposition(|&step| {
        let uses = tree
            .get(step, "uses")
            .and_then(|u| super::uses_str(tree, u));
        let action = uses.and_then(|u| u.split_once('@')).map(|(name, _)| name);
        if !action.is_some_and(|name| name.eq_ignore_ascii_case("docker/build-push-action"))
            || disabled(tree, step)
        {
            return false;
        }
        let Some(with) = tree.get(step, "with") else {
            return false;
        };
        let input = |key| tree.get(with, key).and_then(|n| tree.str(n));
        input("cache-to").is_some_and(|value| {
            value
                .lines()
                .any(|line| line.split(',').any(|field| field.trim() == "type=gha"))
        })
    })
}

fn disabled(tree: &Tree, node: usize) -> bool {
    tree.get(node, "if")
        .and_then(|n| tree.str(n))
        .and_then(condition)
        .is_some_and(|c| matches!(c, Expr::Literal(v) if v == "false"))
}

/// A `cache-mode:` value on a job or the workflow, lower case.
fn mode(tree: &Tree, node: usize) -> Option<(String, usize)> {
    let value = tree.get(node, "cache-mode")?;
    Some((tree.str(value)?.trim().to_ascii_lowercase(), value))
}

impl Report {
    /// The `cache-poisoning` check of a workflow.
    pub(super) fn caches(&mut self, tree: &Tree, path: &str, root: usize) {
        let Some(jobs) = tree.get(root, "jobs").and_then(|j| tree.map(j)) else {
            return;
        };
        let names: Vec<String> = events(tree, root).into_iter().map(|(n, _)| n).collect();
        let trigger = DANGEROUS.iter().find(|d| names.iter().any(|n| n == *d));
        let release = release(tree, root);
        let workflow_mode = mode(tree, root);
        // A job that publishes counts in every run, so its `if:` is not read against release runs.
        let published = if uses_caches(tree, jobs) {
            publishing_jobs(tree, jobs, outside(release.as_ref(), &names).as_ref())
        } else {
            HashSet::new()
        };
        for &(id, job) in jobs {
            if tree.spent() {
                return;
            }
            let (job, alias) = tree.resolve(job);
            let Some(name) = tree.str(id) else {
                continue;
            };
            let place = Place {
                path,
                tree,
                job: Some(name),
                step: None,
                step_id: None,
                alias,
            };
            let own = mode(tree, job);
            let (value, node) = match (&own, &workflow_mode) {
                (Some((v, n)), _) => (Some(v.as_str()), Some(*n)),
                (None, Some((v, n))) => (Some(v.as_str()), Some(*n)),
                _ => (None, None),
            };
            if let (Some(trigger), Some(node)) = (trigger, node) {
                if matches!(value, Some("write" | "write-only")) {
                    // The workflow's own `cache-mode:` is reported where it is written.
                    let at = Place {
                        alias: if own.is_some() { alias } else { None },
                        ..place
                    };
                    self.finding(
                        &at,
                        tree.mark(node),
                        json!({
                            "rule": "cache-poisoning",
                            "severity": "high",
                            "message": WRITE_MESSAGE
                                .replace("{mode}", value.unwrap_or(""))
                                .replace("{trigger}", trigger),
                            "trigger": trigger,
                            "cache_mode": value,
                        }),
                    );
                }
            }
            // `none` turns the cache off, and `write-only` never restores.
            if matches!(value, Some("none" | "write-only")) {
                continue;
            }
            // Each way the job releases: the workflow's release runs (unless the job's `if:` is
            // false in all of them), then publishing in any run.
            let mut ways: Vec<(&str, Option<&Release>)> = Vec::new();
            if let Some(r) = release
                .as_ref()
                .filter(|r| !never_in_release(tree, job, Some(r)))
            {
                ways.push((r.why, Some(r)));
            }
            if published.contains(name) {
                ways.push(("this job or a job that needs it publishes", None));
            }
            let cache_export = (ways.is_empty() && !disabled(tree, job))
                .then(|| last_build_cache_export(tree, job))
                .flatten();
            if ways.is_empty() && cache_export.is_none() {
                continue;
            }
            let Some(steps) = tree.get(job, "steps") else {
                continue;
            };
            let (steps, inner) = tree.resolve(steps);
            for (i, &step) in tree.seq(steps).iter().enumerate() {
                if tree.spent() {
                    return;
                }
                tree.spend(LINE_WORK);
                let (step, through) = tree.resolve(step);
                let place = Place {
                    step: Some(i + 1),
                    step_id: tree.get(step, "id").and_then(|id| tree.str(id)),
                    ..place.through(inner).through(through)
                };
                let Some(node) = tree.get(step, "uses") else {
                    continue;
                };
                let Some(uses) = super::uses_str(tree, node) else {
                    continue;
                };
                let Some((action, reference)) = uses.split_once('@') else {
                    continue;
                };
                let input = |key: &str| {
                    let with = tree.get(step, "with")?;
                    tree.str(tree.get(with, key)?).map(str::to_string)
                };
                let major = uses_major(tree, node, reference);
                let action = action.to_ascii_lowercase();
                if cache_export.is_some_and(|export| i < export)
                    && action == "docker/setup-buildx-action"
                    && !disabled(tree, step)
                {
                    let state = restores(&action, &input, major, None).map(|(state, _)| state);
                    if matches!(state, Some(Cache::On)) {
                        self.finding(&place, tree.mark(node), json!({
                            "rule": "cache-poisoning",
                            "severity": "medium",
                            "message": "this step restores the Buildx executable from a cache and the job exports layers to a shared GitHub Actions cache; set cache-binary: false to avoid reusing a cached executable",
                            "uses": cut(uses),
                        }));
                    }
                }
                // The way in which the step most surely restores (the first one on a tie).
                let found = ways
                    .iter()
                    .filter(|&&(_, release)| !never_in_release(tree, step, release))
                    .filter_map(|&(why, release)| {
                        let (state, fix) = restores(&action, &input, major, release)?;
                        Some((state, fix, why))
                    })
                    .fold(None, |best, way| match best {
                        Some(b @ (state, _, _)) if state >= way.0 => Some(b),
                        _ => Some(way),
                    });
                let Some((state, fix, why)) = found else {
                    continue;
                };
                let (severity, message) = match state {
                    Cache::Off => continue,
                    Cache::Maybe => ("medium", MAYBE_MESSAGE),
                    Cache::On => ("high", READ_MESSAGE),
                };
                self.finding(
                    &place,
                    tree.mark(node),
                    json!({
                        "rule": "cache-poisoning",
                        "severity": severity,
                        "message": message.replace("{why}", why).replace("{fix}", fix),
                        "uses": cut(uses),
                        "release": why,
                    }),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::expr::parse;
    use super::*;

    fn tags() -> Release {
        Release {
            why: "",
            tags: true,
            event: Some("push"),
            outside: false,
            any_push: false,
        }
    }

    #[test]
    fn expressions_are_read_as_a_tag_push_sees_them() {
        let r = tags();
        for (text, value) in [
            ("startsWith(github.ref, 'refs/tags/')", Some(true)),
            ("!startsWith(github.ref, 'refs/tags/')", Some(false)),
            ("startsWith(github.ref, 'refs/heads/')", Some(false)),
            ("startsWith(github.ref, 'refs/tags/v1')", None),
            (
                "github.event_name == 'push' && github.ref_type == 'tag'",
                Some(true),
            ),
            ("github.ref_type != 'tag'", Some(false)),
            ("github.event_name == 'release'", Some(false)),
            ("github.ref_type == 'branch' || inputs.x", None),
            ("inputs.x && false", Some(false)),
            ("true", Some(true)),
        ] {
            assert_eq!(in_release(&parse(text).unwrap(), &r), value, "{text}");
        }
        let branches = Release {
            tags: false,
            ..tags()
        };
        assert_eq!(in_release(&parse("true").unwrap(), &branches), None);
    }

    #[test]
    fn expressions_are_read_as_the_other_runs_see_them() {
        let events = |e: &[&str]| e.iter().map(|e| e.to_string()).collect::<Vec<_>>();
        let r = outside(Some(&tags()), &events(&["push", "pull_request"])).unwrap();
        for (text, value) in [
            ("startsWith(github.ref, 'refs/tags/')", Some(false)),
            ("startsWith(github.ref, 'refs/tags/v1')", Some(false)),
            ("!startsWith(github.ref, 'refs/tags/')", Some(true)),
            ("startsWith(github.ref, 'refs/heads/')", None),
            ("github.ref_type == 'tag'", Some(false)),
            ("github.ref_type != 'tag'", Some(true)),
            ("github.ref_type == 'branch'", None),
            ("github.event_name == 'push'", None),
            ("github.ref == 'refs/heads/main'", None),
        ] {
            assert_eq!(in_release(&parse(text).unwrap(), &r), value, "{text}");
        }
        let release = Release {
            event: Some("release"),
            ..tags()
        };
        let r = outside(Some(&release), &events(&["release", "push"])).unwrap();
        assert_eq!(
            in_release(&parse("github.event_name == 'release'").unwrap(), &r),
            Some(false)
        );
        assert!(outside(Some(&tags()), &events(&["push", "workflow_dispatch"])).is_none());
        assert!(outside(Some(&tags()), &events(&["push", "deployment"])).is_none());
        let any_push = Release {
            any_push: true,
            ..tags()
        };
        assert!(outside(Some(&any_push), &events(&["push", "release"])).is_none());
        let branches = Release {
            tags: false,
            ..tags()
        };
        assert!(outside(Some(&branches), &events(&["push"])).is_none());
    }

    #[test]
    fn inputs_turn_caches_on_and_off() {
        let r = tags();
        assert!(flag(None, Cache::On, false, None) == Cache::On);
        assert!(flag(Some("TRUE"), Cache::On, false, None) == Cache::Off);
        assert!(flag(Some("false"), Cache::Off, true, None) == Cache::Off);
        assert!(flag(Some("${{ inputs.c }}"), Cache::Off, true, Some(&r)) == Cache::Maybe);
        assert!(
            flag(
                Some("${{ startsWith(github.ref, 'refs/tags/') }}"),
                Cache::On,
                false,
                Some(&r)
            ) == Cache::Off
        );
        assert!(text(Some("maven"), &[]) == Cache::On);
        assert!(text(Some(""), &[]) == Cache::Off);
        assert!(text(Some("bun"), &["npm"]) == Cache::Off);
        assert!(text(Some("${{ matrix.pm }}"), &["npm"]) == Cache::Maybe);
    }

    #[test]
    fn publishing_commands_are_whole_words() {
        let tree = super::super::parse("a: 1").unwrap().unwrap().0;
        assert!(publishes(&tree, "npm ci\nnpm  publish --access public"));
        assert!(publishes(&tree, "gh release create v1 dist/*"));
        assert!(!publishes(&tree, "npm publish --dry-run"));
        assert!(!publishes(&tree, "# npm publish"));
        assert!(!publishes(&tree, "pnpm publish-docs"));
        assert!(!publishes(&tree, "docker pushx"));
        assert!(!publishes(&tree, "echo \"npm publish runs on tags\""));
        assert!(!publishes(&tree, "npm run build # then npm publish"));
        assert!(!publishes(&tree, "printf '%s' 'cargo publish'"));
        assert!(!publishes(&tree, "echo 'done; npm publish now'"));
        assert!(!publishes(&tree, "make # build; then npm publish"));
        assert!(!publishes(&tree, "npm publish --dry-run && echo ok"));
        assert!(publishes(&tree, "npm ci && npm publish"));
        assert!(publishes(&tree, "if [ -n \"$T\" ]; then cargo publish; fi"));
        assert!(publishes(&tree, "bash -c \"twine upload dist/*\""));
        assert!(publishes(&tree, "bash -c \"cd dist && npm publish\""));
        assert!(publishes(&tree, "sh -ec 'npm publish'"));
        assert!(!publishes(&tree, "bash -c 'echo \"npm publish\"'"));
        assert!(!publishes(&tree, "grep -c 'npm publish' log.txt"));
        assert!(!publishes(&tree, "bash -x 'npm publish'"));
        assert!(publishes(&tree, "/bin/bash -e -c 'npm publish'"));
        assert!(publishes(&tree, "sudo bash -c 'cd pkg; npm publish'"));
        assert!(publishes(&tree, "docker push \"$IMAGE\" # tagged above"));
        assert!(publishes(&tree, "NODE_AUTH_TOKEN=\"$T\" npm publish"));
        assert!(publishes(&tree, "sudo -E /usr/bin/npm publish"));
        assert!(publishes(&tree, "npm publish --dry-run; npm publish"));
    }
}
