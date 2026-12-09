mod bash;

use super::github_env::commands;
use super::npm_command::tracked_config;
use super::triggers::{line_mark, LINE_WORK};
use super::{Mark, Tree};
use std::collections::{HashMap, HashSet};

const UNSUPPORTED_SHELL: &str = "package environment cannot be resolved for this step shell";

#[derive(Clone, Default)]
pub(super) struct Environment {
    entries: HashMap<String, String>,
    pub(super) uncertain: bool,
    unknown: HashSet<String>,
    shell_reason: Option<&'static str>,
    pub(super) opaque_args: Option<&'static str>,
}

impl Environment {
    fn tracks(name: &str) -> bool {
        tracked_config(name) || matches!(name, "TWINE_REPOSITORY_URL" | "TWINE_REPOSITORY")
    }

    fn invalidate(&mut self, name: &str) {
        if Self::tracks(name) {
            self.unknown.insert(name.to_owned());
        }
    }

    pub(super) fn shell_reason_for(&self, npm: bool) -> Option<&'static str> {
        self.shell_reason.or_else(|| {
            self.unknown
                .iter()
                .any(|name| tracked_config(name) == npm)
                .then_some("shell may change a package setting outside a literal assignment")
        })
    }

    fn set(&mut self, name: &str, value: &str) {
        if Self::tracks(name) {
            self.unknown.remove(name);
            self.entries.insert(name.to_owned(), value.to_owned());
        }
    }

    pub(super) fn entries(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
    }

    pub(super) fn get(&self, name: &str) -> Option<&str> {
        self.entries.get(name).map(String::as_str)
    }

    fn unset_arg(&mut self, arg: &str) {
        self.uncertain |= arg.contains(['$', '`']) || arg.contains('%');
        self.entries.remove(arg);
        self.unknown.remove(arg);
    }

    fn through_sudo(&mut self) {
        self.unknown
            .extend(self.entries.drain().map(|(name, _)| name));
    }

    pub(super) fn unsupported_shell(&self) -> bool {
        self.shell_reason == Some(UNSUPPORTED_SHELL)
    }
}

fn assignment(word: &str) -> Option<(&str, &str)> {
    word.split_once('=').filter(|(key, _)| {
        key.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })
}

fn mentions_tracked(text: &str, ignore_case: bool) -> impl Iterator<Item = String> + '_ {
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .map(move |word| {
            if ignore_case {
                word.to_ascii_uppercase()
            } else {
                word.to_owned()
            }
        })
        .filter(|word| Environment::tracks(word))
}

fn powershell_setting(command: &str, windows: bool) -> Option<(String, &str)> {
    let (name, value) = command.split_once('=')?;
    let name = name.trim();
    if !name.get(..5)?.eq_ignore_ascii_case("$env:") {
        return None;
    }
    let name = &name[5..];
    let name = if windows {
        name.to_ascii_uppercase()
    } else {
        name.to_owned()
    };
    if !Environment::tracks(&name) || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    let value = value.trim();
    let quote = value.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
    let literal = value.strip_prefix(quote)?.strip_suffix(quote)?;
    if literal.contains([quote, '$', '\x60', '\n']) {
        return None;
    }
    Some((name, literal))
}

fn cmd_setting(command: &str) -> Option<(&str, &str)> {
    let (verb, operand) = command.split_once(char::is_whitespace)?;
    if !verb.eq_ignore_ascii_case("set") {
        return None;
    }
    let operand = operand.trim_start();
    let operand = if operand.starts_with('"') {
        operand.strip_prefix('"')?.strip_suffix('"')?
    } else {
        operand
    };
    let (name, value) = assignment(operand)?;
    (Environment::tracks(&name.to_ascii_uppercase())
        && !value.contains(['%', '!', '^', '"', '(', ')', '&', '|']))
    .then_some((name, value))
}

// In an unsupported interpreter, recover only the names of visibly invoked
// operations. The extracted words are never used to decide registry or dry-run.
fn opaque_candidate(command: &str) -> Option<(&'static str, &'static [&'static str])> {
    let lower = command.to_ascii_lowercase();
    let words: Vec<_> = lower
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
        .filter(|word| !word.is_empty())
        .collect();
    let cmd_publish = words.contains(&"publish");
    let cmd_install = words
        .iter()
        .any(|&word| matches!(word, "install" | "i" | "add" | "in"));
    let cmd_upload = words.contains(&"upload");
    for pair in words.windows(2) {
        match pair {
            ["npm" | "npx" | "bunx", "publish"] | ["npm", "cmd"] if cmd_publish => {
                return Some(("npm", &["publish"]));
            }
            ["npm" | "npx" | "bunx", "install" | "i" | "add" | "in"] | ["npm", "cmd"]
                if cmd_install =>
            {
                return Some(("npm", &["install"]));
            }
            ["twine", "upload"] | ["twine", "commands"] if cmd_upload => {
                return Some(("twine", &["upload"]));
            }
            _ => {}
        }
    }
    None
}

/// Detect files that could contain a package command before walking their steps.
pub(super) fn possible(text: &str) -> bool {
    if text.contains(['\\', '`']) {
        return true;
    }
    let text = text.replace(['\'', '"'], "").to_ascii_lowercase();
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .any(|word| {
            matches!(
                word,
                "pypa"
                    | "rubygems"
                    | "always-auth"
                    | "cargo"
                    | "twine"
                    | "uv"
                    | "uvx"
                    | "pipx"
                    | "hatch"
                    | "pdm"
                    | "poetry"
                    | "gem"
                    | "bundle"
                    | "npm"
                    | "npx"
                    | "pnx"
                    | "pnpx"
                    | "yarn"
                    | "pnpm"
                    | "bun"
                    | "bunx"
                    | "nuget"
                    | "dotnet"
            ) || word.starts_with("python")
        })
}

fn default_shell(tree: &Tree, node: usize) -> Option<&str> {
    let run = tree.get(tree.get(node, "defaults")?, "run")?;
    tree.str(tree.get(run, "shell")?)
}

/// Visit directly written shell commands and keep the first line of a continued command.
/// Nested scripts and dynamic command names are outside these package checks.
pub(super) fn visit(
    tree: &Tree,
    root: usize,
    job: Option<usize>,
    step: usize,
    mut found: impl FnMut(Mark, &str, &[&str], &Environment),
) {
    let Some(run) = tree.get(step, "run") else {
        return;
    };
    let shell = tree
        .get(step, "shell")
        .and_then(|n| tree.str(n))
        .or_else(|| job.and_then(|n| default_shell(tree, n)))
        .or_else(|| default_shell(tree, root));
    let windows = job.and_then(|n| tree.get(n, "runs-on")).is_some_and(|n| {
        let windows = |n| tree.str(n).is_some_and(|s| s.starts_with("windows-"));
        windows(n) || tree.seq(n).iter().any(|&v| windows(v))
    });
    let shell_program = shell.and_then(|s| s.split_whitespace().next());
    let powershell =
        matches!(shell_program, Some("pwsh" | "powershell")) || shell_program.is_none() && windows;
    let posix = matches!(shell_program, None | Some("bash" | "sh" | "zsh")) && !powershell;
    let Some(text) = tree.str(run) else {
        return;
    };
    let mut inherited_env = Environment::default();
    for node in [Some(root), job, Some(step)].into_iter().flatten() {
        if let Some(env) = tree.get(node, "env") {
            if let Some(map) = tree.map(env) {
                for &(name, value) in map {
                    if let Some(name) = tree.str(name) {
                        if windows && powershell || shell_program == Some("cmd") {
                            inherited_env
                                .set(&name.to_ascii_uppercase(), tree.str(value).unwrap_or("$"));
                        } else {
                            inherited_env.set(name, tree.str(value).unwrap_or("$"));
                        }
                    }
                }
            } else if tree.str(env).is_some_and(|value| value.contains("${{")) {
                inherited_env.uncertain = true;
            }
        }
    }
    let (node, alias) = tree.resolve(run);
    let per_line = alias.is_none() && tree.literal.contains(&node);
    let top = line_mark(tree, run);
    let mark = |line: usize| (top.0 + if per_line { line as u64 } else { 0 }, top.1);
    if posix {
        if shell_program == Some("zsh") {
            inherited_env.shell_reason = Some("Zsh package environment cannot be resolved offline");
        }
        bash::visit(tree, text, inherited_env, mark, found);
        return;
    }
    let cmd_shell = shell_program == Some("cmd");
    let unsupported = !cmd_shell && !powershell;
    if unsupported {
        inherited_env.shell_reason = Some(UNSUPPORTED_SHELL);
    }
    let mut compound = false;
    let mut logical = String::new();
    let mut start = 0;
    let mut document = None;
    let mut quote = None;
    let escape = if powershell {
        '`'
    } else if cmd_shell {
        '^'
    } else {
        '\\'
    };

    for (i, line) in text.lines().enumerate() {
        tree.spend(LINE_WORK + line.len() as u64);
        if tree.spent() {
            return;
        }
        let line = match document.as_deref() {
            Some(end) if powershell => {
                let Some(rest) = line.strip_prefix(end).filter(|s| {
                    s.is_empty() || s.starts_with(|c: char| c.is_whitespace() || "|;)".contains(c))
                }) else {
                    continue;
                };
                document = None;
                rest
            }
            Some(end) => {
                if line.trim_start_matches('\t') == end {
                    document = None;
                }
                continue;
            }
            None => line,
        };
        if logical.is_empty() {
            start = i;
        }
        let mut escaped = false;
        let mut word_start = true;
        let mut code_end = line.len();
        for (offset, c) in line.char_indices() {
            if escaped {
                escaped = false;
            } else if c == escape && quote != Some('\'') {
                escaped = true;
            } else if quote == Some(c) {
                quote = None;
            } else if quote.is_none() {
                if powershell && c == '@' {
                    document = match line[offset..].trim_end() {
                        "@'" => Some("'@".to_string()),
                        "@\"" => Some("\"@".to_string()),
                        _ => None,
                    };
                    if document.is_some() {
                        code_end = offset;
                        break;
                    }
                }
                if c == '#' && word_start {
                    break;
                }
                if c == '"' || c == '\'' && !cmd_shell {
                    quote = Some(c);
                }
            }
            word_start = c.is_whitespace() || ";|&".contains(c);
        }
        let line = &line[..code_end];
        if escaped {
            let part = line.strip_suffix(escape).unwrap_or(line);
            logical.push_str(part);
            continue;
        }
        logical.push_str(line);
        if quote.is_some() {
            logical.push('\n');
            continue;
        }
        let mark = mark(start);
        let segments = commands(&logical, true);
        let mut sequential = true;
        for command in segments {
            let end = command.as_ptr() as usize - logical.as_ptr() as usize + command.len();
            let next = logical.as_bytes().get(end).copied();
            let standalone = sequential && !compound && !matches!(next, Some(b'&' | b'|'));
            sequential = next == Some(b';');
            let command = command.trim_start();
            let command = if cmd_shell {
                command.trim_start_matches('@')
            } else {
                command
            };
            if standalone {
                if powershell {
                    if let Some((name, value)) = powershell_setting(command, windows) {
                        inherited_env.set(&name, value);
                        continue;
                    }
                } else if cmd_shell {
                    if let Some((name, value)) = cmd_setting(command) {
                        let name = name.to_ascii_uppercase();
                        if value.is_empty() {
                            inherited_env.unset_arg(&name);
                        } else {
                            inherited_env.set(&name, value);
                        }
                        continue;
                    }
                }
            }
            if !unsupported {
                let first = command
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let lower = command.to_ascii_lowercase();
                let ignore_case = cmd_shell || windows;
                // Tracked names in unmodeled assignments and provider calls may be writes.
                for name in mentions_tracked(command, ignore_case) {
                    inherited_env.invalidate(&name);
                }
                if powershell
                    && (matches!(first.as_str(), "." | "iex" | "invoke-expression")
                        || first.ends_with(".ps1")
                        || first == "&" && lower.contains(".ps1")
                        || lower.contains("::setenvironmentvariable("))
                    || cmd_shell && first == "call"
                {
                    inherited_env.shell_reason =
                        Some("step shell can change package settings through another script");
                }
                compound |= if powershell {
                    command.contains('{') && !command.contains("${{")
                } else {
                    first == "if" || first == "for"
                };
                if let Some((_, body)) = command.split_once(if powershell { '{' } else { '(' }) {
                    if let Some((name, args)) = opaque_candidate(body) {
                        let mut env = inherited_env.clone();
                        env.shell_reason =
                            Some("compound step shell command cannot be resolved offline");
                        found(mark, name, args, &env);
                        continue;
                    }
                }
            }
            if unsupported || cmd_shell && command.contains(['%', '!', '^']) {
                if let Some((name, args)) = opaque_candidate(command) {
                    let mut env = inherited_env.clone();
                    env.shell_reason
                        .get_or_insert("step shell arguments cannot be resolved offline");
                    found(mark, name, args, &env);
                }
                continue;
            }
            let command = if powershell {
                command.strip_prefix("& ").unwrap_or(command)
            } else {
                command
            };
            if let Ok(parsed) = shell_words::split(command) {
                emit(mark, &parsed, &inherited_env, true, &mut found);
            }
        }
        logical.clear();
    }
}

fn emit(
    mark: Mark,
    parsed: &[String],
    inherited_env: &Environment,
    windows_shell: bool,
    found: &mut impl FnMut(Mark, &str, &[&str], &Environment),
) {
    let mut env = inherited_env.clone();
    let mut words = parsed.iter().map(String::as_str).peekable();
    if let Some(executable) = executable(&mut words, &mut env) {
        let name = executable.rsplit('/').next().unwrap_or(executable);
        let name = if windows_shell && name.eq_ignore_ascii_case("npm.cmd") {
            "npm"
        } else {
            name
        };
        let args: Vec<_> = words.collect();
        found(mark, name, &args, &env);
    }
}

fn executable<'a>(
    words: &mut std::iter::Peekable<impl Iterator<Item = &'a str>>,
    env: &mut Environment,
) -> Option<&'a str> {
    let mut env_wrapper = false;
    while let Some(word) = words.next() {
        let entry = assignment(word).or_else(|| {
            word.split_once('=')
                .filter(|(key, _)| env_wrapper && Environment::tracks(key))
        });
        if let Some((key, value)) = entry {
            env.set(key, value);
            continue;
        }
        if matches!(word, "exec" | "command" | "builtin") {
            continue;
        }
        let wrapper = word.rsplit('/').next().unwrap_or(word);
        if !matches!(wrapper, "env" | "sudo") {
            return Some(word);
        }
        if wrapper == "sudo" {
            env.through_sudo();
        }
        env_wrapper = wrapper == "env";
        wrapper_options(wrapper, words, env)?;
    }
    None
}

fn wrapper_options<'a>(
    wrapper: &str,
    words: &mut std::iter::Peekable<impl Iterator<Item = &'a str>>,
    context: &mut Environment,
) -> Option<()> {
    let env = wrapper == "env";
    while let Some(option) = words.next_if(|word| word.starts_with('-')) {
        if option == "--" {
            break;
        }
        if env && matches!(option, "-" | "--ignore-environment") {
            context.entries.clear();
            context.unknown.clear();
            context.uncertain = false;
            continue;
        }
        if option == "-" {
            return None;
        }
        if option.starts_with("--") {
            let key = option.split('=').next().unwrap_or(option);
            let takes_value = if env {
                if matches!(key, "--split-string" | "--null" | "--help" | "--version") {
                    return None;
                }
                matches!(key, "--unset" | "--chdir" | "--argv0" | "--file")
            } else {
                if matches!(
                    key,
                    "--edit"
                        | "--list"
                        | "--validate"
                        | "--remove-timestamp"
                        | "--help"
                        | "--version"
                ) {
                    return None;
                }
                matches!(
                    key,
                    "--chdir"
                        | "--chroot"
                        | "--close-from"
                        | "--command-timeout"
                        | "--group"
                        | "--host"
                        | "--other-user"
                        | "--prompt"
                        | "--role"
                        | "--type"
                        | "--user"
                )
            };
            if takes_value {
                let value = option
                    .split_once('=')
                    .map(|(_, value)| value)
                    .or_else(|| words.next())?;
                if env && key == "--unset" {
                    context.unset_arg(value);
                } else if env && matches!(key, "--file" | "--argv0") {
                    context.uncertain = true;
                }
            } else if env
                && !matches!(
                    key,
                    "--debug"
                        | "--default-signal"
                        | "--ignore-signal"
                        | "--block-signal"
                        | "--list-signal-handling"
                )
            {
                context.uncertain = true;
            }
        } else {
            let mut flags = option[1..].chars();
            let (values, stop) = if env {
                ("uCaf", "S0hV")
            } else {
                ("CDghpRrTtUu", "ehlKvV")
            };
            while let Some(flag) = flags.next() {
                if stop.contains(flag) {
                    return None;
                }
                if values.contains(flag) {
                    let value = if flags.as_str().is_empty() {
                        words.next()?
                    } else {
                        flags.as_str()
                    };
                    if env && flag == 'u' {
                        context.unset_arg(value);
                    } else if env && matches!(flag, 'a' | 'f') {
                        context.uncertain = true;
                    }
                    break;
                }
                if env && flag == 'i' {
                    context.entries.clear();
                    context.unknown.clear();
                    context.uncertain = false;
                } else if env && flag != 'v' {
                    context.uncertain = true;
                }
            }
        }
    }
    Some(())
}

pub(super) fn subcommand<'a>(
    name: &str,
    args: &mut impl Iterator<Item = &'a str>,
) -> Option<&'a str> {
    let mut args = args.peekable();
    while let Some(word) = args.next() {
        if word == "--" {
            return args.next();
        }
        if !word.starts_with('-') {
            return Some(word);
        }
        let with_value = match name {
            "pnpm" => matches!(word, "-C" | "--dir" | "-F" | "--filter" | "--filter-prod"),
            "yarn" => matches!(word, "--cwd" | "--mutex" | "--cache-folder"),
            "gem" => matches!(word, "-v" | "--version" | "--source" | "--install-dir"),
            _ => false,
        };
        if with_value {
            args.next()?;
        }
    }
    None
}
