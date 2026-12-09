//! `insecure-commands` for `vorda workflows`: `ACTIONS_ALLOW_UNSECURE_COMMANDS` set to `true` in a
//! workflow-, job- or step-level `env:` (steps of composite actions too), or written to
//! `GITHUB_ENV` by a `run:` line. It turns the deprecated `::set-env` and `::add-path` log commands
//! back on, so anything that prints to the log can set variables or `PATH` for later steps.

use super::github_env::{
    commands, commands_with_comments, here_document_info, stdout_file, stdout_redirected, PRINTERS,
};
use super::triggers::{line_mark, Dialect, LINE_WORK};
use super::{cut, Place, Report, Tree};
use serde_json::json;
use std::collections::hash_map::Entry;
use std::collections::HashMap;

/// What `run_on` found in each `run:` text it read: per line index, the line as shown.
type Writes = HashMap<(usize, Dialect), Vec<(u64, String)>>;

const NAME: &str = "ACTIONS_ALLOW_UNSECURE_COMMANDS";

const MESSAGE: &str = "ACTIONS_ALLOW_UNSECURE_COMMANDS turns the deprecated ::set-env and ::add-path workflow commands back on, so anything that prints to this job's log (a test, a dependency, text from an issue or pull request) can set environment variables or PATH and run code with the job's secrets; remove it and write to GITHUB_ENV or GITHUB_PATH instead";
const WRITE_MESSAGE: &str = "writing ACTIONS_ALLOW_UNSECURE_COMMANDS=true to GITHUB_ENV turns the deprecated ::set-env and ::add-path workflow commands back on for every later step, so anything that prints to this job's log can set environment variables or PATH and run code with the job's secrets; remove the write and use GITHUB_ENV or GITHUB_PATH directly";

/// Whether the runner reads `value` as on: `true` in any case, spaces around it ignored (.NET's
/// `bool.TryParse`, which the runner uses). A `${{ }}` value cannot be known offline.
fn on(value: &str) -> bool {
    value.trim().eq_ignore_ascii_case("true")
}

/// The lines (from 0) of a `run:` script that write the setting, turned on, to `GITHUB_ENV`: a
/// command (split at `;`, `&&`, `||` and a lone `&` outside quotes; a pipeline stays one) that both
/// writes that file and holds the setting, or a command that prints it inside a `{ }` group, loop
/// or `if` whose end writes that file (`} >> "$GITHUB_ENV"`, `done >> ...`). Comment lines do not.
fn lines_on(text: &str, shell: Dialect, mut spend: impl FnMut(u64) -> bool) -> Vec<usize> {
    let cmd = shell == Dialect::Cmd;
    let mut found = Vec::new();
    // For each open group, the lines inside it that print the setting to the group's output.
    let mut groups: Vec<Vec<usize>> = Vec::new();
    let mut here: Option<(String, bool, usize, String)> = None;
    for (k, line) in text.split('\n').enumerate() {
        if let Some((end, quoted, first, data)) = &mut here {
            if line.trim() == end {
                if !*quoted {
                    for (offset, command) in substitutions(data) {
                        if command
                            .lines()
                            .any(|line| commands(line, false).into_iter().any(command_writes_on))
                        {
                            found.push(*first + offset);
                        }
                    }
                }
                here = None;
            } else if !*quoted {
                data.push_str(line);
                data.push('\n');
            }
            continue;
        }
        if !cmd && line.trim_start().starts_with('#') {
            continue;
        }
        for command in commands_with_comments(line, false, !cmd, shell == Dialect::Posix) {
            if !spend(1) {
                return found;
            }
            let command = command.trim();
            if shell == Dialect::Posix {
                here = here.or_else(|| {
                    here_document_info(command)
                        .map(|(end, quoted)| (end, quoted, k + 1, String::new()))
                });
            }
            let keyword = |w: &str| word_after(command, w).is_some();
            if command_writes_on(command) {
                found.push(k);
            } else if command.starts_with('}') || keyword("done") || keyword("fi") {
                let Some(group) = groups.pop() else {
                    continue;
                };
                if !spend(group.len() as u64) {
                    return found;
                }
                if output_writes_on(command, true) {
                    found.extend(group);
                } else if !stdout_redirected(command) {
                    // An inner group with no redirect prints to the group around it.
                    if let Some(outer) = groups.last_mut() {
                        outer.extend(group);
                    }
                }
            } else {
                // Each leading `{` opens a group, then a loop, an `if` or a line ending in `{`.
                let mut body = ["then", "do", "else"]
                    .into_iter()
                    .find_map(|w| word_after(command, w))
                    .unwrap_or(command)
                    .trim_start();
                while let Some(rest) = body
                    .strip_prefix('{')
                    .filter(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
                {
                    groups.push(Vec::new());
                    body = rest.trim_start();
                }
                let opens = body.ends_with(" {")
                    || ["for", "while", "until", "if"]
                        .into_iter()
                        .any(|w| word_after(body, w).is_some());
                if opens {
                    groups.push(Vec::new());
                }
                let body = ["if", "while", "until"]
                    .into_iter()
                    .find_map(|w| word_after(body, w))
                    .unwrap_or(body)
                    .trim_start();
                let first = body.split_whitespace().next().unwrap_or("");
                let prints = PRINTERS.contains(&first.to_ascii_lowercase().as_str())
                    && !stdout_redirected(body)
                    && holds_on(body);
                if let Some(group) = groups.last_mut().filter(|_| prints) {
                    group.push(k);
                }
            }
        }
    }
    found.sort_unstable();
    found.dedup();
    found
}

/// Executable substitutions in expandable here-document data, with their starting line.
fn substitutions(data: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let (mut start, mut depth, mut quote, mut escaped, mut line) = (None, 0usize, None, false, 0);
    let mut backtick = false;
    let mut previous = ' ';
    for (i, c) in data.char_indices() {
        let was_escaped = escaped;
        if escaped {
            escaped = false;
        } else if c == '\\' && quote != Some('\'') {
            escaped = true;
        } else if start.is_none() {
            if c == '`' {
                start = Some((line, i + 1));
                backtick = true;
            } else if c == '(' && previous == '$' {
                start = Some((line, i + 1));
                depth = 1;
            }
        } else if backtick && c == '`' {
            if let Some((line, begin)) = start.take() {
                out.push((line, &data[begin..i]));
            }
            backtick = false;
        } else if quote == Some(c) {
            quote = None;
        } else if quote.is_none() && matches!(c, '\'' | '"') {
            quote = Some(c);
        } else if quote.is_none() && c == '(' {
            depth += 1;
        } else if !backtick && quote.is_none() && c == ')' {
            depth -= 1;
            if depth == 0 {
                if let Some((line, begin)) = start.take() {
                    out.push((line, &data[begin..i]));
                }
            }
        }
        if c == '\n' {
            line += 1;
        }
        previous = if escaped || was_escaped { ' ' } else { c };
    }
    out
}

/// The rest of `command` after `word` when it starts with that whole word.
fn word_after<'c>(command: &'c str, word: &str) -> Option<&'c str> {
    command.strip_prefix(word).filter(|rest| {
        rest.is_empty() || rest.starts_with(|c: char| c.is_whitespace() || "<>|&;()".contains(c))
    })
}

/// Whether one command writes the setting, turned on, to `GITHUB_ENV`.
fn command_writes_on(command: &str) -> bool {
    output_writes_on(command, false)
}

fn output_writes_on(command: &str, mut setting: bool) -> bool {
    for stage in commands(command, true) {
        setting |= holds_on(stage);
        if setting && stdout_file(stage) == Some("GITHUB_ENV") {
            return true;
        }
        if stdout_redirected(stage) {
            setting = false;
        }
    }
    false
}

/// Whether `command` holds `ACTIONS_ALLOW_UNSECURE_COMMANDS=true` (the value in any case, quoted or not).
fn holds_on(command: &str) -> bool {
    command.match_indices(NAME).any(|(at, _)| {
        let before = command[..at].chars().next_back();
        let rest = &command[at + NAME.len()..];
        let value = rest
            .strip_prefix('=')
            .map(|v| v.trim_start_matches(['"', '\'']));
        !before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            && value.is_some_and(|v| {
                v.get(..4).is_some_and(|w| w.eq_ignore_ascii_case("true"))
                    && !v[4..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
            })
    })
}

impl Report {
    /// The `insecure-commands` findings of a workflow (`action` false) or composite action.
    pub(super) fn insecure_commands(&mut self, tree: &Tree, path: &str, root: usize, action: bool) {
        let top = Place {
            path,
            tree,
            job: None,
            step: None,
            step_id: None,
            alias: None,
        };
        // For each `run:` text read, the lines (from 0) that write the setting and what they say:
        // a script reused through aliases is read once.
        let mut writes = HashMap::new();
        if action {
            if let Some(runs) = tree.get(root, "runs") {
                let (runs, alias) = tree.resolve(runs);
                self.steps_on(top.through(alias), runs, root, &mut writes);
            }
            return;
        }
        self.env_on(top, root);
        let Some(jobs) = tree.get(root, "jobs") else {
            return;
        };
        let (jobs, alias) = tree.resolve(jobs);
        for &(id, job) in tree.map(jobs).unwrap_or_default() {
            if tree.spent() {
                return;
            }
            let (job, inner) = tree.resolve(job);
            let place = Place {
                job: tree.str(id),
                ..top.through(alias).through(inner)
            };
            self.env_on(place, job);
            self.steps_on(place, job, root, &mut writes);
        }
    }

    /// Each step under `owner`'s `steps:`: its `env:` and its `run:` lines.
    fn steps_on(&mut self, place: Place, owner: usize, root: usize, writes: &mut Writes) {
        let tree = place.tree;
        let Some(steps) = tree.get(owner, "steps") else {
            return;
        };
        let (steps, alias) = tree.resolve(steps);
        for (i, &step) in tree.seq(steps).iter().enumerate() {
            if tree.spent() {
                return;
            }
            let (node, inner) = tree.resolve(step);
            let place = Place {
                step: Some(i + 1),
                step_id: tree.get(node, "id").and_then(|id| tree.str(id)),
                ..place.through(alias).through(inner)
            };
            self.env_on(place, node);
            if let Some(run) = tree.get(node, "run") {
                self.run_on(
                    place,
                    run,
                    Dialect::for_step(tree, node, owner, root),
                    writes,
                );
            }
        }
    }

    /// `owner`'s `env:` when it turns the setting on, reported at the `env:` key's line.
    fn env_on(&mut self, place: Place, owner: usize) {
        let tree = place.tree;
        tree.spend(1);
        let Some(&(key, env)) = tree
            .map(owner)
            .unwrap_or_default()
            .iter()
            .find(|&&(k, _)| tree.str(k) == Some("env"))
        else {
            return;
        };
        let (env, alias) = tree.resolve(env);
        let Some(set) = tree.get(env, NAME).filter(|&n| tree.str(n).is_some_and(on)) else {
            return;
        };
        let place = place.through(alias);
        let line = tree.mark(key).0;
        let setting_line = tree.mark(set).0;
        let end_line = (place.alias.is_none() && setting_line > line).then_some(setting_line);
        let mut finding = json!({
            "rule": "insecure-commands",
            "severity": "high",
            "message": MESSAGE,
        });
        if let Some(end) = end_line {
            finding["end_line"] = json!(end);
        }
        self.finding(&place, tree.mark(key), finding);
    }

    /// The `run:` lines that write the setting, turned on, to `GITHUB_ENV`.
    fn run_on(&mut self, place: Place, run: usize, shell: Dialect, writes: &mut Writes) {
        let tree = place.tree;
        let (target, alias) = tree.resolve(run);
        let found = match writes.entry((target, shell)) {
            Entry::Occupied(found) => found.into_mut(),
            Entry::Vacant(slot) => {
                let Some(text) = tree.str(target) else {
                    return;
                };
                let lines: Vec<&str> = text.split('\n').collect();
                tree.spend(LINE_WORK * lines.len() as u64);
                if tree.spent() {
                    return;
                }
                let found = lines_on(text, shell, |units| {
                    tree.spend(units);
                    !tree.spent()
                })
                .into_iter()
                .map(|k| (k as u64, cut(lines[k].trim())))
                .collect();
                slot.insert(found)
            }
        };
        let top = line_mark(tree, run);
        let per_line = alias.is_none() && tree.literal.contains(&target);
        for (k, line) in found.iter().cloned() {
            self.finding(
                &place,
                if per_line { (top.0 + k, top.1) } else { top },
                json!({
                    "rule": "insecure-commands",
                    "severity": "high",
                    "write": line,
                    "message": WRITE_MESSAGE,
                }),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_true_turns_it_on() {
        for value in ["true", "True", "  TRUE ", "true\n"] {
            assert!(on(value), "{value:?}");
        }
        for value in ["false", "yes", "1", "", "${{ matrix.on }}", "truth"] {
            assert!(!on(value), "{value:?}");
        }
    }

    #[test]
    fn writes_to_github_env_turn_it_on() {
        for line in [
            r#"echo "ACTIONS_ALLOW_UNSECURE_COMMANDS=true" >> "$GITHUB_ENV""#,
            "echo ACTIONS_ALLOW_UNSECURE_COMMANDS=TRUE >> $GITHUB_ENV",
            r#"echo 'ACTIONS_ALLOW_UNSECURE_COMMANDS=true' | tee -a "${GITHUB_ENV}""#,
            r#""ACTIONS_ALLOW_UNSECURE_COMMANDS=true" | Out-File -FilePath $env:GITHUB_ENV -Append"#,
            r#"cd x; echo "ACTIONS_ALLOW_UNSECURE_COMMANDS=true;" >> "$GITHUB_ENV""#,
            r#"echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true >> "$GITHUB_ENV" 2>&1 & wait"#,
            r#"{ echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true; echo X=1; } >> "$GITHUB_ENV""#,
            r#"for f in a; do echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true; done >> $GITHUB_ENV"#,
            r#"{ echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true 2>/dev/null; } >> "$GITHUB_ENV""#,
            r#"{ { echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true; } 2>&1; } &>> "$GITHUB_ENV""#,
        ] {
            assert_eq!(lines_on(line, Dialect::Posix, |_| true), [0], "{line}");
        }
        for line in [
            r#"{ echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true; done-marker; } >> "$GITHUB_ENV""#,
            r#"{ for((i=0;i<1;i++)); do echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true; done; } >> "$GITHUB_ENV""#,
            r#">> "$GITHUB_ENV" echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true"#,
        ] {
            assert_eq!(lines_on(line, Dialect::Posix, |_| true), [0], "{line}");
        }
        for line in [
            r#"echo "ACTIONS_ALLOW_UNSECURE_COMMANDS=false" >> "$GITHUB_ENV""#,
            r#"echo "ACTIONS_ALLOW_UNSECURE_COMMANDS=true" >> "$GITHUB_OUTPUT""#,
            r#"echo "ACTIONS_ALLOW_UNSECURE_COMMANDS=true""#,
            r#"# echo "ACTIONS_ALLOW_UNSECURE_COMMANDS=true" >> "$GITHUB_ENV""#,
            r#"echo "X_ACTIONS_ALLOW_UNSECURE_COMMANDS=true" >> "$GITHUB_ENV""#,
            r#"echo "ACTIONS_ALLOW_UNSECURE_COMMANDS=trueish" >> "$GITHUB_ENV""#,
            r#"echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true; echo X=1 >> "$GITHUB_ENV""#,
            r#"echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true && echo X=1 >> "$GITHUB_ENV""#,
            r#"echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true & echo X=1 >> "$GITHUB_ENV""#,
            r#"{ export ACTIONS_ALLOW_UNSECURE_COMMANDS=true; echo X=1; } >> "$GITHUB_ENV""#,
            r#"{ echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true; } > out.env"#,
            r#"{ echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true >&2; } >> "$GITHUB_ENV""#,
            r#"{ echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true; } 2>> "$GITHUB_ENV""#,
            r#"echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true 2>> "$GITHUB_ENV""#,
        ] {
            assert!(
                lines_on(line, Dialect::Posix, |_| true).is_empty(),
                "{line}"
            );
        }
    }

    #[test]
    fn groups_that_write_github_env_report_the_lines_that_print_it() {
        let script =
            "{\n  echo X=1\n  echo \"ACTIONS_ALLOW_UNSECURE_COMMANDS=true\"\n} >> \"$GITHUB_ENV\"";
        assert_eq!(lines_on(script, Dialect::Posix, |_| true), [2]);
        let nested = "{\n  if [ -n \"$A\" ]; then\n    echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true\n  fi\n} >> $GITHUB_ENV";
        assert_eq!(lines_on(nested, Dialect::Posix, |_| true), [2]);
        let elsewhere =
            "{\n  echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true\n} > vars.txt\necho X=1 >> $GITHUB_ENV";
        assert!(lines_on(elsewhere, Dialect::Posix, |_| true).is_empty());
        let unclosed = "}\n{\n  echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true\n";
        assert!(lines_on(unclosed, Dialect::Posix, |_| true).is_empty());
    }
}
