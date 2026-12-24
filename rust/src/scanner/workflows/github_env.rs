//! `github-env` for `vorda workflows`: `run:` lines that write text someone outside can set, or
//! text Vorda cannot check, to `GITHUB_ENV` or `GITHUB_PATH` in a workflow that runs on
//! `pull_request_target`, `workflow_run` or `issue_comment`, or in a composite action. Every later
//! step in the job gets those variables (`LD_PRELOAD`, `NODE_OPTIONS`, `BASH_ENV`) or runs the
//! programs first on that `PATH`, so the write is code execution with the job's secrets.

use super::expr::fences;
use super::injection::{env_entry, flows, taint, Source, MAX_HOPS};
use super::triggers::{line_mark, LINE_WORK};
use super::{cut, Place, Report, Tree};
use serde_json::json;

/// Which files the rule watches and how it grades a write, by where the steps run.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Writes {
    /// No dangerous trigger: anyone who can change the text can already change the workflow.
    Off,
    /// A composite action: its callers and their triggers are unknown.
    Action,
    /// A workflow on `pull_request_target`, `workflow_run` or `issue_comment`.
    Dangerous,
}

const FILES: [&str; 2] = ["GITHUB_ENV", "GITHUB_PATH"];

/// Runner variables that hold paths or values the runner sets, not text from the event.
const RUNNER: [&str; 16] = [
    "HOME",
    "PWD",
    "RUNNER_TEMP",
    "RUNNER_TOOL_CACHE",
    "RUNNER_OS",
    "RUNNER_ARCH",
    "RUNNER_NAME",
    "GITHUB_ACTION_PATH",
    "GITHUB_WORKSPACE",
    "GITHUB_SHA",
    "GITHUB_RUN_ID",
    "GITHUB_RUN_NUMBER",
    "GITHUB_RUN_ATTEMPT",
    "GITHUB_REPOSITORY",
    "GITHUB_SERVER_URL",
    "GITHUB_API_URL",
];

/// Commands whose output is only the text of their arguments (or of a here-document).
pub(super) const PRINTERS: [&str; 9] = [
    "echo",
    "printf",
    "write-output",
    "write-host",
    "add-content",
    "set-content",
    "out-file",
    "tee",
    "tee-object",
];

/// Commands that write their input or arguments to a file named as an argument.
const WRITERS: [&str; 5] = [
    "tee",
    "tee-object",
    "out-file",
    "add-content",
    "set-content",
];

const MESSAGE: &str = "{what} is written to {file}, and every later step in this job uses what it sets, so whoever controls it can set variables such as LD_PRELOAD or NODE_OPTIONS or put programs first on PATH to run code with this job's secrets; use GITHUB_OUTPUT and \"$NAME\" instead, or check the value first";
const OUTSIDE_TEXT: &str = "text from {context}";
const UNCHECKED_TEXT: &str =
    "text Vorda cannot check (a command's output, a file, or a value it cannot follow)";

/// The environment file named at the start of `text`: `$NAME` or `${NAME}` as written, PowerShell
/// `$env:NAME` or `${env:NAME}` and cmd `%NAME%` in any case, optionally after a double quote.
fn file_at(text: &str) -> Option<&'static str> {
    let text = text.strip_prefix('"').unwrap_or(text);
    let lower = text.to_ascii_lowercase();
    let (at, any_case) = if lower.starts_with("${env:") {
        (6, true)
    } else if lower.starts_with("$env:") {
        (5, true)
    } else if text.starts_with("${") {
        (2, false)
    } else if text.starts_with(['$', '%']) {
        (1, text.starts_with('%'))
    } else {
        return None;
    };
    let name = &text[at..];
    FILES.into_iter().find(|file| {
        let same = name.get(..file.len()).is_some_and(|head| {
            if any_case {
                head.eq_ignore_ascii_case(file)
            } else {
                head == *file
            }
        });
        same && !name[file.len()..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// The byte offsets and characters of `command` outside quotes (a backslash outside single
/// quotes escapes the next character).
fn unquoted(command: &str) -> Vec<(usize, char)> {
    let mut out = Vec::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, c) in command.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' && quote != Some('\'') {
            escaped = true;
        } else if quote == Some(c) {
            quote = None;
        } else if quote.is_none() && (c == '\'' || c == '"') {
            quote = Some(c);
        } else if quote.is_none() {
            out.push((i, c));
        }
    }
    out
}

/// Ignores balanced shell arithmetic expressions without hiding the rest of an
/// incomplete line. PowerShell and cmd do not use this shell arithmetic syntax.
fn without_arithmetic(command: &str, mut outside: Vec<(usize, char)>) -> Vec<(usize, char)> {
    if !command.contains("((") {
        return outside;
    }
    let (mut depth, mut start, mut kept) = (0usize, 0, 0);
    for at in 0..outside.len() {
        let (i, c) = outside[at];
        if c == '(' && (depth > 0 || command[i..].starts_with("((")) {
            if depth == 0 {
                start = kept;
            }
            depth += 1;
        } else if c == ')' && depth > 0 {
            depth -= 1;
            if depth == 0 {
                kept = start;
                continue;
            }
        }
        outside[kept] = (i, c);
        kept += 1;
    }
    outside.truncate(kept);
    outside
}

/// The commands of one shell line, split outside quotes at `;`, `&&`, `||` and a lone `&` (not
/// the `&` of `>&`, `<&`, `|&` or `&>`), and with `pipes` at `|` too.
pub(super) fn commands(line: &str, pipes: bool) -> Vec<&str> {
    commands_with_comments(line, pipes, true, true)
}

pub(super) fn commands_with_comments(
    line: &str,
    pipes: bool,
    comments: bool,
    shell_arithmetic: bool,
) -> Vec<&str> {
    let bytes = line.as_bytes();
    let (mut out, mut start, mut skip) = (Vec::new(), 0, 0);
    let outside = unquoted(line);
    let outside = if shell_arithmetic {
        without_arithmetic(line, outside)
    } else {
        outside
    };
    for (i, c) in outside {
        if i < skip {
            continue;
        }
        if comments
            && c == '#'
            && (i == 0 || bytes[i - 1].is_ascii_whitespace() || b";|&()".contains(&bytes[i - 1]))
        {
            out.push(&line[start..i]);
            return out;
        }
        let next = bytes.get(i + 1).copied();
        let width = match c {
            ';' => 1,
            '&' | '|' if next == Some(c as u8) => 2,
            '&' if !(i > 0 && b"><|".contains(&bytes[i - 1]) || next == Some(b'>')) => 1,
            '|' if pipes => 1 + usize::from(next == Some(b'&')),
            _ => 0,
        };
        if width > 0 {
            out.push(&line[start..i]);
            start = i + width;
            skip = start;
        }
    }
    out.push(&line[start..]);
    out
}

/// The environment file a command writes: after an unquoted `>` or `>>`, or named after `tee`,
/// `Tee-Object`, `Out-File`, `Add-Content` or `Set-Content`.
pub(super) fn written_file(command: &str) -> Option<&'static str> {
    redirects(command)
        .into_iter()
        .find_map(|(_, file)| file)
        .or_else(|| writer_file(command))
}

/// The environment file a command's standard output writes: an unquoted `>`, `>>`, `1>` or `&>`
/// into it (not `2>` and the like), or a writer command naming it.
pub(super) fn stdout_file(command: &str) -> Option<&'static str> {
    redirects(command)
        .into_iter()
        .rfind(|(stdout, _)| *stdout)
        .and_then(|(_, file)| file)
        .or_else(|| writer_file(command))
}

/// Whether an unquoted `>` sends the command's standard output somewhere (`> file`, `>&2`).
pub(super) fn stdout_redirected(command: &str) -> bool {
    redirects(command).iter().any(|&(stdout, _)| stdout)
}

/// Each unquoted `>` or `>>` of `command`: whether it redirects standard output (no descriptor
/// 2 to 9 before it), and the environment file it names, if any.
fn redirects(command: &str) -> Vec<(bool, Option<&'static str>)> {
    let bytes = command.as_bytes();
    let mut files = [None; 10];
    let mut out = Vec::new();
    for (i, c) in unquoted(command) {
        if c != '>' || i > 0 && bytes[i - 1] == b'>' {
            continue;
        }
        let fd = if i > 0
            && bytes[i - 1].is_ascii_digit()
            && (i == 1 || bytes[i - 2].is_ascii_whitespace())
        {
            usize::from(bytes[i - 1] - b'0')
        } else {
            1
        };
        let rest = command[i + 1..].trim_start_matches(['>', '|']).trim_start();
        let file = if let Some(copy) = rest.strip_prefix('&') {
            copy.as_bytes()
                .first()
                .filter(|b| b.is_ascii_digit())
                .and_then(|b| files[usize::from(*b - b'0')])
        } else {
            file_at(rest)
        };
        if rest
            .strip_prefix('&')
            .and_then(|s| s.as_bytes().first())
            .is_some_and(|b| *b == b'0' + fd as u8)
        {
            continue;
        }
        files[fd] = file;
        out.push((fd == 1, file));
        if i > 0 && bytes[i - 1] == b'&' {
            files[2] = file;
        }
    }
    out
}

/// The environment file named after `tee`, `Tee-Object`, `Out-File`, `Add-Content` or `Set-Content`.
fn writer_file(command: &str) -> Option<&'static str> {
    let words: Vec<&str> = command
        .split(|c: char| c.is_whitespace() || "|;&(),".contains(c))
        .filter(|w| !w.is_empty())
        .collect();
    let writer = words
        .iter()
        .position(|w| WRITERS.contains(&w.to_ascii_lowercase().as_str()))?;
    words[writer + 1..].iter().find_map(|w| file_at(w))
}

/// Whether a here-document starts on this command (an unquoted `<<`, not `<<<`), and its end word.
pub(super) fn here_document(command: &str) -> Option<String> {
    here_document_info(command).map(|(word, _)| word)
}

pub(super) fn here_document_info(command: &str) -> Option<(String, bool)> {
    let outside = without_arithmetic(command, unquoted(command));
    let mut at = None;
    for pair in outside.windows(2) {
        let ((i, a), (j, b)) = (pair[0], pair[1]);
        if a == '<'
            && b == '<'
            && j == i + 1
            && !command[i + 2..].starts_with('<')
            && !command[..i].ends_with('<')
        {
            at = Some(i + 2);
            break;
        }
    }
    let rest = command[at?..]
        .strip_prefix('-')
        .unwrap_or(&command[at?..])
        .trim_start();
    let (mut word, mut quote, mut escaped, mut quoted) = (String::new(), None, false, false);
    for c in rest.chars() {
        if escaped {
            word.push(c);
            escaped = false;
        } else if c == '\\' && quote != Some('\'') {
            escaped = true;
            quoted = true;
        } else if quote == Some(c) {
            quote = None;
        } else if quote.is_none() && matches!(c, '\'' | '"') {
            quote = Some(c);
            quoted = true;
        } else if quote.is_none() && (c.is_whitespace() || ";|&<>()".contains(c)) {
            break;
        } else {
            word.push(c);
        }
    }
    (!word.is_empty()).then_some((word, quoted))
}

/// The variables a shell line reads: `$NAME`, `${NAME}`, PowerShell `$env:NAME` and cmd `%NAME%`.
fn variables(text: &str) -> Vec<&str> {
    let name = |rest: &str| -> usize {
        rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(rest.len())
    };
    let mut out = Vec::new();
    for (i, _) in text.match_indices('$') {
        let mut rest = &text[i + 1..];
        rest = rest.strip_prefix('{').unwrap_or(rest);
        if rest
            .get(..4)
            .is_some_and(|p| p.eq_ignore_ascii_case("env:"))
        {
            rest = &rest[4..];
        }
        let found = &rest[..name(rest)];
        if found.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
            out.push(found);
        }
    }
    let mut parts = text.split('%');
    parts.next();
    while let (Some(inner), Some(_)) = (parts.next(), parts.clone().next()) {
        if inner.len() > 1 && name(inner) == inner.len() {
            out.push(inner);
        }
    }
    out
}

/// The worse of two grades: `None` (fixed) is best, then `Some((0, _))` (unknown), then
/// `taint`'s levels 1 to 3.
fn worse(a: Option<(u8, String)>, b: Option<(u8, String)>) -> Option<(u8, String)> {
    match (&a, &b) {
        (Some(x), Some(y)) if y.0 > x.0 => b,
        (None, _) => b,
        _ => a,
    }
}

fn unknown() -> Option<(u8, String)> {
    Some((0, String::new()))
}

/// What the whole of `text` can carry, read as shell text (`shell` holds the script's lines, for
/// the variables it assigns, and the variable whose assigned value `text` is, if any) or as an
/// `env:` value: `None` when every part is fixed,
/// `Some((0, ""))` when some part cannot be checked, and otherwise `taint`'s level and the context
/// that sets it. `commands` says the text is commands, not a here-document's data.
fn grade(
    tree: &Tree,
    text: &str,
    shell: Option<(&[&str], &str)>,
    commands: bool,
    envs: &[usize],
    from: Source,
    hops: usize,
) -> Option<(u8, String)> {
    tree.spend(LINE_WORK + text.len() as u64);
    if hops > MAX_HOPS || tree.spent() {
        return unknown();
    }
    let mut out = None;
    for (_, inner) in fences(text) {
        for path in flows(inner) {
            let found = taint(tree, &path, envs, from, hops).or_else(|| {
                let lower = path.to_ascii_lowercase();
                let parts: Vec<&str> = lower.split('.').collect();
                match parts[..] {
                    ["github"] | ["github", "event"] | ["steps" | "needs", ..] => unknown(),
                    ["env", name] => match env_entry(tree, envs, name, false) {
                        Some((i, _, value)) => {
                            let value = tree.str(value)?;
                            grade(tree, value, None, false, &envs[i + 1..], from, hops + 1)
                        }
                        None => unknown(),
                    },
                    _ => None,
                }
            });
            out = worse(out, found);
        }
    }
    let Some((lines, assigning)) = shell else {
        return out;
    };
    let bare: String = fences(text)
        .iter()
        .fold(text.to_string(), |text, (_, inner)| {
            text.replace(&format!("${{{{{inner}}}}}"), "x")
        });
    if bare.contains("$(") || bare.contains('`') || bare.contains("<(") {
        out = worse(out, unknown());
    }
    let segments = bare.split('\n').flat_map(|line| self::commands(line, true));
    for segment in segments.filter(|_| commands) {
        let segment = segment
            .trim()
            .trim_start_matches(['{', '(', '}', ')'])
            .trim();
        let first = segment.split_whitespace().next().unwrap_or("");
        let printer = first.is_empty()
            || first.starts_with(['"', '\'', '>', '<'])
            || FILES.iter().any(|f| first.contains(f))
            || PRINTERS.contains(&first.to_ascii_lowercase().as_str())
            || (first == "cat" && segment.contains("<<"))
            || ["done", "fi", "EOF"].contains(&first);
        if !printer {
            out = worse(out, unknown());
        }
    }
    for variable in variables(&bare) {
        // In its own assignment a variable reads its earlier values, which are graded already.
        if FILES.contains(&variable) || RUNNER.contains(&variable) || variable == assigning {
            continue;
        }
        let found = if variable == "GITHUB_HEAD_REF" {
            Some((
                if from.scope.outside { 3 } else { 2 },
                "github.head_ref".to_string(),
            ))
        } else if let Some((i, _, value)) = env_entry(tree, envs, variable, true) {
            let value = tree.str(value)?;
            grade(tree, value, None, false, &envs[i + 1..], from, hops + 1)
        } else {
            // A variable this script assigns: the worst of the values it gives it.
            tree.spend(lines.len() as u64);
            let set: Vec<&str> = lines
                .iter()
                .filter_map(|line| assigned(line, variable))
                .collect();
            if set.is_empty() {
                unknown()
            } else {
                let shell = Some((lines, variable));
                set.into_iter().fold(None, |worst, value| {
                    worse(worst, grade(tree, value, shell, true, envs, from, hops + 1))
                })
            }
        };
        out = worse(out, found);
    }
    out
}

/// The value `line` gives shell variable `name` (`name=...`, `export name=...`, PowerShell
/// `$name = ...`, or `for name in ...`), if it assigns it.
fn assigned<'t>(line: &'t str, name: &str) -> Option<&'t str> {
    let line = line.trim_start();
    let line = ["export ", "local ", "readonly ", "declare "]
        .iter()
        .find_map(|p| line.strip_prefix(p))
        .unwrap_or(line)
        .trim_start();
    if let Some(rest) = line.strip_prefix("for ") {
        let rest = rest.trim_start().strip_prefix(name)?;
        return rest.trim_start().strip_prefix("in ");
    }
    let rest = line.strip_prefix('$').unwrap_or(line).strip_prefix(name)?;
    rest.trim_start()
        .strip_prefix('=')
        .filter(|value| !value.starts_with('='))
        .map(str::trim_start)
}

/// Whether a `for`, `while` or `until` line also ends its loop (`...; do ...; done`), so it
/// opens nothing that a later line closes.
fn one_line_loop(line: &str) -> bool {
    let words: Vec<&str> = line
        .split(|c: char| c.is_whitespace() || c == ';')
        .filter(|w| !w.is_empty())
        .collect();
    let first_do = words.iter().position(|&w| w == "do");
    let last_done = words.iter().rposition(|&w| w == "done");
    matches!((first_do, last_done), (Some(d), Some(e)) if e > d)
}

impl Report {
    /// The `github-env` check of one `run:` script: each command that writes `GITHUB_ENV` or
    /// `GITHUB_PATH`, graded by the worst text it can write.
    pub(super) fn env_writes(
        &mut self,
        tree: &Tree,
        place: Place,
        run_key: usize,
        node: usize,
        envs: &[usize],
        from: Source,
    ) {
        if from.scope.writes == Writes::Off {
            return;
        }
        let Some(text) = tree.str(node) else {
            return;
        };
        let run_mark = tree.mark(run_key);
        let top = line_mark(tree, node);
        let (target, alias) = tree.resolve(node);
        let per_line = alias.is_none() && tree.literal.contains(&target);
        let lines: Vec<&str> = text.split('\n').collect();
        let last = lines.len() - 1;
        // The line each `{`, `(` or loop opened on, so a write after its end covers its body.
        let mut opened: Vec<usize> = Vec::new();
        let mut start = None;
        let mut command = String::new();
        let mut k = 0;
        while k < lines.len() {
            tree.spend(LINE_WORK);
            if tree.spent() {
                return;
            }
            let line = lines[k];
            let first = *start.get_or_insert(k);
            let trimmed = line.trim_start();
            let comment = trimmed.starts_with('#')
                || trimmed.starts_with("::")
                || trimmed.to_ascii_lowercase().starts_with("rem ");
            match line.trim_end().strip_suffix(['\\', '`']) {
                Some(part) if !comment && k < last => {
                    command.push_str(part);
                    command.push(' ');
                    k += 1;
                    continue;
                }
                _ => command.push_str(line),
            }
            k += 1;
            let body_end = k;
            let squeezed = command.trim();
            let opens = squeezed == "{"
                || squeezed == "("
                || squeezed.ends_with(" {")
                || (["for ", "while ", "until "]
                    .iter()
                    .any(|w| squeezed.starts_with(w))
                    && !one_line_loop(squeezed));
            if comment {
            } else if let Some(file) = written_file(&command) {
                let mut content = command.clone();
                let mut data = String::new();
                if let Some(word) = here_document(&command) {
                    while k < lines.len() && lines[k].trim() != word {
                        tree.spend(LINE_WORK);
                        data.push_str(lines[k]);
                        data.push('\n');
                        k += 1;
                    }
                    k += 1;
                }
                if squeezed.starts_with(['}', ')']) || squeezed.starts_with("done") {
                    if let Some(open) = opened.pop() {
                        content = format!("{}\n{content}", lines[open..first].join("\n"));
                    }
                }
                let write_mark = if per_line {
                    (top.0 + first as u64, top.1)
                } else {
                    top
                };
                let (mark, end_line) =
                    if place.alias.is_none() && alias.is_none() && write_mark.0 > run_mark.0 {
                        (run_mark, Some(write_mark.0))
                    } else {
                        (write_mark, None)
                    };
                self.env_write(
                    tree,
                    place,
                    (mark, end_line, file, squeezed, (&content, &data)),
                    &lines[..body_end],
                    envs,
                    from,
                );
            } else if opens {
                opened.push(first);
            } else if squeezed.starts_with(['}', ')']) || squeezed.starts_with("done") {
                opened.pop();
            }
            start = None;
            command.clear();
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn env_write(
        &mut self,
        tree: &Tree,
        place: Place,
        (mark, end_line, file, command, (content, data)): (
            super::Mark,
            Option<u64>,
            &str,
            &str,
            (&str, &str),
        ),
        lines: &[&str],
        envs: &[usize],
        from: Source,
    ) {
        let found = worse(
            grade(tree, content, Some((lines, "")), true, envs, from, 0),
            grade(tree, data, Some((lines, "")), false, envs, from, 0),
        );
        let Some((level, context)) = found else {
            return;
        };
        let severity = match (from.scope.writes, level) {
            (Writes::Dangerous, 3) => "high",
            (Writes::Dangerous, _) | (Writes::Action, 1..) => "medium",
            _ => "low",
        };
        let what = if level == 0 {
            UNCHECKED_TEXT.to_string()
        } else {
            OUTSIDE_TEXT.replace("{context}", &cut(&context))
        };
        let mut finding = json!({
            "rule": "github-env",
            "severity": severity,
            "message": MESSAGE.replace("{what}", &what).replace("{file}", file),
            "file": file,
            "write": cut(command),
            "context": (level > 0).then(|| cut(&context)),
        });
        if let Some(end) = end_line {
            finding["end_line"] = json!(end);
        }
        self.finding(&place, mark, finding);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_are_found_in_each_shell_and_reads_are_not() {
        for command in [
            "echo \"A=$B\" >> $GITHUB_ENV",
            "echo x >>\"${GITHUB_ENV}\"",
            "echo x > \"$GITHUB_PATH\"",
            "echo x | tee -a \"$GITHUB_ENV\"",
            "} >> \"$GITHUB_ENV\"",
            "\"A=$x\" >> $env:GITHUB_ENV",
            "Add-Content -Path $env:github_env -Value \"A=1\"",
            "\"A\" | Out-File -FilePath ${env:GITHUB_PATH} -Append",
            "echo A=1>> %GITHUB_ENV%",
        ] {
            assert!(written_file(command).is_some(), "{command}");
        }
        for command in [
            "cat \"$GITHUB_ENV\"",
            "echo x >> \"$GITHUB_STEP_SUMMARY\"",
            "echo x >> \"$GITHUB_ENV_COPY\"",
            "echo \"a > $GITHUB_ENV\"",
            "echo x >> $github_env",
            "Write-Output $env:GITHUB_ENV | Out-File other.txt",
            "Out-File -FilePath '$env:GITHUB_PATH'",
        ] {
            assert_eq!(written_file(command), None, "{command}");
        }
    }

    #[test]
    fn here_documents_variables_and_assignments_are_read() {
        assert_eq!(
            here_document("cat <<'EOF' >> $GITHUB_ENV").as_deref(),
            Some("EOF")
        );
        assert_eq!(here_document("echo \"A<<EOF\" >> $GITHUB_ENV"), None);
        assert_eq!(here_document("cat <<< \"$x\""), None);
        assert_eq!(
            variables("a=$A ${B} $env:C %DIR% $1 %s%d"),
            vec!["A", "B", "C", "DIR"]
        );
        assert_eq!(assigned("  export x=$(cat f)", "x"), Some("$(cat f)"));
        assert_eq!(assigned("$x = \"$env:H\"", "x"), Some("\"$env:H\""));
        assert_eq!(assigned("for x in *; do", "x"), Some("*; do"));
        assert_eq!(assigned("if [ x == y ]", "x"), None);
        assert_eq!(assigned("xy=1", "x"), None);
    }

    #[test]
    fn commands_split_outside_quotes_and_keep_redirects() {
        let line = "a; b && c || d & e 2>&1 >&2 &> f | g |& h 'i;j' \"k|l\"";
        assert_eq!(
            commands(line, true),
            [
                "a",
                " b ",
                " c ",
                " d ",
                " e 2>&1 >&2 &> f ",
                " g ",
                " h 'i;j' \"k|l\""
            ]
        );
        assert_eq!(commands("a | b |& c", false), ["a | b |& c"]);
        assert_eq!(commands("a;;b&&&c", false), ["a", "", "b", "", "c"]);
    }
}
