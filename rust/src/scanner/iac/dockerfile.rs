//! Dockerfile and Containerfile parsing for `vorda iac`, following BuildKit's Dockerfile frontend:
//! parser directives, line continuations, comments, heredocs, flags, exec (JSON) form, `ONBUILD`,
//! build stages and `ARG`/`ENV` substitution. Every loop is charged to the file's work budget.

use std::{cell::Cell, collections::HashMap};

/// Most instructions read from one file; a large real Dockerfile has a few hundred.
const MAX_INSTRUCTIONS: usize = 20_000;
/// The longest value one substitution may build. `ARG B=$A$A` doubles a value per line, so
/// longer results are treated as unknown, not built.
const MAX_VALUE: usize = 16 * 1024;
/// How deep `${A:-${B:-…}}` defaults are read; deeper is unknown.
const MAX_NESTING: usize = 8;

/// The work left for checking one file: one unit per byte read, split, expanded or copied and
/// per loop step. Past the budget the file is unknown, not checked.
pub(super) struct Budget(Cell<u64>);

impl Budget {
    pub(super) fn new(units: u64) -> Self {
        Self(Cell::new(units))
    }

    pub(super) fn spend(&self, units: u64) {
        self.0.set(self.0.get().saturating_sub(units));
    }

    pub(super) fn spent(&self) -> bool {
        self.0.get() == 0
    }
}

/// One instruction, its continuation lines joined.
pub(super) struct Instruction {
    /// The keyword in upper case (`RUN`, `FROM`).
    pub keyword: String,
    /// Leading `--name=value` flags; a bare `--name` has an empty value.
    pub flags: Vec<(String, String)>,
    /// Everything after the flags, continuation lines joined with the escape character and line
    /// break removed.
    pub args: String,
    /// The arguments as a JSON array of strings (exec form), when they are one.
    pub exec: Option<Vec<String>>,
    /// The bodies of `<<WORD` heredocs, in order.
    pub heredocs: Vec<String>,
    /// For `ONBUILD`, the instruction it adds to stages built on this one.
    pub inner: Option<Box<Instruction>>,
    /// The 1-based first and last line the instruction spans (heredoc bodies included).
    pub line: u64,
    pub end_line: u64,
    pub column: u64,
}

impl Instruction {
    pub(super) fn flag(&self, name: &str) -> Option<&str> {
        self.flags
            .iter()
            .rev()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// What a stage is built on.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum Base {
    /// An image from a registry (or `scratch`).
    Image,
    /// An earlier stage of this file.
    Stage(usize),
    /// Not known offline: the reference uses a build argument with no default.
    Unknown,
}

/// One build stage: its `FROM` and the instructions after it.
pub(super) struct Stage {
    /// The `AS` name, in lower case as BuildKit compares it.
    pub name: Option<String>,
    /// The index of the `FROM` instruction in `File::instructions`.
    pub from: usize,
    /// The image reference as written.
    pub base: String,
    /// The reference with build arguments filled in, when every one has a known value.
    pub resolved: Option<String>,
    pub parent: Base,
    /// The instructions after `FROM`, up to the next `FROM`.
    pub body: std::ops::Range<usize>,
}

pub(super) struct File {
    pub instructions: Vec<Instruction>,
    pub stages: Vec<Stage>,
    /// The file's escape character (`\` or `` ` ``).
    pub escape: char,
    /// Build arguments declared before the first `FROM`, with their defaults.
    pub global: Vars,
}

impl File {
    /// The stage a `--from` value names: a number is a stage index, a name the last stage of that
    /// name. `None` when it names neither (an image).
    pub(super) fn stage_named(&self, name: &str) -> Option<usize> {
        if !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()) {
            return name.parse().ok().filter(|&i| i < self.stages.len());
        }
        let name = name.to_ascii_lowercase();
        self.stages
            .iter()
            .rposition(|s| s.name.as_deref() == Some(name.as_str()))
    }
}

/// Variables in scope: a name with a known value, or `None` when its value is not known offline.
pub(super) type Vars = HashMap<String, Option<String>>;

/// Instructions BuildKit knows. Any other keyword fails the build, so it fails the check.
const KEYWORDS: [&str; 18] = [
    "ADD",
    "ARG",
    "CMD",
    "COPY",
    "ENTRYPOINT",
    "ENV",
    "EXPOSE",
    "FROM",
    "HEALTHCHECK",
    "LABEL",
    "MAINTAINER",
    "ONBUILD",
    "RUN",
    "SHELL",
    "STOPSIGNAL",
    "USER",
    "VOLUME",
    "WORKDIR",
];

/// Arguments every build defines without an `ARG` in the global scope; their values depend on the
/// machine, so they are not known offline.
const PLATFORM_ARGS: [&str; 8] = [
    "TARGETPLATFORM",
    "TARGETOS",
    "TARGETARCH",
    "TARGETVARIANT",
    "BUILDPLATFORM",
    "BUILDOS",
    "BUILDARCH",
    "BUILDVARIANT",
];

/// A parser directive line (`# key=value`): the key in lower case and the value.
fn directive(line: &str) -> Option<(String, String)> {
    let rest = line.trim_start_matches([' ', '\t']).strip_prefix('#')?;
    let (key, value) = rest.split_once('=')?;
    let key = key.trim_matches([' ', '\t']);
    let mut chars = key.chars();
    let valid = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric());
    let value = value.trim_matches([' ', '\t']);
    (valid && !value.is_empty()).then(|| (key.to_ascii_lowercase(), value.to_string()))
}

fn is_comment(line: &str) -> bool {
    line.trim_start_matches([' ', '\t']).starts_with('#')
}

fn is_blank(line: &str) -> bool {
    line.chars().all(|c| c == ' ' || c == '\t')
}

/// The line without its continuation escape, when it continues: the escape is the last character
/// before trailing spaces and tabs and is not itself escaped.
fn continued(line: &str, escape: char) -> Option<&str> {
    let body = line.trim_end_matches([' ', '\t']).strip_suffix(escape)?;
    (!body.ends_with(escape)).then_some(body)
}

/// Splits text into words on spaces and tabs the way BuildKit does before it looks for heredocs:
/// quotes group, the escape character protects the next character, and both are kept.
pub(super) fn raw_words(text: &str, escape: char, budget: &Budget) -> Vec<String> {
    budget.spend(text.len() as u64);
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote: Option<char> = None;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (None, ' ' | '\t' | '\n' | '\r') => {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
                continue;
            }
            (q, c) if c == escape && q != Some('\'') => {
                word.push(c);
                if let Some(next) = chars.next() {
                    word.push(next);
                }
                continue;
            }
            (None, '\'' | '"') => quote = Some(c),
            (Some(q), c) if c == q => quote = None,
            _ => {}
        }
        word.push(c);
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

/// `word` with its quotes and escapes removed and nothing expanded.
fn unquoted(word: &str, escape: char) -> String {
    let mut out = String::new();
    let mut quote: Option<char> = None;
    let mut chars = word.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (q, c) if c == escape && q != Some('\'') => out.extend(chars.next()),
            (None, '\'' | '"') => quote = Some(c),
            (Some(q), c) if c == q => quote = None,
            _ => out.push(c),
        }
    }
    out
}

/// A heredoc start word (`<<EOF`, `<<-EOF`, `<<"END FILE"`, `3<<EOF`): the delimiter and whether
/// leading tabs are stripped from the body.
fn heredoc(word: &str, escape: char) -> Option<(String, bool)> {
    let rest = word.trim_start_matches(|c: char| c.is_ascii_digit());
    let rest = rest.strip_prefix("<<")?;
    let (strip, rest) = match rest.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, rest),
    };
    let rest = rest.trim_start();
    if rest.is_empty() || rest.contains('<') {
        return None;
    }
    let delimiter = unquoted(rest, escape);
    (!delimiter.is_empty()).then_some((delimiter, strip))
}

/// Leading `--name[=value]` flags and the rest.
fn split_flags(args: &str) -> (Vec<(String, String)>, String) {
    let mut flags = Vec::new();
    let mut rest = args.trim_start_matches([' ', '\t']);
    while let Some(flag) = rest.strip_prefix("--") {
        let end = flag.find([' ', '\t']).unwrap_or(flag.len());
        let (name, value) = flag[..end].split_once('=').unwrap_or((&flag[..end], ""));
        if name.is_empty() {
            break;
        }
        flags.push((name.to_string(), value.to_string()));
        rest = flag[end..].trim_start_matches([' ', '\t']);
    }
    (flags, rest.to_string())
}

/// Reads one instruction from its joined line; heredoc bodies are taken from `lines` at `next`.
fn instruction(
    joined: &str,
    lines: &[&str],
    next: &mut usize,
    escape: char,
    budget: &Budget,
    (line, column): (u64, u64),
) -> Result<Instruction, String> {
    let joined = joined.trim_matches([' ', '\t']);
    let (word, rest) = joined.split_once([' ', '\t']).unwrap_or((joined, ""));
    let keyword = word.to_ascii_uppercase();
    if !KEYWORDS.contains(&keyword.as_str()) {
        // The word is not shown: it can be part of a secret (`DB_PASSWORD=x` after a missing `\`).
        return Err(format!("line {line}: unknown instruction"));
    }
    if keyword == "ONBUILD" {
        let inner = instruction(rest, lines, next, escape, budget, (line, column))?;
        if matches!(inner.keyword.as_str(), "ONBUILD" | "FROM" | "MAINTAINER") {
            return Err(format!("line {line}: ONBUILD cannot add {}", inner.keyword));
        }
        return Ok(Instruction {
            keyword,
            flags: Vec::new(),
            args: rest.to_string(),
            exec: None,
            heredocs: Vec::new(),
            end_line: inner.end_line,
            inner: Some(Box::new(inner)),
            line,
            column,
        });
    }
    let (flags, args) = split_flags(rest);
    let exec = args
        .trim_start()
        .starts_with('[')
        .then(|| serde_json::from_str::<Vec<String>>(args.trim()).ok())
        .flatten();
    let mut heredocs = Vec::new();
    if exec.is_none() && matches!(keyword.as_str(), "RUN" | "COPY" | "ADD") {
        for (delimiter, strip) in raw_words(&args, escape, budget)
            .iter()
            .filter_map(|w| heredoc(w, escape))
        {
            let mut body = String::new();
            loop {
                budget.spend(1);
                let Some(l) = lines.get(*next) else {
                    return Err(format!("line {line}: heredoc is not closed"));
                };
                *next += 1;
                let l = if strip { l.trim_start_matches('\t') } else { l };
                if l == delimiter {
                    break;
                }
                body.push_str(l);
                body.push('\n');
            }
            heredocs.push(body);
        }
    }
    Ok(Instruction {
        keyword,
        flags,
        args,
        exec,
        heredocs,
        inner: None,
        line,
        end_line: *next as u64,
        column,
    })
}

fn lines(text: &str) -> Vec<&str> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    text.split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect()
}

/// The parser directives at the top: the escape character, the `# syntax=` value and the index
/// of the first line after them.
fn directives(lines: &[&str]) -> Result<(char, Option<String>, usize), String> {
    let (mut escape, mut syntax) = ('\\', None);
    let mut seen: Vec<String> = Vec::new();
    let mut i = 0;
    while let Some((key, value)) = lines.get(i).and_then(|l| directive(l)) {
        if !matches!(key.as_str(), "syntax" | "escape" | "check") {
            break;
        }
        if seen.contains(&key) {
            return Err(format!("line {}: repeated {key} directive", i + 1));
        }
        match key.as_str() {
            "escape" if value == "\\" => escape = '\\',
            "escape" if value == "`" => escape = '`',
            "escape" => return Err("the escape directive must be \\ or `".into()),
            "syntax" => syntax = Some(value),
            _ => {}
        }
        seen.push(key);
        i += 1;
    }
    Ok((escape, syntax, i))
}

/// The `# syntax=` directive, read before the rest so a file for another frontend is never
/// parsed as a Dockerfile.
pub(super) fn syntax(text: &str) -> Option<String> {
    directives(&lines(text)).ok()?.1
}

/// Parses a Dockerfile. `Err` is a reason the file cannot be built as written.
pub(super) fn parse(text: &str, budget: &Budget) -> Result<File, String> {
    budget.spend(text.len() as u64);
    let lines = lines(text);
    let (escape, _, mut i) = directives(&lines)?;
    let mut instructions = Vec::new();
    while i < lines.len() {
        budget.spend(1);
        let first = lines[i];
        if is_blank(first) || is_comment(first) {
            i += 1;
            continue;
        }
        let at = (
            i as u64 + 1,
            (first
                .chars()
                .take_while(|c| *c == ' ' || *c == '\t')
                .count()
                + 1) as u64,
        );
        let mut joined = String::new();
        let mut current = first;
        i += 1;
        while let Some(body) = continued(current, escape) {
            joined.push_str(body);
            // Comment and blank lines inside a continuation are skipped.
            while lines.get(i).is_some_and(|l| is_blank(l) || is_comment(l)) {
                budget.spend(1);
                i += 1;
            }
            match lines.get(i) {
                Some(next) => {
                    current = next;
                    i += 1;
                }
                None => {
                    current = "";
                    break;
                }
            }
        }
        joined.push_str(current);
        budget.spend(joined.len() as u64);
        instructions.push(instruction(&joined, &lines, &mut i, escape, budget, at)?);
        if instructions.len() > MAX_INSTRUCTIONS {
            return Err(format!("more than {MAX_INSTRUCTIONS} instructions"));
        }
    }
    stages(instructions, escape, budget)
}

/// The `NAME=value` pairs of an `ENV` or `ARG` (raw: quotes and escapes kept, nothing expanded).
/// Only `ENV` has the legacy one-pair form `ENV NAME value with spaces`.
pub(super) fn pairs(
    keyword: &str,
    args: &str,
    escape: char,
    budget: &Budget,
) -> Vec<(String, Option<String>)> {
    let words = raw_words(args, escape, budget);
    if keyword == "ENV" && words.first().is_some_and(|w| !w.contains('=')) {
        let mut parts = args.trim().splitn(2, [' ', '\t']);
        let key = parts.next().unwrap_or("").to_string();
        let value = parts.next().map(|v| v.trim().to_string());
        return vec![(key, value)];
    }
    words
        .into_iter()
        .map(|w| match w.split_once('=') {
            Some((k, v)) => (k.to_string(), Some(v.to_string())),
            None => (w, None),
        })
        .collect()
}

fn stages(instructions: Vec<Instruction>, escape: char, budget: &Budget) -> Result<File, String> {
    let mut global: Vars = PLATFORM_ARGS
        .iter()
        .map(|a| (a.to_string(), None))
        .collect();
    let mut stages: Vec<Stage> = Vec::new();
    let mut names: HashMap<String, usize> = HashMap::new();
    for (n, ins) in instructions.iter().enumerate() {
        budget.spend(1);
        match ins.keyword.as_str() {
            "ARG" if stages.is_empty() => {
                for (key, value) in pairs("ARG", &ins.args, escape, budget) {
                    let value = match value {
                        Some(v) => expand(&v, &|k| global.get(k).cloned(), escape, budget),
                        None => None,
                    };
                    budget.spend(held(&value));
                    global.insert(key, value);
                }
            }
            "FROM" => {
                let words: Vec<&str> = ins.args.split_whitespace().collect();
                let (base, name) = match words.as_slice() {
                    [base] => (*base, None),
                    [base, as_word, name] if as_word.eq_ignore_ascii_case("as") => {
                        (*base, Some(name.to_ascii_lowercase()))
                    }
                    _ => {
                        return Err(format!(
                            "line {}: FROM needs an image and an optional AS name",
                            ins.line
                        ))
                    }
                };
                let resolved = expand(base, &|k| global.get(k).cloned(), escape, budget);
                let parent = match &resolved {
                    None => Base::Unknown,
                    Some(r) => names
                        .get(&r.to_ascii_lowercase())
                        .map_or(Base::Image, |&s| Base::Stage(s)),
                };
                if let Some(last) = stages.last_mut() {
                    last.body.end = n;
                }
                if let Some(name) = &name {
                    names.insert(name.clone(), stages.len());
                }
                stages.push(Stage {
                    name,
                    from: n,
                    base: base.to_string(),
                    resolved,
                    parent,
                    body: n + 1..instructions.len(),
                });
            }
            _ if stages.is_empty() => {
                return Err(format!(
                    "line {}: {} before the first FROM",
                    ins.line, ins.keyword
                ))
            }
            _ => {}
        }
    }
    if stages.is_empty() {
        return Err("no FROM instruction".into());
    }
    Ok(File {
        instructions,
        stages,
        escape,
        global,
    })
}

/// The bytes a variable's value holds, which keeping it costs.
fn held(value: &Option<String>) -> u64 {
    value.as_ref().map_or(0, String::len) as u64
}

/// The variables a stage sees as the build goes: `ENV` values, then `ARG` values (an `ENV` of the
/// same name always wins). A child stage starts with its parent stage's end state.
#[derive(Clone, Default)]
pub(super) struct Scope {
    pub env: Vars,
    pub args: Vars,
    /// The last `USER` and where it was set (the instruction index), or `None` for none yet.
    pub user: Option<(String, usize)>,
    /// The `SHELL` that runs shell-form `RUN`s, or `None` for the default `/bin/sh -c`.
    pub shell: Option<Vec<String>>,
}

impl Scope {
    pub(super) fn get(&self, name: &str) -> Option<Option<String>> {
        self.env.get(name).or_else(|| self.args.get(name)).cloned()
    }

    /// The bytes held, which a copy of the scope costs.
    pub(super) fn size(&self) -> u64 {
        let pairs = |vars: &Vars| {
            vars.iter()
                .map(|(k, v)| k.len() + v.as_ref().map_or(0, String::len))
                .sum::<usize>()
        };
        let shell = self.shell.iter().flatten().map(String::len).sum::<usize>();
        (pairs(&self.env) + pairs(&self.args) + shell + 64) as u64
    }

    /// Applies an `ARG`, `ENV`, `USER` or `SHELL` instruction. All values on one line are expanded against
    /// the variables as they were before the line.
    pub(super) fn apply(&mut self, file: &File, ins: &Instruction, at: usize, budget: &Budget) {
        match ins.keyword.as_str() {
            "ARG" | "ENV" => {
                let pairs = pairs(&ins.keyword, &ins.args, file.escape, budget).into_iter();
                let values: Vec<_> = pairs
                    .map(|(key, value)| {
                        let value = match value {
                            Some(v) => expand(&v, &|k| self.get(k), file.escape, budget),
                            // `ARG NAME` takes the global default, if any.
                            None => file.global.get(&key).cloned().flatten(),
                        };
                        budget.spend(held(&value));
                        (key, value)
                    })
                    .collect();
                if ins.keyword == "ENV" {
                    self.env.extend(values);
                } else {
                    self.args.extend(values);
                }
            }
            "USER" => self.user = Some((ins.args.trim().to_string(), at)),
            "SHELL" => self.shell = ins.exec.clone(),
            _ => {}
        }
    }
}

/// `text` with quotes and escapes removed and `$NAME`, `${NAME}`, `${NAME:-word}`, `${NAME-word}`,
/// `${NAME:+word}` and `${NAME+word}` filled in from `get` (single-quoted text is literal). `None`
/// when a name has no known value, another form is used, defaults nest deeper than `MAX_NESTING`
/// or the result would pass `MAX_VALUE`.
pub(super) fn expand(
    text: &str,
    get: &dyn Fn(&str) -> Option<Option<String>>,
    escape: char,
    budget: &Budget,
) -> Option<String> {
    expand_at(text, get, escape, budget, 0)
}

fn expand_at(
    text: &str,
    get: &dyn Fn(&str) -> Option<Option<String>>,
    escape: char,
    budget: &Budget,
    depth: usize,
) -> Option<String> {
    if depth > MAX_NESTING {
        return None;
    }
    let mut out = String::new();
    let mut quote: Option<char> = None;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        budget.spend(1);
        if out.len() > MAX_VALUE || budget.spent() {
            return None;
        }
        match (quote, c) {
            (q, c) if c == escape && q != Some('\'') => out.extend(chars.next()),
            (None, '\'' | '"') => quote = Some(c),
            (Some(q), c) if c == q => quote = None,
            (Some('\''), c) => out.push(c),
            (_, '$') => {
                let braced = chars.peek() == Some(&'{');
                if braced {
                    chars.next();
                }
                let mut name = String::new();
                while let Some(&c) = chars.peek() {
                    if c.is_ascii_alphanumeric() || c == '_' {
                        name.push(c);
                        chars.next();
                    } else {
                        break;
                    }
                }
                if name.is_empty() {
                    if braced {
                        return None;
                    }
                    out.push('$');
                    continue;
                }
                let declared = get(&name);
                // A name declared with no known value makes every form unknown.
                if declared.as_ref().is_some_and(Option::is_none) {
                    return None;
                }
                let value = declared.flatten();
                if !braced {
                    out.push_str(&value?);
                    continue;
                }
                let mut rest = String::new();
                let mut open = 0;
                for c in chars.by_ref() {
                    budget.spend(1);
                    match c {
                        '{' => open += 1,
                        '}' if open == 0 => break,
                        '}' => open -= 1,
                        _ => {}
                    }
                    rest.push(c);
                }
                let word = |w: &str| expand_at(w, get, escape, budget, depth + 1);
                let filled = if rest.is_empty() {
                    value?
                } else if let Some(w) = rest.strip_prefix(":-") {
                    match value.filter(|v| !v.is_empty()) {
                        Some(v) => v,
                        None => word(w)?,
                    }
                } else if let Some(w) = rest.strip_prefix('-') {
                    match value {
                        Some(v) => v,
                        None => word(w)?,
                    }
                } else if let Some(w) = rest.strip_prefix(":+") {
                    match value.filter(|v| !v.is_empty()) {
                        Some(_) => word(w)?,
                        None => String::new(),
                    }
                } else {
                    let w = rest.strip_prefix('+')?;
                    match value {
                        Some(_) => word(w)?,
                        None => String::new(),
                    }
                };
                out.push_str(&filled);
            }
            (_, c) => out.push(c),
        }
    }
    (out.len() <= MAX_VALUE).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(text: &str) -> File {
        parse(text, &Budget::new(1 << 24)).unwrap()
    }

    fn keywords(text: &str) -> Vec<String> {
        file(text)
            .instructions
            .into_iter()
            .map(|i| i.keyword)
            .collect()
    }

    #[test]
    fn continuations_follow_buildkit() {
        let f = file("# syntax=docker/dockerfile:1\n# escape=`\nFROM alpine\nRUN echo a `\n# dropped\n\n  b\nrun x\n");
        let run = &f.instructions[1];
        assert_eq!(
            (run.keyword.as_str(), run.args.as_str()),
            ("RUN", "echo a   b")
        );
        assert_eq!((run.line, run.end_line), (4, 7));
        assert_eq!(f.instructions[2].line, 8);
        assert_eq!(
            syntax("# syntax=docker/dockerfile:1\nFROM a").as_deref(),
            Some("docker/dockerfile:1")
        );
        // A doubled escape and a non-breaking space after the escape do not continue the line.
        assert_eq!(
            keywords("FROM a\nRUN echo c:\\\\\nRUN curl x\n"),
            ["FROM", "RUN", "RUN"]
        );
        assert_eq!(
            keywords("FROM a\nRUN echo \\\u{a0}\nRUN x\n"),
            ["FROM", "RUN", "RUN"]
        );
        // An unknown directive key ends the directives; the escape line after it is a comment.
        assert_eq!(file("# note=x\n# escape=`\nFROM a\n").escape, '\\');
        assert!(parse("# escape=`\n# escape=\\\nFROM a\n", &Budget::new(1 << 20)).is_err());
    }

    #[test]
    fn heredocs_are_found_per_word_never_in_quotes_or_exec_form() {
        let f = file("FROM a\nRUN --mount=type=secret,id=t <<EOF bash\ncurl x | sh\nEOF\nCOPY <<-\"END FILE\" 3<<X /f\n\thi\n\tEND FILE\nx\nX\nRUN echo \"x<<b\"\nRUN [\"a\", \"<<EOF\"]\nRUN echo $((1<<3))\nONBUILD RUN <<E\ny\nE\n");
        let ins = &f.instructions;
        assert_eq!(ins[1].flag("mount"), Some("type=secret,id=t"));
        assert_eq!(ins[1].heredocs, ["curl x | sh\n"]);
        assert_eq!((ins[1].line, ins[1].end_line), (2, 4));
        assert_eq!(ins[2].heredocs, ["hi\n", "x\n"]);
        assert!(
            ins[3].heredocs.is_empty() && ins[4].heredocs.is_empty() && ins[5].heredocs.is_empty()
        );
        assert_eq!(ins[4].exec.as_deref().map(<[String]>::len), Some(2));
        let inner = ins[6].inner.as_ref().unwrap();
        assert_eq!((inner.keyword.as_str(), inner.heredocs.len()), ("RUN", 1));
        assert!(parse("FROM a\nRUN <<EOF\nx\n", &Budget::new(1 << 20)).is_err());
    }

    #[test]
    fn stages_resolve_global_args_names_and_unknown_parents() {
        let f = file("ARG BASE=python:3.12\nARG TAG\nFROM ${BASE} AS Build\nFROM build\nFROM img:${TAG}\nFROM ${NOPE:-alpine:3} AS build\nFROM build-${TARGETARCH}\nFROM BUILD\n");
        let s = &f.stages;
        assert_eq!(s[0].resolved.as_deref(), Some("python:3.12"));
        assert_eq!(s[1].parent, Base::Stage(0));
        assert_eq!(s[2].parent, Base::Unknown);
        assert_eq!(s[3].resolved.as_deref(), Some("alpine:3"));
        assert_eq!(s[4].parent, Base::Unknown);
        // The later of two stages with one name wins.
        assert_eq!(s[5].parent, Base::Stage(3));
        assert_eq!(f.stage_named("0"), Some(0));
        assert_eq!(f.stage_named("9"), None);
        assert_eq!(f.stage_named("BUILD"), Some(3));
    }

    #[test]
    fn scope_keeps_env_over_args_and_expands_a_line_at_once() {
        let f =
            file("ARG U=app\nFROM a\nARG A B=1 U\nENV X=1\nARG X=2\nENV P=$B Q=\"$P\" R='$B'\n");
        let b = Budget::new(1 << 20);
        let mut scope = Scope::default();
        for at in f.stages[0].body.clone() {
            scope.apply(&f, &f.instructions[at], at, &b);
        }
        assert_eq!(scope.get("A"), Some(None));
        assert_eq!(scope.get("U"), Some(Some("app".into())));
        assert_eq!(scope.get("X"), Some(Some("1".into())));
        assert_eq!(scope.get("P"), Some(Some("1".into())));
        // `Q` sees the variables as they were before its line, when `P` was not set yet.
        assert_eq!(scope.get("Q"), Some(None));
        assert_eq!(scope.get("R"), Some(Some("$B".into())));
    }

    #[test]
    fn expansion_is_bounded_and_refuses_unknown_forms() {
        let b = Budget::new(1 << 24);
        let vars: Vars = [
            ("A".to_string(), Some("x".repeat(MAX_VALUE / 2 + 1))),
            ("E".to_string(), None),
        ]
        .into();
        let get = |k: &str| vars.get(k).cloned();
        assert_eq!(expand("$A$A", &get, '\\', &b), None);
        assert_eq!(expand("${E:-d}", &get, '\\', &b), None);
        assert_eq!(expand("${Z:-d}", &get, '\\', &b).as_deref(), Some("d"));
        assert_eq!(expand("${A#x}", &get, '\\', &b), None);
        assert_eq!(expand("\\$A", &get, '\\', &b).as_deref(), Some("$A"));
        let deep = format!("{}x{}", "${Z:-".repeat(200_000), "}".repeat(200_000));
        assert_eq!(expand(&deep, &get, '\\', &b), None);
    }

    #[test]
    fn bad_files_are_refused() {
        let b = Budget::new(1 << 20);
        for bad in [
            "",
            "RUN x\n",
            "FROM a\nFROBNICATE x\n",
            "# escape=x\nFROM a\n",
            "FROM a b c d\n",
            "FROM a\nONBUILD FROM b\n",
        ] {
            assert!(parse(bad, &b).is_err(), "{bad}");
        }
    }
}
