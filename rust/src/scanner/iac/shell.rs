//! A small POSIX shell reader for `RUN` commands: words with quotes removed, pipelines split on
//! `|`, lists split on `;`, `&&`, `||`, `&` and newlines, redirections dropped, and the scripts
//! inside `$( )`, backticks and `<( )` kept for the rules to read again. It never runs anything
//! and charges every byte it reads to the file's budget.

use super::dockerfile::Budget;

/// One word of a command, quotes removed.
pub(super) struct Word {
    pub text: String,
    /// The scripts of the `$( )` and backtick substitutions inside the word.
    pub subs: Vec<String>,
    /// The word is read by the command as a file or as its input: a process substitution
    /// (`<( )`, `>( )`) or a here-string (`<<< WORD`).
    pub process: bool,
    /// On a command's first word: the file its standard output is redirected to (`> FILE`).
    pub stdout: Option<String>,
}

pub(super) type Command = Vec<Word>;
/// Commands joined by `|`: each one's standard input is the previous one's output.
pub(super) type Pipeline = Vec<Command>;

#[derive(Default)]
struct Lexer {
    pipelines: Vec<Pipeline>,
    pipeline: Pipeline,
    command: Command,
    word: Option<Word>,
    /// The next word is a redirection target, not part of the command.
    redirect: bool,
    /// The next word is a here-string, the command's input.
    herestring: bool,
    /// The redirection target that comes next is for standard output.
    to_stdout: bool,
    /// The current command's standard output file.
    stdout: Option<String>,
}

impl Word {
    pub(super) fn plain(text: String) -> Word {
        Word {
            text,
            subs: Vec::new(),
            process: false,
            stdout: None,
        }
    }
}

impl Lexer {
    fn word(&mut self) -> &mut Word {
        self.word.get_or_insert_with(|| Word::plain(String::new()))
    }

    fn end_word(&mut self) {
        if let Some(mut word) = self.word.take() {
            word.process |= std::mem::take(&mut self.herestring);
            if std::mem::take(&mut self.redirect) {
                if std::mem::take(&mut self.to_stdout) {
                    self.stdout = Some(word.text);
                }
                return;
            }
            if !matches!(word.text.as_str(), "{" | "}" | "!") || !word.subs.is_empty() {
                self.command.push(word);
            }
        }
    }

    fn end_command(&mut self) {
        self.end_word();
        self.redirect = false;
        self.herestring = false;
        self.to_stdout = false;
        let stdout = self.stdout.take();
        if let Some(first) = self.command.first_mut() {
            first.stdout = stdout;
            self.pipeline.push(std::mem::take(&mut self.command));
        }
    }

    fn end_pipeline(&mut self) {
        self.end_command();
        if !self.pipeline.is_empty() {
            self.pipelines.push(std::mem::take(&mut self.pipeline));
        }
    }
}

/// The text from `chars[at]` up to the `close` that balances it (nested `open`s, quotes and
/// escapes skipped), and the index after `close`; the rest of the text when it never closes.
fn balanced(chars: &[char], mut at: usize, open: char, close: char) -> (String, usize) {
    let start = at;
    let mut depth = 0;
    let mut quote: Option<char> = None;
    while at < chars.len() {
        let c = chars[at];
        match (quote, c) {
            (_, '\\') if quote != Some('\'') => at += 1,
            (None, '\'' | '"') => quote = Some(c),
            (Some(q), _) if c == q => quote = None,
            (None, _) if c == open => depth += 1,
            (None, _) if c == close && depth == 0 => {
                return (chars[start..at].iter().collect(), at + 1);
            }
            (None, _) if c == close => depth -= 1,
            _ => {}
        }
        at += 1;
    }
    (chars[start..].iter().collect(), chars.len())
}

/// The pipelines of a shell script.
pub(super) fn parse(script: &str, budget: &Budget) -> Vec<Pipeline> {
    budget.spend(script.len() as u64);
    let chars: Vec<char> = script.chars().collect();
    let mut lx = Lexer::default();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        match c {
            ' ' | '\t' | '\r' => lx.end_word(),
            '\n' => lx.end_pipeline(),
            '#' if lx.word.is_none() => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            '\\' => {
                match next {
                    Some('\n') => {}
                    Some(n) => lx.word().text.push(n),
                    None => lx.word().text.push('\\'),
                }
                i += 2;
                continue;
            }
            '\'' => {
                let end = chars[i + 1..]
                    .iter()
                    .position(|&c| c == '\'')
                    .map_or(chars.len(), |p| i + 1 + p);
                let text: String = chars[i + 1..end].iter().collect();
                lx.word().text.push_str(&text);
                i = end + 1;
                continue;
            }
            '"' => {
                i += 1;
                lx.word();
                while i < chars.len() && chars[i] != '"' {
                    match chars[i] {
                        '\\' if matches!(chars.get(i + 1), Some('"' | '\\' | '$' | '`')) => {
                            lx.word().text.push(chars[i + 1]);
                            i += 2;
                        }
                        '\\' if chars.get(i + 1) == Some(&'\n') => i += 2,
                        '$' if chars.get(i + 1) == Some(&'(') => {
                            let (inner, end) = balanced(&chars, i + 2, '(', ')');
                            let word = lx.word();
                            word.text.push_str(&format!("$({inner})"));
                            word.subs.push(inner);
                            i = end;
                        }
                        '`' => {
                            let (inner, end) = balanced(&chars, i + 1, '\u{0}', '`');
                            let word = lx.word();
                            word.text.push_str(&format!("`{inner}`"));
                            word.subs.push(inner);
                            i = end;
                        }
                        c => {
                            lx.word().text.push(c);
                            i += 1;
                        }
                    }
                }
                i += 1;
                continue;
            }
            '$' if next == Some('(') => {
                let (inner, end) = balanced(&chars, i + 2, '(', ')');
                let word = lx.word();
                word.text.push_str(&format!("$({inner})"));
                word.subs.push(inner);
                i = end;
                continue;
            }
            '`' => {
                let (inner, end) = balanced(&chars, i + 1, '\u{0}', '`');
                let word = lx.word();
                word.text.push_str(&format!("`{inner}`"));
                word.subs.push(inner);
                i = end;
                continue;
            }
            '<' | '>' if next == Some('(') => {
                lx.end_word();
                let (inner, end) = balanced(&chars, i + 2, '(', ')');
                lx.command.push(Word {
                    subs: vec![inner.clone()],
                    process: true,
                    ..Word::plain(format!("{c}({inner})"))
                });
                i = end;
                continue;
            }
            '<' | '>' | '&' if c != '&' || next == Some('>') => {
                // A file descriptor number written right before the operator (`2>`) is not a word.
                let mut fd = None;
                if lx.word.as_ref().is_some_and(|w| {
                    w.subs.is_empty() && w.text.chars().all(|c| c.is_ascii_digit())
                }) {
                    fd = lx.word.take().map(|w| w.text);
                }
                lx.end_word();
                let start = i;
                while matches!(chars.get(i), Some('<' | '>' | '&' | '|')) {
                    i += 1;
                }
                if chars[start..i] == ['<', '<', '<'] {
                    lx.herestring = true;
                    continue;
                }
                // `>&2` and `>&-` name a descriptor, not a file.
                let duplicate =
                    chars[i - 1] == '&' && matches!(chars.get(i), Some('0'..='9' | '-'));
                if duplicate {
                    while matches!(chars.get(i), Some('0'..='9' | '-')) {
                        i += 1;
                    }
                }
                lx.redirect = !duplicate;
                // `>`, `>>`, `>|`, `1>`, `&>` and `>& FILE` send standard output to the file.
                lx.to_stdout = !duplicate && c != '<' && fd.as_deref().is_none_or(|fd| fd == "1");
                continue;
            }
            '|' => {
                if next == Some('|') {
                    lx.end_pipeline();
                    i += 2;
                } else {
                    lx.end_command();
                    i += if next == Some('&') { 2 } else { 1 };
                }
                continue;
            }
            '&' | ';' => lx.end_pipeline(),
            '(' | ')' => lx.end_command(),
            c => lx.word().text.push(c),
        }
        i += 1;
    }
    lx.end_pipeline();
    for command in lx.pipelines.iter_mut().flatten() {
        split_env_strings(command);
    }
    lx.pipelines
}

/// Replaces `env -S STRING` (`--split-string`) with the words `env` splits `STRING` into, so the
/// command it runs is read like any other. The substitutions of `STRING` stay on its first word.
fn split_env_strings(command: &mut Command) {
    let Some(at) = command.iter().position(|w| program(&w.text) == "env") else {
        return;
    };
    let mut i = at + 1;
    while let Some(flag) = command.get(i).map(|w| w.text.clone()) {
        if !flag.starts_with('-') || flag == "-" || flag == "--" {
            return;
        }
        let (value, used) = if flag == "-S" || flag == "--split-string" {
            match command.get(i + 1) {
                Some(w) => (w.text.clone(), 2),
                None => return,
            }
        } else if let Some(v) = flag
            .strip_prefix("--split-string=")
            .or_else(|| flag.strip_prefix("-S").filter(|_| !flag.starts_with("--")))
        {
            (v.to_string(), 1)
        } else {
            i += if matches!(flag.as_str(), "-u" | "-C" | "--unset" | "--chdir") {
                2
            } else {
                1
            };
            continue;
        };
        let subs: Vec<String> = command[i..i + used]
            .iter()
            .flat_map(|w| w.subs.clone())
            .collect();
        let mut words: Vec<Word> = value
            .split_whitespace()
            .map(|w| Word::plain(w.trim_matches(['"', '\'']).to_string()))
            .collect();
        if let Some(first) = words.first_mut() {
            first.subs = subs;
        }
        command.splice(i..i + used, words);
        return;
    }
}

/// The pipelines of a script for a shell that is not POSIX (PowerShell, `cmd`): lines and `;`
/// end a pipeline, `|` a command, and words are split on whitespace with surrounding quotes
/// removed. Nothing inside a word is read again.
pub(super) fn plain(script: &str, budget: &Budget) -> Vec<Pipeline> {
    budget.spend(script.len() as u64);
    script
        .split(['\n', ';'])
        .map(|line| {
            line.split('|')
                .map(|command| {
                    command
                        .split_whitespace()
                        .map(|w| Word::plain(w.trim_matches(['"', '\'']).to_string()))
                        .collect::<Command>()
                })
                .filter(|c| !c.is_empty())
                .collect::<Pipeline>()
        })
        .filter(|p| !p.is_empty())
        .collect()
}

/// Whether `word` is a `NAME=value` assignment.
pub(super) fn assignment(word: &str) -> Option<(&str, &str)> {
    let (name, value) = word.split_once('=')?;
    let mut chars = name.chars();
    let first = chars.next()?;
    ((first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_'))
    .then_some((name, value))
}

/// The program a word names, in lower case without its folder (`/usr/bin/curl` is `curl`).
pub(super) fn program(word: &str) -> String {
    let base = word.rsplit(['/', '\\']).next().unwrap_or(word);
    let base = base.strip_suffix(".exe").unwrap_or(base);
    base.to_ascii_lowercase()
}

/// The command with leading shell keywords (`if`, `then`, `do`, ...), `NAME=value` assignments
/// and wrappers that run the rest as a command
/// (`sudo`, `env`, `xargs`, `command`, `exec`, `nohup`, `time`, `nice`, `busybox`) removed, and the
/// assignments it carried.
pub(super) fn unwrap(command: &[Word]) -> (&[Word], Vec<(&str, &str)>) {
    let mut rest = command;
    let mut assigns = Vec::new();
    loop {
        while let Some(pair) = rest.first().and_then(|w| assignment(&w.text)) {
            assigns.push(pair);
            rest = &rest[1..];
        }
        let Some(first) = rest.first() else {
            return (rest, assigns);
        };
        match first.text.as_str() {
            "if" | "then" | "else" | "elif" | "do" | "while" | "until" => {
                rest = &rest[1..];
                continue;
            }
            // `command -v NAME` only looks a name up.
            "command"
                if rest
                    .get(1)
                    .is_some_and(|w| matches!(w.text.as_str(), "-v" | "-V")) =>
            {
                return (rest, assigns);
            }
            _ => {}
        }
        // The flags that take a value, and the words before the command (`timeout 60 CMD`).
        let (takes_value, operands): (&[&str], usize) = match program(&first.text).as_str() {
            "sudo" => (
                &["-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U", "-T"],
                0,
            ),
            "doas" => (&["-u", "-C"], 0),
            "env" => (&["-u", "-C", "--unset", "--chdir"], 0),
            "nice" => (&["-n"], 0),
            "ionice" => (&["-c", "-n", "-p", "-P", "-u"], 0),
            "stdbuf" => (&["-i", "-o", "-e"], 0),
            "xargs" => (
                &[
                    "-a",
                    "-d",
                    "-E",
                    "-I",
                    "-L",
                    "-n",
                    "-P",
                    "-s",
                    "--arg-file",
                    "--delimiter",
                    "--max-args",
                    "--max-procs",
                    "--max-chars",
                    "--process-slot-var",
                ],
                0,
            ),
            "timeout" => (&["-s", "-k", "--signal", "--kill-after"], 1),
            "chroot" => (&["--userspec", "--groups"], 1),
            "gosu" | "su-exec" => (&[], 1),
            "command" | "exec" | "nohup" | "time" | "busybox" | "setsid" | "tini" | "dumb-init" => {
                (&[], 0)
            }
            _ => return (rest, assigns),
        };
        rest = &rest[1..];
        while let Some(flag) = rest.first().map(|w| w.text.as_str()) {
            if flag == "--" {
                rest = &rest[1..];
                break;
            }
            if !flag.starts_with('-') || flag == "-" {
                break;
            }
            rest = &rest[if takes_value.contains(&flag) { 2 } else { 1 }.min(rest.len())..];
        }
        rest = &rest[operands.min(rest.len())..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(script: &str) -> Vec<Vec<Vec<String>>> {
        parse(script, &Budget::new(1 << 20))
            .into_iter()
            .map(|p| {
                p.into_iter()
                    .map(|c| c.into_iter().map(|w| w.text).collect())
                    .collect()
            })
            .collect()
    }

    #[test]
    fn lists_pipelines_quotes_and_redirections_are_split() {
        assert_eq!(
            texts("curl -fsSL 'a b' 2>/dev/null | sudo -E bash -s -- x && echo \"q\\\"\" > f; y"),
            vec![
                vec![
                    vec!["curl", "-fsSL", "a b"],
                    vec!["sudo", "-E", "bash", "-s", "--", "x"]
                ],
                vec![vec!["echo", "q\""]],
                vec![vec!["y"]],
            ]
        );
        assert_eq!(
            texts("a || b\n# c | d\ne |& f"),
            vec![
                vec![vec!["a".to_string()]],
                vec![vec!["b".to_string()]],
                vec![vec!["e".to_string()], vec!["f".to_string()]],
            ]
        );
    }

    #[test]
    fn substitutions_are_kept_for_reading_again() {
        let b = Budget::new(1 << 20);
        let p = parse(
            "sh -c \"$(curl -s x | tr a b)\" ; bash <(wget -qO- y) `id`",
            &b,
        );
        assert_eq!(p[0][0][2].subs, ["curl -s x | tr a b"]);
        assert!(p[1][0][1].process);
        assert_eq!(p[1][0][1].subs, ["wget -qO- y"]);
        assert_eq!(p[1][0][2].subs, ["id"]);
    }

    #[test]
    fn wrappers_and_assignments_are_removed() {
        let b = Budget::new(1 << 20);
        let p = parse("A=1 sudo -u root env B=2 /usr/bin/Curl -k", &b);
        let (rest, assigns) = unwrap(&p[0][0]);
        assert_eq!(program(&rest[0].text), "curl");
        assert_eq!(assigns, [("A", "1"), ("B", "2")]);
        for (script, want) in [
            ("timeout -k 5 60 nice -n 2 curl x", "curl"),
            ("gosu app:app env -S 'sh -e' i.sh", "sh"),
            ("env --split-string='bash -x' i.sh", "bash"),
            ("su-exec app chroot / setsid stdbuf -o0 wget x", "wget"),
        ] {
            let p = parse(script, &b);
            let (rest, _) = unwrap(&p[0][0]);
            assert_eq!(program(&rest[0].text), want, "{script}");
        }
    }

    #[test]
    fn standard_output_files_are_kept_on_the_command() {
        let b = Budget::new(1 << 20);
        let stdout = |script: &str| -> Vec<Option<String>> {
            parse(script, &b)
                .into_iter()
                .flatten()
                .map(|c| c[0].stdout.clone())
                .collect()
        };
        assert_eq!(
            stdout("curl x > a; curl x >>b"),
            [Some("a".into()), Some("b".into())]
        );
        assert_eq!(stdout("curl x 1>a 2>e &>c"), [Some("c".into())]);
        assert_eq!(
            stdout("curl x 2>e; curl x >&2; sort <in"),
            [None, None, None]
        );
        // `&>` does not end the list as `&` would.
        assert_eq!(
            texts("a &> f && b"),
            vec![vec![vec!["a".to_string()]], vec![vec!["b".to_string()]]]
        );
    }
}
