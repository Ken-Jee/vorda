use std::fmt;

#[derive(Debug)]
pub struct Error {
    pub message: String,
    pub class: String,
    pub http_status: Option<u16>,
    /// A sqlite busy/locked code: the store is held by another transaction and a retry may succeed.
    pub busy: bool,
    /// The command line was malformed (exit 64); `link` then prints the message, not the class.
    pub usage: bool,
    /// What the rejecting parser accepts, for the terminal report only.
    pub hint: Option<Box<Hint>>,
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn usage(message: impl Into<String>) -> Self {
        Self {
            usage: true,
            ..Self::new(message)
        }
    }

    pub fn is_usage(&self) -> bool {
        self.usage
    }

    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            class: "ValueError".into(),
            http_status: None,
            usage: false,
            busy: false,
            hint: None,
        }
    }

    /// A fixed instruction for the operator. `link` errors print only their class, so the text is the class too;
    /// it must never hold result data or paths.
    pub fn instruction(message: &str) -> Self {
        Self {
            message: message.into(),
            class: message.into(),
            http_status: None,
            usage: false,
            busy: false,
            hint: None,
        }
    }

    pub fn rejected(status: u16, message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            class: "Rejected".into(),
            http_status: Some(status),
            usage: false,
            busy: false,
            hint: None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self {
            message: error.to_string(),
            class: "OSError".into(),
            http_status: None,
            usage: false,
            busy: false,
            hint: None,
        }
    }
}

impl From<serde_json::Error> for Error {
    fn from(error: serde_json::Error) -> Self {
        Self {
            message: error.to_string(),
            class: "ValueError".into(),
            http_status: None,
            usage: false,
            busy: false,
            hint: None,
        }
    }
}

/// What the parser that rejected a command line accepts at that point. Only the terminal report
/// reads it; the JSON line that scripts parse and the exit code never depend on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hint {
    /// `missing` positional arguments too few, or `extra` is the first one too many. `usage` is
    /// the command's synopsis, or empty when unknown.
    Arity {
        missing: usize,
        extra: Option<String>,
        usage: String,
    },
}

impl Error {
    /// The same error with what the rejecting parser accepts, for the terminal report.
    pub fn with_hint(mut self, hint: Hint) -> Self {
        self.hint = Some(Box::new(hint));
        self
    }

    /// `link` hides result data behind the class; a usage error holds only the command line.
    fn shown(&self, command: Option<&str>) -> &str {
        if !self.usage && command == Some("link") {
            &self.class
        } else {
            &self.message
        }
    }
}

/// The command a `vorda` command line names, after any `--state DIR`.
pub fn command_of(args: &[String]) -> Option<&str> {
    if args.first().is_some_and(|s| s == "--state") {
        args.get(2)
    } else {
        args.first()
    }
    .map(String::as_str)
}

/// Whether the command line asks for machine-readable output (`--json`, `--sarif` or a
/// `--format` other than `text`); its errors then stay the JSON line even at a terminal.
pub fn wants_machine_output(args: &[String]) -> bool {
    args.iter()
        .enumerate()
        .any(|(i, arg)| match arg.split_once('=') {
            Some(("--format", value)) => value != "text",
            Some((name, _)) => matches!(name, "--json" | "--sarif"),
            None => match arg.as_str() {
                "--json" | "--sarif" => true,
                "--format" => args.get(i + 1).is_none_or(|value| value != "text"),
                _ => false,
            },
        })
}

/// The stderr line scripts and agents parse whenever stderr is not a terminal.
pub fn machine_report(error: &Error, args: &[String]) -> String {
    serde_json::json!({
        "error": error.shown(command_of(args)),
        "status": if error.usage { "usage_error" } else { "unknown" },
    })
    .to_string()
}

/// What a person at a terminal reads for the failed command line `args`: the error and where to
/// read usage. User text is escaped so a file name cannot break a line or send terminal control
/// codes.
pub fn person_report(error: &Error, args: &[String], color: bool) -> String {
    let paint = |code: &str, text: &str| {
        if color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    };
    let command = command_of(args);
    let message = printable(error.shown(command));
    let hint = error.hint.as_deref();
    let commands = crate::cli::commands();
    let typed_command = message.strip_prefix("unrecognized command: ");
    let first = match (hint, typed_command) {
        (
            Some(Hint::Arity {
                extra: Some(extra), ..
            }),
            _,
        ) => {
            format!("unexpected argument '{}'", printable(extra))
        }
        (Some(Hint::Arity { missing: 1, .. }), _) => "missing argument".to_string(),
        (Some(Hint::Arity { .. }), _) => "missing arguments".to_string(),
        (_, Some(typed)) if commands.contains(&typed) => {
            format!("'vorda {typed}' takes no arguments")
        }
        _ => message.clone(),
    };
    let mut out = format!("{} {first}", paint("1;31", "error:"));
    if !error.usage {
        return out;
    }
    let known = command.filter(|c| commands.contains(c) && *c != "help");
    match hint {
        Some(Hint::Arity { usage, .. }) if !usage.is_empty() && known.is_some() => {
            out.push_str(&format!("\nusage: vorda {usage}"));
            out.push_str(&format!(
                "\nRun 'vorda {} --help' for details.",
                known.unwrap_or_default()
            ));
        }
        // The message already points to help.
        _ if message.contains("(see vorda ") => {}
        _ => match known {
            Some(command) => out.push_str(&format!("\nRun 'vorda {command} --help' for usage.")),
            None => out.push_str("\nRun 'vorda --help' to see all commands."),
        },
    }
    out
}

/// User text with control and direction-changing characters escaped.
fn printable(text: &str) -> String {
    crate::scanner::secrets::plain(text)
}

impl From<rusqlite::Error> for Error {
    fn from(error: rusqlite::Error) -> Self {
        Self {
            message: error.to_string(),
            class: "Error".into(),
            http_status: None,
            usage: false,
            busy: matches!(
                error.sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
            ),
            hint: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::wants_machine_output;

    fn wants(args: &[&str]) -> bool {
        wants_machine_output(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn format_text_is_for_a_person_and_every_other_output_flag_is_for_a_program() {
        for args in [
            &["iac", "--json"][..],
            &["iac", "--sarif"],
            &["iac", "--json=1"],
            &["scan", "--format", "json"],
            &["iac", "--format", "sarif"],
            &["inventory", "--format", "spdx"],
            &["scan", "--format=json"],
            &["scan", "--format"],
            &["scan", "--format", "text", "--json"],
            &["scan", "--format", "text", "--format", "json"],
        ] {
            assert!(wants(args), "{args:?}");
        }
        for args in [
            &["scan"][..],
            &["scan", "--format", "text"],
            &["iac", "--format=text", "--bogus"],
            &["scan", "--format", "text", "--format", "text"],
        ] {
            assert!(!wants(args), "{args:?}");
        }
    }
}
