//! The command loop shared by scanners that report findings: flags, baseline load, apply and
//! write, text, JSON or SARIF output, and the exit code. Used by `vorda iac`. The output flags
//! and what a terminal adds to the text are shared with `vorda workflows` and `vorda secrets`.

use super::{
    baseline,
    secrets::{plain, redact},
};
use crate::{Error, Result};
use serde_json::Value;
use std::{io::IsTerminal, path::PathBuf};

pub(super) struct Scanner {
    pub help: &'static str,
    pub baseline: baseline::Kind,
    pub scan: fn(&[PathBuf]) -> Result<Value>,
    /// The text output; with `Some(color)` the version for a person at a terminal.
    pub text: fn(&Value, Option<bool>) -> String,
    pub sarif: fn(&Value) -> Value,
}

/// `vorda NAME [PATH ...] [--json | --sarif] [--baseline FILE | --write-baseline FILE]`: returns
/// the exit code (0 clean, 3 issues found, 2 unknown).
pub(super) fn command(scanner: &Scanner, args: &[String]) -> Result<i32> {
    let mut roots = Vec::new();
    let mut output = Outputs::default();
    // The baseline file, and whether it is to be written.
    let mut baseline: Option<(PathBuf, bool)> = None;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                crate::cli::print_help(scanner.help)?;
                return Ok(0);
            }
            _ if output.read(arg, &mut args)? => {}
            flag @ ("--baseline" | "--write-baseline") => {
                let Some(file) = args.next().filter(|f| !f.starts_with('-')) else {
                    return Err(Error::usage(format!("{flag} needs a FILE")));
                };
                if baseline.is_some() {
                    return Err(Error::usage(
                        "pass --baseline or --write-baseline once, not both",
                    ));
                }
                baseline = Some((PathBuf::from(file), flag == "--write-baseline"));
            }
            _ if !arg.starts_with('-') => roots.push(PathBuf::from(arg)),
            _ => {
                return Err(Error::usage(format!(
                    "unrecognized {} argument: {}",
                    scanner.baseline.name,
                    plain(&redact(arg))
                )))
            }
        }
    }
    let output = output.resolve()?;
    if roots.is_empty() {
        roots.push(PathBuf::from("."));
    }
    let kind = &scanner.baseline;
    let entries = match &baseline {
        Some((file, write)) => Some(baseline::load(kind, file, *write)?),
        None => None,
    };
    let mut result = (scanner.scan)(&roots)?;
    let mut written = None;
    if let (Some((file, write)), Some(mut entries)) = (&baseline, entries) {
        if *write {
            entries = baseline::updated(entries, &result, false);
            baseline::write(kind, file, &entries)?;
            written = Some(entries.len());
        }
        baseline::apply(kind, &mut result, &entries, file, true);
    }
    if output == Output::Sarif {
        let log = (scanner.sarif)(&result);
        crate::cli::emit(&format!("{}\n", serde_json::to_string_pretty(&log)?))?;
    } else if output == Output::Json {
        crate::cli::emit(&crate::cli::json_output(&result)?)?;
    } else {
        crate::cli::emit(&(scanner.text)(&result, terminal()))?;
        if baseline.is_some() {
            baseline::notes(&result, written);
        }
        let notes = |key: &str, field: &str, label: &str| {
            for note in result[key].as_array().into_iter().flatten() {
                eprintln!(
                    "{label} {}: {}",
                    plain(note["path"].as_str().unwrap_or("")),
                    plain(note[field].as_str().unwrap_or(""))
                );
            }
        };
        notes("skipped", "reason", "Skipped");
        notes("errors", "error", "Could not check");
    }
    Ok(match result["status"].as_str() {
        Some("unknown") => 2,
        Some("issues-found") => 3,
        _ => 0,
    })
}

/// What a findings command prints: text, `--json` or `--sarif`, each also `--format FORMAT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Output {
    Text,
    Json,
    Sarif,
}

/// The output flags of one command line, resolved once every argument is read, so a `--help`
/// after them still prints the help.
#[derive(Default)]
pub(crate) struct Outputs(Vec<Output>);

impl Outputs {
    /// Reads `arg` when it is `--json`, `--sarif` or `--format FORMAT` (FORMAT taken from
    /// `rest`); false for any other argument.
    pub(crate) fn read(&mut self, arg: &str, rest: &mut std::slice::Iter<String>) -> Result<bool> {
        let output = match arg {
            "--json" => Output::Json,
            "--sarif" => Output::Sarif,
            "--format" => match rest.next().map(String::as_str) {
                Some("text") => Output::Text,
                Some("json") => Output::Json,
                Some("sarif") => Output::Sarif,
                Some(other) if !other.starts_with('-') => {
                    return Err(Error::usage(format!(
                        "--format takes text, json or sarif, not {}",
                        plain(&redact(other))
                    )))
                }
                _ => return Err(Error::usage("--format needs text, json or sarif")),
            },
            _ => return Ok(false),
        };
        self.0.push(output);
        Ok(true)
    }

    /// The one output asked for: text when none was, a usage error when two differ.
    pub(crate) fn resolve(&self) -> Result<Output> {
        let asked = |output| self.0.contains(&output);
        if asked(Output::Json) && asked(Output::Sarif) {
            return Err(Error::usage("pass --json or --sarif, not both"));
        }
        if asked(Output::Text) && (asked(Output::Json) || asked(Output::Sarif)) {
            return Err(Error::usage(
                "--format text cannot be combined with --json or --sarif",
            ));
        }
        Ok(self.0.first().copied().unwrap_or(Output::Text))
    }
}

/// `Some(color)` when stdout is a terminal, so the text is for a person; None when it goes to
/// a file or another program, which read the text as it always was.
pub(crate) fn terminal() -> Option<bool> {
    std::io::stdout().is_terminal().then(|| {
        crate::cli::color_from(true, std::env::var_os("NO_COLOR"), std::env::var_os("TERM"))
    })
}

/// `findings` in the order a person reads them: by file, then line and column. The sort is
/// stable, so findings at one place keep their order.
pub(crate) fn by_place(findings: &mut [Value]) {
    findings.sort_by(|a, b| {
        let at = |f: &Value| {
            (
                f["path"].as_str().unwrap_or("").to_string(),
                f["line"].as_u64().unwrap_or(0),
                f["column"].as_u64().unwrap_or(0),
            )
        };
        at(a).cmp(&at(b))
    });
}

/// The severity tag a terminal line starts with, such as `[high] `, colored as `vorda scan`
/// colors it; empty for a finding without a severity.
pub(crate) fn tag(finding: &Value, color: bool) -> String {
    match finding["severity"].as_str().filter(|s| !s.is_empty()) {
        Some(severity) => {
            let severity = plain(severity);
            match color {
                true => format!(
                    "\x1b[{}m[{severity}]\x1b[0m ",
                    crate::cli::severity_color(&severity)
                ),
                false => format!("[{severity}] "),
            }
        }
        None => String::new(),
    }
}

/// `4 findings (1 high, 2 medium, 1 low)`: how many `findings` there are, by severity, most
/// urgent first; findings without one are counted as unrated.
pub(crate) fn counted(findings: &[&Value]) -> String {
    let noun = match findings.len() {
        1 => "1 finding".to_string(),
        n => format!("{n} findings"),
    };
    let severity = |f: &&Value| f["severity"].as_str().unwrap_or("").to_string();
    let mut levels: Vec<String> = ["critical", "high", "medium", "low"]
        .map(String::from)
        .to_vec();
    for finding in findings {
        let level = severity(finding);
        if !level.is_empty() && !levels.contains(&level) {
            levels.push(level);
        }
    }
    let mut counts: Vec<String> = levels
        .iter()
        .filter_map(|level| {
            let n = findings.iter().filter(|f| severity(f) == *level).count();
            (n > 0).then(|| format!("{n} {}", plain(level)))
        })
        .collect();
    match findings.iter().filter(|f| severity(f).is_empty()).count() {
        0 => {}
        n => counts.push(format!("{n} unrated")),
    }
    match counts.is_empty() {
        true => noun,
        false => format!("{noun} ({})", counts.join(", ")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn resolved(args: &[&str]) -> Result<Output> {
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        let mut outputs = Outputs::default();
        let mut rest = args.iter();
        while let Some(arg) = rest.next() {
            assert!(outputs.read(arg, &mut rest)?, "{arg}");
        }
        outputs.resolve()
    }

    fn usage(args: &[&str]) -> String {
        resolved(args).unwrap_err().to_string()
    }

    #[test]
    fn format_names_the_same_outputs_as_the_flags() {
        assert_eq!(resolved(&[]).unwrap(), Output::Text);
        assert_eq!(resolved(&["--format", "text"]).unwrap(), Output::Text);
        assert_eq!(resolved(&["--format", "json"]).unwrap(), Output::Json);
        assert_eq!(resolved(&["--json"]).unwrap(), Output::Json);
        assert_eq!(resolved(&["--format", "sarif"]).unwrap(), Output::Sarif);
        assert_eq!(resolved(&["--sarif"]).unwrap(), Output::Sarif);
        // Asking twice for the same output is no conflict.
        assert_eq!(
            resolved(&["--json", "--format", "json"]).unwrap(),
            Output::Json
        );
        assert_eq!(
            resolved(&["--format", "sarif", "--sarif"]).unwrap(),
            Output::Sarif
        );
        assert_eq!(
            resolved(&["--format", "text", "--format", "text"]).unwrap(),
            Output::Text
        );
    }

    #[test]
    fn two_different_outputs_are_a_usage_error() {
        for args in [
            &["--json", "--sarif"][..],
            &["--format", "json", "--sarif"],
            &["--sarif", "--format", "json"],
            &["--format", "sarif", "--format", "json"],
        ] {
            assert!(
                usage(args).contains("pass --json or --sarif, not both"),
                "{args:?}"
            );
        }
        for args in [
            &["--format", "text", "--json"][..],
            &["--sarif", "--format", "text"],
            &["--format", "text", "--format", "sarif"],
        ] {
            assert!(
                usage(args).contains("--format text cannot be combined with --json or --sarif"),
                "{args:?}"
            );
        }
    }

    #[test]
    fn format_needs_a_known_value() {
        assert!(usage(&["--format"]).contains("--format needs text, json or sarif"));
        assert!(usage(&["--format", "--json"]).contains("--format needs text, json or sarif"));
        for value in ["yaml", "JSON", "Text", "json,sarif", ""] {
            assert!(
                usage(&["--format", value]).contains("--format takes text, json or sarif"),
                "{value}"
            );
        }
    }

    #[test]
    fn findings_sort_by_file_then_line_then_column() {
        let at = |path: &str, line: u64, column: u64, rule: &str| json!({"path": path, "line": line, "column": column, "rule": rule});
        let mut findings = vec![
            at("b.yml", 1, 1, "x"),
            at("a.yml", 919, 3, "x"),
            at("a.yml", 55, 9, "y"),
            at("a.yml", 55, 2, "z"),
            at("a.yml", 55, 2, "a"),
        ];
        by_place(&mut findings);
        let order: Vec<String> = findings
            .iter()
            .map(|f| {
                format!(
                    "{}:{}:{}:{}",
                    f["path"].as_str().unwrap(),
                    f["line"],
                    f["column"],
                    f["rule"].as_str().unwrap()
                )
            })
            .collect();
        assert_eq!(
            order,
            [
                "a.yml:55:2:z",
                "a.yml:55:2:a",
                "a.yml:55:9:y",
                "a.yml:919:3:x",
                "b.yml:1:1:x"
            ]
        );
    }

    #[test]
    fn tags_and_counts_follow_the_severity() {
        let finding = |severity: Value| json!({"severity": severity});
        assert_eq!(tag(&finding(json!("high")), false), "[high] ");
        assert_eq!(
            tag(&finding(json!("critical")), true),
            "\x1b[1;31m[critical]\x1b[0m "
        );
        assert_eq!(tag(&finding(json!("high")), true), "\x1b[31m[high]\x1b[0m ");
        assert_eq!(
            tag(&finding(json!("medium")), true),
            "\x1b[33m[medium]\x1b[0m "
        );
        assert_eq!(tag(&finding(json!("low")), true), "\x1b[34m[low]\x1b[0m ");
        assert_eq!(tag(&finding(Value::Null), true), "");
        assert_eq!(tag(&finding(json!("")), false), "");
        let all = [
            finding(json!("low")),
            finding(json!("medium")),
            finding(json!("high")),
            finding(Value::Null),
            finding(json!("medium")),
            finding(json!("critical")),
        ];
        let refs: Vec<&Value> = all.iter().collect();
        assert_eq!(
            counted(&refs),
            "6 findings (1 critical, 1 high, 2 medium, 1 low, 1 unrated)"
        );
        assert_eq!(counted(&refs[..1]), "1 finding (1 low)");
        assert_eq!(counted(&refs[3..4]), "1 finding (1 unrated)");
        assert_eq!(counted(&[]), "0 findings");
    }
}
