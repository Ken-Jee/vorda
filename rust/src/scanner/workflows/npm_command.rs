mod definitions;

use definitions::{Command, Operand, COMMANDS, OPTIONS, SHORTHANDS};
use std::collections::VecDeque;

pub(super) enum Audit<'a> {
    None,
    Install(Vec<&'a str>),
    Publish(Registry),
}

pub(super) enum Registry {
    Public,
    Custom,
    Dynamic,
}

use super::package_commands::Environment;

fn env_setting<'a>(env: &'a Environment, key: &str) -> Result<Option<&'a str>, &'static str> {
    let mut value = None;
    for (spelling, text) in env.entries() {
        if text.is_empty() || config_name(spelling).as_deref() != Some(key) {
            continue;
        }
        if value.is_some_and(|old| old != text.trim()) {
            return Err("conflicting npm config environment assignments");
        }
        value = Some(text.trim());
    }
    Ok(value)
}

fn config_name(name: &str) -> Option<String> {
    let (prefix, key) = name.split_at_checked("npm_config_".len())?;
    if !prefix.eq_ignore_ascii_case("npm_config_") {
        return None;
    }
    let key = key.to_ascii_lowercase();
    let (first, rest) = key.split_at(key.chars().next().map_or(0, char::len_utf8));
    Some(format!("{first}{}", rest.replace('_', "-")))
}

pub(super) fn tracked_config(name: &str) -> bool {
    matches!(
        config_name(name).as_deref(),
        Some(
            "dry-run"
                | "registry"
                | "userconfig"
                | "globalconfig"
                | "scope"
                | "usage"
                | "package-lock-only"
        )
    )
}

fn lookup<'a, T: Copy>(table: &[(&'a str, T)], key: &str) -> Option<(&'a str, T)> {
    table
        .binary_search_by_key(&key, |&(name, _)| name)
        .ok()
        .map(|i| table[i])
}

fn prefix<'a, T: Copy>(table: &[(&'a str, T)], key: &str) -> Option<(&'a str, T)> {
    let start = table.partition_point(|&(name, _)| name < key);
    let entry = *table.get(start)?;
    (entry.0.starts_with(key)
        && !table
            .get(start + 1)
            .is_some_and(|&(name, _)| name.starts_with(key)))
    .then_some(entry)
}

fn shorthand(key: &str) -> Option<(&'static str, Option<&'static str>)> {
    let i = SHORTHANDS
        .binary_search_by_key(&key, |&(name, _, _)| name)
        .ok()?;
    let (_, name, value) = SHORTHANDS[i];
    Some((name, value))
}

fn dynamic(text: &str) -> bool {
    text.contains(['$', '`'])
        || text
            .split_once('%')
            .is_some_and(|(_, tail)| tail.contains('%'))
}

#[derive(Default)]
struct Cli<'a> {
    positional: Vec<&'a str>,
    settings: Vec<(&'static str, &'a str)>,
}

impl<'a> Cli<'a> {
    fn get(&self, key: &str) -> Option<&'a str> {
        self.settings
            .iter()
            .rfind(|&&(name, _)| name == key)
            .map(|&(_, value)| value)
    }

    fn parse(args: &[&'a str]) -> Result<Self, &'static str> {
        let mut words = VecDeque::from_iter(args.iter().copied());
        let mut cli = Self::default();
        while let Some(word) = words.pop_front() {
            let key = word.trim_start_matches('-');
            if key.is_empty() && word.len() >= 2 {
                cli.positional.extend(words);
                break;
            }
            if key == word || key.is_empty() {
                cli.positional.push(word);
                continue;
            }
            let (key, inline) = key
                .split_once('=')
                .map_or((key, None), |(k, v)| (k, Some(v)));
            if lookup(OPTIONS, key).is_some() {
                cli.option(key, inline, &mut words)?;
            } else if let Some((name, value)) = shorthand(key) {
                if !word.starts_with("--") && key.len() > 1 {
                    return Err("single-dash npm shorthand depends on npm version");
                }
                if value.is_some() && inline.is_some() {
                    return Err("npm shorthand already supplies an option value");
                }
                cli.option(name.trim_start_matches('-'), value.or(inline), &mut words)?;
            } else if let Some(cluster) = key
                .is_ascii()
                .then(|| {
                    (0..key.len())
                        .map(|i| shorthand(&key[i..i + 1]))
                        .collect::<Option<Vec<_>>>()
                })
                .flatten()
                .filter(|cluster| cluster.len() > 1)
            {
                if let Some(value) = inline {
                    words.push_front(value);
                }
                for (name, value) in cluster.into_iter().rev() {
                    if let Some(value) = value {
                        words.push_front(value);
                    }
                    words.push_front(name);
                }
            } else {
                cli.option(key, inline, &mut words)?;
            }
        }
        Ok(cli)
    }

    fn option(
        &mut self,
        spelling: &str,
        inline: Option<&'a str>,
        words: &mut VecDeque<&'a str>,
    ) -> Result<(), &'static str> {
        let mut key = spelling;
        let mut negated = false;
        while key
            .get(..3)
            .is_some_and(|part| part.eq_ignore_ascii_case("no-"))
        {
            key = &key[3..];
            negated = !negated;
        }
        let (key, operand) = match lookup(OPTIONS, key) {
            Some(entry) => entry,
            None if prefix(OPTIONS, key).is_some()
                || SHORTHANDS
                    .iter()
                    .filter(|&&(name, _, _)| name.starts_with(key))
                    .count()
                    == 1 =>
            {
                return Err("abbreviated npm option depends on npm version");
            }
            None => return Err("unknown or ambiguous npm option"),
        };
        let next = inline.or_else(|| words.front().copied());
        let consumed = match operand {
            Operand::Required if !negated => {
                let value = next
                    .filter(|v| !v.is_empty() && !v.starts_with('-'))
                    .ok_or("missing or ambiguous npm option value")?;
                Some(value)
            }
            Operand::Required => return Err("negated npm option requires a boolean definition"),
            Operand::Boolean(choices) => {
                next.filter(|v| matches!(*v, "true" | "false") || choices.contains(v))
            }
            Operand::BooleanOrString => {
                // nopt accepts a string here, including a command word, but that string can
                // itself be an option. The latter spelling is too easy to misattribute.
                if next.is_some_and(|v| v.starts_with("--")) {
                    return Err("npm option may consume a following option");
                }
                next.filter(|v| !v.starts_with('-'))
            }
        };
        if inline.is_some() && consumed.is_none() {
            return Err("unrecognized npm option value");
        }
        if inline.is_none() && consumed.is_some() {
            words.pop_front();
        }
        let value = match consumed {
            Some("true") if negated => "false",
            Some("false") if negated => "true",
            Some(value) => value,
            None if negated => "false",
            None => "true",
        };
        self.settings.push((key, value.trim()));
        Ok(())
    }
}

// Only outer options with known arity are consumed. The remainder belongs to npm.
pub(super) fn arguments<'a, 'b>(
    tool: &str,
    args: &'a [&'b str],
) -> Result<Option<&'a [&'b str]>, &'static str> {
    const PACKAGE: &[&str] = &["--package", "-p"];
    const PNPM: &[&str] = &["--package", "--allow-build", "-C", "--dir"];
    let (flags, operands, mut dlx): (&[&str], &[&str], bool) = match tool {
        "npm" => return Ok(Some(args)),
        "bunx" => (
            &[
                "--bun",
                "--no-install",
                "--verbose",
                "--silent",
                "--trust",
                "--no-env-file",
            ],
            &["--package", "-p", "--cwd", "--minimum-release-age"],
            false,
        ),
        "npx" => (
            &["-y", "--yes", "--no", "--no-install", "-q", "--quiet"],
            PACKAGE,
            false,
        ),
        "pnpm" | "pn" => (&["--silent", "-s"], PNPM, true),
        "pnx" | "pnpx" => (&["--silent", "-s"], PNPM, false),
        "yarn" => (&["--quiet", "-q"], &["--package", "-p", "--cwd"], true),
        _ => {
            if !matches!(
                tool,
                "echo"
                    | "printf"
                    | "Write-Host"
                    | "test"
                    | "["
                    | "if"
                    | "elif"
                    | "while"
                    | "until"
                    | "which"
                    | "type"
            ) && args.windows(2).any(|pair| {
                looks_like_npm(pair[0])
                    && lookup(COMMANDS, pair[1])
                        .is_some_and(|(_, command)| command != Command::Other)
            }) {
                return Err("npm invocation uses an unsupported wrapper");
            }
            return Ok(None);
        }
    };
    let mut cursor = 0;
    let mut uncertain = false;
    let mut explicit_package = None;
    while let Some(&word) = args.get(cursor) {
        cursor += 1;
        if dlx && word == "dlx" {
            dlx = false;
            continue;
        }
        if word == "--" {
            break;
        }
        if !word.starts_with('-') {
            cursor -= 1;
            break;
        }
        let (key, inline) = word
            .split_once('=')
            .map_or((word, None), |(k, v)| (k, Some(v)));
        if flags.contains(&key) && inline.is_none() {
            continue;
        }
        if operands.contains(&key) {
            let value = inline.or_else(|| {
                let value = args.get(cursor).copied().filter(|v| !v.starts_with('-'))?;
                cursor += 1;
                Some(value)
            });
            uncertain |= value.is_none_or(str::is_empty);
            if PACKAGE.contains(&key) {
                let npm = value.is_some_and(npm_package);
                explicit_package = Some(explicit_package.unwrap_or(true) && npm);
            }
        } else {
            uncertain = true;
        }
    }
    let tail = &args[cursor..];
    if dlx && !(uncertain && tail.contains(&"dlx")) {
        return Ok(None);
    }
    if !uncertain {
        if let Some((&command, forwarded)) = tail.split_first() {
            if npm_package(command) {
                if explicit_package == Some(false) || explicit_package.is_some() && command != "npm"
                {
                    return Err("npm executable cannot be resolved through its wrapper");
                }
                return Ok(Some(forwarded));
            }
            if dynamic(command) || command.starts_with("npm@") {
                return Err("npm executable cannot be resolved through its wrapper");
            }
        }
    } else if args
        .iter()
        .any(|arg| arg.split_whitespace().next().is_some_and(looks_like_npm))
    {
        return Err("npm wrapper arguments cannot be resolved offline");
    }
    Ok(None)
}

fn looks_like_npm(word: &str) -> bool {
    word == "npm" || word.starts_with("npm@")
}

fn npm_package(word: &str) -> bool {
    word == "npm"
        || word.strip_prefix("npm@").is_some_and(|version| {
            !version.is_empty()
                && version
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-+^~*".contains(&b))
        })
}

fn opaque_argument(arg: &str) -> bool {
    dynamic(arg) || arg.contains(['<', '>', '(', ')', '*', '?', '[', ']', '{', '}'])
}

fn known_selector(arg: &str) -> bool {
    if !opaque_argument(arg) {
        return arg
            .starts_with(|c: char| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '/'));
    }
    let Some((name, version)) = arg.rsplit_once('@') else {
        return false;
    };
    let valid_name = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    };
    let named = name.strip_prefix('@').map_or_else(
        || valid_name(name),
        |scoped| {
            scoped
                .split_once('/')
                .is_some_and(|(scope, name)| valid_name(scope) && valid_name(name))
        },
    );
    let variable = version
        .strip_prefix('$')
        .map(|value| {
            value
                .strip_prefix('{')
                .and_then(|v| v.strip_suffix('}'))
                .unwrap_or(value)
        })
        .or_else(|| version.strip_prefix('%').and_then(|v| v.strip_suffix('%')));
    named
        && variable.is_some_and(|var| {
            var.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                && var.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
}

pub(super) fn audit<'a>(args: &[&'a str], env: &Environment) -> Result<Audit<'a>, &'static str> {
    let cli = Cli::parse(args)?;
    let setting = |key| {
        cli.get(key)
            .map_or_else(|| env_setting(env, key), |value| Ok(Some(value)))
    };
    let boolean = |key| match setting(key)? {
        Some("true") => Ok(true),
        None | Some("false") => Ok(false),
        _ => Err("npm boolean setting cannot be resolved offline"),
    };
    if cli.get("version") == Some("true") || cli.get("versions") == Some("true") {
        return Ok(Audit::None);
    }
    let Some((&command, args)) = cli.positional.split_first() else {
        return Ok(Audit::None);
    };
    let command = command.chars().fold(String::new(), |mut out, c| {
        if c.is_ascii_uppercase() {
            out.push('-');
        }
        out.push(c.to_ascii_lowercase());
        out
    });
    let Some((_, command)) = lookup(COMMANDS, &command).or_else(|| prefix(COMMANDS, &command))
    else {
        return Err("unknown or ambiguous npm command");
    };
    if command == Command::Other {
        return Ok(Audit::None);
    }
    if let Some(reason) = env.shell_reason_for(true) {
        return Err(reason);
    }
    if env.uncertain {
        return Err("npm environment cannot be resolved through its wrapper");
    }
    if boolean("usage")? || boolean("dry-run")? {
        return Ok(Audit::None);
    }
    if command == Command::Install && (args.is_empty() || boolean("package-lock-only")?) {
        return Ok(Audit::None);
    }
    for key in ["userconfig", "globalconfig"] {
        if setting(key)?.is_some() {
            return Err("npm dry-run cannot be resolved with an explicit config file");
        }
    }
    match command {
        Command::Publish => {
            if args.iter().any(|arg| opaque_argument(arg))
                || cli
                    .settings
                    .iter()
                    .any(|(k, v)| *k != "registry" && dynamic(v))
            {
                return Err("npm publish arguments cannot be resolved offline");
            }
            if setting("scope")?.is_some() {
                return Err("npm registry may be selected by an explicit scope");
            }
            let registry = match setting("registry")? {
                None => Registry::Public,
                Some(value) if dynamic(value) => Registry::Dynamic,
                Some(value) => {
                    let url = url::Url::parse(value).map_err(|_| "invalid npm registry URL")?;
                    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
                        return Err("unsupported npm registry URL");
                    }
                    if url.as_str() == "https://registry.npmjs.org/" {
                        Registry::Public
                    } else {
                        Registry::Custom
                    }
                }
            };
            Ok(Audit::Publish(registry))
        }
        Command::Install => {
            if args.iter().any(|arg| !known_selector(arg)) {
                return Err("npm package argument cannot be resolved offline");
            }
            Ok(Audit::Install(args.to_vec()))
        }
        Command::Other => Ok(Audit::None),
    }
}
