//! The commands the user-facing docs show are commands Vorda accepts: every `vorda ...` line in a
//! shell block or inline code in README.md, SECURITY.md and docs/ names a real command (and link
//! action) and only options that command's own `--help` lists, so a doc can't drift from the CLI.
use regex::Regex;
use serde_json::{json, Value};
use std::{
    collections::{BTreeSet, HashMap},
    fs,
    path::{Path, PathBuf},
    process::Command,
};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn docs() -> Vec<PathBuf> {
    let root = repo();
    let mut files = vec![root.join("README.md"), root.join("SECURITY.md")];
    let mut pages: Vec<PathBuf> = fs::read_dir(root.join("docs"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "md"))
        .collect();
    pages.sort();
    files.extend(pages);
    files
}

fn run(state: &Path, args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .arg("--state")
        .arg(state)
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr),
    )
}

/// `vorda ...` commands in shell code blocks and inline code, with the line they start on.
fn documented_commands(text: &str) -> Vec<(usize, String)> {
    let shell = ["", "sh", "bash", "shell", "console", "powershell", "ps1"];
    let inline = Regex::new(r"`([^`]+)`").unwrap();
    let mut found = Vec::new();
    let mut fence: Option<String> = None;
    let mut pending: Option<(usize, String)> = None;
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        if let Some(lang) = trimmed.strip_prefix("```") {
            fence = match fence {
                Some(_) => None,
                None => Some(lang.trim().to_lowercase()),
            };
            continue;
        }
        match &fence {
            Some(lang) if shell.contains(&lang.as_str()) => {
                let body = trimmed
                    .strip_prefix("$ ")
                    .or_else(|| trimmed.strip_prefix("> "))
                    .unwrap_or(trimmed);
                let (start, mut command) = match pending.take() {
                    Some((start, before)) => (start, before + " " + body),
                    None if body == "vorda" || body.starts_with("vorda ") => {
                        (index + 1, body.to_string())
                    }
                    None => continue,
                };
                if command.ends_with('\\') {
                    command.pop();
                    pending = Some((start, command));
                } else {
                    found.push((start, command));
                }
            }
            Some(_) => {}
            None => {
                for code in inline.captures_iter(line) {
                    if code[1].starts_with("vorda ") {
                        found.push((index + 1, code[1].to_string()));
                    }
                }
            }
        }
    }
    found
}

/// The words of a command up to the first shell operator or comment, with placeholder brackets,
/// repeat marks and quotes removed.
fn words(command: &str) -> Vec<String> {
    let mut cut = command.len();
    for stop in [" #", " |", " >", " <", " &&", ";"] {
        if let Some(at) = command.find(stop) {
            cut = cut.min(at);
        }
    }
    command[..cut]
        .split_whitespace()
        .filter(|word| !word.contains('{'))
        .map(|word| {
            word.trim_matches(|c| matches!(c, '[' | ']' | '"' | '\'' | ','))
                .trim_end_matches("...")
                .trim_end_matches(']')
                .to_string()
        })
        .filter(|word| !word.is_empty() && word != "|")
        .collect()
}

fn lists(help: &str, option: &str) -> bool {
    Regex::new(&format!(
        r"(?m)(^|[\s\[|(,]){}($|[\s\]=|),.])",
        regex::escape(option)
    ))
    .unwrap()
    .is_match(help)
}

/// One positional slot in a usage line: a fixed word (`db update`), a choice (`{list,read}`), or a
/// free value such as `PATH` or `AGENT`.
#[derive(Debug)]
enum Slot {
    Word(String),
    Choice(Vec<String>),
    Free { repeats: bool },
}

/// The positional slots of each usage line `help` prints for `name`, in order. Options and their
/// values, `[options]` and optional option groups are not slots.
fn usage_slots(help: &str, name: &str) -> Vec<Vec<Slot>> {
    let mut lines = Vec::new();
    // The usage block is everything before the first blank line.
    for line in help.lines().take_while(|line| !line.trim().is_empty()) {
        let line = line.strip_prefix("Usage:").unwrap_or(line).trim_start();
        // A line that shows `--help` describes the help, not a way to run the command.
        if line.contains("--help") {
            continue;
        }
        let line = line.strip_prefix("vorda ").unwrap_or(line);
        // A `vorda capture-export ... | capture-retire ...` line lists several commands.
        for usage in tokens(line).split(|token| token == "|") {
            let mut tokens = usage.to_vec();
            if tokens.first().map(String::as_str) != Some(name) {
                continue;
            }
            tokens.remove(0);
            let mut slots = Vec::new();
            let mut index = 0;
            while index < tokens.len() {
                let token = &tokens[index];
                index += 1;
                if token.starts_with('-') {
                    if tokens.get(index).is_some_and(|value| takes(value)) {
                        index += 1;
                    }
                } else if let Some(group) = token.strip_prefix('[') {
                    let group = group.strip_suffix(']').unwrap_or(group);
                    if let Some(choices) = choices(group) {
                        slots.push(Slot::Choice(choices));
                    } else if is_free(group) {
                        slots.push(Slot::Free {
                            repeats: group.contains("..."),
                        });
                    }
                } else if let Some(choices) = choices(token) {
                    slots.push(Slot::Choice(choices));
                } else if token.chars().all(|c| c.is_ascii_lowercase() || c == '-') {
                    slots.push(Slot::Word(token.clone()));
                } else if is_free(token) {
                    slots.push(Slot::Free {
                        repeats: token.contains("..."),
                    });
                }
            }
            lines.push(slots);
        }
    }
    lines
}

/// A usage line split into words, keeping a bracketed group such as `[--port PORT]` or
/// `[PATH ...]` as one token.
fn tokens(usage: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut depth = 0usize;
    for c in usage.chars() {
        match c {
            '[' => depth += 1,
            ']' => depth = depth.saturating_sub(1),
            _ => {}
        }
        if c.is_whitespace() && depth == 0 {
            if !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
        } else {
            current.push(c);
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

fn choices(token: &str) -> Option<Vec<String>> {
    let inner = token.strip_prefix('{')?.split('}').next()?;
    Some(inner.split(',').map(String::from).collect())
}

/// A metavariable such as `PATH`, `REQUEST.json`, `ENV_NAME` or `json|cyclonedx`: what follows an
/// option that takes a value.
fn takes(value: &str) -> bool {
    !value.starts_with(['-', '[', '|'])
}

fn is_free(token: &str) -> bool {
    let word = token.trim_end_matches("...").trim();
    let word = word.split_whitespace().next().unwrap_or("");
    !word.is_empty()
        && !word.starts_with('-')
        && word != "options"
        && word.chars().any(|c| c.is_ascii_uppercase())
}

/// Whether `help` shows `option` followed by a value, as in `--db FILE`.
fn takes_value(help: &str, option: &str) -> bool {
    Regex::new(&format!(
        r"(^|[\s\[|(,]){}[ =]([^\s\]]+)",
        regex::escape(option)
    ))
    .unwrap()
    .captures_iter(help)
    .any(|found| takes(&found[2]))
}

fn placeholder(word: &str) -> bool {
    word.chars().all(|c| c.is_ascii_uppercase() || c == '_')
}

/// What is wrong with each documented command, checked against the help the real parser prints:
/// the command and every positional word (a link or mail action, `db update`, a client name) must
/// be one its usage allows, and every option must be in the help of that command and action.
/// Returns how many commands were checked.
fn problems(
    commands: &[(String, String)],
    mut help: impl FnMut(Vec<String>) -> (i32, String),
) -> (usize, BTreeSet<String>) {
    let brackets = Regex::new(r"\[[^\]]*\]").unwrap();
    let option_name = Regex::new(r"--[a-z-]+").unwrap();
    let mut wrong = BTreeSet::new();
    let mut checked = 0;
    for (place, command) in commands {
        let words = words(command);
        let mut at = 1;
        while words.get(at).is_some_and(|w| w == "--state") {
            at += 2;
        }
        let Some(name) = words.get(at) else { continue };
        let place = format!("{place} `{command}`");
        if name.starts_with('-') {
            let (_, text) = help(vec![]);
            checked += 1;
            for word in &words[at..] {
                let option = word.split('=').next().unwrap();
                if option.starts_with("--") && option != "--help" && !lists(&text, option) {
                    wrong.insert(format!("{place}: {option} is not in `vorda --help`"));
                }
            }
            continue;
        }
        // Placeholders such as COMMAND, and `vorda help`, name no one command.
        if name == "help" || placeholder(name) {
            continue;
        }
        let (code, top) = help(vec![name.clone()]);
        if code != 0 {
            wrong.insert(format!("{place}: `vorda {name} --help` exits {code}"));
            continue;
        }
        let usages = usage_slots(&top, name);
        if usages.is_empty() {
            wrong.insert(format!(
                "{place}: `vorda {name} --help` shows no usage for {name}"
            ));
            continue;
        }
        // The positional words, read with the options of the command and then of its action.
        let mut path = vec![name.clone()];
        let mut text = top.clone();
        let mut positional = Vec::new();
        let mut rest = words[at + 1..].iter();
        while let Some(word) = rest.next() {
            if word.starts_with('-') {
                let option = word.split('=').next().unwrap();
                if !word.contains('=') && takes_value(&text, option) {
                    rest.next();
                }
                continue;
            }
            positional.push(word.clone());
            if positional.len() == 1 && !placeholder(word) {
                let allowed = usages.iter().any(|slots| match slots.first() {
                    Some(Slot::Word(fixed)) => fixed == word,
                    Some(Slot::Choice(choices)) => choices.contains(word),
                    Some(Slot::Free { .. }) => true,
                    None => false,
                });
                if !allowed {
                    break;
                }
                if usages
                    .iter()
                    .any(|slots| !matches!(slots.first(), Some(Slot::Free { .. }) | None))
                {
                    let (code, action) = help(vec![name.clone(), word.clone()]);
                    if code != 0 {
                        wrong.insert(format!(
                            "{place}: `vorda {name} {word} --help` exits {code}"
                        ));
                        break;
                    }
                    path.push(word.clone());
                    text = action;
                }
            }
        }
        // Every positional word fills a slot of one usage line, in order; placeholders such as
        // ID fill any slot.
        let fits = usages.iter().any(|slots| {
            positional.iter().enumerate().all(|(index, word)| {
                let slot = slots.get(index).or_else(|| {
                    slots
                        .last()
                        .filter(|slot| matches!(slot, Slot::Free { repeats: true }))
                });
                match slot {
                    None => false,
                    Some(_) if placeholder(word) => true,
                    Some(Slot::Word(fixed)) => fixed == word,
                    Some(Slot::Choice(choices)) => choices.contains(word),
                    Some(Slot::Free { .. }) => true,
                }
            })
        });
        if !fits {
            wrong.insert(format!(
                "{place}: `vorda {name} --help` has no usage for `{}`",
                positional.join(" ")
            ));
            continue;
        }
        checked += 1;
        for word in &words[at..] {
            let option = word.split('=').next().unwrap();
            if option.starts_with("--") && option != "--help" && !lists(&text, option) {
                wrong.insert(format!(
                    "{place}: {option} is not in `vorda {} --help`",
                    path.join(" ")
                ));
            }
        }
        // A complete link command (one that names its database) names every option its action
        // requires; prose that only names the action, such as `vorda link serve`, is not a
        // command to run.
        if name == "link"
            && path.len() == 2
            && words.iter().any(|w| w == "--db")
            && !command.contains("...")
        {
            let usage = brackets.replace_all(&text, "");
            for needed in option_name.find_iter(&usage) {
                if !words.iter().any(|w| w == needed.as_str()) {
                    wrong.insert(format!("{place}: missing required {}", needed.as_str()));
                }
            }
        }
    }
    (checked, wrong)
}

/// `vorda ARGS --help`, run once per distinct ARGS.
fn helper(state: &Path) -> impl FnMut(Vec<String>) -> (i32, String) + '_ {
    let mut helps: HashMap<Vec<String>, (i32, String)> = HashMap::new();
    move |args: Vec<String>| {
        helps
            .entry(args.clone())
            .or_insert_with(|| {
                let mut argv: Vec<&str> = args.iter().map(String::as_str).collect();
                argv.push("--help");
                run(state, &argv)
            })
            .clone()
    }
}

#[test]
fn documented_commands_use_only_commands_and_options_their_help_lists() {
    let temp = tempfile::tempdir().unwrap();
    let mut commands = Vec::new();
    for file in docs() {
        let shown = file
            .strip_prefix(repo())
            .unwrap_or(&file)
            .display()
            .to_string();
        for (line, command) in documented_commands(&fs::read_to_string(&file).unwrap()) {
            commands.push((format!("{shown}:{line}"), command));
        }
    }
    let (checked, wrong) = problems(&commands, helper(temp.path()));
    assert!(checked > 40, "only {checked} documented commands found");
    assert!(
        wrong.is_empty(),
        "docs show commands their help does not accept: {wrong:#?}"
    );
}

/// The check refuses a misspelled command, action or subcommand anywhere it can appear, an extra
/// positional word, an option from another action and a missing required option, and accepts the
/// same commands spelled right.
#[test]
fn the_command_check_refuses_misspelled_actions_and_words() {
    let temp = tempfile::tempdir().unwrap();
    let refused = [
        "vorda link --db ./outbox.db healt",
        "vorda link --db ./hub.db bogus-action",
        "vorda link healt",
        "vorda mail llist --reader NAME",
        "vorda db updte",
        "vorda connect codx --apply",
        "vorda watch instal",
        "vorda snippet mcpp",
        "vorda mode fixx",
        "vorda repair --config fleet.json claimm",
        "vorda capture-retiree --scope web --source ci",
        "vorda capture-retire extra --scope web --source ci",
        "vorda hook extra",
        "vorda link --db ./hub.db rotate extra --device ID --credential-env NEW",
        "vorda link --db ./hub.db rotate --device ID",
        "vorda link --db ./hub.db restore --max-db-mib 2048",
        "vorda mail list stray --reader NAME",
        "vorda scan --bogus-flag .",
        "vorda frobnicate",
    ];
    for command in refused {
        let (_, wrong) = problems(&[("t".into(), command.into())], helper(temp.path()));
        assert!(!wrong.is_empty(), "accepted `{command}`");
    }
    let accepted = [
        "vorda link --db ./outbox.db health",
        "vorda link --db ./hub.db rotate --device ID --credential-env NEW --overlap 300",
        "vorda link ACTION --help",
        "vorda mail list --reader NAME",
        "vorda db update --ecosystem npm",
        "vorda db status",
        "vorda connect codex --apply",
        "vorda connect",
        "vorda watch install --backend systemd",
        "vorda snippet mcp",
        "vorda mode",
        "vorda repair --config fleet.json claim --item ID",
        "vorda --state ./state capture-retire --scope web --source ci",
        "vorda --state ./state capture-export SNAPSHOT_ID ./view.json",
        "vorda capture request.json",
        "vorda scan . ./other --exclude ./other/vendor",
        "vorda can codex lockfiles",
        "vorda --version",
    ];
    for command in accepted {
        let (checked, wrong) = problems(&[("t".into(), command.into())], helper(temp.path()));
        assert_eq!((checked, wrong), (1, BTreeSet::new()), "`{command}`");
    }
}

#[test]
fn documented_commands_are_found_in_blocks_and_inline_code() {
    let text = "Run `vorda scan PATH` or `cargo build`.\n```sh\n$ vorda link --db hub.db \\\n  serve --port 1\nls\n```\n```text\nvorda ignored\n```\n";
    assert_eq!(
        documented_commands(text),
        [
            (1, "vorda scan PATH".to_string()),
            (3, "vorda link --db hub.db  serve --port 1".to_string())
        ]
    );
    assert_eq!(
        words("vorda connect codex --skill [--apply] # note"),
        ["vorda", "connect", "codex", "--skill", "--apply"]
    );
    assert!(lists("Usage: x [--overlap SECONDS]", "--overlap"));
    assert!(!lists("Usage: x --overlap-ms N", "--overlap"));
}

/// Every action's usage line in docs/cli.md is the one `vorda link ACTION --help` prints.
#[test]
fn docs_cli_md_shows_every_link_actions_usage() {
    let temp = tempfile::tempdir().unwrap();
    let cli = fs::read_to_string(repo().join("docs/cli.md")).unwrap();
    let (_, link_help) = run(temp.path(), &["link", "--help"]);
    let actions = Regex::new(r"\{([a-z,-]+)\}")
        .unwrap()
        .captures(&link_help)
        .unwrap()[1]
        .to_string();
    for action in actions.split(',') {
        let (code, usage) = run(temp.path(), &["link", action, "--help"]);
        assert_eq!(code, 0, "{action}");
        assert!(usage.contains(&format!(" {action}")), "{action}: {usage}");
        assert!(
            cli.lines().any(|line| line == usage.trim_end()),
            "docs/cli.md lacks `vorda link {action} --help`:\n{usage}"
        );
    }
}

/// Runs `vorda ARGS` in `dir` with synthetic credentials in the variables the linking guide names.
fn run_in(dir: &Path, args: &[String]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .current_dir(dir)
        .args(args)
        // A command that leaves out `--state` uses this folder, never the real home.
        .env("VORDA_HOME", dir.join("default-state"))
        .env_remove("VORDA_ADVISORIES")
        .env("LINK_INVITE", "synthetic-guide-invite-000000000000001")
        .env("LINK_DEVICE", "synthetic-guide-device-000000000000001")
        .env("LINK_DEVICE_NEW", "synthetic-guide-device-000000000000002")
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// docs/linking.md, followed top to bottom in a fresh folder: every command it shows runs exactly
/// as written (its own `--db`, `--state`, `--result` and `--capture` paths, in its order) and exits
/// 0, with `ID` filled in from an enrolled device and each `SNAPSHOT_ID` from the command before
/// it. The `request.json` example is the request; each `export` or `queue` must read the result
/// the scan just before it saved, and each `queue-native` the view the `capture-export` just
/// before it wrote. Three commands need a network hub and are stood in for:
/// `serve` and `send` are not run, and `enroll` binds the outbox it names with `bind` to the device
/// enrolled on the hub. Scans add `--offline` (no advisory database), which still saves the result.
#[test]
fn the_linking_guide_runs_top_to_bottom() {
    let guide = fs::read_to_string(repo().join("docs/linking.md")).unwrap();
    let example = guide
        .split("```json\n")
        .nth(1)
        .and_then(|rest| rest.split("```").next())
        .expect("docs/linking.md has a request.json example");
    let mut request: Value = serde_json::from_str(example).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().canonicalize().unwrap();
    fs::create_dir_all(dir.join("app")).unwrap();
    fs::write(
        dir.join("app/package-lock.json"),
        r#"{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/example":{"version":"1.2.3"}}}"#,
    )
    .unwrap();
    request["root"] = Value::String(dir.join("app").display().to_string());

    let mut device = None;
    let mut generation = None;
    let mut snapshot: Option<String> = None;
    let mut exported: Option<String> = None;
    let mut ran = Vec::new();
    for (line, command) in documented_commands(&guide) {
        let mut args: Vec<String> = words(&command).split_off(1);
        let mut at = 0;
        while args.get(at).is_some_and(|w| w == "--state") {
            at += 2;
        }
        // Prose that names a command's form, such as `vorda --state ./state scan PATH`, is not a
        // step: it has a placeholder this test does not fill (`ID`, `SNAPSHOT_ID` and variable
        // names after `--*-env` are filled or real).
        let placeholder = |i: usize| {
            let w = &args[i];
            w.len() > 1
                && w.chars().all(|c| c.is_ascii_uppercase() || c == '_')
                && !matches!(w.as_str(), "ID" | "SNAPSHOT_ID")
                && !(i > 0 && args[i - 1].ends_with("-env"))
        };
        if (0..args.len()).any(placeholder) {
            continue;
        }
        let action = match args.get(at).map(String::as_str) {
            // Prose that only names a command, such as `vorda capture`, is not a step.
            _ if args.len() == at + 1 => continue,
            Some(action @ ("capture" | "capture-export" | "capture-retire" | "scan")) => {
                action.to_string()
            }
            Some("link") if args.get(at + 1).is_some_and(|w| w == "--db") => {
                match args.get(at + 3).map(String::as_str) {
                    Some("serve" | "send") => continue,
                    Some(action) => action.to_string(),
                    None => continue,
                }
            }
            _ => continue,
        };
        if action == "scan" {
            args.insert(at + 1, "--offline".into());
        }
        if action == "queue-native" {
            let capture = args.iter().position(|w| w == "--capture").unwrap();
            assert_eq!(
                exported.take().as_deref(),
                Some(args[capture + 1].as_str()),
                "docs/linking.md:{line} must queue the view the capture-export before it wrote"
            );
        }
        if action == "enroll" {
            // Network enrollment needs a listening hub: bind this outbox to the device the
            // invite enrolled on the hub instead.
            let identity = dir.join("identity.json");
            fs::write(
                &identity,
                json!({"device": device.clone().unwrap(), "generation": generation.clone().unwrap()})
                    .to_string(),
            )
            .unwrap();
            args.truncate(at + 3);
            args.extend([
                "bind".into(),
                "--identity".into(),
                identity.display().to_string(),
            ]);
        }
        for arg in args.iter_mut() {
            if arg == "ID" {
                *arg = device.clone().unwrap_or_else(|| {
                    panic!("docs/linking.md:{line} names a device before one is enrolled")
                });
            } else if arg == "SNAPSHOT_ID" {
                *arg = snapshot.take().unwrap_or_else(|| {
                    panic!("docs/linking.md:{line} exports a snapshot no command before it printed")
                });
            }
        }
        if action == "capture" {
            let file = dir.join(&args[at + 1]);
            if device.is_some() {
                request["binding"]["device"] = Value::String(device.clone().unwrap());
            }
            fs::write(file, request.to_string()).unwrap();
        }
        let (code, out, err) = run_in(&dir, &args);
        // An offline scan lists packages without advisories, so it is `unknown` (2) by design.
        let expected = if action == "scan" { 2 } else { 0 };
        assert_eq!(
            code, expected,
            "docs/linking.md:{line} `{command}`:\n{out}{err}"
        );
        ran.push(action.clone());
        if action == "capture-export" {
            exported = Some(args[at + 2].clone());
        }
        if action == "health" {
            // `send` is not run, so the outbox `queue` filled still holds its entry.
            let health: Value = serde_json::from_str(out.trim()).unwrap();
            assert_eq!(health["queued"], 1, "docs/linking.md:{line}: {health}");
        }
        if let Some(result) = args.iter().position(|w| w == "--result") {
            // Each saved scan is read once, so every `export` or `queue` must read the result
            // of the scan just before it.
            fs::remove_file(dir.join(&args[result + 1])).unwrap();
        }
        if action == "capture" || action == "capture-retire" {
            let outcome: Value = serde_json::from_str(out.trim()).unwrap();
            assert_eq!(
                outcome["status"], "committed",
                "docs/linking.md:{line}: {outcome}"
            );
            snapshot = outcome["snapshot_id"].as_str().map(String::from);
        }
        if action == "invite" {
            // The device side of enrollment needs a listening hub; enroll on the hub instead.
            let db = args[at + 2].clone();
            let (code, out, err) = run_in(
                &dir,
                &[
                    "link",
                    "--db",
                    &db,
                    "enroll-local",
                    "--invite-env",
                    "LINK_INVITE",
                    "--credential-env",
                    "LINK_DEVICE",
                ]
                .map(String::from),
            );
            assert_eq!(code, 0, "{out}{err}");
            let enrolled: Value = serde_json::from_str(out.trim()).unwrap();
            device = enrolled["device"].as_str().map(String::from);
            generation = enrolled["generation"].as_str().map(String::from);
            request["binding"]["generation"] = enrolled["generation"].clone();
        }
    }
    assert_eq!(
        ran,
        [
            "scan",
            "export",
            "invite",
            "enroll",
            "scan",
            "queue",
            "health",
            "snapshot",
            "rotate",
            "revoke",
            "capture",
            "capture-export",
            "queue-native",
            "capture-retire",
            "capture-export",
            "queue-native",
            "migrate"
        ],
        "the guide's runnable commands changed; check this test still follows it"
    );
}

/// Every shipped v0.3.0 command and option is documented without stale `*Unreleased (main):*`
/// markers from the v0.2.1 cycle.
#[test]
fn release_docs_explain_shipped_options_without_stale_unreleased_labels() {
    let cli = fs::read_to_string(repo().join("docs/cli.md")).unwrap();
    for option in ["--new-advisories", "--allow-dev-only", "--format"] {
        let mut in_block = false;
        let mut prose = 0;
        for line in cli.lines() {
            if line.starts_with("```") {
                in_block = !in_block;
            } else if !in_block && line.contains(option) {
                prose += 1;
            }
        }
        assert!(prose > 0, "docs/cli.md no longer explains {option}");
    }
    for rel in [
        "README.md",
        "rust/README.md",
        "docs/cli.md",
        "docs/reference.md",
        "docs/install.md",
        "docs/github-action.md",
        "docs/linking.md",
    ] {
        let text = fs::read_to_string(repo().join(rel)).unwrap();
        for stale in [
            "*Unreleased (main):*",
            "*unreleased (main):*",
            "*unreleased:*",
            "*Unreleased:*",
            "v0.2.1 does not have",
        ] {
            assert!(
                !text.contains(stale),
                "{rel} still carries stale release marker `{stale}`"
            );
        }
    }
}
