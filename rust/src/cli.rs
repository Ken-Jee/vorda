use crate::domain::{InventoryOptions, Package, Record, ScanOptions};
use crate::scanner::{self, coverage, input};
use crate::store::{asset, atomic, identity, now, Store};
use crate::{Error, Result};
use rusqlite::params;
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    io::{IsTerminal, Read, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Instant,
};

/// Why Ubuntu OS-package results are labelled experimental, in plain words.
const UBUNTU_EXPERIMENTAL: &str = "OSV-decided findings miss Canonical's not-affected or won't-fix status, causing false alarms; kernel-header packages (linux-libc-dev) add many findings; a scan can end unknown when a Canonical record has no entry for this release.";

const HELP: &str = "Vorda finds known vulnerabilities, leaked secrets and unsafe settings on this
machine and in your projects. vorda scan and MCP check use a local advisory
database by default. Online mode (vorda setup, VORDA_ADVISORIES=online or
--online) sends package names and versions to OSV.dev, and so do agentbom,
MCP agent_check, fix and repair until offline advisories are chosen.

Usage: vorda [--state DIR] COMMAND [options]
       vorda help COMMAND      Show a command's options (as COMMAND --help)

Get started:
  setup         Choose offline or online advisories, then scan this machine
  scan          Check this machine, projects or images for known vulnerabilities
  dashboard     Browse saved findings in your browser

Check your code:
  secrets       Find leaked tokens and keys without printing them
  workflows     Find unsafe triggers, permissions and pins in GitHub Actions
  iac           Find unsafe settings in Dockerfiles, Kubernetes and Terraform
  inventory     List the packages a scan would check, without looking them up
  scan-code     Check Java, Python, TS and JS source for risks (preview)
  agentbom      List AI agent tooling (MCP servers, skills, models) and check
                it against advisories (preview)

Keep it current:
  db            Download or show the offline advisory database
  watch         Install, remove or show scheduled scans
  update        Update this executable from a signed release

Act on findings:
  fix           Print fix commands (and swap Chromium with --chromium --apply)
  repair        Plan, review and apply reviewed dependency repairs
  mail          List, read, acknowledge or snooze saved findings (JSON, for
                scripts and agents)

Coding agents:
  connect       Add Vorda to an agent client's config
  mcp           Run the MCP server so coding agents can scan and read findings
  snippet       Print agent setup snippets
  mode          Show or set watch, advise or fix mode
  can           Ask whether an agent may take an action

Advanced:
  check         Same as scan, plus --new-advisories for scheduled runs
  hook          Print the agent session hook output
  repair-mcp    Run the MCP server for the repair queue
  link          Link machines to a hub (vorda link ACTION --help per action)
  capture       Record a device's lockfile packages for a hub (also
                capture-export, capture-retire)
  hub-mcp       Run the MCP server that reads a hub
  snapshot-read Read a saved snapshot (trusted local input)
  verify-self   Verify this executable's signature
  licenses      Print third-party licenses
  version       Print the version

Examples:
  vorda setup             First run: choose a mode, download advisories, scan
  vorda scan .            Check the project in this folder
  vorda secrets .         Look for leaked tokens and keys in this folder
  vorda scan . --json     The full result as JSON, for scripts and agents

Global options:
  --state DIR   Keep saved scans and settings in DIR, not the default folder
  --version     Print the version (same as vorda version)

Scan exit codes: 0 no known findings, 3 vulnerable, 2 not a clean result
(unknown, incomplete or an error), 64 usage error.
Docs: https://github.com/Ken-Jee/vorda/blob/main/docs/cli.md";

/// Every command the main help lists, in its order. Error messages treat only these (and
/// `help`) as commands; a test checks that the help's command rows name exactly these and that
/// each one runs.
const COMMANDS: [&str; 30] = [
    "setup",
    "scan",
    "dashboard",
    "secrets",
    "workflows",
    "iac",
    "inventory",
    "scan-code",
    "agentbom",
    "db",
    "watch",
    "update",
    "fix",
    "repair",
    "mail",
    "connect",
    "mcp",
    "snippet",
    "mode",
    "can",
    "check",
    "hook",
    "repair-mcp",
    "link",
    "capture",
    "hub-mcp",
    "snapshot-read",
    "verify-self",
    "licenses",
    "version",
];

/// The command names the main help lists, plus `help`.
pub fn commands() -> Vec<&'static str> {
    COMMANDS.iter().copied().chain(["help"]).collect()
}

fn array(value: &Value) -> Vec<Value> {
    value.as_array().cloned().unwrap_or_default()
}

/// Prints warnings to stderr. Two or more of one repetitive kind (symlinked folders read
/// elsewhere, test or example files not covered) collapse to one line; each is in --json.
fn print_warnings(warnings: &Value) {
    let warnings = array(warnings);
    let (linked, other): (Vec<&str>, Vec<&str>) = warnings
        .iter()
        .map(|w| w.as_str().unwrap_or("unknown inventory warning"))
        .partition(|w| w.ends_with(scanner::inventory::READ_THERE));
    let (test_data, other): (Vec<&str>, Vec<&str>) = other
        .into_iter()
        .partition(|w| w.ends_with(scanner::inventory::NOT_COVERED_TEST_DATA));
    for warning in other {
        eprintln!("Warning: {}", shown(warning));
    }
    for (group, many) in [
        (linked, COPY_LINKED_SKIPPED),
        (test_data, COPY_TEST_DATA_SKIPPED),
    ] {
        match group[..] {
            [] => {}
            [one] => eprintln!("Warning: {}", shown(one)),
            _ => eprintln!("Warning: {}", many.replace("{n}", &group.len().to_string())),
        }
    }
}
fn strings(value: &Value) -> BTreeSet<String> {
    array(value)
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect()
}
pub(crate) fn resolved(path: &Path) -> Result<PathBuf> {
    let path = input::absolute(path)?;
    #[cfg(windows)]
    let explicit_verbatim = path.to_string_lossy().starts_with(r"\\?\");
    let path = path.canonicalize().unwrap_or(path);
    #[cfg(windows)]
    if !explicit_verbatim {
        // Python realpath omits an added Win32 verbatim prefix when equivalent.
        let text = path.to_string_lossy();
        let ordinary = if let Some(unc) = text.strip_prefix(r"\\?\UNC\") {
            Some(PathBuf::from(format!(r"\\{unc}")))
        } else {
            text.strip_prefix(r"\\?\").map(PathBuf::from)
        };
        if let Some(ordinary) = ordinary {
            if ordinary.canonicalize().ok().as_ref() == Some(&path) {
                return Ok(ordinary);
            }
        }
    }
    Ok(path)
}

pub fn state_path(path: &Path) -> Result<PathBuf> {
    let path = if path.starts_with("~") {
        crate::repair::commands::home().join(
            path.strip_prefix("~")
                .map_err(|e| Error::new(e.to_string()))?,
        )
    } else {
        path.to_path_buf()
    };
    let path = if path.is_absolute() {
        path
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut ancestor = path.as_path();
    let mut missing = Vec::new();
    let mut result = loop {
        match ancestor.canonicalize() {
            Ok(canonical) => break canonical,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let name = ancestor
                    .components()
                    .next_back()
                    .ok_or_else(|| Error::new("cannot resolve state path"))?;
                missing.push(name.as_os_str().to_os_string());
                ancestor = ancestor
                    .parent()
                    .ok_or_else(|| Error::new("cannot resolve state path"))?;
            }
            Err(e) => return Err(e.into()),
        }
    };
    for component in missing.into_iter().rev() {
        if component == ".." {
            result.pop();
        } else if component != "." {
            result.push(component);
        }
        if let Ok(canonical) = result.canonicalize() {
            result = canonical;
        }
    }
    Ok(result)
}

fn snapshot_input(path: &str, limit: usize) -> Vec<u8> {
    let read = || -> std::io::Result<Vec<u8>> {
        if !std::fs::metadata(path)?.is_file() {
            return Ok(Vec::new());
        }
        let file = std::fs::File::open(path)?;
        if !file.metadata()?.is_file() {
            return Ok(Vec::new());
        }
        let mut bytes = Vec::new();
        file.take((limit + 1) as u64).read_to_end(&mut bytes)?;
        Ok(bytes)
    };
    read().unwrap_or_default()
}

fn snapshot_read(args: &[String]) -> Result<i32> {
    if args == ["--help"] || args == ["-h"] {
        outln(format_args!("Usage: vorda snapshot-read SNAPSHOT.json GRANT.json QUERY.json AS_OF\nTrusted-local snapshot, grant and as-of inputs; no authentication, collection or state writes."))?;
        return Ok(0);
    }
    let response = if let [snapshot, grant, query, as_of] = args {
        crate::snapshot::read(
            &snapshot_input(snapshot, 4 * 1024 * 1024),
            &snapshot_input(grant, 64 * 1024),
            &snapshot_input(query, 16 * 1024),
            as_of,
        )
    } else {
        return Err(Error::usage(
            "snapshot-read takes exactly SNAPSHOT.json GRANT.json QUERY.json AS_OF (see vorda snapshot-read --help)",
        ));
    };
    let (value, code) = match response {
        Ok(value) => (serde_json::to_value(value)?, 0),
        Err(error) => (json!({"error":error,"data":null}), 2),
    };
    outln(format_args!("{}", serde_json::to_string(&value)?))?;
    Ok(code)
}

const SETUP: &str = "No offline advisory database yet, so this scan would end unknown.\n\n  1) Download it now (about 310 MB, 25 to 80 seconds; package names never leave\n     this machine). It covers npm, PyPI, crates.io, Go, RubyGems, Packagist,\n     NuGet and Maven; --online checks the rest.\n  2) Scan online this once (sends package names and versions to OSV.dev; for npm\n     projects without a lockfile, also to registry.npmjs.org).\n  Enter) Cancel.\n\nTo skip this question, run vorda setup once, or pass --online or --offline-db.";
const SETUP_UNATTENDED: &str = "No local offline advisory database found, and Vorda cannot prompt in noninteractive, CI, or Action runs (result: unknown, exit 2). It never falls back to the network. Run `vorda db update` first, or `vorda scan --online` once. Offline scans cover npm, PyPI, crates.io, Go, RubyGems, Packagist, NuGet, and Maven, and package names never leave this machine; other ecosystems and network-only feeds are listed in not_assessed. Pass --online to check them.";
const SETUP_PROMPT: &str = "Choose [1/2, Enter to cancel]: ";
const SETUP_INVALID: &str = "No valid choice; no scan was run. Run vorda db update to download the offline advisory database.";

const SETUP_CANCELLED: &str =
    "Cancelled; no scan was run. Run vorda db update to download the offline advisory database.";

/// Whether a machine scan on an Ubuntu host reads OS packages. Ubuntu results are experimental
/// (`UBUNTU_EXPERIMENTAL`), so they are labelled; set false to leave them to `--os-packages`.
const MACHINE_UBUNTU_OS_PACKAGES: bool = true;

/// A scan with no PATH, `--root`, `--inventory-file` or `--oci` checks this machine: OS
/// packages, tools, browsers, installed apps (Windows only), and the projects under the home folder.
fn machine_scan(inventory: &mut InventoryOptions) -> Result<()> {
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| Error::new(COPY_NO_HOME))?;
    // The walk refuses a linked root, and some systems link /home elsewhere. Windows keeps the
    // plain spelling: canonical paths there carry a verbatim prefix scopes never use.
    #[cfg(not(windows))]
    let home =
        std::fs::canonicalize(&home).map_err(|e| Error::new(format!("{}: {e}", home.display())))?;
    inventory.roots = vec![home];
    inventory.machine = true;
    inventory.tools = true;
    inventory.browsers = true;
    // The installed-app sources read the Windows registry; elsewhere they could only report
    // that it is missing, which is not something the scan failed to check.
    inventory.installed_apps = cfg!(windows);
    let ubuntu = scanner::distro::ecosystem(
        &std::fs::read_to_string("/etc/os-release").unwrap_or_default(),
        "",
    )
    .starts_with("Ubuntu:");
    inventory.os_packages |= MACHINE_UBUNTU_OS_PACKAGES || !ubuntu;
    Ok(())
}

/// Settle the advisory mode before a scan. `false` when the person cancelled first-use setup.
pub(crate) fn prepare_scan(
    options: &mut ScanOptions,
    state: &Path,
    interactive: bool,
) -> Result<bool> {
    if options.offline {
        if options.offline_db == Some(true) {
            return Err(Error::usage(
                "--offline and the offline advisory database cannot be combined",
            ));
        }
        options.offline_db = Some(false);
        return Ok(true);
    }
    let offline = match options.offline_db {
        Some(choice) => choice,
        None => scanner::osvdb::configured_scan(state)?,
    };
    options.offline_db = Some(offline);
    if !offline || scanner::osvdb::installed() || options.inventory.scheduled {
        return Ok(true);
    }
    if !interactive || !terminal() {
        return Err(Error::new(SETUP_UNATTENDED));
    }
    eprintln!("{SETUP}");
    match ask(SETUP_PROMPT)?.as_str() {
        "1" => {
            advisory_db(&["update".into()])?;
        }
        "2" => options.offline_db = Some(false),
        "" => return Ok(false),
        _ => return Err(Error::new(SETUP_INVALID)),
    }
    Ok(true)
}

/// A person can answer a prompt: every standard stream is a terminal and this is not CI.
fn terminal() -> bool {
    std::env::var_os("CI").is_none()
        && std::env::var_os("GITHUB_ACTIONS").is_none()
        && std::io::stdin().is_terminal()
        && std::io::stderr().is_terminal()
        && std::io::stdout().is_terminal()
}

/// Print `prompt` to stderr and return the trimmed answer line.
fn ask(prompt: &str) -> Result<String> {
    eprint!("{prompt}");
    std::io::stderr().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    // End of input leaves the cursor after the prompt; anything printed next starts a new line.
    if !answer.ends_with('\n') {
        eprintln!();
    }
    Ok(answer.trim().to_owned())
}

const SETUP_USAGE: &str = "Usage: vorda setup [--offline-db | --online] [--watch | --no-watch]\n\nSet Vorda up in one go: choose offline or online advisories (saved in\nconfig.json), download the offline advisory database, optionally schedule scans\nof this machine, then scan it. Run it again anytime to change the saved choice.\nBare vorda runs it the first time you use Vorda in a terminal.\n\nOptions:\n  --offline-db    Use the local advisory database (the default): a 310 MB\n                  download that takes 25 to 80 seconds; package names never\n                  leave this machine\n  --online        Send package names and versions to OSV.dev on each scan (for\n                  npm projects without a lockfile, also to registry.npmjs.org);\n                  also checks OS packages and other sources that need the\n                  network\n  --watch         Install hourly and daily scans of this machine without asking\n  --no-watch      Skip scheduled scans without asking\n\nIn a terminal, setup asks for whatever the flags leave open: the mode (Enter\npicks offline) and scheduled scans (Enter skips them). Elsewhere it needs a mode\nflag and schedules scans only with --watch.\n\nExamples:\n  vorda setup              Answer two questions, then scan this machine\n  vorda setup --offline-db --no-watch\n                           Set up with no questions, such as in a script\n\nExit codes: the first scan's (0 no known findings, 3 vulnerable, 2 unknown); 2\nif the database download fails or is incomplete (the choice stays saved, no scan\nruns); 64 usage error, such as a missing mode flag outside a terminal (nothing\nis saved).\nDetails:\n  https://github.com/Ken-Jee/vorda/blob/main/docs/cli.md#vorda-setup";
const SETUP_MODE: &str = "Vorda finds known vulnerabilities in the packages on this machine and in your\nprojects. First, choose how it looks up advisories:\n\n  1) Offline (recommended)\n     Download a 310 MB advisory database now (25 to 80 seconds).\n     Package names never leave this machine.\n  2) Online\n     Send package names and versions to OSV.dev on each scan (for npm projects\n     without a lockfile, also to registry.npmjs.org). Also checks OS packages\n     and other sources that need the network.\n\nRun vorda setup again anytime to change this. Details: vorda setup --help";
const SETUP_MODE_PROMPT: &str = "Choose [1/2, Enter for 1]: ";
const SETUP_MODE_INVALID: &str =
    "Invalid choice: enter 1 (or press Enter) for offline, or 2 for online; nothing was saved.";
const SETUP_NEEDS_MODE: &str =
    "vorda setup needs --offline-db or --online outside a terminal or in CI; nothing was saved.";
const SETUP_SAVED_OFFLINE: &str = "Saved offline advisory mode (offline-db) to config.json; pass --online to override a single scan.";
const SETUP_SAVED_ONLINE: &str = "Saved online advisory mode (online) to config.json; pass --offline-db to override a single scan.";
const SETUP_TTY_SAVED_OFFLINE: &str =
    "Saved: offline advisories. For a single online scan, pass --online.";
const SETUP_TTY_SAVED_ONLINE: &str =
    "Saved: online advisories. For a single offline scan, pass --offline-db.";
const SETUP_ENV_OVERRIDES: &str = "Note: VORDA_ADVISORIES is set to the other mode and wins over the saved choice in config.json.";
const SETUP_DB_FAILED: &str = "Offline advisory database update did not complete; offline mode stays saved and no scan was run. Run vorda db update and then vorda scan.";
const SETUP_WATCH_PROMPT: &str =
    "Scan this machine automatically (hourly and daily, in the background)? [y/N]: ";
const SETUP_WATCH_DONE: &str = "Scheduled hourly and daily machine scans are installed.";
const SETUP_SCAN_START: &str = "Starting the first scan of this machine (OS packages, tools, browsers, installed apps (Windows only), and project lockfiles under home)...";
const SETUP_DASHBOARD: &str = "Run vorda dashboard to see the results in the local web dashboard.";

/// Whether config.json or VORDA_ADVISORIES already settles the advisory mode.
fn advisories_chosen(state: &Path) -> bool {
    std::env::var_os("VORDA_ADVISORIES").is_some_and(|v| !v.is_empty())
        || std::fs::read(state.join("config.json"))
            .map(|bytes| {
                serde_json::from_slice::<Value>(&bytes).map_or(true, |c| !c["advisories"].is_null())
            })
            .unwrap_or(false)
}

/// `vorda setup`: choose and save the advisory mode, fetch the offline database, offer scheduled
/// machine scans, then run the first machine scan. Its exit code is the scan's. `named` is the
/// `--state` folder as typed, if one was, so the commands it suggests reach the same state.
fn setup(
    state: &Path,
    state_arg: std::result::Result<Option<&str>, &()>,
    rest: &[String],
) -> Result<i32> {
    let (mut offline, mut watch) = (None, None);
    for arg in rest {
        match arg.as_str() {
            "--help" | "-h" => {
                print_help(SETUP_USAGE)?;
                return Ok(0);
            }
            "--offline-db" | "--online" if offline.is_none() => {
                offline = Some(arg == "--offline-db")
            }
            "--watch" | "--no-watch" if watch.is_none() => watch = Some(arg == "--watch"),
            "--offline-db" | "--online" | "--watch" | "--no-watch" => {
                return Err(Error::usage(format!(
                    "{arg} cannot be combined with an earlier choice"
                )))
            }
            _ => return Err(Error::usage(format!("unrecognized setup argument: {arg}"))),
        }
    }
    let terminal = terminal();
    let offline = match offline {
        Some(choice) => choice,
        None if terminal => {
            eprintln!("{SETUP_MODE}");
            match ask(SETUP_MODE_PROMPT)?.as_str() {
                "" | "1" => true,
                "2" => false,
                _ => return Err(Error::usage(SETUP_MODE_INVALID)),
            }
        }
        None => return Err(Error::usage(SETUP_NEEDS_MODE)),
    };
    let path = state.join("config.json");
    let mut config = match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => json!({}),
        Err(e) => return Err(Error::new(format!("{}: {e}", path.display()))),
    };
    if !config.is_object() {
        return Err(Error::new("local configuration must be an object"));
    }
    let mode = if offline { "offline-db" } else { "online" };
    config["advisories"] = json!(mode);
    atomic(&path, &config.to_string())?;
    // At a terminal each step is set off by a blank line and said in short words; elsewhere the
    // lines stay as they always were.
    eprintln!(
        "{}",
        match (terminal, offline) {
            (true, true) => SETUP_TTY_SAVED_OFFLINE,
            (true, false) => SETUP_TTY_SAVED_ONLINE,
            (false, true) => SETUP_SAVED_OFFLINE,
            (false, false) => SETUP_SAVED_ONLINE,
        }
    );
    if std::env::var("VORDA_ADVISORIES").is_ok_and(|v| !v.is_empty() && v != mode) {
        eprintln!("{SETUP_ENV_OVERRIDES}");
    }
    if offline {
        if terminal {
            eprintln!();
        }
        let updated = advisory_db(&["update".into()]);
        if let Err(e) = &updated {
            eprintln!("{e}");
        }
        if !matches!(updated, Ok(0)) {
            return Err(Error::new(SETUP_DB_FAILED));
        }
    }
    if terminal {
        eprintln!();
    }
    // What the schedule means for the database is said after installing, by the backend that
    // knows whether it refreshes it.
    let watch = match watch {
        Some(choice) => choice,
        None if terminal => matches!(
            ask(SETUP_WATCH_PROMPT)?.to_lowercase().as_str(),
            "y" | "yes"
        ),
        None => false,
    };
    if watch {
        Store::open(state)?;
        let args = crate::surfaces::Args::parse(
            &["install".into(), "--machine".into(), format!("--{mode}")],
            &["machine", "offline-db", "online"],
            &[],
        )?;
        let installed = crate::delivery::schedule::watch(state, &args)?;
        if terminal {
            eprintln!(
                "Installed hourly and daily scans of this machine ({}).",
                string_of(&installed["backend"])
            );
        } else {
            eprintln!("{SETUP_WATCH_DONE}");
        }
        for warning in array(&installed["warnings"]) {
            match terminal {
                true => eprintln!(
                    "  {}",
                    wrapped(string_of(&warning), 78, 0).replace('\n', "\n  ")
                ),
                false => eprintln!("{}", string_of(&warning)),
            }
        }
    }
    if terminal {
        eprintln!(
            "\nScanning this machine: OS packages, tools, browsers{} and projects in your home folder...",
            if cfg!(windows) { ", installed apps" } else { "" }
        );
    } else {
        eprintln!("{SETUP_SCAN_START}");
    }
    let path = state
        .to_str()
        .ok_or_else(|| Error::new("the state folder path must be valid UTF-8"))?;
    let code = run(&["--state".into(), path.into(), "scan".into()])?;
    if terminal {
        let dashboard = Terminal::new(state_arg, None).dashboard;
        outln(format_args!("{}", setup_done(code, dashboard)))?;
    } else {
        outln(format_args!("{SETUP_DASHBOARD}"))?;
    }
    Ok(code)
}

/// The state folder when neither `--state` nor `VORDA_HOME` names one: `~/.local/share/vorda`, or
/// `%LOCALAPPDATA%\vorda\state` on Windows (`local_app_data` is only set there). A Windows home
/// that already has `.local\share\vorda` from an earlier version keeps using it.
fn default_state(
    home: Option<std::ffi::OsString>,
    local_app_data: Option<std::ffi::OsString>,
) -> PathBuf {
    let legacy = home
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".local")
        .join("share")
        .join("vorda");
    match local_app_data.filter(|l| !l.is_empty()) {
        Some(local) if !legacy.is_dir() => PathBuf::from(local).join("vorda").join("state"),
        _ => legacy,
    }
}

pub fn run(args: &[String]) -> Result<i32> {
    let mut iter = args.iter().peekable();
    let unset = default_state(
        std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }),
        std::env::var_os("LOCALAPPDATA").filter(|_| cfg!(windows)),
    );
    let home = std::env::var_os("VORDA_HOME");
    let mut state = home
        .clone()
        .map(PathBuf::from)
        .unwrap_or_else(|| unset.clone());
    // The state folder as a command the summary suggests names it, so pasting that command into
    // a shell without this one's `VORDA_HOME` opens the same state: None for the folder vorda
    // opens when nothing names one; Err when the folder cannot be written as a word.
    let named = |folder: &std::ffi::OsStr| match Path::new(folder) == unset {
        true => Ok(None),
        false => folder.to_str().map(|f| Some(f.to_string())).ok_or(()),
    };
    let mut state_arg = home.as_deref().map_or(Ok(None), named);
    if iter.peek().is_some_and(|s| s.as_str() == "--state") {
        iter.next();
        let value = iter
            .next()
            .filter(|value| !value.starts_with("--") && !matches!(value.as_str(), "-h" | "-V"))
            .ok_or_else(|| Error::usage("--state requires a value"))?;
        state_arg = named(value.as_ref());
        state = PathBuf::from(value);
    }
    let Some(command) = iter.next() else {
        // The first bare `vorda` in a terminal, before any advisory choice, runs setup.
        if terminal() {
            let state = state_path(&state)?;
            if !advisories_chosen(&state) {
                return setup(&state, state_arg.as_ref().map(Option::as_deref), &[]);
            }
        }
        print_help(HELP)?;
        return Ok(0);
    };
    let rest: Vec<String> = iter.cloned().collect();
    if command == "--help" || command == "-h" || (command == "help" && rest.is_empty()) {
        print_help(HELP)?;
        return Ok(0);
    }
    if command == "help" {
        return match rest.as_slice() {
            [topic] => run(&[topic.clone(), "--help".into()]),
            _ => Err(Error::usage("help takes at most one command name")),
        };
    }
    if command == "version" && (rest == ["--help"] || rest == ["-h"]) {
        outln(format_args!("Usage: vorda version"))?;
        return Ok(0);
    }
    if command == "--version" || command == "-V" || (command == "version" && rest.is_empty()) {
        outln(format_args!("vorda {}", env!("CARGO_PKG_VERSION")))?;
        return Ok(0);
    }
    if command == "snapshot-read" {
        return snapshot_read(&rest);
    }
    if command == "licenses" {
        if rest == ["--help"] || rest == ["-h"] {
            outln(format_args!("Usage: vorda licenses"))?;
        } else if rest.is_empty() {
            emit(crate::release::licenses())?;
        } else {
            return Err(Error::usage("licenses takes no arguments"));
        }
        return Ok(0);
    }
    if command == "verify-self" {
        return crate::release::verify_self(&rest);
    }
    if command == "action-scan" {
        return crate::release::action::run(&rest);
    }
    if command == "render-manifests" {
        return crate::release::manifests::run(&rest);
    }
    if command == "link" {
        return crate::link::run(&rest);
    }
    if command == "db" {
        return advisory_db(&rest);
    }
    if command == "hub-mcp" {
        return crate::surfaces::hub_mcp::run(&rest);
    }
    // Read-only and stateless: it runs before the state folder is opened.
    if command == "workflows" {
        return scanner::workflows::command(&rest);
    }
    if command == "iac" {
        return scanner::iac::command(&rest);
    }
    if command == "scan-code" {
        return scanner::own_code::command(&rest);
    }
    if command == "secrets" {
        return scanner::secrets::command(&rest);
    }
    let state = state_path(&state)?;
    if command == "setup" {
        return setup(&state, state_arg.as_ref().map(Option::as_deref), &rest);
    }
    if command == "update" {
        return crate::update::run(&rest, &state);
    }
    if command.starts_with("capture") {
        return crate::store::capture::command(&state, command, &rest);
    }
    match command.as_str() {
        "scan" | "check" | "inventory" => {
            let ScanArgs {
                mut options,
                new_advisories,
                from,
                format,
                help,
                allow_dev_only,
            } = scan_args(command, &rest)?;
            if help {
                if command == "inventory" {
                    outln(format_args!("Usage: vorda inventory [--root DIR] [--os-packages] [--tools] [--browsers] [--installed-apps] [--installed-root PATH] [--oci ARCHIVE] [--format json|cyclonedx|spdx]"))?;
                } else {
                    print_help(&scan_help(command))?;
                }
                return Ok(0);
            }
            if command != "inventory"
                && options.inventory.roots.is_empty()
                && options.inventory_file.is_none()
                && options.inventory.oci.is_none()
            {
                machine_scan(&mut options.inventory)?;
            }
            // A mistyped folder would otherwise be saved as a project that stays on the
            // dashboard as "Folder missing"; scheduled scans keep reporting a vanished root.
            if command != "inventory" && !options.inventory.scheduled {
                if let Some(root) = options.inventory.roots.iter().find(|root| !root.exists()) {
                    return Err(Error::new(format!(
                        "{}: no such folder or file; nothing was scanned or saved",
                        root.display()
                    )));
                }
            }
            if let Some(oci) = options.inventory.oci.as_ref().filter(|oci| !oci.exists()) {
                return Err(Error::new(format!(
                    "{}: no such OCI archive; nothing was scanned or saved",
                    oci.display()
                )));
            }
            if new_advisories || from.is_some() {
                // The delta is applied once, so rerunning this command would not print the
                // same findings: the summary points to them in the dashboard instead.
                let terminal = (format != "json" && std::io::stdout().is_terminal())
                    .then(|| Terminal::new(state_arg.as_ref().map(Option::as_deref), None));
                return crate::newadvisories::command(
                    &options,
                    &state,
                    new_advisories,
                    from.as_deref(),
                    format == "json",
                    terminal.as_ref(),
                );
            }
            if command != "inventory" && !prepare_scan(&mut options, &state, format != "json")? {
                // A terminal may not echo the Enter, so start a new line either way.
                eprintln!("\n{SETUP_CANCELLED}");
                return Ok(2);
            }
            let mut store = Store::open(&state)?;
            if command == "inventory" {
                options.inventory.cache_dir = Some(store.root.join("cache/browser-versions"));
                let result = Value::Object(scanner::inventory(&options.inventory)?);
                print_warnings(&result["warnings"]);
                let packages: Vec<Package> = serde_json::from_value(result["packages"].clone())?;
                let output = match format.as_str() {
                    "cyclonedx" => scanner::outputs::cyclonedx(&packages),
                    "spdx" => scanner::outputs::spdx(&packages),
                    _ => result.clone(),
                };
                emit(&format!("{}\n", serde_json::to_string_pretty(&output)?))?;
                return Ok(
                    if !array(&result["errors"]).is_empty()
                        || options.inventory.oci.is_some() && result["status"] != "complete"
                    {
                        2
                    } else {
                        0
                    },
                );
            }
            let result = Value::Object(check(&options, &mut store)?);
            let code = scan_exit(&result, allow_dev_only);
            // The summary names exit 3 for findings; say which code --allow-dev-only chose.
            let exit_named = |text: String| match code {
                3 => text,
                _ => text.replace(
                    "are real (exit 3)",
                    &format!("are real (exit {code} with --allow-dev-only)"),
                ),
            };
            if format == "json" {
                for note in strings(&result["experimental"]) {
                    eprintln!("Experimental: {note}");
                }
                emit(&json_output(&result)?)?;
            } else if std::io::stdout().is_terminal() {
                // Only a terminal gets the colors, verified upgrades and next steps; output
                // redirected to a file or another program stays byte for byte as before.
                let again = rerun(command, &rest, &options);
                let terminal = Terminal::new(state_arg.as_ref().map(Option::as_deref), again);
                emit(&exit_named(summary_for(command, &result, Some(&terminal))))?;
            } else {
                emit(&exit_named(summary(command, &result)))?;
            }
            if result["status"] == "no-known-findings" && array(&result["packages"]).is_empty() {
                if array(&result["completed_paths"]).is_empty() {
                    eprintln!("{COPY_NOTHING_TO_SCAN}");
                } else {
                    eprintln!(
                        "No package versions found: the lockfiles read declare no dependencies."
                    );
                }
            }
            match array(&result["findings"]).len() {
                _ if code == 3 => {}
                0 => {}
                1 => eprintln!("{COPY_DEV_ONLY_ALLOWED_ONE}"),
                n => eprintln!("{}", COPY_DEV_ONLY_ALLOWED.replace("{n}", &n.to_string())),
            }
            Ok(code)
        }
        "agentbom" => agentbom(&rest, &state),
        "mail" => {
            if rest.iter().any(|s| s == "--help" || s == "-h") {
                outln(format_args!("Usage: vorda mail {{list,read,ack,snooze}} --reader NAME [--id INTEGER] [--seconds INTEGER] [--limit N]\n\nlist shows the oldest 20 unread messages unless --limit raises it."))?;
                return Ok(0);
            }
            let action = match rest.first() {
                Some(s) if ["list", "read", "ack", "snooze"].contains(&s.as_str()) => s,
                Some(s) if !s.starts_with('-') => {
                    return Err(Error::usage(format!(
                        "unrecognized mail action {s:?}; use list, read, ack or snooze"
                    )))
                }
                _ => return Err(Error::usage("mail action is required")),
            };
            let mut reader = None;
            let mut id = serde_json::Number::from(0);
            let mut seconds = serde_json::Number::from(3600);
            let mut limit = crate::store::MAIL_PAGE;
            let mut iter = rest[1..].iter();
            while let Some(arg) = iter.next() {
                // Mail output is always JSON, so --json is accepted and changes nothing.
                if arg == "--json" {
                    continue;
                }
                let value = iter
                    .next()
                    .filter(|value| {
                        !value.starts_with("--") && !matches!(value.as_str(), "-h" | "-V")
                    })
                    .ok_or_else(|| Error::usage(format!("{arg} requires a value")))?;
                match arg.as_str() {
                    "--reader" => reader = Some(value.as_str()),
                    "--limit" if action.as_str() == "list" => {
                        limit = Some(value)
                            .filter(|v| v.bytes().all(|b| b.is_ascii_digit()))
                            .and_then(|v| v.parse().ok())
                            .filter(|n| *n > 0)
                            .ok_or_else(|| Error::usage("--limit must be a positive integer"))?
                    }
                    "--id" | "--seconds" => {
                        let n = crate::domain::integer(value)
                            .map_err(|_| Error::usage(format!("{arg} must be an integer")))?;
                        if arg == "--id" {
                            id = n;
                        } else {
                            seconds = n;
                        }
                    }
                    _ => return Err(Error::usage(format!("unrecognized mail argument: {arg}"))),
                }
            }
            let reader = reader.ok_or_else(|| Error::usage("--reader is required"))?;
            if ["ack", "snooze"].contains(&action.as_str()) && id.as_f64().is_some_and(|n| n <= 0.0)
            {
                return Err(Error::usage("--id is required"));
            }
            let mut store = Store::open(&state)?;
            let mail = if action == "list" {
                let (page, more) = store.mail_page(reader, &id, 0, limit)?;
                if more > 0 {
                    eprintln!(
                        "Showing {}; {more} more. Pass --limit {} to list them all.",
                        plural(page.len(), "unread message", "unread messages"),
                        page.len() + more
                    );
                }
                Value::Array(page)
            } else {
                store.mail(reader, action, &id, &seconds)?
            };
            emit(&format!("{}\n", serde_json::to_string_pretty(&mail)?))?;
            Ok(0)
        }
        "dashboard" | "mcp" | "repair" | "repair-mcp" | "connect" | "mode" | "can" | "hook"
        | "snippet" | "watch" | "fix" => {
            let mut argv = vec![command.clone()];
            argv.extend(rest);
            crate::surfaces::run(&argv, &state)
        }
        _ => Err(Error::usage(format!("unrecognized command: {command}"))),
    }
}

/// `vorda db update|status`: refresh or show the offline advisory database.
fn advisory_db(rest: &[String]) -> Result<i32> {
    const USAGE: &str = "Usage: vorda db update [--ecosystem NAME]... [--from DIR] [--delta] [--json]\n       vorda db status [--json]\n\nupdate downloads OSV per-ecosystem exports (all.zip), the CISA KEV list and FIRST's daily EPSS scores to build the local offline advisory database (VORDA_ADVISORY_DB_DIR, default ~/.cache/vorda/advisory-db). OSV exports carry no completeness marker, so update replaces an index only when readable and large enough: it keeps the current index if an export has fewer than 90% of the most entries a clean index has held, or under about half of a complete export for its ecosystem (VORDA_ADVISORY_DB_MIN_ENTRIES overrides this for a small private mirror). --from reads DIR/<Ecosystem>/all.zip, DIR/kev.json and DIR/epss_scores-current.csv.gz instead of downloading; their age is the files' modification time. --delta downloads only advisories changed in OSV since the last update and applies them to the current index in place; it refreshes the KEV list but leaves the EPSS scores, which FIRST publishes once a day. It reads OSV's modified_id.csv change lists, or DIR/<Ecosystem>/modified_id.csv and DIR/<Ecosystem>/<ID>.json with --from. If an index cannot be updated this way, its line reads `needs-full` and the index stays unchanged. Scans still measure index age from the last full export. Ecosystems: npm, PyPI, crates.io, Go, RubyGems, Packagist, NuGet, Maven, GitHub Actions (default: all; quote a name with a space). update exits 2 unless every line is `updated`, `applied` or `unchanged`; it also exits 2 if the copy just loaded is already older than the VORDA_ADVISORY_DB_MAX_AGE_HOURS limit (default 72; that line reads `updated-stale`). status shows what `scan --offline-db` (default scan) would use and exits 2 unless every line is ready; an index older than that limit is not used.";
    let action = rest.first().map(String::as_str);
    if !matches!(action, Some("update" | "status")) {
        if rest.is_empty() || rest[0] == "--help" || rest[0] == "-h" {
            outln(format_args!("{USAGE}"))?;
            return Ok(0);
        }
        let action = format!("{:?}", rest[0]);
        return Err(Error::usage(format!(
            "unrecognized db action {action}; use update or status (see vorda db --help)"
        )));
    }
    let (mut ecosystems, mut from, mut as_json, mut delta) = (Vec::new(), None, false, false);
    let mut iter = rest[1..].iter();
    while let Some(arg) = iter.next() {
        let mut value = || {
            iter.next()
                .filter(|value| !value.starts_with("--") && !matches!(value.as_str(), "-h" | "-V"))
                .ok_or_else(|| Error::usage(format!("{arg} requires a value")))
        };
        match arg.as_str() {
            "--ecosystem" if action == Some("update") => ecosystems.push(value()?.clone()),
            "--from" if action == Some("update") => from = Some(PathBuf::from(value()?)),
            "--delta" if action == Some("update") => delta = true,
            "--json" => as_json = true,
            "--help" | "-h" => {
                outln(format_args!("{USAGE}"))?;
                return Ok(0);
            }
            _ => return Err(Error::usage(format!("unrecognized db argument: {arg}"))),
        }
    }
    // A person at a terminal sees each source as it loads and a one-line verdict; scripts and
    // pipes get the same lines as always.
    let live = !as_json && std::io::stdout().is_terminal();
    let started = Instant::now();
    let (lines, ok_words) = if action == Some("update") {
        (
            if live {
                db_update_live(&ecosystems, from.as_deref(), delta)?
            } else {
                scanner::osvdb::update(&ecosystems, from.as_deref(), delta)?
            },
            &["updated", "applied", "unchanged"][..],
        )
    } else {
        (scanner::osvdb::status(), &["ready"][..])
    };
    let ok = lines.iter().all(|l| {
        ok_words
            .iter()
            .any(|w| l["outcome"] == *w || l["state"] == *w)
    });
    if live {
        let text = if action == Some("update") {
            db_update_verdict(&lines, ok, delta, started.elapsed().as_secs_f64())
        } else {
            db_status_text(&lines, ok)
        };
        emit(&text)?;
    } else if as_json {
        emit(&format!("{}\n", serde_json::to_string_pretty(&lines)?))?;
    } else {
        let mut out = String::new();
        for l in &lines {
            let word = l["outcome"].as_str().or(l["state"].as_str()).unwrap_or("");
            out.push_str(&match l["error"].as_str() {
                Some(e) => format!("{}: {word}: {e}\n", string_of(&l["ecosystem"])),
                None => format!(
                    "{}: {word}, fetched {} from {}{}\n",
                    string_of(&l["ecosystem"]),
                    // Delta lines carry no fetch time, only how far changes were applied.
                    l["fetched_at"]
                        .as_str()
                        .or(l["changes_applied_through"].as_str())
                        .unwrap_or(""),
                    string_of(&l["source_url"]),
                    l["records"]
                        .as_u64()
                        .map(|n| {
                            let unit = if l["ecosystem"] == "EPSS" {
                                "scores"
                            } else {
                                "advisories"
                            };
                            format!(", {n} {unit}")
                        })
                        .unwrap_or_default()
                ),
            });
        }
        emit(&out)?;
    }
    Ok(if ok { 0 } else { 2 })
}

/// Width of the source-name column in the terminal view of `db update` and `db status`.
const DB_NAME: usize = 16;

/// Setup's last line at a terminal: where to see the results, unless the scan's own "Next
/// steps" has just named the dashboard (a scan with findings exits 3).
fn setup_done(code: i32, dashboard: Option<String>) -> String {
    let done = match code {
        0 | 3 => "Setup complete.".to_string(),
        _ => format!("Setup saved your choices, but the first scan is not a clean result (exit {code}):\nsee what it could not check above."),
    };
    match dashboard {
        Some(command) if matches!(code, 0) => {
            format!("\n{done} See the results in your browser: {command}")
        }
        Some(command) if code != 3 => {
            format!("\n{done}\nSee the results in your browser: {command}")
        }
        _ => format!("\n{done}"),
    }
}

/// True for a source's status error that means its file was never downloaded, as opposed to
/// one that is too old, unreadable or half written.
fn db_missing(error: &str) -> bool {
    error.starts_with("no local advisory database for ")
        || error.contains(" is not in the local advisory database;")
        || error.contains(" are not in the local advisory database;")
}

/// `db update` at a terminal: a heading, then one row per source that says it is loading and
/// is replaced by what it loaded, so a download of a minute or more is never silent.
fn db_update_live(ecosystems: &[String], from: Option<&Path>, delta: bool) -> Result<Vec<Value>> {
    let painted = color_from(true, std::env::var_os("NO_COLOR"), std::env::var_os("TERM"));
    let folder = home_relative(&scanner::osvdb::root());
    let (heading, doing) = match (from, delta) {
        (Some(dir), _) => (
            format!(
                "Loading advisories from {} into {folder}",
                home_relative(dir)
            ),
            "loading…",
        ),
        (None, true) => (
            format!("Downloading the latest advisory changes into {folder}"),
            "checking for changes…",
        ),
        (None, false) if ecosystems.is_empty() => (
            format!("Downloading advisories into {folder} (about 310 MB)"),
            "downloading…",
        ),
        (None, false) => (
            format!("Downloading advisories into {folder}"),
            "downloading…",
        ),
    };
    emit(&format!("{heading}\n"))?;
    let mut began = Instant::now();
    let mut waiting = 0;
    // While a source loads, a second thread rewrites its row each second with the time so far.
    let mut ticker: Option<(Arc<AtomicBool>, std::thread::JoinHandle<()>)> = None;
    let result = scanner::osvdb::update_with(ecosystems, from, delta, &mut |step| match step {
        scanner::osvdb::Step::Start(name) => {
            began = Instant::now();
            let text = format!("    {:<DB_NAME$}{doing}", shown(name));
            waiting = text.chars().count();
            let stop = Arc::new(AtomicBool::new(false));
            let stopped = stop.clone();
            let handle = std::thread::spawn(move || {
                let began = Instant::now();
                let mut out = std::io::stdout();
                let _ = write!(out, "{text}").and_then(|()| out.flush());
                loop {
                    std::thread::park_timeout(std::time::Duration::from_secs(1));
                    if stopped.load(Ordering::Relaxed) {
                        break;
                    }
                    let seconds = began.elapsed().as_secs();
                    if seconds >= 2 {
                        let _ = write!(out, "\r{text} {seconds} s").and_then(|()| out.flush());
                    }
                }
            });
            ticker = Some((stop, handle));
        }
        scanner::osvdb::Step::Done(line) => {
            if let Some((stop, handle)) = ticker.take() {
                stop.store(true, Ordering::Relaxed);
                handle.thread().unpark();
                let _ = handle.join();
            }
            let seconds = began.elapsed().as_secs_f64();
            let (ok, rest) = db_update_row(line, seconds);
            // The row overwrites the loading text and its time so far; pad it if it is shorter.
            let shown = waiting + format!(" {} s", seconds as u64).len();
            let pad = shown.saturating_sub(4 + rest.chars().count());
            let _ = emit(&format!("\r  {} {rest}{:pad$}\n", db_mark(ok, painted), ""));
        }
    });
    if let Some((stop, handle)) = ticker.take() {
        stop.store(true, Ordering::Relaxed);
        handle.thread().unpark();
        let _ = handle.join();
        emit("\n")?;
    }
    result
}

/// `✓` or `✗` before a database row, green or red when `color`; the mark is the same either way.
fn db_mark(ok: bool, color: bool) -> String {
    let (mark, code) = if ok { ("✓", "32") } else { ("✗", "31") };
    if color {
        format!("\x1b[{code}m{mark}\x1b[0m")
    } else {
        mark.to_string()
    }
}

/// What one source holds, numbers aligned: "232,914 advisories", "419,565 scores".
fn db_holds(line: &Value) -> String {
    let n = line["records"].as_u64();
    let count = |one: &str, many: &str| {
        n.map(|n| {
            let number = crate::surfaces::dashboard::views::grouped(n as usize);
            format!("{number:>7} {}", if n == 1 { one } else { many })
        })
    };
    match line["ecosystem"].as_str() {
        Some("KEV") => "known-exploited list".into(),
        Some("EPSS") => count("score", "scores").unwrap_or_else(|| "exploit scores".into()),
        _ => count("advisory", "advisories").unwrap_or_default(),
    }
}

/// One finished source of `db update` as a terminal row, less its mark: whether it is good, and
/// the source name followed by what it loaded and how long that took, or what went wrong.
fn db_update_row(line: &Value, seconds: f64) -> (bool, String) {
    let name = shown(string_of(&line["ecosystem"]));
    let error = shown(string_of(&line["error"]));
    let took = format!("{seconds:>5.1} s");
    let outcome = string_of(&line["outcome"]);
    let what = match outcome {
        "updated" => format!("{:<22}{took}", db_holds(line)),
        "applied" => format!("{:<22}{took}  latest changes applied", db_holds(line)),
        "unchanged" => format!("{:<22}already up to date", db_holds(line)),
        "needs-full" => "needs a full download: run vorda db update without --delta".into(),
        "kept-previous" => format!("not updated: {error}"),
        _ if error.is_empty() => shown(outcome),
        "unreadable" => format!("unreadable: {error}"),
        _ => error,
    };
    (
        matches!(outcome, "updated" | "applied" | "unchanged"),
        format!("{name:<DB_NAME$}{what}"),
    )
}

/// The last line of `db update` at a terminal: ready with how many advisories, or which sources
/// did not update.
fn db_update_verdict(lines: &[Value], ok: bool, delta: bool, seconds: f64) -> String {
    if !ok {
        let failed: Vec<String> = lines
            .iter()
            .filter(|l| {
                !matches!(
                    l["outcome"].as_str(),
                    Some("updated" | "applied" | "unchanged")
                )
            })
            .map(|l| shown(string_of(&l["ecosystem"])))
            .collect();
        return format!(
            "Advisory database update incomplete: {} did not update (see above).\n",
            and_list(&failed)
        );
    }
    let osv: Vec<&Value> = lines
        .iter()
        .filter(|l| !matches!(l["ecosystem"].as_str(), Some("KEV" | "EPSS")))
        .collect();
    let total: u64 = osv.iter().filter_map(|l| l["records"].as_u64()).sum();
    let scope = match osv.as_slice() {
        [one] => shown(string_of(&one["ecosystem"])),
        many => format!("{} ecosystems", many.len()),
    };
    let advisories = format!(
        "{} {} for {scope}",
        crate::surfaces::dashboard::views::grouped(total as usize),
        if total == 1 { "advisory" } else { "advisories" }
    );
    if delta && osv.iter().all(|l| l["outcome"] == "unchanged") {
        return format!("Advisory database was already up to date: {advisories}.\n");
    }
    let took = if seconds < 10.0 {
        format!("{seconds:.1} s")
    } else {
        format!("{seconds:.0} s")
    };
    format!("Advisory database ready: {advisories} ({took}).\n")
}

/// `db status` at a terminal: one verdict line, then each source with what it holds and when it
/// was last updated, or why a scan cannot use it.
fn db_status_text(lines: &[Value], ok: bool) -> String {
    let folder = home_relative(&scanner::osvdb::root());
    // Only a database with no file at all is "not downloaded"; one that is too old, unreadable
    // or half written lists each source with what is wrong.
    if lines.iter().all(|l| db_missing(string_of(&l["error"]))) {
        return format!(
            "Advisory database: not downloaded yet ({folder}).\nRun vorda db update to download it (about 310 MB), or vorda setup to choose online advisories.\n"
        );
    }
    let painted = color_from(true, std::env::var_os("NO_COLOR"), std::env::var_os("TERM"));
    let mut out = format!(
        "Advisory database: {} ({folder})\n",
        if ok { "ready" } else { "not ready" }
    );
    for l in lines {
        let ready = l["state"] == "ready";
        let rest = if ready {
            let at = l["changes_applied_through"]
                .as_str()
                .or(l["fetched_at"].as_str())
                .map(|at| match scanner::osvdelta::time_key(at) {
                    Some(key) => {
                        let hours = (scanner::now() - scanner::osvdelta::seconds(&key)) / 3600.0;
                        format!("updated {} ago", scanner::osvdb::duration(hours.max(0.0)))
                    }
                    None => format!("updated {at}"),
                })
                .unwrap_or_default();
            format!("{:<22}{}", db_holds(l), shown(&at))
        } else {
            // The last line says what to run; each row says only what is wrong.
            let error = string_of(&l["error"]);
            match db_missing(error) {
                true => "not downloaded".to_string(),
                false => shown(error.trim_end_matches("; run `vorda db update`")),
            }
        };
        out.push_str(&format!(
            "  {} {:<DB_NAME$}{rest}\n",
            db_mark(ready, painted),
            shown(string_of(&l["ecosystem"]))
        ));
    }
    if !ok {
        out.push_str(
            "Scans report the sources marked ✗ as unknown. Run vorda db update to fix them.\n",
        );
    }
    out
}

/// A path as a person would type it: under the home folder as `~/...` (not on Windows).
fn home_relative(path: &Path) -> String {
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty() && !cfg!(windows))
        .map(PathBuf::from);
    shown(
        &match home.as_ref().and_then(|h| path.strip_prefix(h).ok()) {
            Some(rest) if rest.as_os_str().is_empty() => "~".to_string(),
            Some(rest) => format!("~/{}", rest.display()),
            None => path.display().to_string(),
        },
    )
}

/// "a", "a and b", "a, b and c".
fn and_list(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [head @ .., last] => format!("{} and {last}", head.join(", ")),
    }
}

fn string_of(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}

/// Print to stdout; a reader that closed the pipe early (`vorda scan | head`) is not an error.
pub(crate) fn emit(text: &str) -> Result<()> {
    use std::io::Write;
    match std::io::stdout().lock().write_all(text.as_bytes()) {
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        other => Ok(other?),
    }
}

/// `println!` that, like `emit`, treats a closed pipe as the end of output.
pub(crate) fn outln(text: std::fmt::Arguments) -> Result<()> {
    emit(&format!("{text}\n"))
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// `n` with thousands separators, as a terminal summary writes counts.
fn grouped(n: u64) -> String {
    crate::surfaces::dashboard::views::grouped(usize::try_from(n).unwrap_or(usize::MAX))
}

/// `n` with thousands separators and the noun that fits it.
fn counted(n: u64, one: &str, many: &str) -> String {
    format!("{} {}", grouped(n), if n == 1 { one } else { many })
}

/// Finding priority levels, most urgent first (`priority.level` in the JSON).
const LEVELS: [&str; 4] = ["critical", "high", "medium", "low"];
const UNRATED: &str = "unrated";
const DEV_ONLY: &str = "dev-only";
const COPY_VULNERABLE_INCOMPLETE: &str = "The listed findings are real (exit 3), but some files or entries failed or were not checked (listed below); more findings may exist in what was not checked.\n";
const COPY_NOTHING_TO_SCAN: &str = "Nothing to scan: no recognized dependency files found, so the result is no-known-findings (exit 0). Add a supported lockfile or pinned requirements.txt, or run `vorda scan --os-packages` to check installed OS packages.";
const COPY_CLEAN_WITH_GAPS: &str = "Not a clean result (exit 2): checked packages had no known findings, but the skipped files or entries listed below could hold a vulnerable package; fix what is listed, or leave a folder or file out on purpose with --exclude PATH.\n";
const COPY_NOT_CHECKED: &str = "Not checked";
/// What a terminal summary says in place of the lines above, and its headings for what a scan
/// did not fully check, in the order they print: failures, then what was read only in part,
/// then what was skipped, then what Vorda does not assess by design.
const COPY_TTY_VULNERABLE_INCOMPLETE: &str =
    "Some files or entries were not fully checked (listed below), so there may be more findings.\n";
const COPY_TTY_INCOMPLETE: &str =
    "Not a clean result (exit 2): some files or lookups could not be checked (listed below).\n";
const COPY_TTY_OFFLINE: &str = "Not a clean result (exit 2): --offline lists packages without looking up advisories. Drop --offline to check them against the local database.\n";
const COPY_TTY_CLEAN_WITH_GAPS: &str = "Not a clean result (exit 2): no known vulnerabilities in the packages checked, but some files or entries were not fully checked (listed below).\nFix what is listed, or leave a path out on purpose with --exclude PATH.\n";
const COPY_ERRORS: &str = "Errors";
const COPY_PARTLY_CHECKED: &str = "Partly checked";
const COPY_TTY_NOT_ASSESSED: &str = "Not assessed, by design";
/// A network-only source in an offline scan, in place of its URL.
const COPY_NEEDS_ONLINE: &str = "needs the network; --online checks it";
/// An ecosystem the offline database does not cover.
const COPY_NO_OFFLINE_DATA: &str = "no offline advisory data; --online checks these";
const COPY_TTY_MACHINE: &str = "Machine scan: OS packages, tools, browsers{apps} and projects under {home}{skipped}. To scan one project, run vorda scan PATH.\n";
const COPY_MACHINE: &str = "Machine scan: OS packages, tools, browsers, installed apps (Windows only), and projects under {home} (skipped folders: {n}). To scan one project, run vorda scan PATH.\n";
const COPY_NO_HOME: &str = "Cannot find a home folder (HOME, or USERPROFILE on Windows, is unset or empty), so nothing was scanned. Run vorda scan PATH to scan one project.";
const COPY_NOT_ASSESSED: &str = "Not assessed by design; does not make the scan unknown";
const COPY_EXCLUDED: &str = "Excluded:";
/// `vorda scan --help`; `{ubuntu}` is the Ubuntu experimental note, wrapped.
const SCAN_HELP: &str = "Usage: vorda scan [PATH ...] [options]

Check for known vulnerabilities. With no PATH, checks this machine: OS packages,
tools, browsers, installed apps (Windows only) and project lockfiles under your
home folder (skipping caches, toolchains, downloads, app data and trash). With
PATHs, checks only those folders or lockfiles. Prints a short summary; --json
prints the full result with the same exit code.

What to check:
  PATH ...                 Folders or lockfiles to check (same as --root PATH)
  --root DIR               A folder to check (repeatable)
  --os-packages            Installed OS packages (experimental on Ubuntu)
  --tools                  Tools found on PATH
  --browsers               Browser builds in Puppeteer and Playwright caches
  --installed-apps         Registered apps (Windows only)
  --installed-root PATH    An app metadata file or .app bundle (repeatable)
  --oci ARCHIVE            A local OCI image archive, read without running it
  --inventory-file FILE    A saved read-only JSON package inventory
  --exclude PATH           Leave a folder or file out on purpose (repeatable);
                           excluded paths are listed and not checked, and the
                           scan is saved apart from full scans

Advisories (default: --offline-db, or the mode saved by vorda setup):
  --offline-db             Local advisory database; nothing leaves this machine
  --online                 Ask OSV.dev this once (sends package names, versions)
  --offline                No lookups: list packages; always unknown (exit 2)

Output and alerts:
  --format FORMAT          Print text (default) or json (the full result)
  --json                   Same as --format json
  --scheduled              Unattended: a tool missing from PATH stays unknown
  --allow-dev-only         Exit 0, not 3, when every finding is likely dev-only
  --webhook URL            Send an alert to your own endpoint
  --ntfy URL               Send an alert to your own ntfy topic
  --desktop                Show a desktop notification

Examples:
  vorda scan                    Check this machine
  vorda scan .                  Check the project in this folder
  vorda scan . --online         Check it with OSV.dev, not the local database
  vorda scan --oci image.tar    Check a saved container image
  vorda scan . --json           The full result, for scripts and agents

Mode precedence: flags, then VORDA_ADVISORIES, then config.json, then
--offline-db. With no local database yet, a terminal offers to download it or
scan online once; other runs exit 2 and never fall back to the network.

--os-packages on Ubuntu (host or --oci image) is experimental: {ubuntu}

Exit codes: 0 no known findings, 3 vulnerable, 2 not a clean result (unknown or
incomplete), 64 usage error.
Details:
  https://github.com/Ken-Jee/vorda/blob/main/docs/cli.md#vorda-scan-vorda-check";
/// `vorda scan --help`, or `vorda check --help` when `command` is check.
fn scan_help(command: &str) -> String {
    let help = SCAN_HELP.replace(
        "{ubuntu}",
        &wrapped(
            UBUNTU_EXPERIMENTAL,
            80,
            "--os-packages on Ubuntu (host or --oci image) is experimental: ".len(),
        ),
    );
    match command {
        // `check` takes `--allow-dev-only` too; its help, already near the length a terminal
        // shows at once, leaves the line out.
        "check" => check_help(&help.replace(ALLOW_DEV_ONLY_HELP, "")),
        _ => help,
    }
}

/// The `--allow-dev-only` row of `vorda scan --help`.
const ALLOW_DEV_ONLY_HELP: &str =
    "  --allow-dev-only         Exit 0, not 3, when every finding is likely dev-only\n";

/// `vorda check --help` from `scan`, the scan help: the command renamed (example descriptions
/// keep their column), check's own options before the examples and its example after them.
fn check_help(scan: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    for line in scan.lines() {
        let renamed = line.replace("vorda scan", "vorda check");
        // An example row: one padding space goes, so its description stays in its column.
        match (line.starts_with("  vorda scan"), renamed.find("   ")) {
            (true, Some(gap)) => {
                let mut row = renamed.clone();
                row.remove(gap);
                lines.push(row);
            }
            _ => lines.push(renamed),
        }
    }
    let mut help = lines.join("\n");
    let at = help.find("\n\nExamples:").unwrap_or(help.len());
    help.insert_str(at, CHECK_HELP);
    let examples = help.find("\nExamples:").unwrap_or(0);
    let end = help[examples..]
        .find("\n\n")
        .map_or(help.len(), |end| examples + end);
    help.insert_str(end, CHECK_EXAMPLE);
    help
}

/// The options only `vorda check` takes, shown before the examples in `vorda check --help`.
const CHECK_HELP: &str = "

Scheduled runs (check only):
  --new-advisories         Update the database with OSV's latest changes, then
                           check only the packages they name against the
                           inventory the last full check saved
  --from DIR               Read --new-advisories changes from a mirror folder";

/// The example only `vorda check --help` shows, after the scan examples.
const CHECK_EXAMPLE: &str = "
  vorda check --new-advisories
                                Check the last inventory against OSV's newest
                                changes";

const COPY_EXCLUDE_MISSED: &str = "--exclude {path} was not reached (it does not exist or is not under a scanned root), so nothing was left out; the path is not listed as excluded and the scan is saved as a full scan.";
const COPY_LINKED_SKIPPED: &str = "Skipped {n} symlinked folders because each points to a folder already inside the scan and read there, so nothing was missed (see \"warnings\" in --json output for the full list).";
const COPY_DEV_ONLY_ALLOWED_ONE: &str = "The finding is in a likely dev-only package, so --allow-dev-only kept it out of the exit code.";
const COPY_DEV_ONLY_ALLOWED: &str = "All {n} findings are in likely dev-only packages, so --allow-dev-only kept them out of the exit code.";
const COPY_TEST_DATA_SKIPPED: &str = "{n} files in test, example or benchmark folders were not checked and did not make the scan unknown (see \"warnings\" in --json output for the full list; scan the folder with --root to check it strictly).";

/// The default scan output: a few lines a person can act on. `--json` has the rest. This is
/// what redirected output reads; a terminal gets `summary_for` with a `Terminal`.
/// What `scan`, `check` or `inventory` arguments ask for, read without doing any of it.
struct ScanArgs {
    options: ScanOptions,
    new_advisories: bool,
    from: Option<PathBuf>,
    format: String,
    /// `--help` came before anything that could not be read.
    help: bool,
    /// `--allow-dev-only`: findings that are all likely dev-only do not set exit 3.
    allow_dev_only: bool,
}

/// The exit code of `scan` and `check`: 2 unknown, 3 findings, 0 otherwise. With
/// `--allow-dev-only`, findings that are all likely dev-only (test, example, fixture, benchmark
/// and corpus folders) are still listed but leave the code 0, or 2 when anything went unchecked.
fn scan_exit(result: &Value, allow_dev_only: bool) -> i32 {
    let findings = array(&result["findings"]);
    let dev_only = |f: &Value| f["package"]["scope"] == "likely-dev-only";
    if result["status"] == "unknown" {
        2
    } else if findings.is_empty() {
        0
    } else if !allow_dev_only || !findings.iter().all(dev_only) {
        3
    } else if !array(&result["errors"]).is_empty() || !array(&result["delivery_errors"]).is_empty()
    {
        // Without the findings, the status would be unknown (see `check`), and a failed alert
        // is never a pass.
        2
    } else {
        0
    }
}

/// The arguments after `vorda scan`, `check` or `inventory`, as those commands read them.
fn scan_args(command: &str, rest: &[String]) -> Result<ScanArgs> {
    let mut options = ScanOptions::default();
    let (mut new_advisories, mut from, mut help, mut allow_dev_only) = (false, None, false, false);
    // `--format text` was given, which `--json` contradicts.
    let mut text = false;
    let mut format = if command == "inventory" {
        "json"
    } else {
        "summary"
    }
    .to_string();
    let mut iter = rest.iter();
    while let Some(arg) = iter.next() {
        let mut value = || {
            iter.next()
                .filter(|value| !value.starts_with("--") && !matches!(value.as_str(), "-h" | "-V"))
                .ok_or_else(|| Error::usage(format!("{arg} requires a value")))
        };
        match arg.as_str() {
            "--root" => options.inventory.roots.push(PathBuf::from(value()?)),
            "--exclude" if command != "inventory" => options
                .inventory
                .exclude
                .push(input::absolute(Path::new(value()?))?),
            "--os-packages" => options.inventory.os_packages = true,
            "--tools" => options.inventory.tools = true,
            "--browsers" => options.inventory.browsers = true,
            "--installed-apps" => options.inventory.installed_apps = true,
            "--installed-root" => options
                .inventory
                .installed_roots
                .push(PathBuf::from(value()?)),
            "--oci" => options.inventory.oci = Some(input::absolute(Path::new(value()?))?),
            "--format" if command == "inventory" => {
                format = value()?.clone();
                if !["json", "cyclonedx", "spdx"].contains(&format.as_str()) {
                    return Err(Error::usage("invalid inventory format"));
                }
            }
            "--scheduled" if command != "inventory" => options.inventory.scheduled = true,
            "--allow-dev-only" if command != "inventory" => allow_dev_only = true,
            "--offline" if command != "inventory" => options.offline = true,
            "--offline-db" | "--online" if command != "inventory" => {
                let choice = Some(arg == "--offline-db");
                if options.offline_db.is_some_and(|c| Some(c) != choice) {
                    return Err(Error::usage("--offline-db and --online cannot be combined"));
                }
                options.offline_db = choice;
            }
            "--inventory-file" if command != "inventory" => {
                options.inventory_file = Some(PathBuf::from(value()?))
            }
            "--webhook" | "--ntfy" if command != "inventory" => {
                let url = value()?.clone();
                if crate::delivery::endpoint_url(&url).is_none() {
                    return Err(Error::usage(format!(
                        "{arg} needs an http:// or https:// URL with a host"
                    )));
                }
                if arg == "--webhook" {
                    options.webhook = Some(url);
                } else {
                    options.ntfy = Some(url);
                }
            }
            "--desktop" if command != "inventory" => options.desktop = true,
            "--new-advisories" if command == "check" => new_advisories = true,
            "--from" if command == "check" => from = Some(PathBuf::from(value()?)),
            "--json" if command != "inventory" => format = "json".to_string(),
            "--format" => match value()?.as_str() {
                "json" => format = "json".to_string(),
                "text" => text = true,
                other => {
                    return Err(Error::usage(format!(
                        "{command} --format takes text or json, not {other}"
                    )))
                }
            },
            "--help" | "-h" => {
                help = true;
                break;
            }
            _ if !arg.starts_with('-') && command != "inventory" => {
                options.inventory.roots.push(PathBuf::from(arg))
            }
            _ if !arg.starts_with('-') => {
                return Err(Error::usage(format!(
                    "unrecognized {command} argument: {arg} (to scan it, pass --root {arg})"
                )))
            }
            _ => {
                return Err(Error::usage(format!(
                    "unrecognized {command} argument: {arg}"
                )))
            }
        }
    }
    if allow_dev_only && (new_advisories || from.is_some()) && !help {
        return Err(Error::usage(
            "--allow-dev-only cannot be combined with --new-advisories or --from",
        ));
    }
    if text && format == "json" && !help {
        return Err(Error::usage(
            "--format text cannot be combined with --json or --format json",
        ));
    }
    Ok(ScanArgs {
        options,
        new_advisories,
        from,
        format,
        help,
        allow_dev_only,
    })
}

pub(crate) fn summary(command: &str, result: &Value) -> String {
    summary_for(command, result, None)
}

/// What only a summary printed to a terminal adds: color, one verified upgrade per package and
/// next steps that are this scan's own commands. Redirected output stays as it always was, for
/// the scripts that read it.
pub(crate) struct Terminal<'a> {
    pub(crate) color: bool,
    /// The terminal's columns, when it says, for breaking long rows to fit.
    pub(crate) width: Option<usize>,
    /// The command that opens these findings in the dashboard, when it can be shown on one line.
    dashboard: Option<String>,
    /// The command that prints this scan's full result as JSON, likewise.
    again: Option<String>,
    /// Every advisory entry the offline database lists for a package (see
    /// `osvdb::package_index`), when this process's scan read them all.
    index: &'a dyn Fn(&Value) -> Option<scanner::osvdb::Entries>,
}

impl Terminal<'static> {
    /// For stdout, with the state folder a suggested command names (None for the default one;
    /// Err when it cannot be named, so no command is suggested) and `again`, the words of the
    /// command that reruns this scan with `--json`, when rerunning it means anything.
    pub(crate) fn new(
        state: std::result::Result<Option<&str>, &()>,
        again: Option<Vec<String>>,
    ) -> Self {
        let vorda = |rest: &[String]| {
            let state = state.ok()?;
            let mut words = vec!["vorda".to_string()];
            if let Some(state) = state {
                words.extend(["--state".to_string(), state.to_string()]);
            }
            words.extend_from_slice(rest);
            command_line(&words, cfg!(windows))
        };
        Terminal {
            color: color_from(true, std::env::var_os("NO_COLOR"), std::env::var_os("TERM")),
            width: columns(),
            dashboard: vorda(&["dashboard".to_string()]),
            again: again.and_then(|words| vorda(&words)),
            index: &package_index,
        }
    }
}

/// The width of the terminal stdout writes to, when it says.
#[cfg(unix)]
fn columns() -> Option<usize> {
    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    // SAFETY: TIOCGWINSZ writes one winsize into `size` and touches nothing else.
    let ok = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut size) } == 0;
    (ok && size.ws_col > 0).then_some(usize::from(size.ws_col))
}

#[cfg(not(unix))]
fn columns() -> Option<usize> {
    None
}

/// Every advisory entry this process's offline scan read for a finding's package.
fn package_index(package: &Value) -> Option<scanner::osvdb::Entries> {
    let ecosystem = package["ecosystem"].as_str()?;
    let name = package["source_name"]
        .as_str()
        .or(package["name"].as_str())?;
    scanner::osvdb::package_index(ecosystem, name)
}

/// `summary`, or with `terminal` the version for a person at a terminal.
pub(crate) fn summary_for(command: &str, result: &Value, terminal: Option<&Terminal>) -> String {
    let color = terminal.is_some_and(|t| t.color);
    let paint = |code: &str, text: &str| match color {
        true => format!("\x1b[{code}m{text}\x1b[0m"),
        false => text.to_string(),
    };
    let findings = array(&result["findings"]);
    // A failed delivery alone makes the result unknown, so the summary names it too.
    let mut errors = array(&result["errors"]);
    errors.extend(array(&result["delivery_errors"]).into_iter().map(|e| {
        json!({"source": format!("delivery to {}", e["channel"].as_str().unwrap_or("?")), "error": e["error"]})
    }));
    let found = array(&result["packages"]).len();
    let unchecked: Vec<(&String, u64)> = result["ecosystems"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(e, c)| Some((e, c["not_assessed"].as_u64().filter(|n| *n > 0)?)))
        .collect();
    let counts = &result["coverage_evidence"]["counts"];
    let unassessed = counts["not_assessed"]
        .as_u64()
        .unwrap_or_else(|| unchecked.iter().map(|(_, n)| n).sum());
    let assessed = counts["assessed"]
        .as_u64()
        .unwrap_or_else(|| (found as u64).saturating_sub(unassessed));
    let failed = counts["failed"].as_u64().unwrap_or(0);
    let checked = match (unassessed, terminal) {
        (_, Some(_)) if failed > 0 => format!(
            "{} of {} checked, {} failed",
            grouped(assessed),
            counted(found as u64, "package", "packages"),
            grouped(failed),
        ),
        (_, None) if failed > 0 => {
            let mut line = format!(
                "{assessed} of {} checked, {failed} failed",
                plural(found, "package", "packages")
            );
            if unassessed > 0 {
                line.push_str(&format!(", {unassessed} not assessed"));
            }
            line
        }
        (0, _) => format!("{} checked", plural(found, "package", "packages")),
        // At a terminal the "Not assessed" line below says how many and which.
        (_, Some(_)) => format!(
            "{} of {} packages checked",
            grouped(assessed),
            grouped(found as u64)
        ),
        (n, None) => format!(
            "{assessed} of {} checked, {n} not assessed",
            plural(found, "package", "packages")
        ),
    };
    let cwd = std::env::current_dir().unwrap_or_default();
    // One line per package version, however many lockfiles list it. The key is the whole
    // package manager, name and version; the cut-short label is for display only.
    let mut groups: Vec<(String, String, Vec<String>, Vec<&Value>)> = Vec::new();
    for finding in &findings {
        let p = &finding["package"];
        // JSON-quoted parts, so no two different triples join to the same key.
        let key = json!([p["ecosystem"], p["name"], p["version"]]).to_string();
        let package = format!(
            "{} {}",
            clipped(p["name"].as_str().unwrap_or("?")),
            clipped(p["version"].as_str().unwrap_or("?"))
        );
        let path = Path::new(p["path"].as_str().unwrap_or("?"));
        let path = shown(
            &path
                .strip_prefix(&cwd)
                .unwrap_or(path)
                .display()
                .to_string(),
        );
        match groups.iter_mut().find(|(k, ..)| *k == key) {
            Some((_, _, paths, group)) => {
                if !paths.contains(&path) {
                    paths.push(path);
                }
                group.push(finding);
            }
            None => groups.push((key, package, vec![path], vec![finding])),
        }
    }
    let level = |f: &Value| {
        LEVELS
            .iter()
            .position(|l| f["priority"]["level"] == *l)
            .unwrap_or(LEVELS.len())
    };
    let dev_only = |group: &[&Value]| {
        group
            .iter()
            .all(|f| f["package"]["scope"] == "likely-dev-only")
    };
    // Most urgent first: priority, then known exploited, then runtime before dev-only. The
    // name and key break ties, so every run prints the same lines.
    groups.sort_by_cached_key(|(key, package, _, group)| {
        (
            group.iter().map(|f| level(f)).min(),
            std::cmp::Reverse(group.iter().filter(|f| f["kev"] == true).count()),
            dev_only(group),
            package.clone(),
            key.clone(),
        )
    });
    for (_, _, paths, group) in &mut groups {
        paths.sort();
        group.sort_by(|a, b| a["advisory"].as_str().cmp(&b["advisory"].as_str()));
    }
    let (gaps, errors): (Vec<Value>, Vec<Value>) =
        errors.into_iter().partition(|e| e["not_covered"] == true);
    // At a terminal, a known limit of what Vorda reads (such as transitive dependencies
    // offline) is listed apart from files and lookups that failed.
    let (limits, errors): (Vec<Value>, Vec<Value>) = match terminal {
        Some(_) => errors
            .into_iter()
            .partition(|e| e["error"].as_str().is_some_and(is_limit)),
        None => (Vec::new(), errors),
    };
    // `--offline` looks nothing up, by design: at a terminal its "offline:" lookup errors are
    // the headline, not errors.
    let offline_error = |e: &Value| {
        e["error"]
            .as_str()
            .is_some_and(|t| t.starts_with("offline: "))
    };
    let inventory_only = terminal.is_some()
        && errors
            .iter()
            .any(|e| e["source"] == "osv" && offline_error(e));
    let errors: Vec<Value> = match inventory_only {
        true => errors.into_iter().filter(|e| !offline_error(e)).collect(),
        false => errors,
    };
    let status = result["status"].as_str().unwrap_or("unknown");
    // An experimental result says why its count can mislead: before the count when redirected,
    // below the result at a terminal, so the first line is the result itself.
    let experimental: String = strings(&result["experimental"])
        .iter()
        .map(|note| match terminal {
            Some(t) => fitted(&format!("Experimental: {note}"), t.width),
            None => format!("Experimental: {note}\n"),
        })
        .collect();
    let mut out = match terminal {
        Some(_) => String::new(),
        None => experimental.clone(),
    };
    let headline = match terminal {
        None => status.to_string(),
        // stderr says why, and the exit code stays 0: the status word would read as clean.
        Some(_) if status == "no-known-findings" && array(&result["packages"]).is_empty() => paint(
            "1",
            if array(&result["completed_paths"]).is_empty() {
                "nothing to scan"
            } else {
                "no packages found"
            },
        ),
        Some(_) => paint(
            match status {
                "vulnerable" => "1;31",
                "unknown" => "1;33",
                "no-known-findings" => "1;32",
                _ => "1",
            },
            status,
        ),
    };
    let checked = match inventory_only {
        true => format!(
            "{} found, none checked",
            plural(found, "package", "packages")
        ),
        false => checked,
    };
    out.push_str(&format!("Vorda {command}: {headline}, {checked}\n"));
    if result["machine"] == true {
        let skipped = array(&result["coverage_evidence"]["observations"])
            .iter()
            .filter(|e| e["kind"] == "skipped-folder")
            .count();
        let home = shown(
            &strings(&result["scan_roots"])
                .into_iter()
                .collect::<Vec<_>>()
                .join(", "),
        );
        out.push_str(&match terminal {
            None => COPY_MACHINE
                .replace("{home}", &home)
                .replace("{n}", &skipped.to_string()),
            Some(t) => fitted(
                &COPY_TTY_MACHINE
                    .replace(
                        "{apps}",
                        if cfg!(windows) {
                            ", installed apps"
                        } else {
                            ""
                        },
                    )
                    .replace("{home}", &home)
                    .replace(
                        "{skipped}",
                        &match skipped {
                            0 => String::new(),
                            n => format!(" ({} skipped)", counted(n as u64, "folder", "folders")),
                        },
                    ),
                t.width,
            ),
        });
    }
    if result["advisory_source"] == "offline-db" {
        out.push_str("Advisories: local offline database (no network).\n");
    }
    if !unchecked.is_empty() && terminal.is_some() {
        // Most packages first: the line is read for its biggest gap.
        let mut sorted = unchecked.clone();
        sorted.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        let list: Vec<_> = sorted
            .iter()
            .map(|(e, n)| format!("{} ({})", shown(e), grouped(*n)))
            .collect();
        let line = format!(
            "Not assessed ({}): {}.{}",
            counted(unassessed, "package", "packages"),
            list.join(", "),
            if result["advisory_source"] == "offline-db" {
                " --online checks ecosystems the offline database does not cover."
            } else {
                ""
            }
        );
        out.push_str(&fitted(&line, terminal.and_then(|t| t.width)));
    } else if !unchecked.is_empty() {
        let list: Vec<_> = unchecked
            .iter()
            .map(|(e, n)| format!("{e} ({n})"))
            .collect();
        out.push_str(&format!(
            "Not assessed: {}.{}\n",
            list.join(", "),
            if result["advisory_source"] == "offline-db" {
                " --online checks ecosystems the offline database does not cover."
            } else {
                ""
            }
        ));
    }
    let checked_any = assessed > 0;
    let skipped = result["coverage_evidence"]["skipped_files"]
        .as_u64()
        .unwrap_or(0);
    if skipped > 0 {
        let label = counted(skipped, "file", "files");
        out.push_str(&format!(
            "Partial coverage. {label} skipped. See warnings in --json for details.\n"
        ));
    } else if result["coverage_evidence"]["reason"] == "unverified-paths" {
        out.push_str("Partial coverage. Some previously scanned paths could not be verified.\n");
    }
    let partial = !gaps.is_empty() || !limits.is_empty();
    match status {
        _ if terminal.is_some() => match status {
            "unknown" if inventory_only => out.push_str(COPY_TTY_OFFLINE),
            "unknown" if errors.is_empty() && partial && checked_any => {
                out.push_str(COPY_TTY_CLEAN_WITH_GAPS)
            }
            "unknown" => out.push_str(COPY_TTY_INCOMPLETE),
            "vulnerable" if partial || !errors.is_empty() => {
                out.push_str(COPY_TTY_VULNERABLE_INCOMPLETE)
            }
            "no-known-findings" if checked_any => out.push_str(&format!(
                "No known vulnerabilities in the {} checked.\n",
                counted(assessed, "package", "packages")
            )),
            _ => {}
        },
        "unknown" if errors.is_empty() && !gaps.is_empty() && checked_any => {
            out.push_str(COPY_CLEAN_WITH_GAPS)
        }
        "unknown" => out.push_str(
            "The scan is incomplete, so this is not a clean result. Read the errors below.\n",
        ),
        "vulnerable" if !gaps.is_empty() || !errors.is_empty() => {
            out.push_str(COPY_VULNERABLE_INCOMPLETE)
        }
        // stderr says why nothing was checked.
        "no-known-findings" if !checked_any => {}
        "no-known-findings" => out.push_str("No known vulnerabilities in the packages checked.\n"),
        _ => {}
    }
    if !groups.is_empty() {
        let mut counts: Vec<String> = LEVELS
            .iter()
            .chain([&UNRATED])
            .enumerate()
            .filter_map(|(rank, word)| {
                let n = findings.iter().filter(|f| level(f) == rank).count();
                (n > 0).then(|| format!("{n} {word}"))
            })
            .collect();
        let dev = findings
            .iter()
            .filter(|f| f["package"]["scope"] == "likely-dev-only")
            .count();
        // Dev-only cuts across the severities, so a terminal sets it apart from their counts.
        let dev = match (dev, terminal) {
            (0, _) => String::new(),
            (n, None) => {
                counts.push(format!("{n} {DEV_ONLY}"));
                String::new()
            }
            (1, Some(_)) if findings.len() == 1 => format!("; {DEV_ONLY}"),
            (n, Some(_)) if n == findings.len() => format!("; all {DEV_ONLY}"),
            (n, Some(_)) => format!("; {n} of them {DEV_ONLY}"),
        };
        out.push_str(&format!(
            "{} in {} ({}{dev}):\n",
            plural(findings.len(), "finding", "findings"),
            plural(groups.len(), "package", "packages"),
            counts.join(", ")
        ));
    }
    for (_, package, paths, group) in groups.iter().take(8) {
        let tag = LEVELS
            .get(group.iter().map(|f| level(f)).min().unwrap_or(LEVELS.len()))
            .unwrap_or(&UNRATED);
        let mut advisories: Vec<&str> = Vec::new();
        let mut kev = 0;
        for f in group {
            let id = f["advisory"].as_str().unwrap_or("");
            if id.is_empty() || !advisories.contains(&id) {
                advisories.push(id);
                kev += usize::from(f["kev"] == true);
            }
        }
        let per_advisory: Vec<Vec<&str>> = group
            .iter()
            .map(|f| {
                f["fixed"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect()
            })
            .collect();
        let installed = &group[0]["package"];
        // Lowest first on the installed release line where the version scheme is known;
        // otherwise in advisory order, each in the feed's own order.
        let mut fixed = scanner::versions::upgrades(
            installed["ecosystem"].as_str().unwrap_or(""),
            installed["version"].as_str().unwrap_or(""),
            &per_advisory,
        )
        .filter(|up| !up.is_empty())
        .unwrap_or_default();
        if fixed.is_empty() {
            for v in per_advisory.iter().flatten() {
                if !fixed.contains(v) {
                    fixed.push(v);
                }
            }
        }
        let fixed: Vec<String> = fixed.into_iter().map(clipped).collect();
        let place = match paths.len() {
            1 => paths[0].clone(),
            n => format!("{} and {}", paths[0], plural(n - 1, "other", "others")),
        };
        let kev = match kev {
            0 => String::new(),
            n => format!(", {}", paint("1;31", &format!("{n} known exploited"))),
        };
        let advice = match terminal {
            Some(terminal) => upgrade(group, terminal.index),
            None => match fixed.len() {
                // The advisory's own title says what kind it is, such as unmaintained.
                0 => match group.iter().find_map(|f| f["summary"].as_str()) {
                    Some(text) if advisories.len() == 1 => {
                        format!("; no fixed version listed ({})", clipped(text))
                    }
                    _ => "; no fixed version listed".to_string(),
                },
                1..=3 => format!("; fixed in {}", shown(&fixed.join(", "))),
                _ => "; several fixed versions, see --json".to_string(),
            },
        };
        out.push_str(&format!(
            "  {} {package} ({place}): {}{kev}{advice}{}\n",
            paint(severity_color(tag), &format!("[{tag}]")),
            plural(advisories.len(), "advisory", "advisories"),
            if dev_only(group) {
                format!("; {DEV_ONLY}")
            } else {
                String::new()
            }
        ));
    }
    if groups.len() > 8 {
        out.push_str(&match terminal {
            None => format!("  ... and {} more packages\n", groups.len() - 8),
            Some(t) => format!(
                "  ... and {}{}\n",
                plural(groups.len() - 8, "more package", "more packages"),
                if t.dashboard.is_some() {
                    " (the dashboard below lists them all)"
                } else {
                    ""
                }
            ),
        });
    }
    if let Some(terminal) = terminal {
        out.push_str(&not_checked_rows(
            result,
            &errors,
            &limits,
            &gaps,
            &cwd,
            &paint,
            terminal.width,
        ));
    } else {
        let not_assessed: Vec<Value> = array(&result["not_assessed"])
            .iter()
            .map(|n| {
                let count = array(&n["packages"]).len();
                json!({"source":n["source"],"error":if count == 0 {
                    n["reason"].as_str().unwrap_or("").to_string()
                } else {
                    format!("{} ({})", n["reason"].as_str().unwrap_or(""), plural(count, "package", "packages"))
                }})
            })
            .collect();
        for (heading, list) in [
            (plural(errors.len(), "error", "errors"), &errors),
            (format!("{COPY_NOT_CHECKED} ({})", gaps.len()), &gaps),
            (
                format!("{COPY_NOT_ASSESSED} ({})", not_assessed.len()),
                &not_assessed,
            ),
        ] {
            if list.is_empty() {
                continue;
            }
            out.push_str(&format!("{heading}:\n"));
            for error in list.iter().take(3) {
                let text = match (error.as_str(), error["error"].as_str()) {
                    (Some(text), _) => text.to_string(),
                    (None, Some(text)) => match error["source"].as_str() {
                        Some(source) => format!("{source}: {text}"),
                        None => text.to_string(),
                    },
                    _ => error.to_string(),
                };
                out.push_str(&format!("  {}\n", shown(&text)));
            }
            if list.len() > 3 {
                out.push_str(&format!("  ... and {} more\n", list.len() - 3));
            }
        }
    }
    let excluded = strings(&result["excluded"]);
    if !excluded.is_empty() {
        let excluded: Vec<String> = excluded.iter().map(|p| shown(p)).collect();
        out.push_str(&format!("{COPY_EXCLUDED} {}\n", excluded.join(", ")));
    }
    if terminal.is_some() {
        out.push_str(&experimental);
    }
    let Some(terminal) = terminal else {
        if !findings.is_empty() {
            out.push_str("Findings saved locally: vorda dashboard (browser) or vorda mail list --reader NAME (JSON for scripts/AI agents; any label like claude, tracks what each read).\n");
        }
        out.push_str(&format!("Full result: vorda {command} --json\n"));
        return out;
    };
    // Only commands that run as shown for this scan, each on its own line to copy.
    let steps: Vec<(&str, &String)> = [
        ("Browse saved findings:", terminal.dashboard.as_ref()),
        ("Full result as JSON:", terminal.again.as_ref()),
    ]
    .into_iter()
    .filter_map(|(label, command)| Some((label, command?)))
    .filter(|(label, _)| !findings.is_empty() || label.starts_with("Full"))
    .collect();
    let width = steps
        .iter()
        .map(|(label, _)| label.len())
        .max()
        .unwrap_or(0)
        + 1;
    match steps.as_slice() {
        [] => {}
        [(label, command)] if findings.is_empty() => {
            out.push_str(&format!("{label} {command}\n"));
        }
        steps => {
            out.push_str(&format!("{}\n", paint("1", "Next steps:")));
            for (label, command) in steps {
                out.push_str(&format!("  {label:width$}{command}\n"));
            }
        }
    }
    out
}

/// What a terminal summary lists under its headings for what a scan did not fully check, each
/// with its count: `errors` that failed, `limits` of what Vorda reads, `gaps` it skipped, and
/// what it does not assess by design. Entries that say the same thing share a line.
fn not_checked_rows(
    result: &Value,
    errors: &[Value],
    limits: &[Value],
    gaps: &[Value],
    cwd: &Path,
    paint: &dyn Fn(&str, &str) -> String,
    width: Option<usize>,
) -> String {
    let not_assessed: Vec<Row> = array(&result["not_assessed"])
        .iter()
        .map(|n| {
            let source = n["source"].as_str().unwrap_or("");
            let reason = n["reason"].as_str().unwrap_or("");
            Row {
                // "coverage:" and "offline-db:" name the check, not the source; a version
                // gap's reason says all there is.
                about: match source {
                    "coverage:version" => None,
                    _ => Some(
                        source
                            .trim_start_matches("coverage:")
                            .trim_start_matches("offline-db:")
                            .to_string(),
                    ),
                },
                what: if reason.starts_with(scanner::osvdb::NEEDS_NETWORK) {
                    COPY_NEEDS_ONLINE.to_string()
                } else if reason.starts_with(scanner::osvdb::NOT_OFFLINE) {
                    COPY_NO_OFFLINE_DATA.to_string()
                } else {
                    reason.to_string()
                },
                // An ecosystem's packages are counted once, on the "Not assessed:" line above; its
                // row lists distinct name and version pairs, a different number.
                packages: match reason.starts_with(scanner::osvdb::NOT_OFFLINE) {
                    true => 0,
                    false => array(&n["packages"]).len(),
                },
            }
        })
        .collect();
    let rows = |list: &[Value]| -> Vec<Row> { list.iter().map(|e| Row::of(e, cwd)).collect() };
    let mut out = String::new();
    for (heading, list) in [
        (COPY_ERRORS, rows(errors)),
        (COPY_PARTLY_CHECKED, rows(limits)),
        (COPY_NOT_CHECKED, rows(gaps)),
        (COPY_TTY_NOT_ASSESSED, not_assessed),
    ] {
        if list.is_empty() {
            continue;
        }
        // Headings stand out; errors in the unknown status's yellow.
        let code = if heading == COPY_ERRORS { "1;33" } else { "1" };
        out.push_str(&format!(
            "{}\n",
            paint(code, &format!("{heading} ({}):", list.len()))
        ));
        let lines = merged(list);
        for line in lines.iter().take(3).flat_map(|(lines, _)| lines) {
            out.push_str(&indented(&shown(line), width));
        }
        let hidden: usize = lines.iter().skip(3).map(|(_, n)| n).sum();
        if hidden > 0 {
            out.push_str(&format!(
                "  ... and {hidden} more (--json lists them all)\n"
            ));
        }
    }
    out
}

/// Prints a help screen: as written when stdout is not a terminal (docs/cli.md shows it word
/// for word), or fitted to a terminal narrower than its widest line.
pub(crate) fn print_help(text: &str) -> Result<()> {
    let width = std::io::stdout()
        .is_terminal()
        .then(columns)
        .flatten()
        .filter(|width| text.lines().any(|line| line.chars().count() > *width));
    match width {
        Some(width) => outln(format_args!("{}", fit_help(text, width))),
        None => outln(format_args!("{text}")),
    }
}

/// `text` refitted to `width` columns, broken at spaces and never inside a word. A paragraph
/// or table row with a line wider than `width` is rewrapped as a whole: a paragraph at its
/// indent, a row (two-space indent, a label, two or more spaces, a description, then lines
/// continuing it in that column) with its description kept in its column while at least 20
/// columns are left there. Everything that already fits stays as written. A word longer than
/// the room keeps a line of its own.
pub(crate) fn fit_help(text: &str, width: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let indent_of = |line: &str| line.len() - line.trim_start().len();
    // Where a table row's description starts.
    let column_of = |line: &str| -> Option<usize> {
        if indent_of(line) != 2 {
            return None;
        }
        let gap = line[2..].find("  ")? + 2;
        let after = &line[gap..];
        Some(gap + after.len() - after.trim_start().len()).filter(|c| *c < line.len())
    };
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let indent = indent_of(line);
        let mut end = i + 1;
        let column = column_of(line);
        if line.trim().is_empty() {
        } else if let Some(column) = column {
            while end < lines.len()
                && !lines[end].trim().is_empty()
                && indent_of(lines[end]) >= column
            {
                end += 1;
            }
        } else if indent == 0 {
            let alone = |l: &str| l.ends_with(':') || l.starts_with("Usage:");
            if !alone(line) {
                while end < lines.len()
                    && !lines[end].is_empty()
                    && indent_of(lines[end]) == 0
                    && !alone(lines[end])
                {
                    end += 1;
                }
            }
        } else if indent > 2 && !line.trim_start().starts_with("vorda ") {
            while end < lines.len()
                && indent_of(lines[end]) == indent
                && !lines[end].trim_start().starts_with("vorda ")
            {
                end += 1;
            }
        }
        let unit = &lines[i..end];
        i = end;
        if unit.iter().all(|l| l.chars().count() <= width) {
            out.extend(unit.iter().map(|l| l.to_string()));
            continue;
        }
        let body = |first: &str| {
            std::iter::once(first)
                .chain(unit[1..].iter().map(|l| l.trim()))
                .collect::<Vec<_>>()
                .join(" ")
        };
        let (head, text, hang) = match column.filter(|c| width.saturating_sub(*c) >= 20) {
            Some(column) => (line[..column].to_string(), body(&line[column..]), column),
            None => {
                let hang = indent.min(width / 2);
                (" ".repeat(hang), body(line.trim()), hang)
            }
        };
        for (n, part) in wrapped(&text, width.saturating_sub(hang).max(1), 0)
            .lines()
            .enumerate()
        {
            match n {
                0 => out.push(format!("{head}{part}")),
                _ => out.push(format!("{}{part}", " ".repeat(hang))),
            }
        }
    }
    out.join("\n")
}

/// `text` broken at spaces into lines of at most `width` characters (a longer word gets a line
/// of its own), the first line `first` characters shorter to leave room for what precedes it.
fn wrapped(text: &str, width: usize, first: usize) -> String {
    let mut out = String::new();
    let mut room = width.saturating_sub(first);
    let mut line = 0;
    for word in text.split_whitespace() {
        let len = word.chars().count();
        if line > 0 && line + 1 + len > room {
            out.push('\n');
            line = 0;
            room = width;
        } else if line > 0 {
            out.push(' ');
            line += 1;
        }
        out.push_str(word);
        line += len;
    }
    out
}

/// One summary line at a terminal: broken at spaces to fit its width when known, later lines
/// indented four spaces.
fn fitted(text: &str, width: Option<usize>) -> String {
    indented(text.trim_end(), width).trim_start().to_string()
}

/// `text` as a row under a summary heading: indented two spaces more than it already is and,
/// when the terminal says how wide it is, broken at spaces to fit, with later lines indented two
/// spaces further. A word longer than the row stays whole.
fn indented(text: &str, width: Option<usize>) -> String {
    let Some(width) = width.filter(|w| *w >= 40) else {
        return format!("  {text}\n");
    };
    let body = text.trim_start_matches(' ');
    let lead = 2 + text.len() - body.len();
    let mut out = String::new();
    let mut line = " ".repeat(lead);
    let mut start = true;
    for word in body.split(' ') {
        if !start && line.chars().count() + 1 + word.chars().count() > width {
            out.push_str(&line);
            out.push('\n');
            line = " ".repeat(lead + 2);
            start = true;
        }
        if !start {
            line.push(' ');
        }
        line.push_str(word);
        start = false;
    }
    out.push_str(&line);
    out.push('\n');
    out
}

/// One entry under a summary heading: the file or source it is about, what happened, and how
/// many packages it covers (0 when it names none).
struct Row {
    about: Option<String>,
    what: String,
    packages: usize,
}

impl Row {
    /// An `errors` entry: inventory errors start with the file they are about, others name
    /// their source.
    fn of(error: &Value, cwd: &Path) -> Row {
        let (about, what) = match (error.as_str(), error["error"].as_str()) {
            (Some(text), _) => (None, plain(text, cwd)),
            (None, Some(text)) => match error["source"].as_str() {
                Some("inventory") => match plain(text, cwd).split_once(": ") {
                    Some((file, what)) => (Some(file.to_string()), what.to_string()),
                    None => (None, plain(text, cwd)),
                },
                Some(source) => (Some(source.to_string()), plain(text, cwd)),
                None => (None, plain(text, cwd)),
            },
            _ => (None, error.to_string()),
        };
        Row {
            about,
            what,
            packages: 0,
        }
    }
}

/// `rows` as summary lines. Entries that say the same thing about different files or sources
/// share a line (`a and 25 others: ...`), and entry-level gaps in one file that give the same
/// reason share a line, with the dependencies they name on a second line. A line standing for
/// more entries than the files or sources it names says how many (`osv (3 times): ...`), so the
/// lines under a heading always add up to its count. Each item comes with how many entries it
/// stands for. Items standing for the most entries, then the most packages, come first; ties
/// keep first-seen order.
fn merged(rows: Vec<Row>) -> Vec<(Vec<String>, usize)> {
    struct Group {
        // (file, reason, true) for entry-level gaps; (None, message, names a file or source)
        // otherwise, so an entry that names nothing is never shown as another's.
        key: (Option<String>, String, bool),
        first: String,
        about: Vec<String>,
        names: Vec<String>,
        packages: usize,
        count: usize,
    }
    let mut groups: Vec<Group> = Vec::new();
    for row in rows {
        let entry = row
            .about
            .as_ref()
            .and_then(|file| Some((file, entry_gap(&row.what)?)));
        let (key, name) = match entry {
            Some((file, (name, reason))) => {
                ((Some(file.clone()), reason, true), Some(name.to_string()))
            }
            None => ((None, row.what.clone(), row.about.is_some()), None),
        };
        let at = match groups.iter().position(|g| g.key == key) {
            Some(at) => at,
            None => {
                groups.push(Group {
                    key,
                    first: row.what.clone(),
                    about: Vec::new(),
                    names: Vec::new(),
                    packages: 0,
                    count: 0,
                });
                groups.len() - 1
            }
        };
        let group = &mut groups[at];
        match (name, row.about) {
            (Some(name), _) => group.names.push(name),
            (None, Some(about)) if !group.about.contains(&about) => group.about.push(about),
            (None, _) => {}
        }
        group.packages += row.packages;
        group.count += 1;
    }
    groups.sort_by_key(|g| std::cmp::Reverse((g.count, g.packages)));
    groups
        .into_iter()
        .map(|g| {
            let n = g.count;
            let lines = match (&g.key, g.names.len()) {
                ((Some(file), _, _), 1) => vec![format!("{file}: {}", g.first)],
                ((Some(file), reason, _), _) => {
                    let names = match g.names.as_slice() {
                        [rest @ .., last] if rest.len() < 4 => {
                            format!("{} and {last}", rest.join(", "))
                        }
                        names => format!("{} and {} more", names[..3].join(", "), names.len() - 3),
                    };
                    vec![
                        format!("{file}, {n} entries: {reason}"),
                        format!("  entries: {names}"),
                    ]
                }
                ((None, what, _), _) => {
                    let times = match n > g.about.len().max(1) {
                        true => format!(" ({n} times)"),
                        false => String::new(),
                    };
                    let about = match g.about.as_slice() {
                        [] => String::new(),
                        [one] => format!("{one}{times}: "),
                        [one, two] => format!("{one} and {two}{times}: "),
                        [one, rest @ ..] => format!("{one} and {} others{times}: ", rest.len()),
                    };
                    let times = match g.about.is_empty() {
                        true => times,
                        false => String::new(),
                    };
                    let packages = match g.packages {
                        0 => String::new(),
                        p => format!(" ({})", counted(p as u64, "package", "packages")),
                    };
                    vec![format!("{about}{what}{times}{packages}")]
                }
            };
            (lines, n)
        })
        .collect()
}

/// An entry-level gap as the dependency it names and why it was skipped, from the two shapes
/// the inventory readers write: `NAME was not checked because WHY` and
/// `Uncheckable package entry "NAME", version "V": WHY, so it was not checked; ADVICE`. None
/// for any other text, which is then shown whole.
fn entry_gap(what: &str) -> Option<(&str, String)> {
    if let Some(rest) = what.strip_prefix("Uncheckable package entry ") {
        let (name, rest) = rest.split_at(quoted_end(rest)?);
        let rest = rest
            .strip_prefix(", version/source ")
            .or_else(|| rest.strip_prefix(", version "))?;
        let why = rest.get(quoted_end(rest)?..)?.strip_prefix(": ")?;
        return Some((name, why.replacen(", so it was not checked", "", 1)));
    }
    let (name, why) = what.split_once(" was not checked because ")?;
    Some((name, format!("not checked because {why}")))
}

/// The byte just past the closing quote of the quoted string `text` starts with, where `\`
/// escapes the next character.
fn quoted_end(text: &str) -> Option<usize> {
    let mut escaped = false;
    text.strip_prefix('"')?.char_indices().find_map(|(i, c)| {
        let close = c == '"' && !escaped;
        escaped = c == '\\' && !escaped;
        close.then_some(i + 2)
    })
}

/// `text` with `prefix` (the current folder and a separator) removed where a path starts
/// with it: at the start, or after a space, quote, bracket, `=` or `,`. Inside a longer path
/// (`/var/tmp/x` when the current folder is `/tmp`) it stays, so a path outside the current
/// folder is never shortened into one that does not exist.
fn relative(text: &str, prefix: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut kept = 0;
    for (at, _) in text.match_indices(prefix) {
        let starts = text[..at]
            .chars()
            .last()
            .is_none_or(|c| c.is_whitespace() || "\"'`([{<=,".contains(c));
        if starts {
            out.push_str(&text[kept..at]);
            kept = at + prefix.len();
        }
    }
    out.push_str(&text[kept..]);
    out
}

/// True for an error naming a known limit of what Vorda reads rather than a failure.
fn is_limit(text: &str) -> bool {
    text.starts_with("Coverage: ") || text.contains(": Coverage: ")
}

/// An error or gap as a person reads it in the summary: paths relative to the current folder,
/// without the File-level, Entry-level and Coverage labels and without quoted file contents.
/// `--json` keeps the full text.
fn plain(text: &str, cwd: &Path) -> String {
    let mut text = text.to_string();
    if !cwd.as_os_str().is_empty() {
        text = relative(
            &text,
            &format!("{}{}", cwd.display(), std::path::MAIN_SEPARATOR),
        );
    }
    for label in ["File-level: ", "Entry-level: ", "Coverage: "] {
        text = text.replace(&format!(": {label}"), ": ");
        if let Some(rest) = text.strip_prefix(label) {
            text = rest.to_string();
        }
    }
    // `; file content "..."` quotes the start of an unreadable file, escaped as JSON.
    while let Some(start) = text.find("; file content \"") {
        let quote = start + "; file content ".len();
        match quoted_end(&text[quote..]) {
            Some(end) => text.replace_range(start..quote + end, ""),
            None => break,
        }
    }
    text
}

/// The words after `vorda` that rerun this scan and print its full result: the same arguments
/// plus `--json`, less `--format` and the delivery flags, so running it does not send the same alert again,
/// and with `--online` when this scan ran online without saying so (as when first-run setup
/// was answered "scan online once"), since a rerun cannot ask.
fn rerun_words(command: &str, args: &[String], online: bool) -> Vec<String> {
    let mut kept = vec![command.to_string()];
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            // The rerun prints JSON, so the output this scan was asked for goes.
            "--webhook" | "--ntfy" | "--format" => {
                args.next();
            }
            "--desktop" => {}
            arg => kept.push(arg.to_string()),
        }
    }
    if online && !kept.iter().any(|a| a == "--online") {
        kept.push("--online".into());
    }
    kept.push("--json".into());
    kept
}

/// `rerun_words` for a scan that ran with `options`, when the real parser reads them back as the
/// same scan in the same advisory mode, printing JSON; None otherwise, as when first-run setup
/// switched a scan given `--offline-db` to online, so no command is suggested.
fn rerun(command: &str, args: &[String], options: &ScanOptions) -> Option<Vec<String>> {
    let online = !options.offline && options.offline_db == Some(false);
    let words = rerun_words(command, args, online);
    let again = scan_args(command, &words[1..]).ok()?;
    let same = !again.help
        && again.format == "json"
        && again.options.offline == options.offline
        && (again.options.offline_db == Some(false)) == online;
    same.then_some(words)
}

/// `words` as one line to paste into the shell a person most likely has: PowerShell on
/// Windows, a POSIX shell elsewhere. None when a word would not survive that: a line break or
/// other control character, or on Windows a quote PowerShell reads in a way it cannot escape.
fn command_line(words: &[String], powershell: bool) -> Option<String> {
    if words
        .iter()
        .any(|w| w.chars().any(char::is_control) || shown(w) != *w)
    {
        return None;
    }
    if !powershell {
        return Some(shell_words::join(words));
    }
    let quoted: Option<Vec<String>> = words
        .iter()
        .map(|w| {
            if !w.is_empty()
                && w.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_-./:\\".contains(c))
            {
                Some(w.clone())
            } else if w.contains(['\u{2018}', '\u{2019}', '\u{201A}', '\u{201B}']) {
                None
            } else {
                Some(format!("'{}'", w.replace('\'', "''")))
            }
        })
        .collect();
    Some(quoted?.join(" "))
}

/// Names, paths and errors come from untrusted files and feeds: no control codes, line breaks,
/// invisible characters or text-direction overrides.
fn shown(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{206F}' => '?',
            '\u{00AD}' | '\u{061C}' | '\u{180E}' | '\u{FEFF}' | '\u{FFF9}'..='\u{FFFB}' => '?',
            '\u{E0000}'..='\u{E007F}' => '?',
            c if c.is_control() => '?',
            c => c,
        })
        .collect()
}

/// A package name or version from a lockfile or feed, cut short so one line stays readable.
fn clipped(text: &str) -> String {
    let text = shown(text);
    match text.char_indices().nth(120) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text,
    }
}

/// The terminal color of a severity tag, the same in every command: bold red for critical,
/// red, yellow and blue for high, medium and low, dim for anything else.
pub(crate) fn severity_color(severity: &str) -> &'static str {
    match severity {
        "critical" => "1;31",
        "high" => "31",
        "medium" => "33",
        "low" => "34",
        _ => "2",
    }
}

/// What `--json` prints for `result`: the result, then `schema_version` (the shape of this
/// command's JSON, raised only when a key changes meaning or goes away) and `vorda_version`,
/// so a reader can tell what wrote it. The result itself is left as it is.
pub(crate) fn json_output(result: &Value) -> Result<String> {
    let mut out = result.clone();
    if let Some(object) = out.as_object_mut() {
        object.insert("schema_version".into(), json!(JSON_SCHEMA_VERSION));
        object.insert("vorda_version".into(), json!(env!("CARGO_PKG_VERSION")));
    }
    Ok(format!("{}\n", serde_json::to_string_pretty(&out)?))
}

/// The `schema_version` every command's `--json` result carries.
pub(crate) const JSON_SCHEMA_VERSION: u64 = 1;

/// Whether a terminal summary is colored: never with a nonempty `NO_COLOR` (no-color.org) or
/// `TERM=dumb`. Output that is not a terminal is never colored, whatever the environment says.
pub(crate) fn color_from(
    terminal: bool,
    no_color: Option<std::ffi::OsString>,
    term: Option<std::ffi::OsString>,
) -> bool {
    terminal && no_color.is_none_or(|v| v.is_empty()) && term.is_none_or(|t| t != "dumb")
}

/// Which fixed version a terminal summary reports for one package version. It names one version
/// only when the offline database's whole list of advisories for the package was read and that
/// version (a) is one the advisories name as fixed, from a version range (never a git commit,
/// nor the version GitHub's "last known affected" bound stops before), and (b) is outside every
/// one of those advisories, judged as a rescan would judge it, so it fixes these findings and
/// brings in no other known one. A stable version is preferred when the installed one is
/// stable. Otherwise, as after an online scan, it names no version. The line reports what the
/// advisories say, not an instruction to upgrade: offline, Vorda cannot check that the registry
/// ever published that version, and some advisories name one it never did.
fn upgrade(group: &[&Value], index: &dyn Fn(&Value) -> Option<scanner::osvdb::Entries>) -> String {
    use scanner::versions::{self, Verdict};
    const UNPROVEN: &str = "; no proven fixed version";
    let package = &group[0]["package"];
    let ecosystem = package["ecosystem"].as_str().unwrap_or("");
    let installed = package["source_version"]
        .as_str()
        .or(package["version"].as_str())
        .unwrap_or("");
    let Some(index) = index(package) else {
        return UNPROVEN.into();
    };
    // Every advisory record behind these findings is in that list.
    let listed = |id: &Value| {
        index
            .iter()
            .any(|(own, _)| id.as_str() == Some(own.as_str()))
    };
    if !group.iter().all(|f| {
        let records = scanner::array(&f["alias_provenance"]);
        !records.is_empty() && records.iter().all(|r| listed(&r["id"]))
    }) {
        return UNPROVEN.into();
    }
    let mut named: Vec<&str> = index
        .iter()
        .flat_map(|(_, entry)| scanner::array(&entry["ranges"]))
        .filter(|range| matches!(range["type"].as_str(), Some("SEMVER" | "ECOSYSTEM")))
        .flat_map(|range| scanner::array(&range["events"]))
        .filter_map(|event| event["fixed"].as_str())
        .collect();
    named.sort_unstable();
    named.dedup();
    let Some(candidates) = versions::candidates(ecosystem, installed, named) else {
        return UNPROVEN.into();
    };
    let stable = versions::is_prerelease(ecosystem, installed) == Some(false);
    let clears = |version: &str| {
        index.iter().all(|(id, entry)| {
            versions::evaluate(ecosystem, version, id, entry) == Verdict::NotAffected
        })
    };
    let Some(target) = candidates
        .iter()
        .filter(|c| !(stable && c.prerelease))
        .chain(candidates.iter().filter(|c| stable && c.prerelease))
        .find(|c| clears(c.version))
    else {
        return UNPROVEN.into();
    };
    let mut advisories: Vec<&str> = group
        .iter()
        .filter_map(|f| f["advisory"].as_str())
        .collect();
    advisories.sort_unstable();
    advisories.dedup();
    let mut notes: Vec<String> = match advisories.len() {
        0 | 1 => vec![],
        2 => vec!["for both".into()],
        n => vec![format!("for all {n}")],
    };
    if target.prerelease {
        notes.push("pre-release".into());
    }
    if target.major {
        notes.push("major upgrade".into());
    }
    let mut version = clipped(target.version);
    if ecosystem == "Go" && installed.starts_with('v') && !version.starts_with('v') {
        version = format!("v{version}");
    }
    match notes.is_empty() {
        true => format!("; advisories list a fix in {version}"),
        false => format!(
            "; advisories list a fix in {version} ({})",
            notes.join(", ")
        ),
    }
}

fn bom_rows(store: &Store) -> Result<Vec<Value>> {
    let exists: bool = store.db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='asset_observations')",
        [],
        |r| r.get(0),
    )?;
    if !exists {
        return Ok(vec![]);
    }
    let raw: Vec<String> = store
        .db
        .prepare("SELECT payload FROM asset_observations")?
        .query_map([], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?;
    raw.iter().map(|s| Ok(serde_json::from_str(s)?)).collect()
}

fn agentbom(args: &[String], state: &Path) -> Result<i32> {
    let mut roots = Vec::new();
    let mut home = None;
    let mut host = None;
    let (mut models, mut include_home, mut offline, mut no_save) = (true, false, false, false);
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--root" | "--home" | "--host" => {
                let value = iter
                    .next()
                    .filter(|value| {
                        !value.starts_with("--") && !matches!(value.as_str(), "-h" | "-V")
                    })
                    .ok_or_else(|| Error::usage(format!("{arg} requires a value")))?;
                match arg.as_str() {
                    "--root" => roots.push(PathBuf::from(value)),
                    "--home" => home = Some(PathBuf::from(value)),
                    _ => host = Some(value.clone()),
                }
            }
            "--no-models" => models = false,
            "--include-home" => include_home = true,
            "--offline" => offline = true,
            "--no-save" => no_save = true,
            "--help" | "-h" => {
                outln(format_args!("Usage: vorda agentbom [--root DIR] [--home DIR] [--host HOST] [--include-home] [--offline] [--no-save] [--no-models]

  --offline  Skip advisory requests and report unknown (exit 2).
             If offline-db is selected, this flag conflicts (exit 64).
             Omit it to use the local database. VORDA_ADVISORIES takes
             precedence over the saved choice in config.json.
  --no-save  Print only. Use a temporary feed cache and leave the mailbox
             unchanged."))?;
                return Ok(0);
            }
            _ => {
                return Err(Error::usage(format!(
                    "unrecognized agentbom argument: {arg}"
                )))
            }
        }
    }
    let home = input::absolute(&home.unwrap_or_else(crate::repair::commands::home))?;
    if home.ancestors().any(input::linked) {
        return Err(Error::new("selected home is linked"));
    }
    let host = match host {
        Some(host) => host,
        None => crate::store::hostname()?,
    };
    let bom = scanner::agentbom::collect(&home, &roots, &host, models, include_home)?;
    let output = assess_agentbom(state, bom, offline, no_save)?;
    emit(&format!("{}\n", serde_json::to_string_pretty(&output)?))?;
    Ok(if output["status"] == "unknown" {
        2
    } else if output["findings"].as_array().is_some_and(|f| f.is_empty()) {
        0
    } else {
        1
    })
}

pub fn assess_agentbom(
    state: &Path,
    bom: scanner::agentbom::Bom,
    offline: bool,
    no_save: bool,
) -> Result<Value> {
    let start = Instant::now();
    let host = bom.host.clone();
    let offline_db = scanner::osvdb::configured(state)?;
    if offline_db && offline {
        return Err(Error::usage(
            "--offline and the offline advisory database cannot be combined",
        ));
    }
    let mut store = (!no_save).then(|| Store::open(state)).transpose()?;
    let cves = Value::Object(if offline_db {
        scanner::agentbom::match_packages(
            &bom,
            &mut scanner::osvdb::LocalDb::new(&scanner::osvdb::root()),
        )?
    } else {
        let temporary = no_save.then(tempfile::tempdir).transpose()?;
        let cache = state.join("cache");
        let cache = temporary.as_ref().map_or(cache.as_path(), |dir| dir.path());
        scanner::agentbom::match_packages(&bom, &mut scanner::feeds::Fetch::new(cache, offline))?
    });
    let mut errors = bom.errors.clone();
    errors.extend(array(&cves["errors"]));
    let severity = |v: &Value| {
        ["critical", "high", "medium", "low", "info"]
            .iter()
            .position(|s| v["severity"] == *s)
            .unwrap_or(9)
    };
    let mut findings = bom.findings.clone();
    findings.sort_by(|a, b| {
        severity(a)
            .cmp(&severity(b))
            .then_with(|| a["title"].as_str().cmp(&b["title"].as_str()))
    });
    findings.extend(array(&cves["findings"]));
    let status = if !errors.is_empty() || bom.incomplete || offline {
        "unknown"
    } else if findings.is_empty() {
        "no-known-findings"
    } else if array(&cves["findings"]).is_empty()
        && bom
            .findings
            .iter()
            .all(|f| f["evidence_basis"] == "static-text-pattern")
    {
        "attention"
    } else {
        "vulnerable"
    };
    let scope = identity(&json!(["agentbom", host, bom.scope]))?;
    if let Some(store) = &mut store {
        let _lock = store.locked()?;
        store.db.execute_batch("CREATE TABLE IF NOT EXISTS bom(host TEXT,kind TEXT,name TEXT,version TEXT,source TEXT)")?;
        let legacy: BTreeSet<(String, String, String, String, String)> = store
            .db
            .prepare("SELECT host,kind,name,version,source FROM bom WHERE host=?")?
            .query_map([&host], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })?
            .collect::<std::result::Result<_, _>>()?;
        let previous: BTreeSet<_> = crate::assets::bom_records(&bom_rows(store)?)
            .into_keys()
            .collect();
        let coverage = scanner::agentbom::covered(
            &bom,
            &cves,
            &store
                .active()?
                .into_iter()
                .map(Value::Object)
                .collect::<Vec<_>>(),
        )?;
        let records: Vec<Record> = findings
            .iter()
            .map(|v| {
                v.as_object()
                    .cloned()
                    .ok_or_else(|| Error::new("invalid BOM finding"))
            })
            .collect::<Result<_>>()?;
        // This save holds the scanner lock, so an earlier lock-timeout finding is over.
        let mut closable = coverage.clone();
        closable.insert("health:lock".into());
        store.reconcile(&records, &closable, &[])?;
        let items = bom
            .items
            .iter()
            .map(|v| {
                v.as_object()
                    .cloned()
                    .ok_or_else(|| Error::new("invalid BOM item"))
            })
            .collect::<Result<Vec<_>>>()?;
        let current = crate::assets::observations(&bom.packages, &items, Some(&host))?;
        crate::assets::save(
            store,
            &scope,
            &current,
            &coverage,
            status != "unknown" && bom.skip_kinds.is_empty(),
            None,
        )?;
        let present: BTreeSet<_> = current
            .iter()
            .filter_map(|r| r.get("id").and_then(Value::as_str))
            .map(str::to_string)
            .collect();
        let observations: Vec<(String, String)> = store
            .db
            .prepare("SELECT id,payload FROM asset_observations WHERE scope=?")?
            .query_map([&scope], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<std::result::Result<_, _>>()?;
        let tx = store.db.transaction()?;
        for (id, payload) in observations {
            if !present.contains(&id)
                && strings(&serde_json::from_str::<Value>(&payload)?["aliases"])
                    .iter()
                    .any(|a| coverage.contains(a))
            {
                tx.execute(
                    "DELETE FROM asset_observations WHERE scope=? AND id=?",
                    params![scope, id],
                )?;
            }
        }
        tx.commit()?;
        let retained: BTreeSet<_> = crate::assets::bom_records(&bom_rows(store)?)
            .into_keys()
            .collect();
        let mut rows: BTreeSet<_> = legacy.difference(&previous).cloned().collect();
        rows.extend(retained);
        rows.retain(|r| r.0 == host);
        let tx = store.db.transaction()?;
        tx.execute("DELETE FROM bom WHERE host=?", [&host])?;
        for (host, kind, name, version, source) in rows {
            tx.execute(
                "INSERT INTO bom VALUES(?,?,?,?,?)",
                params![host, kind, name, version, source],
            )?;
        }
        tx.commit()?;
    }
    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    for item in &bom.items {
        *counts
            .entry(item["kind"].as_str().unwrap_or("").into())
            .or_default() += 1;
    }
    let packages: BTreeSet<_> = bom
        .packages
        .iter()
        .map(|p| (&p.ecosystem, &p.name, &p.version))
        .collect();
    let mut output = json!({"host":host,"status":status,"seconds":(start.elapsed().as_secs_f64()*1000.0).round()/1000.0,"counts":counts,"findings":findings,"items":bom.items,"posture":bom.posture,"packages":packages.len(),"errors":errors,"warnings":array(&cves["warnings"]),"sources":cves["sources"],"coverage":{"cve":"npm and PyPI packages via OSV/KEV/EPSS","inventory_only":["ide-extension","model","skill","hook","OCI image"]}});
    if let Some(store) = store {
        output["assets"] =
            crate::assets::summary(&store.db, None, Some(&BTreeSet::from([scope.clone()])))?;
    }
    output["coverage"]["skipped_kinds"] = json!(bom.skip_kinds);
    output["coverage"]["incomplete"] = json!(bom.incomplete);
    Ok(output)
}

pub struct Assessment {
    pub result: Record,
    findings: Vec<Record>,
    covered: BTreeSet<String>,
    resolved: BTreeSet<String>,
    channels: Vec<String>,
    packages: Vec<Package>,
    scope: String,
    rechecked: BTreeSet<String>,
    removals: BTreeSet<String>,
    started: Instant,
    observed: Option<f64>,
}

/// The sorted roots a check selects and what files its saved inventory, before the
/// `--exclude` paths it reaches.
pub(crate) fn scope_parts(
    options: &ScanOptions,
    roots: &[PathBuf],
) -> Result<(Vec<String>, Vec<Value>)> {
    let mut selected: Vec<_> = roots
        .iter()
        .map(|r| Ok(resolved(r)?.to_string_lossy().into_owned()))
        .collect::<Result<_>>()?;
    selected.sort();
    let mut scope_parts = vec![
        json!(selected),
        json!(options.inventory.os_packages),
        json!(options.inventory.tools),
        json!(options.inventory.browsers),
        json!(options
            .inventory_file
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| if options.mcp_scope { "" } else { "None" }.into())),
    ];
    if options.inventory.installed_apps || !options.inventory.installed_roots.is_empty() {
        scope_parts.extend([
            json!("installed"),
            json!(options.inventory.installed_apps),
            json!(options.inventory.installed_roots),
        ]);
    }
    if let Some(oci) = &options.inventory.oci {
        scope_parts.extend([json!("oci"), json!(resolved(oci)?.to_string_lossy())]);
    }
    // A machine scan skips folders a scan of the same home folder reads, so it is its own scope.
    if options.inventory.machine {
        scope_parts.push(json!("machine"));
    }
    Ok((selected, scope_parts))
}

pub fn assess(options: &ScanOptions, store: &Store) -> Result<Assessment> {
    let start = Instant::now();
    let roots = if options.inventory.roots.is_empty() {
        vec![std::env::current_dir()?]
    } else {
        options.inventory.roots.clone()
    };
    let (selected, mut scope_parts) = scope_parts(options, &roots)?;
    crate::store::storage_admit(&store.root, 0)?;
    let mut input_options = options.inventory.clone();
    input_options.roots = roots.clone();
    input_options.cache_dir = Some(store.root.join("cache/browser-versions"));
    let offline_db = match options.offline_db {
        Some(choice) => choice,
        None => scanner::osvdb::configured(&store.root)?,
    };
    if offline_db && options.offline {
        return Err(Error::usage(
            "--offline and the offline advisory database cannot be combined",
        ));
    }
    input_options.maven_central = !offline_db && !options.offline;
    let mut walk = scanner::inventory::Walk::default();
    let mut inventory = if let Some(file) = &options.inventory_file {
        if options.inventory.oci.is_some() {
            scanner::inventory::collect_for_scan(&input_options, &mut walk)?
        } else {
            let document: Value =
                serde_json::from_slice(&input::read_regular(file, None, input::MAX_FILE, false)?)?;
            let mut errors = match document.get("errors") {
                Some(Value::Array(a)) if a.iter().all(|e| e.is_string() || e.is_object()) => {
                    a.clone()
                }
                Some(_) => return Err(Error::new("inventory errors must be a list of messages")),
                None => vec![],
            };
            let states: Vec<Value> = match document.get("coverage") {
                Some(Value::Array(a)) => a
                    .iter()
                    .map(|c| c.get("status").cloned().unwrap_or(json!("unknown")))
                    .collect(),
                Some(Value::Object(m)) => m.values().cloned().collect(),
                Some(_) => vec![json!("unknown")],
                None => vec![],
            };
            let observed = document
                .get("observed")
                .and_then(Value::as_f64)
                .filter(|n| n.is_finite() && *n >= 0.0 && *n <= now());
            let fresh = observed
                .is_some_and(|n| n.is_finite() && (0.0..=2.0 * 86400.0).contains(&(now() - n)));
            if !["complete", "vulnerable", "no-known-findings"]
                .iter()
                .any(|s| document["status"] == *s)
                || states.iter().any(|s| s != "complete")
                || !fresh
            {
                errors.push(json!(
                    "Imported inventory completeness or freshness is unknown"
                ));
            }
            let packages = if document.is_object() {
                document.get("packages")
            } else {
                Some(&document)
            }
            .and_then(Value::as_array)
            .ok_or_else(|| {
                Error::new("inventory must be a list of name/version/ecosystem/path/scope records")
            })?;
            if packages.iter().any(|p| {
                !p.is_object()
                    || ["name", "version", "ecosystem", "path", "scope"]
                        .iter()
                        .any(|k| !p[*k].as_str().is_some_and(|s| !s.is_empty()))
            }) {
                return Err(Error::new(
                    "inventory must be a list of name/version/ecosystem/path/scope records",
                ));
            }
            let requirements: BTreeSet<_> = packages
                .iter()
                .filter(|p| {
                    p["ecosystem"] == "PyPI"
                        && p["dependency_source"] == scanner::inventory::PYPI_DECLARED_ONLY
                })
                .filter_map(|p| p["path"].as_str())
                .collect();
            errors.extend(requirements.into_iter().map(|path| {
                json!(format!("{path}: the imported requirements inventory contains only declared pins; transitive Python dependencies were not resolved"))
            }));
            let completed: BTreeSet<_> = if errors.is_empty() {
                packages
                    .iter()
                    .filter_map(|p| p["path"].as_str().map(str::to_owned))
                    .collect()
            } else {
                BTreeSet::new()
            };
            json!({"packages":packages,"observed":observed.unwrap_or(0.0),"errors":errors,"completed_paths":completed,"input_evidence":{"status":if errors.is_empty(){"complete"}else{"partial"},"observations":[{"kind":"imported-inventory","path":file}]}}).as_object().unwrap().clone()
        }
    } else {
        scanner::inventory::collect_for_scan(&input_options, &mut walk)?
    };
    // A scan that leaves a path out never closes findings a full scan of the root saved. An
    // --exclude the walk never reached left nothing out: it is warned about and not listed.
    let observations = inventory
        .get("input_evidence")
        .and_then(|e| e.get("observations"));
    let reached: BTreeSet<String> = array(observations.unwrap_or(&Value::Null))
        .iter()
        .filter(|o| o["kind"] == "excluded")
        .filter_map(|o| o["path"].as_str().map(str::to_owned))
        .collect();
    let (excluded, missed): (BTreeSet<String>, BTreeSet<String>) = options
        .inventory
        .exclude
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .partition(|p| reached.contains(p));
    if !excluded.is_empty() {
        scope_parts.extend([json!("exclude"), json!(excluded)]);
    }
    let scope = identity(&json!(scope_parts))?;
    let archive_unknown =
        options.inventory.oci.is_some() && inventory.get("status") != Some(&json!("complete"));
    let mut errors = array(inventory.get("errors").unwrap_or(&Value::Null));
    let gaps = strings(inventory.get("coverage_gaps").unwrap_or(&Value::Null));
    if archive_unknown && errors.is_empty() {
        errors.push(json!("OCI archive package coverage is unknown"));
    }
    let packages: Vec<Package> =
        serde_json::from_value(inventory.remove("packages").unwrap_or(json!([])))?;
    let completed = if options.inventory.oci.is_some() {
        if archive_unknown {
            BTreeSet::new()
        } else {
            packages.iter().map(|p| p.path.clone()).collect()
        }
    } else {
        strings(inventory.get("completed_paths").unwrap_or(&Value::Null))
    };
    let mut warnings = array(inventory.get("warnings").unwrap_or(&Value::Null));
    warnings.extend(
        missed
            .iter()
            .map(|path| json!(COPY_EXCLUDE_MISSED.replace("{path}", path))),
    );
    let evidence = if options.inventory.oci.is_some() {
        json!({"status":inventory.get("status").unwrap_or(&json!("unknown")),"observations":if archive_unknown { vec![] } else { vec![json!({"kind":"completed-archive","path":options.inventory.oci})] }})
    } else {
        inventory
            .get("input_evidence")
            .cloned()
            .unwrap_or(json!({"status":"partial","observations":[]}))
    };
    let mut result = Value::Object(if offline_db {
        scanner::feeds::scan(
            &packages,
            &mut scanner::osvdb::LocalDb::new(&scanner::osvdb::root()),
        )?
    } else {
        scanner::scan(&packages, &store.root.join("cache"), options.offline)?
    });
    warnings.extend(array(&result["warnings"]));
    result["warnings"] = json!(warnings);
    if let Some(image) = inventory.get("image") {
        result["image"] = image.clone();
    }
    for finding in result["findings"]
        .as_array_mut()
        .ok_or_else(|| Error::new("scanner findings required"))?
    {
        finding["scan_scope"] = json!(scope);
        finding["inventory_observed_at"] =
            inventory.get("observed").cloned().unwrap_or(json!(now()));
        finding["advisories_checked_at"] = json!(now());
    }
    if archive_unknown {
        result["covered"] = json!([]);
    }
    let mut all_errors = array(&result["errors"]);
    all_errors.extend(errors.iter().map(|error| {
        let mut error = json!({"source":"inventory","error":error});
        if error["error"].as_str().is_some_and(|e| gaps.contains(e)) {
            error["not_covered"] = json!(true);
        }
        error
    }));
    // A project you name is unknown, not clean, while some of its lockfile packages were never
    // checked. Machine scans, inventory files, images and lockfiles in test or example folders
    // below the root only list them under not_assessed; errors already make a scan unknown.
    if !options.inventory.roots.is_empty()
        && !options.inventory.machine
        && !options.offline
        && all_errors.is_empty()
    {
        let checked = strings(&result["covered"]);
        let named = options
            .inventory
            .roots
            .iter()
            .map(|r| input::absolute(r))
            .collect::<Result<Vec<_>>>()?;
        let mut unchecked = BTreeSet::new();
        for p in &packages {
            let path = Path::new(&p.path);
            let asset = asset(p)?;
            if p.extra.get("origin") == Some(&json!("project"))
                && named
                    .iter()
                    .any(|r| path.starts_with(r) && !scanner::inventory::test_data(path, r))
                && !checked.contains(&asset)
            {
                unchecked.insert(asset);
            }
        }
        if !unchecked.is_empty() {
            let sources: Vec<_> = array(&result["not_assessed"])
                .iter()
                .filter_map(|n| n["source"].as_str().map(str::to_owned))
                .collect();
            all_errors.push(json!({"source":"not-assessed","not_covered":true,"error":format!(
                "{} in the named project not assessed ({}), so a named project is unknown, not clean{}",
                plural(unchecked.len(), "lockfile package", "lockfile packages"),
                sources.join(", "),
                if offline_db { "; pass --online to check ecosystems the offline database does not cover" } else { "" }
            )}));
        }
    }
    result["errors"] = json!(all_errors);
    let mut health = std::collections::BTreeMap::new();
    for error in &all_errors {
        let source = error["source"].as_str().unwrap_or("inventory");
        let key = format!("health:{scope}:{source}");
        health.insert(key.clone(),json!({"key":key,"asset":key,"scan_scope":scope,"kind":"health","title":format!("Feed or scan unavailable: {source}"),"error":error["error"]}));
    }
    let prior = store.active()?;
    let mut covered = strings(&result["covered"]);
    covered.insert("health:lock".into());
    for f in &prior {
        if f.get("scan_scope") == Some(&json!(scope)) && f.get("kind") == Some(&json!("health")) {
            if let Some(key) = f.get("key").and_then(Value::as_str) {
                if !health.contains_key(key) {
                    covered.insert(key.into());
                }
            }
        }
    }
    let resolved: BTreeSet<String> = prior
        .iter()
        .filter(|f| {
            errors.is_empty()
                && !options.offline
                && f.get("scan_scope") == Some(&json!(scope))
                && array(&result["resolutions"]).iter().any(|r| {
                    f.get("advisory") == r.get("advisory")
                        && ["name", "ecosystem", "path", "scope"]
                            .iter()
                            .all(|field| f["package"][field] == r["package"][field])
                })
        })
        .filter_map(|f| f["key"].as_str().map(str::to_owned))
        .collect();
    let observed = inventory.get("observed").and_then(Value::as_f64);
    result["inventory_observed_at"] = json!(observed);
    result["advisories_checked_at"] = json!(now());
    let mut complete_paths = BTreeSet::new();
    if !options.offline {
        for path in &completed {
            if packages
                .iter()
                .filter(|p| &p.path == path)
                .all(|p| asset(p).is_ok_and(|a| covered.contains(&a)))
            {
                complete_paths.insert(path.clone());
            }
        }
    }
    let selected_roots = roots
        .iter()
        .map(|r| input::absolute(r))
        .collect::<Result<Vec<_>>>()?;
    let authoritative_sources: Vec<Value> =
        array(inventory.get("source_outcomes").unwrap_or(&Value::Null))
            .iter()
            .filter(|s| {
                ["complete", "missing"].contains(&s["outcome"].as_str().unwrap_or(""))
                    && s["source"] != "selected-syft"
            })
            .cloned()
            .collect();
    result["inventory_sources"] = json!(authoritative_sources);
    // Include clean inventory as well as active findings. A missing finding alone
    // says nothing about a different file we could not inspect this time.
    let own = |f: &Record| f.get("scan_scope").and_then(Value::as_str) == Some(&scope);
    let prior_path = |f: &Record| {
        f.get("package")
            .and_then(|p| p.get("path"))
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    let mut paths = crate::assets::saved_paths(store, &scope)?;
    // Scope equality protects inventories, machine selections and excluded scans.
    // A full filesystem walk can also recheck an individual project finding from
    // a different root. Never infer that authority from an asset hash alone.
    let mut rechecked = BTreeSet::new();
    let mut compatible = std::collections::BTreeMap::new();
    let filesystem = options.inventory_file.is_none() && input_options.oci.is_none();
    for f in &prior {
        let Some(path) = prior_path(f) else { continue };
        if own(f) {
            paths.insert(path);
            continue;
        }
        let file = Path::new(&path);
        if !filesystem
            || !excluded.is_empty()
            || options.offline
            || f["package"]["origin"] != "project"
            || !selected_roots.iter().any(|root| file.starts_with(root))
            || input_options.exclude.iter().any(|e| file.starts_with(e))
        {
            continue;
        }
        // Older project findings can predate scan_scope.
        if let Some(owner) = f.get("scan_scope").and_then(Value::as_str) {
            let allowed = match compatible.entry(owner) {
                std::collections::btree_map::Entry::Occupied(e) => *e.get(),
                std::collections::btree_map::Entry::Vacant(e) => *e
                    .insert(store.shares_project_files(owner, &selected, input_options.machine)?),
            };
            if !allowed {
                continue;
            }
        }
        if let Some(key) = f.get("key").and_then(Value::as_str) {
            rechecked.insert(key.to_owned());
            paths.insert(path);
        }
    }
    let selected_finding = |f: &&Record| {
        own(f)
            || f.get("key")
                .and_then(Value::as_str)
                .is_some_and(|k| rechecked.contains(k))
    };
    let present: BTreeSet<_> = packages.iter().map(|p| p.path.as_str()).collect();
    let mut removals = BTreeSet::new();
    let mut retained = false;
    if !options.offline {
        for path in paths {
            if present.contains(path.as_str()) {
                continue;
            }
            let p = Path::new(&path);
            if authoritative_sources
                .iter()
                .any(|source| crate::assets::source_contains(source, &path))
                || walk.absent(p, &input_options.exclude)
            {
                removals.insert(path);
            } else if !complete_paths.contains(&path)
                && options.inventory_file.is_none()
                && input_options.oci.is_none()
                && selected_roots.iter().any(|r| p.starts_with(r))
            {
                retained = true;
            }
        }
        for f in prior.iter().filter(selected_finding) {
            let Some(path) = prior_path(f) else { continue };
            // A parser may emit some packages before reporting an unreadable
            // entry. Matching one of those assets does not certify the file.
            if filesystem
                && f["package"]["origin"] == "project"
                && !completed.contains(&path)
                && !removals.contains(&path)
            {
                if let Some(asset) = f.get("asset").and_then(Value::as_str) {
                    covered.remove(asset);
                }
            } else if removals.contains(&path)
                || complete_paths.contains(&path)
                || options.inventory_file.is_some()
                    && errors.is_empty()
                    && evidence["status"] == "complete"
                    && !present.contains(path.as_str())
            {
                if let Some(asset) = f.get("asset").and_then(Value::as_str) {
                    covered.insert(asset.into());
                }
            }
        }
    }
    retained |= prior.iter().filter(selected_finding).any(|f| {
        f.get("kind").and_then(Value::as_str) != Some("health")
            && !f
                .get("asset")
                .and_then(Value::as_str)
                .is_some_and(|a| covered.contains(a))
    });
    let mut observations = array(&evidence["observations"]);
    // A first scan of an empty directory is still "nothing to scan". A complete
    // walk can prove the last saved inputs disappeared, but cannot cancel a gap.
    let verified_empty = observations.is_empty()
        && packages.is_empty()
        && !removals.is_empty()
        && selected_roots.iter().all(|r| walk.inspected(r));
    observations.extend(
        removals
            .iter()
            .map(|p| json!({"kind":"observed-removal","path":p})),
    );
    coverage::finish(
        &mut result,
        observations,
        evidence["status"] == "complete" || verified_empty,
        options.offline,
        retained,
    );
    let channels = crate::delivery::channel_keys(&crate::delivery::Options::from(options))?;
    let mut persisted = array(&result["findings"]);
    persisted.extend(health.into_values());
    let records = persisted
        .into_iter()
        .map(|v| {
            v.as_object()
                .cloned()
                .ok_or_else(|| Error::new("invalid finding"))
        })
        .collect::<Result<Vec<_>>>()?;
    result["seconds"] = json!((start.elapsed().as_secs_f64() * 1000.0).round() / 1000.0);
    // Findings win over any error. Without findings, any error leaves the result unknown, including
    // a file or entry not checked (`not_covered`) and a named project's unassessed lockfile
    // packages: each could hide a vulnerable package. What a machine scan or an inventory file
    // only lists under not_assessed leaves coverage partial, not the result unknown.
    result["status"] = json!(if !array(&result["findings"]).is_empty() {
        "vulnerable"
    } else if options.offline || !all_errors.is_empty() {
        "unknown"
    } else {
        "no-known-findings"
    });
    result["scan_scope"] = json!(scope);
    result["scan_roots"] = json!(selected);
    if options.inventory.machine {
        result["machine"] = json!(true);
    }
    if !excluded.is_empty() {
        result["excluded"] = json!(excluded);
    }
    result["completed_paths"] = json!(complete_paths);
    Ok(Assessment {
        result: result.as_object().unwrap().clone(),
        findings: records,
        covered,
        resolved,
        channels,
        packages,
        scope,
        rechecked,
        removals,
        started: start,
        observed,
    })
}

pub fn commit_assessment(assessment: Assessment, store: &mut Store) -> Result<Record> {
    Ok(commit_assessment_selected(assessment, store, false)?.0)
}

fn commit_assessment_selected(
    assessment: Assessment,
    store: &mut Store,
    captured: bool,
) -> Result<(Record, i64)> {
    let Assessment {
        result,
        findings,
        covered,
        resolved,
        channels,
        packages,
        scope,
        rechecked,
        removals,
        started,
        observed,
    } = assessment;
    let mut result = Value::Object(result);
    store.db.execute_batch("SAVEPOINT assessment")?;
    let publish = (|| -> Result<i64> {
        let changed = store.reconcile_in_scope(
            &findings,
            &covered,
            &resolved,
            &channels,
            Some(&scope),
            &rechecked,
        )?;
        result["new_messages"] = json!(changed.len());
        result["seconds"] = json!((started.elapsed().as_secs_f64() * 1000.0).round() / 1000.0);
        let complete = result["coverage_evidence"]["status"] == "complete";
        crate::assets::save_selected(
            store,
            &scope,
            &crate::assets::observations(&packages, &[], None)?,
            &strings(&result["covered"]),
            complete,
            observed,
            captured,
        )?;
        if !complete {
            crate::assets::retire_paths(store, &scope, &removals)?;
        }
        result["assets"] =
            crate::assets::summary(&store.db, None, Some(&BTreeSet::from([scope.clone()])))?;
        let finished = now();
        store.db.execute_batch("CREATE TABLE IF NOT EXISTS scans(host TEXT,started REAL,finished REAL,status TEXT,seconds REAL,findings INTEGER,errors TEXT,scan_scope TEXT,not_assessed TEXT)")?;
        let columns = store
            .db
            .prepare("PRAGMA table_info(scans)")?
            .query_map([], |r| r.get::<_, String>(1))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for column in ["scan_scope", "not_assessed", "coverage"] {
            if !columns.iter().any(|c| c == column) {
                store
                    .db
                    .execute_batch(&format!("ALTER TABLE scans ADD COLUMN {column} TEXT"))?;
            }
        }
        let seconds = result["seconds"].as_f64().unwrap_or(0.0);
        store.db.execute(
            "INSERT INTO scans(host,started,finished,status,seconds,findings,errors,scan_scope,not_assessed,coverage) VALUES(?,?,?,?,?,?,?,?,?,?)",
            params![crate::store::hostname()?, finished-seconds, finished, result["status"].as_str(),
                seconds, result["findings"].as_array().map(Vec::len), result["errors"].to_string(),
                scope, json!(array(&result["not_assessed"])).to_string(),
                coverage::compact(&result["coverage_evidence"]).to_string()],
        )?;
        store.checkpoint_reconciled(&scope, &result)
    })();
    let sequence = publish.inspect_err(|_| {
        // A failure such as a full database can end the transaction itself; the failed
        // rollback that follows must not hide the error that caused it.
        let _ = store
            .db
            .execute_batch("ROLLBACK TO assessment; RELEASE assessment");
    })?;
    store.db.execute_batch("RELEASE assessment")?;
    if store.db.is_autocommit() {
        store.recover_exports()?;
    }
    Ok((result.as_object().unwrap().clone(), sequence))
}

pub fn check(options: &ScanOptions, store: &mut Store) -> Result<Record> {
    commit_check(options, store)?.finish(store)
}

struct CommittedCheck {
    sequence: i64,
    result: Value,
    delivery: Option<crate::delivery::Options>,
}

fn commit_check(options: &ScanOptions, store: &mut Store) -> Result<CommittedCheck> {
    if options.inventory.scheduled && store.root.join("config.json").exists() {
        let config: Value =
            serde_json::from_slice(&std::fs::read(store.root.join("config.json"))?)?;
        if let Some(path) = config["path"].as_str() {
            std::env::set_var("PATH", path);
        }
    }
    let lock = store.locked()?;
    let assessment = assess(options, store)?;
    print_warnings(assessment.result.get("warnings").unwrap_or(&Value::Null));
    let current = assessment.channels.clone();
    let (record, sequence) = commit_assessment_selected(assessment, store, false)?;
    let mut result = Value::Object(record);
    if array(&result["packages"]).iter().any(|p| {
        p["ecosystem"]
            .as_str()
            .is_some_and(|e| e.starts_with("Ubuntu:"))
    }) {
        result["experimental"] = json!([format!("os-packages on Ubuntu: {UBUNTU_EXPERIMENTAL}")]);
    }
    let delivery = crate::delivery::Options::from(options);
    if let Err(error) = crate::delivery::expire(store, &current) {
        eprintln!("Warning: delivery housekeeping skipped: {error}");
    }
    drop(lock);
    Ok(CommittedCheck {
        sequence,
        result,
        delivery: (!current.is_empty()).then_some(delivery),
    })
}

impl CommittedCheck {
    fn finish(self, store: &mut Store) -> Result<Record> {
        let mut result = self.result;
        if let Some(delivery) = self.delivery {
            let _lock = store.locked()?;
            crate::delivery::finish_check_locked(store, &delivery, self.sequence, &mut result)?;
            store.record_delivery(self.sequence, &result)?;
        }
        Ok(result.as_object().unwrap().clone())
    }
}

pub(crate) fn commit_capture_native(
    store: &mut Store,
    packages: Vec<Package>,
    scope: String,
) -> Result<()> {
    let result =
        json!({"status":"unknown","findings":[],"errors":[],"covered":[],"inventory_sources":[]});
    commit_assessment_selected(
        Assessment {
            result: result.as_object().unwrap().clone(),
            findings: vec![],
            covered: BTreeSet::new(),
            resolved: BTreeSet::new(),
            channels: vec![],
            packages,
            scope,
            rechecked: BTreeSet::new(),
            removals: BTreeSet::new(),
            started: Instant::now(),
            observed: None,
        },
        store,
        true,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    #[test]
    fn windows_state_defaults_to_local_app_data_unless_the_old_folder_exists() {
        let home = std::env::temp_dir().join(format!("vorda-state-home-{}", uuid::Uuid::new_v4()));
        let local = home.join("AppData").join("Local");
        let legacy = home.join(".local").join("share").join("vorda");
        let pick = |l: Option<&std::path::Path>| {
            super::default_state(Some(home.clone().into()), l.map(Into::into))
        };
        assert_eq!(pick(None), legacy, "Linux and macOS are unchanged");
        assert_eq!(pick(Some(&local)), local.join("vorda").join("state"));
        std::fs::create_dir_all(&legacy).unwrap();
        assert_eq!(
            pick(Some(&local)),
            legacy,
            "an existing state folder stays in use"
        );
        std::fs::remove_dir_all(&home).unwrap();
    }

    fn finding(ecosystem: &str, name: &str, path: &str, advisory: &str, fixed: &str) -> Value {
        json!({"advisory":advisory,"fixed":[fixed],"package":{
            "ecosystem":ecosystem,"name":name,"version":"1.2.3","path":path}})
    }

    #[test]
    fn different_packages_never_share_a_summary_line() {
        let long = "x".repeat(130);
        let (a, b) = (format!("{long}a"), format!("{long}b"));
        let result = json!({"status":"vulnerable","packages":[{},{},{},{}],"findings":[
            finding("npm", "example", "/w/web/package-lock.json", "A-1", "1.2.4"),
            finding("PyPI", "example", "/w/api/requirements.txt", "B-1", "2.0"),
            finding("npm", &a, "/w/a/package-lock.json", "C-1", "3.0"),
            finding("npm", &b, "/w/b/package-lock.json", "D-1", "4.0"),
        ],"errors":[]});
        let text = super::summary("scan", &result);
        assert!(
            text.contains("4 findings in 4 packages (4 unrated):"),
            "{text}"
        );
        let lines: Vec<&str> = text.lines().filter(|l| l.contains("advisory")).collect();
        assert_eq!(lines.len(), 4, "{text}");
        for (path, fixed) in [
            ("web/package-lock.json", "1.2.4"),
            ("api/requirements.txt", "2.0"),
            ("a/package-lock.json", "3.0"),
            ("b/package-lock.json", "4.0"),
        ] {
            assert!(
                lines.iter().any(|l| l.contains(path)
                    && l.ends_with(&format!("1 advisory; fixed in {fixed}"))
                    && !l.contains("other")),
                "{path}: {text}"
            );
        }
    }

    #[test]
    fn summary_lines_do_not_depend_on_finding_order() {
        let mut findings = vec![
            finding("npm", "zod", "/w/b/package-lock.json", "B-2", "4.0"),
            finding("npm", "zod", "/w/a/package-lock.json", "B-1", "3.0"),
            finding("npm", "axios", "/w/a/package-lock.json", "A-1", "1.0"),
        ];
        let summary = |findings: &[Value]| {
            let result =
                json!({"status":"vulnerable","packages":[{},{}],"findings":findings,"errors":[]});
            super::summary("scan", &result)
        };
        let first = summary(&findings);
        findings.reverse();
        assert_eq!(first, summary(&findings));
        let axios = first.find("axios").unwrap();
        assert!(axios < first.find("zod").unwrap(), "{first}");
        assert!(first.contains("a/package-lock.json and 1 other"), "{first}");
        assert!(first.contains("fixed in 3.0, 4.0"), "{first}");
    }

    #[test]
    fn the_most_urgent_package_comes_first_and_dev_only_ones_are_marked() {
        let rated = |name: &str, level: &str, scope: &str| {
            let mut f = finding("npm", name, "/w/package-lock.json", name, "9.0");
            f["priority"] = json!({"level": level});
            f["package"]["scope"] = json!(scope);
            f
        };
        let result = json!({"status":"vulnerable","packages":[{},{},{}],"errors":[],"findings":[
            rated("aaa", "low", "runtime"),
            rated("mmm", "high", "likely-dev-only"),
            rated("zzz", "critical", "runtime"),
        ]});
        let text = super::summary("scan", &result);
        let lines: Vec<&str> = text.lines().filter(|l| l.contains("advisory")).collect();
        assert!(lines[0].contains("[critical] zzz"), "{text}");
        assert!(
            lines[1].contains("[high] mmm") && lines[1].ends_with(super::DEV_ONLY),
            "{text}"
        );
        assert!(
            lines[2].contains("[low] aaa") && !lines[2].contains(super::DEV_ONLY),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "(1 critical, 1 high, 1 low, 1 {}):",
                super::DEV_ONLY
            )),
            "{text}"
        );
    }

    #[test]
    fn fixed_versions_are_upgrades_on_the_installed_line_and_an_unfixed_one_says_why() {
        let mut other_line = finding("npm", "example", "/w/package-lock.json", "A-1", "2.0.0");
        other_line["fixed"] = json!(["2.0.0", "1.2.9", "1.1.0"]);
        let unfixed = |name: &str| {
            let mut f = finding("crates.io", name, "/w/Cargo.lock", "R-1", "");
            f["fixed"] = json!([]);
            f["summary"] = json!(format!("{name} is unmaintained"));
            f
        };
        let result = json!({"status":"vulnerable","packages":[{},{}],"errors":[],"findings":[
            other_line,
            finding("npm", "example", "/w/package-lock.json", "A-2", "1.2.5"),
            unfixed("chrono"),
        ]});
        let text = super::summary("scan", &result);
        assert!(
            text.contains("2 advisories; fixed in 1.2.5, 1.2.9\n"),
            "{text}"
        );
        assert!(
            text.contains("1 advisory; no fixed version listed (chrono is unmaintained)\n"),
            "{text}"
        );
    }

    #[test]
    fn an_earlier_check_cannot_send_later_alerts_to_a_shared_webhook() {
        use super::{commit_check, ScanOptions, Store};
        let tmp = tempfile::tempdir().unwrap();
        let mut store = Store::open(&tmp.path().join("state")).unwrap();
        let mut options = ScanOptions {
            offline: true,
            webhook: Some("http://127.0.0.1:0/shared".into()),
            ..Default::default()
        };
        let mut queue = |name: &str| {
            let project = tmp.path().join(name);
            std::fs::create_dir(&project).unwrap();
            std::fs::write(project.join("requirements.txt"), "example==1.2.3\n").unwrap();
            options.inventory.roots = vec![project];
            commit_check(&options, &mut store).unwrap()
        };
        let earlier = queue("first");
        let later = queue("second");
        let first = earlier.finish(&mut store).unwrap();
        assert_eq!(first["delivery_errors"][0]["channel"], "webhook");

        // Check before retry timing can disguise an attempt by the wrong check.
        let untouched: i64 = store
            .db
            .query_row(
                "SELECT COUNT(*) FROM outbox WHERE sequence=? AND attempts=0 AND delivered=0",
                [later.sequence],
                |r| r.get(0),
            )
            .unwrap();
        assert!(later.result["new_messages"].as_u64().unwrap() > 0);
        assert_eq!(later.result["new_messages"], untouched);
        let second = later.finish(&mut store).unwrap();
        assert_eq!(second["delivery_errors"][0]["channel"], "webhook");
    }

    #[test]
    fn finishing_an_earlier_delivery_cannot_replace_the_latest_check() {
        use super::{commit_check, ScanOptions, Store};
        use std::fs;
        for same_scope in [false, true] {
            for later_channel in ["none", "webhook", "ntfy"] {
                for finish_later_first in [true, false] {
                    let tmp = tempfile::tempdir().unwrap();
                    let root = tmp.path().join("state");
                    let first = tmp.path().join("first");
                    let second = tmp.path().join("second");
                    for project in [&first, &second] {
                        fs::create_dir(project).unwrap();
                        fs::write(project.join("requirements.txt"), "example==1.2.3\n").unwrap();
                    }
                    let mut a = Store::open(&root).unwrap();
                    let mut options = ScanOptions::default();
                    options.inventory.roots = vec![first];
                    options.offline = true;
                    options.webhook = Some("http://127.0.0.1:0/first".into());
                    let earlier = commit_check(&options, &mut a).unwrap();
                    // B commits while A is between the scan lock and the delivery lock.
                    let mut b = Store::open(&root).unwrap();
                    if !same_scope {
                        options.inventory.roots = vec![second];
                    }
                    let second_url = || "http://127.0.0.1:0/second".into();
                    options.webhook = (later_channel == "webhook").then(second_url);
                    options.ntfy = (later_channel == "ntfy").then(second_url);
                    let later = commit_check(&options, &mut b).unwrap();
                    let path = root.join("last-scan.json");
                    let read =
                        || serde_json::from_slice::<Value>(&fs::read(&path).unwrap()).unwrap();
                    let finish_a = || {
                        let saved = read();
                        let result = earlier.finish(&mut a).unwrap();
                        assert_eq!(result["delivery_errors"].as_array().unwrap().len(), 1);
                        assert_eq!(read()["scan_scope"], saved["scan_scope"]);
                        assert_eq!(read(), saved);
                    };
                    let latest = if finish_later_first {
                        let latest = later.finish(&mut b).unwrap();
                        finish_a();
                        latest
                    } else {
                        finish_a();
                        later.finish(&mut b).unwrap()
                    };
                    let latest = Value::Object(latest);
                    assert_eq!(read(), latest);
                    drop((a, b));
                    drop(Store::open(&root).unwrap());
                    assert_eq!(read(), latest);
                    fs::remove_file(&path).unwrap();
                    drop(Store::open(&root).unwrap());
                    assert_eq!(read(), latest);
                }
            }
        }
    }

    #[test]
    fn a_failed_delivery_is_listed_with_the_errors() {
        let result = json!({"status":"unknown","packages":[{}],"findings":[],"errors":[],
            "delivery_errors":[{"channel":"webhook","error":"connection refused"}]});
        let text = super::summary("scan", &result);
        assert!(
            text.contains("1 error:\n  delivery to webhook: connection refused"),
            "{text}"
        );
    }

    /// Compares `text` with tests/snapshots/scan/NAME.txt; VORDA_UPDATE_SNAPSHOTS=1 rewrites it.
    fn matches_snapshot(name: &str, text: &str) {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("tests/snapshots/scan/{name}.txt"));
        if std::env::var_os("VORDA_UPDATE_SNAPSHOTS").is_some() {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, text).unwrap();
            return;
        }
        let expected = std::fs::read_to_string(&path).unwrap_or_default();
        assert_eq!(
            expected, text,
            "summary changed for {name}; if intended, rerun with VORDA_UPDATE_SNAPSHOTS=1"
        );
    }

    /// One finding as a scan records it: SEMVER ranges introduced at 0 and fixed at each of
    /// `fixed` in turn (several fixes describe several release lines).
    fn advisory(name: &str, version: &str, id: &str, level: &str, fixed: &[&str]) -> Value {
        let mut events = vec![json!({"introduced": "0"})];
        let mut ranges = Vec::new();
        for (n, f) in fixed.iter().enumerate() {
            if n > 0 {
                let major = f.split('.').next().unwrap();
                events = vec![json!({"introduced": format!("{major}.0.0")})];
            }
            events.push(json!({"fixed": f}));
            ranges.push(json!({"type": "SEMVER", "events": events.clone()}));
        }
        if fixed.is_empty() {
            ranges.push(json!({"type": "SEMVER", "events": events}));
        }
        json!({"advisory": id, "fixed": fixed, "affected_ranges": ranges,
            "alias_provenance": [{"id": id}], "priority": {"level": level}, "kev": false,
            "package": {"ecosystem": "npm", "name": name, "version": version,
                "path": "/repo/package-lock.json", "scope": "runtime"}})
    }

    /// What the offline database lists for a package of `vulnerable_result`: the advisory of
    /// each of its findings, with the finding's ranges.
    fn index(package: &Value) -> Option<crate::scanner::osvdb::Entries> {
        let result = vulnerable_result();
        let own: crate::scanner::osvdb::Entries = crate::scanner::array(&result["findings"])
            .iter()
            .filter(|f| f["package"]["name"] == package["name"])
            .map(|f| {
                let id = f["advisory"].as_str().unwrap().to_string();
                (id, json!({"ranges": f["affected_ranges"]}))
            })
            .collect();
        (!own.is_empty()).then_some(own)
    }

    #[test]
    fn the_command_list_is_the_help_command_rows_and_nothing_else() {
        // The command rows run from the first group heading to the examples.
        let start = super::HELP.find("\nGet started:").unwrap();
        let end = super::HELP.find("\nExamples:").unwrap();
        let rows: Vec<&str> = super::HELP[start..end]
            .lines()
            .filter(|line| line.starts_with("  ") && !line.starts_with("   "))
            .filter_map(|line| line.split_whitespace().next())
            .collect();
        assert_eq!(rows, super::COMMANDS);
        let commands = super::commands();
        assert_eq!(commands.last(), Some(&"help"));
        for (i, command) in commands.iter().enumerate() {
            assert!(
                !command.starts_with('-') && *command != "vorda",
                "{command}"
            );
            assert!(!commands[..i].contains(command), "{command} twice");
        }
        // Example lines and global options are not commands.
        for word in ["vorda", "--state", "--version", "-V"] {
            assert!(!commands.contains(&word), "{word}");
        }
    }

    #[test]
    fn the_top_help_promises_nothing_the_defaults_break() {
        let help = super::HELP;
        // vorda scan and MCP check default to offline-db (osvdb::configured_scan), while
        // agentbom, MCP agent_check, fix and repair ask OSV.dev unless offline advisories were
        // chosen (osvdb::DEFAULT_ADVISORIES), and online mode can be saved: no "never leaves".
        assert_eq!(crate::scanner::osvdb::DEFAULT_ADVISORIES, "online");
        assert!(!help.contains("never leave"), "{help}");
        let intro = &help[..help.find("\nUsage:").unwrap()];
        assert!(
            !intro.contains("MCP checks"),
            "MCP check defaults to offline-db; do not group it with online-default commands:\n{intro}"
        );
        for named in [
            "vorda scan and MCP check use a local advisory",
            "vorda setup",
            "VORDA_ADVISORIES",
            "--online",
            "agentbom",
            "MCP agent_check",
            "fix and repair",
        ] {
            assert!(intro.contains(named), "{named}:\n{intro}");
        }
        // agentbom asks feeds and writes the mailbox, so no group it sits in says offline or
        // read-only; the dashboard has no snooze control.
        let group = help[..help.find("  agentbom").unwrap()]
            .rsplit("\n\n")
            .next()
            .unwrap();
        assert!(
            !group.contains("offline") && !group.contains("read-only"),
            "{group}"
        );
        let dashboard = help.lines().find(|l| l.starts_with("  dashboard")).unwrap();
        assert!(!dashboard.contains("snooze"), "{dashboard}");
    }

    #[test]
    fn help_fitted_to_a_narrow_terminal_keeps_every_word_and_its_columns() {
        let (scan, check) = (super::scan_help("scan"), super::scan_help("check"));
        for help in [super::HELP, &scan, &check] {
            // At 80 columns the help fits as written.
            assert_eq!(super::fit_help(help, 80), help.trim_end_matches('\n'));
            for width in [60, 40, 20] {
                let fitted = super::fit_help(help, width);
                assert_eq!(
                    fitted.split_whitespace().collect::<Vec<_>>(),
                    help.split_whitespace().collect::<Vec<_>>(),
                    "{width}"
                );
                for line in fitted.lines() {
                    // Only a single word longer than the room may stick out.
                    assert!(
                        line.chars().count() <= width || !line.trim().contains(' '),
                        "{width}: {line}"
                    );
                }
            }
        }
        // A table row continues its description in the description's column.
        let row = "  --exclude PATH           Leave a folder or file out on purpose (repeatable)";
        assert_eq!(
            super::fit_help(row, 60),
            "  --exclude PATH           Leave a folder or file out on\n                           purpose (repeatable)"
        );
        // With under 20 columns left there, the row wraps at its own indent instead.
        assert_eq!(
            super::fit_help(row, 40),
            "  --exclude PATH Leave a folder or file\n  out on purpose (repeatable)"
        );
        // A paragraph is rewrapped as a whole, not line by line.
        assert_eq!(
            super::fit_help("one two three four\nfive six\n\nNext:", 14),
            "one two three\nfour five six\n\nNext:"
        );
        // A row's continuation lines join its description before it is rewrapped.
        assert_eq!(
            super::fit_help("  --a X    one two three\n           four five", 30),
            "  --a X    one two three\n           four five"
        );
        assert_eq!(
            super::fit_help(
                "  --a X    one two three four five six seven eight\n           nine ten",
                31
            ),
            "  --a X    one two three four\n           five six seven eight\n           nine ten"
        );
    }

    #[test]
    fn check_help_keeps_the_example_column_and_adds_its_own() {
        let scan = super::SCAN_HELP.replace("{ubuntu}", "");
        let check = super::check_help(&scan);
        let column = |help: &str, start: &str| {
            let row = help.lines().find(|l| l.starts_with(start)).unwrap();
            row.len() - row[start.len()..].trim_start().len()
        };
        assert_eq!(
            column(&check, "  vorda check . --online"),
            column(&scan, "  vorda scan . --online")
        );
        assert!(!check.contains("vorda scan"));
        assert!(check.contains("  vorda check --new-advisories\n"));
        assert!(check.contains("Scheduled runs (check only):"));
        assert!(check.find("Scheduled runs").unwrap() < check.find("Examples:").unwrap());
    }

    fn words(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| w.to_string()).collect()
    }

    fn terminal(color: bool) -> super::Terminal<'static> {
        super::Terminal {
            color,
            width: None,
            dashboard: super::command_line(&words(&["vorda", "dashboard"]), false),
            again: super::command_line(&words(&["vorda", "scan", "web app", "--json"]), false),
            index: &index,
        }
    }

    /// The text without its color codes.
    fn plain(text: &str) -> String {
        regex::Regex::new("\x1b\\[[0-9;]*m")
            .unwrap()
            .replace_all(text, "")
            .into_owned()
    }

    fn vulnerable_result() -> Value {
        let mut kev = advisory("jquery", "2.2.4", "CVE-2020-11022", "critical", &["3.5.0"]);
        kev["kev"] = json!(true);
        let mut dev = advisory("tar", "6.1.0", "GHSA-dev-1", "medium", &["6.2.1"]);
        dev["package"]["scope"] = json!("likely-dev-only");
        let mut unfixed = advisory("paste", "1.0.15", "RUSTSEC-2024-0436", "unrated", &[]);
        unfixed["package"]["ecosystem"] = json!("crates.io");
        unfixed["package"]["path"] = json!("/repo/Cargo.lock");
        unfixed["summary"] = json!("paste - no longer maintained, and this title goes on well past the point a terminal row ends");
        let mut findings = vec![
            kev,
            advisory("jquery", "2.2.4", "CVE-2019-11358", "high", &["3.4.0"]),
            advisory("jquery", "2.2.4", "CVE-2015-9251", "high", &["3.0.0"]),
            advisory("ejs", "2.7.4", "CVE-2022-29078", "critical", &["3.1.7"]),
            dev,
            unfixed,
            advisory(
                "ws",
                "8.1.0",
                "GHSA-ws-1",
                "high",
                &["8.17.1", "7.5.10", "6.2.3", "5.2.4"],
            ),
        ];
        for name in ["a1", "a2"] {
            findings.push(advisory(
                name,
                "1.0.0",
                &format!("GHSA-{name}"),
                "low",
                &["1.0.1"],
            ));
        }
        json!({"status": "vulnerable", "advisory_source": "offline-db", "errors": [],
            "packages": vec![json!({}); 40], "findings": findings})
    }

    #[test]
    fn redirected_summaries_are_byte_for_byte_mains() {
        // Each piped-*.txt was written by main's `summary` before the terminal summary existed.
        matches_snapshot(
            "piped-vulnerable",
            &super::summary("scan", &vulnerable_result()),
        );
        let clean = json!({"status": "no-known-findings", "advisory_source": "offline-db",
            "errors": [], "packages": [{}, {}], "findings": []});
        matches_snapshot("piped-clean", &super::summary("scan", &clean));
        let empty = json!({"status": "no-known-findings", "errors": [], "packages": [],
            "findings": []});
        matches_snapshot("piped-empty", &super::summary("scan", &empty));
        let mut many = vulnerable_result();
        for n in 0..4 {
            let finding = advisory(
                &format!("b{n}"),
                "1.0.0",
                &format!("GHSA-b{n}"),
                "low",
                &["1.0.1"],
            );
            many["findings"].as_array_mut().unwrap().push(finding);
        }
        matches_snapshot("piped-many", &super::summary("check", &many));
    }

    #[test]
    fn terminal_summary_snapshots() {
        let vulnerable = super::summary_for("scan", &vulnerable_result(), Some(&terminal(false)));
        matches_snapshot("vulnerable", &vulnerable);
        let colored = super::summary_for("scan", &vulnerable_result(), Some(&terminal(true)));
        matches_snapshot("vulnerable-color", &colored);
        assert_eq!(plain(&colored), vulnerable, "color never changes the words");
        let clean = json!({"status": "no-known-findings", "advisory_source": "offline-db",
            "errors": [], "packages": [{}, {}], "findings": []});
        matches_snapshot(
            "clean",
            &super::summary_for("scan", &clean, Some(&terminal(false))),
        );
        let empty = json!({"status": "no-known-findings", "errors": [], "packages": [],
            "findings": []});
        matches_snapshot(
            "nothing-to-scan",
            &super::summary_for("scan", &empty, Some(&terminal(false))),
        );
        let mut gaps = vulnerable_result();
        gaps["findings"] = json!([advisory(
            "ejs",
            "2.7.4",
            "CVE-2022-29078",
            "critical",
            &["3.1.7"]
        )]);
        let here = std::env::current_dir().unwrap().join("app");
        let at = |file: &str| format!("{}", here.join(file).display());
        gaps["errors"] = json!([
            {"source": "inventory", "error": format!("{}: File-level: no readable package entries; file content \"version = 1\\nname = \\\"x\\\"...\"; regenerate the lockfile with a supported tool version", at("sub/uv.lock"))},
            {"source": "inventory", "error": format!("{}: Coverage: offline scans do not resolve transitive Python dependencies; scan a complete Python lockfile to check them", at("requirements.txt"))},
            {"source": "inventory", "not_covered": true,
                "error": format!("{}: Entry-level: Uncheckable package entry \"ui\", version/source \"file:ui\": not an exact registry name@version, so it was not checked; check this dependency by hand", at("package-lock.json"))}
        ]);
        matches_snapshot(
            "vulnerable-with-gaps",
            &super::summary_for("scan", &gaps, Some(&terminal(false))),
        );
        // Skipped entries alone, with no errors, still say there may be more findings.
        for kept in [1, 2] {
            let mut only = gaps.clone();
            only["errors"] = json!([gaps["errors"][kept].clone()]);
            let text = super::summary_for("scan", &only, Some(&terminal(false)));
            assert!(
                text.contains(super::COPY_TTY_VULNERABLE_INCOMPLETE),
                "{text}"
            );
            assert!(!text.contains("Errors ("), "{text}");
        }
        // A narrow terminal breaks long rows at spaces, later lines indented under the first.
        let mut narrow = terminal(false);
        narrow.width = Some(60);
        let text = super::summary_for("scan", &gaps, Some(&narrow));
        matches_snapshot("vulnerable-with-gaps-narrow", &text);
        let rows: Vec<&str> = text
            .lines()
            .skip_while(|l| !l.starts_with("Errors"))
            .take_while(|l| !l.starts_with("Next steps"))
            .collect();
        assert!(rows.iter().all(|l| l.chars().count() <= 60), "{text}");
        assert!(rows.iter().any(|l| l.starts_with("    ")), "{text}");
        let mut limited = clean.clone();
        limited["status"] = json!("unknown");
        limited["errors"] = json!([{"source": "inventory", "error": format!("{}: Coverage: offline scans do not resolve transitive Python dependencies; scan a complete Python lockfile to check them", at("requirements.txt"))}]);
        matches_snapshot(
            "unknown-with-limits",
            &super::summary_for("scan", &limited, Some(&terminal(false))),
        );
        let offline = json!({"status": "unknown", "findings": [], "packages": [{}],
        "errors": [
            {"source": "kev", "error": "offline: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"},
            {"source": "osv", "error": "offline: https://api.osv.dev/v1/querybatch"}
        ]});
        matches_snapshot(
            "offline-inventory-only",
            &super::summary_for("scan", &offline, Some(&terminal(false))),
        );
        // Redirected output stays main's word for word: a coverage limit is still an error,
        // and --offline keeps the old headline.
        let mut piped_limit = limited.clone();
        piped_limit["errors"] = json!([{"source": "inventory", "error": "/repo/requirements.txt: Coverage: offline scans do not resolve transitive Python dependencies"}]);
        matches_snapshot(
            "piped-with-limits",
            &super::summary_for("scan", &piped_limit, None),
        );
        matches_snapshot("piped-offline", &super::summary_for("scan", &offline, None));
        let mut failed = clean.clone();
        failed["status"] = json!("unknown");
        failed["errors"] = json!([{"source": "epss", "error": "scores are older than 72 hours; run vorda db update"}]);
        matches_snapshot(
            "unknown-with-errors",
            &super::summary_for("scan", &failed, Some(&terminal(false))),
        );
        // Many files failing the same way read as one line; the rest are counted, not dropped.
        let mut many = clean.clone();
        many["status"] = json!("unknown");
        let mut errors: Vec<Value> = (1..=26)
            .map(|n| json!({"source": "inventory", "error": format!("{}: File-level: no readable package entries; file content \"version = 1\"; regenerate the lockfile with a supported tool version", at(&format!("fixtures/case-{n:02}/uv.lock")))}))
            .collect();
        for (source, text) in [
            ("kev", "catalog is older than 14 days; run vorda db update"),
            (
                "epss",
                "scores are older than 72 hours; run vorda db update",
            ),
            ("osv", "PyPI.sqlite is not readable: permission denied"),
        ] {
            errors.push(json!({"source": source, "error": text}));
        }
        for name in [
            "@angular/animations-12",
            "@angular/common-12",
            "@angular/core-12",
            "@angular/forms-12",
        ] {
            errors.push(json!({"source": "inventory", "not_covered": true, "error": format!("{}: Entry-level: Uncheckable package entry \"{name}\", version \"npm:{}@12.2.13\": name or version fails validation, so it was not checked; regenerate the lockfile or check this dependency by hand", at("package-lock.json"), name.trim_end_matches("-12"))}));
        }
        errors.push(json!({"source": "inventory", "not_covered": true, "error": format!("{}: Entry-level: Uncheckable package entry \"ui\", version/source \"file:ui\": not an exact registry name@version, so it was not checked; check this dependency by hand", at("package-lock.json"))}));
        for name in [
            "org.springframework.boot:spring-boot-starter-web",
            "com.fasterxml.jackson.core:jackson-databind",
        ] {
            errors.push(json!({"source": "inventory", "not_covered": true, "error": format!("{}: {name} was not checked because its version is set by a parent POM or BOM outside the scanned project", at("pom.xml"))}));
        }
        many["errors"] = json!(errors);
        let text = super::summary_for("scan", &many, Some(&terminal(false)));
        matches_snapshot("unknown-many-errors", &text);
        let colored = super::summary_for("scan", &many, Some(&terminal(true)));
        matches_snapshot("unknown-many-errors-color", &colored);
        assert_eq!(plain(&colored), text, "color never changes the words");
        // "... and N more" counts the entries behind the hidden lines, not the lines.
        let mut hidden = clean.clone();
        hidden["status"] = json!("unknown");
        let mut errors = Vec::new();
        for (source, times) in [("kev", 3), ("epss", 3), ("osv", 3)] {
            for _ in 0..times {
                errors.push(json!({"source": source, "error": format!("{source} failed")}));
            }
        }
        for file in ["a/uv.lock", "b/uv.lock"] {
            errors.push(json!({"source": "inventory", "error": format!("{}: File-level: no readable package entries", at(file))}));
        }
        hidden["errors"] = json!(errors);
        let text = super::summary_for("scan", &hidden, Some(&terminal(false)));
        assert!(
            text.contains("Errors (11):\n  kev (3 times): kev failed\n"),
            "{text}"
        );
        assert!(
            text.contains("\n  ... and 2 more (--json lists them all)\n"),
            "{text}"
        );
        // Piped, the same scan reads as it always has.
        let piped = super::summary("scan", &many);
        assert!(piped.contains("\n29 errors:\n"), "{piped}");
        assert!(!piped.contains("Errors ("), "{piped}");
        // A machine scan lists what Vorda does not assess by design, without feed URLs.
        let needs = |url: &str| format!("{}: {url}", crate::scanner::osvdb::NEEDS_NETWORK);
        let mut machine = clean.clone();
        machine["machine"] = json!(true);
        machine["scan_roots"] = json!(["/home/user"]);
        machine["ecosystems"] = json!({
            "Bitnami": {"found": 2, "not_assessed": 2},
            "Ubuntu:24.04:LTS": {"found": 1970, "not_assessed": 1970}
        });
        machine["packages"] = json!(vec![json!({}); 1976]);
        machine["not_assessed"] = json!([
            {"source": "cft", "reason": needs("https://googlechromelabs.github.io/x.json"), "packages": []},
            {"source": "chromium", "reason": "no trusted version evidence", "packages": ["/opt/chrome"]},
            {"source": "coverage:version", "reason": "No trusted installed version to match against advisories", "packages": ["tool"]},
            {"source": "cpe:openssl", "reason": needs("https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=openssl"), "packages": []},
            {"source": "cpe:zlib1g", "reason": needs("https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=zlib"), "packages": []},
            {"source": "offline-db:Bitnami", "reason": format!("{} Bitnami; use online lookups for these packages", crate::scanner::osvdb::NOT_OFFLINE), "packages": ["a 1", "b 2"]},
            {"source": "offline-db:Ubuntu:24.04:LTS", "reason": format!("{} Ubuntu:24.04:LTS; use online lookups for these packages", crate::scanner::osvdb::NOT_OFFLINE), "packages": vec!["p 1"; 1069]},
            {"source": "ubuntu", "reason": needs("https://security-metadata.canonical.com/oval/x.oval.xml.bz2"), "packages": []}
        ]);
        let mut homebrew = clean.clone();
        homebrew["not_assessed"] = json!([{"source": "coverage:Homebrew",
            "reason": "No verified advisory mapping for this package manager", "packages": ["wget 1.0"]}]);
        let text = super::summary_for("scan", &homebrew, Some(&terminal(false)));
        assert!(
            text.contains(
                "\n  Homebrew: No verified advisory mapping for this package manager (1 package)\n"
            ),
            "{text}"
        );
        let piped = super::summary("scan", &homebrew);
        assert!(
            piped.contains("\n  coverage:Homebrew: No verified advisory mapping for this package manager (1 package)\n"),
            "{piped}"
        );
        matches_snapshot(
            "machine-not-assessed",
            &super::summary_for("scan", &machine, Some(&terminal(false))),
        );
        // An experimental note follows the result at a terminal, broken to fit; redirected
        // output still leads with it.
        let mut machine = machine;
        machine["experimental"] = json!(["os-packages on Ubuntu: OSV-decided findings miss Canonical's not-affected or won't-fix status, causing false alarms; kernel-header packages (linux-libc-dev) add many findings."]);
        let mut narrow = terminal(false);
        narrow.width = Some(80);
        let text = super::summary_for("scan", &machine, Some(&narrow));
        matches_snapshot("machine-experimental", &text);
        assert!(text.starts_with("Vorda scan: "), "{text}");
        let piped = super::summary_for("scan", &machine, None);
        assert!(
            piped.contains("\nMachine scan: OS packages, tools, browsers, installed apps (Windows only), and projects under /home/user (skipped folders: 0)."),
            "{piped}"
        );
        assert!(
            piped.contains("\nNot assessed: Bitnami (2), Ubuntu:24.04:LTS (1970). --online"),
            "{piped}"
        );
        assert!(piped.starts_with("Experimental: os-packages on Ubuntu: OSV-decided findings miss Canonical's not-affected or won't-fix status, causing false alarms; kernel-header packages (linux-libc-dev) add many findings.\nVorda scan: no-known-findings, 4 of 1976 packages checked, 1972 not assessed\n"), "{piped}");
        machine["coverage_evidence"] =
            json!({"counts":{"assessed":0, "failed":1974, "not_assessed":2}});
        let piped = super::summary_for("scan", &machine, None);
        assert!(
            piped.contains("0 of 1976 packages checked, 1974 failed, 2 not assessed"),
            "{piped}"
        );
    }

    #[test]
    fn entry_gaps_split_into_name_and_reason_or_stay_whole() {
        let bad = "name or version fails validation, so it was not checked; regenerate it";
        let short = "name or version fails validation; regenerate it";
        for (text, want) in [
            (format!("Uncheckable package entry \"a\", version \"1\": {bad}"), Some(("\"a\"", short))),
            (format!("Uncheckable package entry \"a\", version/source \"file:a\": {bad}"), Some(("\"a\"", short))),
            (format!("Uncheckable package entry \"a\\\"b\", version \"1\": {bad}"), Some(("\"a\\\"b\"", short))),
            (format!("Uncheckable package entry \"x, version \\\"y\\\"\", version \"1\": {bad}"), Some(("\"x, version \\\"y\\\"\"", short))),
            (format!("Uncheckable package entry \"g\", version/source \"git+https://h: x\": {bad}"), Some(("\"g\"", short))),
            (format!("Uncheckable package entry \"long...\", version \"1\": {bad}"), Some(("\"long...\"", short))),
            (format!("Uncheckable package entry \"open, version \"1\": {bad}"), None),
            (format!("Uncheckable package entry \"a\", version \"1\" {bad}"), None),
            (format!("Uncheckable package entry a, version \"1\": {bad}"), None),
            (format!("Uncheckable package entry \"a\", release \"1\": {bad}"), None),
            ("org.x:x was not checked because its version is set outside".to_string(), Some(("org.x:x", "not checked because its version is set outside"))),
            ("org.u:u (a dependency of org.f:f:1) was not checked because its version uses a property".to_string(), Some(("org.u:u (a dependency of org.f:f:1)", "not checked because its version uses a property"))),
            ("Coverage: npm dependencies were not checked because no lockfile".to_string(), None),
            ("no readable package entries; regenerate the lockfile".to_string(), None),
        ] {
            let got = super::entry_gap(&text);
            assert_eq!(got.as_ref().map(|(n, w)| (*n, w.as_str())), want, "{text}");
        }
    }

    #[test]
    fn gaps_in_one_file_for_one_reason_list_their_dependencies_once() {
        let row = |file: &str, what: String| super::Row {
            about: Some(file.to_string()),
            what,
            packages: 0,
        };
        let outside =
            |name: &str| format!("{name} was not checked because its version is set outside");
        let mut rows: Vec<super::Row> = ["a", "b", "c", "d", "e"]
            .iter()
            .map(|n| row("pom.xml", outside(n)))
            .collect();
        rows.push(row("sub/pom.xml", outside("f")));
        rows.push(row("pom.xml", "profiles are not evaluated".to_string()));
        rows.push(row("pom.xml", outside("g")));
        rows.push(row("x/pom.xml", outside("h")));
        rows.push(row("x/pom.xml", outside("i")));
        let lines = super::merged(rows);
        let text = |lines: &[String]| lines.join("|");
        let got: Vec<(String, usize)> = lines.iter().map(|(l, n)| (text(l), *n)).collect();
        assert_eq!(
            got,
            vec![
                ("pom.xml, 6 entries: not checked because its version is set outside|  entries: a, b, c and 3 more".to_string(), 6),
                ("x/pom.xml, 2 entries: not checked because its version is set outside|  entries: h and i".to_string(), 2),
                ("sub/pom.xml: f was not checked because its version is set outside".to_string(), 1),
                ("pom.xml: profiles are not evaluated".to_string(), 1),
            ]
        );
    }

    #[test]
    fn every_place_online_is_chosen_says_where_package_names_go() {
        for text in [super::SETUP_USAGE, super::SETUP_MODE, super::SETUP] {
            let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(flat.contains("OSV.dev"), "{text}");
            assert!(
                flat.contains("npm projects without a lockfile, also to registry.npmjs.org"),
                "{text}"
            );
        }
    }

    #[test]
    fn setup_names_the_dashboard_unless_the_scan_just_did() {
        let named = Some("vorda dashboard".to_string());
        let see = "\nSetup complete. See the results in your browser: vorda dashboard";
        assert_eq!(super::setup_done(0, named.clone()), see);
        // A first scan that is not clean never reads as a finished setup.
        let unclean = super::setup_done(2, named.clone());
        assert!(!unclean.contains("complete"), "{unclean}");
        assert!(unclean.contains("not a clean result (exit 2)"), "{unclean}");
        assert!(unclean.ends_with("See the results in your browser: vorda dashboard"));
        assert!(super::setup_done(2, None).contains("not a clean result (exit 2)"));
        // Exit 3: the summary's Next steps named it a moment ago.
        assert_eq!(super::setup_done(3, named), "\nSetup complete.");
        // A state folder no command can name: nothing to paste.
        assert_eq!(super::setup_done(0, None), "\nSetup complete.");
    }

    #[test]
    fn long_gap_rows_hang_under_their_own_indent() {
        let row = super::indented(
            "pom.xml, 3 entries: not checked because its version is set outside",
            Some(40),
        );
        assert_eq!(
            row,
            "  pom.xml, 3 entries: not checked\n    because its version is set outside\n"
        );
        // The names under a row hang under "entries:", not at the row's own continuation.
        let names = super::indented(
            "  entries: org.example:alpha, org.example:beta and org.example:gamma",
            Some(40),
        );
        assert_eq!(
            names,
            "    entries: org.example:alpha,\n      org.example:beta and\n      org.example:gamma\n"
        );
        let word = "a-very-long-word-that-does-not-fit-anywhere-in-forty";
        assert_eq!(
            super::indented(&format!("{word} x"), Some(40)),
            format!("  {word}\n    x\n")
        );
        assert_eq!(super::indented("a b", None), "  a b\n");
    }

    #[test]
    fn entries_saying_the_same_thing_share_one_line() {
        let row = |about: Option<&str>, what: &str, packages: usize| super::Row {
            about: about.map(str::to_string),
            what: what.to_string(),
            packages,
        };
        let lines = super::merged(vec![
            row(Some("a/uv.lock"), "no entries", 0),
            row(Some("b/uv.lock"), "no entries", 0),
            row(Some("pom.xml"), "profiles are not evaluated", 0),
            row(Some("c/uv.lock"), "no entries", 0),
            row(Some("c/uv.lock"), "no entries", 0),
            row(Some("Bitnami"), "no data", 2),
            row(Some("Ubuntu"), "no data", 3),
            row(None, "budget ran out", 0),
        ]);
        let one = |line: &str, n: usize| (vec![line.to_string()], n);
        assert_eq!(
            lines,
            vec![
                one("a/uv.lock and 2 others (4 times): no entries", 4),
                one("Bitnami and Ubuntu: no data (5 packages)", 2),
                one("pom.xml: profiles are not evaluated", 1),
                one("budget ran out", 1),
            ]
        );
        // OSV queries in batches: three failed batches and a failed KEV download are four
        // errors, and the lines say so. An error naming no source is never shown as osv's.
        let mut rows: Vec<_> = (0..3)
            .map(|_| row(Some("osv"), "connection refused", 0))
            .collect();
        rows.push(row(Some("kev"), "connection refused", 0));
        rows.push(row(None, "connection refused", 0));
        rows.push(row(None, "connection refused", 0));
        rows.push(row(Some("epss"), "too old", 0));
        assert_eq!(
            super::merged(rows),
            vec![
                one("osv and kev (4 times): connection refused", 4),
                one("connection refused (2 times)", 2),
                one("epss: too old", 1),
            ]
        );
        let lines = super::merged((0..3).map(|_| row(Some("osv"), "timed out", 0)).collect());
        assert_eq!(lines, vec![one("osv (3 times): timed out", 3)]);
    }

    #[test]
    fn errors_read_plainly_and_json_keeps_them_whole() {
        let cwd = std::path::Path::new("/w/project");
        for (raw, shown) in [
            (
                "/w/project/app/uv.lock: File-level: no readable package entries; file content \"a\\\"b\\nc...\"; regenerate it",
                "app/uv.lock: no readable package entries; regenerate it",
            ),
            ("/w/project/pom.xml: Coverage: profiles are not evaluated", "pom.xml: profiles are not evaluated"),
            ("Coverage: offline only", "offline only"),
            (
                "/w/project/a/package-lock.json: Entry-level: Uncheckable package entry \"x\"",
                "a/package-lock.json: Uncheckable package entry \"x\"",
            ),
            ("/w/other/go.mod: odd", "/w/other/go.mod: odd"),
            ("/w/project-two/x: y", "/w/project-two/x: y"),
            ("a; file content \"never closed", "a; file content \"never closed"),
            // The current folder inside a longer path is part of that path, not a prefix.
            ("/var/w/project/uv.lock: bad", "/var/w/project/uv.lock: bad"),
            ("/home/user/w/project/a/uv.lock: bad", "/home/user/w/project/a/uv.lock: bad"),
            ("x/w/project/a: bad", "x/w/project/a: bad"),
            ("/tmp/w/project/a: see /w/project/b", "/tmp/w/project/a: see b"),
            ("/w/project/a and /w/project/b", "a and b"),
            ("go.work (/w/project/go.work) lists it", "go.work (go.work) lists it"),
            ("use \"/w/project/x\" or '/w/project/y'", "use \"x\" or 'y'"),
            ("`/w/project/x` [/w/project/y] {/w/project/z} </w/project/v>", "`x` [y] {z} <v>"),
            ("path=/w/project/x,/w/project/y", "path=x,y"),
            ("/var/w/project/x then /w/project/x", "/var/w/project/x then x"),
            ("/w/project/sub/w/project/x: bad", "sub/w/project/x: bad"),
        ] {
            assert_eq!(super::plain(raw, cwd), shown, "{raw}");
        }
        // A one-segment current folder, as in a container's WORKDIR /app or /tmp.
        let app = std::path::Path::new("/app");
        assert_eq!(
            super::plain("/home/user/app/uv.lock: bad", app),
            "/home/user/app/uv.lock: bad"
        );
        assert_eq!(super::plain("/app/uv.lock: bad", app), "uv.lock: bad");
        let tmp = std::path::Path::new("/tmp");
        assert_eq!(
            super::plain("/var/tmp/x/uv.lock: bad", tmp),
            "/var/tmp/x/uv.lock: bad"
        );
        assert!(super::is_limit(
            "/x/requirements.txt: Coverage: offline scans do not resolve"
        ));
        assert!(!super::is_limit(
            "/x/uv.lock: File-level: no readable package entries"
        ));
    }

    #[test]
    fn each_status_has_its_own_color() {
        for (status, code) in [
            ("vulnerable", "1;31"),
            ("unknown", "1;33"),
            ("no-known-findings", "1;32"),
        ] {
            let result = json!({"status": status, "errors": [], "packages": [{}],
                "findings": []});
            let text = super::summary_for("scan", &result, Some(&terminal(true)));
            assert!(
                text.starts_with(&format!(
                    "Vorda scan: \x1b[{code}m{status}\x1b[0m, 1 package"
                )),
                "{text}"
            );
        }
        let mut result = vulnerable_result();
        result["findings"] = json!([
            advisory("c", "1.0.0", "C", "critical", &["1.0.1"]),
            advisory("h", "1.0.0", "H", "high", &["1.0.1"]),
            advisory("m", "1.0.0", "M", "medium", &["1.0.1"]),
            advisory("l", "1.0.0", "L", "low", &["1.0.1"]),
            advisory("u", "1.0.0", "U", "unrated", &["1.0.1"]),
        ]);
        let text = super::summary_for("scan", &result, Some(&terminal(true)));
        for (tag, code) in [
            ("critical", "1;31"),
            ("high", "31"),
            ("medium", "33"),
            ("low", "34"),
            ("unrated", "2"),
        ] {
            assert!(
                text.contains(&format!("\n  \x1b[{code}m[{tag}]\x1b[0m ")),
                "{tag}: {text}"
            );
        }
    }

    #[test]
    fn color_marks_only_what_the_summary_itself_writes() {
        let mut result = vulnerable_result();
        for f in result["findings"].as_array_mut().unwrap() {
            f["package"]["path"] = json!("/x/a, 2 known exploited/package-lock.json");
        }
        result["findings"][5]["summary"] = json!("Vorda scan: vulnerable, and 1 known exploited");
        let colored = super::summary_for("scan", &result, Some(&terminal(true)));
        let ejs = colored.lines().find(|l| l.contains("ejs")).unwrap();
        assert!(
            ejs.ends_with(
                "(/x/a, 2 known exploited/package-lock.json): 1 advisory; advisories list a fix in 3.1.7 (major upgrade)"
            ),
            "{ejs}"
        );
        let jquery = colored.lines().find(|l| l.contains("jquery")).unwrap();
        assert!(
            jquery.contains("3 advisories, \x1b[1;31m1 known exploited\x1b[0m; advisories"),
            "{jquery}"
        );
        assert_eq!(colored.matches("\x1b[1;31m1 known exploited").count(), 1);
        assert_eq!(
            plain(&colored),
            super::summary_for("scan", &result, Some(&terminal(false)))
        );
    }

    #[test]
    fn color_follows_the_terminal_no_color_and_term() {
        let os = |s: &str| Some(std::ffi::OsString::from(s));
        assert!(super::color_from(true, None, os("xterm-256color")));
        assert!(super::color_from(true, None, None));
        assert!(
            super::color_from(true, os(""), None),
            "an empty NO_COLOR is unset"
        );
        assert!(!super::color_from(true, os("1"), None));
        assert!(
            !super::color_from(true, os("0"), None),
            "any nonempty value"
        );
        assert!(!super::color_from(true, None, os("dumb")));
        assert!(!super::color_from(false, None, os("xterm-256color")));
        assert!(!super::color_from(false, None, None));
    }

    #[test]
    fn packages_past_the_first_eight_are_counted() {
        let mut result = vulnerable_result(); // seven packages
        for (name, more) in [
            ("b1", None),
            (
                "b2",
                Some("  ... and 1 more package (the dashboard below lists them all)\n"),
            ),
            (
                "b3",
                Some("  ... and 2 more packages (the dashboard below lists them all)\n"),
            ),
        ] {
            let finding = advisory(name, "1.0.0", &format!("GHSA-{name}"), "low", &["1.0.1"]);
            result["findings"].as_array_mut().unwrap().push(finding);
            let text = super::summary_for("scan", &result, Some(&terminal(false)));
            match more {
                Some(line) => assert!(text.contains(line), "{text}"),
                None => assert!(!text.contains(" more package"), "{text}"),
            }
        }
    }

    #[test]
    fn dev_only_findings_are_a_share_of_the_total() {
        let mut result = vulnerable_result();
        let text = super::summary_for("scan", &result, Some(&terminal(false)));
        assert!(text.contains("1 unrated; 1 of them dev-only):"), "{text}");
        for f in result["findings"].as_array_mut().unwrap() {
            f["package"]["scope"] = json!("likely-dev-only");
        }
        let text = super::summary_for("scan", &result, Some(&terminal(false)));
        assert!(text.contains("1 unrated; all dev-only):"), "{text}");
        result["findings"] = json!([result["findings"][4]]);
        let text = super::summary_for("scan", &result, Some(&terminal(false)));
        assert!(text.contains("(1 medium; dev-only):"), "{text}");
    }

    #[test]
    fn next_steps_are_this_scans_own_commands() {
        let text = super::summary_for("scan", &vulnerable_result(), Some(&terminal(false)));
        assert!(
            text.ends_with(
                "Next steps:\n  Browse saved findings: vorda dashboard\n  Full result as JSON:   vorda scan 'web app' --json\n"
            ),
            "{text}"
        );
        // A delta check cannot be rerun to print the same findings: only the dashboard is named.
        let delta = super::Terminal {
            again: None,
            ..terminal(false)
        };
        let text = super::summary_for("check", &vulnerable_result(), Some(&delta));
        assert!(
            text.ends_with("Next steps:\n  Browse saved findings: vorda dashboard\n"),
            "{text}"
        );
        // A command that cannot be shown on one line is left out rather than shown broken.
        let none = super::Terminal {
            again: None,
            dashboard: None,
            ..terminal(false)
        };
        let text = super::summary_for("scan", &vulnerable_result(), Some(&none));
        assert!(
            !text.contains("Next steps") && !text.contains("vorda "),
            "{text}"
        );
        let clean = json!({"status": "no-known-findings", "errors": [], "packages": [{}],
            "findings": []});
        let text = super::summary_for("scan", &clean, Some(&terminal(false)));
        assert!(
            text.ends_with("\nFull result as JSON: vorda scan 'web app' --json\n"),
            "{text}"
        );
    }

    #[test]
    fn the_rerun_command_keeps_the_scan_and_drops_alerts() {
        let args = words(&[
            "src",
            "--webhook",
            "https://example.invalid/h",
            "--ntfy",
            "https://ntfy.invalid/t",
            "--desktop",
            "--exclude",
            "my dir",
        ]);
        assert_eq!(
            super::rerun_words("scan", &args, false),
            words(&["scan", "src", "--exclude", "my dir", "--json"])
        );
        // A scan that ran online, as "scan online once" at first-run setup, reruns online.
        assert_eq!(
            super::rerun_words("scan", &words(&["src"]), true),
            words(&["scan", "src", "--online", "--json"])
        );
        assert_eq!(
            super::rerun_words("scan", &words(&["--online", "src"]), true),
            words(&["scan", "--online", "src", "--json"])
        );
        assert_eq!(
            super::rerun_words("check", &[], false),
            words(&["check", "--json"])
        );
        // The rerun prints JSON whatever output this scan asked for.
        assert_eq!(
            super::rerun_words("scan", &words(&["--format", "text", "src"]), false),
            words(&["scan", "src", "--json"])
        );
        let ran_offline = crate::domain::ScanOptions {
            offline_db: Some(true),
            ..Default::default()
        };
        assert_eq!(
            super::rerun(
                "scan",
                &words(&["src", "--format", "text", "--offline-db"]),
                &ran_offline
            ),
            Some(words(&["scan", "src", "--offline-db", "--json"]))
        );
    }

    #[test]
    fn allow_dev_only_keeps_only_all_dev_only_findings_out_of_the_exit_code() {
        let finding = |scope: &str| json!({"package": {"scope": scope}});
        let result = |findings: Vec<Value>, errors: Vec<Value>| {
            let status = if findings.is_empty() && !errors.is_empty() {
                "unknown"
            } else if findings.is_empty() {
                "no-known-findings"
            } else {
                "vulnerable"
            };
            json!({"status": status, "findings": findings, "errors": errors})
        };
        let dev = || finding("likely-dev-only");
        let runtime = || finding("reachable-unknown");
        let error = || json!({"source": "not-assessed", "error": "x"});
        for (findings, errors, without, with) in [
            (vec![dev(), dev()], vec![], 3, 0),
            (vec![dev(), runtime()], vec![], 3, 3),
            (vec![runtime()], vec![], 3, 3),
            // Something went unchecked: without the findings this scan would be unknown.
            (vec![dev()], vec![error()], 3, 2),
            (vec![dev(), runtime()], vec![error()], 3, 3),
            (vec![], vec![error()], 2, 2),
            (vec![], vec![], 0, 0),
        ] {
            let r = result(findings, errors);
            assert_eq!(super::scan_exit(&r, false), without, "{r}");
            assert_eq!(super::scan_exit(&r, true), with, "{r}");
        }
        let allow = |command: &str, args: &[&str]| {
            super::scan_args(command, &words(args)).map(|a| a.allow_dev_only)
        };
        assert!(!allow("scan", &["."]).unwrap());
        assert!(allow("scan", &[".", "--allow-dev-only"]).unwrap());
        assert!(allow("check", &["--allow-dev-only", "."]).unwrap());
        assert!(allow("inventory", &["--allow-dev-only"]).is_err());
        for args in [
            &["--allow-dev-only", "--new-advisories"][..],
            &["--from", "mirror", "--allow-dev-only"],
        ] {
            let error = allow("check", args).unwrap_err().to_string();
            assert!(error.contains("cannot be combined"), "{args:?}: {error}");
        }
        // A failed alert is never a pass, even when the findings are all dev-only.
        let failed = json!({"status": "vulnerable", "findings": [dev()], "errors": [],
            "delivery_errors": [{"channel": "webhook", "error": "refused"}]});
        assert_eq!(super::scan_exit(&failed, true), 2);
        assert_eq!(super::scan_exit(&failed, false), 3);
    }

    #[test]
    fn scan_format_names_text_or_json_and_nothing_else() {
        let format = |args: &[&str]| super::scan_args("scan", &words(args)).map(|a| a.format);
        assert_eq!(format(&[]).unwrap(), "summary");
        assert_eq!(format(&["--format", "text"]).unwrap(), "summary");
        assert_eq!(format(&["--format", "json"]).unwrap(), "json");
        assert_eq!(format(&["--json", "--format", "json"]).unwrap(), "json");
        for args in [
            &["--format", "text", "--json"][..],
            &["--json", "--format", "text"],
            &["--format", "json", "--format", "text"],
        ] {
            let error = format(args).unwrap_err().to_string();
            assert!(
                error.contains("--format text cannot be combined"),
                "{args:?}: {error}"
            );
        }
        for value in ["sarif", "cyclonedx", "spdx", "JSON", "summary"] {
            let error = format(&["--format", value]).unwrap_err().to_string();
            assert!(
                error.contains("scan --format takes text or json"),
                "{value}: {error}"
            );
        }
        assert!(format(&["--format"]).is_err());
        // inventory keeps its own formats.
        let inventory =
            |args: &[&str]| super::scan_args("inventory", &words(args)).map(|a| a.format);
        assert_eq!(inventory(&["--format", "spdx"]).unwrap(), "spdx");
        assert!(inventory(&["--format", "text"]).is_err());
    }

    #[test]
    fn a_suggested_rerun_reads_back_as_the_same_scan_or_is_left_out() {
        let ran_online = crate::domain::ScanOptions {
            offline_db: Some(false),
            ..Default::default()
        };
        // Given --offline-db, first-run setup scanned online once. Adding --online would
        // make a usage error, and leaving it out a different scan: no command.
        assert_eq!(
            super::rerun("scan", &words(&["--offline-db", "empty"]), &ran_online),
            None
        );
        assert_eq!(
            super::rerun("scan", &words(&["empty"]), &ran_online),
            Some(words(&["scan", "empty", "--online", "--json"]))
        );
        let ran_offline = crate::domain::ScanOptions {
            offline_db: Some(true),
            ..Default::default()
        };
        assert_eq!(
            super::rerun("scan", &words(&["--offline-db", "empty"]), &ran_offline),
            Some(words(&["scan", "--offline-db", "empty", "--json"]))
        );
        // Words the parser refuses are never suggested.
        assert_eq!(
            super::rerun("scan", &words(&["--bogus"]), &ran_offline),
            None
        );
        assert_eq!(
            super::rerun("scan", &words(&["--help"]), &ran_offline),
            None
        );
    }

    #[test]
    fn commands_are_quoted_for_the_shell_or_left_out() {
        let line = |w: &[&str], ps: bool| super::command_line(&words(w), ps);
        let state = [
            "vorda",
            "--state",
            "private state",
            "scan",
            "O'Brien",
            "--json",
        ];
        assert_eq!(
            line(&state, false).as_deref(),
            Some("vorda --state 'private state' scan 'O'\\''Brien' --json")
        );
        assert_eq!(
            line(&state, true).as_deref(),
            Some("vorda --state 'private state' scan 'O''Brien' --json")
        );
        assert_eq!(
            line(&["vorda", "scan", "C:\\src\\app", "--json"], true).as_deref(),
            Some("vorda scan C:\\src\\app --json")
        );
        for ps in [false, true] {
            assert_eq!(line(&["vorda", "scan", "a\nb"], ps), None, "a line break");
            assert_eq!(
                line(&["vorda", "scan", "a\u{202e}b"], ps),
                None,
                "a direction override"
            );
        }
        assert_eq!(line(&["vorda", "scan", "it\u{2019}s"], true), None);
        assert!(line(&["vorda", "scan", "it\u{2019}s"], false).is_some());
        for (word, ps) in [
            ("$HOME", true),
            ("a,b", true),
            ("@x", true),
            ("$HOME", false),
        ] {
            let text = line(&["vorda", word], ps).unwrap();
            assert!(text.ends_with(&format!(" '{word}'")), "{text}");
        }
        // The POSIX line reads back as the same words.
        let back = shell_words::split(&line(&state, false).unwrap()).unwrap();
        assert_eq!(back, words(&state));
    }

    /// `upgrade` for one package found with the advisories `found`, each `(id, [complete OSV
    /// entries])`, whose offline list also holds `others`. Whatever it names is checked: a fixed
    /// event of a version range in that list, above the installed version and outside every
    /// entry of every advisory listed.
    fn advise_with(
        ecosystem: &str,
        installed: &str,
        found: &[(&str, Value)],
        others: &[(&str, Value)],
    ) -> String {
        let findings: Vec<Value> = found
            .iter()
            .map(|(id, _)| {
                json!({"advisory": id, "alias_provenance": [{"id": id}],
                    "package": {"ecosystem": ecosystem, "name": "pkg", "version": installed}})
            })
            .collect();
        let group: Vec<&Value> = findings.iter().collect();
        let listed: crate::scanner::osvdb::Entries = found
            .iter()
            .chain(others)
            .flat_map(|(id, entries)| {
                entries
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|e| (id.to_string(), e.clone()))
            })
            .collect();
        let text = super::upgrade(&group, &|_| Some(listed.clone()));
        if let Some(rest) = text.strip_prefix("; advisories list a fix in ") {
            let named = rest.split([' ', ';']).next().unwrap();
            let version = match ecosystem {
                "Go" => named.trim_start_matches('v'),
                _ => named,
            };
            let above = crate::scanner::versions::candidates(ecosystem, installed, [version]);
            assert_eq!(
                above.map(|a| a.len()),
                Some(1),
                "{text}: not above {installed}"
            );
            let advised = listed.iter().any(|(_, e)| {
                crate::scanner::array(&e["ranges"])
                    .iter()
                    .filter(|r| r["type"] == "SEMVER" || r["type"] == "ECOSYSTEM")
                    .flat_map(|r| crate::scanner::array(&r["events"]))
                    .any(|ev| ev["fixed"] == version)
            });
            assert!(advised, "{text}: no advisory names {version} as fixed");
            for (id, e) in &listed {
                assert_eq!(
                    crate::scanner::versions::evaluate(ecosystem, version, id, e),
                    crate::scanner::versions::Verdict::NotAffected,
                    "{text}: {id} still affects {version}"
                );
            }
        } else {
            assert_eq!(text, UNPROVEN);
        }
        text
    }

    const UNPROVEN: &str = "; no proven fixed version";

    fn advise(ecosystem: &str, installed: &str, advisories: &[(&str, Value)]) -> String {
        advise_with(ecosystem, installed, advisories, &[])
    }

    fn range(events: Value) -> Value {
        json!({"type": "ECOSYSTEM", "events": events})
    }

    /// One complete OSV entry with `ranges` and `versions`.
    fn entry(ranges: &[Value], versions: &[&str]) -> Value {
        json!({"ranges": ranges, "versions": versions})
    }

    fn fixed_in(version: &str) -> Value {
        json!([entry(
            &[range(json!([{"introduced": "0"}, {"fixed": version}]))],
            &[]
        )])
    }

    fn open() -> Value {
        json!([entry(&[range(json!([{"introduced": "0"}]))], &[])])
    }

    #[test]
    fn real_osv_records_from_the_reviews() {
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/osv-upgrade");
        let record = |id: &str| -> Value {
            serde_json::from_str(&std::fs::read_to_string(dir.join(format!("{id}.json"))).unwrap())
                .unwrap()
        };
        let entries = |ids: &[&str]| -> Value {
            json!(ids
                .iter()
                .flat_map(|id| record(id)["affected"].as_array().unwrap().clone())
                .collect::<Vec<_>>())
        };
        // go-guerrilla 1.6.7 is still listed by CVE-2026-115578 (GHSA-hghq-53p7-c582), and
        // 1.6.7-1, its other fix, is below CVE-2025-31135's fix: no listed version fixes both.
        let text = advise(
            "Go",
            "v1.6.0",
            &[
                (
                    "CVE-2025-31135",
                    entries(&["GHSA-c2c3-pqw5-5p7c", "GO-2025-3588"]),
                ),
                (
                    "CVE-2026-115578",
                    entries(&["GHSA-hghq-53p7-c582", "GO-2026-7019"]),
                ),
            ],
        );
        assert_eq!(text, UNPROVEN);
        // html-janitor: CVE-2017-0928 has no fix; GitHub only says the last affected
        // release is below 2.0.4, which was never published. 2.0.4 is not a target, and 2.0.3
        // (CVE-2017-0931's fix) is still inside CVE-2017-0928.
        let text = advise(
            "npm",
            "0.0.1",
            &[
                ("CVE-2017-0928", entries(&["GHSA-fx46-whrj-73v5"])),
                ("CVE-2017-0931", entries(&["GHSA-hfj4-96f7-6r5g"])),
            ],
        );
        assert_eq!(text, UNPROVEN);
        // Found for CVE-2017-0931 alone, the package's other advisory still rules out 2.0.3.
        let text = advise_with(
            "npm",
            "0.0.1",
            &[("CVE-2017-0931", entries(&["GHSA-hfj4-96f7-6r5g"]))],
            &[("CVE-2017-0928", entries(&["GHSA-fx46-whrj-73v5"]))],
        );
        assert_eq!(text, UNPROVEN);
        // With no other advisory listed for the package, its own fix is the target.
        let text = advise(
            "npm",
            "0.0.1",
            &[("CVE-2017-0931", entries(&["GHSA-hfj4-96f7-6r5g"]))],
        );
        assert_eq!(text, "; advisories list a fix in 2.0.3 (major upgrade)");
    }

    #[test]
    fn the_review_repros_name_no_version_a_rescan_would_still_flag() {
        // Advisory A lists 1.2.0 outright, so B's fix 1.2.0 is not a fix for both.
        let a = json!([entry(
            &[range(json!([{"introduced": "0"}, {"fixed": "1.1.0"}]))],
            &["1.2.0"]
        )]);
        let text = advise("npm", "1.0.0", &[("A", a), ("B", fixed_in("1.2.0"))]);
        assert_eq!(text, UNPROVEN);
        // The only listed fix is older than the installed version.
        let older = json!([entry(
            &[range(
                json!([{"introduced": "0"}, {"fixed": "1.4.0"}, {"introduced": "1.9.0"}])
            )],
            &[]
        )]);
        assert_eq!(advise("npm", "2.0.0", &[("A", older)]), UNPROVEN);
        // Two advisories fixed in 0.44.3, one with no fix.
        let text = advise(
            "crates.io",
            "0.44.2",
            &[
                ("RUSTSEC-2026-0231", fixed_in("0.44.3")),
                ("RUSTSEC-2026-0232", fixed_in("0.44.3")),
                ("RUSTSEC-2026-0243", open()),
            ],
        );
        assert_eq!(text, UNPROVEN);
        // One version fixes all, even when the advisories share it.
        let bc = |fix: &str| fixed_in(fix);
        let last = json!([entry(
            &[range(
                json!([{"introduced": "0"}, {"last_affected": "1.70"}])
            )],
            &[]
        )]);
        let text = advise(
            "Maven",
            "1.70",
            &[
                ("A", bc("1.78")),
                ("B", bc("1.78")),
                ("C", bc("1.78")),
                ("D", last),
            ],
        );
        assert_eq!(text, "; advisories list a fix in 1.78 (for all 4)");
        // Several versions fix every advisory: the lowest is named.
        let two_lines = json!([entry(
            &[
                range(json!([{"introduced": "0"}, {"fixed": "3.0.0"}])),
                range(json!([{"introduced": "4.0.0"}, {"fixed": "4.1.0"}])),
            ],
            &[]
        )]);
        let text = advise(
            "npm",
            "2.2.4",
            &[("A", bc("3.5.0")), ("B", bc("3.4.0")), ("C", two_lines)],
        );
        assert_eq!(
            text,
            "; advisories list a fix in 3.5.0 (for all 3, major upgrade)"
        );
        // Entries that are not all known verify nothing.
        let findings = [json!({"advisory": "A", "fixed": ["1.0.1"],
            "alias_provenance": [{"id": "A"}],
            "package": {"ecosystem": "npm", "name": "p", "version": "1.0.0"}})];
        let group: Vec<&Value> = findings.iter().collect();
        assert_eq!(super::upgrade(&group, &|_| None), UNPROVEN);
    }

    #[test]
    fn the_second_review_repros_name_no_unpublished_or_still_flagged_version() {
        // PyPI records carry git ranges whose `fixed` is a commit, not a version; the
        // version ranges still decide.
        let commit = "0a1b2c3d4e5f60718293a4b5c6d7e8f901234567";
        let pysec = json!([{"ranges": [
            {"type": "GIT", "repo": "https://github.com/jpadilla/pyjwt",
                "events": [{"introduced": "0"}, {"fixed": commit}]},
            range(json!([{"introduced": "0"}, {"fixed": "1.5.3"}])),
        ]}]);
        assert_eq!(
            advise("PyPI", "1.5.2", &[("PYSEC-2017-24", pysec.clone())]),
            "; advisories list a fix in 1.5.3"
        );
        // PyJWT 1.5.2: an advisory with only a last affected version is fixed by a later release.
        let last = json!([entry(
            &[range(
                json!([{"introduced": "0"}, {"last_affected": "2.10.1"}])
            )],
            &[]
        )]);
        assert_eq!(
            advise(
                "PyPI",
                "1.5.2",
                &[
                    ("PYSEC-2017-24", pysec),
                    ("CVE-2025-45768", last),
                    ("CVE-2026-0001", fixed_in("2.11.0")),
                ]
            ),
            "; advisories list a fix in 2.11.0 (for all 3, major upgrade)"
        );
        // GitHub's "< X" with no fix is not a release (commons-httpclient
        // never published 4.0, babel-traverse never published 7.23.2).
        let bounded = |introduced: &str, bound: &str| {
            json!([{"ranges": [range(json!([{"introduced": introduced}]))],
                "database_specific": {"last_known_affected_version_range": bound}}])
        };
        assert_eq!(
            advise(
                "Maven",
                "3.1",
                &[("GHSA-3832-9276-x7gf", bounded("3.0", "< 4.0"))]
            ),
            UNPROVEN
        );
        assert_eq!(
            advise(
                "npm",
                "6.26.0",
                &[("GHSA-67hx-6x53-jw92", bounded("0", "< 7.23.2"))]
            ),
            UNPROVEN
        );
        // A published fix from another advisory above GitHub's bound clears it, as a rescan does.
        assert_eq!(
            advise(
                "npm",
                "1.0.0",
                &[("A", fixed_in("3.0.0")), ("B", bounded("0", "< 2.0.4"))]
            ),
            "; advisories list a fix in 3.0.0 (for both, major upgrade)"
        );
        // GitHub's "<= 2.0.3" with no fix leaves every later version unknown, not fixed.
        assert_eq!(
            advise(
                "npm",
                "1.0.0",
                &[("A", fixed_in("3.0.0")), ("B", bounded("0", "<= 2.0.3"))]
            ),
            UNPROVEN
        );
        // lodash 2.4.2: 4.17.21 fixes what was found, but another advisory listed for
        // lodash covers 4.0.0 up to 4.17.23: the target is 4.17.23.
        let found = [("A", fixed_in("4.17.21")), ("B", fixed_in("4.17.21"))];
        let later = json!([entry(
            &[range(
                json!([{"introduced": "4.0.0"}, {"fixed": "4.17.23"}])
            )],
            &[]
        )]);
        assert_eq!(
            advise_with("npm", "2.4.2", &found, &[("CVE-2025-13465", later)]),
            "; advisories list a fix in 4.17.23 (for both, major upgrade)"
        );
        // With no fix for that one, no version is proven.
        let open_later = json!([entry(&[range(json!([{"introduced": "4.0.0"}]))], &[])]);
        assert_eq!(
            advise_with("npm", "2.4.2", &found, &[("CVE-2026-4800", open_later)]),
            UNPROVEN
        );
        // A finding whose record is not in the package's list proves nothing.
        let findings = [
            json!({"advisory": "A", "alias_provenance": [{"id": "elsewhere"}],
            "package": {"ecosystem": "npm", "name": "p", "version": "1.0.0"}}),
        ];
        let group: Vec<&Value> = findings.iter().collect();
        let listed = vec![("A".to_string(), fixed_in("1.0.1")[0].clone())];
        assert_eq!(super::upgrade(&group, &|_| Some(listed.clone())), UNPROVEN);
        // 1.0.1 and 2.0.1 both clear everything listed: the lower one.
        let two = json!([entry(
            &[range(json!([{"introduced": "2.0.0"}, {"fixed": "2.0.1"}]))],
            &[]
        )]);
        assert_eq!(
            advise_with("npm", "1.0.0", &[("A", fixed_in("1.0.1"))], &[("B", two)]),
            "; advisories list a fix in 1.0.1"
        );
    }

    #[test]
    fn an_online_scan_names_no_version() {
        use crate::scanner::feeds::{self, FeedSource};
        // The online fetcher keeps no version lists, so A's listing of 1.2.0 is not
        // known and B's fix 1.2.0 looked like a fix for both. Online, no version is named.
        struct Online;
        impl FeedSource for Online {
            fn get(&mut self, url: &str, _: Option<&Value>) -> crate::Result<Value> {
                let record = |id: &str, fixed: &str| {
                    json!({"id": id, "affected": [{"package": {"ecosystem": "npm",
                        "name": "online-only"}, "ranges": [{"type": "SEMVER",
                        "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]})
                };
                let data = if url == feeds::KEV {
                    json!({"vulnerabilities": []})
                } else if url.ends_with("/querybatch") {
                    json!({"results": [{"vulns": [{"id": "GHSA-a"}, {"id": "GHSA-b"}]}]})
                } else if url.ends_with("/vulns/GHSA-a") {
                    record("GHSA-a", "1.1.0")
                } else if url.ends_with("/vulns/GHSA-b") {
                    record("GHSA-b", "1.2.0")
                } else {
                    json!({})
                };
                Ok(json!({"data": data, "source_url": url, "fetched_at": "2026-12-06T00:00:00Z"}))
            }
        }
        let package: crate::domain::Package = serde_json::from_value(json!({"name": "online-only",
            "version": "1.0.0", "ecosystem": "npm", "path": "/repo/package-lock.json",
            "scope": "runtime"}))
        .unwrap();
        // What an earlier offline scan in this process read is not evidence for this one.
        let stale = |fixed: &str| json!({"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": fixed}]}]});
        crate::scanner::osvdb::remember_package_index(
            "npm",
            "online-only",
            vec![
                ("GHSA-a".into(), stale("1.1.0")),
                ("GHSA-b".into(), stale("1.2.0")),
            ],
        );
        let mut result = Value::Object(feeds::scan(&[package], &mut Online).unwrap());
        result["status"] = json!("vulnerable");
        assert_eq!(
            crate::scanner::array(&result["findings"]).len(),
            2,
            "{result}"
        );
        let text = super::summary_for("scan", &result, Some(&super::Terminal::new(Ok(None), None)));
        let line = text.lines().find(|l| l.contains("online-only")).unwrap();
        assert!(
            line.ends_with("2 advisories; no proven fixed version"),
            "{text}"
        );
    }

    #[test]
    fn upgrades_across_every_version_scheme() {
        // installed, a patch, a minor, the next major, a pre-release of the minor, an older one,
        // and a patch of the minor.
        let schemes = [
            (
                "npm",
                [
                    "1.0.0",
                    "1.0.1",
                    "1.2.0",
                    "2.0.0",
                    "1.2.0-rc.1",
                    "0.9.0",
                    "1.2.1",
                ],
            ),
            (
                "Go",
                [
                    "v1.0.0",
                    "1.0.1",
                    "1.2.0",
                    "2.0.0",
                    "1.2.0-rc.1",
                    "0.9.0",
                    "1.2.1",
                ],
            ),
            (
                "crates.io",
                [
                    "0.3.1",
                    "0.3.2",
                    "0.3.5",
                    "0.4.0",
                    "0.3.5-alpha.1",
                    "0.2.0",
                    "0.3.6",
                ],
            ),
            (
                "PyPI",
                ["1.0", "1.0.1", "1.2", "2.0", "1.2rc1", "0.9", "1.2.1"],
            ),
            (
                "RubyGems",
                [
                    "1.0.0",
                    "1.0.1",
                    "1.2.0",
                    "2.0.0",
                    "1.2.0.rc1",
                    "0.9.0",
                    "1.2.1",
                ],
            ),
            (
                "Maven",
                ["1.0", "1.0.1", "1.2", "2.0", "1.2-rc1", "0.9", "1.2.1"],
            ),
            (
                "NuGet",
                [
                    "1.0.0",
                    "1.0.1",
                    "1.2.0",
                    "2.0.0",
                    "1.2.0-rc.1",
                    "0.9.0",
                    "1.2.1",
                ],
            ),
            (
                "Packagist",
                [
                    "1.0.0",
                    "1.0.1",
                    "1.2.0",
                    "2.0.0",
                    "1.2.0-RC1",
                    "0.9.0",
                    "1.2.1",
                ],
            ),
        ];
        for (ecosystem, [i, patch, minor, major, pre, older, next]) in schemes {
            let v = |x: &str| match ecosystem {
                "Go" => format!("v{x}"),
                _ => x.to_string(),
            };
            let listed = |fix: &str, also: &str| {
                json!([entry(
                    &[range(json!([{"introduced": "0"}, {"fixed": fix}]))],
                    &[also]
                )])
            };
            let last = json!([entry(
                &[range(json!([{"introduced": "0"}, {"last_affected": i}]))],
                &[]
            )]);
            let reopened = json!([entry(
                &[range(json!([{"introduced": "0"}, {"fixed": older}]))],
                &[]
            )]);
            let cases: Vec<(Vec<(&str, Value)>, String)> = vec![
                (
                    vec![("A", fixed_in(patch))],
                    format!("; advisories list a fix in {}", v(patch)),
                ),
                (
                    vec![("A", fixed_in(patch)), ("B", fixed_in(minor))],
                    format!("; advisories list a fix in {} (for both)", v(minor)),
                ),
                (
                    vec![("A", fixed_in(minor)), ("B", listed(patch, minor))],
                    UNPROVEN.into(),
                ),
                (vec![("A", fixed_in(patch)), ("B", open())], UNPROVEN.into()),
                (vec![("A", reopened)], UNPROVEN.into()),
                (
                    vec![("A", fixed_in(pre)), ("B", fixed_in(minor))],
                    format!("; advisories list a fix in {} (for both)", v(minor)),
                ),
                (
                    vec![("A", fixed_in(pre))],
                    format!("; advisories list a fix in {} (pre-release)", v(pre)),
                ),
                (
                    vec![("A", fixed_in(major))],
                    format!("; advisories list a fix in {} (major upgrade)", v(major)),
                ),
                (
                    vec![("A", last), ("B", fixed_in(patch))],
                    format!("; advisories list a fix in {} (for both)", v(patch)),
                ),
                (
                    vec![
                        ("A", fixed_in(patch)),
                        ("B", fixed_in(minor)),
                        ("C", open()),
                    ],
                    UNPROVEN.into(),
                ),
                // The pre-release and a later stable release both fix everything: the stable one.
                (
                    vec![
                        ("A", fixed_in(pre)),
                        (
                            "B",
                            json!([entry(
                                &[
                                    range(json!([{"introduced": "0"}, {"fixed": pre}])),
                                    range(json!([{"introduced": minor}, {"fixed": next}])),
                                ],
                                &[]
                            )]),
                        ),
                    ],
                    format!("; advisories list a fix in {} (for both)", v(next)),
                ),
                (vec![("A", listed(patch, patch))], UNPROVEN.into()),
            ];
            for (n, (advisories, expected)) in cases.into_iter().enumerate() {
                assert_eq!(
                    advise(ecosystem, i, &advisories),
                    expected,
                    "{ecosystem} case {n}"
                );
            }
        }
    }
}
