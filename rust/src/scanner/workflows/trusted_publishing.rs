use super::{adhoc_packages, npm_command, package_commands};
use super::{cut, redact, Mark, Place, Report, Tree};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashSet;

const RULE: &str = "use-trusted-publishing";
const NPM_URLS: &[&str] = &["https://registry.npmjs.org", "https://registry.npmjs.org/"];
const PUBLISH_COMMAND_MESSAGE: &str = "this package publishing command runs without id-token: write; consider configuring trusted publishing for the registry";
const PYPI_URLS: &[&str] = &[
    "https://upload.pypi.org/legacy/",
    "https://test.pypi.org/legacy/",
];

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Registry<'a> {
    Default,
    Unresolved(&'a str),
    UnresolvedShell(&'static str),
    Custom,
}

fn registry<'a>(key: &'a str, value: &str, defaults: &[&str]) -> Registry<'a> {
    if defaults.contains(&value) {
        Registry::Default
    } else if value.contains('$') || value.strip_prefix('%').is_some_and(|v| v.contains('%')) {
        Registry::Unresolved(key)
    } else {
        Registry::Custom
    }
}

fn manual_input(tree: &Tree, step: usize) -> Option<(Mark, &'static str, Registry<'static>)> {
    let uses = tree.get(step, "uses")?;
    let (name, _) = super::uses_str(tree, uses)?.split_once('@')?;
    let inputs = tree.get(step, "with")?;
    let input = |key| tree.get(inputs, key).and_then(|v| tree.str(v));
    let destination = |key, allowed: &[&str]| {
        input(key).map_or(Registry::Default, |value| registry(key, value, allowed))
    };
    let explicit = |key| input(key).is_some_and(|v| !v.trim().is_empty() && v != "null");
    let (key, registry) = if name.eq_ignore_ascii_case("pypa/gh-action-pypi-publish")
        && explicit("password")
    {
        (
            "password",
            destination("repository-url", PYPI_URLS).max(destination("repository_url", PYPI_URLS)),
        )
    } else if name.eq_ignore_ascii_case("rubygems/release-gem")
        && input("setup-trusted-publisher").is_some_and(|v| v.eq_ignore_ascii_case("false"))
    {
        ("setup-trusted-publisher", Registry::Default)
    } else if name.eq_ignore_ascii_case("rubygems/configure-rubygems-credentials")
        && explicit("api-token")
    {
        (
            "api-token",
            destination("gem-server", &["https://rubygems.org"]),
        )
    } else if name.eq_ignore_ascii_case("actions/setup-node")
        && input("always-auth").is_some_and(|v| v.eq_ignore_ascii_case("true"))
    {
        ("always-auth", destination("registry-url", NPM_URLS))
    } else {
        return None;
    };
    Some((tree.mark(uses), key, registry))
}

fn twine_registry<'a>(args: &[&str], env: &package_commands::Environment) -> Registry<'a> {
    if let Some(reason) = env.shell_reason_for(false) {
        return Registry::UnresolvedShell(reason);
    }
    const URL: &str = "--repository-url";
    const CONFIG: &str = "--config-file";
    let mut repo = None;
    let mut url = None;
    let mut config = false;
    let mut args = args.iter().copied();
    while let Some(word) = args.next() {
        if word == "--" {
            break;
        }
        let (key, inline) = word
            .split_once('=')
            .map_or((word, None), |(k, v)| (k, Some(v)));
        match key {
            URL | "-r" | "--repository" | CONFIG | "-u" | "--username" | "-p" | "--password"
            | "--comment" | "-c" | "--identity" | "-i" | "--sign-with" | "--cert"
            | "--client-cert" => {
                let Some(value) = inline.or_else(|| args.next().filter(|v| !v.starts_with('-')))
                else {
                    return Registry::Unresolved("Twine option value");
                };
                match key {
                    URL => url = Some(value),
                    "-r" => repo = Some(("-r", value)),
                    "--repository" => repo = Some(("--repository", value)),
                    CONFIG => config = true,
                    _ => {}
                }
            }
            _ if word.starts_with("-r") && !word.starts_with("--") => {
                repo = Some(("-r", &word[2..]));
            }
            _ => {}
        }
    }
    let destination = url.map(|value| (URL, value)).or_else(|| {
        env.get("TWINE_REPOSITORY_URL")
            .map(|value| ("TWINE_REPOSITORY_URL", value))
    });
    if let Some((key, value)) = destination.filter(|&(_, value)| !value.is_empty()) {
        return if value.contains(['$', '\x60', '%']) {
            Registry::Unresolved(key)
        } else if PYPI_URLS.contains(&value) {
            Registry::Default
        } else if url::Url::parse(value)
            .is_ok_and(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
        {
            Registry::Custom
        } else {
            Registry::Unresolved(key)
        };
    }
    if env.uncertain && url.is_none() {
        return Registry::Unresolved("TWINE_REPOSITORY_URL");
    }
    let (key, value) = repo
        .or_else(|| {
            env.get("TWINE_REPOSITORY")
                .map(|value| ("TWINE_REPOSITORY", value))
        })
        .unwrap_or(("--repository", "pypi"));
    let registry = registry(key, value, &["pypi", "testpypi"]);
    if config && registry == Registry::Default {
        return Registry::Unresolved(CONFIG);
    }
    registry
}

fn command_registry<'a>(name: &str, args: &[&'a str]) -> Registry<'a> {
    let options = args.iter().enumerate().map(|(i, &word)| {
        word.split_once('=')
            .unwrap_or((word, args.get(i + 1).copied().unwrap_or("")))
    });
    options
        .filter_map(|(option, value)| {
            let allowed: &[&str] = match option {
                "--registry" if name == "cargo" => &["crates-io"],
                "--registry" => NPM_URLS,
                "--repository" | "-r" if matches!(name, "uv" | "poetry" | "pdm" | "hatch") => {
                    &["pypi", "testpypi"]
                }
                "--repository-url" | "--publish-url" => PYPI_URLS,
                "--host" if matches!(name, "gem" | "bundle") => &["https://rubygems.org"],
                "--source" | "-Source" if matches!(name, "nuget" | "nuget.exe" | "dotnet") => {
                    &["https://api.nuget.org/v3/index.json", "nuget.org"]
                }
                _ => return None,
            };
            Some(registry(option, value, allowed))
        })
        .max()
        .unwrap_or(Registry::Default)
}

pub(super) fn publishing_tool<'a>(name: &'a str, args: &[&str]) -> Option<&'a str> {
    if args
        .iter()
        .any(|a| matches!(*a, "--dry-run" | "-h" | "--help"))
    {
        return None;
    }
    let mut words = args.iter().copied().skip_while(|w| w.starts_with('+'));
    let sub = package_commands::subcommand(name, &mut words);
    match name {
        "cargo" if sub == Some("publish") && !args.contains(&"-n") => Some(name),
        "hatch" | "pdm" | "poetry" | "pnpm" | "bun" | "uv" if sub == Some("publish") => Some(name),
        "uv" if sub == Some("run")
            && words.next() == Some("twine")
            && words.next() == Some("upload") =>
        {
            Some("twine")
        }
        "twine" if sub == Some("upload") => Some("twine"),
        "uvx" | "pipx" => {
            let package = if name == "pipx" {
                (sub == Some("run")).then(|| words.next()).flatten()
            } else {
                sub
            };
            (package.is_some_and(|p| p.split(['@', '=']).next() == Some("twine"))
                && words.next() == Some("upload"))
            .then_some("twine")
        }
        name if (name == "python"
            || name.strip_prefix("python").is_some_and(|v| {
                !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            }))
            && args.starts_with(&["-m", "twine", "upload"]) =>
        {
            Some("twine")
        }
        "gem" | "nuget" | "nuget.exe" if sub == Some("push") => Some(name),
        "bundle" if args.starts_with(&["exec", "gem", "push"]) => Some(name),
        "yarn"
            if sub == Some("publish")
                || (sub == Some("npm")
                    && words.next() == Some("publish")
                    && !args.contains(&"-n")) =>
        {
            Some(name)
        }
        "dotnet" if args.starts_with(&["nuget", "push"]) => Some(name),
        _ => None,
    }
}

fn id_token(tree: &Tree, root: usize, job: usize) -> bool {
    tree.get(job, "permissions")
        .or_else(|| tree.get(root, "permissions"))
        .is_some_and(|permissions| {
            tree.str(permissions) == Some("write-all")
                || tree.get(permissions, "id-token").and_then(|n| tree.str(n)) == Some("write")
        })
}

impl Report {
    pub(super) fn package_audits(&mut self, tree: &Tree, path: &str, root: usize, composite: bool) {
        let at = Place {
            path,
            tree,
            job: None,
            step: None,
            step_id: None,
            alias: None,
        };
        if composite {
            if let Some(runs) = tree.get(root, "runs") {
                let (runs, alias) = tree.resolve(runs);
                self.package_steps(at.through(alias), root, runs, None);
            }
        } else if let Some(jobs) = tree.get(root, "jobs") {
            let (jobs, alias) = tree.resolve(jobs);
            for &(id, job) in tree.map(jobs).unwrap_or_default() {
                if tree.spent() {
                    break;
                }
                let (job, through) = tree.resolve(job);
                let at = Place {
                    job: tree.str(id),
                    ..at.through(alias).through(through)
                };
                self.package_steps(at, root, job, Some(job));
            }
        }
    }

    fn package_steps(&mut self, place: Place, root: usize, owner: usize, job: Option<usize>) {
        let tree = place.tree;
        let Some(steps) = tree.get(owner, "steps") else {
            return;
        };
        let (steps, alias) = tree.resolve(steps);
        let needs_oidc = job.is_some_and(|job| !id_token(tree, root, job));
        for (i, &step) in tree.seq(steps).iter().enumerate() {
            if tree.spent() {
                break;
            }
            let (step, through) = tree.resolve(step);
            let place = Place {
                step: Some(i + 1),
                step_id: tree.get(step, "id").and_then(|id| tree.str(id)),
                ..place.through(alias).through(through)
            };
            self.package_step(place, root, job, step, needs_oidc);
        }
    }

    fn package_step(
        &mut self,
        place: Place,
        root: usize,
        job: Option<usize>,
        step: usize,
        needs_oidc: bool,
    ) {
        let tree = place.tree;
        if let Some((mark, key, registry)) = manual_input(tree, step) {
            self.check_publishing_registry(
                &place,
                mark,
                key,
                registry,
                "this action is configured for token-based publishing; use the registry's trusted publishing instead",
            );
        }
        let mut unchecked_commands = HashSet::new();
        package_commands::visit(tree, root, job, step, |mark, name, args, env| {
            let npm = npm_command::arguments(name, args)
                .and_then(|args| args.map(|args| npm_command::audit(args, env)).transpose());
            let (name, packages) = match npm {
                Ok(Some(npm_command::Audit::Install(packages))) => ("npm", packages),
                Ok(Some(npm_command::Audit::Publish(destination))) => {
                    let registry = match destination {
                        npm_command::Registry::Public => Registry::Default,
                        npm_command::Registry::Custom => Registry::Custom,
                        npm_command::Registry::Dynamic => Registry::Unresolved("--registry"),
                    };
                    if needs_oidc || matches!(registry, Registry::Unresolved(_)) {
                        self.check_publishing_registry(
                            &place,
                            mark,
                            name,
                            registry,
                            PUBLISH_COMMAND_MESSAGE,
                        );
                    }
                    return;
                }
                Ok(Some(npm_command::Audit::None)) => return,
                Err(reason) => {
                    if env.opaque_args.is_none()
                        || unchecked_commands.insert((mark, "npm-command", reason))
                    {
                        self.unchecked_package(&place, mark, "npm-command", reason);
                    }
                    return;
                }
                Ok(None) => {
                    let publisher = publishing_tool(name, args);
                    if let Some(reason) = env.opaque_args {
                        if name.is_empty()
                            || publisher.is_some_and(|tool| tool != "twine")
                            || !adhoc_packages::packages(name, args).is_empty()
                        {
                            if unchecked_commands.insert((mark, "package-command", reason)) {
                                self.unchecked_package(&place, mark, "package-command", reason);
                            }
                            return;
                        }
                        if publisher == Some("twine")
                            && !unchecked_commands.insert((mark, RULE, reason))
                        {
                            return;
                        }
                    }
                    if let Some(tool) = publisher.filter(|&tool| {
                        tool == "twine" && env.shell_reason_for(false).is_some()
                            || needs_oidc && !env.unsupported_shell()
                    }) {
                        let registry = if tool == "twine" {
                            twine_registry(args, env)
                        } else {
                            command_registry(tool, args)
                        };
                        self.check_publishing_registry(
                            &place,
                            mark,
                            name,
                            registry,
                            PUBLISH_COMMAND_MESSAGE,
                        );
                    }
                    if env.unsupported_shell() {
                        return;
                    }
                    (name, adhoc_packages::packages(name, args))
                }
            };
            if !packages.is_empty() {
                let mut digest = Sha256::new();
                digest.update(name);
                for package in &packages {
                    digest.update([0]);
                    digest.update(redact(package));
                }
                self.finding(&place, mark, json!({
                    "rule": adhoc_packages::RULE,
                    "severity": "low",
                    "permission": name,
                    "package": cut(&format!("{name} {}", packages.join(" "))),
                    "package_digest": format!("{:x}", digest.finalize()),
                    "message": "this command installs a package outside the project lockfile; record the dependency in a lockfile and install from it",
                }));
            }
        });
    }
    fn unchecked_package(&mut self, place: &Place, mark: Mark, rule: &str, reason: &str) {
        place.tree.spend(super::FINDING_WORK);
        let at = Self::line(place, mark);
        self.unchecked.push(json!({
            "rule": rule,
            "path": place.path,
            "line": at["line"],
            "column": at["column"],
            "job": place.job.map(cut),
            "step": place.step,
            "reason": reason,
        }));
    }

    fn check_publishing_registry(
        &mut self,
        place: &Place,
        mark: Mark,
        permission: &str,
        registry: Registry<'_>,
        message: &str,
    ) {
        match registry {
            Registry::Default => self.finding(
                place,
                mark,
                json!({
                    "rule": RULE,
                    "severity": "low",
                    "permission": permission,
                    "message": message,
                }),
            ),
            Registry::Unresolved(_) | Registry::UnresolvedShell(_) => {
                let (key, reason) = match registry {
                    Registry::Unresolved(key) => (
                        key,
                        "registry is set dynamically and cannot be checked offline",
                    ),
                    Registry::UnresolvedShell(reason) => ("TWINE_REPOSITORY_URL", reason),
                    _ => unreachable!(),
                };
                place.tree.spend(super::FINDING_WORK);
                let at = Self::line(place, mark);
                self.unchecked.push(json!({
                    "rule": RULE,
                    "path": place.path,
                    "line": at["line"],
                    "column": at["column"],
                    "job": place.job.map(cut),
                    "step": place.step,
                    "registry": key,
                    "reason": reason,
                }));
            }
            Registry::Custom => {}
        }
    }
}
