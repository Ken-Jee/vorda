//! `unpinned-package`: a package install in `RUN` that names a package without a version, so
//! the same Dockerfile builds whatever the mirror holds that day. Read from the command's own
//! option table for `apt-get`/`apt`, `apk add`, `yum`/`dnf`/`microdnf install`, `gem install`,
//! `pip install` (also `python -m pip` and `uv pip`) and `npm install`: options and their values
//! are passed over, local files, URLs and groups are not packages, and an operand whose value is
//! not known when the file is read (a variable, a substitution, a glob) makes the command
//! unchecked rather than clean or reported. One install command gives at most one finding,
//! listing every package it names without a version.

use super::shell::{self, Command, Word};

/// The rule id and SARIF description this module reports.
pub(in crate::scanner::iac) const RULES: [(&str, &str); 1] = [(
    "unpinned-package",
    "apt-get, apk, yum, dnf, gem, pip or npm installs a package without a version",
)];

/// What one command says about pinning.
#[derive(Debug, PartialEq)]
pub(super) enum Pinning {
    /// `tool package package ...`: every package the command names without a version.
    Unpinned(String),
    /// An operand whose value is unknown, shown as written, and why.
    Unknown(String, &'static str),
}

/// One package manager's install command: how to find it and read its operands.
struct Tool {
    /// The names the program goes by.
    programs: &'static [&'static str],
    /// The subcommands that install packages.
    installs: &'static [&'static str],
    /// Options that take the next word as their value (when not written `--name=value`).
    with_value: &'static [&'static str],
    /// Whether an operand carries a version.
    pinned: fn(&str) -> bool,
    /// Whether an operand is not a package from the repository (a file, URL or group).
    not_package: fn(&str) -> bool,
    /// Options that pin packages from a file the scan does not read (`pip -c constraints.txt`),
    /// so a bare package name beside them is not known to be unpinned.
    pins_from_file: &'static [&'static str],
}

fn apt_pinned(p: &str) -> bool {
    // `name=version`; `name/release` picks a release, not a version.
    p.split_once('=')
        .is_some_and(|(n, v)| !n.is_empty() && !v.is_empty())
}

fn apk_pinned(p: &str) -> bool {
    // `name=1.2`, `name~1.2`, `name>1.2`, `name<1.2`, `name>=1.2` and friends.
    p.find(['=', '~', '<', '>'])
        .is_some_and(|i| i > 0 && i + 1 < p.len())
}

fn rpm_pinned(p: &str) -> bool {
    // `name-version[-release]`: a `-` followed by a digit (or a variable holding the
    // version), as yum and dnf match NEVRA.
    p.char_indices()
        .any(|(i, c)| c == '-' && p[i + 1..].starts_with(|d: char| d.is_ascii_digit() || d == '$'))
}

fn gem_pinned(p: &str) -> bool {
    // `name:version`.
    p.split_once(':')
        .is_some_and(|(n, v)| !n.is_empty() && !v.is_empty())
}

fn pip_pinned(p: &str) -> bool {
    // `name==1.2` or `name===1.2`; a range (`>=`, `~=`) still floats.
    p.split_once("==")
        .is_some_and(|(n, v)| !n.is_empty() && !v.trim_start_matches('=').is_empty())
}

fn npm_pinned(p: &str) -> bool {
    // `name@1.2.3`, `@scope/name@1.2.3`, `name@v1.2.3`; a tag (`@latest`) or range (`@^1`)
    // floats. The `@` of a scope is not a version.
    let Some(at) = p.get(1..).and_then(|r| r.find('@')).map(|i| i + 1) else {
        return false;
    };
    let v = &p[at + 1..];
    let v = v.strip_prefix(['v', '=']).unwrap_or(v);
    v.starts_with(|c: char| c.is_ascii_digit() || c == '$')
}

/// A path (`/tmp/x`, `./x`) or URL. A `/` elsewhere (`${LIST//,/ }`, `name/release`) is not one.
fn file_or_url(p: &str) -> bool {
    p.starts_with(['/', '.']) || p.contains("://")
}

fn apt_file(p: &str) -> bool {
    file_or_url(p) || p.ends_with(".deb")
}

fn apk_file(p: &str) -> bool {
    file_or_url(p) || p.ends_with(".apk")
}

fn rpm_file(p: &str) -> bool {
    file_or_url(p) || p.ends_with(".rpm") || p.starts_with('@')
}

fn gem_file(p: &str) -> bool {
    file_or_url(p) || p.ends_with(".gem")
}

fn pip_file(p: &str) -> bool {
    // pip reads any operand with a `/` as a path (`app/`, `packages/common`).
    file_or_url(p)
        || (p.contains('/') && !p.contains('$'))
        || [".whl", ".tar.gz", ".zip", ".tgz", ".tar.bz2"]
            .iter()
            .any(|e| p.ends_with(e))
        || (p.contains('+') && p.contains(':'))
}

fn npm_file(p: &str) -> bool {
    // A tarball, a `git+`/`github:`/`file:`/`npm:` spec, or `user/repo` (GitHub shorthand).
    file_or_url(p)
        || p.ends_with(".tgz")
        || p.ends_with(".tar.gz")
        || p.contains(':')
        || (p.contains('/') && !p.starts_with('@'))
}

/// The value options of `pip install` and `uv pip install` (each tool's `--help` option table).
/// Some of uv's values name packages (`-P flask`) or groups (`--extra dev`), never packages to
/// install.
const PIP_VALUES: &[&str] = &[
    "-r",
    "--requirement",
    "--requirements",
    "-c",
    "--constraint",
    "--constraints",
    "--excludes",
    "-b",
    "--build-constraints",
    "--extra",
    "--group",
    "--python-platform",
    "--torch-backend",
    "-P",
    "--upgrade-package",
    "--upgrade-group",
    "--fork-strategy",
    "--exclude-newer-package",
    "--no-sources-package",
    "--reinstall-package",
    "--config-setting",
    "--config-settings-package",
    "--no-build-isolation-package",
    "--refresh-package",
    "--color",
    "--allow-insecure-host",
    "--directory",
    "--project",
    "--config-file",
    "-e",
    "--editable",
    "-t",
    "--target",
    "--platform",
    "--python-version",
    "--implementation",
    "--abi",
    "--root",
    "--prefix",
    "--src",
    "--upgrade-strategy",
    "-C",
    "--config-settings",
    "--global-option",
    "--no-binary",
    "--only-binary",
    "--progress-bar",
    "--report",
    "-i",
    "--index-url",
    "--extra-index-url",
    "-f",
    "--find-links",
    "--python",
    "--log",
    "--keyring-provider",
    "--proxy",
    "--retries",
    "--timeout",
    "--exists-action",
    "--trusted-host",
    "--cert",
    "--client-cert",
    "--cache-dir",
    "--use-feature",
    "--use-deprecated",
    "--root-user-action",
    "--override",
    "--overrides",
    "-p",
    "--index",
    "--default-index",
    "--index-strategy",
    "--resolution",
    "--prerelease",
    "--exclude-newer",
    "--link-mode",
    "--compile-bytecode-for",
];

const TOOLS: [Tool; 6] = [
    Tool {
        programs: &["apt-get", "apt"],
        installs: &["install"],
        with_value: &[
            "-o",
            "--option",
            "-t",
            "--target-release",
            "-c",
            "--config-file",
            "-a",
            "--host-architecture",
        ],
        pinned: apt_pinned,
        not_package: apt_file,
        pins_from_file: &[],
    },
    Tool {
        programs: &["apk"],
        installs: &["add"],
        with_value: &[
            "-t",
            "--virtual",
            "-X",
            "--repository",
            "-p",
            "--root",
            "--keys-dir",
            "--arch",
            "--cache-dir",
            "--cache-max-age",
            "--repositories-file",
            "--progress-fd",
            "--wait",
        ],
        pinned: apk_pinned,
        not_package: apk_file,
        pins_from_file: &[],
    },
    Tool {
        programs: &["yum", "dnf", "dnf5", "microdnf", "tdnf"],
        installs: &["install"],
        with_value: &[
            "-c",
            "--config",
            "-R",
            "--randomwait",
            "-d",
            "--debuglevel",
            "-e",
            "--errorlevel",
            "--installroot",
            "--releasever",
            "--enablerepo",
            "--disablerepo",
            "-x",
            "--exclude",
            "--setopt",
            "--repo",
            "--repoid",
            "--forcearch",
            "--disableplugin",
            "--enableplugin",
        ],
        pinned: rpm_pinned,
        not_package: rpm_file,
        pins_from_file: &[],
    },
    Tool {
        programs: &["gem"],
        installs: &["install", "i"],
        with_value: &[
            "-i",
            "--install-dir",
            "-n",
            "--bindir",
            "--source",
            "-s",
            "--platform",
            "-P",
            "--trust-policy",
            "--build-root",
            "-g",
            "--file",
            "--target-rbconfig",
        ],
        pinned: gem_pinned,
        not_package: gem_file,
        pins_from_file: &[],
    },
    Tool {
        programs: &["pip"],
        installs: &["install"],
        with_value: PIP_VALUES,
        pinned: pip_pinned,
        not_package: pip_file,
        pins_from_file: &[
            "-c",
            "--constraint",
            "--constraints",
            "--override",
            "--overrides",
        ],
    },
    Tool {
        programs: &["npm"],
        // npm's own aliases for install.
        installs: &[
            "install", "i", "add", "in", "ins", "inst", "insta", "instal", "isnt", "isnta",
            "isntal", "isntall",
        ],
        with_value: &[
            "--prefix",
            "--registry",
            "--cache",
            "--userconfig",
            "--globalconfig",
            "-w",
            "--workspace",
            "--tag",
            "--omit",
            "--include",
            "--install-strategy",
            "--loglevel",
            "--before",
            "--location",
            "--script-shell",
            "--only",
            "--also",
            "--fetch-retries",
            "--fetch-retry-factor",
            "--fetch-retry-mintimeout",
            "--fetch-retry-maxtimeout",
            "--fetch-timeout",
            "--maxsockets",
            "--os",
            "--cpu",
            "--libc",
            "--proxy",
            "--https-proxy",
            "--noproxy",
            "--cafile",
            "--ca",
            "--cert",
            "--key",
            "--local-address",
            "--user-agent",
            "--node-options",
            "--audit-level",
            "--auth-type",
            "--otp",
            "--scope",
            "--save-prefix",
            "--logs-dir",
            "--logs-max",
            "--lockfile-version",
        ],
        pinned: npm_pinned,
        not_package: npm_file,
        pins_from_file: &[],
    },
];

/// `pip3`, `pip3.12`, `pip2`: pip under a versioned name. Not `pipx` or `pipenv`.
fn pip_name(program: &str) -> bool {
    program
        .strip_prefix("pip")
        .is_some_and(|v| v.chars().all(|c| c.is_ascii_digit() || c == '.'))
}

/// The tool's name and its arguments after the program (and `-m pip` or `pip`), for
/// `python -m pip` and `uv pip`; the program and its arguments otherwise.
fn tool_words<'a>(program: &str, args: &'a [Word]) -> Option<(String, &'a [Word])> {
    if program.starts_with("python") {
        // `python3 -m pip ...`, with only options (`-I`, `-u`) before `-m`.
        let m = args.iter().position(|w| w.text == "-m")?;
        let pip = args.get(m + 1)?;
        if pip.text != "pip" || !args[..m].iter().all(|w| w.text.starts_with('-')) {
            return None;
        }
        return Some(("pip".into(), &args[m + 2..]));
    }
    if program == "uv" {
        return (args.first()?.text == "pip").then(|| ("uv pip".into(), &args[1..]));
    }
    Some((program.to_string(), args))
}

/// The operand with each `${...}` expansion written `$V`, so the operators inside the braces
/// (`${PKGS:-}`, `${PKGS:=curl}`, `${PKGS:+flask}`) are not read as version or path separators.
fn expansions_masked(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        out.push_str("$V");
        let mut depth = 0;
        let mut end = rest.len();
        for (i, c) in rest[start..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = start + i + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

/// Whether a word's value is fixed in the file: no expansion, substitution or glob.
fn literal(word: &Word) -> bool {
    word.subs.is_empty() && !word.process && !word.text.contains(['$', '*', '?', '[', '`'])
}

/// When `xargs` runs the command, its `-I`/`-i`/`--replace` string (`{}` by default), or `""`
/// for none; `None` when no `xargs` does.
fn xargs_replace(wrappers: &[Word]) -> Option<String> {
    let at = wrappers
        .iter()
        .position(|w| shell::program(&w.text) == "xargs")?;
    let mut words = wrappers[at + 1..].iter().map(|w| w.text.as_str());
    let mut replace = String::new();
    while let Some(flag) = words.next() {
        if flag == "-I" {
            replace = words.next().unwrap_or("{}").to_string();
        } else if let Some(r) = flag.strip_prefix("-I").or(flag.strip_prefix("--replace=")) {
            replace = r.to_string();
        } else if flag == "-i" || flag == "--replace" {
            replace = "{}".into();
        } else if let Some(r) = flag.strip_prefix("-i") {
            replace = r.to_string();
        }
    }
    Some(replace)
}

/// The pinning verdict for one command, or `None` when it installs nothing it can judge.
/// `set(NAME)` says whether the variable is set to a value (or one not known) where the command
/// runs: in the stage's `ENV` or `ARG`, or exported earlier in the `RUN`.
pub(super) fn check(command: &Command, set: &dyn Fn(&str) -> bool) -> Option<Pinning> {
    let (rest, assigns) = shell::unwrap(command);
    // `xargs` adds operands from input the scan does not read.
    let fed = xargs_replace(&command[..command.len() - rest.len()]);
    let (program, args) = tool_words(&shell::program(&rest.first()?.text), &rest[1..])?;
    let key = if program == "uv pip" || pip_name(&program) {
        "pip"
    } else {
        program.as_str()
    };
    let tool = TOOLS.iter().find(|t| t.programs.contains(&key))?;
    let mut words = args.iter();
    // The subcommand is the first word that is not an option (or an option's value).
    let mut skip_value = false;
    let mut install = false;
    let mut operands = Vec::new();
    let mut version_flag = false;
    // npm reads `true` or `false` after a flag as the flag's value (`--unsafe-perm true`).
    let mut skip_boolean = false;
    let takes_value = |name: &str| {
        tool.with_value.contains(&name)
            || (tool.programs == ["gem"] && matches!(name, "-v" | "--version"))
    };
    // A constraints file named by a leading assignment or a variable set in the stage.
    let variables: &[&str] = match (key, program.as_str()) {
        (_, "uv pip") => &["UV_CONSTRAINT", "UV_OVERRIDE"],
        ("pip", _) => &["PIP_CONSTRAINT"],
        _ => &[],
    };
    let mut from_file = variables.iter().any(|name| {
        assigns
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .map_or_else(|| set(name), |(_, value)| !value.is_empty())
    });
    for word in words.by_ref() {
        let text = word.text.as_str();
        if skip_value {
            skip_value = false;
            continue;
        }
        if std::mem::take(&mut skip_boolean) && matches!(text, "true" | "false") {
            continue;
        }
        if text == "--" {
            if install {
                operands.extend(words.by_ref());
            }
            break;
        }
        if text.starts_with('-') && text.len() > 1 {
            // `--name=value` or `--name value`. Short options may be grouped (`-yq`), and a short
            // option that takes a value takes the rest of its word (`-v2.4.22`, `-cFILE`) or,
            // at the end of the word (`-yt RELEASE`), the next word.
            let names: Vec<String> = if text.starts_with("--") {
                vec![text.split_once('=').map_or(text, |(n, _)| n).to_string()]
            } else {
                let mut names = Vec::new();
                for (i, c) in text.char_indices().skip(1) {
                    names.push(format!("-{c}"));
                    if takes_value(&format!("-{c}")) {
                        skip_value = i + c.len_utf8() == text.len();
                        break;
                    }
                }
                names
            };
            for name in &names {
                version_flag |=
                    tool.programs == ["gem"] && matches!(name.as_str(), "-v" | "--version");
                from_file |= tool.pins_from_file.contains(&name.as_str());
            }
            if text.starts_with("--") {
                skip_value = takes_value(&names[0]) && !text.contains('=');
            }
            skip_boolean = tool.programs == ["npm"] && !skip_value && !text.contains('=');
            continue;
        }
        if !install {
            if tool.installs.contains(&text) {
                install = true;
                continue;
            }
            // Another subcommand (`apt-get update`, `apk del`): nothing to judge.
            return None;
        }
        operands.push(word);
    }
    if !install || version_flag {
        return None;
    }
    // A bare package is unpinned whatever an unknown operand beside it holds; with no bare
    // package, an unknown operand leaves the command unchecked. A constraints file may pin bare
    // names, so with one they are unknown too.
    let mut unpinned: Vec<&str> = Vec::new();
    let mut unknown = None;
    for word in operands {
        let text = word.text.as_str();
        // `xargs -I {} pip install {}` (or `find -exec`): the word is replaced by input the
        // scan does not read.
        let replaced = text.contains("{}")
            || fed
                .as_deref()
                .is_some_and(|r| !r.is_empty() && text.contains(r));
        // A version or a path is judged from how the operand is written, even when part of it
        // is a variable (`postgresql-$PG_MAJOR=$PG_VERSION` is pinned, `/tmp/$x.deb` a file).
        // A substitution's output is unknown whatever its script text looks like.
        let substituted = !word.subs.is_empty() || word.process || text.contains('`') || replaced;
        let shape = expansions_masked(text);
        if !substituted && ((tool.not_package)(&shape) || (tool.pinned)(&shape)) {
            continue;
        }
        if literal(word) && !from_file && !replaced {
            if !unpinned.contains(&text) {
                unpinned.push(text);
            }
        } else {
            unknown.get_or_insert_with(|| format!("{program} {text}"));
        }
    }
    if !unpinned.is_empty() {
        return Some(Pinning::Unpinned(format!(
            "{program} {}",
            unpinned.join(" ")
        )));
    }
    let reason = if from_file {
        "versions may be pinned by a constraints file the scan does not read"
    } else if unknown.is_none() && fed.is_some() {
        "package list is read by xargs from input the scan does not read"
    } else {
        "package list is not known when the file is read"
    };
    if fed.is_some() {
        unknown.get_or_insert_with(|| format!("xargs {program}"));
    }
    unknown.map(|shown| Pinning::Unknown(shown, reason))
}

#[cfg(test)]
mod tests {
    use super::{check, Pinning};
    use crate::scanner::iac::dockerfile::Budget;
    use crate::scanner::iac::shell;

    fn verdict(script: &str) -> Vec<Option<Pinning>> {
        verdict_with(script, &[])
    }

    /// The verdicts with the named variables set in the stage.
    fn verdict_with(script: &str, set: &[&str]) -> Vec<Option<Pinning>> {
        let budget = Budget::new(1 << 20);
        shell::parse(script, &budget)
            .iter()
            .flatten()
            .map(|c| check(c, &|name| set.contains(&name)))
            .filter(Option::is_some)
            .collect()
    }

    fn unknown(script: &str, set: &[&str]) -> Option<(String, &'static str)> {
        match verdict_with(script, set).into_iter().flatten().next() {
            Some(Pinning::Unknown(shown, reason)) => Some((shown, reason)),
            _ => None,
        }
    }

    fn unpinned(script: &str) -> Option<String> {
        match verdict(script).into_iter().flatten().next() {
            Some(Pinning::Unpinned(s)) => Some(s),
            _ => None,
        }
    }

    #[test]
    fn unpinned_installs_are_reported_with_the_first_bare_package() {
        for (script, shown) in [
            ("apt-get install -y curl", "apt-get curl"),
            (
                "apt-get -y install --no-install-recommends ca-certificates=2023 curl",
                "apt-get curl",
            ),
            (
                "apt-get install -o Dpkg::Options::=--force-confold -y vim",
                "apt-get vim",
            ),
            (
                "apt-get install -t bookworm-backports -y git",
                "apt-get git",
            ),
            ("apt install -y nginx/bookworm", "apt nginx/bookworm"),
            (
                "sudo DEBIAN_FRONTEND=noninteractive apt-get install -yq tzdata",
                "apt-get tzdata",
            ),
            ("apk add --update py2-pip", "apk py2-pip"),
            // Unquoted, `>5` is a redirection, so bash itself is unpinned.
            ("apk add bash>5", "apk bash"),
            (
                "apk add --no-cache --virtual .build-deps gcc musl-dev=1.2",
                "apk gcc",
            ),
            ("apk --no-cache add -t deps make", "apk make"),
            ("yum install -y httpd", "yum httpd"),
            (
                "yum -y --setopt tsflags=nodocs install bash-5.1 nginx",
                "yum nginx",
            ),
            ("dnf install -y python3-devel", "dnf python3-devel"),
            ("microdnf install shadow-utils", "microdnf shadow-utils"),
            ("gem install bundler", "gem bundler"),
            ("gem install --no-document rails -N", "gem rails"),
            ("gem i nokogiri", "gem nokogiri"),
        ] {
            assert_eq!(unpinned(script).as_deref(), Some(shown), "{script}");
        }
        assert_eq!(
            unpinned("apt-get install -y curl $EXTRA").as_deref(),
            Some("apt-get curl")
        );
        // Each command is judged on its own: only the unpinned `jq` install is reported.
        assert_eq!(
            verdict("apt-get update && apt-get install -y curl=7.88 && apt-get install -y jq"),
            [Some(Pinning::Unpinned("apt-get jq".into()))]
        );
    }

    #[test]
    fn pinned_installs_files_groups_and_other_subcommands_are_clean() {
        for script in [
            "apt-get install -y curl=7.88.1-10 jq=1.6-2",
            "apt-get update",
            "apt-get install -y ./local.deb /tmp/x.deb",
            "apt-get install -f",
            "apk add --no-cache curl=8.5.0-r0 jq~1.7 'bash>5'",
            "apk add /tmp/pkg.apk",
            "apk del curl",
            "apk update",
            "yum install -y httpd-2.4.57 mod_ssl-2.4.57-1.el9",
            "yum install -y https://example.com/x.rpm /tmp/y.rpm @development",
            "yum update -y",
            "yum groupinstall -y 'Development Tools'",
            "dnf -y install nginx-1:1.24.0",
            "gem install bundler -v 2.4.22",
            "gem install bundler --version=2.4.22",
            "gem install rails:7.1.0",
            "gem install ./local.gem",
            "gem update --system",
            "echo apt-get install curl",
            "apt-get install -y postgresql-$PG_MAJOR=$PG_VERSION",
            "apk add nginx=${NGINX_VERSION}",
            "yum install -y nginx-${NGINX_VERSION}",
            "apk add /tmp/packages/nginx-module-${module}-${NGINX_VERSION}*.apk",
            "apt-get install -y /tmp/packages/nginx_${V}.deb",
        ] {
            assert_eq!(unpinned(script), None, "{script}");
            assert!(
                !matches!(verdict(script).first(), Some(Some(Pinning::Unknown(..)))),
                "{script}"
            );
        }
    }

    #[test]
    fn unknown_operands_are_unchecked_not_judged() {
        for script in [
            "apt-get install -y $PACKAGES",
            "apt-get install -y \"${BUILD_DEPS}\"",
            "apk add $(cat /tmp/pkgs)",
            "yum install -y python3*",
            "gem install `cat gems.txt`",
            "apk add --no-cache ${PACKAGES//,/ }",
            "apt-get install -y postgresql-$PG_MAJOR-jit",
        ] {
            assert!(
                matches!(verdict(script).first(), Some(Some(Pinning::Unknown(..)))),
                "{script}: {:?}",
                verdict(script)
            );
        }
    }

    #[test]
    fn one_finding_per_command_lists_every_bare_package() {
        for (script, shown) in [
            ("apt-get install -y curl jq=1.6 vim", "apt-get curl vim"),
            ("apk add curl curl git", "apk curl git"),
            ("yum install -y gcc make-4.3 git", "yum gcc git"),
            (
                "pip install -U pip setuptools wheel",
                "pip pip setuptools wheel",
            ),
            ("npm i -g pm2 yarn@1.22.19 nodemon", "npm pm2 nodemon"),
        ] {
            assert_eq!(
                verdict(script),
                [Some(Pinning::Unpinned(shown.into()))],
                "{script}"
            );
        }
    }

    #[test]
    fn pip_and_npm_installs_without_a_version_are_reported() {
        for (script, shown) in [
            (
                "pip install --no-cache-dir cryptography",
                "pip cryptography",
            ),
            ("pip3 install cryptography", "pip3 cryptography"),
            ("pip3.12 install --user black", "pip3.12 black"),
            ("python3 -m pip install --upgrade pip", "pip pip"),
            ("python -I -m pip install requests", "pip requests"),
            ("uv pip install --system flask", "uv pip flask"),
            ("pip install -r requirements.txt gunicorn", "pip gunicorn"),
            ("pip install 'django>=4'", "pip django>=4"),
            (
                "pip install --index-url https://pypi.example/simple foo",
                "pip foo",
            ),
            ("sudo -H pip install ansible", "pip ansible"),
            ("PIP_NO_CACHE_DIR=1 pip install -q numpy", "pip numpy"),
            ("npm i -g pm2", "npm pm2"),
            ("npm install -g npm@latest", "npm npm@latest"),
            ("npm install --global @angular/cli", "npm @angular/cli"),
            ("npm i -g yarn@^1", "npm yarn@^1"),
            ("npm install --prefix /app express", "npm express"),
            (
                "npm install -g --registry https://r.example typescript",
                "npm typescript",
            ),
            ("npm add -D eslint", "npm eslint"),
        ] {
            assert_eq!(unpinned(script).as_deref(), Some(shown), "{script}");
        }
    }

    #[test]
    fn pinned_or_local_pip_and_npm_installs_are_clean() {
        for script in [
            "pip install requests==2.32.3",
            "pip install 'foo==1.0' bar===2.0",
            "pip install foo==$FOO_VERSION",
            "pip install -r requirements.txt",
            "pip install .",
            "pip install -e .",
            "pip install -e git+https://github.com/a/b@v1#egg=b",
            "pip install /tmp/x.whl dist/app-1.0.tar.gz",
            "pip install git+https://github.com/a/b@v1",
            "pip download foo",
            "pipx install black",
            "uv pip install -r requirements.txt",
            "uv pip install --system -r pyproject.toml --extra dev",
            "uv pip install -r pyproject.toml --group dev --torch-backend auto",
            "uv pip install -r req.txt -P flask --reinstall-package gunicorn --refresh-package x",
            "uv pip install -b build.txt --python-platform linux --fork-strategy fewest -r r.txt",
            "uv pip install --allow-insecure-host h.example --config-file uv.toml -r r.txt",
            "uv pip install --requirements requirements.txt flask==3.0.0",
            "uv sync",
            "python -m venv /venv",
            "python -c 'import pip' install x",
            "npm install",
            "npm ci",
            "npm install --production",
            "npm install -g pm2@5.3.0",
            "npm i -g @angular/cli@17.0.0",
            "npm i -g npm@v10.2.0",
            "npm install -g typescript@${TS_VERSION}",
            "npm install ./pkg.tgz",
            "npm install pkg-1.0.0.tgz",
            "npm install user/repo",
            "npm install github:user/repo",
            "npm config set registry https://r.example",
            "npm run build",
        ] {
            assert_eq!(verdict(script), Vec::<Option<Pinning>>::new(), "{script}");
        }
    }

    #[test]
    fn a_constraints_file_or_unknown_list_leaves_pip_unchecked() {
        for script in [
            "pip install -c constraints.txt flask",
            "pip install --constraint=/c.txt flask gunicorn",
            "uv pip install --override o.txt flask",
            "pip install $PKGS",
            "pip install $(cat reqs)",
            "npm i -g $TOOLS",
            // Brackets may be a glob, so extras without `==` are not judged.
            "pip install 'requests[socks]~=2.0'",
        ] {
            assert!(
                matches!(verdict(script).first(), Some(Some(Pinning::Unknown(..)))),
                "{script}: {:?}",
                verdict(script)
            );
        }
        for script in [
            "pip install -c constraints.txt flask",
            "uv pip install --override o.txt flask",
        ] {
            assert!(
                matches!(verdict(script).first(), Some(Some(Pinning::Unknown(_, r))) if r.contains("constraints")),
                "{script}"
            );
        }
    }

    #[test]
    fn a_constraints_file_from_uv_spellings_or_variables_is_unchecked() {
        let constraints = |script: &str, set: &[&str]| {
            unknown(script, set).is_some_and(|(_, r)| r.contains("constraints"))
        };
        // uv's own spelling: the file is not shown as a package.
        assert!(constraints(
            "uv pip install --system --constraints constraints.txt flask",
            &[]
        ));
        assert!(constraints("uv pip install -c c.txt flask", &[]));
        // A leading assignment, or a variable set in the stage (ENV or ARG) or exported.
        assert!(constraints("PIP_CONSTRAINT=/c.txt pip install flask", &[]));
        assert!(constraints(
            "env PIP_CONSTRAINT=/c.txt pip3 install flask",
            &[]
        ));
        assert!(constraints(
            "UV_CONSTRAINT=/c.txt uv pip install flask",
            &[]
        ));
        assert!(constraints("UV_OVERRIDE=/o.txt uv pip install flask", &[]));
        assert!(constraints("pip install flask", &["PIP_CONSTRAINT"]));
        assert!(constraints(
            "python -m pip install flask",
            &["PIP_CONSTRAINT"]
        ));
        assert!(constraints("uv pip install flask", &["UV_CONSTRAINT"]));
        // Each tool reads only its own variable, and an empty value names no file.
        for (script, set) in [
            ("pip install flask", &["UV_CONSTRAINT"][..]),
            ("uv pip install flask", &["PIP_CONSTRAINT"][..]),
            ("PIP_CONSTRAINT= pip install flask", &["PIP_CONSTRAINT"][..]),
            ("apt-get install -y curl", &["PIP_CONSTRAINT"][..]),
        ] {
            assert!(
                matches!(
                    verdict_with(script, set).first(),
                    Some(Some(Pinning::Unpinned(_)))
                ),
                "{script}"
            );
        }
    }

    #[test]
    fn a_list_in_a_variable_with_a_default_is_unchecked_not_clean() {
        // The operators inside `${...}` are not version or path separators.
        for script in [
            "gem install ${GEMS:-}",
            "gem install ${GEMS:-bundler}",
            "npm install -g ${PKGS:-}",
            "npm install -g ${PKGS:-pm2}",
            "apt-get install -y ${PKGS:=curl}",
            "apk add ${PKGS:=curl}",
            "pip install ${PKGS:+flask}",
            "yum install -y ${PKGS:-httpd-2.4}",
            "pip install ${PKGS:-flask==1.0}",
            "apt-get install -y postgresql-${PG_MAJOR}-jit",
        ] {
            assert!(
                unknown(script, &[]).is_some_and(|(_, r)| r.contains("not known")),
                "{script}: {:?}",
                verdict(script)
            );
        }
        // A version or path written outside the braces still counts.
        for script in [
            "apt-get install -y nginx=${NGINX_VERSION:-1.24}",
            "npm i -g pm2@${PM2_VERSION:-5}",
            "gem install rails:${RAILS:-7}",
            "pip install ./${APP_DIR:-app}",
        ] {
            assert_eq!(verdict(script), Vec::<Option<Pinning>>::new(), "{script}");
        }
    }

    #[test]
    fn rarer_spellings_of_pinned_or_local_installs_are_clean() {
        for script in [
            // A short option's value written attached, also at the end of a flag group.
            "gem install bundler -v2.4.22",
            "apt-get install -yt bookworm-backports git=1:2.39.2-1",
            "pip install -Ur requirements.txt",
            // pip reads any operand with a `/` as a path.
            "pip install app/",
            "pip install packages/common",
            // npm value options that name no package.
            "npm install --only production",
            "npm install --also dev",
            "npm install --fetch-retries 5",
            "npm install --fetch-retry-mintimeout 20000 --maxsockets 2 --os linux --cpu x64",
        ] {
            assert_eq!(verdict(script), Vec::<Option<Pinning>>::new(), "{script}");
        }
        // An attached constraints file still leaves the command unchecked.
        assert!(unknown("pip install -cconstraints.txt flask", &[])
            .is_some_and(|(_, r)| r.contains("constraints")));
        // An option's value is not shown as a package.
        for (script, shown) in [
            ("npm i -g --unsafe-perm true pm2", "npm pm2"),
            ("npm i -g --unsafe-perm=true --audit false pm2", "npm pm2"),
            ("apk add --wait 30 curl", "apk curl"),
            ("apt-get install -yt bookworm-backports git", "apt-get git"),
            // `--install-links` is a yes/no flag: the word after it is a package.
            ("npm install --install-links pm2", "npm pm2"),
            ("npm i -g --install-links pm2", "npm pm2"),
            // A value option still takes its value (`next` is a dist-tag, not a package).
            ("npm i --tag next --install-links pm2", "npm pm2"),
        ] {
            assert_eq!(unpinned(script).as_deref(), Some(shown), "{script}");
        }
    }

    #[test]
    fn a_list_fed_through_xargs_is_unchecked_unless_a_bare_package_is_named() {
        for script in [
            "xargs -a /tmp/packages apt-get install -y",
            "cat requirements.txt | xargs -n1 pip install",
            "xargs apk add < /deps",
            "xargs --arg-file=/p apt-get install -y",
            "xargs --arg-file /p apt-get install -y",
            "cat /p | xargs -r -I{} pip install {}",
            "cat /p | xargs -I % npm i -g %",
            "cat /p | xargs -i gem install {}",
            "xargs apt-get install -y curl=7.88.1-10",
        ] {
            assert!(
                unknown(script, &[]).is_some_and(
                    |(shown, r)| shown.starts_with("xargs ") || r.contains("not known")
                ),
                "{script}: {:?}",
                verdict(script)
            );
        }
        assert_eq!(
            unknown("xargs -a /tmp/packages apt-get install -y", &[]),
            Some((
                "xargs apt-get".into(),
                "package list is read by xargs from input the scan does not read"
            ))
        );
        // A package written beside the fed list is still reported.
        assert_eq!(
            unpinned("xargs apt-get install -y curl"),
            Some("apt-get curl".into())
        );
        assert_eq!(
            unpinned("cat /p | xargs -I{} pip install {} flask"),
            Some("pip flask".into())
        );
        // A `{}` placeholder (from `find -exec sh -c 'pip install {}'`) is not a package name.
        assert!(unknown("pip install {}", &[]).is_some());
        // Same list read by a substitution stays unchecked.
        for script in [
            "apt-get install -y $(cat /tmp/packages)",
            "apt-get install -y $(< /tmp/packages)",
        ] {
            assert!(unknown(script, &[]).is_some(), "{script}");
        }
    }
}
